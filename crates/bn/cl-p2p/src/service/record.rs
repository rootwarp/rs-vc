//! The attestation subnets in our ENR ([`keep_attnets`]): cl-discv5 owns the record, cl-chain
//! chooses the subnets, and cl-p2p tells cl-discv5 the `attnets` of the MetaData that it serves
//! (`ethswarm.discv5.v1.UpdateEnr`), so peers read the same value from both
//! (`phase0/p2p-interface.md`, "ENR structure").
//!
//! cl-discv5 forgets them when it starts again. So the same subnets are told again each
//! [`TELL_EVERY`], which changes nothing in a record that has them. A call that fails is tried
//! again at that time too; it stops nothing else, as the node only becomes harder to find.

use crate::service::peers::Discv5Peer;
use ethswarm_proto::discv5 as pb;
use pb::discovery_service_client::DiscoveryServiceClient;
use std::time::Duration;
use tokio::sync::watch;
use tonic::transport::Channel;

/// How often cl-discv5 is told the same subnets again \[est\]: one mainnet slot, short against the
/// 256 epochs that a subnet stays.
pub const TELL_EVERY: Duration = Duration::from_secs(12);

/// The limit of one call, with its connection \[est\]: cl-discv5 only signs a record.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Tells the cl-discv5 at `discv5` each value of `attnets` (bit `i` is subnet `i`) at once and then
/// each `every` ([`TELL_EVERY`] in production), until `stop` turns true or either sender goes.
pub async fn keep_attnets(
    discv5: Discv5Peer,
    every: Duration,
    mut attnets: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
) {
    let mut client = None;
    // What the last call came to, so a repeated failure is logged once.
    let mut told: Option<Result<u64, String>> = None;
    while !*stop.borrow_and_update() {
        let wanted = *attnets.borrow_and_update();
        let result = tokio::select! {
            result = tokio::time::timeout(CALL_TIMEOUT, tell(&mut client, &discv5, wanted)) => {
                result.unwrap_or_else(|_| Err(format!("no answer in {CALL_TIMEOUT:?}")))
            }
            _ = stop.changed() => return,
        };
        let result = result.map(|()| wanted);
        if told.as_ref() != Some(&result) {
            match &result {
                Ok(_) => tracing::info!(
                    attnets = %format_args!("{wanted:#018x}"),
                    "cl-discv5's record has our attestation subnets"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "cl-discv5 did not take our attestation subnets: trying again"
                ),
            }
        }
        if result.is_err() {
            client = None;
        }
        told = Some(result);
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            changed = attnets.changed() => if changed.is_err() {
                return;
            },
            changed = stop.changed() => if changed.is_err() {
                return;
            },
        }
    }
}

/// One `UpdateEnr`, on the connection of `client` or a new one.
async fn tell(
    client: &mut Option<DiscoveryServiceClient<Channel>>,
    discv5: &Discv5Peer,
    attnets: u64,
) -> Result<(), String> {
    let client = match client {
        Some(client) => client,
        None => {
            let channel = ipc::uds::connect_path(&discv5.socket, discv5.uid)
                .await
                .map_err(|e| format!("cl-discv5 at {}: {e}", discv5.socket.display()))?;
            client.insert(DiscoveryServiceClient::new(channel))
        }
    };
    let request = pb::UpdateEnrRequest {
        attnets: attnets.to_le_bytes().to_vec(),
        ..Default::default()
    };
    client
        .update_enr(request)
        .await
        .map(drop)
        .map_err(|e| format!("UpdateEnr: {}", e.message()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeDiscovery;
    use p2p_wire::ip::NetworkMode;

    const EVERY: Duration = Duration::from_millis(50);

    fn link() -> ipc::Link {
        ipc::Link::network(
            std::sync::Arc::new(ipc::testkit::devnet::devnet_hello("test")),
            1,
        )
        .unwrap()
    }

    /// cl-discv5 gets the subnets once it is there, each change, and the same ones again after it
    /// started again with a record that has none.
    #[tokio::test(flavor = "multi_thread")]
    async fn cl_discv5_is_told_again_until_its_record_has_the_subnets() {
        let dir = tempfile::tempdir().unwrap();
        let discv5 = Discv5Peer {
            socket: dir.path().join("discv5.sock"),
            uid: ipc::uds::Ownership::current().uid,
            mode: NetworkMode::Local,
            groups: 4,
        };
        let (attnets, attnets_rx) = watch::channel(0b11);
        let (stop, stopped) = watch::channel(false);
        let telling = tokio::spawn(keep_attnets(discv5.clone(), EVERY, attnets_rx, stopped));

        let first = FakeDiscovery::new(link(), Vec::new());
        let serving = first.serve(&discv5.socket);
        first.wait_for_attnets(0b11).await;
        attnets.send_replace(0b1100);
        first.wait_for_attnets(0b1100).await;
        serving.abort();
        let _ = serving.await;
        std::fs::remove_file(&discv5.socket).unwrap();

        let second = FakeDiscovery::new(link(), Vec::new());
        let serving = second.serve(&discv5.socket);
        second.wait_for_attnets(0b1100).await;
        stop.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), telling).await;
        ended.expect("ended at the stop").unwrap();
        serving.abort();
    }
}

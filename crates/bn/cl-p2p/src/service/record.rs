//! The attestation subnets in our ENR ([`keep_attnets`]): cl-discv5 owns the record, cl-chain
//! chooses the subnets, and cl-p2p tells cl-discv5 the `attnets` of the MetaData that it serves
//! (`ethswarm.discv5.v1.UpdateEnr`), so peers read the same value from both
//! (`phase0/p2p-interface.md`, "ENR structure").
//!
//! cl-discv5 forgets them when it starts again. So the same subnets are told again each
//! [`TELL_EVERY`], which changes nothing in a record that has them. A call that fails is tried
//! again at that time too; it stops nothing else, as the node only becomes harder to find.
//!
//! cl-discv5 answers with its record, which the Beacon API shows ([`LocalRecord`]).

use crate::service::node::LocalRecord;
use crate::service::peers::Discv5Peer;
use ethswarm_proto::discv5 as pb;
use futures::future::BoxFuture;
use futures::FutureExt as _;
use pb::discovery_service_client::DiscoveryServiceClient;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Channel;
use tonic::Status;

/// How often cl-discv5 is told the same subnets again \[est\]: one mainnet slot, short against the
/// 256 epochs that a subnet stays.
pub const TELL_EVERY: Duration = Duration::from_secs(12);

/// The limit of one call, with its connection \[est\]: cl-discv5 only signs a record.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// How often the log says again that cl-discv5 does not take a live value \[est\].
const WARN_EVERY: Duration = Duration::from_secs(3600);

/// A client of cl-discv5; clones share its connection.
pub(crate) type Client = DiscoveryServiceClient<Channel>;

/// Tells the cl-discv5 at `discv5` each value of `attnets` (bit `i` is subnet `i`) at once and then
/// each `every` ([`TELL_EVERY`] in production), until `stop` turns true or either sender goes. The
/// record of each answer goes to `record`; an answer without a readable one changes nothing there.
pub async fn keep_attnets(
    discv5: Discv5Peer,
    every: Duration,
    attnets: watch::Receiver<u64>,
    record: watch::Sender<Option<LocalRecord>>,
    stop: watch::Receiver<bool>,
) {
    let call = |mut client: Client, attnets: u64| -> BoxFuture<'static, Result<(), Status>> {
        let request = pb::UpdateEnrRequest {
            attnets: attnets.to_le_bytes().to_vec(),
            ..Default::default()
        };
        let record = record.clone();
        async move {
            let answer = client.update_enr(request).await?.into_inner();
            match LocalRecord::read(answer.enr.unwrap_or_default().text) {
                Ok(read) => drop(record.send_replace(Some(read))),
                Err(e) => tracing::debug!(error = %e, "cl-discv5 answered without our record"),
            }
            Ok(())
        }
        .boxed()
    };
    let (what, live) = ("attestation subnets", |_: &u64| true);
    keep_told(discv5, every, what, attnets, stop, live, call).await;
}

/// Gives the cl-discv5 at `discv5` each value of `values` in one `call`, at once and then each
/// `every`, until `stop` turns true or either sender goes. `what` names the values in the log. A
/// failure is logged once, and again each [`WARN_EVERY`] while the value is `live`.
pub(crate) async fn keep_told<T: Clone + PartialEq>(
    discv5: Discv5Peer,
    every: Duration,
    what: &'static str,
    mut values: watch::Receiver<T>,
    mut stop: watch::Receiver<bool>,
    live: impl Fn(&T) -> bool,
    call: impl Fn(Client, T) -> BoxFuture<'static, Result<(), Status>>,
) {
    let mut client: Option<Client> = None;
    // What the last call came to, and the last warning about a live value.
    let mut told: Option<Result<T, String>> = None;
    let mut warned: Option<Instant> = None;
    while !*stop.borrow_and_update() {
        let wanted = values.borrow_and_update().clone();
        let telling = async {
            let client = match &client {
                Some(client) => client.clone(),
                None => client.insert(connect(&discv5).await?).clone(),
            };
            call(client, wanted.clone())
                .await
                .map_err(|e| e.message().to_owned())
        };
        let result = tokio::select! {
            result = tokio::time::timeout(CALL_TIMEOUT, telling) => {
                result.unwrap_or_else(|_| Err(format!("no answer in {CALL_TIMEOUT:?}")))
            }
            _ = stop.changed() => return,
        };
        if result.is_err() {
            client = None;
        }
        let missed = result.is_err() && live(&wanted);
        let again = missed && warned.is_none_or(|at| at.elapsed() >= WARN_EVERY);
        let result = result.map(|()| wanted);
        if again || told.as_ref() != Some(&result) {
            warned = if missed { Some(Instant::now()) } else { warned };
            match &result {
                Ok(_) => tracing::info!(what, "cl-discv5 has what we told it"),
                Err(e) => tracing::warn!(
                    what,
                    error = %e,
                    "cl-discv5 did not take what we told it: trying again"
                ),
            }
        }
        told = Some(result);
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            changed = values.changed() => if changed.is_err() {
                return;
            },
            changed = stop.changed() => if changed.is_err() {
                return;
            },
        }
    }
}

async fn connect(discv5: &Discv5Peer) -> Result<Client, String> {
    ipc::uds::connect_path(&discv5.socket, discv5.uid)
        .await
        .map(DiscoveryServiceClient::new)
        .map_err(|e| format!("cl-discv5 at {}: {e}", discv5.socket.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeDiscovery;
    use p2p_wire::ip::NetworkMode;

    const EVERY: Duration = Duration::from_millis(50);
    const WAIT: Duration = Duration::from_secs(60);

    fn link() -> ipc::Link {
        ipc::Link::network(
            std::sync::Arc::new(ipc::testkit::devnet::devnet_hello("test")),
            1,
        )
        .unwrap()
    }

    /// cl-discv5 gets the subnets once it is there, each change, and the same ones again after it
    /// started again with a record that has none. The record it answers with is the one shown, and
    /// an answer without a record changes nothing.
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
        let (record_tx, mut record) = watch::channel(None);
        let telling = keep_attnets(discv5.clone(), EVERY, attnets_rx, record_tx, stopped);
        let telling = tokio::spawn(telling);
        let text = |n: u8| crate::testkit::record_text(&[(b"cgc", &[n])]);
        let read = |n| LocalRecord::read(text(n)).unwrap();

        let first = FakeDiscovery::new(link(), vec![text(4)]);
        let serving = first.serve(&discv5.socket);
        first.wait_for_attnets(0b11).await;
        attnets.send_replace(0b1100);
        first.wait_for_attnets(0b1100).await;
        let shown = tokio::time::timeout(WAIT, record.wait_for(Option::is_some)).await;
        assert_eq!(*shown.unwrap().unwrap(), Some(read(4)));
        serving.abort();
        let _ = serving.await;
        std::fs::remove_file(&discv5.socket).unwrap();

        // It answers without a record: the last one stays.
        let second = FakeDiscovery::new(link(), Vec::new());
        let serving = second.serve(&discv5.socket);
        second.wait_for_attnets(0b1100).await;
        attnets.send_replace(0b1);
        second.wait_for_attnets(0b1).await;
        assert_eq!(*record.borrow(), Some(read(4)));
        serving.abort();
        let _ = serving.await;
        std::fs::remove_file(&discv5.socket).unwrap();

        // The record of a later answer takes its place.
        let third = FakeDiscovery::new(link(), vec![text(5)]);
        let serving = third.serve(&discv5.socket);
        let is_new = |shown: &Option<LocalRecord>| *shown == Some(read(5));
        let shown = tokio::time::timeout(WAIT, record.wait_for(is_new)).await;
        shown.expect("the new record").unwrap();
        stop.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), telling).await;
        ended.expect("ended at the stop").unwrap();
        serving.abort();
    }
}

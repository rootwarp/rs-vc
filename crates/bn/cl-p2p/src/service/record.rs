//! The attestation subnets and the custody group count in our ENR ([`keep_record`]): cl-discv5 owns
//! the record, cl-chain chooses the two values, and cl-p2p tells cl-discv5 those of the MetaData that
//! it serves (`ethswarm.discv5.v1.UpdateEnr`), so peers read the same values from both
//! (`phase0/p2p-interface.md`, "ENR structure"; `fulu/p2p-interface.md`, "Custody group count").
//!
//! cl-discv5 forgets them when it starts again. So the same values are told again each
//! [`TELL_EVERY`], which changes nothing in a record that has them. A call that fails on the connection of
//! an earlier call is tried once more at once, on a new one: cl-discv5 can have started again. Any other
//! one that fails is tried again at that time too; it stops nothing else, as the node only becomes harder
//! to find.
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

/// What our record says as our MetaData does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrValues {
    /// The attestation subnets: bit `i` is subnet `i`.
    pub attnets: u64,
    /// The custody group count.
    pub cgc: u64,
}

/// How often cl-discv5 is told the same values again \[est\]: one mainnet slot, short against the
/// 256 epochs that a subnet stays.
pub const TELL_EVERY: Duration = Duration::from_secs(12);

/// The limit of one call, with its connection \[est\]: cl-discv5 only signs a record.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// How often the log says again that cl-discv5 does not take a live value \[est\].
const WARN_EVERY: Duration = Duration::from_secs(3600);

/// A client of cl-discv5; clones share its connection.
pub(crate) type Client = DiscoveryServiceClient<Channel>;

/// Tells the cl-discv5 at `discv5` each value of `values` at once and then each `every`
/// ([`TELL_EVERY`] in production), until `stop` turns true or either sender goes. The record of
/// each answer goes to `record`; an answer without a readable one changes nothing there.
pub async fn keep_record(
    discv5: Discv5Peer,
    every: Duration,
    values: watch::Receiver<EnrValues>,
    record: watch::Sender<Option<LocalRecord>>,
    stop: watch::Receiver<bool>,
) {
    let call = |mut client: Client, values: EnrValues| -> BoxFuture<'static, Result<(), Status>> {
        let request = pb::UpdateEnrRequest {
            attnets: values.attnets.to_le_bytes().to_vec(),
            cgc: values.cgc,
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
    let (what, live) = ("attestation subnets and custody", |_: &EnrValues| true);
    keep_told(discv5, every, what, values, stop, live, call).await;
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
        let is_old_connection = client.is_some();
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
            if is_old_connection {
                continue;
            }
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

    /// A value whose call fails on the old connection is told again at once on a new one, and not after
    /// `every`. A second failure waits: here until the next value.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failure_on_an_old_connection_is_tried_again_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let discv5 = Discv5Peer {
            socket: dir.path().join("discv5.sock"),
            uid: ipc::uds::Ownership::current().uid,
            mode: NetworkMode::Local,
        };
        let serving = FakeDiscovery::new(link(), Vec::new()).serve(&discv5.socket);
        let (values, values_rx) = watch::channel(1);
        let (_stop, stopped) = watch::channel(false);
        let (calls, mut called) = tokio::sync::mpsc::unbounded_channel();
        let count = std::sync::atomic::AtomicUsize::new(0);
        let call = move |_: Client, value: u32| -> BoxFuture<'static, Result<(), Status>> {
            calls.send(value).unwrap();
            let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let result = match n {
                1 | 3 | 4 => Err(Status::unavailable("gone")),
                _ => Ok(()),
            };
            futures::future::ready(result).boxed()
        };
        let (hour, live) = (Duration::from_secs(3600), |_: &u32| true);
        let telling = keep_told(discv5, hour, "a test", values_rx, stopped, live, call);
        tokio::spawn(telling);
        let mut told = async |wanted: &[u32]| {
            for &want in wanted {
                let value = tokio::time::timeout(WAIT, called.recv()).await;
                assert_eq!(value.expect("at once"), Some(want));
            }
        };
        told(&[1]).await;
        values.send_replace(2);
        told(&[2, 2]).await;
        values.send_replace(3);
        told(&[3, 3]).await;
        values.send_replace(4);
        told(&[4]).await;
        serving.abort();
    }

    /// cl-discv5 gets the subnets and the custody group count once it is there, each change of one
    /// of them, and the same ones again after it started again with a record that has none. The
    /// record it answers with is the one shown, and an answer without a record changes nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn cl_discv5_is_told_again_until_its_record_has_the_values() {
        let dir = tempfile::tempdir().unwrap();
        let discv5 = Discv5Peer {
            socket: dir.path().join("discv5.sock"),
            uid: ipc::uds::Ownership::current().uid,
            mode: NetworkMode::Local,
        };
        let values = |attnets, cgc| EnrValues { attnets, cgc };
        let (told, told_rx) = watch::channel(values(0b11, 4));
        let (stop, stopped) = watch::channel(false);
        let (record_tx, mut record) = watch::channel(None);
        let telling = keep_record(discv5.clone(), EVERY, told_rx, record_tx, stopped);
        let telling = tokio::spawn(telling);
        let text = |n: u8| crate::testkit::record_text(&[(b"cgc", &[n])]);
        let read = |n| LocalRecord::read(text(n)).unwrap();

        let first = FakeDiscovery::new(link(), vec![text(4)]);
        let serving = first.serve(&discv5.socket);
        first.wait_for_values(values(0b11, 4)).await;
        told.send_replace(values(0b1100, 4));
        first.wait_for_values(values(0b1100, 4)).await;
        told.send_replace(values(0b1100, 128));
        first.wait_for_values(values(0b1100, 128)).await;
        let shown = tokio::time::timeout(WAIT, record.wait_for(Option::is_some)).await;
        assert_eq!(*shown.unwrap().unwrap(), Some(read(4)));
        serving.abort();
        let _ = serving.await;
        std::fs::remove_file(&discv5.socket).unwrap();

        // It answers without a record: the last one stays.
        let second = FakeDiscovery::new(link(), Vec::new());
        let serving = second.serve(&discv5.socket);
        second.wait_for_values(values(0b1100, 128)).await;
        told.send_replace(values(0b1, 128));
        second.wait_for_values(values(0b1, 128)).await;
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

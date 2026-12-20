//! `GossipService/WatchSubscriptions`: cl-chain tells cl-p2p what to subscribe to
//! ([`Subscriptions`]). cl-p2p takes the custody group count from the custody columns.
//!
//! A stream sends our hello, then the body, then a new body each time it changes (checked at each epoch
//! start of the wall clock, and each [`CLOCK_CHECK`]). It ends with `UNAVAILABLE` when cl-chain stops,
//! and ends when the client goes.

use super::server::stopping;
use crate::da::custody::subnets_of;
use crate::network::{ChainNetwork, WallMs};
use cl_chain_columns::CustodyRecord;
use consensus_types::das::custody_columns;
use consensus_types::primitives::U256;
use ethswarm_proto::chain as pb;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::Link;
use network_config::digest::digest_schedule;
use network_config::Epoch;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status};

/// The `WatchSubscriptions` streams open at once at most \[est\]: cl-p2p holds one, and a
/// reconnect may briefly hold a second.
pub const MAX_WATCHERS: usize = 4;

/// How many epochs before a fork digest change the subscriptions name the next digest
/// \[est\]: cl-p2p joins the column subnets under it before the change, so it misses no column
/// of the first slots after it.
pub const SUBSCRIBE_AHEAD: Epoch = 2;

/// How long a `WatchSubscriptions` stream waits at most before it reads the wall clock again
/// \[est\], as cl-discv5's `FORK_CHECK`. The timers of the runtime can stand still while the host
/// sleeps, so a wait to the next epoch start can end an epoch late.
pub const CLOCK_CHECK: Duration = Duration::from_secs(6);

/// What peers are told from one custody record: the attestation subnets and the custody, with the
/// MetaData `seq_number` that goes with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Bit `i` is subnet `i`.
    pub attnets: u64,
    /// The MetaData `seq_number`.
    pub metadata_seq: u64,
    /// The custody columns, ascending.
    pub columns: Vec<u64>,
}

impl Told {
    /// `record` of the node `node_id`.
    #[must_use]
    pub fn new(record: &CustodyRecord, node_id: U256) -> Self {
        Self {
            attnets: record.attnets,
            metadata_seq: record.metadata_seq,
            columns: custody_columns(node_id, record.cgc)
                .expect("the custody group count is checked against NUMBER_OF_CUSTODY_GROUPS"),
        }
    }
}

/// The attestation backbone of the node (`phase0/p2p-interface.md`, "Attestation subnet
/// subscription"), and its custody, which can grow.
pub trait Backbone: std::fmt::Debug + Send + Sync + 'static {
    /// Our subnets and custody at `epoch`, stored before they are given; `None` once the service has
    /// stopped. Before the store takes a write (node mode without an anchor), they are the stored
    /// ones: no subnet in a new store, or those of an older period. It can block on the store.
    fn at(&self, epoch: Epoch) -> Option<Told>;

    /// Fires when [`Self::at`] gives another custody, so the streams send it at once. The default never
    /// fires: they then see a change within [`CLOCK_CHECK`].
    fn changes(&self) -> watch::Receiver<()> {
        watch::channel(()).1
    }
}

/// What `WatchSubscriptions` tells cl-p2p: our custody columns and the subnets of the attestation
/// backbone, under the fork digest of the wall clock and, from [`SUBSCRIBE_AHEAD`] epochs before a
/// digest change, the next digest too.
#[derive(Debug, Clone)]
pub struct Subscriptions {
    /// The columns without a [`Self::backbone`].
    columns: Vec<u64>,
    /// None: no attestation subnets, and always the same columns.
    backbone: Option<Arc<dyn Backbone>>,
    net: ChainNetwork,
    /// Every digest change of the schedule: its first epoch and its digest, ascending.
    changes: Vec<(Epoch, [u8; 4])>,
}

impl Subscriptions {
    /// The subscriptions of `columns` on `net`.
    #[must_use]
    pub fn new(net: &ChainNetwork, columns: Vec<u64>) -> Self {
        let changes = digest_schedule(net.config(), &net.genesis().genesis_validators_root)
            .iter()
            .map(|e| (e.epoch, e.fork_digest))
            .collect();
        Self {
            columns,
            backbone: None,
            net: net.clone(),
            changes,
        }
    }

    /// The same subscriptions with the attestation subnets and the columns of `backbone`.
    #[must_use]
    pub fn with_backbone(mut self, backbone: Arc<dyn Backbone>) -> Self {
        self.backbone = Some(backbone);
        self
    }

    /// The body at `now_ms`; `None` before genesis or Fulu, and once the backbone's service has
    /// stopped. It can block on the store ([`Backbone::at`]).
    #[must_use]
    pub fn body_at(&self, now_ms: u128) -> Option<pb::WatchSubscriptionsResponseBody> {
        let epoch = self.net.epoch_at(now_ms).ok()?;
        let current = self.net.digest_at(epoch)?;
        let mut fork_digests = vec![current.to_vec()];
        // Each change within the lead, so two changes close together each get all of it.
        let ahead = epoch.saturating_add(SUBSCRIBE_AHEAD);
        for (at, digest) in &self.changes {
            let digest = digest.to_vec();
            if *at > epoch && *at <= ahead && !fork_digests.contains(&digest) {
                fork_digests.push(digest);
            }
        }
        let told = match &self.backbone {
            Some(backbone) => backbone.at(epoch)?,
            None => Told {
                attnets: 0,
                metadata_seq: 0,
                columns: self.columns.clone(),
            },
        };
        Some(pb::WatchSubscriptionsResponseBody {
            attnets: subnets_of(told.attnets),
            metadata_seq: told.metadata_seq,
            syncnets: Vec::new(),
            custody_columns: told.columns,
            fork_digests,
        })
    }

    /// How long from `now_ms` to the start of the next epoch, when the body can change next;
    /// before genesis, to genesis.
    #[must_use]
    pub fn wait_from(&self, now_ms: u128) -> Duration {
        let next = match self.net.epoch_at(now_ms) {
            Ok(epoch) => self.net.epoch_start_ms(epoch.saturating_add(1)),
            Err(_) => self.net.epoch_start_ms(0),
        };
        let ms = u64::try_from(next.saturating_sub(now_ms)).unwrap_or(u64::MAX);
        Duration::from_millis(ms.max(1))
    }
}

/// The `WatchSubscriptions` streams of one service, over its [`Subscriptions`].
#[derive(Clone)]
pub(crate) struct WatchSubscriptions {
    subscriptions: Arc<Subscriptions>,
    clock: WallMs,
    stop: watch::Receiver<bool>,
    /// A place per open stream ([`MAX_WATCHERS`]).
    places: Arc<Semaphore>,
}

impl std::fmt::Debug for WatchSubscriptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchSubscriptions")
            .field("subscriptions", &self.subscriptions)
            .finish_non_exhaustive()
    }
}

impl WatchSubscriptions {
    /// The streams of `subscriptions` at the wall clock `clock`. Each one ends when `stop` turns true or
    /// its sender is dropped.
    pub(crate) fn new(
        subscriptions: Subscriptions,
        clock: WallMs,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            subscriptions: Arc::new(subscriptions),
            clock,
            stop,
            places: Arc::new(Semaphore::new(MAX_WATCHERS)),
        }
    }

    /// Opens the stream of `request` on a task of its own, after the contract checks of `link`.
    pub(crate) fn serve(
        &self,
        link: &Link,
        request: &pb::WatchSubscriptionsRequest,
    ) -> Result<Response<StubStream<pb::WatchSubscriptionsResponse>>, Status> {
        link.accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
        // Held by the stream's task until the stream ends.
        let place = Arc::clone(&self.places).try_acquire_owned().map_err(|_| {
            Status::resource_exhausted(format!(
                "{MAX_WATCHERS} WatchSubscriptions streams are open already"
            ))
        })?;
        let (tx, rx) = mpsc::channel(2);
        let subscriptions = Arc::clone(&self.subscriptions);
        let clock = Arc::clone(&self.clock);
        let mut stop = self.stop.clone();
        ipc::spawn_in_span(async move {
            let _place = place;
            if tx
                .send(Ok(pb::WatchSubscriptionsResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            let mut sent = None;
            // From before the first read, so no change is missed.
            let backbone = subscriptions.backbone.as_ref();
            let mut changes = backbone.map_or_else(|| watch::channel(()).1, |b| b.changes());
            loop {
                if *stop.borrow_and_update() {
                    let _ = tx.send(Err(stopping())).await;
                    return;
                }
                let now = clock();
                // Off the runtime's workers: new attestation subnets are stored first.
                let read = Arc::clone(&subscriptions);
                let body = tokio::task::spawn_blocking(move || read.body_at(now)).await;
                if let Ok(Some(body)) = body {
                    if sent.as_ref() != Some(&body) {
                        let frame = pb::WatchSubscriptionsResponse::body(body.clone());
                        if tx.send(Ok(frame)).await.is_err() {
                            return;
                        }
                        sent = Some(body);
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(subscriptions.wait_from(now).min(CLOCK_CHECK)) => {}
                    Ok(()) = changes.changed() => {}
                    changed = stop.changed() => if changed.is_err() {
                        let _ = tx.send(Err(stopping())).await;
                        return;
                    },
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::network::testkit::{devnet, epoch_ms};
    use crate::network::{chain_link, chain_link_on};
    use consensus_types::Minimal;
    use ethswarm_proto::common::ErrorCode;
    use tokio_stream::StreamExt;

    /// The body names the digest of the wall clock and each digest whose change comes within
    /// [`SUBSCRIBE_AHEAD`] epochs: two changes one epoch apart each get the full lead.
    #[test]
    fn subscriptions_name_each_digest_ahead_of_its_change() {
        let net = devnet();
        let subs = Subscriptions::new(&net, vec![3, 70]);
        let d = |e| net.digest_at(e).unwrap().to_vec();
        let digests = |epoch| subs.body_at(epoch_ms(epoch)).unwrap().fork_digests;
        // The changes at epochs 1 and 2 are both within 2 epochs of epoch 0.
        assert_eq!(digests(0), [d(0), d(1), d(2)]);
        assert_eq!(digests(1), [d(1), d(2)]);
        assert_eq!(digests(2), [d(2)]);
        assert_eq!(digests(9), [d(2)]);
        let body = subs.body_at(epoch_ms(5)).unwrap();
        assert_eq!(body.custody_columns, [3, 70]);
        assert!(body.attnets.is_empty() && body.syncnets.is_empty());
        assert_eq!(subs.body_at(epoch_ms(0) - 1), None);
        // The next look is at the next epoch start; before genesis, at genesis.
        assert_eq!(
            subs.wait_from(epoch_ms(4) + 10_000),
            Duration::from_millis(38_000)
        );
        assert_eq!(
            subs.wait_from(epoch_ms(0) - 5_000),
            Duration::from_millis(5_000)
        );
    }

    fn watch_request(link: &Link) -> pb::WatchSubscriptionsRequest {
        pb::WatchSubscriptionsRequest {
            hello: Some(link.local()),
        }
    }

    /// The stream sends our hello, then a body each time the digests change, and ends with
    /// `UNAVAILABLE` when cl-chain stops.
    #[tokio::test(start_paused = true)]
    async fn watch_subscriptions_sends_each_change_then_ends_at_the_stop() {
        use pb::watch_subscriptions_response::Frame;
        let net = devnet();
        let start = tokio::time::Instant::now();
        let base = epoch_ms(0);
        let clock: WallMs = Arc::new(move || base + start.elapsed().as_millis());
        let (stop, stopped) = watch::channel(false);
        let link = chain_link::<Minimal>(&net, base).unwrap();
        let server = WatchSubscriptions::new(Subscriptions::new(&net, vec![3]), clock, stopped);
        let mut stream = server
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        match stream.next().await.unwrap().unwrap().frame {
            Some(Frame::Hello(h)) => assert_ne!(h.generation, 0),
            other => panic!("first frame {other:?}"),
        }
        let d = |e| net.digest_at(e).unwrap().to_vec();
        for want in [vec![d(0), d(1), d(2)], vec![d(1), d(2)], vec![d(2)]] {
            match stream.next().await.unwrap().unwrap().frame {
                Some(Frame::Body(body)) => assert_eq!(body.fork_digests, want),
                other => panic!("a body, got {other:?}"),
            }
        }
        stop.send_replace(true);
        let end = stream.next().await.unwrap().unwrap_err();
        assert_eq!(end.code(), tonic::Code::Unavailable);
        assert!(stream.next().await.is_none());
        // A stream opened after the stop ends at once, after its hello.
        let mut late = server
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        assert!(late.next().await.unwrap().is_ok());
        assert_eq!(
            late.next().await.unwrap().unwrap_err().code(),
            tonic::Code::Unavailable
        );
    }

    /// The host slept: the wall clock is in another period, but the timers of the runtime did not
    /// move. The stream sees it within [`CLOCK_CHECK`], not at the end of the old wait.
    #[tokio::test(start_paused = true)]
    async fn a_watch_stream_finds_the_epoch_after_a_sleep() {
        use std::sync::atomic::{AtomicU64, Ordering};
        #[derive(Debug)]
        struct Epochs;
        impl Backbone for Epochs {
            fn at(&self, epoch: Epoch) -> Option<Told> {
                Some(Told {
                    attnets: 0b11 << (epoch / 256),
                    metadata_seq: epoch / 256,
                    columns: vec![3],
                })
            }
        }
        let net = devnet();
        let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
        let (_stop, stopped) = watch::channel(false);
        let now = Arc::new(AtomicU64::new(epoch_ms(3) as u64));
        let clock: WallMs = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst).into())
        };
        let subs = Subscriptions::new(&net, vec![3]).with_backbone(Arc::new(Epochs));
        let mut stream = WatchSubscriptions::new(subs, clock, stopped)
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok(), "our hello");
        let mut attnets = async || {
            let frame = stream.next().await.unwrap().unwrap().frame;
            match frame {
                Some(pb::watch_subscriptions_response::Frame::Body(b)) => {
                    (b.attnets, b.metadata_seq)
                }
                other => panic!("a body, got {other:?}"),
            }
        };
        assert_eq!(attnets().await, (vec![0, 1], 0));
        now.store(epoch_ms(600) as u64, Ordering::SeqCst);
        let next = tokio::time::timeout(CLOCK_CHECK * 2, attnets()).await;
        assert_eq!(next.expect("within the check"), (vec![2, 3], 2));
    }

    /// A change of the custody goes out at once, not at the next look at the clock.
    #[tokio::test(start_paused = true)]
    async fn a_watch_stream_sends_a_new_custody_at_once() {
        #[derive(Debug)]
        struct Grows(watch::Sender<()>, std::sync::Mutex<Vec<u64>>);
        impl Backbone for Grows {
            fn at(&self, _: Epoch) -> Option<Told> {
                Some(Told {
                    attnets: 0,
                    metadata_seq: 0,
                    columns: self.1.lock().unwrap().clone(),
                })
            }

            fn changes(&self) -> watch::Receiver<()> {
                self.0.subscribe()
            }
        }
        let net = devnet();
        let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
        let (_stop, stopped) = watch::channel(false);
        let custody = Arc::new(Grows(watch::Sender::new(()), vec![3].into()));
        let backbone = Arc::clone(&custody) as Arc<dyn Backbone>;
        let subs = Subscriptions::new(&net, Vec::new()).with_backbone(backbone);
        let mut stream = WatchSubscriptions::new(subs, Arc::new(|| epoch_ms(3)), stopped)
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok(), "our hello");
        let mut columns = async || match stream.next().await.unwrap().unwrap().frame {
            Some(pb::watch_subscriptions_response::Frame::Body(b)) => b.custody_columns,
            other => panic!("a body, got {other:?}"),
        };
        assert_eq!(columns().await, [3]);
        let start = tokio::time::Instant::now();
        *custody.1.lock().unwrap() = vec![3, 70];
        custody.0.send_replace(());
        assert_eq!(columns().await, [3, 70]);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// A stream ends when the service is gone, and a request without a hello is a contract
    /// violation.
    #[tokio::test(start_paused = true)]
    async fn watch_subscriptions_ends_with_the_service_and_needs_a_hello() {
        let net = devnet();
        let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
        let (stop, stopped) = watch::channel(false);
        let server = WatchSubscriptions::new(
            Subscriptions::new(&net, vec![3]),
            Arc::new(move || epoch_ms(3)),
            stopped,
        );
        let mut stream = server
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok());
        assert!(stream.next().await.unwrap().is_ok());
        drop(stop);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            tonic::Code::Unavailable
        );
        let refused = server
            .serve(&link, &pb::WatchSubscriptionsRequest { hello: None })
            .err()
            .expect("refused");
        assert_eq!(
            ipc::ContractError::from_status(&refused).code(),
            ErrorCode::ContractViolation
        );
    }

    /// At most [`MAX_WATCHERS`] `WatchSubscriptions` streams are open at once; one more is
    /// `RESOURCE_EXHAUSTED`, and a place comes back when a stream ends.
    #[tokio::test]
    async fn the_open_watch_streams_are_bounded() {
        let net = devnet();
        let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
        let (_stop, stopped) = watch::channel(false);
        let server = WatchSubscriptions::new(
            Subscriptions::new(&net, vec![3]),
            Arc::new(move || epoch_ms(3)),
            stopped,
        );
        let mut open = Vec::new();
        for _ in 0..MAX_WATCHERS {
            let mut stream = server
                .serve(&link, &watch_request(&link))
                .unwrap()
                .into_inner();
            assert!(stream.next().await.unwrap().is_ok(), "the hello");
            open.push(stream);
        }
        let refused = server
            .serve(&link, &watch_request(&link))
            .err()
            .expect("refused");
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        drop(open.pop());
        let by = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if server.serve(&link, &watch_request(&link)).is_ok() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < by,
                "the place never came back"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// cl-chain's link follows the clock: a caller that starts after a fork or BPO digest change
    /// sends the new digest, and the server that started before the change accepts it. A caller
    /// still on the old digest is a version mismatch.
    #[tokio::test]
    async fn a_caller_that_starts_after_a_digest_change_is_accepted() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let net = devnet();
        let now = Arc::new(AtomicU64::new(u64::try_from(epoch_ms(0)).unwrap()));
        let clock: ipc::hello::Clock = {
            let now = Arc::clone(&now);
            Arc::new(move || u128::from(now.load(Ordering::SeqCst)))
        };
        let link = chain_link_on::<Minimal>(&net, Arc::clone(&clock)).unwrap();
        let (_stop, stopped) = watch::channel(false);
        let server = WatchSubscriptions::new(Subscriptions::new(&net, vec![3]), clock, stopped);
        let hello_at = |ms: u128| net.hello().at(ms).unwrap();
        let ask = |hello| {
            let request = pb::WatchSubscriptionsRequest { hello: Some(hello) };
            server.serve(&link, &request)
        };
        assert!(ask(hello_at(epoch_ms(0))).is_ok());
        // The clock passes the changes at epochs 1 and 2; a caller starts now.
        now.store(u64::try_from(epoch_ms(2)).unwrap() + 1, Ordering::SeqCst);
        assert!(ask(hello_at(epoch_ms(2))).is_ok());
        let stale = ask(hello_at(epoch_ms(0))).err().expect("refused");
        assert_eq!(
            ipc::ContractError::from_status(&stale).code(),
            ErrorCode::VersionMismatch
        );
    }
}

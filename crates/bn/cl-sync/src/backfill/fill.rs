//! The backfill of the service: the blocks below the anchor, from the peers to cl-chain.
//!
//! [`Backfill`] gets the blocks, and each answer that links goes to cl-chain in `ImportBatch` requests
//! with `backfill` set, the newest blocks first and one request at a time. Only the blocks: cl-chain takes
//! no `data_columns` yet.
//!
//! # Where it starts
//!
//! `GetChainStatus` says how far down the stored blocks go. So nothing is written to disk here, and a
//! restart goes on from there.
//!
//! # What goes first
//!
//! Nothing is asked and nothing is sent while the report of the loop is not SYNCED, or while the head is
//! more than [`MAX_HEAD_LAG`](super::blocks::MAX_HEAD_LAG) slots behind the clock. A request that cl-chain
//! has already goes on: cl-chain puts its block imports before the next part of it. Each request has a
//! stream of its own, so no place of cl-chain is held while range sync runs.
//!
//! # The answers of cl-chain
//!
//! | Error | What follows |
//! |---|---|
//! | `INVALID` with no failed item (a signature), `SSZ_DECODE` with a block | one report of the peer, and a new round |
//! | `RESOURCE_UNAVAILABLE` or `FORK_DIGEST_MISMATCH` with a block | the backfill stops, because the same blocks get the same answer |
//! | each other one that can pass (the table of `range::finalized`), or no answer | the same blocks again |
//! | each other one | a new round |
//!
//! In a range, `INVALID` with no failed item proves nothing. Here it does: the roots link, and a root does
//! not commit to the signature.
//!
//! The wait before the same blocks or a new round is [`Waits::retry`]. It
//! doubles up to `retry_max`, until cl-chain stores a batch. A peer that was reported here gets no request
//! in a later round, as long as another one can serve the slots.
//!
//! # The end
//!
//! With `window_complete` there is nothing to ask for. If the last slots of the window are empty by the
//! answer of a peer only, the flag stays unset. Then cl-chain gets a batch with no blocks, so that it looks
//! again. The next round is in the next epoch: it asks the peers for those slots again, because one peer
//! alone can leave its blocks out.
//!
//! `StartBackfill` ends each wait, and a stop too.

use super::blocks::{stop_slot, Backfill, BackfillError, Linked, Load, Lowest, SlotClock};
use crate::import::ImportStream;
use crate::range::batch::Batch;
use crate::range::download::{report, Clock};
use crate::range::finalized::{is_transient, of_chain, peers, IMPORT_BYTES};
use crate::range::p2p::P2p;
use crate::range::peers::{PeerId, PeerView};
use crate::range::validate::RangeFault;
use crate::sync_loop::{chain_status, Report, SyncLoop, Waits};
use consensus_types::primitives::Slot;
use consensus_types::EthSpec;
use ethswarm_proto::chain as pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ethswarm_proto::common::{Envelope, ErrorCode};
use ethswarm_proto::sync::SyncState;
use ipc::ContractError;
use pb::import_failed_item::Item;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};

/// The time for one `ImportBatch` request \[est\]. A busy cl-chain can need long for it.
const IMPORT_TIME: Duration = Duration::from_secs(300);

/// The backfill beside the loop (see the module docs).
pub(crate) struct Fill<'a, T> {
    /// The loop, which has the transports, the clock and the report.
    pub(crate) sync: &'a SyncLoop<T>,
    pub(crate) p2p: &'a P2p<T>,
    /// Gets why the backfill waits or stopped. It is empty while the backfill goes on.
    pub(crate) why: watch::Sender<String>,
}

/// Why a round ended before the start of the window.
enum End {
    /// The next round can be better.
    Later(String),
    /// cl-chain proved that this peer gave a bad block.
    Fault(PeerId, String),
    /// The next round is the same.
    Stop(String),
}

/// Why cl-chain did not take a batch.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// It can take the same batch later.
    Again(String),
    /// A block or a signature of the batch breaks a rule of the spec.
    Fault(String),
    /// The batch is not the next one, or the answer is none.
    Restart(String),
    /// It never takes this batch, and no peer is at fault.
    Never(String),
}

impl Refused {
    /// `item` is what the answer names.
    fn of(why: &ContractError, item: Option<&Item>) -> Self {
        use ErrorCode::{ForkDigestMismatch, Invalid, ResourceUnavailable, SszDecode};
        let is_block = matches!(item, Some(Item::Block(_)));
        let text = of_chain(why.clone());
        match why.code() {
            Invalid if item.is_none() => Self::Fault(text),
            SszDecode if is_block => Self::Fault(text),
            ResourceUnavailable | ForkDigestMismatch if is_block => Self::Never(text),
            _ if is_transient(why) => Self::Again(text),
            _ => Self::Restart(text),
        }
    }
}

/// The waits of the backfill.
struct Backoff {
    waits: Waits,
    next: Duration,
}

impl Backoff {
    fn new(waits: Waits) -> Self {
        Self {
            waits,
            next: waits.retry,
        }
    }

    fn next(&mut self) -> Duration {
        let next = self.next;
        self.next = (next * 2).min(self.waits.retry_max);
        next
    }

    /// cl-chain stored a batch.
    fn reset(&mut self) {
        self.next = self.waits.retry;
    }
}

/// The time of the runtime, with the slot that the function gives.
struct Slots<F>(F);

impl<F: Fn() -> Slot + Sync> Clock for Slots<F> {
    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        sleep(time)
    }
}

impl<F: Fn() -> Slot + Sync> SlotClock for Slots<F> {
    fn slot(&self) -> Slot {
        (self.0)()
    }
}

impl<T> Fill<'_, T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Runs as long as the loop. To drop it ends the open request of each side.
    pub(crate) async fn run<E: EthSpec>(&self) -> Infallible {
        let (loads, load) = watch::channel(load_of(&self.sync.progress.borrow()));
        tokio::select! {
            never = self.follow_reports(&loads) => never,
            never = self.rounds::<E>(&load) => never,
        }
    }

    async fn follow_reports(&self, loads: &watch::Sender<Load>) -> Infallible {
        let mut reports = self.sync.progress.subscribe();
        loop {
            let load = load_of(&reports.borrow_and_update());
            let _ = loads.send_replace(load);
            if reports.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    async fn rounds<E: EthSpec>(&self, load: &watch::Receiver<Load>) -> Infallible {
        // The peers that cl-chain proved wrong.
        let mut out = BTreeSet::new();
        let mut backoff = Backoff::new(self.sync.waits);
        loop {
            self.room(load).await;
            let why = match self.round::<E>(load, &out, &mut backoff).await {
                Ok(()) => {
                    self.tell("");
                    backoff.reset();
                    self.next_epoch::<E>().await;
                    continue;
                }
                Err(End::Stop(why)) => {
                    tracing::error!(why, "the backfill stopped");
                    self.tell(&format!("the backfill stopped: {why}"));
                    self.sync.start_backfill.notified().await;
                    self.tell("");
                    backoff.reset();
                    continue;
                }
                Err(End::Fault(peer, why)) => {
                    out.insert(peer);
                    why
                }
                Err(End::Later(why)) => why,
            };
            self.pause(&why, &mut backoff).await;
        }
    }

    /// Brings the blocks from the lowest one of cl-chain down to the start of the window. `Ok` if nothing is
    /// left to ask for in this epoch.
    async fn round<E: EthSpec>(
        &self,
        load: &watch::Receiver<Load>,
        out: &BTreeSet<PeerId>,
        backoff: &mut Backoff,
    ) -> Result<(), End> {
        let (from, is_complete) = self.lowest().await?;
        if is_complete {
            return Ok(());
        }
        self.give::<E>(from, load, out, backoff).await?;
        self.room(load).await;
        // The last slots can be empty: cl-chain looks at its window again.
        self.send(&[]).await.map_err(|refused| match refused {
            Refused::Never(why) => End::Stop(why),
            Refused::Again(why) | Refused::Fault(why) | Refused::Restart(why) => End::Later(why),
        })?;
        let (lowest, is_complete) = self.lowest().await?;
        tracing::info!(
            slot = lowest.slot,
            is_complete,
            "the backfill is at the start of the window"
        );
        Ok(())
    }

    /// The lowest block of cl-chain, and whether it has each block of the window.
    async fn lowest(&self) -> Result<(Lowest, bool), End> {
        let later = |why: &str| End::Later(why.to_owned());
        let mut client = ImportServiceClient::new(self.sync.chain.clone());
        let status = chain_status(&mut client)
            .await
            .map_err(|why| End::Later(of_chain(why)))?
            .ok_or_else(|| later("cl-chain has no anchor"))?;
        let at = status
            .backfill
            .ok_or_else(|| later("cl-chain does not say how far down its blocks go"))?;
        let parent_root: [u8; 32] = at
            .oldest_parent_root
            .as_slice()
            .try_into()
            .map_err(|_| later("cl-chain: a lowest block with no parent root"))?;
        let lowest = Lowest {
            slot: at.oldest_slot,
            parent_root: parent_root.into(),
        };
        Ok((lowest, at.window_complete))
    }

    /// Downloads from `from` on, and imports each answer. No peer in `out` is asked while another one can
    /// serve the next slots.
    async fn give<E: EthSpec>(
        &self,
        from: Lowest,
        load: &watch::Receiver<Load>,
        out: &BTreeSet<PeerId>,
        backoff: &mut Backoff,
    ) -> Result<(), End> {
        let config = &self.sync.config;
        let clock = &Slots(|| self.sync.slot().unwrap_or_default());
        let window = |why| End::Stop(BackfillError::Window(why).to_string());
        let stop = stop_slot::<E>(config, clock.slot()).map_err(window)?;
        let epoch = from.slot.div_ceil(E::slots_per_epoch());
        let lowest = AtomicU64::new(from.slot);
        let usable = |view: PeerView| {
            // The window moves up while the download runs.
            let stop = stop_slot::<E>(config, clock.slot()).unwrap_or(stop);
            match Batch::before(lowest.load(Relaxed), stop, E::slots_per_epoch()) {
                Some(next) => view.without(out, &next, epoch),
                None => view,
            }
        };
        let (views, view_stream) = mpsc::channel(1);
        let (linked, mut answers) = mpsc::channel(1);
        let loads = load.clone();
        let download = async move {
            let backfill = Backfill {
                p2p: self.p2p,
                clock,
                config,
            };
            let views = ReceiverStream::new(view_stream);
            // `linked` goes with this block, so the import ends after the last answer.
            let end = backfill.run::<E>(from, loads, views, &linked).await;
            end.map(drop).map_err(|why| match why {
                BackfillError::Window(_) => End::Stop(why.to_string()),
                _ => End::Later(why.to_string()),
            })
        };
        let import = async {
            while let Some(linked) = answers.recv().await {
                let slot = linked.lowest.slot;
                self.import(linked, load, backoff).await?;
                lowest.store(slot, Relaxed);
            }
            Ok::<(), End>(())
        };
        tokio::select! {
            end = async { tokio::try_join!(download, import) } => end.map(drop),
            never = self.follow_peers(load, &views, &usable) => match never {},
        }
    }

    /// Gives the download the `usable` peers of each poll, while it can ask them.
    async fn follow_peers(
        &self,
        load: &watch::Receiver<Load>,
        views: &mpsc::Sender<PeerView>,
        usable: &(impl Fn(PeerView) -> PeerView + Sync),
    ) -> Infallible {
        loop {
            self.room(load).await;
            match peers(self.p2p).await {
                // The view before can still be there. The next poll has a newer one.
                Ok(view) => drop(views.try_send(usable(view))),
                Err(why) => tracing::warn!(%why, "backfill: no list of peers"),
            }
            sleep(self.sync.waits.poll).await;
        }
    }

    /// Returns when cl-chain has each block of `linked`.
    async fn import(
        &self,
        linked: Linked,
        load: &watch::Receiver<Load>,
        backoff: &mut Backoff,
    ) -> Result<(), End> {
        let Linked { blocks, peer, .. } = linked;
        let mut left = &blocks[..];
        while !left.is_empty() {
            let (rest, part) = split(left);
            self.room(load).await;
            match self.send(part).await {
                Ok(()) => {
                    left = rest;
                    backoff.reset();
                    self.tell("");
                }
                Err(Refused::Again(why)) => self.pause(&why, backoff).await,
                Err(Refused::Fault(why)) => {
                    let slot = part.first().map(|block| block.slot);
                    tracing::warn!(%peer, slot, why, "backfill: cl-chain refused a batch");
                    let reported = report(self.p2p, &peer, RangeFault::InvalidBlock).await;
                    reported.map_err(|why| End::Later(why.to_string()))?;
                    return Err(End::Fault(peer, why));
                }
                Err(Refused::Restart(why)) => return Err(End::Later(why)),
                Err(Refused::Never(why)) => return Err(End::Stop(why)),
            }
        }
        Ok(())
    }

    /// One `ImportBatch` request with `blocks`, on a stream of its own.
    async fn send(&self, blocks: &[Envelope]) -> Result<(), Refused> {
        let batch = pb::ImportBatchRequestBody {
            blocks: blocks.to_vec(),
            backfill: true,
            ..Default::default()
        };
        let answer = async {
            let chain = self.sync.chain.clone();
            let mut imports = ImportStream::open(chain, self.p2p.link()).await?;
            imports.send(batch).await
        };
        match timeout(IMPORT_TIME, answer).await {
            Ok(Ok(answer)) => judge(&answer, blocks.len()),
            // It is about the call, and not about the batch.
            Ok(Err(why)) if is_transient(&why) => Err(Refused::Again(of_chain(why))),
            Ok(Err(why)) => Err(Refused::Restart(of_chain(why))),
            Err(_) => {
                let why = format!("cl-chain: no answer to a batch in {IMPORT_TIME:?}");
                Err(Refused::Again(why))
            }
        }
    }

    /// Waits until nothing goes before the backfill. Each report of the loop is a new look at the clock.
    async fn room(&self, load: &watch::Receiver<Load>) {
        let has_room = |load: &Load| load.has_room(self.sync.slot().unwrap_or_default());
        if load.clone().wait_for(has_room).await.is_err() {
            // The loop is gone, and this goes with it.
            std::future::pending::<()>().await;
        }
    }

    /// Waits for the next time of `backoff`, or for `StartBackfill`. The report has `why` until then.
    async fn pause(&self, why: &str, backoff: &mut Backoff) {
        self.tell(&format!("the backfill waits: {why}"));
        tokio::select! {
            () = sleep(backoff.next()) => {}
            () = self.sync.start_backfill.notified() => {}
        }
        self.tell("");
    }

    /// Waits for the next epoch of the clock, or for `StartBackfill`.
    async fn next_epoch<E: EthSpec>(&self) {
        let epoch = || self.sync.slot().unwrap_or_default() / E::slots_per_epoch();
        let now = epoch();
        let next = async {
            while epoch() == now {
                sleep(self.sync.waits.poll).await;
            }
        };
        tokio::select! {
            () = next => {}
            () = self.sync.start_backfill.notified() => {}
        }
    }

    fn tell(&self, why: &str) {
        let _ = self.why.send_replace(why.to_owned());
    }
}

/// What `report` leaves for the backfill: nothing, if the state is not SYNCED.
fn load_of(report: &Report) -> Load {
    match report {
        Ok(progress) if progress.state() == SyncState::Synced => Load {
            range_sync: false,
            head_slot: progress.head_slot,
        },
        _ => Load {
            range_sync: true,
            head_slot: 0,
        },
    }
}

/// The last of `blocks` that go in one request, after the rest: at least one, then up to [`IMPORT_BYTES`].
fn split(blocks: &[Envelope]) -> (&[Envelope], &[Envelope]) {
    let mut bytes = 0;
    let fit = blocks.iter().rev().take_while(|block| {
        bytes += block.ssz.len();
        bytes <= IMPORT_BYTES
    });
    let fit = fit.count().max(1);
    blocks.split_at(blocks.len().saturating_sub(fit))
}

/// What cl-chain says about a batch of `sent` blocks. It takes all of them or none.
fn judge(answer: &pb::ImportBatchResponseBody, sent: usize) -> Result<(), Refused> {
    let all = usize::try_from(answer.imported).is_ok_and(|blocks| blocks == sent);
    match &answer.error {
        None if all => Ok(()),
        Some(why) if answer.imported == 0 && why.code != ErrorCode::Unspecified as i32 => {
            let item = answer.failed_item.as_ref();
            let item = item.and_then(|failed| failed.item.as_ref());
            if let Some(Item::Block(at)) = item {
                let is_sent = usize::try_from(*at).is_ok_and(|at| at < sent);
                if !is_sent {
                    let why = format!("the failed block {at} of {sent}");
                    return Err(Refused::Restart(of_chain(ContractError::violation(why))));
                }
            }
            Err(Refused::of(&ContractError::from(why.clone()), item))
        }
        error => {
            let imported = answer.imported;
            let why = format!("{imported} of {sent} blocks are stored, and the error is {error:?}");
            Err(Refused::Restart(of_chain(ContractError::violation(why))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethswarm_proto::common;

    fn blocks(sizes: &[usize]) -> Vec<Envelope> {
        let block = |(slot, bytes): (u64, &usize)| Envelope {
            slot,
            ssz: vec![0; *bytes],
            ..Default::default()
        };
        (0..).zip(sizes).map(block).collect()
    }

    /// cl-chain takes a batch only if its last block is the next one down.
    #[test]
    fn a_request_has_the_newest_blocks_within_the_byte_limit() {
        let half = IMPORT_BYTES / 2;
        for (sizes, want) in [
            (&[1, 1, 1][..], 0),
            (&[1, half, half], 1),
            (&[half + 1, half], 1),
            (&[1, IMPORT_BYTES + 1], 1),
        ] {
            let blocks = blocks(sizes);
            let (rest, part) = split(&blocks);
            assert_eq!(rest.len(), want, "{sizes:?}");
            assert_eq!(part, &blocks[want..], "{sizes:?}");
        }
    }

    #[test]
    fn the_code_and_the_item_say_what_follows() {
        use ErrorCode::{
            ContractViolation, DeadlineExceeded, ForkDigestMismatch, Invalid, NotFound, Overloaded,
            ResourceUnavailable, SszDecode,
        };
        type Want = fn(String) -> Refused;
        let cases: [(ErrorCode, Option<u32>, Want); 11] = [
            (Invalid, None, Refused::Fault),
            (Invalid, Some(1), Refused::Restart),
            (SszDecode, Some(1), Refused::Fault),
            (SszDecode, None, Refused::Restart),
            (NotFound, Some(1), Refused::Restart),
            (ResourceUnavailable, None, Refused::Again),
            (ResourceUnavailable, Some(1), Refused::Never),
            (ForkDigestMismatch, Some(1), Refused::Never),
            (Overloaded, None, Refused::Again),
            (DeadlineExceeded, None, Refused::Again),
            (ContractViolation, None, Refused::Restart),
        ];
        for (code, at, want) in cases {
            let error = common::Error {
                code: code as i32,
                ..Default::default()
            };
            let text = of_chain(ContractError::from(error.clone()));
            let answer = pb::ImportBatchResponseBody {
                error: Some(error),
                failed_item: at.map(|at| pb::ImportFailedItem {
                    item: Some(Item::Block(at)),
                }),
                ..Default::default()
            };
            assert_eq!(judge(&answer, 3), Err(want(text)), "{code:?} {at:?}");
        }
    }

    /// A block that was not sent is neither a proof nor a reason to stop.
    #[test]
    fn the_failed_block_is_one_of_the_batch() {
        use ErrorCode::{ForkDigestMismatch, ResourceUnavailable, SszDecode};
        for code in [SszDecode, ResourceUnavailable, ForkDigestMismatch] {
            for (at, sent, is_in) in [(2, 3, true), (3, 3, false), (0, 0, false)] {
                let answer = pb::ImportBatchResponseBody {
                    error: Some(common::Error {
                        code: code as i32,
                        ..Default::default()
                    }),
                    failed_item: Some(pb::ImportFailedItem {
                        item: Some(Item::Block(at)),
                    }),
                    ..Default::default()
                };
                let judged = judge(&answer, sent);
                let is_restart = matches!(judged, Err(Refused::Restart(_)));
                assert_eq!(is_restart, !is_in, "{judged:?}");
            }
        }
    }

    /// An answer that contradicts itself proves nothing.
    #[test]
    fn a_batch_is_stored_as_a_whole() {
        let answer = |imported, code: Option<ErrorCode>| pb::ImportBatchResponseBody {
            imported,
            error: code.map(|code| common::Error {
                code: code as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(judge(&answer(3, None), 3), Ok(()));
        assert_eq!(judge(&answer(0, None), 0), Ok(()));
        for bad in [
            answer(2, None),
            answer(u64::MAX, None),
            answer(1, Some(ErrorCode::Invalid)),
            answer(0, Some(ErrorCode::Unspecified)),
        ] {
            let judged = judge(&bad, 3);
            assert!(matches!(judged, Err(Refused::Restart(_))), "{bad:?}");
        }
    }

    #[test]
    fn the_waits_double_until_a_batch_is_stored() {
        let mut backoff = Backoff::new(Waits::default());
        let mut next = || backoff.next().as_secs();
        assert_eq!([(); 7].map(|()| next()), [10, 20, 40, 80, 160, 300, 300]);
        backoff.reset();
        assert_eq!(backoff.next().as_secs(), 10);
    }
}

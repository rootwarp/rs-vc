//! The backfill of the service: the blocks below the anchor, from the peers to cl-chain.
//!
//! [`Backfill`] gets the blocks, and each answer that links goes to cl-chain in `ImportBatch` requests
//! with `backfill` set, the newest blocks first and one request at a time. A Gloas block of that
//! batch also gets its payload envelope from `PayloadEnvelopesByRange`. A Fulu block has no
//! envelope. When the block window is complete and `[sync] node_id` is set, the same round fills
//! the custody columns of that window.
//!
//! # Where it starts
//!
//! `GetChainStatus` says how far down the stored blocks go. Column progress is kept in `data_dir`.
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
use super::{run_on_chain_custody, Job, KnownBlock, Progress, Sources};
use crate::import::ImportStream;
use crate::range::batch::Batch;
use crate::range::budget::Budget;
use crate::range::coupling::custody_indices;
use crate::range::download::{report, Clock};
use crate::range::finalized::{is_transient, of_chain, peers, IMPORT_BYTES};
use crate::range::p2p::P2p;
use crate::range::peers::{PeerId, PeerView};
use crate::range::validate::RangeFault;
use crate::sync_loop::{chain_status, Report, SyncLoop, Waits};
use consensus_types::caps::NetworkCaps;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::primitives::Slot;
use consensus_types::{EthSpec, ForkName};
use ethswarm_proto::chain as pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ethswarm_proto::common::{Envelope, ErrorCode};
use ethswarm_proto::sync::SyncState;
use ipc::ContractError;
use pb::import_failed_item::Item;
use ssz::Decode;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};
use tree_hash::TreeHash;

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
        let mut columns = ColumnHold::default();
        loop {
            self.room(load).await;
            let why = match self
                .round::<E>(load, &out, &mut backoff, &mut columns)
                .await
            {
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
        columns: &mut ColumnHold,
    ) -> Result<(), End> {
        let (from, is_complete) = self.lowest().await?;
        if is_complete {
            return self.fill_columns::<E>(columns).await;
        }
        self.give::<E>(from, load, out, backoff).await?;
        self.room(load).await;
        // The last slots can be empty: cl-chain looks at its window again.
        self.send::<E>(&PeerId::new(""), &[])
            .await
            .map_err(|refused| match refused {
                Refused::Never(why) => End::Stop(why),
                Refused::Again(why) | Refused::Fault(why) | Refused::Restart(why) => {
                    End::Later(why)
                }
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
                self.import::<E>(linked, load, backoff).await?;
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
    async fn import<E: EthSpec>(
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
            match self.send::<E>(&peer, part).await {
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

    /// One `ImportBatch` request with `blocks` and the envelopes of its Gloas slots.
    async fn send<E: EthSpec>(&self, peer: &PeerId, blocks: &[Envelope]) -> Result<(), Refused> {
        let payload_envelopes = self.envelopes_of::<E>(peer, blocks).await?;
        let batch = pb::ImportBatchRequestBody {
            blocks: blocks.to_vec(),
            payload_envelopes,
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

    /// The envelopes of the Gloas blocks of `blocks`, from `peer`. A failed request leaves the
    /// envelopes out: a missing envelope is legal. An envelope that does not match its block is a
    /// fault of the peer.
    async fn envelopes_of<E: EthSpec>(
        &self,
        peer: &PeerId,
        blocks: &[Envelope],
    ) -> Result<Vec<Envelope>, Refused> {
        let Some(first) = blocks.first() else {
            return Ok(Vec::new());
        };
        let last = blocks.last().map_or(first.slot, |block| block.slot);
        let mut kept = Vec::new();
        let mut start = first.slot;
        while start <= last {
            let count = (last - start + 1).min(p2p_wire::rpc::protocols::MAX_REQUEST_PAYLOADS);
            let Ok(raw) = self.p2p.envelopes_by_range(peer, start, count).await else {
                return Ok(Vec::new());
            };
            for envelope in raw {
                if envelope_matches::<E>(&envelope, blocks) {
                    kept.push(envelope);
                } else {
                    return Err(Refused::Fault(
                        "an envelope of the backfill batch does not match its block".into(),
                    ));
                }
            }
            start = start.saturating_add(count);
        }
        Ok(kept)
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

    async fn fill_columns<E: EthSpec>(&self, hold: &mut ColumnHold) -> Result<(), End> {
        let Some(node_id) = self.sync.node_id else {
            return Ok(());
        };
        let later = |why: String| End::Later(why);
        let custody = custody_indices(node_id, self.sync.custody_group_count)
            .map_err(|why| End::Stop(why.to_string()))?;
        let now = self.sync.slot().unwrap_or_default();
        let epochs = self
            .sync
            .config
            .required_uint("MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS")
            .map_err(|why| End::Stop(why.to_string()))?;
        let slots = E::slots_per_epoch();
        let checkpoint = (now / slots).saturating_sub(epochs).saturating_mul(slots);
        let head = match &*self.sync.progress.borrow() {
            Ok(progress) => progress.head_slot,
            Err(_) => return Ok(()),
        };
        if head < checkpoint {
            return Ok(());
        }
        let view = peers(self.p2p)
            .await
            .map_err(|why| later(why.to_string()))?;
        let mut covering: Vec<PeerId> = view
            .into_peers()
            .into_iter()
            .filter(|(_, s)| s.earliest_available_slot <= checkpoint && s.head_slot >= head)
            .map(|(peer, _)| peer)
            .collect();
        if covering.is_empty() {
            return Err(later(
                "no peer can serve the custody columns of the window".into(),
            ));
        }
        let rotate = hold.rotate % covering.len();
        covering.rotate_left(rotate);
        hold.rotate = hold.rotate.wrapping_add(1);
        if hold.progress.is_none() {
            if let Some(path) = progress_path(&self.sync.anchor_dir) {
                hold.progress = Progress::load(&path, checkpoint).ok().flatten();
            }
        }
        hold.blocks
            .retain(|slot, _| *slot >= checkpoint && *slot <= head);
        if let Some((start, last)) = next_block_fetch(hold.head, checkpoint, head) {
            let peer = covering[0].clone();
            let more = self
                .known_blocks::<E>(&peer, start, last)
                .await
                .map_err(later)?;
            take_block_answer(hold, more, checkpoint, head, &peer);
        }
        let covered = hold.head == Some(head);
        let job = Job::new(checkpoint, custody, hold.blocks.clone())
            .map_err(|why| End::Stop(why.to_string()))?;
        let progress = match hold.progress.clone() {
            Some(saved) => Progress::merge(&job, saved, covered),
            None => Progress::census(&job, covered),
        };
        let network = NetworkCaps::from_config(&self.sync.config);
        let names: Vec<String> = covering.iter().map(ToString::to_string).collect();
        let before = progress.imported.len();
        let sources = Sources {
            peers: &names,
            custody_group_count: Some(self.sync.custody_group_count),
        };
        let anchor = self.sync.anchor_dir.clone();
        let filled = run_on_chain_custody::<E, _, _>(
            &job,
            progress,
            self.p2p.link(),
            &network,
            self.sync.chain.clone(),
            self.sync.p2p.clone(),
            sources,
            |progress| remember_progress(&anchor, checkpoint, progress),
        )
        .await;
        remember_progress(&self.sync.anchor_dir, checkpoint, &filled.progress);
        hold.progress = Some(filled.progress.clone());
        let progress = match filled.error {
            Some(why) => return Err(later(why.to_string())),
            None => filled.progress,
        };
        if progress.imported.len() == before {
            hold.rotate = hold.rotate.wrapping_add(1);
        }
        if hold.head != Some(head) {
            return Err(later("the block answer does not cover the window".into()));
        }
        let done = progress.earliest_available_slot <= checkpoint;
        if done {
            Ok(())
        } else {
            Err(later(
                "the custody columns of the window are not complete".into(),
            ))
        }
    }

    async fn known_blocks<E: EthSpec>(
        &self,
        peer: &PeerId,
        checkpoint: Slot,
        head: Slot,
    ) -> Result<BTreeMap<u64, KnownBlock>, String> {
        let budget = Budget::backfill();
        let mut known = BTreeMap::new();
        let mut start = checkpoint;
        while start <= head {
            let last = start.saturating_add(127).min(head);
            let batch = Batch::from_slots(start, last)
                .ok_or_else(|| "a block batch with no slot".to_owned())?;
            self.take_blocks::<E>(peer, &batch, &budget, &mut known)
                .await?;
            start = last.saturating_add(1);
        }
        Ok(known)
    }

    async fn take_blocks<E: EthSpec>(
        &self,
        peer: &PeerId,
        batch: &Batch,
        budget: &Budget,
        known: &mut BTreeMap<u64, KnownBlock>,
    ) -> Result<(), String> {
        let share = budget
            .reserve(batch, true)
            .map_err(|need| format!("backfill: {need} bytes must be free for a block answer"))?;
        let answer = self
            .p2p
            .blocks_by_range(peer, batch, share)
            .await
            .map_err(|why| format!("{why:?}"))?;
        for envelope in answer.iter() {
            if let Some(block) = known_of::<E>(envelope) {
                known.insert(envelope.slot, block);
            }
        }
        Ok(())
    }
}

fn progress_path(anchor_dir: &Path) -> Option<PathBuf> {
    anchor_dir
        .parent()
        .map(|dir| dir.join("column-backfill.json"))
}

/// Writes `progress` under the data directory. A failed round uses the same path as a
/// finished one, so imported columns stay on disk.
fn remember_progress(anchor_dir: &Path, checkpoint: u64, progress: &Progress) {
    if let Some(path) = progress_path(anchor_dir) {
        let _ = progress.save(&path, checkpoint);
    }
}

/// Stores `blocks`. The held head is the end of the parent-linked prefix.
/// It reaches `head` only when every later block names the previous block's root.
/// A prefix that starts after the window is not held until its first block names the nearest
/// block at or below the checkpoint, or a second peer reports that same first block. One peer's empty
/// leading chunk does not mark those slots complete.
fn take_block_answer(
    hold: &mut ColumnHold,
    blocks: BTreeMap<u64, KnownBlock>,
    checkpoint: u64,
    head: u64,
    peer: &PeerId,
) -> bool {
    let reported = blocks
        .range(checkpoint..=head)
        .next()
        .map(|(slot, block)| (*slot, block.parent));
    hold.blocks.extend(blocks);
    let Some(end) = linked_prefix(&hold.blocks, checkpoint, head) else {
        hold.head = None;
        return false;
    };
    let Some((first_slot, first)) = hold.blocks.range(checkpoint..=head).next() else {
        hold.head = None;
        return false;
    };
    // Slot 0 is genesis. A window that starts there is anchored at slot 1.
    let start = checkpoint.max(1);
    let parent_known = hold
        .blocks
        .range(..=checkpoint)
        .next_back()
        .is_some_and(|(_, block)| block.root == first.parent);
    let anchored = *first_slot <= start || parent_known;
    let agreed = reported.is_some_and(|(slot, parent)| {
        hold.leading.as_ref().is_some_and(|gap| {
            gap.peer != *peer && gap.slot == slot && gap.parent == parent && slot == *first_slot
        })
    });
    if !anchored && !agreed {
        if let Some((slot, parent)) = reported {
            if slot > start {
                hold.leading = Some(LeadingGap {
                    peer: peer.clone(),
                    slot,
                    parent,
                });
            }
        }
        hold.head = None;
        return false;
    }
    hold.leading = None;
    hold.head = Some(end);
    end == head
}

/// The highest slot of the parent-linked run in `from..=to`.
/// The run starts at the first block in the window: a missed slot at `from` is not a block.
/// A later block continues the run when its parent is the previous block's root. A broken
/// parent stops the run before that block.
fn linked_prefix(blocks: &BTreeMap<u64, KnownBlock>, from: u64, to: u64) -> Option<u64> {
    let (slot, block) = blocks.range(from..=to).next()?;
    let mut end = *slot;
    let mut root = block.root;
    for (next, block) in blocks.range(end + 1..=to) {
        if block.parent != root {
            break;
        }
        end = *next;
        root = block.root;
    }
    Some(end)
}

fn next_block_fetch(fetched: Option<u64>, checkpoint: u64, head: u64) -> Option<(u64, u64)> {
    // Slot 0 is the genesis block. Nobody serves it.
    let checkpoint = checkpoint.max(1);
    let start = fetched
        .map(|slot| slot.saturating_add(1))
        .unwrap_or(checkpoint)
        .max(checkpoint);
    (start <= head).then_some((start, head))
}

/// One peer's report that the slots before `slot` hold no block.
struct LeadingGap {
    peer: PeerId,
    slot: u64,
    parent: [u8; 32],
}

#[derive(Default)]
struct ColumnHold {
    head: Option<u64>,
    blocks: BTreeMap<u64, KnownBlock>,
    progress: Option<Progress>,
    rotate: usize,
    /// A leading gap that still needs a second peer, or a parent at or below the checkpoint.
    leading: Option<LeadingGap>,
}

/// Whether `envelope` matches a Gloas block of `blocks` and its bid.
fn envelope_matches<E: EthSpec>(envelope: &Envelope, blocks: &[Envelope]) -> bool {
    let Ok(signed) =
        consensus_types::gloas::SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&envelope.ssz)
    else {
        return false;
    };
    let Some(block) = blocks.iter().find(|block| {
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&block.ssz, ForkName::Gloas)
            .ok()
            .and_then(|signed_block| match signed_block {
                SignedBeaconBlock::Gloas(block) => {
                    Some(block.message.tree_hash_root() == signed.message.beacon_block_root)
                }
                SignedBeaconBlock::Fulu(_) => None,
            })
            .unwrap_or(false)
    }) else {
        return false;
    };
    let Ok(SignedBeaconBlock::Gloas(block)) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&block.ssz, ForkName::Gloas)
    else {
        return false;
    };
    let bid = &block.message.body.signed_execution_payload_bid.message;
    let message = &signed.message;
    let payload = &message.payload;
    envelope.slot == block.message.slot
        && payload.slot_number == block.message.slot
        && message.parent_beacon_block_root == block.message.parent_root
        && message.builder_index == bid.builder_index
        && payload.prev_randao == bid.prev_randao
        && payload.gas_limit == bid.gas_limit
        && payload.block_hash == bid.block_hash
        && payload.parent_hash == bid.parent_block_hash
        && message.execution_requests.tree_hash_root() == bid.execution_requests_root
}

/// The root and the blob commitments of one Fulu or Gloas block.
fn known_of<E: EthSpec>(envelope: &Envelope) -> Option<KnownBlock> {
    let copy = |commitment: &[u8]| {
        let mut bytes = [0u8; 48];
        bytes.copy_from_slice(commitment);
        bytes
    };
    let slot = SignedBeaconBlock::<E>::peek_slot(&envelope.ssz).ok()?;
    if slot != envelope.slot {
        return None;
    }
    if let Ok(SignedBeaconBlock::Gloas(block)) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&envelope.ssz, ForkName::Gloas)
    {
        let commitments = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .iter()
            .map(|commitment| copy(commitment.as_ref()))
            .collect();
        return Some(KnownBlock {
            root: block.message.tree_hash_root().0,
            parent: block.message.parent_root.0,
            commitments,
            signature: block.signature,
        });
    }
    let SignedBeaconBlock::Fulu(block) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&envelope.ssz, ForkName::Fulu).ok()?
    else {
        return None;
    };
    let commitments = block
        .message
        .body
        .blob_kzg_commitments
        .iter()
        .map(|commitment| copy(commitment.as_ref()))
        .collect();
    Some(KnownBlock {
        root: block.message.tree_hash_root().0,
        parent: block.message.parent_root.0,
        commitments,
        signature: block.signature,
    })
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
    use ssz::Encode;
    use tree_hash::TreeHash;

    fn blocks(sizes: &[usize]) -> Vec<Envelope> {
        let block = |(slot, bytes): (u64, &usize)| Envelope {
            slot,
            ssz: vec![0; *bytes],
            ..Default::default()
        };
        (0..).zip(sizes).map(block).collect()
    }

    #[test]
    fn a_short_block_answer_does_not_mark_the_window_complete() {
        let blob = KnownBlock {
            root: [1; 32],
            parent: [0; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(10, blob.clone()), (12, blob.clone())]),
            10,
            14,
            &PeerId::new("a"),
        );
        assert!(
            !reached,
            "a block answer that omits the last slot does not cover the fetch"
        );
        assert_eq!(
            hold.head,
            Some(10),
            "the held head stops at the last linked block"
        );
        let job = Job::new(10, [1], hold.blocks.clone()).unwrap();
        let progress = Progress::census(&job, false);
        assert!(
            !progress.complete.contains(&11),
            "a slot the short answer omitted stays incomplete"
        );
        assert!(
            !progress.complete.contains(&13),
            "a slot after the last returned block stays incomplete"
        );
        let mut saved = progress.clone();
        saved.complete.insert(11);
        let mut blocks = hold.blocks.clone();
        blocks.insert(11, blob);
        let job = Job::new(10, [1], blocks).unwrap();
        let merged = Progress::merge(&job, saved, true);
        assert!(
            !merged.complete.contains(&11),
            "a slot that now has a blob block is not complete"
        );
    }

    #[test]
    fn a_truncated_middle_request_leaves_the_omitted_slots_incomplete() {
        let low = KnownBlock {
            root: [1; 32],
            parent: [0; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let high = KnownBlock {
            root: [4; 32],
            parent: [9; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(0, low), (255, high)]),
            0,
            255,
            &PeerId::new("a"),
        );
        assert!(!reached, "a broken parent does not cover the window head");
        assert_eq!(hold.head, Some(0), "the next fetch starts at the break");
        assert_eq!(next_block_fetch(hold.head, 0, 255), Some((1, 255)));
        let job = Job::new(0, [1], hold.blocks.clone()).unwrap();
        let progress = Progress::census(&job, false);
        assert!(
            !progress.complete.contains(&100),
            "a slot the short middle answer skipped stays incomplete"
        );
        assert!(
            !progress.complete.contains(&255),
            "the head block stays incomplete until its parent links"
        );
    }

    #[test]
    fn a_failed_round_stores_the_column_progress() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("anchor");
        std::fs::create_dir(&anchor).unwrap();
        let job = Job::new(
            10,
            [1],
            BTreeMap::from([(
                10,
                KnownBlock {
                    root: [1; 32],
                    parent: [0; 32],
                    commitments: vec![[2; 48]],
                    signature: [0; 96],
                },
            )]),
        )
        .unwrap();
        let mut progress = Progress::start(&job);
        progress.imported.insert((10, 1));
        progress.complete.insert(10);
        remember_progress(&anchor, 10, &progress);
        let path = progress_path(&anchor).unwrap();
        let loaded = Progress::load(&path, 10).unwrap().unwrap();
        assert!(
            loaded.imported.contains(&(10, 1)),
            "the saved file keeps the imported column"
        );
        assert!(
            loaded.complete.contains(&10),
            "the saved file keeps the complete slot"
        );
    }

    #[test]
    fn a_held_block_window_asks_only_the_new_head() {
        // An empty hold asks the whole window.
        assert_eq!(next_block_fetch(None, 10, 12), Some((10, 12)));
        // A held prefix asks only the new head slot.
        assert_eq!(next_block_fetch(Some(11), 10, 12), Some((12, 12)));
        // A complete hold asks no block.
        assert_eq!(next_block_fetch(Some(12), 10, 12), None);
        // A later checkpoint still asks only the new head.
        assert_eq!(next_block_fetch(Some(12), 11, 14), Some((13, 14)));
        // Genesis is never asked.
        assert_eq!(next_block_fetch(None, 0, 4), Some((1, 4)));
    }

    #[test]
    fn a_missed_checkpoint_slot_still_covers_the_window() {
        let first = KnownBlock {
            root: [1; 32],
            parent: [8; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [4; 32],
            parent: [1; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let blocks = BTreeMap::from([(11, first), (14, head)]);
        let once = take_block_answer(&mut hold, blocks.clone(), 10, 14, &PeerId::new("a"));
        assert!(!once, "one peer does not settle the empty checkpoint slot");
        let again = take_block_answer(&mut hold, blocks.clone(), 10, 14, &PeerId::new("a"));
        assert!(!again, "the same peer does not confirm its own leading gap");
        let reached = take_block_answer(&mut hold, blocks, 10, 14, &PeerId::new("b"));
        assert!(reached, "a second peer confirms the missed checkpoint slot");
        assert_eq!(hold.head, Some(14));
        let job = Job::new(10, [1], hold.blocks).unwrap();
        let progress = Progress::census(&job, true);
        assert!(
            progress.complete.contains(&10),
            "the empty checkpoint slot is complete"
        );
        assert!(
            progress.complete.contains(&12),
            "an empty slot between linked blocks is complete"
        );
    }

    #[test]
    fn a_slot_zero_window_covers_from_the_first_served_block() {
        let first = KnownBlock {
            root: [1; 32],
            parent: [0; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [4; 32],
            parent: [1; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(1, first), (4, head)]),
            0,
            4,
            &PeerId::new("a"),
        );
        assert!(reached, "a window that starts at slot 0 covers from slot 1");
        assert_eq!(hold.head, Some(4));
    }

    #[test]
    fn a_known_parent_below_the_checkpoint_covers_the_gap() {
        let ancestor = KnownBlock {
            root: [8; 32],
            parent: [0; 32],
            commitments: vec![],
            signature: [0; 96],
        };
        let first = KnownBlock {
            root: [1; 32],
            parent: [8; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [4; 32],
            parent: [1; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(9, ancestor), (11, first), (14, head)]),
            10,
            14,
            &PeerId::new("a"),
        );
        assert!(
            reached,
            "a parent held below the checkpoint covers the empty slots"
        );
        assert_eq!(hold.head, Some(14));
    }

    #[test]
    fn a_nearer_block_below_the_checkpoint_is_the_parent() {
        let older = KnownBlock {
            root: [8; 32],
            parent: [0; 32],
            commitments: vec![],
            signature: [0; 96],
        };
        let nearer = KnownBlock {
            root: [9; 32],
            parent: [8; 32],
            commitments: vec![],
            signature: [0; 96],
        };
        let first = KnownBlock {
            root: [1; 32],
            parent: [8; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [4; 32],
            parent: [1; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(8, older), (9, nearer), (11, first), (14, head)]),
            10,
            14,
            &PeerId::new("a"),
        );
        assert!(
            !reached,
            "an older matching root does not cover across a nearer block"
        );
        assert_ne!(hold.head, Some(14));
    }

    #[test]
    fn a_second_peer_confirms_a_checkpoint_before_the_first_block() {
        let first = KnownBlock {
            root: [1; 32],
            parent: [8; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [4; 32],
            parent: [1; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let blocks = BTreeMap::from([(40, first), (48, head)]);
        let mut hold = ColumnHold::default();
        let once = take_block_answer(&mut hold, blocks.clone(), 8, 48, &PeerId::new("a"));
        assert!(
            !once,
            "one peer does not settle a checkpoint before the first block"
        );
        let reached = take_block_answer(&mut hold, blocks, 8, 48, &PeerId::new("b"));
        assert!(
            reached,
            "a second peer confirms the slots before the first block"
        );
        assert_eq!(hold.head, Some(48));
    }

    #[test]
    fn an_empty_leading_chunk_does_not_cover_the_window() {
        let tail = KnownBlock {
            root: [4; 32],
            parent: [7; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let head = KnownBlock {
            root: [5; 32],
            parent: [4; 32],
            commitments: vec![[2; 48]],
            signature: [0; 96],
        };
        let mut hold = ColumnHold::default();
        let reached = take_block_answer(
            &mut hold,
            BTreeMap::from([(138, tail), (400, head)]),
            10,
            400,
            &PeerId::new("a"),
        );
        assert!(
            !reached,
            "an empty leading chunk does not cover the window head"
        );
        assert_ne!(
            hold.head,
            Some(400),
            "the held head stays short of the window head"
        );
        let job = Job::new(10, [1], hold.blocks.clone()).unwrap();
        let progress = Progress::census(&job, hold.head == Some(400));
        assert!(
            !progress.complete.contains(&10),
            "the omitted checkpoint slot stays incomplete"
        );
        assert!(
            !progress.complete.contains(&100),
            "a slot in the empty leading chunk stays incomplete"
        );
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("anchor");
        std::fs::create_dir(&anchor).unwrap();
        remember_progress(&anchor, 10, &progress);
        let loaded = Progress::load(&progress_path(&anchor).unwrap(), 10)
            .unwrap()
            .unwrap();
        assert!(
            !loaded.complete.contains(&100),
            "the saved file leaves the omitted slot incomplete"
        );
        assert_eq!(
            next_block_fetch(hold.head, 10, 400),
            Some((10, 400)),
            "the next fetch still asks the leading chunk"
        );
    }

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

    fn block_envelope(slot: u64, ssz: Vec<u8>) -> Envelope {
        Envelope {
            slot,
            ssz,
            ..Default::default()
        }
    }

    /// A stored Fulu block yields its body commitments, and a Gloas block those of its bid.
    #[test]
    fn known_of_reads_fulu_and_gloas_blob_commitments() {
        let mut fulu = p2p_wire::testkit::fulu_block::<consensus_types::Minimal>(12);
        fulu.message.body.blob_kzg_commitments = vec![[0xab; 48]].try_into().unwrap();
        let known = known_of::<consensus_types::Minimal>(&block_envelope(12, fulu.as_ssz_bytes()))
            .expect("a Fulu block is a known block");
        assert_eq!(
            known.commitments,
            vec![[0xab; 48]],
            "Fulu commitments come from the block body"
        );
        assert_eq!(known.root, fulu.message.tree_hash_root().0);
        assert_eq!(known.parent, fulu.message.parent_root.0);
        assert_eq!(
            known.signature, fulu.signature,
            "a Fulu known block keeps the signature of the stored block"
        );

        let mut gloas = p2p_wire::testkit::gloas_block::<consensus_types::Minimal>(32);
        gloas
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments = vec![[0xcd; 48]].try_into().unwrap();
        let known = known_of::<consensus_types::Minimal>(&block_envelope(32, gloas.as_ssz_bytes()))
            .expect("a Gloas block is a known block");
        assert_eq!(
            known.commitments,
            vec![[0xcd; 48]],
            "Gloas commitments come from the bid"
        );

        let empty = p2p_wire::testkit::fulu_block::<consensus_types::Minimal>(13);
        let known = known_of::<consensus_types::Minimal>(&block_envelope(13, empty.as_ssz_bytes()))
            .expect("a Fulu block with no blobs is still known");
        assert!(
            known.commitments.is_empty(),
            "a Fulu block with no commitments schedules no column"
        );
        assert!(
            known_of::<consensus_types::Minimal>(&block_envelope(12, vec![0; 8])).is_none(),
            "bytes that are not a block are refused"
        );
    }

    fn matching_envelope(
        block: &consensus_types::gloas::SignedBeaconBlock<consensus_types::Minimal>,
    ) -> Envelope {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        let mut signed = p2p_wire::testkit::gloas_envelope::<consensus_types::Minimal>(
            block.message.slot,
            vec![],
        );
        signed.message.beacon_block_root = block.message.tree_hash_root();
        signed.message.parent_beacon_block_root = block.message.parent_root;
        signed.message.builder_index = bid.builder_index;
        signed.message.payload.slot_number = block.message.slot;
        signed.message.payload.prev_randao = bid.prev_randao;
        signed.message.payload.gas_limit = bid.gas_limit;
        signed.message.payload.block_hash = bid.block_hash;
        signed.message.payload.parent_hash = bid.parent_block_hash;
        signed.message.execution_requests = block.message.body.parent_execution_requests.clone();
        Envelope {
            slot: block.message.slot,
            ssz: signed.as_ssz_bytes(),
            ..Default::default()
        }
    }

    /// A matching Gloas envelope is kept. A wrong root, slot, or bid field is refused.
    #[test]
    fn envelope_matches_the_gloas_block_and_bid() {
        let mut block = p2p_wire::testkit::gloas_block::<consensus_types::Minimal>(32);
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .execution_requests_root = block
            .message
            .body
            .parent_execution_requests
            .tree_hash_root();
        let blocks = [block_envelope(32, block.as_ssz_bytes())];
        let good = matching_envelope(&block);
        assert!(
            envelope_matches::<consensus_types::Minimal>(&good, &blocks),
            "an envelope that matches the block and bid is kept"
        );
        let mut bad_root = matching_envelope(&block);
        let mut signed = consensus_types::gloas::SignedExecutionPayloadEnvelope::<
            consensus_types::Minimal,
        >::from_ssz_bytes(&bad_root.ssz)
        .unwrap();
        signed.message.beacon_block_root = consensus_types::primitives::Root::repeat_byte(0xee);
        bad_root.ssz = signed.as_ssz_bytes();
        assert!(
            !envelope_matches::<consensus_types::Minimal>(&bad_root, &blocks),
            "an envelope with another block root is refused"
        );
        let mut bad_hash = matching_envelope(&block);
        let mut signed = consensus_types::gloas::SignedExecutionPayloadEnvelope::<
            consensus_types::Minimal,
        >::from_ssz_bytes(&bad_hash.ssz)
        .unwrap();
        signed.message.payload.block_hash = consensus_types::primitives::Root::repeat_byte(0xee);
        bad_hash.ssz = signed.as_ssz_bytes();
        assert!(
            !envelope_matches::<consensus_types::Minimal>(&bad_hash, &blocks),
            "an envelope whose block hash is not the bid is refused"
        );
        let fulu = p2p_wire::testkit::fulu_block::<consensus_types::Minimal>(12);
        let fulu_blocks = [block_envelope(12, fulu.as_ssz_bytes())];
        assert!(
            !envelope_matches::<consensus_types::Minimal>(&good, &fulu_blocks),
            "an envelope attached to a Fulu block is refused"
        );
    }
}

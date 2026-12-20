//! The finalized range: the blocks from the finalized checkpoint of cl-chain to the one of the peers.
//!
//! [`download`](mod@super::download) gives the batches in slot order, and each one goes to cl-chain
//! through `ImportBatch`, one request at a time. cl-chain verifies each block.
//!
//! # The start
//!
//! It is the finalized checkpoint of cl-chain and not its head, because the head can be on another
//! branch than the finalized chain of the peers. cl-chain counts the blocks that it has already as
//! imported.
//!
//! # The answers of cl-chain
//!
//! | Error | What follows |
//! |---|---|
//! | `INVALID`, `SSZ_DECODE`, with the block as the failed item | one report of the peer that gave the block, and the run ends |
//! | `RESOURCE_UNAVAILABLE`, `OVERLOADED`, `NOT_SYNCED`, `ENGINE_UNAVAILABLE`, `DEADLINE_EXCEEDED`, or a code of a later version | the blocks from that one on go again after a wait, and no peer is at fault |
//! | each other one | the run ends, because the same blocks get the same answer. No peer is at fault. The next run starts at the checkpoint again |
//!
//! The second row is the normal case for a block on the FULL payload of its parent: cl-chain gets that
//! payload itself and takes the block then (#1501). Each new reason is one warning in the log.
//!
//! # Empty answers
//!
//! Each slot can be empty, so an answer with no block is no fault, and nobody is reported for it. But it
//! proves nothing: a peer can leave its blocks out. At the end of the range no later block shows that.
//!
//! - A run over more than one epoch with no block at all is an error.
//! - The next run asks other peers than those that said that the last slots are empty, as long as another
//!   one can serve the range.
//!
//! # A run that stands still
//!
//! A run ends if cl-chain takes no block for [`STUCK_AFTER`]. This covers each way to wait for ever: no
//! peer has the next blocks, the peers that claim the target do not serve it, or cl-chain does not take a
//! block. The error has the last reason of cl-chain. The caller starts a new run, from the peers of that
//! time.

use super::batch::Batch;
use super::download::{download, report, Downloaded, TokioClock};
use super::p2p::P2p;
use super::peers::{PeerId, PeerView};
use super::validate::RangeFault;
use crate::import::ImportStream;
use consensus_types::primitives::{Epoch, Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode};
use ipc::ContractError;
use pb::import_failed_item::Item;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout, Instant};
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};

/// How long a run waits for the next block that cl-chain takes \[est\].
pub const STUCK_AFTER: Duration = Duration::from_secs(300);

/// The SSZ bytes of the blocks in one `ImportBatch` request, at most \[est\], apart from a single block
/// that is larger. They are copied for the request, so this is small next to the budget of the range.
pub const IMPORT_BYTES: usize = 16 << 20;

/// The first wait before cl-chain gets a block again \[est\]. It doubles up to [`MAX_IMPORT_WAIT`].
pub(super) const IMPORT_WAIT: Duration = Duration::from_millis(200);

pub(super) const MAX_IMPORT_WAIT: Duration = Duration::from_secs(5);

/// The time for the hello of cl-chain, and for one `ListPeers`.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// One run (see the module docs). `T` is the transport to both services.
pub(crate) struct FinalizedRange<'a, T> {
    pub(crate) chain: T,
    pub(crate) p2p: &'a P2p<T>,
    /// The slot of the finalized checkpoint of cl-chain, or of its anchor, and the root of the block.
    pub(crate) start: (Slot, Root),
    /// The last slot of the range.
    pub(crate) target: Slot,
    /// Between two `ListPeers`.
    pub(crate) poll: Duration,
    /// Gets the slot of the last block that cl-chain has of the range.
    pub(crate) imported: &'a (dyn Fn(Slot) + Sync),
    /// Gets how many peers cl-p2p has, at each poll.
    pub(crate) connected: &'a (dyn Fn(usize) + Sync),
}

/// What the batches of a run had.
#[derive(Default)]
struct Seen {
    /// cl-chain has a block of one of them.
    any: bool,
    /// The peers that gave no block for the last slots.
    tail: BTreeSet<PeerId>,
}

/// Since when cl-chain takes no block, and why.
pub(super) struct Stand {
    since: Instant,
    /// Its last reason since then.
    pub(super) why: Option<String>,
    /// The last reason that is in the log ([`kind`]).
    told: String,
}

impl Stand {
    pub(super) fn new() -> Self {
        Self {
            since: Instant::now(),
            why: None,
            told: String::new(),
        }
    }

    /// cl-chain took a block.
    fn moves(&mut self) {
        (self.since, self.why) = (Instant::now(), None);
    }

    /// cl-chain does not take the block at `slot` yet.
    pub(super) fn waits(&mut self, slot: Slot, why: &ContractError) {
        let kind = kind(why);
        if self.told != kind {
            tracing::warn!(slot, %why, "range sync: cl-chain does not take a block yet");
            self.told = kind;
        }
        self.why = Some(why.to_string());
    }
}

impl<T> FinalizedRange<'_, T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Runs until cl-chain has each block up to the target. `view` has the peers of now. The error says
    /// why the run ended before that.
    ///
    /// `empty_tail` has the peers that said that the last slots are empty, in this run and in those before
    /// it. It is empty after a run whose last slot had a block, and after one that ended early.
    pub(crate) async fn run<E: EthSpec>(
        &self,
        view: PeerView,
        empty_tail: &mut BTreeSet<PeerId>,
    ) -> Result<(), String> {
        let mut out = std::mem::take(empty_tail);
        let epoch = self.target.div_ceil(E::slots_per_epoch());
        let Some(first) = Batch::after(self.start.0, self.target, E::slots_per_epoch()) else {
            return Ok(());
        };
        if !view.has_other(&out, &first, epoch) {
            out.clear();
        }
        let seen = self.give::<E>(view, &out, &first, epoch).await?;
        if !seen.tail.is_empty() {
            *empty_tail = out;
            empty_tail.extend(seen.tail);
        }
        let slots = self.target - self.start.0;
        if !seen.any && slots > E::slots_per_epoch() {
            return Err(format!("the peers gave no block for {slots} slots"));
        }
        Ok(())
    }

    /// [`Self::run`] without the peers in `out`, if another one can serve `first` of the range to `epoch`.
    async fn give<E: EthSpec>(
        &self,
        view: PeerView,
        out: &BTreeSet<PeerId>,
        first: &Batch,
        epoch: Epoch,
    ) -> Result<Seen, String> {
        let open = ImportStream::open(self.chain.clone(), self.p2p.link());
        let mut imports = timeout(CALL_TIMEOUT, open)
            .await
            .map_err(|_| format!("cl-chain: no hello in {CALL_TIMEOUT:?}"))?
            .map_err(of_chain)?;

        let (views, view_stream) = mpsc::channel(1);
        let usable = |view: PeerView| view.without(out, first, epoch);
        let _ = views.try_send(usable(view));
        let (_target, target) = watch::channel(self.target);
        let (batches, mut downloaded) = mpsc::channel(1);
        let (stand, stands) = watch::channel(Stand::new());
        let download = async move {
            let views = ReceiverStream::new(view_stream);
            let (slot, root) = self.start;
            let clock = TokioClock;
            let end = download::<E, _, _>(self.p2p, &clock, slot, root, target, views, &batches);
            // `batches` goes with this block, so the import ends after the last one.
            end.await.map(drop).map_err(|e| e.to_string())
        };
        let import = async {
            let mut seen = Seen::default();
            while let Some(got) = downloaded.recv().await {
                let last = got.blocks.last().map(|block| block.slot);
                let end = got.batch.last_slot();
                let peer = got.batch.serving_peer().cloned();
                self.import(&mut imports, got, &stand).await?;
                if last.is_some() {
                    seen.any = true;
                    seen.tail.clear();
                }
                if last != Some(end) {
                    seen.tail.extend(peer);
                }
            }
            Ok(seen)
        };
        tokio::select! {
            end = async { tokio::try_join!(download, import) } => end.map(|((), seen)| seen),
            never = self.follow_peers(&views, &usable) => match never {},
            why = stuck(stands) => Err(why),
        }
    }

    /// Gives the download the `usable` peers of each poll. It does not end.
    async fn follow_peers(
        &self,
        views: &mpsc::Sender<PeerView>,
        usable: &(impl Fn(PeerView) -> PeerView + Sync),
    ) -> Infallible {
        loop {
            sleep(self.poll).await;
            match peers(self.p2p).await {
                // The view before can still be there. The next poll has a newer one.
                Ok(view) => {
                    (self.connected)(view.count());
                    drop(views.try_send(usable(view)));
                }
                Err(why) => tracing::warn!(%why, "range sync: no list of peers"),
            }
        }
    }

    /// Returns when cl-chain has each block of `downloaded`.
    async fn import(
        &self,
        imports: &mut ImportStream,
        downloaded: Downloaded,
        stand: &watch::Sender<Stand>,
    ) -> Result<(), String> {
        let Downloaded { batch, blocks } = downloaded;
        let mut next = 0;
        let mut wait = IMPORT_WAIT;
        while next < blocks.len() {
            let part = part(&blocks[next..]);
            let request = pb::ImportBatchRequestBody {
                blocks: part.to_vec(),
                ..Default::default()
            };
            let answer = imports.send(request).await.map_err(of_chain)?;
            let taken = Taken::of(&answer, part.len()).map_err(of_chain)?;
            if taken.blocks > 0 {
                next += taken.blocks;
                wait = IMPORT_WAIT;
                stand.send_modify(Stand::moves);
                (self.imported)(blocks[next - 1].slot);
            }
            let Some(why) = taken.error else { continue };
            let slot = blocks[next].slot;
            if !is_transient(&why) {
                if taken.is_fault {
                    self.blame(&batch, slot, &why).await?;
                }
                return Err(format!("cl-chain refused the block at slot {slot}: {why}"));
            }
            stand.send_modify(|stand| stand.waits(slot, &why));
            sleep(wait).await;
            wait = (wait * 2).min(MAX_IMPORT_WAIT);
        }
        Ok(())
    }

    /// Reports the peer of `batch` for its block at `slot`, which broke a rule of the spec.
    async fn blame(&self, batch: &Batch, slot: Slot, why: &ContractError) -> Result<(), String> {
        let Some(peer) = batch.serving_peer() else {
            return Ok(());
        };
        tracing::warn!(%peer, slot, %why, "range sync: cl-chain refused a block");
        let report = report(self.p2p, peer, RangeFault::InvalidBlock).await;
        report.map_err(|e| e.to_string())
    }
}

/// The peers of cl-p2p now.
pub(crate) async fn peers<T>(p2p: &P2p<T>) -> Result<PeerView, String>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    timeout(CALL_TIMEOUT, p2p.list_peers())
        .await
        .map_err(|_| format!("cl-p2p: no answer in {CALL_TIMEOUT:?}"))?
        .map_err(|why| format!("cl-p2p: {why}"))
}

/// Ends when cl-chain took no block for [`STUCK_AFTER`], and says so with its last reason.
async fn stuck(mut stands: watch::Receiver<Stand>) -> String {
    loop {
        let by = stands.borrow_and_update().since + STUCK_AFTER;
        tokio::select! {
            () = tokio::time::sleep_until(by) => break,
            Ok(()) = stands.changed() => {}
        }
    }
    let why = stands.borrow().why.clone();
    let why = why.unwrap_or_else(|| "it gave no reason".into());
    format!("cl-chain took no block for {STUCK_AFTER:?}: {why}")
}

/// cl-chain can take the same blocks later.
pub(super) fn is_transient(why: &ContractError) -> bool {
    use ErrorCode::{
        DeadlineExceeded, EngineUnavailable, NotSynced, Overloaded, ResourceUnavailable,
    };
    why.is_ignore()
        || matches!(
            why.code(),
            DeadlineExceeded | EngineUnavailable | NotSynced | Overloaded | ResourceUnavailable
        )
}

/// `why` without the roots in it: the same reason for the next block is no new one.
fn kind(why: &ContractError) -> String {
    let words = why.detail().split_whitespace();
    let words: Vec<_> = words.filter(|word| !word.starts_with("0x")).collect();
    format!("{} {}", why.raw_code(), words.join(" "))
}

pub(super) fn of_chain(why: ContractError) -> String {
    format!("cl-chain: {why}")
}

/// The first of `blocks` that go in one request: at least one, then up to [`IMPORT_BYTES`].
pub(super) fn part(blocks: &[Envelope]) -> &[Envelope] {
    let mut bytes = 0;
    let fit = blocks.iter().take_while(|block| {
        bytes += block.ssz.len();
        bytes <= IMPORT_BYTES
    });
    let fit = fit.count().max(1);
    &blocks[..fit.min(blocks.len())]
}

/// What one answer says about the blocks of its request.
pub(super) struct Taken {
    /// How many of them cl-chain has, from the first on.
    pub(super) blocks: usize,
    /// Why it does not have the next one.
    pub(super) error: Option<ContractError>,
    /// The error is a proof against the next one. An error about the whole request is none.
    pub(super) is_fault: bool,
}

impl Taken {
    pub(super) fn of(
        answer: &pb::ImportBatchResponseBody,
        sent: usize,
    ) -> Result<Self, ContractError> {
        let blocks = usize::try_from(answer.imported).unwrap_or(usize::MAX);
        let violation = |why: String| Err(ContractError::violation(why));
        match &answer.error {
            None if blocks == sent => Ok(Self {
                blocks,
                error: None,
                is_fault: false,
            }),
            Some(why) if blocks < sent => {
                if why.code == ErrorCode::Unspecified as i32 {
                    return violation("an import error with code 0".into());
                }
                let item = answer
                    .failed_item
                    .as_ref()
                    .and_then(|item| item.item.as_ref());
                let is_next = matches!(item, Some(Item::Block(i)) if *i as usize == blocks);
                let error = ContractError::from(why.clone());
                let proof = matches!(error.code(), ErrorCode::Invalid | ErrorCode::SszDecode);
                Ok(Self {
                    blocks,
                    error: Some(error),
                    is_fault: is_next && proof,
                })
            }
            error => violation(format!(
                "{blocks} of {sent} blocks are imported, and the error is {error:?}"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethswarm_proto::common;

    fn blocks(sizes: &[usize]) -> Vec<Envelope> {
        let block = |bytes: &usize| Envelope {
            ssz: vec![0; *bytes],
            ..Default::default()
        };
        sizes.iter().map(block).collect()
    }

    #[test]
    fn a_request_has_one_block_at_least_and_no_more_than_the_byte_limit() {
        let half = IMPORT_BYTES / 2;
        for (sizes, want) in [
            (&[1, 1, 1][..], 3),
            (&[half, half, 1], 2),
            (&[half, half + 1], 1),
            (&[IMPORT_BYTES + 1, 1], 1),
            (&[], 0),
        ] {
            assert_eq!(part(&blocks(sizes)).len(), want, "{sizes:?}");
        }
    }

    /// An answer that contradicts itself is no answer.
    #[test]
    fn an_answer_counts_the_blocks_before_the_error() {
        let answer = |imported, code: Option<ErrorCode>| pb::ImportBatchResponseBody {
            imported,
            error: code.map(|code| common::Error {
                code: code as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let taken = |answer| Taken::of(&answer, 3).map(|t| (t.blocks, t.error.map(|e| e.code())));
        assert_eq!(taken(answer(3, None)), Ok((3, None)));
        let later = Some(ErrorCode::Overloaded);
        assert_eq!(taken(answer(1, later)), Ok((1, later)));
        for bad in [
            answer(2, None),
            answer(4, None),
            answer(3, later),
            answer(u64::MAX, later),
            answer(0, Some(ErrorCode::Unspecified)),
        ] {
            let why = taken(bad.clone()).expect_err("a violation");
            assert_eq!(why.code(), ErrorCode::ContractViolation, "{bad:?}");
        }
    }

    /// The peer of a block is at fault only if cl-chain names that block.
    #[test]
    fn a_fault_names_the_block_after_the_imported_ones() {
        use ErrorCode::{Invalid, NotFound, SszDecode};
        for (code, item, want) in [
            (Invalid, Some(Item::Block(1)), true),
            (SszDecode, Some(Item::Block(1)), true),
            (NotFound, Some(Item::Block(1)), false),
            (Invalid, Some(Item::Block(0)), false),
            (Invalid, Some(Item::PayloadEnvelope(1)), false),
            (Invalid, None, false),
        ] {
            let answer = pb::ImportBatchResponseBody {
                imported: 1,
                error: Some(common::Error {
                    code: code as i32,
                    ..Default::default()
                }),
                failed_item: Some(pb::ImportFailedItem { item }),
                ..Default::default()
            };
            let taken = Taken::of(&answer, 3).unwrap();
            assert_eq!(taken.is_fault, want, "{code:?} {:?}", answer.failed_item);
        }
    }

    /// The roots in a reason change with each block.
    #[test]
    fn a_reason_is_new_if_its_code_or_its_words_are() {
        let kind = |code, why: &str| kind(&ContractError::new(code, why));
        let first = kind(
            ErrorCode::ResourceUnavailable,
            "the payload of 0x11 is not here",
        );
        for (code, why, same) in [
            (
                ErrorCode::ResourceUnavailable,
                "the payload of 0x22 is not here",
                true,
            ),
            (ErrorCode::ResourceUnavailable, "the core halted", false),
            (
                ErrorCode::Overloaded,
                "the payload of 0x11 is not here",
                false,
            ),
        ] {
            assert_eq!(kind(code, why) == first, same, "{code:?} {why}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_is_stuck_a_time_after_the_last_block() {
        let (stand, stands) = watch::channel(Stand::new());
        let start = Instant::now();
        let later = STUCK_AFTER - Duration::from_secs(1);
        let block = async {
            sleep(later).await;
            stand.send_modify(Stand::moves);
            let why = ContractError::new(ErrorCode::Overloaded, "scripted");
            stand.send_modify(|stand| stand.waits(1, &why));
            std::future::pending::<()>().await;
        };
        let why = tokio::select! {
            why = stuck(stands) => why,
            () = block => unreachable!(),
        };
        assert_eq!(start.elapsed(), later + STUCK_AFTER);
        assert!(why.ends_with("ERROR_CODE_OVERLOADED: scripted"), "{why}");
    }
}

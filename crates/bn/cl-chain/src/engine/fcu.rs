//! The arguments of `engine_forkchoiceUpdatedV4` (execution-apis `amsterdam.md`), from a fork
//! choice view. The rules are consensus-specs v1.7.0-beta.4:
//!
//! - **Head** (`gloas/validator.md` L347-358): the head block's bid `block_hash` when the head
//!   node's payload is FULL; otherwise (EMPTY or PENDING) the bid's `parent_block_hash`.
//! - **Finalized** (`gloas/fork-choice.md` L120, L125-126): the finalized block's bid
//!   `parent_block_hash`, whatever the status of its own payload.
//! - **Safe** (`gloas/fork-choice.md` L121, `gloas/fast-confirmation.md` L38-41): the safe
//!   block's bid `parent_block_hash`. The safe block is the confirmed block of the fast
//!   confirmation rule. Until the rule is rebuilt after a start, and while that block is not
//!   on the chain of the head, it is the justified checkpoint's block ([`ForkchoiceView::confirmed_root`]).
//! - **Unknown blocks.** A head, safe or finalized block the view has no bid for gives no
//!   arguments ([`MissingBid`]). The zero hash means that no payload is finalized yet
//!   (`bellatrix/fork-choice.md` L84-87). Only a known block gives it: the genesis block, whose
//!   bid is all zeros.
//! - **Fulu blocks** have no bid. The view gives a Fulu block's payload `block_hash` as both
//!   fields ([`Bid::fulu`]), so the same rules give the payload hash a Fulu node sends: for the
//!   head (a Fulu head is FULL), and for the finalized and safe blocks
//!   (`bellatrix/fast-confirmation.md` L26-28).
//! - **Custody** (`gloas/fork-choice.md` L131-134, L254-262): the columns of the advertised
//!   custody group count as the SSZ `CustodyColumnBits` (`Custody::forkchoice_custody_bits`).
//!   They are always sent, never `null`.
//! - **Payload attributes**: none. v1 builds no blocks, so the request has no
//!   `payload_attributes`, and cl-engine sends `null` with `engine_forkchoiceUpdatedV4`. V4 is
//!   correct for a Fulu head too: `amsterdam.md` checks the fork only of the attributes, and
//!   cl-engine needs an EL that has V4.

use super::client::{CallOrder, FcuOutcome};
pub use crate::persist::durable::PayloadStatus;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::primitives::{ColumnIndex, Hash32, Root};
use ethswarm_proto::engine as pb;

/// Bytes of `CustodyColumnBits` (`Bitvector[NUMBER_OF_COLUMNS]`): the 16 bytes of
/// `custodyColumns`.
pub const CUSTODY_COLUMN_BYTES: usize = NUMBER_OF_COLUMNS as usize / 8;

/// What fork choice knows of a block's execution payload: two fields of its
/// `body.signed_execution_payload_bid.message`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bid {
    /// `bid.block_hash`: the payload the block commits to.
    pub block_hash: Hash32,
    /// `bid.parent_block_hash`: the payload it builds on.
    pub parent_block_hash: Hash32,
}

impl Bid {
    /// A Fulu block: its payload's `block_hash`, as both fields.
    #[must_use]
    pub const fn fulu(block_hash: Hash32) -> Self {
        Self {
            block_hash,
            parent_block_hash: block_hash,
        }
    }
}

/// The fork choice state the arguments come from: the chain core's store
/// ([`crate::core::ChainCore`]), or a view built by hand in tests.
pub trait ForkchoiceView {
    /// The head node: its block root and its payload status. A Fulu head is FULL.
    fn head(&self) -> (Root, PayloadStatus);
    /// The bid of the block at `root`, or `None` for a block the view does not know.
    fn bid_of(&self, root: &Root) -> Option<Bid>;
    /// `store.finalized_checkpoint.root`.
    fn finalized_root(&self) -> Root;
    /// `store.justified_checkpoint.root`: the safe block while there is no confirmed one.
    fn justified_root(&self) -> Root;
    /// The confirmed block of the fast confirmation rule, if it is on the chain of [`Self::head`], as
    /// the EL refuses a safe block that is not ([`fork_choice::fcr::FastConfirmation::safe_root`]).
    /// `None` also until the rule is rebuilt after a start.
    fn confirmed_root(&self) -> Option<Root>;
}

/// One `forkchoiceUpdatedV4` call's arguments, without its `seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkchoiceArgs {
    /// `forkchoiceState.headBlockHash`.
    pub head_block_hash: Hash32,
    /// `forkchoiceState.safeBlockHash`.
    pub safe_block_hash: Hash32,
    /// `forkchoiceState.finalizedBlockHash`.
    pub finalized_block_hash: Hash32,
    /// `custodyColumns`: the SSZ `CustodyColumnBits`.
    pub custody_columns: [u8; CUSTODY_COLUMN_BYTES],
}

/// Where the chain core sends forkchoiceUpdated arguments: [`FcuSender`] over engine.v1.
///
/// [`FcuSender`]: super::client::FcuSender
pub trait ForkchoiceSink: Send {
    /// Sends `args`, without a wait for the EL.
    fn send(&self, args: ForkchoiceArgs);
    /// An answered call, each once: the `INVALID` and `INVALID_BLOCK_HASH` answers not taken yet
    /// first, the oldest before the others (no answer replaces one), else the latest answer if it
    /// was not taken yet.
    fn take_outcome(&self) -> Option<FcuOutcome>;
    /// Stops for good: arguments not sent yet are dropped, and a lost call is not tried again.
    /// No call is cleared after the halt ([`client`](super::client), "The gate"). At most one
    /// call, cleared before the halt, can still reach the EL after it, and be answered. The
    /// chain core does not act on that answer once it has halted.
    fn halt(&self);
}

impl ForkchoiceArgs {
    /// The engine.v1 request for these arguments at `order`. It has no `payload_attributes`
    /// (cl-engine sends `null` and picks `engine_forkchoiceUpdatedV4`) and no raised wait.
    #[must_use]
    pub fn request(&self, order: CallOrder) -> pb::ForkchoiceUpdatedRequest {
        pb::ForkchoiceUpdatedRequest {
            session: order.session,
            seq: order.seq,
            head_block_hash: self.head_block_hash.to_vec(),
            safe_block_hash: self.safe_block_hash.to_vec(),
            finalized_block_hash: self.finalized_block_hash.to_vec(),
            payload_attributes: None,
            timeout_ms: 0,
            custody_columns: self.custody_columns.to_vec(),
        }
    }
}

/// Why a view gives no [`forkchoice_args`]: it has no bid for one of its blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MissingBid {
    /// The head block.
    #[error("no bid for the head block {0}")]
    Head(Root),
    /// The safe block.
    #[error("no bid for the safe block {0}")]
    Safe(Root),
    /// The finalized block.
    #[error("no bid for the finalized block {0}")]
    Finalized(Root),
}

/// The arguments for `view`'s head, with `custody_columns` as the custody set (see the module
/// docs).
///
/// Only for a call without payload attributes. The head follows the status of the head node's
/// payload, which is the rule to tell the EL of a head. A call that starts a payload build takes
/// its head from `should_build_on_full` (`gloas/validator.md`, `prepare_execution_payload`), which
/// can differ. So a block builder must not use these arguments as they are.
///
/// # Errors
///
/// [`MissingBid`] when the view has no bid for the head, safe or finalized block.
pub fn forkchoice_args(
    view: &impl ForkchoiceView,
    custody_columns: [u8; CUSTODY_COLUMN_BYTES],
) -> Result<ForkchoiceArgs, MissingBid> {
    let (head, status) = view.head();
    let bid = view.bid_of(&head).ok_or(MissingBid::Head(head))?;
    let head_block_hash = match status {
        PayloadStatus::Full => bid.block_hash,
        PayloadStatus::Empty | PayloadStatus::Pending => bid.parent_block_hash,
    };
    let parent_hash = |root: Root, missing: fn(Root) -> MissingBid| {
        view.bid_of(&root)
            .map(|bid| bid.parent_block_hash)
            .ok_or(missing(root))
    };
    let safe = view
        .confirmed_root()
        .unwrap_or_else(|| view.justified_root());
    Ok(ForkchoiceArgs {
        head_block_hash,
        safe_block_hash: parent_hash(safe, MissingBid::Safe)?,
        finalized_block_hash: parent_hash(view.finalized_root(), MissingBid::Finalized)?,
        custody_columns,
    })
}

/// `get_custody_column_bits` (`gloas/fork-choice.md` L254-262) of the custody `columns`, as the
/// SSZ `Bitvector[128]`: column `i` is bit `i % 8` of byte `i / 8`, least significant bit first. An
/// index at or past `NUMBER_OF_COLUMNS` is not a column and sets nothing.
#[must_use]
pub fn custody_column_bits(columns: &[ColumnIndex]) -> [u8; CUSTODY_COLUMN_BYTES] {
    let mut bits = [0; CUSTODY_COLUMN_BYTES];
    for &column in columns {
        if column < NUMBER_OF_COLUMNS {
            // Below 128, so both fit.
            bits[(column / 8) as usize] |= 1 << (column % 8);
        }
    }
    bits
}

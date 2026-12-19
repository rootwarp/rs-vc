//! The anchor of the chain while its payload is not verified.
//!
//! `get_forkchoice_store` starts with no verified payload, so `on_block` refuses each block on the
//! FULL payload of the anchor until an envelope of the anchor passed its checks, the data
//! availability and the EL. The core holds such blocks here, after their proposer signature, and
//! imports them once that payload is verified. The caller of a held block gets its answer at once:
//! the envelope can need a fetch, which has no time limit. A block on the EMPTY node of the anchor
//! never comes here.
//!
//! A held block keeps its place until its import has a verdict. An import without one, for example
//! because cl-verify was slow, is tried again at the next slot, at most [`MAX_IMPORT_TRIES`] times. The
//! blocks go when the anchor has no use for them any more: finality is past it, or the EL calls its
//! payload INVALID. A refused envelope, or data that does not come, drops no block. When the core stops,
//! the imports that wait for their turn end before they ask cl-verify.
//!
//! # Alerts
//!
//! An alert says that the chain of the operator does not move, once for each cause. The envelope of the
//! provider was refused, or the EL calls the payload INVALID. Or for [`MISSING_ALERT_SLOTS`]:
//!
//! - the data did not come while a block or an envelope waits for it;
//! - the data is there and a block waits, but the core has no envelope. No peer had one, or the core could
//!   not import it: the free space is below the floor, or cl-verify gives no verdict.
//!
//! With nothing that waits, the payload can be withheld, and the chain goes on over the EMPTY node. What
//! comes and is missing again later is an alert of its own, after the same time. A bad envelope from a
//! peer is only a warning, as the fetch asks another peer. An EL without a verdict is neither. A genesis
//! anchor has no envelope, and never an alert.
//!
//! # Memory
//!
//! At most [`MAX_HELD_ANCHOR_BLOCKS`] blocks with [`MAX_HELD_ANCHOR_BYTES`] of SSZ, 20 MiB. The decoded
//! form takes at most [`BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`] (2) times that, so 40 MiB. An
//! import shares the block with its place here. The module docs of [`crate::node`] have the sum with the
//! other caps of node mode.
//!
//! [`BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`]:
//!     consensus_types::caps::BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE

use super::actor::{proposal, Outcome, Served, MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT};
use super::advance::Source;
use super::park::MAX_IMPORT_TRIES;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::primitives::{Root, Slot};
use prometheus_client::metrics::counter::Counter;
use ssz::Encode;
use state_transition::Preset;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::oneshot::{self, error::TryRecvError};

/// The most blocks on the FULL payload of the anchor that wait for its envelope \[est\]. An honest
/// chain has one, and each fork at the anchor one more. A block past it is IGNORE, and its caller can
/// send it again. They can wait for long, so this is a quarter of
/// [`MAX_HELD_BLOCKS`](super::MAX_HELD_BLOCKS).
pub const MAX_HELD_ANCHOR_BLOCKS: usize = 16;

/// The most SSZ bytes of those blocks \[est\]: two of the largest size that the network carries.
pub const MAX_HELD_ANCHOR_BYTES: usize = 2 * MAX_PAYLOAD_SIZE;

/// The slots without the data or the envelope of the anchor, while something waits for it, before the
/// alert \[est\]. A round of the column fetch takes 45 s at most, and the waits between the first ones
/// are 1, 2 and 4 s. So these are four rounds with slots of 12 s: the first one can end before cl-p2p
/// has a peer.
pub const MISSING_ALERT_SLOTS: u64 = 16;

/// What the anchor can miss ([`Anchor::note_missing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Missing {
    Data,
    Envelope,
}

impl Missing {
    /// The cause of its alert, and why for the log. The core can have seen an envelope that it could not
    /// import, so the text does not say that no peer has one.
    fn alert(self) -> (&'static str, &'static str) {
        match self {
            Self::Data => ("data", "its data is missing"),
            Self::Envelope => ("envelope", "the core could not import an envelope of it"),
        }
    }
}

/// A block that waits for the payload of the anchor, or for the end of its import.
struct Held<E: Preset> {
    root: Root,
    block: Arc<SignedBeaconBlock<E>>,
    source: Source,
    /// The answer of the import that is out.
    import: Option<oneshot::Receiver<Served>>,
    /// The imports that ended without a verdict.
    tries: u8,
    /// No import before this slot.
    not_before: Slot,
}

impl<E: Preset> Held<E> {
    /// Reads the answer of the import, if it is there, at the slot `now`. `false` if the block needs no
    /// place any more.
    fn is_open(&mut self, now: Slot) -> bool {
        let root = self.root;
        let outcome = match self.import.as_mut().map(oneshot::Receiver::try_recv) {
            None | Some(Err(TryRecvError::Empty)) => return true,
            Some(Err(TryRecvError::Closed)) => None,
            Some(Ok(served)) => Some(served.outcome),
        };
        match outcome {
            Some(Outcome::Committed { .. } | Outcome::AlreadyImported { .. }) => {
                tracing::info!(%root, "a block that waited for the anchor is imported");
                return false;
            }
            Some(Outcome::Invalid(error)) => {
                tracing::warn!(%root, %error, "a block that waited for the anchor is invalid");
                return false;
            }
            no_verdict => {
                self.import = None;
                self.tries += 1;
                self.not_before = now.saturating_add(1);
                tracing::info!(%root, outcome = ?no_verdict, "a block on the anchor has no verdict");
            }
        }
        if self.tries >= MAX_IMPORT_TRIES {
            tracing::warn!(%root, "a block that waited for the anchor goes: it got no verdict");
        }
        self.tries < MAX_IMPORT_TRIES
    }
}

/// A held block to import now, and where its answer goes.
pub(super) struct Released<E: Preset> {
    pub(super) block: Arc<SignedBeaconBlock<E>>,
    pub(super) source: Source,
    pub(super) reply: oneshot::Sender<Served>,
}

/// The anchor of one core, the blocks that wait for its payload, and its alerts.
pub(super) struct Anchor<E: Preset> {
    root: Root,
    held: Vec<Held<E>>,
    /// [`MAX_HELD_ANCHOR_BYTES`]. A test lowers it.
    max_bytes: usize,
    /// The first slot since which something waits and this is missing.
    missing_since: HashMap<Missing, Slot>,
    /// The log has the line of [`Self::verified`].
    logged: bool,
    /// The causes that had their alert.
    alerted: HashSet<&'static str>,
    alerts: Counter,
}

impl<E: Preset> Anchor<E> {
    /// The anchor block `root`.
    pub(super) fn new(root: Root) -> Self {
        Self {
            root,
            held: Vec::new(),
            max_bytes: MAX_HELD_ANCHOR_BYTES,
            missing_since: HashMap::new(),
            logged: false,
            alerted: HashSet::new(),
            alerts: Counter::default(),
        }
    }

    pub(super) fn root(&self) -> Root {
        self.root
    }

    /// Counts the alerts in `alerts`, those before this call too.
    pub(super) fn set_metric(&mut self, alerts: Counter) {
        alerts.inc_by(self.alerts());
        self.alerts = alerts;
    }

    /// `true` if `block`, of root `root`, can wait: it does not wait already, and its proposer and
    /// the queue have a place.
    pub(super) fn has_place(&self, root: Root, block: &SignedBeaconBlock<E>) -> bool {
        let same = |held: &&Held<E>| proposal(&held.block) == proposal(block);
        let held_bytes = self.held.iter().map(|held| held.block.ssz_bytes_len());
        self.held.len() < MAX_HELD_ANCHOR_BLOCKS
            && self.held.iter().all(|held| held.root != root)
            && self.held.iter().filter(same).count() < MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT
            && held_bytes.sum::<usize>() + block.ssz_bytes_len() <= self.max_bytes
    }

    /// Holds `block`, of root `root`, which [`Self::has_place`] took.
    pub(super) fn hold(&mut self, root: Root, block: Arc<SignedBeaconBlock<E>>, source: Source) {
        tracing::info!(
            %root,
            slot = block.message.slot,
            anchor = %self.root,
            "a block waits for the payload of the anchor"
        );
        self.held.push(Held {
            root,
            block,
            source,
            import: None,
            tries: 0,
            not_before: 0,
        });
    }

    /// How many blocks have a place.
    pub(super) fn held(&self) -> usize {
        self.held.len()
    }

    /// Takes the answers of the imports that ended, at the slot `now`. A block with a verdict goes.
    pub(super) fn take_answers(&mut self, now: Slot) {
        self.held.retain_mut(|held| held.is_open(now));
    }

    /// The payload of the anchor is verified: one log line.
    pub(super) fn verified(&mut self) {
        if !std::mem::replace(&mut self.logged, true) {
            let blocks = self.held.len();
            tracing::info!(anchor = %self.root, blocks, "the payload of the anchor is verified");
        }
    }

    /// The blocks to import at the slot `now`, in arrival order. Each keeps its place until its import
    /// has a verdict.
    pub(super) fn release(&mut self, now: Slot) -> Vec<Released<E>> {
        let due = |held: &&mut Held<E>| held.import.is_none() && held.not_before <= now;
        self.held
            .iter_mut()
            .filter(due)
            .map(|held| {
                let (reply, answer) = oneshot::channel();
                held.import = Some(answer);
                Released {
                    block: Arc::clone(&held.block),
                    source: held.source.clone(),
                    reply,
                }
            })
            .collect()
    }

    /// The core stops: nobody waits for an import that is out. Each block keeps its place.
    pub(super) fn drop_imports(&mut self) {
        for held in &mut self.held {
            held.import = None;
        }
    }

    /// The anchor has no use for its payload any more: the blocks that waited for it go.
    pub(super) fn clear(&mut self) {
        if !self.held.is_empty() {
            let blocks = self.held.len();
            tracing::warn!(anchor = %self.root, blocks, "the blocks on the anchor payload go");
            self.held.clear();
        }
    }

    /// Notes at the slot `now` if something waits for `what`, which `is_missing`. An alert after
    /// [`MISSING_ALERT_SLOTS`], and once more if it comes and is missing again.
    pub(super) fn note_missing(&mut self, what: Missing, is_missing: bool, now: Slot) {
        let (cause, why) = what.alert();
        if !is_missing {
            self.missing_since.remove(&what);
            self.alerted.remove(cause);
            return;
        }
        let since = *self.missing_since.entry(what).or_insert(now);
        if now.saturating_sub(since) >= MISSING_ALERT_SLOTS {
            self.alert(cause, &format!("{why} since slot {since}"));
        }
    }

    /// Tells the operator `why` no block on the payload of the anchor is imported, once for each
    /// `cause`.
    pub(super) fn alert(&mut self, cause: &'static str, why: &str) {
        if self.alerted.insert(cause) {
            self.alerts.inc();
            tracing::error!(
                anchor = %self.root,
                cause,
                why,
                "the payload of the anchor is not verified: no block on it is imported"
            );
        }
    }

    /// How many alerts there were.
    pub(super) fn alerts(&self) -> u64 {
        self.alerts.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;

    /// The bytes count beside the number of blocks, until the import of a block has a verdict.
    #[test]
    fn the_held_blocks_have_a_byte_bound() {
        let [first, second] =
            [9, 10].map(|slot| Arc::new(p2p_wire::testkit::gloas_block::<Minimal>(slot)));
        let [a, b] = [1, 2].map(Root::repeat_byte);
        let mut anchor = Anchor::<Minimal>::new(Root::ZERO);
        anchor.max_bytes = first.ssz_bytes_len() + second.ssz_bytes_len() - 1;
        assert!(anchor.has_place(a, &first));
        anchor.hold(a, first, Source::Sync);
        assert!(!anchor.has_place(b, &second));

        let released = anchor.release(0);
        anchor.take_answers(0);
        assert!(!anchor.has_place(b, &second), "its import is out");
        for one in released {
            let outcome = Outcome::AlreadyImported { block_root: a };
            assert!(one.reply.send(Served { turn: 1, outcome }).is_ok());
        }
        anchor.take_answers(0);
        assert!(anchor.has_place(b, &second));
    }

    /// One alert for one loss, however long, and another one for a later loss. The data and the envelope
    /// do not count for each other.
    #[test]
    fn a_later_loss_is_an_alert_again() {
        let mut anchor = Anchor::<Minimal>::new(Root::ZERO);
        let mut lost_from = |first: Slot| {
            let alerts = [0, MISSING_ALERT_SLOTS - 1, MISSING_ALERT_SLOTS, 99].map(|slots| {
                anchor.note_missing(Missing::Data, true, first + slots);
                anchor.note_missing(Missing::Envelope, false, first + slots);
                anchor.alerts()
            });
            anchor.note_missing(Missing::Data, false, first + 100);
            alerts
        };
        assert_eq!(lost_from(0), [0, 0, 1, 1]);
        assert_eq!(lost_from(200), [1, 1, 2, 2]);
        anchor.note_missing(Missing::Envelope, true, 300);
        anchor.note_missing(Missing::Envelope, true, 300 + MISSING_ALERT_SLOTS);
        assert_eq!(anchor.alerts(), 3);
    }

    /// An import without a verdict is tried in later slots, and not for ever.
    #[test]
    fn a_block_without_a_verdict_leaves_after_its_last_try() {
        let block = Arc::new(p2p_wire::testkit::gloas_block::<Minimal>(9));
        let mut anchor = Anchor::<Minimal>::new(Root::ZERO);
        anchor.hold(Root::repeat_byte(1), block, Source::Sync);
        for slot in 0..Slot::from(MAX_IMPORT_TRIES) {
            assert_eq!(anchor.held(), 1, "slot {slot}");
            let released = anchor.release(slot);
            assert_eq!(released.len(), 1, "slot {slot}");
            drop(released);
            anchor.take_answers(slot);
            assert_eq!(anchor.release(slot).len(), 0, "once in slot {slot}");
        }
        assert_eq!(anchor.held(), 0);
    }
}

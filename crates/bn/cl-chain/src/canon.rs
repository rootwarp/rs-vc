//! The canonical chain as the column server reads it ([`CanonicalChain`]). The chain core publishes it
//! ([`crate::node`]).
//!
//! [`ChainView::status`] says whether a block is on the chain, off it, or unknown: a slot below the first
//! block of the view or above its head, or no view.

use consensus_types::primitives::Slot;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

/// A block root.
pub type Root = [u8; 32];

/// Blocks that a [`ChainView`] holds at most \[est\]: about 34 hours of mainnet slots without finality.
/// Past it the lowest blocks go first.
pub const MAX_CANON_BLOCKS: usize = 8192;

/// Whether a block is on the canonical chain, as a [`ChainView`] knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canonical {
    /// On the chain.
    Yes,
    /// Off it: an orphan.
    No,
    /// Not known: below the first block of the view, above its head, or no view.
    Unknown,
}

/// A canonical chain from its first block to its head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainView {
    floor: Slot,
    head: Slot,
    roots: HashMap<Root, Slot>,
    /// `None` if the source of the chain does not say it ([`Self::with_blobs`]).
    blobs: Option<BTreeMap<Slot, (Root, bool)>>,
}

impl ChainView {
    /// The chain of `blocks`, `(slot, root)` each, from the lowest slot to the highest: every
    /// other block in between is off it. `None` without a block.
    pub fn new(blocks: impl IntoIterator<Item = (Slot, Root)>) -> Option<Self> {
        let roots: HashMap<Root, Slot> = blocks
            .into_iter()
            .map(|(slot, root)| (root, slot))
            .collect();
        let floor = roots.values().copied().min()?;
        let head = roots.values().copied().max()?;
        Some(Self {
            floor,
            head,
            roots,
            blobs: None,
        })
    }

    /// The same chain, where `blobs` are all its blocks whose bid has blobs, and whether the payload of that
    /// bid is on the chain.
    #[must_use]
    pub fn with_blobs(mut self, blobs: impl IntoIterator<Item = (Slot, Root, bool)>) -> Self {
        let blobs = blobs.into_iter();
        self.blobs = Some(
            blobs
                .map(|(slot, root, full)| (slot, (root, full)))
                .collect(),
        );
        self
    }

    /// The blocks from slot `from` on whose columns the Status promises: each one of [`Self::with_blobs`],
    /// also without its payload. The head is one only with its payload, whose columns can still come. `None`
    /// if they are not known from there on.
    #[must_use]
    pub fn promised_from(
        &self,
        from: Slot,
    ) -> Option<impl DoubleEndedIterator<Item = (Slot, Root)> + '_> {
        let blobs = self.blobs.as_ref().filter(|_| from >= self.floor)?;
        let (head, promised) = (self.head, blobs.range(from..));
        let promised = promised.filter(move |(slot, (_, full))| *full || **slot < head);
        Some(promised.map(|(slot, (root, _))| (*slot, *root)))
    }

    /// The blocks of [`Self::with_blobs`] from slot `from` on that have their payload on the chain. `None`
    /// if they are not known from there on.
    #[must_use]
    pub fn blobs_from(
        &self,
        from: Slot,
    ) -> Option<impl DoubleEndedIterator<Item = (Slot, Root)> + '_> {
        let blobs = self.blobs.as_ref().filter(|_| from >= self.floor)?;
        let full = blobs.range(from..).filter(|(_, (_, full))| *full);
        Some(full.map(|(slot, (root, _))| (*slot, *root)))
    }

    /// The slot of its first block.
    #[must_use]
    pub fn floor(&self) -> Slot {
        self.floor
    }

    /// The slot of its head.
    #[must_use]
    pub fn head_slot(&self) -> Slot {
        self.head
    }

    /// Its blocks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether it has no block (never: [`Self::new`] needs one).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Whether the block `root` at `slot` is on the chain.
    #[must_use]
    pub fn status(&self, slot: Slot, root: &Root) -> Canonical {
        if self.roots.get(root) == Some(&slot) {
            Canonical::Yes
        } else if (self.floor..=self.head).contains(&slot) {
            Canonical::No
        } else {
            Canonical::Unknown
        }
    }
}

/// The [`ChainView`] that the follower of the chain publishes and the column server reads; `None` while the
/// chain is unknown, as it is from [`Self::default`] on.
#[derive(Debug, Default)]
pub struct CanonicalChain {
    view: Mutex<Published>,
}

/// What [`CanonicalChain`] holds.
#[derive(Debug, Default)]
struct Published {
    view: Option<Arc<ChainView>>,
    /// The first slot of the last view published, kept while the chain is unknown.
    known_from: Option<Slot>,
}

impl CanonicalChain {
    /// A chain that stays `view` unless [`Self::set`] changes it: for a store whose chain is
    /// known some other way.
    #[must_use]
    pub fn fixed(view: ChainView) -> Self {
        let chain = Self::default();
        chain.set(Some(view));
        chain
    }

    /// The view now; `None` while the chain is unknown.
    #[must_use]
    pub fn view(&self) -> Option<Arc<ChainView>> {
        self.lock().view.clone()
    }

    /// The first slot of the view now, or of the last one published while the chain is
    /// unknown; `None` before the first view. A block between the store's finalized slot and
    /// this slot has no known place, now or once the chain is known again.
    #[must_use]
    pub fn known_from(&self) -> Option<Slot> {
        self.lock().known_from
    }

    /// Publishes `view`; `None` makes the chain unknown.
    pub fn set(&self, view: Option<ChainView>) {
        let mut published = self.lock();
        if let Some(view) = &view {
            published.known_from = Some(view.floor());
        }
        published.view = view.map(Arc::new);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Published> {
        self.view.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_view_knows_its_blocks_and_nothing_past_its_ends() {
        assert_eq!(ChainView::new(std::iter::empty()), None);
        let view = ChainView::new([(12, [12; 32]), (10, [10; 32])]).unwrap();
        assert_eq!((view.floor(), view.head_slot(), view.len()), (10, 12, 2));
        assert!(!view.is_empty());
        assert_eq!(view.status(10, &[10; 32]), Canonical::Yes);
        // Another block between the ends is off the chain, and so is a known root at
        // another slot.
        assert_eq!(view.status(11, &[11; 32]), Canonical::No);
        assert_eq!(view.status(11, &[10; 32]), Canonical::No);
        // Past the ends nothing is known.
        assert_eq!(view.status(9, &[9; 32]), Canonical::Unknown);
        assert_eq!(view.status(13, &[13; 32]), Canonical::Unknown);
        let chain = CanonicalChain::fixed(view.clone());
        assert_eq!(chain.view().as_deref(), Some(&view));
        chain.set(None);
        assert_eq!(chain.view(), None);
        assert_eq!(CanonicalChain::default().view(), None);
    }
}

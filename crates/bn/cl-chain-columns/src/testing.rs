//! A stamped column env for tests that must not name a write entry point.
//!
//! Built only with the `test-hooks` feature. The writer stays in this crate.

use std::collections::HashSet;
use std::path::Path;

use crate::keys::BlockRoot;
use crate::writer::{Column, ColumnWriter};
use crate::{BlockLink, ColumnReader, Result};

/// A column env a test can fill, then read.
pub struct Seeded {
    inner: ColumnWriter,
}

impl Seeded {
    /// A fresh stamped env at `path`.
    ///
    /// # Errors
    ///
    /// The env does not open, or its first stamp does not commit.
    #[must_use = "the env closes when this value is dropped"]
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self { inner: ColumnWriter::open_seeded(path)? })
    }

    /// One sidecar of `ssz` at each of `indices` for `root` at `slot`, linked as a chain start.
    ///
    /// # Errors
    ///
    /// The columns are not stored.
    pub fn store(&self, slot: u64, root: &BlockRoot, indices: &[u64], ssz: &[u8]) -> Result<()> {
        self.store_linked(slot, root, BlockLink::Start, indices, ssz)
    }

    /// As [`Self::store`], tied to the block before it by `link`.
    ///
    /// # Errors
    ///
    /// The columns are not stored.
    pub fn store_linked(
        &self,
        slot: u64,
        root: &BlockRoot,
        link: BlockLink,
        indices: &[u64],
        ssz: &[u8],
    ) -> Result<()> {
        let columns: Vec<Column<'_>> =
            indices.iter().copied().map(|index| Column { index, ssz }).collect();
        self.inner.write_block_columns(slot, root, link, &columns).map(|_| ())
    }

    /// The custody indices this env claims to hold. An empty list clears them.
    ///
    /// # Errors
    ///
    /// The indices are not stored.
    pub fn custody(&self, indices: &[u64]) -> Result<()> {
        self.inner.set_custody_columns(indices)
    }

    /// Raises the finalized watermark to `slot` for the named blocks.
    ///
    /// # Errors
    ///
    /// The watermark does not move.
    pub fn finalize(&self, slot: u64, canonical: &[[u8; 32]], known_from: u64) -> Result<()> {
        let canonical: HashSet<BlockRoot> = canonical.iter().copied().collect();
        self.inner.finalize(slot, &canonical, known_from).map(|_| ())
    }

    /// Drops every column below `slot` and raises the retained-from slot.
    ///
    /// # Errors
    ///
    /// The columns are not dropped.
    pub fn retain_from(&self, slot: u64) -> Result<()> {
        self.inner.prune_before(slot).map(|_| ())
    }

    /// The read-only view of this env.
    #[must_use]
    pub fn reader(&self) -> &ColumnReader {
        self.inner.reader()
    }
}

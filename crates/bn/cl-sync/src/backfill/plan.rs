//! Which slots one `DataColumnSidecarsByRange` request covers.
//!
//! A request asks for `count * columns` sidecars, and that product stays at most
//! [`MAX_REQUEST_DATA_COLUMN_SIDECARS`]. Batches run from the newest slot downward, and a slot
//! with no block is not in any of them: column backfill follows block backfill.

use std::ops::Range;

/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` (`fulu/p2p-interface.md`).
pub(crate) const MAX_REQUEST_DATA_COLUMN_SIDECARS: u64 = 16_384;

pub(crate) const MAX_BACKFILL_SIDECARS: u64 = 256;

/// One `DataColumnSidecarsByRange` request: slots `start_slot .. start_slot + count`, each for
/// every custody index in `columns`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) start_slot: u64,
    pub(crate) count: u64,
    pub(crate) columns: Vec<u64>,
}

impl Batch {
    pub(crate) fn slots(&self) -> Range<u64> {
        self.start_slot..self.start_slot.saturating_add(self.count)
    }
}

/// The requests for `checkpoint..=through`, newest first. `wanted` is a slot that still needs
/// columns and already has a block. An empty `columns`, or a set wider than the sidecar cap,
/// yields nothing: one slot would not fit in a request.
pub(crate) fn batches(
    checkpoint: u64,
    through: u64,
    columns: &[u64],
    mut wanted: impl FnMut(u64) -> bool,
) -> Vec<Batch> {
    let width = u64::try_from(columns.len()).unwrap_or(u64::MAX);
    if width == 0 || through < checkpoint {
        return Vec::new();
    }
    let cap = MAX_REQUEST_DATA_COLUMN_SIDECARS.min(MAX_BACKFILL_SIDECARS);
    let max_slots = cap / width;
    if max_slots == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut high = through;
    loop {
        while !wanted(high) {
            if high == checkpoint {
                return out;
            }
            high -= 1;
        }
        let mut start = high;
        let mut count = 1u64;
        while count < max_slots && start > checkpoint && wanted(start - 1) {
            start -= 1;
            count += 1;
        }
        out.push(Batch {
            start_slot: start,
            count,
            columns: columns.to_vec(),
        });
        if start == checkpoint {
            return out;
        }
        high = start - 1;
    }
}

/// The lowest slot the node may claim. It starts at `through + 1` and steps down only while each
/// slot is in `complete`. A hole stops it at the slot after the hole, including when older slots
/// are already complete.
pub(crate) fn earliest(
    checkpoint: u64,
    through: Option<u64>,
    complete: &std::collections::BTreeSet<u64>,
) -> u64 {
    let Some(mut slot) = through else {
        return checkpoint;
    };
    if slot < checkpoint {
        return checkpoint;
    }
    loop {
        if !complete.contains(&slot) {
            return slot.saturating_add(1);
        }
        if slot == checkpoint {
            return checkpoint;
        }
        slot -= 1;
    }
}

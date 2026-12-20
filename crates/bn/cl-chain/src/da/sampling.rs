//! The sampling set of a block, and whether that block's data is available.
//!
//! # The set
//!
//! [`sampling_groups`] is `get_custody_groups(node_id, max(SAMPLES_PER_SLOT, cgc))`
//! (`fulu/das-core.md`, custody sampling). [`sampling_columns`] is the columns of those groups.
//! `SAMPLES_PER_SLOT` is 8. The custody groups are a subset: `get_custody_groups` takes groups
//! until the count, so a smaller count is a subset, and the sampling count is at least the
//! custody count. One column per group in this preset, so the column counts match the group
//! counts.
//!
//! # What is stored, served and advertised
//!
//! Sampling columns are stored, including the ones outside custody, so a restart can read them
//! back and skip the request. Only custody columns are served (`fulu/p2p-interface.md`): a
//! by-range request that names another column is already refused, and a by-root request omits
//! it. Nothing of the sampling set is advertised. The ENR `cgc`, the MetaData
//! `custody_group_count` and the column subscriptions stay on the custody count ([`super::custody`]).
//!
//! # [`DaStatus`]
//!
//! Kept per block root. [`crate::da::fetch::ColumnFetch::is_data_available`] reads it.
//!
//! | State | Status |
//! |---|---|
//! | Every sampling column is stored, each verified against the bid | [`DaStatus::Available`] |
//! | The bid has no commitments | [`DaStatus::Available`], no job and no request |
//! | The block is before the window in which peers must serve columns | [`DaStatus::Available`], no job and no request |
//! | The job is still running, or a column has no verdict from cl-verify | [`DaStatus::Pending`] |
//! | The store could not be read or written, and the job has not given up | [`DaStatus::Pending`] |
//! | The root is not known here | [`DaStatus::Pending`] |
//! | The sampling set grew and the new columns are not stored | [`DaStatus::Pending`] |
//! | The job gave up with a column missing | [`DaStatus::Unavailable`] |
//!
//! A store error, a missing verdict, an unknown root and a grown set are never Available.
//! Unavailable is not final. A late gossip column, or a new job after the set grows, can store
//! the rest and make the block Available. A reader holds [`crate::da::fetch::ColumnFetch::statuses`]:
//! the watch fires on each change. The lookup itself does not poll.
//!
//! After a restart the fetcher reads the stored columns of each block it is told. A block whose
//! sampling columns are all stored is Available and no request goes out.
//!
//! A column that reconstruction recovers from verified columns counts as verified. The fetcher
//! stores it, and [`DaStatus`] then reads it like a column that gossip or a request stored.

use consensus_types::das::{self, DasError, NUMBER_OF_CUSTODY_GROUPS};
use consensus_types::primitives::{ColumnIndex, U256};

/// `SAMPLES_PER_SLOT` (`fulu` config, `das-core.md`): the fewest custody groups a node samples.
pub const SAMPLES_PER_SLOT: u64 = 8;

/// Whether the data of one block is available to this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaStatus {
    /// Every sampling column is stored and was verified against the bid's commitments, or the block
    /// needs none: it has no commitments, or it is before the window in which peers must serve columns.
    Available,
    /// Not yet known to be available or unavailable.
    Pending,
    /// The sampling columns are not all stored, and the fetch gave up. A later column can
    /// still make this [`Self::Available`].
    Unavailable,
}

/// The custody groups this node samples at `cgc`.
///
/// # Errors
///
/// [`DasError::CustodyGroupCount`] when `max(SAMPLES_PER_SLOT, cgc)` exceeds
/// [`NUMBER_OF_CUSTODY_GROUPS`].
pub fn sampling_groups(node_id: U256, cgc: u64) -> Result<Vec<u64>, DasError> {
    das::get_custody_groups(node_id, sampling_group_count(cgc))
}

/// The columns of [`sampling_groups`], sorted and without duplicates.
///
/// # Errors
///
/// As [`sampling_groups`].
pub fn sampling_columns(node_id: U256, cgc: u64) -> Result<Vec<ColumnIndex>, DasError> {
    let mut columns = Vec::new();
    for group in sampling_groups(node_id, cgc)? {
        columns.extend(das::compute_columns_for_custody_group(group)?);
    }
    columns.sort_unstable();
    columns.dedup();
    Ok(columns)
}

/// The sampling count a caller publishes. `cgc` above [`NUMBER_OF_CUSTODY_GROUPS`] stays there
/// so [`sampling_groups`] returns the error instead of a silent smaller set.
#[must_use]
pub fn sampling_group_count(cgc: u64) -> u64 {
    if cgc > NUMBER_OF_CUSTODY_GROUPS {
        cgc
    } else {
        SAMPLES_PER_SLOT.max(cgc)
    }
}

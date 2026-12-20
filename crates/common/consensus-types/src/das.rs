//! Custody helpers from `fulu/das-core.md` ("Helpers") and `fulu/p2p-interface.md`, ported 1:1
//! (unchanged in Gloas).
//!
//! - [`get_custody_groups`]: the custody groups of a node id for a custody group count.
//! - [`get_validators_custody_requirement`]: the custody groups of a node that has validators.
//! - [`compute_columns_for_custody_group`]: the columns of one custody group.
//! - [`compute_subnet_for_data_column_sidecar`]: the `data_column_sidecar_{subnet_id}` subnet of
//!   a column.
//! - [`custody_columns`]: the columns of every custody group of a node, the set the node keeps
//!   and subscribes to.
//! - [`compute_subscribed_subnets`]: the attestation subnets of the backbone that a node
//!   subscribes to at an epoch (`phase0/p2p-interface.md`, "Attestation subnet subscription").
//! - [`compute_subnet_for_attestation`]: the `beacon_attestation_{subnet_id}` subnet of a committee
//!   (`phase0/validator.md`).
//!
//! The spec functions `assert` their inputs; here an out-of-range input is a [`DasError`]. A
//! discv5 node id (32 bytes) is the big-endian encoding of the spec's `NodeID` (`uint256`):
//! pass `U256::from_be_bytes(node_id.raw())`.

use crate::preset::EthSpec;
use crate::primitives::{ColumnIndex, CommitteeIndex, Epoch, Slot, U256};
use crate::shuffling::compute_shuffled_index;
use sha2::{Digest, Sha256};

/// `CustodyIndex` (`fulu/das-core.md`).
pub type CustodyIndex = u64;

/// `NUMBER_OF_COLUMNS` (`fulu/das-core.md`), equal to `EthSpec::NumberOfColumns` in both
/// presets.
pub const NUMBER_OF_COLUMNS: u64 = 128;
/// `NUMBER_OF_CUSTODY_GROUPS` (`fulu/das-core.md` "Custody setting", the same in the mainnet
/// and minimal configs).
pub const NUMBER_OF_CUSTODY_GROUPS: u64 = 128;
/// `CUSTODY_REQUIREMENT` (`fulu/das-core.md` "Custody setting"): the fewest custody groups an
/// honest node custodies and serves.
pub const CUSTODY_REQUIREMENT: u64 = 4;
/// `VALIDATOR_CUSTODY_REQUIREMENT` (`fulu/validator.md` "Custody setting"): the fewest custody
/// groups of a node that has validators.
pub const VALIDATOR_CUSTODY_REQUIREMENT: u64 = 8;
/// `BALANCE_PER_ADDITIONAL_CUSTODY_GROUP` (`fulu/validator.md` "Custody setting"): 32 ETH.
pub const BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: u64 = 32_000_000_000;
/// `DATA_COLUMN_SIDECAR_SUBNET_COUNT` (`fulu` config).
pub const DATA_COLUMN_SIDECAR_SUBNET_COUNT: u64 = 128;

/// `get_validators_custody_requirement` (`fulu/validator.md`).
///
/// `effective_balances` holds the finalized effective balance of each attached validator that
/// is in the state. Call this only when the node has at least one validator. An index that is
/// not in the state adds no balance. The result is at least [`VALIDATOR_CUSTODY_REQUIREMENT`]
/// and at most [`NUMBER_OF_CUSTODY_GROUPS`].
#[must_use]
pub fn get_validators_custody_requirement(
    effective_balances: impl IntoIterator<Item = u64>,
) -> u64 {
    let total = effective_balances.into_iter().fold(0u64, u64::saturating_add);
    let count = total / BALANCE_PER_ADDITIONAL_CUSTODY_GROUP;
    count.clamp(VALIDATOR_CUSTODY_REQUIREMENT, NUMBER_OF_CUSTODY_GROUPS)
}

/// `ATTESTATION_SUBNET_COUNT` (`phase0/p2p-interface.md` "Configuration", the same on every
/// network).
pub const ATTESTATION_SUBNET_COUNT: u64 = 64;
/// `SUBNETS_PER_NODE` (the same table): the attestation subnets a node stays subscribed to.
pub const SUBNETS_PER_NODE: u64 = 2;
/// `EPOCHS_PER_SUBNET_SUBSCRIPTION` (the same table): how long it stays on them. Each node
/// changes at epochs of its own, see [`compute_subscribed_subnet`].
pub const EPOCHS_PER_SUBNET_SUBSCRIPTION: Epoch = 256;
/// `ATTESTATION_SUBNET_EXTRA_BITS` (the same table).
const ATTESTATION_SUBNET_EXTRA_BITS: u32 = 0;
/// `NODE_ID_BITS` (`phase0/p2p-interface.md` "Constants").
pub const NODE_ID_BITS: u32 = 256;
/// `compute_attestation_subnet_prefix_bits()`: `ceillog2(ATTESTATION_SUBNET_COUNT) +
/// ATTESTATION_SUBNET_EXTRA_BITS`.
const ATTESTATION_SUBNET_PREFIX_BITS: u32 =
    ATTESTATION_SUBNET_COUNT.next_power_of_two().trailing_zeros() + ATTESTATION_SUBNET_EXTRA_BITS;

/// An input the spec function would `assert` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DasError {
    /// `custody_group_count` is above [`NUMBER_OF_CUSTODY_GROUPS`].
    #[error(
        "custody group count {0} exceeds NUMBER_OF_CUSTODY_GROUPS ({NUMBER_OF_CUSTODY_GROUPS})"
    )]
    CustodyGroupCount(u64),
    /// `custody_group` is not below [`NUMBER_OF_CUSTODY_GROUPS`].
    #[error(
        "custody group {0} is not below NUMBER_OF_CUSTODY_GROUPS ({NUMBER_OF_CUSTODY_GROUPS})"
    )]
    CustodyGroup(u64),
}

/// `get_custody_groups(node_id, custody_group_count)`: sorted, without duplicates.
///
/// # Errors
///
/// [`DasError::CustodyGroupCount`] if `custody_group_count` exceeds
/// [`NUMBER_OF_CUSTODY_GROUPS`].
pub fn get_custody_groups(
    node_id: U256,
    custody_group_count: u64,
) -> Result<Vec<CustodyIndex>, DasError> {
    if custody_group_count > NUMBER_OF_CUSTODY_GROUPS {
        return Err(DasError::CustodyGroupCount(custody_group_count));
    }
    if custody_group_count == NUMBER_OF_CUSTODY_GROUPS {
        return Ok((0..NUMBER_OF_CUSTODY_GROUPS).collect());
    }
    let mut taken = [false; NUMBER_OF_CUSTODY_GROUPS as usize];
    let mut groups = Vec::with_capacity(custody_group_count as usize);
    let mut current_id = node_id;
    while (groups.len() as u64) < custody_group_count {
        let digest = Sha256::digest(current_id.to_le_bytes::<32>());
        let mut head = [0u8; 8];
        head.copy_from_slice(&digest[..8]);
        let group = u64::from_le_bytes(head) % NUMBER_OF_CUSTODY_GROUPS;
        if !std::mem::replace(&mut taken[group as usize], true) {
            groups.push(group);
        }
        // `current_id += 1`, wrapping from UINT256_MAX to 0 ("overflow prevention").
        current_id = current_id.wrapping_add(U256::from(1u8));
    }
    groups.sort_unstable();
    Ok(groups)
}

/// `compute_columns_for_custody_group(custody_group)`, in increasing order.
///
/// # Errors
///
/// [`DasError::CustodyGroup`] unless `custody_group` is below [`NUMBER_OF_CUSTODY_GROUPS`].
pub fn compute_columns_for_custody_group(
    custody_group: CustodyIndex,
) -> Result<Vec<ColumnIndex>, DasError> {
    if custody_group >= NUMBER_OF_CUSTODY_GROUPS {
        return Err(DasError::CustodyGroup(custody_group));
    }
    let columns_per_group = NUMBER_OF_COLUMNS / NUMBER_OF_CUSTODY_GROUPS;
    Ok((0..columns_per_group)
        .map(|index| NUMBER_OF_CUSTODY_GROUPS * index + custody_group)
        .collect())
}

/// `compute_subnet_for_data_column_sidecar(column_index)` (`fulu/p2p-interface.md`).
#[must_use]
pub fn compute_subnet_for_data_column_sidecar(column_index: ColumnIndex) -> u64 {
    column_index % DATA_COLUMN_SIDECAR_SUBNET_COUNT
}

/// `compute_subnet_for_attestation(committees_per_slot, slot, committee_index)`
/// (`phase0/validator.md` "Broadcast attestation"): the committees of an epoch go round the subnets.
///
/// ```
/// use consensus_types::{das::compute_subnet_for_attestation, Mainnet};
///
/// // 32 slots of 64 committees: each slot starts at subnet 0 again.
/// assert_eq!(compute_subnet_for_attestation::<Mainnet>(64, 33, 5), 5);
/// assert_eq!(compute_subnet_for_attestation::<Mainnet>(3, 33, 2), 5);
/// ```
#[must_use]
pub fn compute_subnet_for_attestation<E: EthSpec>(
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
) -> u64 {
    const COUNT: u64 = ATTESTATION_SUBNET_COUNT;
    let slots_since_epoch_start = slot % E::slots_per_epoch();
    // Each term modulo the count first, so nothing overflows.
    let committees_since_epoch_start = (committees_per_slot % COUNT) * slots_since_epoch_start;
    (committees_since_epoch_start % COUNT + committee_index % COUNT) % COUNT
}

/// Every column of every custody group of `node_id` at `custody_group_count`, sorted and
/// without duplicates.
///
/// # Errors
///
/// As [`get_custody_groups`].
pub fn custody_columns(
    node_id: U256,
    custody_group_count: u64,
) -> Result<Vec<ColumnIndex>, DasError> {
    let mut columns = Vec::new();
    for group in get_custody_groups(node_id, custody_group_count)? {
        columns.extend(compute_columns_for_custody_group(group)?);
    }
    columns.sort_unstable();
    columns.dedup();
    Ok(columns)
}

/// `compute_subscribed_subnet(node_id, epoch, index)` (`phase0/p2p-interface.md`).
///
/// The first bits of the node ID choose the subnet through a shuffle that changes when
/// `epoch + node_id % EPOCHS_PER_SUBNET_SUBSCRIPTION` starts a new period. So the nodes of the
/// network do not all rotate at one epoch.
#[must_use]
pub fn compute_subscribed_subnet<E: EthSpec>(node_id: U256, epoch: Epoch, index: u64) -> u64 {
    let node_id_prefix = node_id >> (NODE_ID_BITS - ATTESTATION_SUBNET_PREFIX_BITS) as usize;
    let node_offset = node_id % U256::from(EPOCHS_PER_SUBNET_SUBSCRIPTION);
    let period = epoch.saturating_add(node_offset.to::<u64>()) / EPOCHS_PER_SUBNET_SUBSCRIPTION;
    let permutation_seed: [u8; 32] = Sha256::digest(period.to_le_bytes()).into();
    let permutated_prefix = compute_shuffled_index(
        node_id_prefix.to::<u64>(),
        1 << ATTESTATION_SUBNET_PREFIX_BITS,
        &permutation_seed,
        E::SHUFFLE_ROUND_COUNT,
    )
    .expect("the prefix has ATTESTATION_SUBNET_PREFIX_BITS bits");
    (permutated_prefix + index) % ATTESTATION_SUBNET_COUNT
}

/// `compute_subscribed_subnets(node_id, epoch)` (`phase0/p2p-interface.md`): the attestation
/// subnets of the node at `epoch`, never the same one twice.
///
/// ```
/// use consensus_types::{das::compute_subscribed_subnets, primitives::U256, Mainnet};
///
/// // A node whose offset is 255 changes at epoch 1, and then each 256 epochs.
/// let node = U256::from(255);
/// let at = |epoch| compute_subscribed_subnets::<Mainnet>(node, epoch);
/// assert_ne!(at(0), at(1));
/// assert_eq!(at(1), at(256));
/// ```
#[must_use]
pub fn compute_subscribed_subnets<E: EthSpec>(
    node_id: U256,
    epoch: Epoch,
) -> [u64; SUBNETS_PER_NODE as usize] {
    std::array::from_fn(|index| compute_subscribed_subnet::<E>(node_id, epoch, index as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mainnet, Minimal};
    use typenum::Unsigned;

    fn id(decimal: &str) -> U256 {
        decimal.parse().unwrap()
    }

    /// `get_custody_groups_2` of the beta.4 vectors.
    #[test]
    fn custody_groups_match_a_vector() {
        let node =
            id("84065159290331321853352677657753050104170032838956724170714636178275273565505");
        assert_eq!(get_custody_groups(node, 6), Ok(vec![27, 29, 58, 67, 96, 117]));
    }

    /// `get_custody_groups_max_node_id_*`: the id wraps from UINT256_MAX to 0.
    #[test]
    fn the_node_id_wraps_at_the_top() {
        assert_eq!(get_custody_groups(U256::MAX, 4), Ok(vec![1, 47, 87, 102]));
        assert_eq!(get_custody_groups(U256::MAX - U256::from(1u8), 4), Ok(vec![1, 47, 87, 102]));
        assert_eq!(get_custody_groups(U256::MAX, 0), Ok(vec![]));
    }

    #[test]
    fn every_group_at_the_full_count_and_none_past_it() {
        let all: Vec<u64> = (0..NUMBER_OF_CUSTODY_GROUPS).collect();
        assert_eq!(get_custody_groups(U256::ZERO, NUMBER_OF_CUSTODY_GROUPS), Ok(all.clone()));
        // One below the full count takes the hashing path and still yields distinct groups.
        let most = get_custody_groups(U256::ZERO, NUMBER_OF_CUSTODY_GROUPS - 1).unwrap();
        assert_eq!(most.len(), 127);
        assert!(most.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(
            get_custody_groups(U256::ZERO, NUMBER_OF_CUSTODY_GROUPS + 1),
            Err(DasError::CustodyGroupCount(129))
        );
    }

    #[test]
    fn one_column_per_group() {
        assert_eq!(compute_columns_for_custody_group(0), Ok(vec![0]));
        assert_eq!(compute_columns_for_custody_group(127), Ok(vec![127]));
        assert_eq!(compute_columns_for_custody_group(128), Err(DasError::CustodyGroup(128)));
    }

    /// Spec values of `get_validators_custody_requirement` (`fulu/validator.md`).
    /// Each 32 ETH of effective balance is one group. The result is at least 8 and at most 128.
    #[test]
    fn validators_custody_requirement_matches_the_spec() {
        const ETH: u64 = 1_000_000_000;
        let cases = [
            // No balance in the finalized state still needs the validator minimum.
            (&[][..], 8),
            (&[0][..], 8),
            (&[32 * ETH][..], 8),
            (&[256 * ETH][..], 8),
            (&[288 * ETH][..], 9),
            (
                &[
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                    32 * ETH,
                ][..],
                9,
            ),
            (&[4096 * ETH][..], 128),
            (&[4128 * ETH][..], 128),
        ];
        for (balances, want) in cases {
            assert_eq!(
                get_validators_custody_requirement(balances.iter().copied()),
                want,
                "{balances:?}"
            );
        }
        assert_eq!(VALIDATOR_CUSTODY_REQUIREMENT, 8);
        assert_eq!(BALANCE_PER_ADDITIONAL_CUSTODY_GROUP, 32 * ETH);
    }

    #[test]
    fn the_subnet_is_the_column_modulo_the_subnet_count() {
        assert_eq!(compute_subnet_for_data_column_sidecar(0), 0);
        assert_eq!(compute_subnet_for_data_column_sidecar(127), 127);
        assert_eq!(compute_subnet_for_data_column_sidecar(128), 0);
        assert_eq!(compute_subnet_for_data_column_sidecar(300), 44);
    }

    /// The `subnet_id` of `gossip_beacon_attestation` cases of the beta.4 minimal vectors, with 2
    /// committees in each slot, and the wrap past `ATTESTATION_SUBNET_COUNT`.
    #[test]
    fn the_attestation_subnet_counts_the_committees_of_the_epoch() {
        for (slot, index, want) in [(16, 0, 0), (1, 0, 2), (2, 0, 4), (23, 0, 14), (23, 1, 15)] {
            assert_eq!(compute_subnet_for_attestation::<Minimal>(2, slot, index), want, "{slot}");
        }
        assert_eq!(compute_subnet_for_attestation::<Mainnet>(5, 31, 3), 158 % 64);
        assert_eq!(compute_subnet_for_attestation::<Mainnet>(64, 31, 63), 63);
        // The spec raises on an overflow. Here it gives a subnet.
        let most = compute_subnet_for_attestation::<Mainnet>(u64::MAX, u64::MAX, u64::MAX);
        assert!(most < ATTESTATION_SUBNET_COUNT);
    }

    #[test]
    fn custody_columns_are_the_columns_of_the_groups() {
        assert_eq!(custody_columns(U256::MAX, 4), Ok(vec![1, 47, 87, 102]));
        assert_eq!(custody_columns(U256::MAX, 129), Err(DasError::CustodyGroupCount(129)));
    }

    /// Made by `scripts/gen_subscribed_subnets.py` from pyspec: node IDs with and without high
    /// bits, at epoch 0 and at both sides of their rotations, for each preset.
    const SUBSCRIBED_SUBNETS: &str = include_str!("../tests/fixtures/subscribed_subnets.txt");

    #[test]
    fn subscribed_subnets_match_spec() {
        let mut rows = 0;
        for line in SUBSCRIBED_SUBNETS.lines().filter(|l| !l.starts_with('#')) {
            let [preset, node, epoch, first, second] =
                line.split(' ').collect::<Vec<_>>().try_into().unwrap_or_else(|_| panic!("{line}"));
            let node: U256 = node.parse().unwrap();
            let epoch = epoch.parse().unwrap();
            let got = match preset {
                "minimal" => compute_subscribed_subnets::<Minimal>(node, epoch),
                "mainnet" => compute_subscribed_subnets::<Mainnet>(node, epoch),
                _ => panic!("{line}"),
            };
            let want: [u64; 2] = [first.parse().unwrap(), second.parse().unwrap()];
            assert_eq!(got, want, "{line}");
            rows += 1;
        }
        assert_eq!(rows, 228);
    }

    /// An epoch that the spec cannot add the offset to (its `Uint64` raises) keeps the subnets
    /// of the last period.
    #[test]
    fn the_last_epoch_does_not_overflow() {
        let node = U256::MAX;
        let last = compute_subscribed_subnets::<Minimal>(node, u64::MAX);
        assert_eq!(last, compute_subscribed_subnets::<Minimal>(node, u64::MAX - 255));
    }

    #[test]
    fn the_column_count_is_the_presets() {
        assert_eq!(<Minimal as EthSpec>::NumberOfColumns::to_u64(), NUMBER_OF_COLUMNS);
        assert_eq!(<Mainnet as EthSpec>::NumberOfColumns::to_u64(), NUMBER_OF_COLUMNS);
    }
}

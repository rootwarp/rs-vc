//! Keys of the env. Big-endian slot or epoch first, so MDBX's byte order is that order and a
//! range is one cursor walk.

/// A block root (`Root`, 32 bytes).
pub type Root = [u8; 32];

/// Length of a [`slot_root_key`].
pub const SLOT_ROOT_KEY_LEN: usize = 8 + 32;

/// `slot (u64 BE) ‖ root`: the key of `blocks`, and the prefix of every `columns` key of the
/// block. `states` uses [`epoch_state_key`].
#[must_use]
pub fn slot_root_key(slot: u64, root: &Root) -> [u8; SLOT_ROOT_KEY_LEN] {
    let mut key = [0u8; SLOT_ROOT_KEY_LEN];
    key[..8].copy_from_slice(&slot.to_be_bytes());
    key[8..].copy_from_slice(root);
    key
}

/// `(slot, root)` of a [`slot_root_key`]; `None` for any other length.
#[must_use]
pub fn decode_slot_root_key(key: &[u8]) -> Option<(u64, Root)> {
    let key: &[u8; SLOT_ROOT_KEY_LEN] = key.try_into().ok()?;
    let (slot, root) = key.split_at(8);
    Some((u64::from_be_bytes(slot.try_into().ok()?), root.try_into().ok()?))
}

/// Length of an [`epoch_state_key`].
pub const EPOCH_STATE_KEY_LEN: usize = 8 + 32;

/// `epoch (u64 BE) ‖ state_root`: the key of `states`. One row per (epoch, post-state).
#[must_use]
pub fn epoch_state_key(epoch: u64, state_root: &Root) -> [u8; EPOCH_STATE_KEY_LEN] {
    let mut key = [0u8; EPOCH_STATE_KEY_LEN];
    key[..8].copy_from_slice(&epoch.to_be_bytes());
    key[8..].copy_from_slice(state_root);
    key
}

/// `(epoch, state_root)` of an [`epoch_state_key`]; `None` for any other length.
#[must_use]
pub fn decode_epoch_state_key(key: &[u8]) -> Option<(u64, Root)> {
    let key: &[u8; EPOCH_STATE_KEY_LEN] = key.try_into().ok()?;
    let (epoch, root) = key.split_at(8);
    Some((u64::from_be_bytes(epoch.try_into().ok()?), root.try_into().ok()?))
}

/// Length of an [`epoch_key`].
pub const EPOCH_KEY_LEN: usize = 8;

/// `epoch (u64 BE)`: the key of `fc_snapshot`. One row per epoch boundary.
#[must_use]
pub fn epoch_key(epoch: u64) -> [u8; EPOCH_KEY_LEN] {
    epoch.to_be_bytes()
}

/// The epoch of an [`epoch_key`]; `None` for any other length.
#[must_use]
pub fn decode_epoch_key(key: &[u8]) -> Option<u64> {
    let key: [u8; EPOCH_KEY_LEN] = key.try_into().ok()?;
    Some(u64::from_be_bytes(key))
}

/// Length of a [`deposit_verdict_key`].
pub const DEPOSIT_VERDICT_KEY_LEN: usize = 32 + 96;

/// `signing_root ‖ signature`: the key of `deposit_verdicts`. The signing root commits to the
/// deposit message and its public key.
#[must_use]
pub fn deposit_verdict_key(
    signing_root: &Root,
    signature: &[u8; 96],
) -> [u8; DEPOSIT_VERDICT_KEY_LEN] {
    let mut key = [0u8; DEPOSIT_VERDICT_KEY_LEN];
    key[..32].copy_from_slice(signing_root);
    key[32..].copy_from_slice(signature);
    key
}

/// `meta` row of the schema version, `u64 BE` ([`crate::version`]).
pub const SCHEMA_VERSION_KEY: &[u8] = b"schema_version";

/// `meta` row of the head/finalized [`crate::stamp::Stamp`], written by every commit
/// ([`crate::txn::commit`]): exactly [`crate::stamp::STAMP_LEN`] bytes, checked on every read.
pub const STAMP_KEY: &[u8] = b"stamp";

/// `meta` row of the lowest slot the finalized slot index covers without gaps, up to the
/// stamp's finalized slot (`u64 BE`, [`crate::finalized`]): 0 once it reaches the bottom of the
/// stored chain; none while it covers nothing.
pub const FINALIZED_INDEX_FROM_KEY: &[u8] = b"finalized_index_from";

/// `meta` row of cl-chain-columns' contiguous-from slot (its `CONTIGUOUS_FROM_KEY` is this
/// one), named here because its migration in the writer's open
/// ([`crate::env::open_writer_with`]) may add the row before the first stamp: with
/// [`SCHEMA_VERSION_KEY`], the only row that open may add then.
pub const CONTIGUOUS_FROM_KEY: &[u8] = b"contiguous_from";

/// `meta` row of the latest confirmed block of the fast confirmation rule: its root, 32 bytes. Only
/// cl-chain writes and reads it. None before the first confirmed block.
pub const CONFIRMED_ROOT_KEY: &[u8] = b"confirmed_root";

/// `meta` row of the slot (`u64 BE`) of the block that the prune of `envelopes` goes on from. Only
/// cl-chain writes and reads it. It is a block of the finalized slot index
/// ([`crate::finalized`]), so it is never above the finalized slot of the stamp. Below it, and from
/// the floor of that index up, each row of `envelopes` is the one of a FULL block of the finalized
/// chain. The payload of the block at this slot is not settled yet.
pub const ENVELOPES_SETTLED_KEY: &[u8] = b"envelopes_settled";

/// `meta` row of the slot (`u64 BE`) of the lowest stored block of the finalized chain
/// ([`crate::backfill`]): the anchor at first, then the lowest block of the backfill.
pub const OLDEST_SLOT_KEY: &[u8] = b"oldest_slot";

/// `meta` row that says that the blocks of the serve window are all stored ([`crate::backfill`]). Its
/// value is the first slot of that window (`u64 BE`) when it was written. None until then.
pub const BACKFILL_COMPLETE_KEY: &[u8] = b"backfill_complete";

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_slot_root_key_is_slot_big_endian_then_root() {
        // kat_exempt: byte layout of a slot-and-root key, not a container hash_tree_root
        let root: Root = std::array::from_fn(|i| i as u8);
        let key = slot_root_key(0x0102_0304_0506_0708, &root);
        assert_eq!(key.len(), SLOT_ROOT_KEY_LEN);
        assert_eq!(SLOT_ROOT_KEY_LEN, 40);
        assert_eq!(&key[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&key[8..], &root);
        assert_eq!(decode_slot_root_key(&key), Some((0x0102_0304_0506_0708, root)));
        assert_eq!(decode_slot_root_key(&key[..39]), None);
        assert_eq!(decode_slot_root_key(&[0; 41]), None);
    }

    #[test]
    fn epoch_state_key_is_epoch_big_endian_then_state() {
        // kat_exempt: byte layout of an epoch-and-state key, not a container hash
        let root: Root = std::array::from_fn(|i| i as u8);
        let key = epoch_state_key(0x0102_0304_0506_0708, &root);
        assert_eq!(key.len(), EPOCH_STATE_KEY_LEN);
        assert_eq!(EPOCH_STATE_KEY_LEN, 40);
        assert_eq!(&key[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&key[8..], &root);
        assert_eq!(decode_epoch_state_key(&key), Some((0x0102_0304_0506_0708, root)));
        assert_eq!(decode_epoch_state_key(&key[..39]), None);
        assert_eq!(decode_epoch_state_key(&[0; 41]), None);
    }

    #[test]
    fn epoch_key_is_epoch_big_endian() {
        // kat_exempt: byte layout of an epoch key, not a container hash
        let key = epoch_key(0x0102_0304_0506_0708);
        assert_eq!(key.len(), EPOCH_KEY_LEN);
        assert_eq!(&key, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(decode_epoch_key(&key), Some(0x0102_0304_0506_0708));
        assert_eq!(decode_epoch_key(&key[..7]), None);
        assert_eq!(decode_epoch_key(&[0; 9]), None);
    }

    #[test]
    fn a_deposit_verdict_key_is_the_signed_message_then_the_signature() {
        let root: Root = std::array::from_fn(|i| i as u8);
        let signature: [u8; 96] = std::array::from_fn(|i| 100 + i as u8);
        let key = deposit_verdict_key(&root, &signature);
        assert_eq!(key.len(), 128);
        assert_eq!(&key[..32], &root);
        assert_eq!(&key[32..], &signature);
    }

    proptest! {
        /// MDBX compares keys as bytes: that order is `(slot, root)` order.
        #[test]
        fn key_byte_order_is_slot_then_root_order(
            a in (any::<u64>(), any::<[u8; 32]>()),
            b in (any::<u64>(), any::<[u8; 32]>()),
            same_slot in any::<bool>(),
        ) {
            let b = if same_slot { (a.0, b.1) } else { b };
            prop_assert_eq!(
                slot_root_key(a.0, &a.1).cmp(&slot_root_key(b.0, &b.1)),
                a.cmp(&b)
            );
        }
    }
}

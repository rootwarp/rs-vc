//! One fork-choice snapshot, as bytes. This crate does no I/O: the caller stores the bytes.
//!
//! The layout is little-endian and fixed. The 80-byte header is `schema_version`, `epoch`,
//! `anchor_root`, `body_sha256`. The hash covers the body only, so a writer can retag the epoch
//! after encoding. [`SCHEMA_VERSION`] is the store schema version the bytes belong to.
//!
//! The body has no block states and no block bodies. Those live in the `states` and `blocks`
//! tables. Votes are a dense length-prefixed array over the registry: each latest message is a
//! slot, an interned root index and `payload_present`. An absent validator uses `u32::MAX` and
//! adds no root. `store.payloads` is a set of block roots, so each payload entry is 32 bytes.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::Root;
use sha2::{Digest, Sha256};
use state_transition::Preset;

use crate::store::{get_current_store_epoch, ATTESTATION_TIMELINESS_INDEX, PTC_TIMELINESS_INDEX};
use crate::Store;

/// The store schema these bytes belong to. [`read_header`] refuses any other value.
pub const SCHEMA_VERSION: u64 = 3;

/// Bytes of the header: two `u64`s and two 32-byte roots.
pub const HEADER_LEN: usize = 8 + 8 + 32 + 32;

/// Byte offset of the epoch in the header.
pub const EPOCH_OFFSET: usize = 8;

/// Bytes of the fixed body prefix before the registry length.
pub const BODY_PREFIX_LEN: usize = 24 + 4 * (8 + 32) + 32;

/// The header of a snapshot. [`read_header`] checks it and does not read the vote array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotHeader {
    /// [`SCHEMA_VERSION`] of the bytes.
    pub schema_version: u64,
    /// The epoch the snapshot is tagged with.
    pub epoch: u64,
    /// `store.anchor_root`.
    pub anchor_root: Root,
    /// SHA-256 of the body.
    pub body_sha256: [u8; 32],
}

/// Why a snapshot header was refused. The body is not decoded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PersistError {
    /// Fewer than [`HEADER_LEN`] bytes.
    #[error("fork-choice snapshot is shorter than the header")]
    Truncated,
    /// [`SnapshotHeader::schema_version`] is not [`SCHEMA_VERSION`].
    #[error("fork-choice snapshot schema {found}, supported {supported}")]
    SchemaVersion {
        /// The version in the header.
        found: u64,
        /// [`SCHEMA_VERSION`].
        supported: u64,
    },
    /// The header hash is not the SHA-256 of the body.
    #[error("fork-choice snapshot body hash does not match the header")]
    BodyHash,
}

/// Encodes `store` and tags the header with [`get_current_store_epoch`].
///
/// The caller retags a boundary with [`set_header_epoch`]. Block states are not encoded.
#[must_use]
pub fn encode_snapshot<E: Preset>(store: &Store<E>) -> Vec<u8> {
    let body = encode_body(store);
    let digest = Sha256::digest(&body);
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    put_u64(&mut out, SCHEMA_VERSION);
    put_u64(&mut out, get_current_store_epoch(store));
    put_root(&mut out, &store.anchor_root);
    out.extend_from_slice(&digest);
    out.extend(body);
    out
}

/// Writes `epoch` into the header. The body hash stays valid: the epoch is outside it.
///
/// # Errors
///
/// [`PersistError::Truncated`] when `bytes` has no header.
pub fn set_header_epoch(bytes: &mut [u8], epoch: u64) -> Result<(), PersistError> {
    if bytes.len() < HEADER_LEN {
        return Err(PersistError::Truncated);
    }
    bytes[EPOCH_OFFSET..EPOCH_OFFSET + 8].copy_from_slice(&epoch.to_le_bytes());
    Ok(())
}

/// Checks the header. A bad version or a bad body hash is refused here, before a vote array
/// would be allocated.
///
/// # Errors
///
/// [`PersistError::Truncated`], [`PersistError::SchemaVersion`] or [`PersistError::BodyHash`].
pub fn read_header(bytes: &[u8]) -> Result<SnapshotHeader, PersistError> {
    let header = bytes.get(..HEADER_LEN).ok_or(PersistError::Truncated)?;
    let schema_version = read_u64(&header[..8]);
    if schema_version != SCHEMA_VERSION {
        return Err(PersistError::SchemaVersion {
            found: schema_version,
            supported: SCHEMA_VERSION,
        });
    }
    let epoch = read_u64(&header[EPOCH_OFFSET..EPOCH_OFFSET + 8]);
    let mut anchor = [0u8; 32];
    anchor.copy_from_slice(&header[16..48]);
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(&header[48..HEADER_LEN]);
    let actual = Sha256::digest(&bytes[HEADER_LEN..]);
    if actual.as_slice() != body_sha256.as_slice() {
        return Err(PersistError::BodyHash);
    }
    Ok(SnapshotHeader {
        schema_version,
        epoch,
        anchor_root: Root::from(anchor),
        body_sha256,
    })
}

fn encode_body<E: Preset>(store: &Store<E>) -> Vec<u8> {
    let mut body = Vec::new();
    put_u64(&mut body, store.slot_duration_ms.get());
    put_u64(&mut body, store.time_ms);
    put_u64(&mut body, store.genesis_time_ms);
    put_checkpoint(&mut body, &store.justified_checkpoint);
    put_checkpoint(&mut body, &store.finalized_checkpoint);
    put_checkpoint(&mut body, &store.unrealized_justified_checkpoint);
    put_checkpoint(&mut body, &store.unrealized_finalized_checkpoint);
    put_root(&mut body, &store.proposer_boost_root);
    debug_assert_eq!(body.len(), BODY_PREFIX_LEN);

    let registry = registry_len(store);
    put_u64(&mut body, registry);
    let (roots, index_of) = intern(store);
    put_u64(&mut body, u64_len(roots.len()));
    for root in &roots {
        put_root(&mut body, root);
    }

    let messages = store.votes.messages();
    put_u64(&mut body, registry);
    let registry_usize = usize::try_from(registry).expect("registry fits usize");
    body.reserve(registry_usize.saturating_mul(13));
    for index in 0..registry {
        if let Some(message) = messages.get(&index) {
            put_u64(&mut body, message.slot);
            put_u32(&mut body, index_of[&message.root]);
            body.push(u8::from(message.payload_present));
        } else {
            put_u64(&mut body, 0);
            put_u32(&mut body, u32::MAX);
            body.push(0);
        }
    }

    let bitmap = equivocating_bitmap(store, registry_usize);
    put_u64(&mut body, u64_len(bitmap.len()));
    body.extend_from_slice(&bitmap);
    put_blocks(&mut body, store);
    put_justifications(&mut body, store);
    put_timeliness(&mut body, store);
    put_payloads(&mut body, store);
    put_ptc(&mut body, store);
    put_checkpoint_keys(&mut body, store);
    body
}

fn registry_len<E: Preset>(store: &Store<E>) -> u64 {
    let validators = store
        .justified_state()
        .map(|state| u64_len(state.validators.len()))
        .unwrap_or(0);
    let messages = store
        .votes
        .messages()
        .keys()
        .next_back()
        .map(|index| index.saturating_add(1))
        .unwrap_or(0);
    let equivocating = store
        .votes
        .equivocating()
        .iter()
        .next_back()
        .map(|index| index.saturating_add(1))
        .unwrap_or(0);
    validators.max(messages).max(equivocating)
}

fn intern<E: Preset>(store: &Store<E>) -> (Vec<Root>, HashMap<Root, u32>) {
    let mut roots = Vec::new();
    let mut index_of = HashMap::new();
    for message in store.votes.messages().values() {
        if let Entry::Vacant(vacant) = index_of.entry(message.root) {
            let room = usize::try_from(u32::MAX).expect("u32::MAX fits usize");
            assert!(roots.len() < room, "root table leaves the absent sentinel");
            let index = u32::try_from(roots.len()).expect("root table fits u32");
            roots.push(message.root);
            vacant.insert(index);
        }
    }
    (roots, index_of)
}

fn equivocating_bitmap<E: Preset>(store: &Store<E>, registry: usize) -> Vec<u8> {
    let mut bitmap = vec![0u8; registry.div_ceil(8)];
    for index in store.votes.equivocating() {
        let Some(index) = usize::try_from(*index).ok() else {
            continue;
        };
        if index < registry {
            let shift = u32::try_from(index % 8).expect("a bit index fits u32");
            bitmap[index / 8] |= 1u8 << shift;
        }
    }
    bitmap
}

fn put_blocks<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut blocks: Vec<_> = store.blocks.iter().collect();
    blocks.sort_unstable_by_key(|(root, _)| **root);
    put_u64(out, u64_len(blocks.len()));
    for (root, block) in blocks {
        put_root(out, root);
        put_root(out, &block.state_root);
        put_u64(out, block.slot);
        put_root(out, &block.parent_root);
        put_u64(out, block.proposer_index);
    }
}

fn put_justifications<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut rows: Vec<_> = store.unrealized_justifications.iter().collect();
    rows.sort_unstable_by_key(|(root, _)| **root);
    put_u64(out, u64_len(rows.len()));
    for (root, checkpoint) in rows {
        put_root(out, root);
        put_checkpoint(out, checkpoint);
    }
}

fn put_timeliness<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut rows: Vec<_> = store.block_timeliness.iter().collect();
    rows.sort_unstable_by_key(|(root, _)| **root);
    put_u64(out, u64_len(rows.len()));
    for (root, flags) in rows {
        put_root(out, root);
        let byte = u8::from(flags[ATTESTATION_TIMELINESS_INDEX])
            | (u8::from(flags[PTC_TIMELINESS_INDEX]) << 1);
        out.push(byte);
    }
}

/// `store.payloads` holds block roots only, so each entry is 32 bytes.
fn put_payloads<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut roots: Vec<_> = store.payloads.iter().copied().collect();
    roots.sort_unstable();
    put_u64(out, u64_len(roots.len()));
    for root in &roots {
        put_root(out, root);
    }
}

fn put_ptc<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut roots = BTreeSet::new();
    roots.extend(store.payload_timeliness_vote.keys().copied());
    roots.extend(store.payload_data_availability_vote.keys().copied());
    put_u64(out, u64_len(roots.len()));
    for root in roots {
        put_root(out, &root);
        pack(out, store.payload_timeliness_vote.get(&root));
        pack(out, store.payload_data_availability_vote.get(&root));
    }
}

fn pack(out: &mut Vec<u8>, votes: Option<&Vec<Option<bool>>>) {
    let votes = votes.map(Vec::as_slice).unwrap_or(&[]);
    put_u64(out, u64_len(votes.len()));
    let mut packed = vec![0u8; votes.len().div_ceil(4)];
    for (index, vote) in votes.iter().enumerate() {
        let bits: u8 = match vote {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        let shift = u32::try_from((index % 4) * 2).expect("a two-bit shift fits u32");
        packed[index / 4] |= bits << shift;
    }
    out.extend_from_slice(&packed);
}

fn put_checkpoint_keys<E: Preset>(out: &mut Vec<u8>, store: &Store<E>) {
    let mut keys: Vec<_> = store.checkpoint_states.keys().copied().collect();
    keys.sort_unstable();
    put_u64(out, u64_len(keys.len()));
    for (epoch, root) in keys {
        put_u64(out, epoch);
        put_root(out, &root);
    }
}

fn put_checkpoint(out: &mut Vec<u8>, checkpoint: &Checkpoint) {
    put_u64(out, checkpoint.epoch);
    put_root(out, &checkpoint.root);
}

fn put_root(out: &mut Vec<u8>, root: &Root) {
    out.extend_from_slice(root.as_slice());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    u64::from_le_bytes(buf)
}

fn u64_len(len: usize) -> u64 {
    u64::try_from(len).expect("a length fits in u64")
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use consensus_types::Minimal;
    use state_transition::state_root;
    use state_transition::testing::{genesis_state, signed_block};

    use super::*;
    use crate::testing::{add_equivocating_index, set_latest_message};
    use crate::{get_forkchoice_store, LatestMessage};

    const VALIDATORS: usize = 64;

    fn anchor_store() -> Store<Minimal> {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; VALIDATORS]);
        state.genesis_time = 1_700_000_000;
        let mut block = signed_block::<Minimal>(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        get_forkchoice_store(state, block, NonZeroU64::new(6000).unwrap()).unwrap()
    }

    fn body(bytes: &[u8]) -> &[u8] {
        &bytes[HEADER_LEN..]
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        read_u64(&bytes[at..at + 8])
    }

    #[test]
    fn header_version_guard() {
        let store = anchor_store();
        let bytes = encode_snapshot(&store);
        let header = read_header(&bytes).unwrap();
        assert_eq!(header.schema_version, SCHEMA_VERSION);
        assert_eq!(header.epoch, get_current_store_epoch(&store));
        assert_eq!(header.anchor_root, store.anchor_root);
        assert!(read_header(&bytes[..HEADER_LEN - 1]).is_err());
        assert_eq!(
            set_header_epoch(&mut [0; HEADER_LEN - 1], 1),
            Err(PersistError::Truncated)
        );

        let mut retagged = bytes.clone();
        set_header_epoch(&mut retagged, 9).unwrap();
        let retagged_header = read_header(&retagged).unwrap();
        assert_eq!(retagged_header.epoch, 9);
        assert_eq!(retagged_header.body_sha256, header.body_sha256);

        let mut bad_hash = bytes.clone();
        let last = bad_hash.len() - 1;
        bad_hash[last] ^= 0xff;
        assert_eq!(read_header(&bad_hash), Err(PersistError::BodyHash));

        let mut bad_version = bytes;
        bad_version[..8].copy_from_slice(&99u64.to_le_bytes());
        assert_eq!(
            read_header(&bad_version),
            Err(PersistError::SchemaVersion {
                found: 99,
                supported: SCHEMA_VERSION,
            })
        );
    }

    #[test]
    fn dense_votes_are_length_prefixed() {
        let mut store = anchor_store();
        let root = Root::repeat_byte(0x11);
        let message = LatestMessage {
            slot: 3,
            root,
            payload_present: true,
        };
        set_latest_message(&mut store, 1, message);
        set_latest_message(&mut store, 70, message);
        add_equivocating_index(&mut store, 3);

        let bytes = encode_snapshot(&store);
        let body = body(&bytes);
        assert!(body.len() > BODY_PREFIX_LEN + 8 + 71 * 13);
        assert_eq!(u64_at(body, BODY_PREFIX_LEN), 71);
        let intern = u64_at(body, BODY_PREFIX_LEN + 8);
        assert_eq!(intern, 1, "one shared root is one intern entry");

        let intern_len = usize::try_from(intern).unwrap();
        let mut at = BODY_PREFIX_LEN + 16 + intern_len * 32;
        assert_eq!(u64_at(body, at), 71);
        at += 8 + 71 * 13;
        let bitmap_len = usize::try_from(u64_at(body, at)).unwrap();
        assert_eq!(bitmap_len, 71usize.div_ceil(8));
        at += 8;
        let bitmap = &body[at..at + bitmap_len];
        assert_eq!(bitmap[0] & (1 << 3), 1 << 3);
    }

    #[test]
    fn block_states_stay_out_of_the_snapshot() {
        let mut store = anchor_store();
        let first = encode_snapshot(&store);
        let root = store.anchor_root;
        store.block_states.get_mut(&root).unwrap().genesis_time = 42;
        assert_eq!(encode_snapshot(&store), first);
        store.blocks.get_mut(&root).unwrap().state_root = Root::repeat_byte(0xab);
        assert_ne!(encode_snapshot(&store), first);
    }
}

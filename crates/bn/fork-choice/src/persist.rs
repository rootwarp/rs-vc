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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU64;

use consensus_types::gloas::{
    BeaconBlock, BeaconBlockBody, BeaconState, Checkpoint, Eth1Data, ExecutionPayloadBid,
    ExecutionRequests, SignedExecutionPayloadBid, SyncAggregate,
};
use consensus_types::primitives::{Bytes32, Epoch, Root, Slot, ValidatorIndex};
use consensus_types::signing::BUILDER_INDEX_SELF_BUILD;
use sha2::{Digest, Sha256};
use ssz::BitVector;
use state_transition::signatures::G2_POINT_AT_INFINITY;
use state_transition::Preset;
use tree_hash::TreeHash;

use crate::index::Votes;
use crate::store::{
    get_current_store_epoch, get_parent_payload_status, ATTESTATION_TIMELINESS_INDEX,
    PTC_TIMELINESS_INDEX,
};
use crate::{ForkChoiceNode, LatestMessage, Store};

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

/// Why a snapshot was refused. A length error is decided before any vote array is allocated.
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
    /// A length prefix does not fit in the body, overflows, or disagrees with its section.
    ///
    /// Checked before any vote array is allocated, so a hostile `u64` length returns here.
    #[error("fork-choice snapshot length prefix does not fit the body")]
    Length,
    /// `slot_duration_ms` is zero.
    #[error("fork-choice snapshot slot duration is zero")]
    SlotDuration,
    /// The body has bytes after the last section.
    #[error("fork-choice snapshot body has trailing bytes")]
    Trailing,
    /// A latest message names a root index the intern table does not have.
    #[error("fork-choice snapshot root index is outside the intern table")]
    RootIndex,
    /// The anchor block is not in the body, or a block does not match the bytes that named it.
    #[error("fork-choice snapshot block {root:?} is missing or does not match")]
    MissingBlock {
        /// The root the snapshot or the caller named.
        root: Root,
    },
    /// A block's parent chain does not reach the anchor.
    #[error("fork-choice snapshot block {root:?} does not descend from the anchor")]
    Ancestry {
        /// The block whose walk failed.
        root: Root,
    },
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

/// Decodes a snapshot into a store.
///
/// Block bodies are shells: the snapshot stores the root, the slot, the parent, the proposer
/// and the state root. Block states and checkpoint states are empty until
/// [`install_block`], [`install_block_state`], [`install_checkpoint_state`] or [`graft`].
/// `children` and the PTC index are empty until [`rebuild_indexes`] or [`graft`].
///
/// Length prefixes are checked against the bytes still left, and against overflow, before a
/// vote array or a block map is allocated.
///
/// # Errors
///
/// A bad header, a length that does not fit, a zero slot duration, or a body that is not the
/// snapshot layout.
pub fn decode_snapshot<E: Preset>(bytes: &[u8]) -> Result<Store<E>, PersistError> {
    let header = read_header(bytes)?;
    let mut cur = Cur::new(&bytes[HEADER_LEN..]);
    let slot_duration_ms = NonZeroU64::new(cur.u64()?).ok_or(PersistError::SlotDuration)?;
    let time_ms = cur.u64()?;
    let genesis_time_ms = cur.u64()?;
    let justified_checkpoint = cur.checkpoint()?;
    let finalized_checkpoint = cur.checkpoint()?;
    let unrealized_justified_checkpoint = cur.checkpoint()?;
    let unrealized_finalized_checkpoint = cur.checkpoint()?;
    let proposer_boost_root = cur.root()?;

    let registry = cur.u64()?;
    let floor = vote_floor(registry)?;
    if floor > cur.rest() {
        return Err(PersistError::Length);
    }
    let votes = read_votes(&mut cur, registry, floor)?;
    let blocks = read_blocks(&mut cur)?;
    if !blocks.contains_key(&header.anchor_root) {
        return Err(PersistError::MissingBlock {
            root: header.anchor_root,
        });
    }
    let unrealized_justifications = read_justifications(&mut cur)?;
    let block_timeliness = read_timeliness(&mut cur)?;
    let payloads = read_payloads(&mut cur)?;
    let (payload_timeliness_vote, payload_data_availability_vote) = read_ptc(&mut cur)?;
    skip_checkpoint_keys(&mut cur)?;
    cur.finish()?;

    Ok(Store {
        slot_duration_ms,
        anchor_root: header.anchor_root,
        time_ms,
        genesis_time_ms,
        justified_checkpoint,
        finalized_checkpoint,
        unrealized_justified_checkpoint,
        unrealized_finalized_checkpoint,
        proposer_boost_root,
        votes,
        blocks,
        block_states: HashMap::new(),
        block_timeliness,
        checkpoint_states: HashMap::new(),
        unrealized_justifications,
        payloads,
        payload_timeliness_vote,
        payload_data_availability_vote,
        children: HashMap::new(),
        ptc_timely_proposals: BTreeMap::new(),
        dropped: HashMap::new(),
        forgotten: HashSet::new(),
    })
}

/// Copies the bodies, states and indexes that [`encode_snapshot`] omits from `live` onto
/// `decoded`. `decoded` and `live` must name the same anchor and the same block metadata.
///
/// # Errors
///
/// [`PersistError::MissingBlock`] when a decoded root is absent from `live`, or its slot,
/// parent, proposer or state root differs.
pub fn graft<E: Preset>(decoded: &mut Store<E>, live: &Store<E>) -> Result<(), PersistError> {
    if decoded.anchor_root != live.anchor_root {
        return Err(PersistError::MissingBlock {
            root: decoded.anchor_root,
        });
    }
    let roots: Vec<Root> = decoded.blocks.keys().copied().collect();
    for root in roots {
        let shell = &decoded.blocks[&root];
        let Some(block) = live.blocks.get(&root) else {
            return Err(PersistError::MissingBlock { root });
        };
        if block.slot != shell.slot
            || block.parent_root != shell.parent_root
            || block.proposer_index != shell.proposer_index
            || block.state_root != shell.state_root
        {
            return Err(PersistError::MissingBlock { root });
        }
        decoded.blocks.insert(root, block.clone());
        if let Some(state) = live.block_states.get(&root) {
            decoded.block_states.insert(root, state.clone());
        }
    }
    decoded
        .checkpoint_states
        .clone_from(&live.checkpoint_states);
    decoded.children.clone_from(&live.children);
    decoded
        .ptc_timely_proposals
        .clone_from(&live.ptc_timely_proposals);
    decoded.dropped.clone_from(&live.dropped);
    decoded.forgotten.clone_from(&live.forgotten);
    decoded.sync_votes();
    Ok(())
}

/// [`encode_snapshot`] then [`decode_snapshot`] then [`graft`] of the bodies the snapshot omits.
///
/// # Errors
///
/// [`decode_snapshot`] or [`graft`].
pub fn round_trip<E: Preset>(store: &Store<E>) -> Result<Store<E>, PersistError> {
    let mut decoded = decode_snapshot(&encode_snapshot(store))?;
    graft(&mut decoded, store)?;
    Ok(decoded)
}

/// Clears `store.proposer_boost_root`. A restart does not restore a boost: it is current-slot
/// only. [`decode_snapshot`] keeps the encoded boost so a round trip can check it.
pub fn clear_proposer_boost<E: Preset>(store: &mut Store<E>) {
    store.proposer_boost_root = Root::ZERO;
}

/// Replaces the shell at `root` with `block`.
///
/// `block`'s tree hash must be `root`, and its slot, parent, proposer and state root must
/// match the shell.
///
/// # Errors
///
/// [`PersistError::MissingBlock`] when `root` is absent or `block` does not match it.
pub fn install_block<E: Preset>(
    store: &mut Store<E>,
    root: Root,
    block: BeaconBlock<E>,
) -> Result<(), PersistError> {
    let Some(shell) = store.blocks.get(&root) else {
        return Err(PersistError::MissingBlock { root });
    };
    if block.tree_hash_root() != root
        || block.slot != shell.slot
        || block.parent_root != shell.parent_root
        || block.proposer_index != shell.proposer_index
        || block.state_root != shell.state_root
    {
        return Err(PersistError::MissingBlock { root });
    }
    store.blocks.insert(root, block);
    Ok(())
}

/// Stores the post-state of a block the snapshot named.
///
/// # Errors
///
/// [`PersistError::MissingBlock`] when `root` is not in the store.
pub fn install_block_state<E: Preset>(
    store: &mut Store<E>,
    root: Root,
    state: BeaconState<E>,
) -> Result<(), PersistError> {
    if !store.blocks.contains_key(&root) {
        return Err(PersistError::MissingBlock { root });
    }
    store.block_states.insert(root, state);
    Ok(())
}

/// Stores a checkpoint state and refreshes the vote balances when it is the justified one.
pub fn install_checkpoint_state<E: Preset>(
    store: &mut Store<E>,
    epoch: Epoch,
    root: Root,
    state: BeaconState<E>,
) {
    store.insert_checkpoint_state(&Checkpoint { epoch, root }, state);
}

/// Rebuilds `children` and `ptc_timely_proposals` from the real blocks, then refreshes votes.
///
/// Call this after [`install_block`] has replaced the shells. A shell bid does not carry the
/// parent payload link, so a child index built from shells is wrong.
///
/// # Errors
///
/// [`PersistError::Ancestry`] when a block's parent is not in the store.
pub fn rebuild_indexes<E: Preset>(store: &mut Store<E>) -> Result<(), PersistError> {
    store.children.clear();
    store.ptc_timely_proposals.clear();
    let mut rows: Vec<(Root, Slot, ValidatorIndex)> = store
        .blocks
        .iter()
        .map(|(root, block)| (*root, block.slot, block.proposer_index))
        .collect();
    rows.sort_unstable_by_key(|(root, slot, _)| (*slot, *root));
    let mut links = Vec::with_capacity(rows.len());
    for (root, slot, proposer) in rows {
        if store
            .block_timeliness
            .get(&root)
            .is_some_and(|flags| flags[PTC_TIMELINESS_INDEX])
        {
            store
                .ptc_timely_proposals
                .entry((slot, proposer))
                .or_default()
                .push(root);
        }
        if root == store.anchor_root {
            continue;
        }
        let block = store
            .blocks
            .get(&root)
            .ok_or(PersistError::MissingBlock { root })?
            .clone();
        let status = get_parent_payload_status(store, &block)
            .map_err(|_| PersistError::Ancestry { root })?;
        links.push((ForkChoiceNode::new(block.parent_root, status), root));
    }
    for (node, root) in links {
        store.children.entry(node).or_default().push(root);
    }
    store.sync_votes();
    Ok(())
}

/// Every block's parent walk reaches [`Store::anchor_root`]. A missing parent or a cycle fails.
///
/// # Errors
///
/// [`PersistError::Ancestry`] for the block whose walk failed.
pub fn check_ancestry<E: Preset>(store: &Store<E>) -> Result<(), PersistError> {
    let mut seen = HashSet::new();
    for root in store.blocks.keys().copied() {
        seen.clear();
        let mut current = root;
        loop {
            if current == store.anchor_root {
                break;
            }
            if !seen.insert(current) {
                return Err(PersistError::Ancestry { root });
            }
            let Some(block) = store.blocks.get(&current) else {
                return Err(PersistError::Ancestry { root });
            };
            current = block.parent_root;
        }
    }
    Ok(())
}

/// Bytes of one block row: root, state root, slot, parent root, proposer index.
const BLOCK_ROW: usize = 112;
/// Bytes of one unrealized-justification row: root and a checkpoint.
const JUSTIFICATION_ROW: usize = 72;
/// Bytes of one timeliness row: root and one flag byte.
const TIMELINESS_ROW: usize = 33;
/// Bytes of one payload root.
const PAYLOAD_ROW: usize = 32;
/// Bytes of one checkpoint key: epoch and root. The state body is not in the snapshot.
const CHECKPOINT_KEY_ROW: usize = 40;
/// Minimum bytes of one PTC entry before its packed votes: root and two length prefixes.
const PTC_ENTRY_MIN: usize = 48;

struct Cur<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn rest(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], PersistError> {
        let end = self.at.checked_add(len).ok_or(PersistError::Truncated)?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(PersistError::Truncated)?;
        self.at = end;
        Ok(slice)
    }

    fn u64(&mut self) -> Result<u64, PersistError> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(buf))
    }

    fn u32(&mut self) -> Result<u32, PersistError> {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(buf))
    }

    fn u8(&mut self) -> Result<u8, PersistError> {
        Ok(self.take(1)?[0])
    }

    fn root(&mut self) -> Result<Root, PersistError> {
        let mut buf = [0u8; 32];
        buf.copy_from_slice(self.take(32)?);
        Ok(Root::from(buf))
    }

    fn checkpoint(&mut self) -> Result<Checkpoint, PersistError> {
        Ok(Checkpoint {
            epoch: self.u64()?,
            root: self.root()?,
        })
    }

    fn finish(self) -> Result<(), PersistError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(PersistError::Trailing)
        }
    }
}

/// Minimum vote-section size after the registry length: intern count, messages, bitmap.
///
/// `u64::MAX` validators overflow `registry * 13` here, before any allocation.
fn vote_floor(registry: u64) -> Result<usize, PersistError> {
    let registry = usize::try_from(registry).map_err(|_| PersistError::Length)?;
    let messages = registry.checked_mul(13).ok_or(PersistError::Length)?;
    let bitmap = registry.div_ceil(8);
    8usize
        .checked_add(8)
        .and_then(|n| n.checked_add(messages))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(bitmap))
        .ok_or(PersistError::Length)
}

fn read_votes(cur: &mut Cur<'_>, registry: u64, floor: usize) -> Result<Votes, PersistError> {
    let intern_count = cur.u64()?;
    if intern_count >= u64::from(u32::MAX) {
        return Err(PersistError::Length);
    }
    let intern_len = usize::try_from(intern_count).map_err(|_| PersistError::Length)?;
    let intern_bytes = intern_len.checked_mul(32).ok_or(PersistError::Length)?;
    let after_intern = floor.checked_sub(8).ok_or(PersistError::Length)?;
    let needed = intern_bytes
        .checked_add(after_intern)
        .ok_or(PersistError::Length)?;
    if needed > cur.rest() {
        return Err(PersistError::Length);
    }
    let mut roots = Vec::with_capacity(intern_len);
    for _ in 0..intern_len {
        roots.push(cur.root()?);
    }
    if cur.u64()? != registry {
        return Err(PersistError::Length);
    }
    let mut votes = Votes::default();
    for index in 0..registry {
        let slot = cur.u64()?;
        let root_index = cur.u32()?;
        let flag = cur.u8()?;
        if root_index == u32::MAX {
            if flag != 0 {
                return Err(PersistError::Length);
            }
            continue;
        }
        if flag > 1 {
            return Err(PersistError::Length);
        }
        let root = roots
            .get(usize::try_from(root_index).map_err(|_| PersistError::RootIndex)?)
            .copied()
            .ok_or(PersistError::RootIndex)?;
        votes.set(
            index,
            LatestMessage {
                slot,
                root,
                payload_present: flag == 1,
            },
        );
    }
    let registry_usize = usize::try_from(registry).map_err(|_| PersistError::Length)?;
    let bitmap_len = usize::try_from(cur.u64()?).map_err(|_| PersistError::Length)?;
    if bitmap_len != registry_usize.div_ceil(8) {
        return Err(PersistError::Length);
    }
    let bitmap = cur.take(bitmap_len)?;
    for index in 0..registry_usize {
        let shift = u32::try_from(index % 8).map_err(|_| PersistError::Length)?;
        if bitmap[index / 8] & (1u8 << shift) != 0 {
            votes.equivocate(u64::try_from(index).map_err(|_| PersistError::Length)?);
        }
    }
    Ok(votes)
}

/// `count * each` must fit in the bytes still left, before `with_capacity(count)`.
fn read_count(cur: &mut Cur<'_>, each: usize) -> Result<usize, PersistError> {
    let count = usize::try_from(cur.u64()?).map_err(|_| PersistError::Length)?;
    let bytes = count.checked_mul(each).ok_or(PersistError::Length)?;
    if bytes > cur.rest() {
        return Err(PersistError::Length);
    }
    Ok(count)
}

fn read_blocks<E: Preset>(
    cur: &mut Cur<'_>,
) -> Result<HashMap<Root, BeaconBlock<E>>, PersistError> {
    let count = read_count(cur, BLOCK_ROW)?;
    let mut blocks = HashMap::with_capacity(count);
    for _ in 0..count {
        let root = cur.root()?;
        let state_root = cur.root()?;
        let slot = cur.u64()?;
        let parent = cur.root()?;
        let proposer = cur.u64()?;
        if blocks
            .insert(root, shell_block(slot, proposer, parent, state_root))
            .is_some()
        {
            return Err(PersistError::Length);
        }
    }
    Ok(blocks)
}

fn read_justifications(cur: &mut Cur<'_>) -> Result<HashMap<Root, Checkpoint>, PersistError> {
    let count = read_count(cur, JUSTIFICATION_ROW)?;
    let mut rows = HashMap::with_capacity(count);
    for _ in 0..count {
        let root = cur.root()?;
        if rows.insert(root, cur.checkpoint()?).is_some() {
            return Err(PersistError::Length);
        }
    }
    Ok(rows)
}

fn read_timeliness(cur: &mut Cur<'_>) -> Result<HashMap<Root, [bool; 2]>, PersistError> {
    let count = read_count(cur, TIMELINESS_ROW)?;
    let mut rows = HashMap::with_capacity(count);
    for _ in 0..count {
        let root = cur.root()?;
        let flags = cur.u8()?;
        if flags > 0b11 {
            return Err(PersistError::Length);
        }
        if rows
            .insert(root, [flags & 1 != 0, flags & 2 != 0])
            .is_some()
        {
            return Err(PersistError::Length);
        }
    }
    Ok(rows)
}

fn read_payloads(cur: &mut Cur<'_>) -> Result<HashSet<Root>, PersistError> {
    let count = read_count(cur, PAYLOAD_ROW)?;
    let mut roots = HashSet::with_capacity(count);
    for _ in 0..count {
        if !roots.insert(cur.root()?) {
            return Err(PersistError::Length);
        }
    }
    Ok(roots)
}

type VoteMap = HashMap<Root, Vec<Option<bool>>>;

fn read_ptc(cur: &mut Cur<'_>) -> Result<(VoteMap, VoteMap), PersistError> {
    let count = usize::try_from(cur.u64()?).map_err(|_| PersistError::Length)?;
    let min = count
        .checked_mul(PTC_ENTRY_MIN)
        .ok_or(PersistError::Length)?;
    if min > cur.rest() {
        return Err(PersistError::Length);
    }
    let mut timely = HashMap::with_capacity(count);
    let mut availability = HashMap::with_capacity(count);
    for _ in 0..count {
        let root = cur.root()?;
        let timely_votes = unpack_votes(cur)?;
        let availability_votes = unpack_votes(cur)?;
        if timely.insert(root, timely_votes).is_some() {
            return Err(PersistError::Length);
        }
        availability.insert(root, availability_votes);
    }
    Ok((timely, availability))
}

fn unpack_votes(cur: &mut Cur<'_>) -> Result<Vec<Option<bool>>, PersistError> {
    let len = usize::try_from(cur.u64()?).map_err(|_| PersistError::Length)?;
    let nbytes = len.div_ceil(4);
    if nbytes > cur.rest() {
        return Err(PersistError::Length);
    }
    let packed = cur.take(nbytes)?;
    let mut votes = Vec::with_capacity(len);
    for index in 0..len {
        let shift = u32::try_from((index % 4) * 2).map_err(|_| PersistError::Length)?;
        let bits = (packed[index / 4] >> shift) & 0b11;
        votes.push(match bits {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            _ => return Err(PersistError::Length),
        });
    }
    Ok(votes)
}

fn skip_checkpoint_keys(cur: &mut Cur<'_>) -> Result<(), PersistError> {
    let count = read_count(cur, CHECKPOINT_KEY_ROW)?;
    let bytes = count
        .checked_mul(CHECKPOINT_KEY_ROW)
        .ok_or(PersistError::Length)?;
    cur.take(bytes)?;
    Ok(())
}

/// A placeholder block. Its own tree hash is not the snapshot key: [`install_block`] replaces
/// it with the block whose hash is that key.
fn shell_block<E: Preset>(
    slot: Slot,
    proposer: ValidatorIndex,
    parent: Root,
    state_root: Root,
) -> BeaconBlock<E> {
    BeaconBlock {
        slot,
        proposer_index: proposer,
        parent_root: parent,
        state_root,
        body: BeaconBlockBody {
            randao_reveal: [0; 96],
            eth1_data: Eth1Data {
                deposit_root: Root::ZERO,
                deposit_count: 0,
                block_hash: Root::ZERO,
            },
            graffiti: Bytes32::ZERO,
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: Default::default(),
            deposits: Default::default(),
            voluntary_exits: Default::default(),
            sync_aggregate: SyncAggregate {
                sync_committee_bits: BitVector::new(),
                sync_committee_signature: G2_POINT_AT_INFINITY,
            },
            bls_to_execution_changes: Default::default(),
            signed_execution_payload_bid: SignedExecutionPayloadBid {
                message: ExecutionPayloadBid {
                    slot,
                    builder_index: BUILDER_INDEX_SELF_BUILD,
                    ..Default::default()
                },
                signature: G2_POINT_AT_INFINITY,
            },
            payload_attestations: Default::default(),
            parent_execution_requests: ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: Default::default(),
                builder_exits: Default::default(),
            },
        },
    }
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

    #[test]
    fn hostile_registry_is_refused_before_allocation() {
        let bytes = encode_snapshot(&anchor_store());
        let mut hostile = bytes.clone();
        let at = HEADER_LEN + BODY_PREFIX_LEN;
        hostile[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let digest = Sha256::digest(&hostile[HEADER_LEN..]);
        hostile[48..HEADER_LEN].copy_from_slice(&digest);
        assert_eq!(
            decode_snapshot::<Minimal>(&hostile).unwrap_err(),
            PersistError::Length
        );
    }

    fn rehash(bytes: &mut [u8]) {
        let digest = Sha256::digest(&bytes[HEADER_LEN..]);
        bytes[48..HEADER_LEN].copy_from_slice(&digest);
    }

    #[test]
    fn slot_duration_zero_and_trailing_bytes_are_refused() {
        let bytes = encode_snapshot(&anchor_store());
        let mut zero = bytes.clone();
        zero[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&0u64.to_le_bytes());
        rehash(&mut zero);
        assert_eq!(
            decode_snapshot::<Minimal>(&zero).unwrap_err(),
            PersistError::SlotDuration
        );

        let mut trailing = bytes;
        trailing.push(0xab);
        rehash(&mut trailing);
        assert_eq!(
            decode_snapshot::<Minimal>(&trailing).unwrap_err(),
            PersistError::Trailing
        );
    }

    #[test]
    fn round_trip_keeps_head_and_checkpoints() {
        let mut store = anchor_store();
        let root = store.anchor_root;
        store.proposer_boost_root = root;
        set_latest_message(
            &mut store,
            1,
            LatestMessage {
                slot: 3,
                root,
                payload_present: true,
            },
        );
        let restored = round_trip(&store).unwrap();
        assert_eq!(restored.proposer_boost_root(), store.proposer_boost_root());
        // The anchor's parent is not in the store, so a boost on the anchor cannot be weighed.
        // A restart clears the boost. Compare heads after that clear.
        clear_proposer_boost(&mut store);
        let mut weighed = restored;
        clear_proposer_boost(&mut weighed);
        assert_eq!(
            crate::get_head(&weighed).unwrap(),
            crate::get_head(&store).unwrap()
        );
        assert_eq!(weighed.justified_checkpoint(), store.justified_checkpoint());
        assert_eq!(weighed.finalized_checkpoint(), store.finalized_checkpoint());
        assert_eq!(weighed.proposer_boost_root(), Root::ZERO);
        assert_eq!(weighed.latest_message(1), store.latest_message(1));
        assert_eq!(weighed.time_ms(), store.time_ms());
        assert_eq!(weighed.genesis_time_ms(), store.genesis_time_ms());
        assert_eq!(
            weighed.block_state(root).unwrap().genesis_time,
            store.block_state(root).unwrap().genesis_time
        );
    }
}

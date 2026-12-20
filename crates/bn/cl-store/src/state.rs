//! Beacon state sub-resources from the `states` table cl-chain writes (#1539).
//!
//! A row is one snappy SSZ `BeaconState`, keyed by `epoch ‖ state_root`, written when a block
//! opens an epoch. It is decoded as the fork of its slot. A slot is answered only when its
//! canonical block is stored and that block's `state_root` is a row. A non-epoch slot has no
//! snapshot, and neither does an epoch whose row was not written: both are
//! [`ReadError::NotFound`]. This module does not build a state the table does not hold.
//! `justified` is the head snapshot's `current_justified_checkpoint`; with no head snapshot it
//! is not found either.

use consensus_types::forked::BeaconState;
use consensus_types::gloas::{Checkpoint, Fork, Validator};
use consensus_types::{EthSpec, ForkSchedule, Mainnet, Minimal};
use store_schema::keys::Root;
use store_schema::stamp::Stamp;
use tree_hash::TreeHash;

use crate::reader::{Deadline, ReadError, Reader, Snapshot};
use crate::stamp::MAX_JSON_BYTES;

/// A beacon-API row is at most this many JSON bytes. The same ceiling cl-api budgets.
pub(crate) const ROW_JSON_CEILING: usize = 640;
/// Snappy must not claim more uncompressed bytes than the proto's 1 GiB state bound.
const MAX_STATE_SSZ: usize = 1 << 30;
/// The most bytes that one compressed byte can stand for, rounded up: the densest snappy element is
/// a 3-byte copy of 64 bytes. The same bound as cl-chain's `persist::state_snapshot`.
const MAX_SNAPPY_RATIO: usize = 22;
/// `SignedBeaconBlock` SSZ: message offset 100, then slot, proposer, parent, state root.
const STATE_ROOT_AT: usize = 148;

/// Which stored state a `GetState` asks for.
#[derive(Clone, Copy)]
pub(crate) enum StateRef {
    Head,
    Finalized,
    Justified,
    Genesis,
    Slot(u64),
    /// A state root.
    StateRoot(Root),
    /// A block root. The block's `state_root` selects the row.
    BlockRoot(Root),
}

/// The sub-resource. An empty path is refused before the read: full SSZ is not unary.
#[derive(Clone, Copy)]
pub(crate) enum View {
    Root,
    Fork,
    Finality,
    Validators,
}

/// One validator id from `params_json`.
#[derive(Clone)]
pub(crate) enum ValId {
    Index(u64),
    Pubkey([u8; 48]),
}

/// Validator ids and statuses. Empty lists mean no filter.
pub(crate) struct Filter {
    pub ids: Vec<ValId>,
    pub statuses: Vec<String>,
}

/// One `GetState` read.
pub(crate) struct Ask {
    pub id: StateRef,
    pub view: View,
    pub filter: Filter,
    pub spe: u64,
    /// The link's fork schedule. The row is decoded as the fork of its slot.
    pub schedule: ForkSchedule,
}

/// JSON the beacon routes decode, and whether the state is proven finalized.
#[derive(Debug)]
pub(crate) struct StateBody {
    pub json: Vec<u8>,
    pub finalized: bool,
}

struct Loaded {
    epoch: u64,
    root: Root,
    block_slot: Option<u64>,
    compressed: Vec<u8>,
}

/// The sub-resource `ask` names, from the stamped snapshot.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::Overloaded`] when the
/// validator JSON would pass 16 MiB, and [`ReadError::Internal`] when a stored row is corrupt.
pub(crate) fn read(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<crate::reader::Stamped<StateBody>, ReadError> {
    let spe = preset_len(ask.spe)?;
    reader.read(deadline, |snap, stamp| load(snap, stamp, ask, spe))
}

/// The stored SSZ of `ask`, from one stamped read. The row is inflated and checked, then the
/// bytes are returned. A snapshot the table does not hold is [`ReadError::NotFound`].
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, and [`ReadError::Internal`] when a
/// stored row is corrupt or larger than [`MAX_STATE_SSZ`].
pub(crate) fn read_ssz(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<crate::reader::Stamped<SszBody>, ReadError> {
    let spe = preset_len(ask.spe)?;
    reader.read(deadline, |snap, stamp| load_ssz(snap, stamp, ask, spe))
}

/// Inflated SSZ of one stored snapshot.
pub(crate) struct SszBody {
    pub ssz: Vec<u8>,
    pub slot: u64,
    pub root: Root,
    pub finalized: bool,
}

fn load_ssz(snap: &Snapshot<'_>, stamp: &Stamp, ask: &Ask, spe: u64) -> Result<SszBody, ReadError> {
    let Loaded {
        epoch,
        root,
        block_slot,
        compressed,
    } = locate(snap, stamp, ask, spe)?;
    let raw = inflate(&compressed)?;
    drop(compressed);
    if raw.len() > MAX_STATE_SSZ {
        return Err(ReadError::Internal);
    }
    let slot = check_raw(&raw, root, spe, &ask.schedule)?;
    if block_slot.is_some_and(|block_slot| block_slot != slot) || slot / spe != epoch {
        return Err(ReadError::Internal);
    }
    Ok(SszBody {
        ssz: raw,
        slot,
        root,
        finalized: proven(snap, stamp, slot, root)?,
    })
}

fn check_raw(
    raw: &[u8],
    expect: Root,
    spe: u64,
    schedule: &ForkSchedule,
) -> Result<u64, ReadError> {
    match spe {
        8 => check_preset::<Minimal>(raw, expect, schedule),
        _ => check_preset::<Mainnet>(raw, expect, schedule),
    }
}

fn check_preset<E: EthSpec>(
    raw: &[u8],
    expect: Root,
    schedule: &ForkSchedule,
) -> Result<u64, ReadError> {
    let mut state =
        BeaconState::<E>::from_ssz_bytes_by_slot(raw, schedule).map_err(|_| ReadError::Internal)?;
    if let BeaconState::Gloas(state) = &mut state {
        state.apply_updates().map_err(|_| ReadError::Internal)?;
    }
    if state.tree_hash_root().0 != expect {
        return Err(ReadError::Internal);
    }
    Ok(state.slot())
}

fn preset_len(spe: u64) -> Result<u64, ReadError> {
    match spe {
        8 | 32 => Ok(spe),
        // The link's preset is Minimal or Mainnet. Anything else is not a state we can read.
        _ => Err(ReadError::Internal),
    }
}

fn load(snap: &Snapshot<'_>, stamp: &Stamp, ask: &Ask, spe: u64) -> Result<StateBody, ReadError> {
    let Loaded {
        epoch,
        root,
        block_slot,
        compressed,
    } = locate(snap, stamp, ask, spe)?;
    let raw = inflate(&compressed)?;
    drop(compressed);
    let (json, slot) = render(raw, root, ask)?;
    if block_slot.is_some_and(|block_slot| block_slot != slot) || slot / spe != epoch {
        return Err(ReadError::Internal);
    }
    Ok(StateBody {
        json,
        finalized: proven(snap, stamp, slot, root)?,
    })
}

fn locate(snap: &Snapshot<'_>, stamp: &Stamp, ask: &Ask, spe: u64) -> Result<Loaded, ReadError> {
    match ask.id {
        StateRef::StateRoot(root) => {
            let epoch = snap.find_state_epoch(&root)?.ok_or(ReadError::NotFound)?;
            let compressed = snap.state_bytes(epoch, &root)?.ok_or(ReadError::Internal)?;
            Ok(Loaded {
                epoch,
                root,
                block_slot: None,
                compressed,
            })
        }
        StateRef::Justified => justified(snap, stamp, ask),
        StateRef::Head => hit_of_block(snap, stamp.head_root, spe),
        StateRef::Finalized => hit_of_block(snap, stamp.finalized_root, spe),
        StateRef::Genesis => hit_of_block(
            snap,
            snap.canonical_at(stamp, 0)?.ok_or(ReadError::NotFound)?,
            spe,
        ),
        StateRef::Slot(slot) => hit_of_block(
            snap,
            snap.canonical_at(stamp, slot)?.ok_or(ReadError::NotFound)?,
            spe,
        ),
        StateRef::BlockRoot(root) => hit_of_block(snap, root, spe),
    }
}

/// The head snapshot's justified checkpoint is a block root. No head row means the checkpoint
/// is not in the store, so justified is not found rather than guessed from another snapshot.
/// Both forks expose the fields a beacon sub-resource reads.
macro_rules! on_state {
    ($state:expr, |$s:ident| $body:expr) => {
        match $state {
            BeaconState::Fulu($s) => $body,
            BeaconState::Gloas($s) => $body,
        }
    };
}

fn justified(snap: &Snapshot<'_>, stamp: &Stamp, ask: &Ask) -> Result<Loaded, ReadError> {
    let head = hit_of_block(snap, stamp.head_root, ask.spe)?;
    let raw = inflate(&head.compressed)?;
    let expect = head.root;
    drop(head);
    let block = justified_block(ask.spe, raw, expect, &ask.schedule)?;
    hit_of_block(snap, block, ask.spe)
}

fn justified_block(
    spe: u64,
    raw: Vec<u8>,
    expect: Root,
    schedule: &ForkSchedule,
) -> Result<Root, ReadError> {
    let root = match spe {
        8 => {
            let state = open_state::<Minimal>(raw, expect, schedule)?;
            on_state!(&state, |s| s.current_justified_checkpoint.root.0)
        }
        _ => {
            let state = open_state::<Mainnet>(raw, expect, schedule)?;
            on_state!(&state, |s| s.current_justified_checkpoint.root.0)
        }
    };
    Ok(root)
}

fn hit_of_block(snap: &Snapshot<'_>, block_root: Root, spe: u64) -> Result<Loaded, ReadError> {
    let Some(block) = snap.stored(&block_root)? else {
        return Err(ReadError::NotFound);
    };
    let root = block_state_root(&block.ssz)?;
    let epoch = block.slot / spe;
    let Some(compressed) = snap.state_bytes(epoch, &root)? else {
        return Err(ReadError::NotFound);
    };
    Ok(Loaded {
        epoch,
        root,
        block_slot: Some(block.slot),
        compressed,
    })
}

fn block_state_root(ssz: &[u8]) -> Result<Root, ReadError> {
    let offset = ssz.get(..4).ok_or(ReadError::Internal)?;
    let offset = u32::from_le_bytes(offset.try_into().map_err(|_| ReadError::Internal)?);
    if offset != 100 {
        return Err(ReadError::Internal);
    }
    let bytes = ssz
        .get(STATE_ROOT_AT..STATE_ROOT_AT + 32)
        .ok_or(ReadError::Internal)?;
    bytes.try_into().map_err(|_| ReadError::Internal)
}

/// The declared length of a row, which is what [`inflate`] allocates. A length that the row cannot
/// hold is refused, so a short corrupt row does not allocate up to [`MAX_STATE_SSZ`].
fn inflated_len(compressed: &[u8]) -> Result<usize, ReadError> {
    let len = snap::raw::decompress_len(compressed).map_err(|_| ReadError::Internal)?;
    if len > MAX_STATE_SSZ.min(compressed.len().saturating_mul(MAX_SNAPPY_RATIO)) {
        return Err(ReadError::Internal);
    }
    Ok(len)
}

fn inflate(compressed: &[u8]) -> Result<Vec<u8>, ReadError> {
    let mut ssz = zeroed(inflated_len(compressed)?)?;
    let len = snap::raw::Decoder::new()
        .decompress(compressed, &mut ssz)
        .map_err(|_| ReadError::Internal)?;
    // A short output would leave zero bytes at the end of the state.
    if len != ssz.len() {
        return Err(ReadError::Internal);
    }
    Ok(ssz)
}

/// `len` zero bytes. With no memory for them it is an error, not an abort of the process.
fn zeroed(len: usize) -> Result<Vec<u8>, ReadError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| ReadError::Internal)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

fn render(raw: Vec<u8>, root: Root, ask: &Ask) -> Result<(Vec<u8>, u64), ReadError> {
    match ask.spe {
        8 => render_preset::<Minimal>(raw, root, ask),
        _ => render_preset::<Mainnet>(raw, root, ask),
    }
}

fn render_preset<E: EthSpec>(
    raw: Vec<u8>,
    root: Root,
    ask: &Ask,
) -> Result<(Vec<u8>, u64), ReadError> {
    let state = open_state::<E>(raw, root, &ask.schedule)?;
    let slot = state.slot();
    let json = on_state!(&state, |s| {
        match ask.view {
            View::Root => Ok(root_json(root)),
            View::Fork => Ok(fork_json(&s.fork)),
            View::Finality => Ok(finality_json(
                &s.previous_justified_checkpoint,
                &s.current_justified_checkpoint,
                &s.finalized_checkpoint,
            )),
            View::Validators => validators_json(
                s.slot,
                E::slots_per_epoch(),
                s.validators.len(),
                |index| s.validators.get(index),
                |index| s.balances.get(index).copied(),
                &ask.filter,
            ),
        }
    })?;
    Ok((json, slot))
}

/// A row that does not decode as the fork of its slot, or whose hash is not the key, is an
/// error. It is not served as a state. `raw` is dropped once the state exists.
fn open_state<E: EthSpec>(
    raw: Vec<u8>,
    expect: Root,
    schedule: &ForkSchedule,
) -> Result<BeaconState<E>, ReadError> {
    let mut state = BeaconState::<E>::from_ssz_bytes_by_slot(&raw, schedule)
        .map_err(|_| ReadError::Internal)?;
    drop(raw);
    if let BeaconState::Gloas(state) = &mut state {
        state.apply_updates().map_err(|_| ReadError::Internal)?;
    }
    if state.tree_hash_root().0 != expect {
        return Err(ReadError::Internal);
    }
    Ok(state)
}

/// True only when the finalized slot index proves this state is the canonical post-state at
/// `slot`. Below the index floor nothing is proven and the flag is false: only a lookup by block root
/// or by state root comes here with such a slot, because one by slot is `Unavailable`.
fn proven(snap: &Snapshot<'_>, stamp: &Stamp, slot: u64, root: Root) -> Result<bool, ReadError> {
    if slot > stamp.finalized_slot || !snap.indexed(slot)? {
        return Ok(false);
    }
    let Some(block_root) = snap.indexed_root(slot)? else {
        return Ok(false);
    };
    let Some(block) = snap.stored(&block_root)? else {
        return Err(ReadError::Internal);
    };
    Ok(block_state_root(&block.ssz)? == root)
}

fn root_json(root: Root) -> Vec<u8> {
    format!(r#"{{"data":{{"root":"{}"}}}}"#, hex_bytes(&root)).into_bytes()
}

fn fork_json(fork: &Fork) -> Vec<u8> {
    format!(
        r#"{{"data":{{"previous_version":"{}","current_version":"{}","epoch":"{}"}}}}"#,
        hex_bytes(&fork.previous_version),
        hex_bytes(&fork.current_version),
        fork.epoch,
    )
    .into_bytes()
}

fn finality_json(previous: &Checkpoint, current: &Checkpoint, finalized: &Checkpoint) -> Vec<u8> {
    format!(
        r#"{{"data":{{"previous_justified":{},"current_justified":{},"finalized":{}}}}}"#,
        checkpoint_json(previous),
        checkpoint_json(current),
        checkpoint_json(finalized),
    )
    .into_bytes()
}

fn checkpoint_json(checkpoint: &Checkpoint) -> String {
    format!(
        r#"{{"epoch":"{}","root":"{}"}}"#,
        checkpoint.epoch,
        hex_bytes(&checkpoint.root.0)
    )
}

fn validators_json<'v>(
    slot: u64,
    slots_per_epoch: u64,
    count: usize,
    validator_at: impl Fn(usize) -> Option<&'v Validator>,
    balance_at: impl Fn(usize) -> Option<u64>,
    filter: &Filter,
) -> Result<Vec<u8>, ReadError> {
    // A status filter does not shrink the bound: a partial list is not a successful read.
    if filter.ids.is_empty() && unfiltered_exceeds(count) {
        return Err(ReadError::Overloaded);
    }
    let epoch = slot / slots_per_epoch.max(1);
    let mut out = Vec::from(&b"{\"data\":["[..]);
    let mut emitted = false;
    let mut seen = Vec::new();
    let indexes: Vec<usize> = if filter.ids.is_empty() {
        (0..count).collect()
    } else {
        let mut found = Vec::new();
        for id in &filter.ids {
            let Some(index) = index_of(count, &validator_at, id)? else {
                continue;
            };
            if seen.contains(&index) {
                continue;
            }
            seen.push(index);
            found.push(index);
        }
        found
    };
    for index in indexes {
        let validator = validator_at(index).ok_or(ReadError::Internal)?;
        let balance = balance_at(index).ok_or(ReadError::Internal)?;
        let status = status_of(validator, balance, epoch);
        if !filter.statuses.is_empty()
            && !filter.statuses.iter().any(|item| status_in(status, item))
        {
            continue;
        }
        if emitted {
            out.push(b',');
        }
        emitted = true;
        push_row(&mut out, index, balance, status, validator);
    }
    out.extend_from_slice(b"]}");
    if out.len() > MAX_JSON_BYTES {
        return Err(ReadError::Overloaded);
    }
    Ok(out)
}

fn unfiltered_exceeds(count: usize) -> bool {
    count.saturating_mul(ROW_JSON_CEILING) > MAX_JSON_BYTES
}

/// One JSON chunk of an unfiltered validator list. 32 rows at the 640-byte ceiling is 20480.
pub(crate) const VALIDATOR_CHUNK_ROWS: usize = 32;
/// `GetValidatorsResponseBody.chunk` max. A chunk past this is an internal error, not a split.
pub(crate) const VALIDATOR_CHUNK_MAX: usize = 65_536;

/// The stamp and the state a validator stream was opened from.
#[derive(Clone, Copy)]
pub(crate) struct ValidatorHead {
    pub stamp: Stamp,
    pub finalized: bool,
    pub slot: u64,
    pub root: Root,
}

enum Held {
    Minimal(Box<BeaconState<Minimal>>),
    Mainnet(Box<BeaconState<Mainnet>>),
}

/// A decoded snapshot, after the compressed bytes and the raw SSZ are dropped.
pub(crate) struct OpenedValidators {
    head: ValidatorHead,
    state: Held,
}

impl OpenedValidators {
    pub(crate) fn head(&self) -> ValidatorHead {
        self.head
    }

    /// Emits the list, one chunk at a time. `stop_after` of `Some(0)` fails before a chunk.
    /// `Some(n)` fails once `n` chunks have been emitted and validators remain.
    ///
    /// # Errors
    ///
    /// [`ReadError::Overloaded`] at the stop, [`ReadError::DeadlineExceeded`] before a chunk
    /// (the stream bound, not the 2 s open), [`ReadError::Internal`] when a chunk would pass
    /// [`VALIDATOR_CHUNK_MAX`].
    pub(crate) fn write(
        &self,
        deadline: &Deadline,
        stop_after: Option<usize>,
        emit: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        if stop_after == Some(0) {
            return Err(ReadError::Overloaded);
        }
        match &self.state {
            Held::Minimal(state) => emit_rows(
                state,
                self.head.slot,
                Minimal::slots_per_epoch(),
                deadline,
                stop_after,
                emit,
            ),
            Held::Mainnet(state) => emit_rows(
                state,
                self.head.slot,
                Mainnet::slots_per_epoch(),
                deadline,
                stop_after,
                emit,
            ),
        }
    }
}

/// The snapshot `ask` names, decoded once. The read transaction ends before the caller emits.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, and [`ReadError::Internal`] when a
/// stored row is corrupt.
pub(crate) fn open_validators(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<OpenedValidators, ReadError> {
    match preset_len(ask.spe)? {
        8 => Ok(pack(
            load_validators::<Minimal>(reader, ask, deadline)?,
            |state| Held::Minimal(Box::new(state)),
        )),
        _ => Ok(pack(
            load_validators::<Mainnet>(reader, ask, deadline)?,
            |state| Held::Mainnet(Box::new(state)),
        )),
    }
}

type LoadedValidators<E> = crate::reader::Stamped<(BeaconState<E>, Root, u64, bool)>;

fn pack<E: EthSpec>(
    loaded: LoadedValidators<E>,
    hold: impl FnOnce(BeaconState<E>) -> Held,
) -> OpenedValidators {
    let (state, root, slot, finalized) = loaded.value;
    OpenedValidators {
        head: ValidatorHead {
            stamp: loaded.stamp,
            finalized,
            slot,
            root,
        },
        state: hold(state),
    }
}

fn load_validators<E: EthSpec>(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<LoadedValidators<E>, ReadError> {
    reader.read(deadline, |snap, stamp| {
        let Loaded {
            epoch,
            root,
            block_slot,
            compressed,
        } = locate(snap, stamp, ask, E::slots_per_epoch())?;
        let raw = inflate(&compressed)?;
        drop(compressed);
        let state = open_state::<E>(raw, root, &ask.schedule)?;
        let slot = state.slot();
        if block_slot.is_some_and(|block_slot| block_slot != slot)
            || slot / E::slots_per_epoch() != epoch
        {
            return Err(ReadError::Internal);
        }
        let finalized = proven(snap, stamp, slot, root)?;
        Ok((state, root, slot, finalized))
    })
}

fn emit_rows<E: EthSpec>(
    state: &BeaconState<E>,
    slot: u64,
    spe: u64,
    deadline: &Deadline,
    stop_after: Option<usize>,
    mut emit: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
) -> Result<(), ReadError> {
    let count = on_state!(state, |inner| inner.validators.len());
    if count == 0 {
        // One empty chunk so the body still carries ReadMeta. A stream of only hello is not
        // an empty list.
        deadline.check()?;
        return emit(Vec::new());
    }
    let epoch = slot / spe.max(1);
    let mut index = 0;
    let mut sent = 0usize;
    let mut lead = false;
    while index < count {
        deadline.check()?;
        if stop_after.is_some_and(|stop| sent >= stop) {
            return Err(ReadError::Overloaded);
        }
        let end = (index + VALIDATOR_CHUNK_ROWS).min(count);
        let bytes = validator_chunk(state, index, end, epoch, lead)?;
        if bytes.len() > VALIDATOR_CHUNK_MAX {
            return Err(ReadError::Internal);
        }
        emit(bytes)?;
        sent += 1;
        lead = true;
        index = end;
    }
    Ok(())
}

/// Rows `[start, end)` as one JSON fragment. `lead` puts a comma before the first row.
fn validator_chunk<E: EthSpec>(
    state: &BeaconState<E>,
    start: usize,
    end: usize,
    epoch: u64,
    lead: bool,
) -> Result<Vec<u8>, ReadError> {
    on_state!(state, |inner| {
        let mut out = Vec::with_capacity((end - start) * ROW_JSON_CEILING);
        for index in start..end {
            if lead || index > start {
                out.push(b',');
            }
            let validator = inner.validators.get(index).ok_or(ReadError::Internal)?;
            let balance = inner
                .balances
                .get(index)
                .copied()
                .ok_or(ReadError::Internal)?;
            let status = status_of(validator, balance, epoch);
            push_row(&mut out, index, balance, status, validator);
        }
        Ok(out)
    })
}

fn index_of<'v>(
    count: usize,
    validator_at: &impl Fn(usize) -> Option<&'v Validator>,
    id: &ValId,
) -> Result<Option<usize>, ReadError> {
    match id {
        ValId::Index(index) => Ok(usize::try_from(*index).ok().filter(|index| *index < count)),
        ValId::Pubkey(pubkey) => {
            for index in 0..count {
                let validator = validator_at(index).ok_or(ReadError::Internal)?;
                if &validator.pubkey == pubkey {
                    return Ok(Some(index));
                }
            }
            Ok(None)
        }
    }
}

/// Beacon-API status, in the order lighthouse uses.
fn status_of(validator: &Validator, balance: u64, epoch: u64) -> &'static str {
    let far = consensus_types::primitives::FAR_FUTURE_EPOCH;
    if validator.activation_epoch > epoch {
        if validator.activation_eligibility_epoch == far {
            "pending_initialized"
        } else {
            "pending_queued"
        }
    } else if validator.exit_epoch > epoch {
        if validator.slashed {
            "active_slashed"
        } else if validator.exit_epoch == far {
            "active_ongoing"
        } else {
            "active_exiting"
        }
    } else if validator.withdrawable_epoch > epoch {
        if validator.slashed {
            "exited_slashed"
        } else {
            "exited_unslashed"
        }
    } else if balance > 0 {
        "withdrawal_possible"
    } else {
        "withdrawal_done"
    }
}

fn status_in(status: &str, filter: &str) -> bool {
    status == filter
        || match filter {
            "pending" => status.starts_with("pending_"),
            "active" => status.starts_with("active_"),
            "exited" => status.starts_with("exited_"),
            "withdrawal" => status.starts_with("withdrawal_"),
            _ => false,
        }
}

fn push_row(out: &mut Vec<u8>, index: usize, balance: u64, status: &str, validator: &Validator) {
    let index = u64::try_from(index).expect("validator index fits in u64");
    let row = format!(
        r#"{{"index":"{index}","balance":"{balance}","status":"{status}","validator":{{"pubkey":"{pubkey}","withdrawal_credentials":"{creds}","effective_balance":"{effective}","slashed":{slashed},"activation_eligibility_epoch":"{elig}","activation_epoch":"{act}","exit_epoch":"{exit}","withdrawable_epoch":"{with}"}}}}"#,
        pubkey = hex_bytes(&validator.pubkey),
        creds = hex_bytes(&validator.withdrawal_credentials.0),
        effective = validator.effective_balance,
        slashed = validator.slashed,
        elig = validator.activation_eligibility_epoch,
        act = validator.activation_epoch,
        exit = validator.exit_epoch,
        with = validator.withdrawable_epoch,
    );
    out.extend_from_slice(row.as_bytes());
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Chain;
    use crate::reader::BlockRef;
    use crate::testkit::deadline;

    fn ask(id: StateRef, view: View) -> Ask {
        Ask {
            id,
            view,
            filter: Filter {
                ids: Vec::new(),
                statuses: Vec::new(),
            },
            spe: 8,
            schedule: *crate::fixture::minimal_link().schedule(),
        }
    }

    #[test]
    fn a_fulu_slot_state_is_served() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = fetch(&chain, StateRef::Slot(8), View::Root).expect("fulu slot");
        assert_eq!(json_root(&root), hex_bytes(&chain.epoch_state));
    }

    #[test]
    fn a_gloas_state_at_a_fulu_slot_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = chain.store_gloas_at_fulu_slot();
        assert_eq!(
            fetch(&chain, StateRef::StateRoot(root), View::Root).unwrap_err(),
            ReadError::Internal
        );
    }

    #[test]
    fn a_state_with_no_memory_for_it_is_an_error() {
        assert_eq!(zeroed(3), Ok(vec![0; 3]));
        // More than an allocation can have, so it fails on each host.
        assert_eq!(zeroed(usize::MAX), Err(ReadError::Internal));
    }

    #[test]
    fn a_length_that_the_row_cannot_hold_is_refused_before_the_allocation() {
        // One varint byte of length: 22 bytes is the most that a one-byte row can declare.
        assert_eq!(inflated_len(&[22]), Ok(22));
        assert_eq!(inflated_len(&[23]), Err(ReadError::Internal));
        // 1 GiB, the bound of the type, from a 5-byte row.
        let one_gib = [0x80, 0x80, 0x80, 0x80, 0x04];
        assert_eq!(snap::raw::decompress_len(&one_gib), Ok(MAX_STATE_SSZ));
        assert_eq!(inflated_len(&one_gib), Err(ReadError::Internal));
        // The densest row that the encoder makes is still under the bound.
        let zeros = vec![0; 1 << 20];
        let dense = snap::raw::Encoder::new()
            .compress_vec(&zeros)
            .expect("snappy");
        assert_eq!(inflated_len(&dense), Ok(zeros.len()));
        assert_eq!(inflate(&dense), Ok(zeros));
    }

    fn fetch(chain: &Chain, id: StateRef, view: View) -> Result<StateBody, ReadError> {
        Ok(read(&chain.reader(), &ask(id, view), &deadline())?.value)
    }

    fn json_root(body: &StateBody) -> String {
        serde_json::from_slice::<serde_json::Value>(&body.json).expect("json")["data"]["root"]
            .as_str()
            .expect("root")
            .to_owned()
    }

    #[test]
    fn an_unfiltered_validator_list_past_16_mib_is_refused() {
        let over = (MAX_JSON_BYTES / ROW_JSON_CEILING) + 1;
        assert!(unfiltered_exceeds(over));
        assert!(!unfiltered_exceeds(1));
    }

    #[test]
    fn stored_snapshot_is_served_and_a_missing_one_is_not_found() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = fetch(&chain, StateRef::Slot(8), View::Root).expect("slot 8");
        assert!(root.finalized);
        assert_eq!(json_root(&root), hex_bytes(&chain.epoch_state));
        let stamped = read(
            &chain.reader(),
            &ask(StateRef::Finalized, View::Fork),
            &deadline(),
        )
        .expect("finalized fork");
        assert_eq!(stamped.stamp.head_slot, chain.head_slot);
        assert_eq!(stamped.stamp.head_root, chain.head_block);
        assert_eq!(stamped.stamp.head_seq, chain.seq);
        let fork: serde_json::Value = serde_json::from_slice(&stamped.value.json).expect("fork");
        assert_eq!(
            fork["data"]["previous_version"],
            hex_bytes(&chain.fork_previous)
        );
        assert_eq!(
            fork["data"]["current_version"],
            hex_bytes(&chain.fork_current)
        );
        assert_eq!(fork["data"]["epoch"], chain.fork_epoch.to_string());
        let finality = fetch(
            &chain,
            StateRef::StateRoot(chain.epoch_state),
            View::Finality,
        )
        .expect("by state");
        let finality: serde_json::Value = serde_json::from_slice(&finality.json).expect("finality");
        assert_eq!(
            finality["data"]["current_justified"]["root"],
            hex_bytes(&chain.current_justified_root)
        );
        assert_eq!(finality["data"]["current_justified"]["epoch"], "2");
        assert_eq!(
            finality["data"]["previous_justified"]["root"],
            hex_bytes(&chain.previous_justified_root)
        );
        assert_eq!(
            finality["data"]["finalized"]["root"],
            hex_bytes(&chain.finalized_checkpoint_root)
        );
        let rows = fetch(
            &chain,
            StateRef::BlockRoot(chain.epoch_block),
            View::Validators,
        )
        .expect("by block");
        let rows: serde_json::Value = serde_json::from_slice(&rows.json).expect("rows");
        assert_eq!(rows["data"][0]["balance"], chain.epoch_balance.to_string());
        assert_eq!(rows["data"][0]["status"], "active_ongoing");
        assert_eq!(
            rows["data"][0]["validator"]["pubkey"],
            hex_bytes(&chain.epoch_pubkey)
        );
        assert_eq!(
            rows["data"][0]["validator"]["withdrawal_credentials"],
            hex_bytes(&chain.epoch_credentials)
        );
        let genesis = fetch(&chain, StateRef::Genesis, View::Root).expect("genesis");
        assert!(genesis.finalized);
        assert_eq!(json_root(&genesis), hex_bytes(&chain.genesis_state));
        assert_ne!(chain.genesis_state, chain.epoch_state);
        let block = chain
            .reader()
            .block(BlockRef::Slot(chain.head_slot), &deadline())
            .expect("tail");
        assert_eq!(block.value.slot, chain.head_slot);
        assert_eq!(
            fetch(&chain, StateRef::Head, View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch(&chain, StateRef::Slot(chain.head_slot), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch(&chain, StateRef::Slot(4), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch(&chain, StateRef::StateRoot([0xee; 32]), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch(&chain, StateRef::Justified, View::Root).unwrap_err(),
            ReadError::NotFound
        );
        let mut wrong = ask(StateRef::StateRoot(chain.epoch_state), View::Root);
        wrong.spe = 32;
        assert_eq!(
            read(&chain.reader(), &wrong, &deadline()).unwrap_err(),
            ReadError::Internal
        );
    }

    #[test]
    fn justified_follows_the_stored_head_snapshot() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        let justified = fetch(&chain, StateRef::Justified, View::Root).expect("justified");
        assert_eq!(json_root(&justified), hex_bytes(&chain.genesis_state));
        let head = fetch(&chain, StateRef::Head, View::Root).expect("head");
        assert_eq!(json_root(&head), hex_bytes(&chain.epoch_state));
    }
}

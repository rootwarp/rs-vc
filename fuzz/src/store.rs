//! `store_values`: one hostile row of the store env, or one hostile file of cl-chain's durable set,
//! read by the production readers.
//!
//! The first byte selects what is read (its low four bits, an index into [`TABLES`], then the files
//! `import.log` and `anchor`) and how the value is made:
//!
//! - [`STORE_PATCH_BIT`]: the valid value, XORed with the input from an offset (`u16 LE`) on. Clear:
//!   the input is the value.
//! - [`STORE_SEAL_BIT`]: what protects the value is made again, so an edit gets past it: the snappy
//!   block of a state (the input edits its SSZ), the SHA-256 of a fork-choice snapshot, the length
//!   and the CRC of each `import.log` frame.
//! - [`STORE_REOPEN_BIT`]: the row is in an env of its own, which a reader and the writer then open.
//!   The column tables and `schema_version` are always read that way.
//!
//! For a table, the next byte is the key: an index into the valid rows, or with
//! [`STORE_RAW_KEY_BIT`] the length less one of a key that follows. The valid rows are those of
//! cl-store's fixture chain (the minimal preset) and one row for each other key.
//!
//! - No reader panics, and no read of cl-store is late or overloaded: a bad row is a typed error.
//! - What a reader accepts is what is stored: the value encodes to the same bytes.
//! - A read over more than one row, and the open by the writer, succeed or fail as the row says.
//! - The gate's malloc limit bounds each allocation. A block is also held to its
//!   [`max_size`](consensus_types::caps::max_size).

use cl_chain::persist::budget::EnvelopeWindow;
use cl_chain::persist::durable::{BaseFiles, Checkpoint, Error as FileError, FileSet};
use cl_chain::persist::{
    confirmed_root, decode_deposit_verdict, envelopes as chain_envelopes, fc_snapshot,
    state_snapshot,
};
use cl_chain_columns::keys::{self as column_keys, column_key, decode_column_key, decode_u64};
use cl_chain_columns::{
    BlockLink, ColumnReader, ColumnWriter, Error as ColumnError, RangeBudget, WriterOptions,
    MIN_MAX_SIZE,
};
use cl_store::fixture::{finalized_columns, minimal_link, Chain};
use cl_store::reader::{system_clock, ParentWalk};
use cl_store::{BlockRef, Deadline, ReadError};
use consensus_types::caps::{max_size, ObjectKind};
use consensus_types::forked::{BeaconState, SignedBeaconBlock};
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::{ForkSchedule, Minimal};
use fork_choice::persist as snapshot;
use p2p_wire::testkit;
use sha2::{Digest, Sha256};
use ssz::{Decode, Encode};
use std::fs;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;
use store_schema::budget::{self, Budget, Caps, Kind};
use store_schema::env::{self, WriterEnv};
use store_schema::keys::{
    decode_epoch_key, decode_epoch_state_key, decode_slot_root_key, epoch_key, epoch_state_key,
    slot_root_key, CONFIRMED_ROOT_KEY, ENVELOPES_SETTLED_KEY, FINALIZED_INDEX_FROM_KEY,
    SCHEMA_VERSION_KEY, STAMP_KEY,
};
use store_schema::tables::{
    BLOCKS, BLOCK_INDEX, COLUMNS, COLUMN_LINKS, COLUMN_ROOTS, DEPOSIT_VERDICTS, ENVELOPES,
    FC_SNAPSHOT, FINALIZED_SLOTS, META, STATES, TABLES,
};
use store_schema::txn::{self, seed_unstamped, seed_unstamped_rows, ReadTxn, Update};
use store_schema::version::SCHEMA_VERSION;
use store_schema::{blocks, envelopes, finalized, stamp, Error as SchemaError};
use tempfile::TempDir;

/// The value is the valid one with the input XORed into it.
pub const STORE_PATCH_BIT: u8 = 0x10;
/// The checksum or the compression of the value is made again.
pub const STORE_SEAL_BIT: u8 = 0x20;
/// The row is read by an open of an env of its own.
pub const STORE_REOPEN_BIT: u8 = 0x40;
/// In the key byte: the key is in the input.
pub const STORE_RAW_KEY_BIT: u8 = 0x80;

/// The files of cl-chain's durable set, selected after the tables.
const IMPORT_LOG: &str = "import.log";
const ANCHOR: &str = "anchor";
/// What the first byte selects, in order.
pub const STORE_KINDS: usize = TABLES.len() + 2;
const KIND_MASK: u8 = 0x0f;
const _: () = assert!(STORE_KINDS <= KIND_MASK as usize + 1);

/// One `import.log` frame: `len (u32 LE) ‖ crc32c (u32 LE) ‖ record`.
const FRAME_LEN: usize = 50;
const FRAME_HEADER: usize = 8;
/// More than any read here takes, so a late read is a finding.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// The two blocks of the column env.
const COLUMN_A: (u64, [u8; 32]) = (8, [0xa1; 32]);
const COLUMN_B: (u64, [u8; 32]) = (9, [0xb1; 32]);

type Row = (Vec<u8>, Vec<u8>);

/// The name of what `selector` selects.
pub fn store_kind(selector: u8) -> &'static str {
    let kind = usize::from(selector & KIND_MASK) % STORE_KINDS;
    let files = [IMPORT_LOG, ANCHOR];
    TABLES
        .get(kind)
        .copied()
        .unwrap_or_else(|| files[kind - TABLES.len()])
}

// One env for each thread, not for each input. Each row is taken out again after its read.
thread_local! {
    static STORE: Store = Store::new();
}

/// The number of valid rows of `table`, which a key byte names.
pub fn store_rows(table: &str) -> usize {
    STORE.with(|store| store.rows(table).len())
}

/// `store_values`: see the module docs. Returns whether the readers of the row accepted it; `None`
/// for an input with no selector or no key byte.
pub fn store_values(data: &[u8]) -> Option<bool> {
    let (&selector, rest) = data.split_first()?;
    let kind = store_kind(selector);
    STORE.with(|store| {
        if kind == IMPORT_LOG || kind == ANCHOR {
            return Some(store.files.read(kind, selector, rest));
        }
        let (&key_byte, rest) = rest.split_first()?;
        let rows = store.rows(kind);
        let at = usize::from(key_byte & !STORE_RAW_KEY_BIT);
        let (key, stored, body) = if key_byte & STORE_RAW_KEY_BIT == 0 {
            let (key, value) = &rows[at % rows.len()];
            (key.as_slice(), value, rest)
        } else {
            let (key, body) = rest.split_at((at + 1).min(rest.len()));
            (key, &rows[0].1, body)
        };
        let value = value_of(kind, selector, stored, body);
        let reopen = selector & STORE_REOPEN_BIT != 0 || store.needs_reopen(kind, key);
        Some(if reopen {
            store.reopen(kind, key, &value)
        } else {
            store.put_and_read(kind, key, &value)
        })
    })
}

/// The value that `selector` and `body` make of the valid value `stored`.
fn value_of(kind: &str, selector: u8, stored: &[u8], body: &[u8]) -> Vec<u8> {
    let seal = selector & STORE_SEAL_BIT != 0;
    let mut value = if selector & STORE_PATCH_BIT == 0 {
        body.to_vec()
    } else if seal && kind == STATES {
        inflate(stored)
    } else {
        stored.to_vec()
    };
    if selector & STORE_PATCH_BIT != 0 && body.len() > 2 {
        let offset = usize::from(u16::from_le_bytes([body[0], body[1]]));
        let at = offset % value.len().max(1);
        for (byte, mask) in value[at..].iter_mut().zip(&body[2..]) {
            *byte ^= mask;
        }
    }
    if !seal {
        return value;
    }
    match kind {
        STATES => {
            let mut encoder = snap::raw::Encoder::new();
            return encoder.compress_vec(&value).expect("under 4 GiB");
        }
        FC_SNAPSHOT if value.len() >= snapshot::HEADER_LEN => {
            let (header, body) = value.split_at_mut(snapshot::HEADER_LEN);
            header[48..].copy_from_slice(&Sha256::digest(body));
        }
        IMPORT_LOG => {
            for frame in value.chunks_exact_mut(FRAME_LEN) {
                seal_frame(frame);
            }
        }
        _ => {}
    }
    value
}

fn seal_frame(frame: &mut [u8]) {
    let (header, record) = frame.split_at_mut(FRAME_HEADER);
    let len = u32::try_from(record.len()).expect("a 42-byte record");
    header[..4].copy_from_slice(&len.to_le_bytes());
    header[4..].copy_from_slice(&crc32c(record).to_le_bytes());
}

/// CRC-32C (Castagnoli), bit by bit: cl-chain's own is private.
fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg())
        })
    })
}

/// The SSZ in a `states` row that a reader took.
fn inflate(row: &[u8]) -> Vec<u8> {
    let mut decoder = snap::raw::Decoder::new();
    decoder.decompress_vec(row).expect("an accepted state row")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn temp_dir() -> TempDir {
    tempfile::Builder::new()
        .prefix("ethswarm-fuzz-store-")
        .tempdir()
        .expect("a temp dir for the store env")
}

fn deadline() -> Deadline {
    Deadline::after(system_clock(), READ_TIMEOUT)
}

/// Whether cl-store served the read. A bad row is never a late or an overloaded read.
fn served<T>(read: &Result<T, ReadError>) -> bool {
    assert!(
        !matches!(
            read,
            Err(ReadError::DeadlineExceeded | ReadError::Overloaded)
        ),
        "a stored row made a read late or too large"
    );
    read.is_ok()
}

fn put(writer: &WriterEnv, table: &str, rows: &[Row]) {
    let rows: Vec<(&[u8], &[u8])> = rows.iter().map(|(k, v)| (&k[..], &v[..])).collect();
    seed_unstamped(writer, table, &rows).expect("a valid row");
}

fn get(writer: &WriterEnv, table: &str, key: &[u8]) -> Option<Vec<u8>> {
    get_in(
        &writer.begin_ro_txn().expect("a read transaction"),
        table,
        key,
    )
}

fn get_in(txn: &impl ReadTxn, table: &str, key: &[u8]) -> Option<Vec<u8>> {
    let table = txn.open_table(Some(table)).expect("a table of TABLES");
    txn.get::<Vec<u8>>(&table, key).ok().flatten()
}

/// The valid env and file set, and the valid rows that an input names by index.
struct Store {
    // Before its directory: fields are dropped in order.
    chain: Chain,
    _dir: TempDir,
    files: Files,
    schedule: ForkSchedule,
    rows: Vec<(&'static str, Vec<Row>)>,
    column_rows: Vec<(&'static str, Vec<Row>)>,
}

impl Store {
    fn new() -> Self {
        let dir = temp_dir();
        let chain = Chain::open(dir.path(), true);
        // A state that cl-chain decodes: the two states of the chain are Fulu states.
        chain.store_gloas_at_fulu_slot();
        let writer = chain.writer();
        let (slot, root) = (chain.head_slot, chain.epoch_block);
        let mut envelope = testkit::gloas_envelope::<Minimal>(slot, vec![vec![0x02, 0x03]]);
        envelope.message.beacon_block_root = root.into();
        let envelope = (slot_root_key(slot, &root).to_vec(), envelope.as_ssz_bytes());
        put(writer, ENVELOPES, &[envelope]);
        let row = (epoch_key(1).to_vec(), valid_snapshot(slot, &root));
        put(writer, FC_SNAPSHOT, &[row]);
        put(writer, DEPOSIT_VERDICTS, &[(vec![0xd0; 128], vec![1])]);
        let mut meta = vec![
            (CONFIRMED_ROOT_KEY.to_vec(), root.to_vec()),
            (ENVELOPES_SETTLED_KEY.to_vec(), vec![0; 8]),
        ];
        meta.extend(Kind::ALL.map(|kind| (budget_key(kind), vec![0; 16])));
        put(writer, META, &meta);

        let column_rows = column_rows();
        let rows = TABLES.map(|table| {
            let column = column_rows.iter().find(|(name, _)| *name == table);
            let rows = match column {
                Some((_, columns)) if table == META => {
                    let chain = [SCHEMA_VERSION_KEY, STAMP_KEY, FINALIZED_INDEX_FROM_KEY]
                        .into_iter()
                        .map(|key| (key.to_vec(), get(writer, META, key).expect("a meta row")));
                    chain.chain(meta.clone()).chain(columns.clone()).collect()
                }
                Some((_, columns)) => columns.clone(),
                None => {
                    let txn = writer.begin_ro_txn().expect("a read transaction");
                    all_rows(&txn, table)
                }
            };
            assert!(!rows.is_empty(), "no valid row of {table}");
            (table, rows)
        });
        Self {
            files: Files::new(root),
            schedule: *minimal_link().schedule(),
            chain,
            _dir: dir,
            rows: rows.into(),
            column_rows,
        }
    }

    fn rows(&self, table: &str) -> &[Row] {
        let rows = self.rows.iter().find(|(name, _)| *name == table);
        &rows.expect("a table of TABLES").1
    }

    /// Whether no reader of the chain env reads the row: the column reader does, or the open.
    fn needs_reopen(&self, table: &str, key: &[u8]) -> bool {
        let mut columns = self.column_rows.iter().filter(|(name, _)| *name == table);
        match columns.next() {
            Some((_, rows)) if table == META => {
                key == SCHEMA_VERSION_KEY || rows.iter().any(|(known, _)| known == key)
            }
            column => column.is_some(),
        }
    }

    /// Puts the row in the chain env, reads it with each reader, and puts the old row back.
    fn put_and_read(&self, table: &str, key: &[u8], value: &[u8]) -> bool {
        let writer = self.chain.writer();
        let before = get(writer, table, key);
        if seed_unstamped(writer, table, &[(key, value)]).is_err() {
            return false;
        }
        let accepted = self.decode(table, key, value);
        self.read_chain(key);
        let _ = self.prune();
        if let Some(before) = before {
            put(writer, table, &[(key.to_vec(), before)]);
        } else {
            let txn = txn::begin(writer).expect("a write transaction");
            let handle = txn.open_table(Some(table)).expect("a table of TABLES");
            assert!(txn.del(&handle, key, None).expect("delete the row"));
            txn::commit(txn, Update::Carry).expect("the valid env commits");
        }
        accepted
    }

    /// The decoders of the row itself. At most one transaction is open at a time.
    fn decode(&self, table: &str, key: &[u8], value: &[u8]) -> bool {
        let ro = || {
            let writer = self.chain.writer();
            writer.begin_ro_txn().expect("a read transaction")
        };
        match table {
            BLOCKS => {
                let _ = blocks::bid_hashes(value);
                let _ = blocks::bid_has_blobs(value);
                let decoded =
                    SignedBeaconBlock::<Minimal>::from_ssz_bytes_by_slot(value, &self.schedule);
                if let Ok(block) = decoded {
                    let cap = max_size::<Minimal>(ObjectKind::SignedBeaconBlock, block.fork_name());
                    assert!(cap.is_some_and(|cap| value.len() <= cap), "over the cap");
                    let encoded = match &block {
                        SignedBeaconBlock::Fulu(block) => block.as_ssz_bytes(),
                        SignedBeaconBlock::Gloas(block) => block.as_ssz_bytes(),
                    };
                    assert!(encoded == value, "the block re-encodes");
                }
                let Some((slot, root)) = decode_slot_root_key(key) else {
                    return false;
                };
                assert_eq!(slot_root_key(slot, &root)[..], *key);
                let txn = ro();
                let stored = blocks::stored(&txn, &root);
                match stored {
                    Ok(Some(row)) if row.slot == slot => {
                        assert!(*row.ssz == *value, "another block was read");
                        true
                    }
                    _ => false,
                }
            }
            STATES => {
                // A bad key has no root, but the reads walk over it.
                let decoded = decode_epoch_state_key(key);
                let root = decoded.map_or(self.chain.epoch_state, |(_, root)| root);
                let chain = state_snapshot::decode::<Minimal>(&root, value);
                if let Ok(state) = &chain {
                    assert!(
                        state.as_ssz_bytes() == inflate(value),
                        "the state re-encodes"
                    );
                }
                let [by_root, justified, finalized] = self.chain.finality(root, &deadline());
                served(&justified);
                served(&finalized);
                // With the same root under another epoch, the answer can be of that other row.
                let mut others = self.rows(STATES).iter().filter(|(other, _)| other != key);
                let only = decoded.is_some() && !others.any(|(other, _)| other.ends_with(&root));
                if let Some(json) = by_root.as_ref().ok().filter(|_| only) {
                    self.check_state(value, json);
                }
                let accepted = served(&by_root) || chain.is_ok();
                decoded.is_some_and(|(epoch, root)| {
                    assert_eq!(epoch_state_key(epoch, &root)[..], *key);
                    accepted
                })
            }
            BLOCK_INDEX => key.try_into().is_ok_and(|root| {
                let reader = self.chain.reader();
                let read = reader.block(BlockRef::Root(root), &deadline());
                if let Ok(block) = &read {
                    assert_eq!(block.value.root, root);
                    assert_eq!(block.value.slot.to_be_bytes()[..], *value);
                }
                served(&read)
            }),
            ENVELOPES => {
                let decoded = SignedExecutionPayloadEnvelope::<Minimal>::from_ssz_bytes(value);
                if let Ok(envelope) = decoded {
                    assert!(envelope.as_ssz_bytes() == value, "the envelope re-encodes");
                }
                let Some((slot, root)) = decode_slot_root_key(key) else {
                    return false;
                };
                let txn = ro();
                let stored = envelopes::stored(&txn, &root);
                match stored {
                    Ok(Some(row)) if row.slot == slot => {
                        assert!(*row.ssz == *value, "another envelope was read");
                        true
                    }
                    _ => false,
                }
            }
            FC_SNAPSHOT => decode_snapshot(value) && decode_epoch_key(key).is_some(),
            FINALIZED_SLOTS => {
                let txn = ro();
                let block =
                    |slot, root: &[u8; 32]| get_in(&txn, BLOCKS, &slot_root_key(slot, root));
                let mut visited = Vec::new();
                let range = finalized::range(&txn, 0, u64::MAX, |slot, root, ssz| {
                    assert!(
                        block(slot, &root).as_deref() == Some(ssz),
                        "another block was read"
                    );
                    visited.push((slot, root));
                    Ok::<_, SchemaError>(ControlFlow::Continue(()))
                });
                let Some(slot) = decode_u64(key) else {
                    return false;
                };
                let row = <[u8; 32]>::try_from(value).ok();
                // The range ends before the last slot, so it does not read the block there.
                let ends = slot == u64::MAX;
                let readable = row.is_some_and(|root| ends || block(slot, &root).is_some());
                assert_eq!(range.is_ok(), readable, "the range over the row");
                if let Some(root) = row.filter(|_| readable && !ends) {
                    assert!(visited.contains(&(slot, root)), "the range left a row out");
                }
                let root = finalized::root_at(&txn, slot).ok();
                let root = root.map(|root| root.expect("the row is stored"));
                assert_eq!(root, row, "the root at the slot");
                root.is_some()
            }
            DEPOSIT_VERDICTS => decode_deposit_verdict(value)
                .inspect(|valid| assert_eq!(*value, [u8::from(*valid)]))
                .is_ok(),
            META => match key {
                STAMP_KEY => {
                    let stamp = stamp::read(&ro());
                    if let Ok(Some(stamp)) = &stamp {
                        assert_eq!(stamp.encode()[..], *value);
                    }
                    stamp.is_ok()
                }
                FINALIZED_INDEX_FROM_KEY => finalized::indexed_from(&ro()).is_ok_and(|from| {
                    let from = from.expect("the row is stored");
                    assert_eq!(from.to_be_bytes()[..], *value);
                    true
                }),
                CONFIRMED_ROOT_KEY => confirmed_root::read(&ro()).is_ok_and(|root| {
                    assert_eq!(root.expect("the row is stored").0[..], *value);
                    true
                }),
                // The prune settles up to the finalized slot, and never takes the slot back.
                ENVELOPES_SETTLED_KEY => self.prune().is_ok_and(|settled| {
                    let from = decode_u64(value).expect("an accepted slot");
                    let to = from.max(self.chain.finalized_slot);
                    assert_eq!(settled, Some(to.to_be_bytes().to_vec()));
                    true
                }),
                _ => {
                    let txn = ro();
                    let mut kinds = Kind::ALL
                        .into_iter()
                        .filter(|kind| budget_key(*kind) == key);
                    kinds.any(|kind| {
                        budget::stored(&txn, kind).is_ok_and(|usage| {
                            let usage = usage.expect("the row is stored");
                            let row = [usage.bytes.to_be_bytes(), usage.items.to_be_bytes()];
                            assert_eq!(row.concat(), value);
                            true
                        })
                    })
                }
            },
            _ => unreachable!("{table} is read by the column reader"),
        }
    }

    /// cl-store took the state: it encodes to the stored bytes, and the answer has its checkpoints.
    fn check_state(&self, value: &[u8], json: &[u8]) {
        let ssz = inflate(value);
        let state = BeaconState::<Minimal>::from_ssz_bytes_by_slot(&ssz, &self.schedule)
            .expect("an accepted state");
        let (encoded, checkpoints) = match &state {
            BeaconState::Fulu(state) => (
                state.as_ssz_bytes(),
                [
                    &state.previous_justified_checkpoint,
                    &state.current_justified_checkpoint,
                    &state.finalized_checkpoint,
                ],
            ),
            BeaconState::Gloas(state) => (
                state.as_ssz_bytes(),
                [
                    &state.previous_justified_checkpoint,
                    &state.current_justified_checkpoint,
                    &state.finalized_checkpoint,
                ],
            ),
        };
        assert!(encoded == ssz, "the state re-encodes");
        let [previous, current, finalized] = checkpoints.map(|at| {
            let root = hex(&at.root.0);
            format!(r#"{{"epoch":"{}","root":"0x{root}"}}"#, at.epoch)
        });
        let answer = format!(
            r#"{{"data":{{"previous_justified":{previous},"current_justified":{current},"finalized":{finalized}}}}}"#
        );
        assert_eq!(String::from_utf8_lossy(json), answer);
    }

    /// Each read of cl-store, over the blocks of the chain and the block that the key names.
    fn read_chain(&self, key: &[u8]) {
        let (chain, deadline) = (&self.chain, deadline());
        let reader = Arc::new(chain.reader());
        let mut roots = vec![chain.genesis_block, chain.epoch_block, chain.tail_block];
        roots.extend(key.last_chunk::<32>());
        served(&reader.head(&deadline));
        let slots = (0..=chain.head_slot + 2).map(BlockRef::Slot);
        let named = [BlockRef::Head, BlockRef::Finalized];
        let by_root = roots.iter().copied().map(BlockRef::Root);
        for at in slots.chain(named).chain(by_root) {
            served(&reader.block(at, &deadline));
        }
        let rows = reader.finalized_rows(0, 16, &deadline);
        served(&rows);
        for row in rows.map(|rows| rows.value).unwrap_or_default() {
            served(&reader.finalized_block(row, &deadline));
        }
        served(&reader.blocks_by_root(&roots, &deadline));
        // The blocks read as Gloas blocks, then as Fulu blocks.
        for gloas_from in [0, u64::MAX] {
            served(&reader.finalized_envelopes(0, 16, gloas_from, &deadline));
        }
        served(&reader.envelopes_by_root(&roots, &deadline));
        for step in ParentWalk::new(reader, chain.tail_block, 16, deadline) {
            served(&step);
        }
    }

    /// The reads of cl-chain when finality moves, in a transaction that is dropped. Returns what the
    /// prune of the envelopes, the one reader of `envelopes_settled`, made of that row.
    fn prune(&self) -> Result<Option<Vec<u8>>, SchemaError> {
        let txn = txn::begin(self.chain.writer()).expect("a write transaction");
        let budget = Budget::new(Caps::unlimited());
        let _ = budget.load(&txn);
        let window = EnvelopeWindow {
            gloas_fork_epoch: 0,
            min_epochs: u64::MAX,
            slots_per_epoch: 8,
            anchor_slot: 0,
        };
        let retain = chain_envelopes::Retain {
            finalized_slot: self.chain.finalized_slot,
            current_epoch: 2,
            window: &window,
        };
        let pruned =
            chain_envelopes::prune::<Minimal>(&txn, &self.schedule, &budget, &retain, true);
        let settled = pruned.map(|()| get_in(&txn, META, ENVELOPES_SETTLED_KEY));
        let _ = fc_snapshot::prune(&txn, &budget, 1);
        let retain = state_snapshot::Retain {
            finalized_epoch: 1,
            checkpoint_epoch: 1,
            keep_newest: 2,
            trusted: None,
            leaves: &[],
        };
        let _ = state_snapshot::prune(&txn, &budget, &retain);
        let _ = finalized::backfill(&txn, 0, finalized::BACKFILL_BATCH);
        settled
    }

    /// Puts the row in a new env that has the valid column rows, then opens it as cl-store does and
    /// as cl-chain does. Returns whether the reader took it.
    fn reopen(&self, table: &str, key: &[u8], value: &[u8]) -> bool {
        if let Some((slot, root, index)) = decode_column_key(key) {
            assert_eq!(column_key(slot, &root, index)[..], *key);
        }
        if let Some(link) = BlockLink::decode(value).filter(|_| table == COLUMN_LINKS) {
            assert_eq!(link.encode(), value);
        }
        let dir = temp_dir();
        let writer = env::test_writer(dir.path()).expect("a new env");
        // One commit, so one sync to the disk: the env is always durable.
        let valid = self.column_rows.iter().flat_map(|(table, rows)| {
            rows.iter()
                .map(move |(key, value)| (*table, &key[..], &value[..]))
        });
        let rows: Vec<(&str, &[u8], &[u8])> = valid.chain([(table, key, value)]).collect();
        if seed_unstamped_rows(&writer, &rows).is_err() {
            return false;
        }
        drop(writer);
        let read = ColumnReader::open(dir.path()).is_ok_and(|reader| read_columns(&reader));
        // The upgrade and the link migration.
        let options = WriterOptions {
            max_size: MIN_MAX_SIZE,
        };
        let written = ColumnWriter::open_with(dir.path(), options).map(|writer| {
            let reader = writer.reader();
            let version = get_in(
                &reader.read_txn().expect("a read transaction"),
                META,
                SCHEMA_VERSION_KEY,
            );
            assert_eq!(version, Some(SCHEMA_VERSION.to_be_bytes().to_vec()));
            read_columns(reader)
        });
        match table {
            BLOCKS | BLOCK_INDEX => assert!(
                matches!(
                    &written,
                    Err(ColumnError::Schema(SchemaError::StampMissing { table: at })) if *at == table
                ),
                "{table} with no stamp: {written:?}"
            ),
            META if key == SCHEMA_VERSION_KEY => {
                let known = decode_u64(value).is_some_and(|v| (1..=SCHEMA_VERSION).contains(&v));
                assert_eq!(written.ok(), known.then_some(true), "version {value:?}");
            }
            // The writer reads more of these rows than the reader does.
            META if key == STAMP_KEY || key.starts_with(b"budget_") => {}
            COLUMN_LINKS if key.len() != 32 => {}
            _ => assert!(
                !read || matches!(written, Ok(true)),
                "{table}: the reader took the rows, the writer did not: {written:?}"
            ),
        }
        read
    }
}

/// Runs each read of the column env. What a read returns must be what the rows hold. Returns whether
/// all of them took the rows.
fn read_columns(reader: &ColumnReader) -> bool {
    // The rows first: at most one transaction is open at a time.
    let rows = {
        let txn = reader.read_txn().expect("a read transaction");
        [COLUMNS, COLUMN_ROOTS, META, COLUMN_LINKS].map(|table| (table, all_rows(&txn, table)))
    };
    let raw = |table: &str, key: &[u8]| -> Option<Vec<u8>> {
        let (_, rows) = rows.iter().find(|(name, _)| *name == table)?;
        let (_, value) = rows.iter().find(|(known, _)| known == key)?;
        Some(value.clone())
    };
    let column = |slot, root: &[u8; 32], index| raw(COLUMNS, &column_key(slot, root, index));
    let word = |read: &Result<Option<u64>, ColumnError>, table: &str, key: &[u8]| {
        if let Ok(value) = read {
            let value = value.map(|value| value.to_be_bytes().to_vec());
            assert_eq!(value, raw(table, key), "{table}: {key:?}");
        }
        read.is_ok()
    };

    let for_root = reader.columns_for_root(&COLUMN_A.1);
    let Ok(snap) = reader.snapshot() else {
        return false;
    };
    let slot_a = snap.slot_of(&COLUMN_A.1);
    if let (Ok(Some(slot)), Ok(columns)) = (&slot_a, &for_root) {
        for (index, ssz) in columns {
            let stored = column(*slot, &COLUMN_A.1, *index);
            assert!(stored.as_ref() == Some(ssz), "another column was read");
        }
    }
    let slot_b = snap.slot_of(&COLUMN_B.1);
    let one = snap.get(&COLUMN_B.1, 1);
    if let (Ok(Some(slot)), Ok(ssz)) = (&slot_b, &one) {
        let stored = column(*slot, &COLUMN_B.1, 1);
        assert!(stored == *ssz, "another column was read");
    }
    let links = [COLUMN_A.1, COLUMN_B.1].map(|root| {
        let link = snap.link_of(&root);
        if let Ok(Some(link)) = &link {
            let stored = raw(COLUMN_LINKS, &root).expect("the link is stored");
            // A pending link with no slot is read as a gap.
            let legacy = BlockLink::legacy_pending_target(&stored).is_some();
            assert!(
                link.encode() == stored || (legacy && *link == BlockLink::Gap),
                "another link was read"
            );
        }
        link.is_ok()
    });
    let custody = snap.custody();
    if let Ok(Some(record)) = &custody {
        for (key, value) in [
            (column_keys::CGC_KEY, record.cgc),
            (column_keys::CGC_SET_SLOT_KEY, record.cgc_set_slot),
            (column_keys::METADATA_SEQ_KEY, record.metadata_seq),
            (column_keys::ADVERTISED_CGC_KEY, record.advertised_cgc),
            (column_keys::ATTNETS_KEY, record.attnets),
            (
                column_keys::CONFIGURED_SUPERNODE_KEY,
                u64::from(record.configured_supernode),
            ),
        ] {
            assert_eq!(Some(value.to_be_bytes().to_vec()), raw(META, key));
        }
    }
    let custody_columns = snap.custody_columns();
    if let Ok(columns) = &custody_columns {
        let encoded: Vec<u8> = columns.iter().flat_map(|c| c.to_be_bytes()).collect();
        assert_eq!(Some(encoded), raw(META, column_keys::CUSTODY_COLUMNS_KEY));
    }

    let range = snap.columns_in_range(0, u64::MAX, |_| true, RangeBudget::unbounded());
    let keys: Vec<_> = rows[0].1.iter().map(|(key, _)| key).collect();
    if let Ok(range) = &range {
        let read = range.columns.iter();
        let read = read.map(|c| (c.slot, c.block_root, c.index));
        // No budget cuts the range. It ends before the last slot.
        let stored = keys.iter().filter_map(|key| decode_column_key(key));
        let stored = stored.filter(|(slot, ..)| *slot < u64::MAX);
        assert!(read.eq(stored), "the range is not the rows in key order");
        for c in &range.columns {
            let stored = column(c.slot, &c.block_root, c.index);
            assert!(stored.as_ref() == Some(&c.ssz), "another column was read");
        }
    }
    let after = snap.after_last_block();
    if let Ok(after) = &after {
        let last = keys.last().and_then(|key| decode_column_key(key));
        assert_eq!(*after, last.map(|(slot, ..)| slot.saturating_add(1)));
    }
    let finalized = snap.finalized_slot();
    let reads = [
        for_root.is_ok(),
        word(&slot_a, COLUMN_ROOTS, &COLUMN_A.1),
        word(&slot_b, COLUMN_ROOTS, &COLUMN_B.1),
        one.is_ok(),
        links.into_iter().all(|ok| ok),
        custody.is_ok(),
        custody_columns.is_ok(),
        range.is_ok(),
        after.is_ok(),
        word(&finalized, META, column_keys::FINALIZED_SLOT_KEY),
        word(&snap.retained_from(), META, column_keys::RETAINED_FROM_KEY),
        word(
            &snap.first_stored_slot(),
            META,
            column_keys::FIRST_STORED_SLOT_KEY,
        ),
        word(
            &snap.contiguous_from(),
            META,
            column_keys::CONTIGUOUS_FROM_KEY,
        ),
        word(
            &snap.incomplete_slot(),
            META,
            column_keys::INCOMPLETE_SLOT_KEY,
        ),
        snap.first_pending_target(0, u64::MAX, None).is_ok(),
    ];
    let accepted = reads.into_iter().all(|ok| ok);

    // cl-store's range over the same rows. It can refuse good rows, but not as corrupt.
    let answer = finalized_columns(&snap, COLUMN_A.0, 16, &[1], &deadline());
    served(&answer);
    assert!(
        !accepted || !matches!(answer, Err(ReadError::Internal)),
        "good rows are corrupt to the finalized range"
    );
    for c in answer.iter().flatten() {
        assert!(matches!(finalized, Ok(Some(slot)) if c.slot <= slot));
        let stored = column(c.slot, &c.block_root, c.index);
        assert!(stored.as_ref() == Some(&c.ssz), "another column was served");
    }
    accepted
}

/// The valid rows of the column env, by table.
fn column_rows() -> Vec<(&'static str, Vec<Row>)> {
    let blocks = [COLUMN_A, COLUMN_B];
    let columns = blocks.map(|(slot, root)| (column_key(slot, &root, 1).to_vec(), vec![0x5c; 8]));
    let roots = blocks.map(|(slot, root)| (root.to_vec(), slot.to_be_bytes().to_vec()));
    let links = [
        (COLUMN_A.1.to_vec(), BlockLink::Start.encode()),
        (COLUMN_B.1.to_vec(), BlockLink::Parent(COLUMN_A.1).encode()),
    ];
    let meta = [
        (column_keys::CGC_KEY, 4),
        (column_keys::CGC_SET_SLOT_KEY, 8),
        (column_keys::METADATA_SEQ_KEY, 1),
        (column_keys::ADVERTISED_CGC_KEY, 4),
        (column_keys::ATTNETS_KEY, 3),
        (column_keys::CONFIGURED_SUPERNODE_KEY, 0),
        (column_keys::FINALIZED_SLOT_KEY, 8),
        (column_keys::RETAINED_FROM_KEY, 8),
        (column_keys::FIRST_STORED_SLOT_KEY, 8),
        (column_keys::CONTIGUOUS_FROM_KEY, 8),
        (column_keys::INCOMPLETE_SLOT_KEY, 7),
        // One index: the column that both blocks have.
        (column_keys::CUSTODY_COLUMNS_KEY, 1),
    ]
    .map(|(key, value)| (key.to_vec(), u64::to_be_bytes(value).to_vec()));
    vec![
        (COLUMNS, columns.into()),
        (COLUMN_ROOTS, roots.into()),
        (META, meta.into()),
        (COLUMN_LINKS, links.into()),
    ]
}

fn all_rows(txn: &impl ReadTxn, table: &str) -> Vec<Row> {
    let table = txn.open_table(Some(table)).expect("a table of TABLES");
    let mut cursor = txn.cursor(&table).expect("a cursor");
    let rows = cursor.iter::<Vec<u8>, Vec<u8>>();
    rows.map(|row| row.expect("a row")).collect()
}

fn budget_key(kind: Kind) -> Vec<u8> {
    format!("budget_{}", kind.name()).into_bytes()
}

/// Decodes a fork-choice snapshot. What it encodes to must decode to the same bytes again.
fn decode_snapshot(value: &[u8]) -> bool {
    let Ok(store) = snapshot::decode_snapshot::<Minimal>(value) else {
        return false;
    };
    let _ = snapshot::check_ancestry(&store);
    let encoded = snapshot::encode_snapshot(&store);
    let again = snapshot::decode_snapshot::<Minimal>(&encoded).expect("an encoded snapshot");
    assert!(
        snapshot::encode_snapshot(&again) == encoded,
        "the snapshot changes when it is stored again"
    );
    true
}

/// A snapshot whose one block is the anchor, with one row of each kind.
fn valid_snapshot(slot: u64, root: &[u8; 32]) -> Vec<u8> {
    const GENESIS_MS: u64 = 1_000;
    const SLOT_MS: u64 = 6_000;
    let mut body = Vec::new();
    let word = |body: &mut Vec<u8>, value: u64| body.extend(value.to_le_bytes());
    word(&mut body, SLOT_MS);
    word(&mut body, GENESIS_MS + slot * SLOT_MS);
    word(&mut body, GENESIS_MS);
    for _checkpoint in 0..4 {
        word(&mut body, 1);
        body.extend(root);
    }
    body.extend([0; 32]); // proposer boost
    word(&mut body, 2); // validators
    word(&mut body, 1); // roots of the votes
    body.extend(root);
    word(&mut body, 2);
    word(&mut body, slot); // the vote of validator 0
    body.extend([0, 0, 0, 0, 1]);
    word(&mut body, 0); // validator 1 has none
    body.extend([0xff, 0xff, 0xff, 0xff, 0]);
    word(&mut body, 1); // validator 1 equivocated
    body.push(0b10);
    word(&mut body, 1); // blocks
    body.extend(root);
    body.extend([0x57; 32]);
    word(&mut body, slot);
    body.extend([0; 32]);
    word(&mut body, 0);
    word(&mut body, 1); // justifications
    body.extend(root);
    word(&mut body, 1);
    body.extend(root);
    word(&mut body, 1); // timeliness
    body.extend(root);
    body.push(0b11);
    word(&mut body, 1); // payloads
    body.extend(root);
    word(&mut body, 1); // PTC votes: two of each kind
    body.extend(root);
    for _votes in 0..2 {
        word(&mut body, 2);
        body.push(0b1001);
    }
    word(&mut body, 0); // checkpoint states

    let mut out = Vec::new();
    word(&mut out, snapshot::SCHEMA_VERSION);
    word(&mut out, 1);
    out.extend(root);
    out.extend(Sha256::digest(&body));
    out.extend(body);
    out
}

/// cl-chain's durable file set, with an installed anchor.
struct Files {
    dir: TempDir,
    root: [u8; 32],
}

impl Files {
    fn new(root: [u8; 32]) -> Self {
        let dir = temp_dir();
        let (mut set, _) = FileSet::open(dir.path()).expect("a new file set");
        let files = BaseFiles {
            block: b"block",
            state: b"state",
            envelope: None,
        };
        set.install_anchor(Checkpoint { root, epoch: 1 }, &files)
            .expect("an anchor");
        Self { dir, root }
    }

    /// Writes the file, opens the set, and puts the old file back.
    fn read(&self, kind: &str, selector: u8, body: &[u8]) -> bool {
        let durable = self.dir.path().join("durable");
        let is_log = kind == IMPORT_LOG;
        let (path, stored) = if is_log {
            (durable.join(IMPORT_LOG), self.valid_log())
        } else {
            let anchor = [&self.root[..], &1u64.to_be_bytes()].concat();
            (
                durable
                    .join(format!("anchor-{}", hex(&self.root)))
                    .join(ANCHOR),
                anchor,
            )
        };
        let value = value_of(kind, selector, &stored, body);
        fs::write(&path, &value).expect("write the file");
        let accepted = match FileSet::open(self.dir.path()) {
            Ok((_, loaded)) if is_log => {
                let good = loaded.imports.len() * FRAME_LEN;
                assert!(value.len() - good <= FRAME_LEN, "more than a torn tail cut");
                let left = fs::read(&path).expect("read the log");
                assert!(left == value[..good], "the good frames changed");
                for (record, frame) in loaded.imports.iter().zip(value.chunks(FRAME_LEN)) {
                    assert_eq!(record.root[..], frame[8..40]);
                    assert_eq!(record.slot.to_be_bytes()[..], frame[40..48]);
                    let status = [record.payload_status as u8, record.el_status as u8];
                    assert_eq!(status[..], frame[48..]);
                }
                true
            }
            Ok((_, loaded)) => {
                let anchor = loaded.base.expect("the installed base").anchor;
                let encoded = [&anchor.root[..], &anchor.epoch.to_be_bytes()].concat();
                assert_eq!(encoded, value);
                true
            }
            Err(FileError::CorruptImportLog { offset }) if is_log => {
                let left = value.len() as u64 - offset;
                assert!(left > FRAME_LEN as u64, "a torn tail was refused");
                false
            }
            Err(FileError::BadBase { .. }) if !is_log => false,
            Err(err) => panic!("{kind}: {err}"),
        };
        if is_log {
            fs::remove_file(&path).expect("remove the log");
        } else {
            fs::write(&path, &stored).expect("put the anchor back");
        }
        accepted
    }

    /// Two records of a verified payload.
    fn valid_log(&self) -> Vec<u8> {
        let mut log = Vec::new();
        for slot in [8u64, 9] {
            let mut frame = vec![0; FRAME_HEADER];
            frame.extend(self.root);
            frame.extend(slot.to_be_bytes());
            frame.extend([1, 1]);
            seal_frame(&mut frame);
            log.extend(frame);
        }
        log
    }
}

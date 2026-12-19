//! A Minimal chain with two stored Fulu snapshots, for tests of `GetState`.
//!
//! cl-chain writes one snappy `BeaconState` when a block opens an epoch. The link's schedule
//! has Fulu at epoch 0, so slot 0 and slot 8 are Fulu rows. Slot 9 is canonical and has no
//! row. `head_on_epoch` chooses whether the stamp's head is that unstored slot or the stored
//! epoch block.

use std::{borrow::Borrow, sync::Arc};

use consensus_types::fulu;
use consensus_types::gloas::{BeaconState, Checkpoint, Fork, Validator};
use consensus_types::primitives::{Address, Root, B256, FAR_FUTURE_EPOCH, U256};
use consensus_types::{EthSpec, ForkName, ForkSchedule, Minimal};
use ipc::envelope::DigestTable;
use ipc::Link;
use network_config::ScheduledFork;
use ssz::{BitVector, Encode};
use ssz_types::FixedVector;
use store_schema::blocks;
use store_schema::env::{Env, WriterEnv};
use store_schema::keys::{epoch_state_key, Root as BlockRoot};
use store_schema::stamp::Stamp;
use store_schema::tables::STATES;
use store_schema::txn::{self, Update};
use tree_hash::TreeHash;

use crate::ranges::{self, FinalizedColumn};
use crate::reader::{Deadline, ReadError, Reader};
use crate::state::{self, Ask, Filter, StateRef, View};

const SPE: u64 = 8;
/// One more validator than the 16 MiB JSON ceiling allows, at 640 bytes a row.
pub const VALIDATORS_PAST_JSON_CAP: usize =
    (crate::stamp::MAX_JSON_BYTES / crate::state::ROW_JSON_CEILING) + 1;
const SEQ: u64 = 4;
const EPOCH_BALANCE: u64 = 31_000_000_001;
const FORK_PREVIOUS: [u8; 4] = [9, 8, 7, 6];
const FORK_CURRENT: [u8; 4] = [5, 4, 3, 2];
const FORK_EPOCH: u64 = 4;

struct Shared(Arc<WriterEnv>);

impl Borrow<Env> for Shared {
    fn borrow(&self) -> &Env {
        self.0.raw_env()
    }
}

/// The link `GetState` uses to pick Minimal (8 slots per epoch) rather than Mainnet.
#[must_use]
pub fn minimal_link() -> Link {
    let hello = ethswarm_proto::common::Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    // Fulu at epoch 0, so a Fulu snapshot's slot has a digest. Gloas stays at the far epoch.
    let digests = DigestTable::new(vec![
        (0, ForkName::Fulu, [6, 0, 0, 1]),
        (FAR_FUTURE_EPOCH, ForkName::Gloas, [1, 2, 3, 4]),
    ])
    .expect("fulu then gloas");
    Link::new::<Minimal>(hello, 1, schedule(), digests)
}

/// The finalized columns of a slot range, read from `snap` as [`crate::Columns`] reads them.
pub fn finalized_columns(
    snap: &cl_chain_columns::Snapshot<'_>,
    start: u64,
    count: u64,
    indices: &[u64],
    deadline: &Deadline,
) -> Result<Vec<FinalizedColumn>, ReadError> {
    ranges::columns(snap, start, count, indices, u64::MAX, deadline).map_err(ReadError::from)
}

/// Stored snapshots and the blocks that point at them.
pub struct Chain {
    writer: Arc<WriterEnv>,
    pub genesis_state: [u8; 32],
    pub epoch_state: [u8; 32],
    pub genesis_block: [u8; 32],
    pub epoch_block: [u8; 32],
    pub tail_block: [u8; 32],
    pub head_block: [u8; 32],
    pub head_slot: u64,
    pub finalized_slot: u64,
    pub seq: u64,
    pub epoch_pubkey: [u8; 48],
    pub epoch_balance: u64,
    pub epoch_credentials: [u8; 32],
    pub fork_previous: [u8; 4],
    pub fork_current: [u8; 4],
    pub fork_epoch: u64,
    pub previous_justified_epoch: u64,
    pub previous_justified_root: [u8; 32],
    pub current_justified_epoch: u64,
    pub current_justified_root: [u8; 32],
    pub finalized_checkpoint_epoch: u64,
    pub finalized_checkpoint_root: [u8; 32],
}

impl Chain {
    /// Writes the chain under `dir`. `head_on_epoch` stamps the head on the stored slot-8
    /// snapshot; otherwise the head is slot 9, whose post-state was not stored.
    #[must_use]
    pub fn open(dir: &std::path::Path, head_on_epoch: bool) -> Self {
        Self::open_with(dir, head_on_epoch, 1)
    }

    /// [`Self::open`], with `validators` on the slot-8 snapshot. `1` is that constructor.
    /// `0` is an empty list: the snapshot is still stored, and the stream has one empty chunk.
    #[must_use]
    pub fn open_with(dir: &std::path::Path, head_on_epoch: bool, validators: usize) -> Self {
        let writer = Arc::new(store_schema::env::test_writer(dir).expect("writer env"));
        let epoch_pubkey = [0x22; 48];
        let epoch_credentials = [0xab; 32];
        let previous_justified_root = [0x44; 32];
        let finalized_checkpoint_root = [0x55; 32];
        let (genesis_bytes, genesis_state) = snapshot::<Minimal>(
            0,
            Fork {
                previous_version: [1, 1, 1, 1],
                current_version: [2, 2, 2, 2],
                epoch: 0,
            },
            zero_checkpoint(),
            zero_checkpoint(),
            zero_checkpoint(),
            Seed {
                pubkey: [0x11; 48],
                balance: 17,
                credentials: [0xcd; 32],
            },
            1,
        );
        let genesis_ssz = block_ssz(0, [0; 32], 0, genesis_state);
        let txn = txn::begin(&writer).expect("write txn");
        let (genesis_slot, genesis_block) =
            blocks::put::<Minimal>(&txn, &schedule(), &genesis_ssz).expect("genesis block");
        assert_eq!(genesis_slot, 0);
        let current_justified = Checkpoint {
            epoch: 2,
            root: Root::from(genesis_block),
        };
        let previous_justified = Checkpoint {
            epoch: 3,
            root: Root::from(previous_justified_root),
        };
        let finalized_checkpoint = Checkpoint {
            epoch: 1,
            root: Root::from(finalized_checkpoint_root),
        };
        let (epoch_bytes, epoch_state) = snapshot::<Minimal>(
            SPE,
            Fork {
                previous_version: FORK_PREVIOUS,
                current_version: FORK_CURRENT,
                epoch: FORK_EPOCH,
            },
            previous_justified,
            current_justified,
            finalized_checkpoint,
            Seed {
                pubkey: epoch_pubkey,
                balance: EPOCH_BALANCE,
                credentials: epoch_credentials,
            },
            validators,
        );
        let epoch_ssz = block_ssz(SPE, genesis_block, 1, epoch_state);
        let (epoch_slot, epoch_block) =
            blocks::put::<Minimal>(&txn, &schedule(), &epoch_ssz).expect("epoch block");
        assert_eq!(epoch_slot, SPE);
        let tail_ssz = block_ssz(SPE + 1, epoch_block, 2, [0x11; 32]);
        let (tail_slot, tail_block) =
            blocks::put::<Minimal>(&txn, &schedule(), &tail_ssz).expect("tail block");
        assert_eq!(tail_slot, SPE + 1);
        put_state(&txn, 0, &genesis_state, &genesis_bytes);
        put_state(&txn, 1, &epoch_state, &epoch_bytes);
        let (head_slot, head_block) = if head_on_epoch {
            (SPE, epoch_block)
        } else {
            (SPE + 1, tail_block)
        };
        let stamp = Stamp {
            head_seq: SEQ,
            head_root: head_block,
            head_slot,
            finalized_root: epoch_block,
            finalized_slot: SPE,
        };
        txn::commit(txn, Update::New(stamp)).expect("stamp");
        Self {
            writer,
            genesis_state,
            epoch_state,
            genesis_block,
            epoch_block,
            tail_block,
            head_block,
            head_slot,
            finalized_slot: SPE,
            seq: SEQ,
            epoch_pubkey,
            epoch_balance: EPOCH_BALANCE,
            epoch_credentials,
            fork_previous: FORK_PREVIOUS,
            fork_current: FORK_CURRENT,
            fork_epoch: FORK_EPOCH,
            previous_justified_epoch: 3,
            previous_justified_root,
            current_justified_epoch: 2,
            current_justified_root: genesis_block,
            finalized_checkpoint_epoch: 1,
            finalized_checkpoint_root,
        }
    }

    /// A reader of this env. One process cannot open the env twice.
    #[must_use]
    pub fn reader(&self) -> Reader {
        Reader::over(Shared(Arc::clone(&self.writer)))
    }

    /// The env that the chain is in, for a test that puts rows of its own.
    #[must_use]
    pub fn writer(&self) -> &WriterEnv {
        &self.writer
    }

    /// What `GetState` reads: the finality checkpoints of the stored state `root`, then of the
    /// justified and of the finalized state.
    pub fn finality(&self, root: [u8; 32], deadline: &Deadline) -> [Result<Vec<u8>, ReadError>; 3] {
        let reader = self.reader();
        [
            StateRef::StateRoot(root),
            StateRef::Justified,
            StateRef::Finalized,
        ]
        .map(|id| {
            let ask = Ask {
                id,
                view: View::Finality,
                filter: Filter {
                    ids: Vec::new(),
                    statuses: Vec::new(),
                },
                spe: SPE,
                schedule: schedule(),
            };
            Ok(state::read(&reader, &ask, deadline)?.value.json)
        })
    }

    /// A Gloas state whose slot is 8, under epoch 1. The schedule says that slot is Fulu.
    pub fn store_gloas_at_fulu_slot(&self) -> [u8; 32] {
        let (bytes, root) = gloas_snapshot::<Minimal>(
            SPE,
            Fork {
                previous_version: [9, 9, 9, 9],
                current_version: [8, 8, 8, 8],
                epoch: 1,
            },
            zero_checkpoint(),
            zero_checkpoint(),
            zero_checkpoint(),
            Seed {
                pubkey: [0x33; 48],
                balance: 1,
                credentials: [0x22; 32],
            },
            1,
        );
        let txn = txn::begin(&self.writer).expect("write txn");
        put_state(&txn, 1, &root, &bytes);
        txn::commit(txn, Update::Carry).expect("carry");
        root
    }
}

fn schedule() -> ForkSchedule {
    ForkSchedule::new(
        ScheduledFork {
            version: [6, 0, 0, 1],
            epoch: 0,
        },
        ScheduledFork {
            version: [7, 0, 0, 1],
            epoch: FAR_FUTURE_EPOCH,
        },
    )
    .expect("Fulu before Gloas")
}

fn put_state(txn: &store_schema::txn::RwTxn<'_>, epoch: u64, root: &BlockRoot, bytes: &[u8]) {
    let table = txn.open_table(Some(STATES)).expect("states");
    txn.put(
        &table,
        epoch_state_key(epoch, root),
        bytes,
        libmdbx::WriteFlags::UPSERT,
    )
    .expect("state row");
}

struct Seed {
    pubkey: [u8; 48],
    balance: u64,
    credentials: [u8; 32],
}

fn snapshot<E: EthSpec>(
    slot: u64,
    fork: Fork,
    previous: Checkpoint,
    current: Checkpoint,
    finalized: Checkpoint,
    seed: Seed,
    validators: usize,
) -> (Vec<u8>, [u8; 32]) {
    let mut state = fulu_empty::<E>();
    state.slot = slot;
    state.fork = fork;
    state.previous_justified_checkpoint = previous;
    state.current_justified_checkpoint = current;
    state.finalized_checkpoint = finalized;
    let validator = validator_of(&seed);
    for _ in 0..validators {
        state.validators.push(validator.clone()).expect("validator");
        state.balances.push(seed.balance).expect("balance");
    }
    state.validators.apply_updates().expect("validators");
    state.balances.apply_updates().expect("balances");
    finish(&state)
}

fn gloas_snapshot<E: EthSpec>(
    slot: u64,
    fork: Fork,
    previous: Checkpoint,
    current: Checkpoint,
    finalized: Checkpoint,
    seed: Seed,
    validators: usize,
) -> (Vec<u8>, [u8; 32]) {
    let mut state = empty::<E>();
    state.slot = slot;
    state.fork = fork;
    state.previous_justified_checkpoint = previous;
    state.current_justified_checkpoint = current;
    state.finalized_checkpoint = finalized;
    let validator = validator_of(&seed);
    for _ in 0..validators {
        state.validators.push(validator.clone()).expect("validator");
        state.balances.push(seed.balance).expect("balance");
    }
    state.apply_updates().expect("flush milhouse");
    finish(&state)
}

fn validator_of(seed: &Seed) -> Validator {
    Validator {
        pubkey: seed.pubkey,
        withdrawal_credentials: Root::from(seed.credentials),
        effective_balance: seed.balance,
        slashed: false,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    }
}

fn finish<T: Encode + TreeHash>(state: &T) -> (Vec<u8>, [u8; 32]) {
    let root = state.tree_hash_root().0;
    let compressed = snap::raw::Encoder::new()
        .compress_vec(&state.as_ssz_bytes())
        .expect("snappy");
    (compressed, root)
}

fn block_ssz(slot: u64, parent: [u8; 32], salt: u64, state_root: [u8; 32]) -> Vec<u8> {
    let mut block = fulu_block::<Minimal>(slot, parent, salt);
    block.message.state_root = B256::from(state_root);
    let ssz = block.as_ssz_bytes();
    assert_eq!(
        u32::from_le_bytes(ssz[..4].try_into().expect("offset")),
        100
    );
    assert_eq!(&ssz[148..180], &state_root);
    ssz
}

fn fulu_block<E: EthSpec>(slot: u64, parent: [u8; 32], salt: u64) -> fulu::SignedBeaconBlock<E> {
    let root = |byte: u8| B256::repeat_byte(byte);
    fulu::SignedBeaconBlock {
        message: fulu::BeaconBlock {
            slot,
            proposer_index: salt % 64,
            parent_root: B256::from(parent),
            state_root: root(2),
            body: fulu::BeaconBlockBody {
                randao_reveal: [0x11; 96],
                eth1_data: fulu::Eth1Data {
                    deposit_root: root(4),
                    deposit_count: 5,
                    block_hash: root(6),
                },
                graffiti: B256::from(U256::from(salt)),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: fulu::SyncAggregate {
                    sync_committee_bits: BitVector::new(),
                    sync_committee_signature: [0xc0; 96],
                },
                execution_payload: fulu::ExecutionPayload {
                    parent_hash: root(7),
                    fee_recipient: Address::repeat_byte(8),
                    state_root: root(9),
                    receipts_root: root(10),
                    prev_randao: root(11),
                    logs_bloom: FixedVector::default(),
                    block_number: slot,
                    gas_limit: 13,
                    gas_used: 14,
                    timestamp: 15 + slot * 6,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::from(16),
                    block_hash: root(17),
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 18,
                    excess_blob_gas: 19,
                },
                bls_to_execution_changes: Default::default(),
                blob_kzg_commitments: Default::default(),
                execution_requests: fulu::ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                },
            },
        },
        signature: [0x22; 96],
    }
}

fn zero_checkpoint() -> Checkpoint {
    Checkpoint {
        epoch: 0,
        root: Root::ZERO,
    }
}

fn fulu_empty<E: EthSpec>() -> fulu::BeaconState<E> {
    fulu::BeaconState::default()
}

fn empty<E: EthSpec>() -> BeaconState<E> {
    BeaconState::default()
}

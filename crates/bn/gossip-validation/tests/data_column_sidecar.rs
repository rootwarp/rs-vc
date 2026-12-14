//! `validate_data_column_sidecar_gossip` (`gloas/p2p-interface.md` L1297-1349) and
//! `validate_data_column_sidecar_response` on a view that the tests build, and `Seen::resolve`
//! after the KZG check.
//!
//! The crate verifies no KZG proof. A test gives the KZG verdict itself, except
//! [`kzg_sets_match_spec`]: crypto-kzg gives the verdict of the sets of two cases of
//! consensus-spec-tests there.

use consensus_types::gloas::{
    BeaconBlock, BeaconState, Cell, Checkpoint, DataColumnSidecar, SignedBeaconBlock,
};
use consensus_types::primitives::{Bytes32, KZGCommitment, Root, Slot};
use consensus_types::Minimal;
use crypto_kzg::{Bytes48, TrustedSetup, BETA4_MAINNET_SHA256};
use gossip_validation::{
    validate_data_column_sidecar_gossip, validate_data_column_sidecar_response, Failure,
    IgnoreReason, KzgProofSet, PendingColumn, RejectReason, Seen, SeenKey, StoreView, Verdict,
};
use ssz::Decode;
use state_transition::testing::{registry_state, signed_block};
use state_transition::BackendError;
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::path::Path;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_MS: u64 = 1_700_000_000_000;
/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md` L303).
const DISPARITY_MS: u64 = 500;
/// The slot of the block of each test.
const SLOT: Slot = 9;
/// The column of each test, and so its subnet.
const INDEX: u64 = 5;
/// The blobs of the block of each test.
const BLOBS: usize = 3;

fn time_at(slot: Slot) -> u64 {
    GENESIS_MS + slot * SLOT_MS
}

/// `store.blocks`, `store.block_states` and the finalized checkpoint of the checks.
struct View {
    blocks: HashMap<Root, BeaconBlock<E>>,
    states: HashMap<Root, BeaconState<E>>,
    finalized: Checkpoint,
    genesis_ms: u64,
}

impl View {
    fn new() -> Self {
        Self {
            blocks: HashMap::new(),
            states: HashMap::new(),
            finalized: Checkpoint {
                epoch: 0,
                root: Root::ZERO,
            },
            genesis_ms: GENESIS_MS,
        }
    }

    /// Adds `block` with a post-state. The checks read of the state only that it is there.
    fn import(&mut self, block: BeaconBlock<E>) -> Root {
        let root = block.tree_hash_root();
        self.blocks.insert(root, block);
        self.states.insert(root, registry_state(&[], Bytes32::ZERO));
        root
    }
}

impl StoreView<E> for View {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        self.blocks.get(&root)
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        self.states.get(&root)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized
    }

    fn genesis_time_ms(&self) -> u64 {
        self.genesis_ms
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        NonZeroU64::new(SLOT_MS).unwrap()
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        panic!("no check of a column reads the head state")
    }

    fn time_ms(&self) -> u64 {
        panic!("the time is a parameter")
    }

    fn is_payload_verified(&self, _: Root) -> bool {
        panic!("no check of a column reads the payload")
    }
}

/// The commitment, the cell and the proof of blob `row`: each differs from the ones of the other
/// rows.
fn commitment(row: usize) -> KZGCommitment {
    [0xc0 + row as u8; 48]
}

fn cell(row: usize) -> Cell<E> {
    Cell::<E>::from_elem(0x10 + row as u8)
}

fn proof(row: usize) -> [u8; 48] {
    [0x80 + row as u8; 48]
}

/// A block of `slot` whose bid commits to `blobs` blobs.
fn block(slot: Slot, blobs: usize) -> BeaconBlock<E> {
    let mut block = signed_block::<E>(slot, 0).message;
    let bid = &mut block.body.signed_execution_payload_bid.message;
    let commitments: Vec<_> = (0..blobs).map(commitment).collect();
    bid.blob_kzg_commitments = commitments.try_into().unwrap();
    block
}

/// The column [`INDEX`] of the block `root` of `slot`, with `cells` cells and `proofs` proofs.
fn column(root: Root, slot: Slot, cells: usize, proofs: usize) -> DataColumnSidecar<E> {
    DataColumnSidecar {
        index: INDEX,
        column: (0..cells).map(cell).collect::<Vec<_>>().try_into().unwrap(),
        kzg_proofs: (0..proofs)
            .map(proof)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        slot,
        beacon_block_root: root,
    }
}

/// A view with a valid block of [`SLOT`], an empty `Seen`, and the valid column of that block.
struct World {
    view: View,
    seen: Seen,
    root: Root,
    column: DataColumnSidecar<E>,
}

fn world() -> World {
    let mut view = View::new();
    let root = view.import(block(SLOT, BLOBS));
    World {
        view,
        seen: Seen::default(),
        root,
        column: column(root, SLOT, BLOBS, BLOBS),
    }
}

impl World {
    /// The gossip checks of `sidecar` in its slot, on the subnet [`INDEX`].
    fn check<'a>(
        &'a self,
        sidecar: &'a DataColumnSidecar<E>,
    ) -> Result<PendingColumn<'a, E>, Failure> {
        let now = time_at(SLOT) + 100;
        validate_data_column_sidecar_gossip(&self.seen, &self.view, sidecar, now, INDEX)
    }

    /// The key of `sidecar`, which passes each check before KZG.
    fn key(&self, sidecar: &DataColumnSidecar<E>) -> SeenKey {
        self.check(sidecar).unwrap().seen_key
    }

    /// The verdict of `sidecar` with a valid KZG check.
    fn accept(&mut self, sidecar: &DataColumnSidecar<E>) -> Verdict {
        let key = self.key(sidecar);
        self.seen.resolve(key, Ok(true))
    }
}

fn already_seen(root: Root) -> Failure {
    Failure::Ignore(IgnoreReason::DataColumnSidecarAlreadySeen {
        block_root: root,
        index: INDEX,
    })
}

/// L1308-1311. The key is the block root and the index: a copy that differs in each other field
/// is a duplicate too, and the check comes before each other one.
#[test]
fn ignore_a_column_that_is_already_seen() {
    let mut w = world();
    let valid = w.column.clone();
    assert_eq!(w.accept(&valid), Verdict::Accept);
    assert!(w.seen.has_data_column_sidecar(w.root, INDEX));
    assert_eq!(w.check(&valid), Err(already_seen(w.root)));

    let other = column(w.root, SLOT + 100, 1, 2);
    let checked = validate_data_column_sidecar_gossip(&w.seen, &w.view, &other, 0, INDEX + 1);
    assert_eq!(checked, Err(already_seen(w.root)));

    // Another index of the block, and the same index of another block, are new.
    let mut next = valid.clone();
    next.index = INDEX + 1;
    let now = time_at(SLOT);
    assert!(validate_data_column_sidecar_gossip(&w.seen, &w.view, &next, now, INDEX + 1).is_ok());
    let twin = w.view.import(block(SLOT, BLOBS + 1));
    assert!(w.check(&column(twin, SLOT, BLOBS + 1, BLOBS + 1)).is_ok());
}

/// L1313-1315.
#[test]
fn reject_a_column_on_the_wrong_subnet() {
    let w = world();
    let now = time_at(SLOT);
    for subnet_id in [INDEX - 1, INDEX + 1, INDEX + 128] {
        assert_eq!(
            validate_data_column_sidecar_gossip(&w.seen, &w.view, &w.column, now, subnet_id),
            Err(Failure::Reject(RejectReason::WrongSubnet {
                subnet_id,
                expected: INDEX,
            }))
        );
    }
}

/// L1317-1320, with the disparity: the column passes from 500 ms before its slot.
#[test]
fn ignore_a_column_from_a_future_slot() {
    let w = world();
    let first = time_at(SLOT) - DISPARITY_MS;
    let at = |now| validate_data_column_sidecar_gossip(&w.seen, &w.view, &w.column, now, INDEX);
    assert_eq!(
        at(first - 1),
        Err(Failure::Ignore(IgnoreReason::FutureSlot(SLOT)))
    );
    assert!(at(first).is_ok());
}

/// L1322-1326. The column passes when its block arrives.
#[test]
fn ignore_a_column_of_an_unknown_block() {
    let mut w = world();
    let late = block(SLOT, 1);
    let early = column(late.tree_hash_root(), SLOT, 1, 1);
    let unknown = IgnoreReason::UnknownBlock(early.beacon_block_root);
    assert_eq!(w.check(&early), Err(Failure::Ignore(unknown)));
    w.view.import(late);
    assert_eq!(w.accept(&early), Verdict::Accept);
}

/// L1328-1330.
#[test]
fn reject_a_column_of_a_block_that_failed_validation() {
    let mut w = world();
    w.view.states.clear();
    let failed = RejectReason::BlockNotValid(w.root);
    assert_eq!(w.check(&w.column), Err(Failure::Reject(failed)));
}

/// L1334-1336.
#[test]
fn reject_a_column_of_another_slot_than_its_block() {
    let w = world();
    let lie = column(w.root, SLOT - 1, BLOBS, BLOBS);
    let mismatch = RejectReason::ColumnSlotMismatch {
        block: SLOT,
        sidecar: SLOT - 1,
    };
    assert_eq!(w.check(&lie), Err(Failure::Reject(mismatch)));
}

/// L1340-1342, each check of `verify_data_column_sidecar` (L292-318) in its order. A block
/// without blobs has no valid column.
#[test]
fn reject_a_column_that_fails_the_structural_checks() {
    let mut w = world();
    let no_blobs = w.view.import(block(SLOT, 0));
    let length = |cells, commitments| RejectReason::ColumnLengthMismatch { cells, commitments };
    let proofs = |cells, proofs| RejectReason::KzgProofsLengthMismatch { cells, proofs };
    for (root, cells, kzg_proofs, reason) in [
        (w.root, 0, 0, RejectReason::EmptyColumn),
        (w.root, 0, BLOBS, RejectReason::EmptyColumn),
        (w.root, BLOBS - 1, BLOBS - 1, length(BLOBS - 1, BLOBS)),
        (w.root, BLOBS + 1, BLOBS, length(BLOBS + 1, BLOBS)),
        (w.root, BLOBS, BLOBS - 1, proofs(BLOBS, BLOBS - 1)),
        (w.root, BLOBS, BLOBS + 1, proofs(BLOBS, BLOBS + 1)),
        (w.root, BLOBS, 0, proofs(BLOBS, 0)),
        (no_blobs, 0, 0, RejectReason::EmptyColumn),
        (no_blobs, 1, 1, length(1, 0)),
    ] {
        let bad = column(root, SLOT, cells, kzg_proofs);
        assert_eq!(
            w.check(&bad),
            Err(Failure::Reject(reason)),
            "{cells} {kzg_proofs}"
        );
    }
    // Column 128 is of subnet 0, so only the index check finds it. It comes first.
    for index in [128, u64::MAX] {
        let mut bad = column(w.root, SLOT, 0, 1);
        bad.index = index;
        let checked =
            validate_data_column_sidecar_gossip(&w.seen, &w.view, &bad, time_at(SLOT), index % 128);
        let range = RejectReason::ColumnIndexOutOfRange(index);
        assert_eq!(checked, Err(Failure::Reject(range)));
    }
}

/// L1344-1346, with the KZG verdict of the caller. Only a valid one marks the column as seen, so
/// a valid copy still passes after an invalid one.
#[test]
fn reject_a_column_with_invalid_kzg_proofs() {
    let mut w = world();
    let sidecar = w.column.clone();
    let key = w.key(&sidecar);
    assert_eq!(
        w.seen.resolve(key.clone(), Ok(false)),
        Verdict::Reject(RejectReason::InvalidKzgProofs)
    );
    let no_verdict = Err(BackendError("cl-verify is busy".into()));
    assert_eq!(
        w.seen.resolve(key, no_verdict),
        Verdict::Ignore(IgnoreReason::NoKzgVerdict)
    );
    assert_eq!(w.seen, Seen::default());
    assert_eq!(w.accept(&sidecar), Verdict::Accept);
}

/// The checks run in the order of the spec: a column that fails each check gets the verdict of
/// the first one, and the next one when that is repaired.
#[test]
fn the_checks_run_in_the_order_of_the_spec() {
    let mut w = world();
    let now = time_at(SLOT);
    let mut bad = column(Root::repeat_byte(0xaa), SLOT + 1, 1, 0);
    let check = |view: &View, bad: &_, subnet| {
        validate_data_column_sidecar_gossip(&Seen::default(), view, bad, now, subnet).unwrap_err()
    };
    let wrong = check(&w.view, &bad, 0);
    assert!(matches!(
        wrong,
        Failure::Reject(RejectReason::WrongSubnet { .. })
    ));
    let future = check(&w.view, &bad, INDEX);
    assert_eq!(future, Failure::Ignore(IgnoreReason::FutureSlot(SLOT + 1)));
    bad.slot = SLOT - 1;
    let unknown = check(&w.view, &bad, INDEX);
    assert!(matches!(
        unknown,
        Failure::Ignore(IgnoreReason::UnknownBlock(_))
    ));
    bad.beacon_block_root = w.root;
    let state = w.view.states.remove(&w.root).unwrap();
    let failed = check(&w.view, &bad, INDEX);
    assert_eq!(failed, Failure::Reject(RejectReason::BlockNotValid(w.root)));
    w.view.states.insert(w.root, state);
    let slot = check(&w.view, &bad, INDEX);
    assert!(matches!(
        slot,
        Failure::Reject(RejectReason::ColumnSlotMismatch { .. })
    ));
    bad.slot = SLOT;
    let length = check(&w.view, &bad, INDEX);
    assert!(matches!(
        length,
        Failure::Reject(RejectReason::ColumnLengthMismatch { .. })
    ));
}

/// Two copies that are both at the KZG verifier: one is ACCEPT.
#[test]
fn two_pending_copies_accept_once() {
    let mut w = world();
    let sidecar = w.column.clone();
    let (first, second) = (w.key(&sidecar), w.key(&sidecar));
    assert_eq!(w.seen.resolve(first, Ok(true)), Verdict::Accept);
    let once = w.seen.clone();
    assert_eq!(
        w.seen.resolve(second, Ok(true)),
        already_seen(w.root).into()
    );
    assert_eq!(w.seen, once);
}

/// Columns of roots that a peer made up, and invalid columns of a known block, do not change
/// `Seen`: it gets an entry only for a block of the store.
#[test]
fn a_flood_of_invalid_columns_does_not_grow_seen() {
    let mut w = world();
    for i in 0..2_000_u64 {
        let fake = column(i.tree_hash_root(), SLOT, BLOBS, BLOBS);
        assert!(matches!(
            w.check(&fake),
            Err(Failure::Ignore(IgnoreReason::UnknownBlock(_)))
        ));
        let key = w.key(&w.column);
        assert!(matches!(w.seen.resolve(key, Ok(false)), Verdict::Reject(_)));
    }
    assert_eq!(w.seen, Seen::default());
    assert_eq!(w.seen.data_column_sidecar_block_count(), 0);
}

/// The 128 columns of a block are one entry, and the entry goes when its block is finalized. The
/// floor then stops a copy, also one that was at the verifier, and also if the finalized
/// checkpoint of the view goes back.
#[test]
fn a_valid_column_prunes_seen_to_the_finalized_slot() {
    let mut w = world();
    let mut sidecar = w.column.clone();
    for index in 0..128 {
        sidecar.index = index;
        let now = time_at(SLOT);
        let checked =
            validate_data_column_sidecar_gossip(&w.seen, &w.view, &sidecar, now, index).unwrap();
        let key = checked.seen_key;
        assert_eq!(w.seen.resolve(key, Ok(true)), Verdict::Accept);
    }
    assert_eq!(w.seen.data_column_sidecar_block_count(), 1);

    let twin = w.view.import(block(SLOT, 1));
    let pending = w.key(&column(twin, SLOT, 1, 1));
    // Epoch 2 starts at slot 16.
    let later = w.view.import(block(17, 1));
    w.view.finalized.epoch = 2;
    let checked = column(later, 17, 1, 1);
    let now = time_at(17);
    let key = validate_data_column_sidecar_gossip(&w.seen, &w.view, &checked, now, INDEX)
        .unwrap()
        .seen_key;
    assert_eq!(w.seen.resolve(key, Ok(true)), Verdict::Accept);
    assert_eq!(w.seen.data_column_sidecar_block_count(), 1);
    assert!(!w.seen.has_data_column_sidecar(w.root, INDEX));
    assert_eq!(w.seen.min_data_column_sidecar_slot(), 17);

    let before_floor = Failure::Ignore(IgnoreReason::BeforeSeenFloor {
        slot: SLOT,
        floor: 17,
    });
    assert_eq!(
        w.seen.resolve(pending, Ok(true)),
        before_floor.clone().into()
    );
    w.view.finalized.epoch = 0;
    assert_eq!(w.check(&w.column), Err(before_floor));
    assert_eq!(w.seen.data_column_sidecar_block_count(), 1);
}

/// A valid column of a finalized block is IGNORE on gossip and passes as a response, and so do a
/// duplicate and a column that is early. No check of the content goes away.
#[test]
fn reqresp_mode_skips_gossip_checks() {
    let mut w = world();
    let old = w.column.clone();
    assert_eq!(w.accept(&old), Verdict::Accept);
    assert_eq!(w.check(&old), Err(already_seen(w.root)));
    let set = validate_data_column_sidecar_response(&w.view, &old).unwrap();
    assert_eq!(set.cells().len(), BLOBS);

    // The block of slot 9 is before the finalized slot 16, and `Seen` is empty.
    w.seen = Seen::default();
    w.view.finalized.epoch = 2;
    let late = IgnoreReason::BeforeSeenFloor {
        slot: SLOT,
        floor: 17,
    };
    let now = time_at(20);
    let checked = validate_data_column_sidecar_gossip(&w.seen, &w.view, &old, now, INDEX);
    assert_eq!(checked, Err(Failure::Ignore(late)));
    let set = validate_data_column_sidecar_response(&w.view, &old).unwrap();
    assert_eq!(set.cells().len(), BLOBS);

    let respond = |view: &View, bad: &_| {
        validate_data_column_sidecar_response(view, bad).map(|set| set.cells().len())
    };
    let reject = |reason| Err(Failure::Reject(reason));
    let fake = column(Root::ZERO, SLOT, BLOBS, BLOBS);
    let unknown = Failure::Ignore(IgnoreReason::UnknownBlock(Root::ZERO));
    assert_eq!(respond(&w.view, &fake), Err(unknown));
    assert_eq!(
        respond(&w.view, &column(w.root, SLOT + 1, BLOBS, BLOBS)),
        reject(RejectReason::ColumnSlotMismatch {
            block: SLOT,
            sidecar: SLOT + 1,
        })
    );
    let mut bad = old.clone();
    bad.index = 128;
    assert_eq!(
        respond(&w.view, &bad),
        reject(RejectReason::ColumnIndexOutOfRange(128))
    );
    let empty = column(w.root, SLOT, 0, 0);
    assert_eq!(respond(&w.view, &empty), reject(RejectReason::EmptyColumn));
    assert_eq!(
        respond(&w.view, &column(w.root, SLOT, 1, 1)),
        reject(RejectReason::ColumnLengthMismatch {
            cells: 1,
            commitments: BLOBS,
        })
    );
    assert_eq!(
        respond(&w.view, &column(w.root, SLOT, BLOBS, 1)),
        reject(RejectReason::KzgProofsLengthMismatch {
            cells: BLOBS,
            proofs: 1,
        })
    );
    w.view.states.clear();
    assert_eq!(
        respond(&w.view, &old),
        reject(RejectReason::BlockNotValid(w.root))
    );
}

/// A row has the fields of `KzgCellProof` (`proto/ethswarm/verify/v1`), row `i` of each list.
#[test]
fn the_rows_of_a_set_are_the_cells_of_verify_kzg() {
    let w = world();
    let checked = w.check(&w.column).unwrap();
    let rows = checked.kzg_set.rows();
    assert_eq!(rows.len(), BLOBS);
    for (i, row) in rows.enumerate() {
        assert_eq!(row.commitment, &commitment(i));
        assert_eq!(row.cell_index, INDEX);
        assert_eq!(row.cell, &cell(i)[..]);
        assert_eq!(row.proof, &proof(i));
    }
}

/// The bytes of the only file of `case` whose name starts with `prefix`.
fn fixture(case: &str, prefix: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/consensus-specs")
        .join(case);
    let mut files = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
    let file = files
        .find(|f| f.file_name().unwrap().to_str().unwrap().starts_with(prefix))
        .unwrap();
    let raw = std::fs::read(file).unwrap();
    snap::raw::Decoder::new().decompress_vec(&raw).unwrap()
}

fn kzg_verdict(setup: &TrustedSetup, set: &KzgProofSet<'_, E>) -> bool {
    let points = |points: &[[u8; 48]]| points.iter().map(|p| Bytes48::new(*p)).collect::<Vec<_>>();
    let cells: Vec<_> = set
        .cells()
        .iter()
        .map(|cell| crypto_kzg::Cell::new(cell[..].try_into().unwrap()))
        .collect();
    setup
        .verify_cell_kzg_proof_batch(
            &points(set.commitments()),
            set.cell_indices(),
            &cells,
            &points(set.proofs()),
        )
        .unwrap()
}

/// The sets of two cases of consensus-spec-tests (`tests/fixtures/README.md`) are the inputs of
/// `verify_cell_kzg_proof_batch` in `verify_data_column_sidecar_kzg_proofs` (L268-286): the test
/// reads the cells and the proofs from the SSZ bytes of the sidecar at their offsets, and
/// crypto-kzg gives the verdict that the case expects.
#[test]
fn kzg_sets_match_spec() {
    let setup =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../crypto-kzg/data/trusted_setup_4096.json");
    let setup = TrustedSetup::load_pinned(setup, BETA4_MAINNET_SHA256).unwrap();
    for (case, blobs, valid) in [
        ("gossip_data_column_sidecar__valid", 15, true),
        (
            "gossip_data_column_sidecar__reject_invalid_kzg_proofs",
            1,
            false,
        ),
    ] {
        let block = SignedBeaconBlock::<E>::from_ssz_bytes(&fixture(case, "block_")).unwrap();
        let commitments = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .clone();
        let commitments = commitments.blob_kzg_commitments.to_vec();
        let ssz = fixture(case, "data_column_sidecar_");
        let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&ssz).unwrap();
        // index (8), the offsets of column and kzg_proofs (4 each), slot (8), root (32).
        let offset = |at: usize| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap()) as usize;
        let (cells, proofs) = (&ssz[offset(8)..offset(12)], &ssz[offset(12)..]);

        let mut view = View::new();
        view.genesis_ms = 0;
        view.import(block.message);
        // `current_time_ms` and `subnet_id` of the `meta.yaml` of both cases.
        let checked =
            validate_data_column_sidecar_gossip(&Seen::default(), &view, &sidecar, 6500, 0)
                .unwrap();
        let set = &checked.kzg_set;
        assert_eq!(commitments.len(), blobs, "{case}");
        assert_eq!(set.commitments(), commitments, "{case}");
        assert_eq!(set.cell_indices(), vec![sidecar.index; blobs], "{case}");
        assert!(
            set.cells().iter().flat_map(|c| c.iter()).eq(cells),
            "{case}"
        );
        assert_eq!(set.proofs().concat(), proofs, "{case}");
        assert_eq!(kzg_verdict(&setup, set), valid, "{case}");
        let response = validate_data_column_sidecar_response(&view, &sidecar).unwrap();
        assert_eq!(&response, set, "{case}");
    }
}

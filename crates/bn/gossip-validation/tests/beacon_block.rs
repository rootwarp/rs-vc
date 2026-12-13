//! `validate_beacon_block_gossip` (`gloas/p2p-interface.md` L565-669) against a fork-choice store
//! that the tests build, and `Seen::resolve` after the signature check. There is one test for
//! each IGNORE and each REJECT branch, named `ignore_*` and `reject_*`, in spec order.
//!
//! The store has the anchor `a` at slot 0 and the blocks `p` and `q` of slot 1 on it. `p` is the
//! first, thus the head (it gets the proposer boost). The block of a test is at slot 2 on `p`,
//! unless the test says another.
//!
//! The test provider does not run the state transition. The post-state of `q` has another fork
//! version, proposer lookahead and latest block hash, so a test can tell which state a check
//! reads.
//!
//! This crate links no BLS library. A test gives the BLS verdict of a pending set itself.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, Deposit};
use consensus_types::gloas::{ExecutionPayloadBid, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Root, Slot, ValidatorIndex};
use consensus_types::signing::{
    compute_signing_root, SignatureSet, SignerRef, DOMAIN_BEACON_PROPOSER,
};
use consensus_types::Minimal;
use fork_choice::testing::{mark_payload_verified, set_finalized_checkpoint};
use fork_choice::{get_checkpoint_block, get_forkchoice_store, get_head, on_block, on_tick};
use fork_choice::{StateProvider, Store};
use gossip_validation::{
    lookahead_proposer, validate_beacon_block_gossip, verify_block_limits, BodyOperationCounts,
    IgnoreReason, OperationKind, RejectReason, RequestCounts, RequestKind, Seen, SeenKey,
    StoreView, Verdict,
};
use ssz::Decode;
use state_transition::accessors::get_domain;
use state_transition::caches::get_beacon_proposer_index;
use state_transition::per_slot::process_slots;
use state_transition::testing::{genesis_state, no_bls, refresh_lookahead, signed_block};
use state_transition::{state_root, BackendError, StfError};
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md` L303).
const DISPARITY_MS: u64 = 500;
/// The blob limit of the tests in epoch 0. Each later epoch has one blob more.
const MAX_BLOBS: u64 = 3;
/// The proposers of `p` and `q`.
const P_PROPOSER: ValidatorIndex = 1;
const Q_PROPOSER: ValidatorIndex = 2;
/// The post-state of a block of this proposer finalizes the parent of the block in epoch 1.
const FINALIZER: ValidatorIndex = 3;
/// The fork versions of epoch 0, on the chain of each block and on the chain of `q`. From epoch
/// 1, each chain has the Gloas version.
const VERSION: [u8; 4] = [8, 8, 8, 8];
const Q_VERSION: [u8; 4] = [9, 9, 9, 9];

/// The block hash of the bid of `p` and of `q`.
fn parent_bid_hash() -> Root {
    Root::repeat_byte(0xbb)
}

/// `latest_block_hash` of the post-states of `a` and `p`: the execution head of an EMPTY `p`.
fn execution_head() -> Root {
    Root::repeat_byte(0xe1)
}

/// `latest_block_hash` of the post-state of `q`.
fn q_execution_head() -> Root {
    Root::repeat_byte(0xe2)
}

fn time_at(slot: Slot) -> u64 {
    GENESIS_TIME * 1000 + slot * SLOT_MS
}

fn blob_limit(epoch: Epoch) -> u64 {
    MAX_BLOBS + epoch
}

struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        signed: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        let block = &signed.message;
        state.slot = block.slot;
        state.latest_execution_payload_bid =
            block.body.signed_execution_payload_bid.message.clone();
        if block.proposer_index == FINALIZER {
            let root = block.parent_root;
            state.current_justified_checkpoint = Checkpoint { epoch: 1, root };
            state.finalized_checkpoint = Checkpoint { epoch: 1, root };
        }
        if block.proposer_index == Q_PROPOSER {
            state.fork.previous_version = Q_VERSION;
            state.latest_block_hash = q_execution_head();
            for proposer in 0..16 {
                let entry = state.proposer_lookahead.get_mut(proposer).unwrap();
                *entry = (*entry + 1) % 64;
            }
        }
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// The fork-choice store of the tests, with what a test changes in the view of it.
struct World {
    store: Store<E>,
    anchor: Root,
    p: Root,
    q: Root,
    /// Blocks that are seen, but have no post-state: they failed validation.
    no_post_state: Vec<Root>,
    /// Blocks that the view does not have.
    missing: Vec<Root>,
    /// The head block of the view.
    head: Option<Root>,
}

impl StoreView<E> for World {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        if self.missing.contains(&root) {
            return None;
        }
        StoreView::block(&self.store, root)
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        if self.no_post_state.contains(&root) {
            return None;
        }
        StoreView::block_state(&self.store, root)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        self.store.finalized_checkpoint()
    }

    fn genesis_time_ms(&self) -> u64 {
        self.store.genesis_time_ms()
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        self.store.slot_duration_ms()
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        Store::block_state(&self.store, self.head?)
    }

    fn time_ms(&self) -> u64 {
        self.store.time_ms()
    }

    fn is_payload_verified(&self, root: Root) -> bool {
        StoreView::is_payload_verified(&self.store, root)
    }
}

/// A block at `slot` by `proposer` on the EMPTY payload of `parent`, whose execution head is
/// `head`. The bid has the block hash [`parent_bid_hash`].
fn block_on(parent: Root, slot: Slot, proposer: u64, head: Root) -> SignedBeaconBlock<E> {
    let mut block = signed_block::<E>(slot, proposer);
    block.message.parent_root = parent;
    let bid = bid_of(&mut block);
    bid.parent_block_root = parent;
    bid.parent_block_hash = head;
    bid.block_hash = parent_bid_hash();
    block
}

fn bid_of(block: &mut SignedBeaconBlock<E>) -> &mut ExecutionPayloadBid<E> {
    &mut block.message.body.signed_execution_payload_bid.message
}

fn root_of(signed: &SignedBeaconBlock<E>) -> Root {
    signed.message.tree_hash_root()
}

fn world() -> World {
    let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
    state.genesis_time = GENESIS_TIME;
    state.latest_block_hash = execution_head();
    state.fork.previous_version = VERSION;
    state.fork.epoch = 1;
    refresh_lookahead(&mut state);
    state.apply_updates().unwrap();
    let mut anchor = signed_block::<E>(0, 0).message;
    anchor.state_root = state_root(&mut state).unwrap();
    let anchor_root = anchor.tree_hash_root();
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    let mut store = get_forkchoice_store(state, anchor, slot_duration).unwrap();
    on_tick(&mut store, time_at(1)).unwrap();
    let p = block_on(anchor_root, 1, P_PROPOSER, execution_head());
    let q = block_on(anchor_root, 1, Q_PROPOSER, execution_head());
    for block in [&p, &q] {
        on_block(&mut store, &Provider, block).unwrap();
    }
    assert_eq!(get_head(&store).unwrap().root, root_of(&p));
    World {
        store,
        anchor: anchor_root,
        p: root_of(&p),
        q: root_of(&q),
        no_post_state: vec![],
        missing: vec![],
        head: Some(root_of(&p)),
    }
}

impl World {
    /// The valid block of `slot` on the EMPTY payload of `parent` (`p` or `q`).
    fn valid_on(&self, parent: Root, slot: Slot) -> SignedBeaconBlock<E> {
        let state = Store::block_state(&self.store, parent).unwrap();
        let proposer = lookahead_proposer(state, slot).unwrap();
        block_on(parent, slot, proposer, state.latest_block_hash)
    }

    /// The valid block of slot 2 on `p`.
    fn valid(&self) -> SignedBeaconBlock<E> {
        self.valid_on(self.p, 2)
    }

    fn validate_at(&self, seen: &Seen, block: &SignedBeaconBlock<E>, time_ms: u64) -> Verdict {
        validate_beacon_block_gossip(seen, self, block, time_ms, &blob_limit)
    }

    /// The verdict of `block` before its signature check, in its slot.
    fn validate(&self, seen: &Seen, block: &SignedBeaconBlock<E>) -> Verdict {
        self.validate_at(seen, block, time_at(block.message.slot) + 100)
    }

    /// The verdict of `block` with the BLS verdict `signatures`. It must reach the signature
    /// check.
    fn resolve(
        &self,
        seen: &mut Seen,
        block: &SignedBeaconBlock<E>,
        signatures: Result<bool, BackendError>,
    ) -> Verdict {
        let (_, key) = pending(self.validate(seen, block));
        seen.resolve(key, signatures)
    }

    /// `block` gives `want` before its signature check, in its slot.
    fn assert_before_signature(&self, block: &SignedBeaconBlock<E>, want: Verdict) {
        assert_eq!(self.validate(&Seen::default(), block), want);
    }

    /// `block` gives `want` only once its signature is valid, and does not change `Seen`. With an
    /// invalid signature it is REJECT for the signature, the earlier check of the spec.
    fn assert_after_signature(&self, block: &SignedBeaconBlock<E>, want: Verdict) {
        let mut seen = Seen::default();
        assert_eq!(self.resolve(&mut seen, block, Ok(true)), want);
        assert_eq!(
            self.resolve(&mut seen, block, Ok(false)),
            Verdict::Reject(RejectReason::InvalidSignature)
        );
        assert_eq!(
            self.resolve(&mut seen, block, no_verdict()),
            Verdict::Ignore(IgnoreReason::NoSignatureVerdict)
        );
        assert_eq!(seen, Seen::default());
    }
}

fn no_verdict() -> Result<bool, BackendError> {
    Err(BackendError("verify.v1 timed out".into()))
}

fn pending(verdict: Verdict) -> (Vec<SignatureSet>, SeenKey) {
    match verdict {
        Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
        other => panic!("expected a pending verdict, got {other:?}"),
    }
}

fn already_seen(block: &SignedBeaconBlock<E>) -> Verdict {
    Verdict::Ignore(IgnoreReason::BeaconBlockAlreadySeen {
        slot: block.message.slot,
        proposer_index: block.message.proposer_index,
    })
}

#[test]
fn a_valid_block_waits_for_its_signature_and_then_accepts() {
    let w = world();
    let block = w.valid();
    let (slot, proposer) = (2, block.message.proposer_index);
    let mut seen = Seen::default();
    let (_, key) = pending(w.validate(&seen, &block));
    assert!(!seen.has_beacon_block(slot, proposer));
    assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
    assert!(seen.has_beacon_block(slot, proposer));
}

/// L580-583. The second block is another block of the same slot and proposer.
#[test]
fn ignore_a_second_block_of_the_slot_and_proposer() {
    let w = world();
    let first = w.valid();
    let mut second = first.clone();
    second.message.body.graffiti = Root::repeat_byte(7);
    let mut seen = Seen::default();
    assert_eq!(w.resolve(&mut seen, &first, Ok(true)), Verdict::Accept);
    for copy in [&first, &second] {
        assert_eq!(w.validate(&seen, copy), already_seen(copy));
    }
    // Another slot of the same proposer is another key.
    let mut later = first.clone();
    later.message.slot = 3;
    pending(w.validate(&seen, &later));
}

/// L585-588, with `is_future_slot` of `phase0/p2p-interface.md` L362-372.
#[test]
fn ignore_a_block_from_a_future_slot() {
    let (w, seen) = (world(), Seen::default());
    let block = w.valid();
    let edge = time_at(2) - DISPARITY_MS;
    assert_eq!(
        w.validate_at(&seen, &block, edge - 1),
        Verdict::Ignore(IgnoreReason::FutureSlot(2))
    );
    pending(w.validate_at(&seen, &block, edge));
    // A slot whose time overflows `u64` is in the future.
    let mut last = block;
    last.message.slot = Slot::MAX;
    assert_eq!(
        w.validate_at(&seen, &last, u64::MAX),
        Verdict::Ignore(IgnoreReason::FutureSlot(Slot::MAX))
    );
}

/// L590-595: a block of the finalized slot itself is IGNORE too.
#[test]
fn ignore_a_block_that_is_not_after_the_finalized_slot() {
    let (mut w, seen) = (world(), Seen::default());
    let root = w.p;
    set_finalized_checkpoint(&mut w.store, Checkpoint { epoch: 1, root });
    for slot in [7, 8] {
        let mut block = w.valid();
        block.message.slot = slot;
        w.assert_before_signature(
            &block,
            Verdict::Ignore(IgnoreReason::NotAfterFinalizedSlot {
                slot,
                finalized_slot: 8,
            }),
        );
    }
    let block = w.valid_on(w.p, 9);
    pending(w.validate(&seen, &block));
}

/// The limits of L597-603 for a block with no requests and the operation counts in spec order.
fn body_limits(counts: [usize; 7]) -> Result<(), RejectReason> {
    let counts = BodyOperationCounts {
        proposer_slashings: counts[0],
        attester_slashings: counts[1],
        attestations: counts[2],
        deposits: counts[3],
        voluntary_exits: counts[4],
        bls_to_execution_changes: counts[5],
        payload_attestations: counts[6],
    };
    verify_block_limits::<E>(&counts, &RequestCounts::default())
}

/// L597-599 and `verify_block_body_operation_limits` L470-501: each limit of the minimal preset.
#[test]
fn reject_a_body_operation_count_past_its_limit() {
    use OperationKind::*;
    let table = [
        (ProposerSlashing, 16),
        (AttesterSlashing, 1),
        (Attestation, 8),
        (Deposit, 0),
        (VoluntaryExit, 16),
        (BlsToExecutionChange, 16),
        (PayloadAttestation, 4),
    ];
    let mut counts = table.map(|(_, limit)| limit);
    assert_eq!(body_limits(counts), Ok(()));
    // From the last check to the first: each earlier check has precedence.
    for (i, (kind, limit)) in table.into_iter().enumerate().rev() {
        let count = limit + 1;
        counts[i] = count;
        let want = RejectReason::TooManyOperations { kind, count, limit };
        assert_eq!(body_limits(counts), Err(want));
    }
}

/// L597-599 in the validation function: the type bounds of a decoded body let a deposit through.
/// The check comes before the parent is read.
#[test]
fn reject_a_block_with_a_deposit() {
    let w = world();
    let mut block = w.valid();
    let deposit = Deposit::from_ssz_bytes(&[0; 33 * 32 + 184]).unwrap();
    block.message.body.deposits = vec![deposit].try_into().unwrap();
    block.message.parent_root = Root::repeat_byte(0xaa);
    w.assert_before_signature(
        &block,
        Verdict::Reject(RejectReason::TooManyOperations {
            kind: OperationKind::Deposit,
            count: 1,
            limit: 0,
        }),
    );
}

/// L601-603, after the operation limits. The types of a decoded body bound each request list at its
/// limit, so the counts are the input. `tests/execution_payload.rs` has the limit of each list.
#[test]
fn reject_parent_execution_requests_past_their_limit() {
    let mut body = BodyOperationCounts::default();
    let mut requests = RequestCounts {
        builder_exits: 16,
        ..Default::default()
    };
    assert_eq!(verify_block_limits::<E>(&body, &requests), Ok(()));
    requests.builder_exits = 17;
    let want = RejectReason::TooManyRequests {
        kind: RequestKind::BuilderExit,
        count: 17,
        limit: 16,
    };
    assert_eq!(verify_block_limits::<E>(&body, &requests), Err(want));
    body.payload_attestations = 5;
    let got = verify_block_limits::<E>(&body, &requests);
    assert!(matches!(got, Err(RejectReason::TooManyOperations { .. })));
}

/// L605-608.
#[test]
fn ignore_a_block_with_an_unknown_parent() {
    let w = world();
    let mut block = w.valid();
    block.message.parent_root = Root::repeat_byte(0xaa);
    w.assert_before_signature(
        &block,
        Verdict::Ignore(IgnoreReason::UnknownParent(Root::repeat_byte(0xaa))),
    );
}

/// L610-612.
#[test]
fn reject_a_block_whose_parent_failed_validation() {
    let mut w = world();
    let block = w.valid();
    w.no_post_state.push(w.p);
    w.assert_before_signature(&block, Verdict::Reject(RejectReason::ParentNotValid(w.p)));
}

/// L616-618.
#[test]
fn reject_a_proposer_index_past_the_registry() {
    let (w, seen) = (world(), Seen::default());
    for index in [64, u64::MAX] {
        let mut block = w.valid();
        block.message.proposer_index = index;
        w.assert_before_signature(
            &block,
            Verdict::Reject(RejectReason::UnknownValidator(index)),
        );
    }
    let mut last = w.valid();
    last.message.proposer_index = 63;
    pending(w.validate(&seen, &last));
}

/// L620-626.
#[test]
fn reject_an_invalid_proposer_signature() {
    let w = world();
    let mut seen = Seen::default();
    assert_eq!(
        w.resolve(&mut seen, &w.valid(), Ok(false)),
        Verdict::Reject(RejectReason::InvalidSignature)
    );
    assert_eq!(seen, Seen::default());
}

/// L614 and L622: the domain of the signature is of the head state, not of the parent state.
#[test]
fn the_signature_set_reads_the_head_state() {
    let w = world();
    let block = w.valid_on(w.q, 2);
    let (sets, _) = pending(w.validate(&Seen::default(), &block));
    let set_on = |state, block: &SignedBeaconBlock<E>, epoch| {
        let domain = get_domain(state, DOMAIN_BEACON_PROPOSER, Some(epoch));
        let root = compute_signing_root(&block.message, domain);
        let signer = SignerRef::Validator(block.message.proposer_index);
        vec![SignatureSet::single(signer, root, block.signature)]
    };
    let [head, parent] = [w.p, w.q].map(|r| Store::block_state(&w.store, r).unwrap());
    assert_ne!(set_on(head, &block, 0), set_on(parent, &block, 0));
    assert_eq!(sets, set_on(head, &block, 0));
    // The domain is of the epoch of the block, not of the head state.
    let later = w.valid_on(w.p, 8);
    let (sets, _) = pending(w.validate(&Seen::default(), &later));
    assert_ne!(set_on(head, &later, 0), set_on(head, &later, 1));
    assert_eq!(sets, set_on(head, &later, 1));
}

#[test]
fn ignore_a_block_when_the_store_has_no_head_state() {
    let mut w = world();
    w.head = None;
    w.assert_before_signature(&w.valid(), Verdict::Ignore(IgnoreReason::NoHeadState));
}

/// L628-632.
#[test]
fn ignore_a_block_on_a_full_parent_until_the_payload_is_verified() {
    let mut w = world();
    let mut block = w.valid();
    bid_of(&mut block).parent_block_hash = parent_bid_hash();
    let want = Verdict::Ignore(IgnoreReason::ParentPayloadNotVerified(w.p));
    w.assert_after_signature(&block, want);
    let root = w.p;
    mark_payload_verified(&mut w.store, root);
    let mut seen = Seen::default();
    assert_eq!(w.resolve(&mut seen, &block, Ok(true)), Verdict::Accept);
}

/// L634-636.
#[test]
fn reject_a_block_that_is_not_after_its_parent() {
    let w = world();
    let mut block = w.valid();
    block.message.slot = 1;
    let want = Verdict::Reject(RejectReason::NotAfterParent {
        block: 1,
        parent: 1,
    });
    w.assert_after_signature(&block, want);
}

/// L638-643.
#[test]
fn reject_a_block_that_does_not_descend_from_the_finalized_block() {
    let mut w = world();
    let block = w.valid_on(w.p, 9);
    // `q` is finalized in epoch 1, and `p` is not on its chain.
    let finalized = Checkpoint {
        epoch: 1,
        root: w.q,
    };
    set_finalized_checkpoint(&mut w.store, finalized.clone());
    assert_eq!(get_checkpoint_block(&w.store, w.p, 1), Ok(w.p));
    let want = Verdict::Reject(RejectReason::NotFinalizedDescendant {
        finalized: finalized.root,
        checkpoint_block: w.p,
    });
    w.assert_after_signature(&block, want);
}

/// A prune dropped the parent, and the store retains it: the spec's store still has it.
#[test]
fn reject_a_block_on_a_parent_that_finality_dropped() {
    let mut w = world();
    let block = w.valid_on(w.p, 9);
    on_tick(&mut w.store, time_at(9)).unwrap();
    let c = block_on(w.q, 9, FINALIZER, q_execution_head());
    on_block(&mut w.store, &Provider, &c).unwrap();
    // A tick in the same slot prunes.
    on_tick(&mut w.store, time_at(9)).unwrap();
    assert!(Store::block(&w.store, w.p).is_none());
    w.head = Some(root_of(&c));
    let want = Verdict::Reject(RejectReason::NotFinalizedDescendant {
        finalized: w.q,
        checkpoint_block: w.p,
    });
    w.assert_after_signature(&block, want);
}

/// The walk to the finalized slot goes through each parent, and a store that lost a block of the
/// way proves nothing.
#[test]
fn ignore_a_block_when_the_store_lost_its_finalized_ancestor() {
    let mut w = world();
    let block = w.valid();
    let mut seen = Seen::default();
    let root = Root::repeat_byte(0xab);
    let epoch = 0;
    set_finalized_checkpoint(&mut w.store, Checkpoint { epoch, root });
    let want = Verdict::Reject(RejectReason::NotFinalizedDescendant {
        finalized: root,
        checkpoint_block: w.anchor,
    });
    assert_eq!(w.resolve(&mut seen, &block, Ok(true)), want);
    w.missing.push(w.anchor);
    let want = Verdict::Ignore(IgnoreReason::UnknownAncestor(w.anchor));
    w.assert_after_signature(&block, want);
}

/// L645-649: the limit is the one of the epoch of the block.
#[test]
fn reject_more_blob_commitments_than_the_limit_of_the_epoch() {
    let w = world();
    for slot in [2, 8] {
        let limit = blob_limit(slot / 8);
        let with_blobs = |count: u64| {
            let mut block = w.valid_on(w.p, slot);
            bid_of(&mut block).blob_kzg_commitments =
                vec![[0xc0; 48]; count as usize].try_into().unwrap();
            block
        };
        let mut seen = Seen::default();
        let at_limit = with_blobs(limit);
        assert_eq!(w.resolve(&mut seen, &at_limit, Ok(true)), Verdict::Accept);
        let want = Verdict::Reject(RejectReason::TooManyBlobCommitments {
            count: limit as usize + 1,
            limit,
        });
        w.assert_after_signature(&with_blobs(limit + 1), want);
    }
}

/// L651-653.
#[test]
fn reject_a_bid_for_another_parent() {
    let w = world();
    let mut block = w.valid();
    bid_of(&mut block).parent_block_root = w.q;
    let want = Verdict::Reject(RejectReason::BidParentRootMismatch {
        bid: w.q,
        block: w.p,
    });
    w.assert_after_signature(&block, want);
}

/// L655-661: the expected proposer is the one of the chain of the parent, not of the head.
#[test]
fn reject_a_block_of_an_unexpected_proposer() {
    let w = world();
    let on_q = w.valid_on(w.q, 2);
    let mut block = w.valid();
    let expected = block.message.proposer_index;
    assert_ne!(on_q.message.proposer_index, expected);
    let mut seen = Seen::default();
    assert_eq!(w.resolve(&mut seen, &on_q, Ok(true)), Verdict::Accept);
    block.message.proposer_index = on_q.message.proposer_index;
    let want = Verdict::Reject(RejectReason::UnexpectedProposer {
        block: on_q.message.proposer_index,
        expected,
    });
    w.assert_after_signature(&block, want);
}

/// L663-666: the execution head is the one of the parent state, not of the head state.
#[test]
fn reject_a_bid_that_is_not_on_the_execution_head_of_an_empty_parent() {
    let w = world();
    for (parent, head, other) in [
        (w.p, execution_head(), q_execution_head()),
        (w.q, q_execution_head(), execution_head()),
    ] {
        let mut block = w.valid_on(parent, 2);
        let mut seen = Seen::default();
        assert_eq!(w.resolve(&mut seen, &block, Ok(true)), Verdict::Accept);
        bid_of(&mut block).parent_block_hash = other;
        let want = Verdict::Reject(RejectReason::BidParentHashMismatch {
            bid: other,
            expected: head,
        });
        w.assert_after_signature(&block, want);
    }
}

/// A block that fails each check after the signature gives the first of them in spec order, and
/// then the next one once that check passes.
#[test]
fn the_checks_after_the_signature_keep_the_spec_order() {
    use RejectReason::*;
    let mut w = world();
    let good = w.valid();
    let mut block = good.clone();
    block.message.slot = 1;
    block.message.proposer_index ^= 1;
    let bid = bid_of(&mut block);
    bid.parent_block_hash = parent_bid_hash();
    bid.parent_block_root = w.q;
    bid.blob_kzg_commitments = vec![[0xc0; 48]; 4].try_into().unwrap();
    let finalize = |w: &mut World, root| {
        set_finalized_checkpoint(&mut w.store, Checkpoint { epoch: 0, root });
    };
    finalize(&mut w, Root::repeat_byte(0xab));
    let verdict =
        |w: &World, block: &SignedBeaconBlock<E>| w.resolve(&mut Seen::default(), block, Ok(true));
    let want = IgnoreReason::ParentPayloadNotVerified(w.p);
    assert_eq!(verdict(&w, &block), Verdict::Ignore(want));
    bid_of(&mut block).parent_block_hash = Root::repeat_byte(0xdd);
    let got = verdict(&w, &block);
    assert!(matches!(got, Verdict::Reject(NotAfterParent { .. })));
    block.message.slot = 2;
    let got = verdict(&w, &block);
    assert!(matches!(
        got,
        Verdict::Reject(NotFinalizedDescendant { .. })
    ));
    let anchor = w.anchor;
    finalize(&mut w, anchor);
    let got = verdict(&w, &block);
    assert!(matches!(
        got,
        Verdict::Reject(TooManyBlobCommitments { .. })
    ));
    bid_of(&mut block).blob_kzg_commitments = Default::default();
    let got = verdict(&w, &block);
    assert!(matches!(got, Verdict::Reject(BidParentRootMismatch { .. })));
    bid_of(&mut block).parent_block_root = w.p;
    let got = verdict(&w, &block);
    assert!(matches!(got, Verdict::Reject(UnexpectedProposer { .. })));
    block.message.proposer_index = good.message.proposer_index;
    let got = verdict(&w, &block);
    assert!(matches!(got, Verdict::Reject(BidParentHashMismatch { .. })));
    bid_of(&mut block).parent_block_hash = execution_head();
    assert_eq!(block, good);
    assert_eq!(verdict(&w, &block), Verdict::Accept);
}

/// The lookahead of a state gives the proposer that `process_slots` and
/// `get_beacon_proposer_index` give, for each slot up to the end of the next epoch.
#[test]
fn the_lookahead_gives_the_proposer_of_process_slots() {
    let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
    refresh_lookahead(&mut state);
    state.slot = 3;
    state.apply_updates().unwrap();
    for slot in 4..16 {
        let mut advanced = state.clone();
        process_slots(&mut advanced, slot, &no_bls()).unwrap();
        let want = get_beacon_proposer_index(&advanced).unwrap();
        assert_eq!(lookahead_proposer(&state, slot), Some(want), "slot {slot}");
    }
    assert_eq!(lookahead_proposer(&state, 16), None);
}

/// A block two epochs after its parent: the lookahead of the parent state has no proposer of its
/// slot. The store must advance the state, and until it does the block is not ACCEPT.
#[test]
fn ignore_a_block_whose_proposer_the_store_cannot_give() {
    let w = world();
    let block = block_on(w.p, 16, 5, execution_head());
    let want = Verdict::Ignore(IgnoreReason::NoExpectedProposer {
        parent_root: w.p,
        slot: 16,
    });
    w.assert_after_signature(&block, want);
}

#[test]
fn invalid_then_valid_copy() {
    let w = world();
    let valid = w.valid();
    let mut invalid = valid.clone();
    invalid.signature = [0x55; 96];
    let mut seen = Seen::default();
    assert_eq!(
        w.resolve(&mut seen, &invalid, Ok(false)),
        Verdict::Reject(RejectReason::InvalidSignature)
    );
    assert_eq!(
        w.resolve(&mut seen, &valid, no_verdict()),
        Verdict::Ignore(IgnoreReason::NoSignatureVerdict)
    );
    assert_eq!(seen, Seen::default());
    assert_eq!(w.resolve(&mut seen, &valid, Ok(true)), Verdict::Accept);
}

#[test]
fn two_pending_copies_accept_only_one() {
    let w = world();
    let block = w.valid();
    let mut seen = Seen::default();
    let [first, second] = [0, 1].map(|_| pending(w.validate(&seen, &block)).1);
    assert_eq!(seen.resolve(first, Ok(true)), Verdict::Accept);
    let accepted = seen.clone();
    assert_eq!(seen.resolve(second, Ok(true)), already_seen(&block));
    assert_eq!(seen, accepted);
}

/// A valid block removes the keys up to the finalized slot, which no block can use again. A copy
/// that is pending across that prune is not ACCEPT a second time.
#[test]
fn a_valid_block_prunes_seen_to_the_finalized_slot() {
    let mut w = world();
    let old = w.valid();
    let mut seen = Seen::default();
    let (_, late) = pending(w.validate(&seen, &old));
    assert_eq!(w.resolve(&mut seen, &old, Ok(true)), Verdict::Accept);
    let root = w.p;
    set_finalized_checkpoint(&mut w.store, Checkpoint { epoch: 1, root });
    let new = w.valid_on(w.p, 9);
    // An invalid copy prunes nothing.
    w.resolve(&mut seen, &new, Ok(false));
    assert!(seen.has_beacon_block(2, old.message.proposer_index));
    assert_eq!(w.resolve(&mut seen, &new, Ok(true)), Verdict::Accept);
    assert!(!seen.has_beacon_block(2, old.message.proposer_index));
    assert_eq!(seen.beacon_block_count(), 1);
    assert_eq!(seen.min_beacon_block_slot(), 9);
    assert_eq!(
        seen.resolve(late, Ok(true)),
        Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot: 2, floor: 9 })
    );
    // A view whose finalized checkpoint went back does not bring the removed slot back.
    let root = w.anchor;
    set_finalized_checkpoint(&mut w.store, Checkpoint { epoch: 0, root });
    assert_eq!(
        w.validate(&seen, &old),
        Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot: 2, floor: 9 })
    );
}

//! Blocks for the range-sync tests. `next` follows one tip. `stable` keeps one root per slot.
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::common::{BeaconBlockHeader, DepositRequest};
use consensus_types::primitives::{Root, B256};
use consensus_types::{gloas, Mainnet};
use ethswarm_proto::common::{Envelope, PayloadType};
use ipc::testkit::fixture::v1_link;
use p2p_wire::testkit::gloas_block;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use tree_hash::{mix_in_active_fields, ProgressiveMerkleHasher, TreeHash};
static DEPOSITS: Mutex<Option<usize>> = Mutex::new(None);
pub fn use_deposits(n: Option<usize>) {
    *DEPOSITS.lock().expect("deposits") = n;
}
pub fn encoded_deposits(n: usize) -> usize {
    encoded_len(n)
}
pub const ANCHOR: Root = B256::repeat_byte(0x11);
pub struct Chain {
    anchor_slot: u64,
    tip: Root,
    roots: BTreeMap<u64, (Root, bool)>,
}
impl Chain {
    pub fn new(anchor_slot: u64) -> Self {
        Self {
            anchor_slot,
            tip: ANCHOR,
            roots: BTreeMap::new(),
        }
    }
    pub fn next(&mut self, slot: u64) -> Envelope {
        let (envelope, root) = build(slot, self.tip, false);
        self.tip = root;
        envelope
    }
    pub fn stable(&mut self, slot: u64, large: bool) -> Envelope {
        self.ensure(slot, large);
        let large = self.roots[&slot].1;
        encode(slot, self.parent(slot), large)
    }
    #[allow(dead_code)]
    pub fn at(&mut self, slot: u64, parent: Root) -> (Envelope, Root) {
        build(slot, parent, false)
    }
    /// [`at`](Self::at), with a block of about the largest size.
    #[allow(dead_code)]
    pub fn fat(slot: u64, parent: Root) -> (Envelope, Root) {
        build(slot, parent, true)
    }
    pub fn parent(&self, slot: u64) -> Root {
        self.roots
            .get(&(slot - 1))
            .map(|(root, _)| *root)
            .unwrap_or(ANCHOR)
    }
    fn ensure(&mut self, slot: u64, large: bool) {
        let mut missing = Vec::new();
        let mut at = slot;
        while at > self.anchor_slot && !self.roots.contains_key(&at) {
            missing.push(at);
            at -= 1;
        }
        for at in missing.into_iter().rev() {
            let parent = self.parent(at);
            let root = rooted(at, parent, large);
            self.roots.insert(at, (root, large));
        }
    }
}
fn build(slot: u64, parent: Root, large: bool) -> (Envelope, Root) {
    (
        encode(slot, parent, large),
        root_of(slot, parent, deposits(large)),
    )
}
fn rooted(slot: u64, parent: Root, large: bool) -> Root {
    root_of(slot, parent, deposits(large))
}
/// The root of `make(slot, parent, _)` with `n` deposits. The execution requests are the same in each
/// block and are almost all of its bytes, so their root is computed once. `fast_roots_are_block_roots`
/// compares this with `tree_hash_root`.
fn root_of(slot: u64, parent: Root, n: usize) -> Root {
    static REQUESTS: Mutex<BTreeMap<usize, Root>> = Mutex::new(BTreeMap::new());
    let requests = *REQUESTS
        .lock()
        .expect("request roots")
        .entry(n)
        .or_insert_with(|| {
            let block = with_deposits(slot, parent, n);
            block
                .message
                .body
                .parent_execution_requests
                .tree_hash_root()
        });
    let gloas::BeaconBlock {
        slot,
        proposer_index,
        parent_root,
        state_root,
        body,
    } = with_deposits(slot, parent, 0).message;
    let fields = [
        body.randao_reveal.tree_hash_root(),
        body.eth1_data.tree_hash_root(),
        body.graffiti.tree_hash_root(),
        body.proposer_slashings.tree_hash_root(),
        body.attester_slashings.tree_hash_root(),
        body.attestations.tree_hash_root(),
        body.deposits.tree_hash_root(),
        body.voluntary_exits.tree_hash_root(),
        body.sync_aggregate.tree_hash_root(),
        body.bls_to_execution_changes.tree_hash_root(),
        body.signed_execution_payload_bid.tree_hash_root(),
        body.payload_attestations.tree_hash_root(),
        requests,
    ];
    let mut hasher = ProgressiveMerkleHasher::new();
    for field in &fields {
        hasher.write(field.as_slice()).expect("a leaf");
    }
    let mut active = [0; 32];
    active[..2].copy_from_slice(&((1u16 << fields.len()) - 1).to_le_bytes());
    let body_root = mix_in_active_fields(&hasher.finish().expect("whole leaves"), active);
    BeaconBlockHeader {
        slot,
        proposer_index,
        parent_root,
        state_root,
        body_root,
    }
    .tree_hash_root()
}
fn encode(slot: u64, parent: Root, large: bool) -> Envelope {
    encode_block(slot, make(slot, parent, large))
}
fn encode_block(slot: u64, block: gloas::SignedBeaconBlock<Mainnet>) -> Envelope {
    let ssz = block.as_ssz_bytes();
    debug_assert_eq!(&ssz[116..148], block.message.parent_root.as_slice());
    Envelope {
        fork_digest: v1_link()
            .fork_digest_at_slot(slot)
            .expect("scheduled")
            .to_vec(),
        slot,
        payload_type: PayloadType::SignedBeaconBlock as i32,
        ssz,
        ..Default::default()
    }
}
fn make(slot: u64, parent: Root, large: bool) -> gloas::SignedBeaconBlock<Mainnet> {
    with_deposits(slot, parent, deposits(large))
}
fn deposits(large: bool) -> usize {
    if !large {
        return 0;
    }
    DEPOSITS
        .lock()
        .expect("deposits")
        .unwrap_or_else(|| *FAT.get_or_init(fat_len))
}
fn with_deposits(slot: u64, parent: Root, n: usize) -> gloas::SignedBeaconBlock<Mainnet> {
    let mut block = gloas_block::<Mainnet>(slot);
    block.message.parent_root = parent;
    block.message.body.parent_execution_requests.deposits =
        ProgressiveVariableList::new(vec![deposit(); n]).expect("deposits are unbounded");
    // A matching envelope can name empty requests, whose root the bid then holds.
    block
        .message
        .body
        .signed_execution_payload_bid
        .message
        .execution_requests_root = empty_requests().tree_hash_root();
    block
}
fn empty_requests() -> gloas::ExecutionRequests<Mainnet> {
    gloas::ExecutionRequests {
        deposits: Default::default(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    }
}
fn deposit() -> DepositRequest {
    DepositRequest {
        pubkey: [0xbb; 48],
        withdrawal_credentials: B256::repeat_byte(0x22),
        amount: 32_000_000_000,
        signature: [0xaa; 96],
        index: 1,
    }
}
static FAT: OnceLock<usize> = OnceLock::new();
/// Above 64/7 MiB and at most [`MAX_PAYLOAD_SIZE`], so 7 blocks miss a 64 MiB share and 4 fit.
fn fat_len() -> usize {
    let mut lo = 40_000;
    let mut hi = 56_000;
    let floor = (64 << 20) / 7 + 1;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let len = encoded_len(mid);
        if len > MAX_PAYLOAD_SIZE {
            hi = mid;
        } else if len <= floor {
            lo = mid + 1;
        } else {
            return mid;
        }
    }
    let len = encoded_len(lo);
    assert!(
        len > floor && len <= MAX_PAYLOAD_SIZE,
        "fat block is {len} bytes"
    );
    lo
}
fn encoded_len(n: usize) -> usize {
    with_deposits(1, ANCHOR, n).as_ssz_bytes().len()
}
// kat_exempt: compares the helper of this file with the production tree hash, which the Gloas
// `ssz_static` vectors of spec-tests check against the consensus specs
#[test]
fn fast_roots_are_block_roots() {
    let parent = B256::repeat_byte(0x5a);
    for n in [0, 1, 300, 0] {
        for slot in [1, 12_345_678] {
            let want = with_deposits(slot, parent, n).message.tree_hash_root();
            assert_eq!(root_of(slot, parent, n), want, "{n} deposits, slot {slot}");
        }
    }
}

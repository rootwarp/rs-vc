//! Blocks for the range-sync tests. `next` follows one tip. `stable` keeps one root per slot.
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::common::DepositRequest;
use consensus_types::primitives::{Root, B256};
use consensus_types::{gloas, Mainnet};
use ethswarm_proto::common::{Envelope, PayloadType};
use ipc::testkit::fixture::v1_link;
use p2p_wire::testkit::gloas_block;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use tree_hash::TreeHash;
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
    let block = make(slot, parent, large);
    let root = block.message.tree_hash_root();
    (encode_block(slot, block), root)
}
fn rooted(slot: u64, parent: Root, large: bool) -> Root {
    make(slot, parent, large).message.tree_hash_root()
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
    let mut block = gloas_block::<Mainnet>(slot);
    block.message.parent_root = parent;
    if large {
        let n = DEPOSITS
            .lock()
            .expect("deposits")
            .unwrap_or_else(|| *FAT.get_or_init(fat_len));
        let deposits = vec![deposit(); n];
        block.message.body.parent_execution_requests.deposits =
            ProgressiveVariableList::new(deposits).expect("deposits are unbounded");
    }
    block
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
    let mut block = gloas_block::<Mainnet>(1);
    block.message.body.parent_execution_requests.deposits =
        ProgressiveVariableList::new(vec![deposit(); n]).expect("deposits are unbounded");
    block.as_ssz_bytes().len()
}

//! The fixture `tests/fixtures/sepolia-epoch`, whose `README.md` says where the data comes from. Included
//! by the test files that need it (`#[path]`).

use consensus_types::gloas::{SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::Slot;
use consensus_types::Mainnet;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use ssz::Decode;
use std::io::Read;
use std::path::Path;

pub type Block = SignedBeaconBlock<Mainnet>;
pub type Payload = SignedExecutionPayloadEnvelope<Mainnet>;

/// The anchor: the first slot of epoch 368448.
pub const ANCHOR_SLOT: Slot = 11_790_336;

/// A gzip file of the fixture: its name, its sha256, and its size without gzip.
pub struct Pinned(&'static str, &'static str, usize);

/// The anchor state as SSZ.
pub const STATE: Pinned = Pinned(
    "state.ssz.gz",
    "258a9d7804fa3e924efd85b1545171f3d9b73f9015f7528a8665c351df53addc",
    3_512_891,
);
/// The anchor block and its envelope, then each block with its envelope, in the order of their
/// slots. Each one is SSZ after its length in 4 bytes, little-endian.
const SEGMENT: Pinned = Pinned(
    "segment.bin.gz",
    "117a28b4698c2dc747590741ac292c64071a3300fe55989d24ea527173602a76",
    8_208_307,
);

/// The content of `file`. Nothing is decompressed before its sha256 is checked, and never more
/// than its size.
pub fn read(Pinned(name, sha256, size): Pinned) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sepolia-epoch");
    let gz = std::fs::read(dir.join(name)).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&gz)), sha256, "{name}");
    let mut bytes = Vec::with_capacity(size);
    let most = u64::try_from(size).unwrap() + 1;
    GzDecoder::new(gz.as_slice())
        .take(most)
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len(), size, "{name}");
    bytes
}

/// The blocks and the envelopes of the segment, the ones of the anchor first.
pub fn segment() -> (Vec<Block>, Vec<Payload>) {
    let bytes = read(SEGMENT);
    let mut rest = bytes.as_slice();
    let mut next = || {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let (ssz, tail) = tail.split_at(u32::from_le_bytes(*len) as usize);
        rest = tail;
        Some(ssz)
    };
    let (mut blocks, mut payloads) = (Vec::new(), Vec::new());
    while let Some(block) = next() {
        blocks.push(Block::from_ssz_bytes(block).unwrap());
        payloads.push(Payload::from_ssz_bytes(next().unwrap()).unwrap());
    }
    (blocks, payloads)
}

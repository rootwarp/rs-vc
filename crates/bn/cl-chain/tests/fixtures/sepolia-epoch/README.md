# One epoch of Sepolia

The data of `tests/sepolia_epoch.rs` (#1581): the anchor state and block of epoch 368448, and each
block with its payload envelope through the first slot of epoch 368449. `tests/support/sepolia.rs` reads
the files. `tests/ac3_restart.rs` (#1577) builds blocks of its own on the anchor.

**Do not refresh these files, on a schedule or otherwise.** They are 8.5 MB, and each version stays in
the git history. The providers drop old states, so the same files cannot be downloaded again.

| File | Content | gzip bytes | SSZ bytes | sha256 of the gzip file |
|---|---|---|---|---|
| `state.ssz.gz` | The post-state of the anchor block | 2,990,286 | 3,512,891 | `258a9d7804fa3e924efd85b1545171f3d9b73f9015f7528a8665c351df53addc` |
| `segment.bin.gz` | 32 pairs of a `SignedBeaconBlock` and its `SignedExecutionPayloadEnvelope`, the anchor first. Each one is SSZ after its length in 4 bytes, little-endian | 5,532,045 | 8,208,307 | `117a28b4698c2dc747590741ac292c64071a3300fe55989d24ea527173602a76` |

## The segment

| | Slot | Block root | State root |
|---|---|---|---|
| Anchor | 11,790,336 | `0xc0326f36828a572701aea34382b2bba93b4237dff0f32861bec886f51286c7ef` | `0xd1ba2b7198bd5ea9d1bbe220ab4c3bd1db110f508b978ebb723e68e37ad01ddf` |
| First | 11,790,337 | `0x8d71054a121cb79b9d16752a32738117d0f79cf953aaa912ace60aec17dde2ad` | `0x67c3ee2f8f11e494d5847f1ba69fddf0bd76596f20d251c044f3682495d65a97` |
| Last | 11,790,368 | `0xed2e6e28caefa37b65bce61616ad553996d3c1a7a049ed1d1fef562f4a184a67` | `0x9deb6df717c9ff2f061f60626f3c7d305a586a2ea1499dfcb60525a4bb6f3c1d` |

- 32 slots with 31 blocks. Slot 11,790,340 is empty.
- One epoch boundary, at the last slot.
- Each block builds on the FULL payload of its parent, the first one on the payload of the anchor.
- Builder payments: 26 of the 31 bids have a value. The payment of slot 11,790,367 is pending at the
  boundary. The proposers of slots 11,790,345, 356, 358, 365 and 368 built their own payload.
- 16 withdrawals in each payload.
- **No deposits**, no other execution requests, no slashings, exits or BLS changes, and no pending
  deposit in the anchor state. So this data asks for no deposit verdict.

## The source

Downloaded on 2026-12-14, from 03:23 to 03:36 UTC:

| Data | From |
|---|---|
| The anchor state (SSZ) and block (JSON) | `checkpoint-sync.sepolia.ethpandaops.io` and `beaconstate-sepolia.chainsafe.io`: the same bytes from both |
| The anchor block (SSZ) | `beaconstate-sepolia.chainsafe.io` |
| The blocks and all envelopes (JSON) | `ethereum-sepolia-beacon-api.publicnode.com` |

`capture.rs` makes the two files from the answers, with the types of this repository.

## What was checked

1. At 03:23, both checkpoint providers gave the anchor root as finalized (epoch 368448), and the root
   of the last block as justified (epoch 368449).
2. At 03:34, both gave `0xbe7350eb02040746b7ee1801b885fbd7876cf8f40117cdaa82477fbc3345515d` as
   finalized (epoch 368450, slot 11,790,400).
3. `capture.rs` computes the root of each block from slot 11,790,336 to 11,790,400, and each one is the
   `parent_root` of the next. So the segment is an ancestor of that finalized block, and no block is
   missing from it. The computed roots of the anchor, the last block and slot 11,790,400 are those of
   1 and 2.
4. The root of the anchor state is the `state_root` of the anchor block. The test checks it too.
5. The envelopes have one source only. The test checks each one against the bid of its block, and its
   signature.

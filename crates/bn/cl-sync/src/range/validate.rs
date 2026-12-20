//! One range answer, checked before it is kept. A fault is one report. Other bytes are not.
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::primitives::{Root, Slot};
use consensus_types::{EthSpec, ForkSchedule};
use ethswarm_proto::common::Envelope;
use std::fmt;
pub const PENALTY_DELTA: i32 = -1;
pub const DISCONNECT_DELTA: i32 = i32::MIN;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeFault {
    OutOfRange,
    NotAscending,
    WrongParent,
    Excess,
    Duplicate,
    WrongContext,
    /// cl-p2p refused the answer (`ERROR_CODE_INVALID`). One penalty, from here only.
    Invalid,
    /// cl-chain proved that a block breaks a rule of the spec.
    InvalidBlock,
}
impl RangeFault {
    #[must_use]
    pub fn disconnect(self) -> bool {
        matches!(
            self,
            Self::WrongParent | Self::Duplicate | Self::InvalidBlock
        )
    }
    #[must_use]
    pub fn delta(self) -> i32 {
        if self.disconnect() {
            DISCONNECT_DELTA
        } else {
            PENALTY_DELTA
        }
    }
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::OutOfRange => "out_of_range",
            Self::NotAscending => "not_ascending",
            Self::WrongParent => "wrong_parent",
            Self::Excess => "excess",
            Self::Duplicate => "duplicate",
            Self::WrongContext => "wrong_context",
            Self::Invalid => "invalid",
            Self::InvalidBlock => "invalid_block",
        }
    }
}
impl fmt::Display for RangeFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckError {
    Fault(RangeFault),
    NotABlock,
    /// cl-p2p names another slot than the block has. cl-chain takes no such envelope.
    OtherSlot,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Checked {
    pub(crate) slot: Slot,
    pub(crate) parent: Root,
    pub(crate) root: Root,
}
pub(super) fn check_blocks<E, F>(
    schedule: &ForkSchedule,
    mut digest_at: F,
    start: Slot,
    count: u64,
    expected: Option<Root>,
    blocks: &[Envelope],
) -> Result<Vec<Checked>, CheckError>
where
    E: EthSpec,
    F: FnMut(Slot) -> Option<[u8; 4]>,
{
    if blocks.len() as u64 > count {
        return Err(CheckError::Fault(RangeFault::Excess));
    }
    let mut out: Vec<Checked> = Vec::with_capacity(blocks.len());
    for envelope in blocks {
        let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(&envelope.ssz, schedule)
            .map_err(|_| CheckError::NotABlock)?;
        let slot = block.slot();
        let Some(digest) = digest_at(slot) else {
            return Err(CheckError::NotABlock);
        };
        if envelope.fork_digest.as_slice() != digest.as_slice() {
            return Err(CheckError::Fault(RangeFault::WrongContext));
        }
        if envelope.slot != slot {
            return Err(CheckError::OtherSlot);
        }
        if slot < start || slot - start >= count {
            return Err(CheckError::Fault(RangeFault::OutOfRange));
        }
        if let Some(prev) = out.last() {
            if slot < prev.slot {
                return Err(CheckError::Fault(RangeFault::NotAscending));
            }
            if slot == prev.slot {
                return Err(CheckError::Fault(RangeFault::Duplicate));
            }
        }
        let parent = parent_root(&block);
        let root = block.message_root();
        drop(block);
        let want = out.last().map(|prev| prev.root).or(expected);
        if want.is_some_and(|want| parent != want) {
            return Err(CheckError::Fault(RangeFault::WrongParent));
        }
        out.push(Checked { slot, parent, root });
    }
    Ok(out)
}
pub(super) fn links(checked: &[Checked], expected: Root) -> bool {
    checked.first().is_none_or(|block| block.parent == expected)
}
pub(super) fn chain_tip(checked: &[Checked], expected: Root) -> Root {
    checked.last().map(|block| block.root).unwrap_or(expected)
}
fn parent_root<E: EthSpec>(block: &SignedBeaconBlock<E>) -> Root {
    match block {
        SignedBeaconBlock::Fulu(block) => block.message.parent_root,
        SignedBeaconBlock::Gloas(block) => block.message.parent_root,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Mainnet;
    use ethswarm_proto::common::PayloadType;
    use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
    use p2p_wire::testkit::{fulu_block, gloas_block};
    use ssz::Encode;
    use tree_hash::TreeHash;
    const START: u64 = 353_024 * SLOTS_PER_EPOCH;
    const ANCHOR: Root = consensus_types::primitives::B256::repeat_byte(0x11);
    fn digest(slot: u64) -> [u8; 4] {
        v1_link().fork_digest_at_slot(slot).expect("scheduled")
    }
    fn wrap(slot: u64, ssz: Vec<u8>) -> Envelope {
        Envelope {
            fork_digest: digest(slot).to_vec(),
            slot,
            payload_type: PayloadType::SignedBeaconBlock as i32,
            seq: 1,
            ssz,
            ..Default::default()
        }
    }
    fn gloas(slot: u64, parent: Root) -> (Envelope, Root) {
        let mut block = gloas_block::<Mainnet>(slot);
        block.message.parent_root = parent;
        let root = block.message.tree_hash_root();
        (wrap(slot, block.as_ssz_bytes()), root)
    }
    fn check(
        start: u64,
        count: u64,
        expected: Option<Root>,
        blocks: &[Envelope],
    ) -> Result<(), CheckError> {
        let link = v1_link();
        let schedule = *link.schedule();
        check_blocks::<Mainnet, _>(
            &schedule,
            |slot| link.fork_digest_at_slot(slot),
            start,
            count,
            expected,
            blocks,
        )
        .map(|_| ())
    }
    #[test]
    fn a_skipped_slot_links_and_garbage_is_not_a_block() {
        let (first, root) = gloas(START, ANCHOR);
        let (third, _) = gloas(START + 2, root);
        assert!(check(START, 4, Some(ANCHOR), &[first.clone(), third]).is_ok());
        let mut junk = first;
        junk.ssz = vec![0; 64];
        assert_eq!(check(START, 1, None, &[junk]), Err(CheckError::NotABlock));
    }
    #[test]
    fn the_envelope_has_the_slot_of_its_block() {
        let (mut block, _) = gloas(START, ANCHOR);
        block.slot += 1;
        assert_eq!(check(START, 2, None, &[block]), Err(CheckError::OtherSlot));
    }
    #[test]
    fn the_fork_is_the_fork_of_the_slot_in_the_block() {
        let mut fulu = fulu_block::<Mainnet>(START - 1);
        fulu.message.parent_root = ANCHOR;
        let mut gloas = gloas_block::<Mainnet>(START);
        gloas.message.parent_root = fulu.message.tree_hash_root();
        let mut head = wrap(START - 1, fulu.as_ssz_bytes());
        let mut next = wrap(START, gloas.as_ssz_bytes());
        next.seq = 2;
        assert!(check(START - 1, 2, Some(ANCHOR), &[head.clone(), next]).is_ok());
        // Fulu bytes at a Gloas slot do not decode, even with the Gloas digest on the envelope.
        head.ssz = fulu_block::<Mainnet>(START).as_ssz_bytes();
        head.slot = START;
        head.fork_digest = digest(START).to_vec();
        assert_eq!(check(START, 1, None, &[head]), Err(CheckError::NotABlock));
    }
}

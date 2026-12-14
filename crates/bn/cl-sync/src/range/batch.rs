//! One `BeaconBlocksByRange` v2 request of a range sync, and where it is.

use super::peers::PeerId;
use consensus_types::primitives::Slot;
use p2p_wire::rpc::protocols::MAX_REQUEST_BLOCKS_DENEB;

/// Where a batch is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchState {
    /// No peer failed it, and none has it now.
    Pending,
    /// Request `request_id` is open at `peer`.
    InFlight {
        /// The peer that was asked.
        peer: PeerId,
        /// The request. Each one has a new id, so a late answer matches nothing.
        request_id: u64,
    },
    /// The answer to `request_id` is here.
    Downloaded {
        /// The peer that answered.
        peer: PeerId,
        /// The request that it answered.
        request_id: u64,
    },
    /// The last request failed, and none is open now.
    Failed {
        /// The requests that failed so far.
        attempts: usize,
    },
}

/// Some slots in sequence, at least one and at most `MAX_REQUEST_BLOCKS_DENEB`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    start_slot: Slot,
    count: u64,
    state: BatchState,
    /// The peer of each request that failed.
    failures: Vec<PeerId>,
    /// A Status update came after the last failure, so a peer that failed it can get it again.
    may_repeat: bool,
}

impl Batch {
    /// The batch after slot `after`, or `None` if that is `target` or later.
    ///
    /// It ends at the next edge, or at `target`. An edge is each multiple of the epochs that fit in one
    /// request: 4 epochs of 32 slots. So each batch begins and ends with an epoch, apart from the first
    /// and the last one of a range.
    #[must_use]
    pub fn after(after: Slot, target: Slot, slots_per_epoch: u64) -> Option<Self> {
        if after >= target {
            return None;
        }
        let start_slot = after + 1;
        let epoch = slots_per_epoch.clamp(1, MAX_REQUEST_BLOCKS_DENEB);
        let edge = MAX_REQUEST_BLOCKS_DENEB / epoch * epoch;
        let last = (start_slot - start_slot % edge).saturating_add(edge - 1);
        Some(Self {
            start_slot,
            count: last.min(target) - start_slot + 1,
            state: BatchState::Pending,
            failures: Vec::new(),
            may_repeat: false,
        })
    }

    /// The first slot.
    #[must_use]
    pub fn start_slot(&self) -> Slot {
        self.start_slot
    }

    /// The number of slots.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The last slot, which is in the batch.
    #[must_use]
    pub fn last_slot(&self) -> Slot {
        self.start_slot + (self.count - 1)
    }

    /// Where it is.
    #[must_use]
    pub fn state(&self) -> &BatchState {
        &self.state
    }

    /// The peer of each request that failed, in order. A peer that failed twice is here twice.
    #[must_use]
    pub fn failures(&self) -> &[PeerId] {
        &self.failures
    }

    pub(super) fn failures_of(&self, peer: &PeerId) -> usize {
        self.failures.iter().filter(|p| *p == peer).count()
    }

    pub(super) fn may_repeat(&self) -> bool {
        self.may_repeat
    }

    /// It needs a peer.
    pub(super) fn waits(&self) -> bool {
        matches!(self.state, BatchState::Pending | BatchState::Failed { .. })
    }

    /// The peer of the open request.
    pub(super) fn asked(&self) -> Option<&PeerId> {
        match &self.state {
            BatchState::InFlight { peer, .. } => Some(peer),
            _ => None,
        }
    }

    pub(super) fn ask(&mut self, peer: PeerId, request_id: u64) {
        self.state = BatchState::InFlight { peer, request_id };
    }

    pub(super) fn downloaded(&mut self) {
        if let BatchState::InFlight { peer, request_id } = &self.state {
            self.state = BatchState::Downloaded {
                peer: peer.clone(),
                request_id: *request_id,
            };
        }
    }

    /// The request failed, or its answer was refused.
    pub(super) fn fail(&mut self) {
        if let BatchState::InFlight { peer, .. } | BatchState::Downloaded { peer, .. } = &self.state
        {
            self.failures.push(peer.clone());
            self.may_repeat = false;
            self.give_back();
        }
    }

    /// No peer has it now. This alone is no failure.
    pub(super) fn give_back(&mut self) {
        self.state = match self.failures.len() {
            0 => BatchState::Pending,
            attempts => BatchState::Failed { attempts },
        };
    }

    /// Cuts it in half. The second half is returned, and it has the odd slot. No peer has one of them, and
    /// this is no failure. `None` if it has one slot.
    pub(super) fn cut(&mut self) -> Option<Self> {
        let count = self.count / 2;
        if count == 0 {
            return None;
        }
        self.give_back();
        let mut rest = self.clone();
        rest.start_slot += count;
        rest.count -= count;
        self.count = count;
        Some(rest)
    }

    pub(super) fn status_update(&mut self) {
        self.may_repeat = true;
    }
}

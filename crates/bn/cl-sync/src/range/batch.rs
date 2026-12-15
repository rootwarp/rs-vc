//! One `BeaconBlocksByRange` v2 request of a range sync, and where it is.

use super::peers::PeerId;
use consensus_types::primitives::Slot;
use p2p_wire::rpc::protocols::MAX_REQUEST_BLOCKS_DENEB;

/// Failed attempts that pause a batch: transport failures, proven faults, and rounds where two
/// answers disagree and neither is proven. A timeout is one of them. A peer that cannot be proven
/// wrong is not disconnected. The pause ends when a Status update adds a peer that has not failed
/// the batch.
pub const MAX_ATTEMPTS: usize = 5;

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
        /// The requests that failed so far. An unresolved disagreement is not one of them.
        attempts: usize,
    },
    /// [`MAX_ATTEMPTS`] were used. It waits for a peer that has not failed it.
    Paused {
        /// Failed requests plus unresolved disagreements.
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
    /// Peers left out of this round because their answer disagreed with another, and neither is proven.
    excluded: Vec<PeerId>,
    /// Rounds where the answers disagreed and neither peer was proven wrong.
    ambiguous: usize,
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
            excluded: Vec::new(),
            ambiguous: 0,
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

    /// Failed requests plus unresolved disagreements.
    pub(super) fn attempts(&self) -> usize {
        self.failures.len() + self.ambiguous
    }

    pub(super) fn excludes(&self, peer: &PeerId) -> bool {
        self.excluded.iter().any(|id| id == peer)
    }

    /// It needs a peer. A paused batch does too, once a new peer can serve it.
    pub(super) fn waits(&self) -> bool {
        matches!(
            self.state,
            BatchState::Pending | BatchState::Failed { .. } | BatchState::Paused { .. }
        )
    }

    /// The peer of the open request.
    pub(super) fn asked(&self) -> Option<&PeerId> {
        match &self.state {
            BatchState::InFlight { peer, .. } => Some(peer),
            _ => None,
        }
    }

    /// The peer that has the request, or that sent the answer still held.
    pub(super) fn serving_peer(&self) -> Option<&PeerId> {
        match &self.state {
            BatchState::InFlight { peer, .. } | BatchState::Downloaded { peer, .. } => Some(peer),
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

    /// No peer has it now. This alone is no failure. At [`MAX_ATTEMPTS`] the batch pauses.
    pub(super) fn give_back(&mut self) {
        let attempts = self.attempts();
        self.state = if attempts >= MAX_ATTEMPTS {
            BatchState::Paused { attempts }
        } else {
            match self.failures.len() {
                0 => BatchState::Pending,
                attempts => BatchState::Failed { attempts },
            }
        };
    }

    /// The answer disagrees with another one, and neither is proven. The peer is left out of this
    /// round and is not counted as a failure, so an honest empty answer is not locked out.
    pub(super) fn dispute_peer(&mut self, peer: &PeerId) {
        self.ambiguous += 1;
        if !self.excludes(peer) {
            self.excluded.push(peer.clone());
        }
        self.may_repeat = false;
        self.give_back();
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
        if self.attempts() >= MAX_ATTEMPTS {
            return;
        }
        self.may_repeat = true;
        self.excluded.clear();
    }
}

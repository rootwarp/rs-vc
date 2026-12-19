//! Which batch goes to which peer.
//!
//! The [`Scheduler`] plans the slots after the anchor up to the target, some batches ahead, and never
//! all of them: a target far away costs nothing. Its caller tells it what happened, then asks for
//! [`next_batches`](Scheduler::next_batches).
//!
//! # The two limits
//!
//! At most [`MAX_CONCURRENT_REQUESTS`] requests are open at one peer, which is the rule of the spec
//! (`phase0/p2p-interface.md` L1228), and at most [`MAX_OPEN_REQUESTS`] in all. Both are 2. So the total
//! is the limit that acts, and it hides the other one. The one for each peer is still checked, as it must
//! hold if the total grows.
//!
//! # The peer for a batch
//!
//! Only a peer whose Status [`serves`](PeerStatus::serves) it. Of those, one that failed the batch least
//! often, then one whose answer was not cut to get the batch, then one with fewer open requests, then the
//! one that waits longest for a request. A new peer begins at the end of that line, so peers that come and
//! go do not keep the others out.

use super::batch::{Batch, BatchState, MAX_ATTEMPTS};
use super::peers::{PeerId, PeerStatus, PeerView};
use consensus_types::primitives::Slot;
use std::collections::{BTreeMap, VecDeque};

/// The most open requests at one peer: `MAX_CONCURRENT_REQUESTS` (`phase0/p2p-interface.md` L1228).
pub const MAX_CONCURRENT_REQUESTS: usize = 2;

/// The most open requests in all.
pub const MAX_OPEN_REQUESTS: usize = 2;

/// The batches that are planned ahead, at most \[est\]. A batch that is cut is more than one, and no new
/// one is planned then.
pub const MAX_BATCHES: usize = 4;

#[derive(Clone, Copy, Debug)]
struct Limits {
    per_peer: usize,
    total: usize,
}

#[derive(Debug)]
struct Peer {
    status: PeerStatus,
    /// Its place in the line. The lowest one waits longest.
    turn: u64,
}

/// The batches of one range, and the peers that can serve them (see the module docs).
#[derive(Debug)]
pub struct Scheduler {
    slots_per_epoch: u64,
    target: Slot,
    /// The last slot that is in a batch, or was.
    planned: Slot,
    /// In slot order, with no slot between two of them.
    batches: VecDeque<Batch>,
    peers: BTreeMap<PeerId, Peer>,
    /// The last number given to a request or to a turn.
    last_number: u64,
    limits: Limits,
}

impl Scheduler {
    /// The range after `anchor`, whose block is there already, up to `target`, which is in it. The range
    /// is empty if `target` is not after `anchor`. Only a peer that finalized the epoch containing
    /// `target`, rounded up, gets a batch: a checkpoint at epoch E covers the block that opens epoch E,
    /// not a later slot of that epoch. A target near the head has no peer. `slots_per_epoch` is that of
    /// the preset.
    #[must_use]
    pub fn new(anchor: Slot, target: Slot, slots_per_epoch: u64) -> Self {
        Self {
            slots_per_epoch: slots_per_epoch.max(1),
            target,
            planned: anchor,
            batches: VecDeque::new(),
            peers: BTreeMap::new(),
            last_number: 0,
            limits: Limits {
                per_peer: MAX_CONCURRENT_REQUESTS,
                total: MAX_OPEN_REQUESTS,
            },
        }
    }

    /// The last slot of the range.
    #[must_use]
    pub fn target(&self) -> Slot {
        self.target
    }

    /// Moves the target forward. An earlier one changes nothing: for that, begin a new range.
    pub fn set_target(&mut self, target: Slot) {
        self.target = self.target.max(target);
    }

    /// A Status update. A peer that is gone gives its batches back. A batch that each peer failed can go
    /// to one of them again.
    pub fn set_peers(&mut self, view: PeerView) {
        let mut before = std::mem::take(&mut self.peers);
        for (id, status) in view.into_peers() {
            let turn = match before.remove(&id) {
                Some(peer) => peer.turn,
                None => self.number(),
            };
            self.peers.insert(id, Peer { status, turn });
        }
        for batch in &mut self.batches {
            if batch.asked().is_some_and(|id| !self.peers.contains_key(id)) {
                batch.give_back();
            }
            batch.status_update();
        }
    }

    /// Gives each batch that waits to a peer, as far as the limits and the peers allow. The caller sends
    /// these requests: the batch is [`InFlight`](BatchState::InFlight) with the id of its request.
    ///
    /// Between two Status updates a peer gets a batch at most once after it failed it, so this comes to
    /// an end whatever the peers do.
    #[must_use]
    pub fn next_batches(&mut self) -> Vec<(PeerId, Batch)> {
        self.next_batches_if(|_, _| true)
    }

    /// [`next_batches`](Self::next_batches), as long as `room` has room for the request. It gets the batch,
    /// and if that is the first one. The batches after one with no room wait too.
    #[must_use]
    pub fn next_batches_if(
        &mut self,
        mut room: impl FnMut(&Batch, bool) -> bool,
    ) -> Vec<(PeerId, Batch)> {
        while self.batches.len() < MAX_BATCHES {
            let Some(next) = Batch::after(self.planned, self.target, self.slots_per_epoch) else {
                break;
            };
            self.planned = next.last_slot();
            self.batches.push_back(next);
        }
        let mut asked = Vec::new();
        for i in 0..self.batches.len() {
            if self.open_requests() >= self.limits.total {
                break;
            }
            if !self.batches[i].waits() {
                continue;
            }
            let Some(peer) = self.peer_for(&self.batches[i]) else {
                continue;
            };
            if !room(&self.batches[i], i == 0) {
                break;
            }
            let request_id = self.number();
            if let Some(chosen) = self.peers.get_mut(&peer) {
                chosen.turn = request_id;
            }
            self.batches[i].ask(peer.clone(), request_id);
            asked.push((peer, self.batches[i].clone()));
        }
        asked
    }

    /// The answer to `request_id` is here. `false` if that request is not open: its answer is late, and
    /// its blocks are not to be used.
    pub fn downloaded(&mut self, request_id: u64) -> bool {
        match self.open_request(request_id) {
            Some(batch) => {
                batch.downloaded();
                true
            }
            None => false,
        }
    }

    /// `request_id` got no good answer. This is also for an answer that is
    /// [`Downloaded`](BatchState::Downloaded) and refused later. `None` if no batch has that request
    /// now. Otherwise the batch, which waits again.
    pub fn fail(&mut self, request_id: u64) -> Option<&Batch> {
        let batch = self.batches.iter_mut().find(|b| carries(b, request_id))?;
        batch.fail();
        Some(batch)
    }

    /// The peer that was asked for `request_id`, while the request is open or the answer is held.
    #[must_use]
    pub(super) fn serving(&self, request_id: u64) -> Option<&PeerId> {
        self.batches
            .iter()
            .find(|b| carries(b, request_id))
            .and_then(Batch::serving_peer)
    }

    /// The answer disagrees with one already held, and there is a gap, so neither peer is proven.
    pub(super) fn dispute(&mut self, request_id: u64) -> Option<&Batch> {
        let peer = self.serving(request_id).cloned()?;
        let batch = self.batches.iter_mut().find(|b| carries(b, request_id))?;
        batch.dispute_peer(&peer);
        Some(batch)
    }

    /// Downloaded batches after `start` wait again. Not a failure.
    pub(super) fn shelve_after(&mut self, start: Slot) -> bool {
        let mut shelved = false;
        for batch in &mut self.batches {
            if batch.start_slot() > start && matches!(batch.state(), BatchState::Downloaded { .. })
            {
                batch.give_back();
                shelved = true;
            }
        }
        shelved
    }

    /// Puts `batches` back at the front, in the order they are given. `planned` does not move: these
    /// slots were planned already.
    pub(super) fn restore(&mut self, batches: Vec<Batch>) {
        for batch in batches.into_iter().rev() {
            self.batches.push_front(batch);
        }
    }

    /// The answer to `request_id` is too large for us. Its batch is cut in half, both halves wait again, and
    /// the peer has no failure, but another one comes before it. `false` if that request is not open, or if
    /// the batch has one slot.
    pub fn cut(&mut self, request_id: u64) -> bool {
        let Some(i) = self.batches.iter().position(|b| is_request(b, request_id)) else {
            return false;
        };
        let Some(rest) = self.batches[i].cut() else {
            return false;
        };
        self.batches.insert(i + 1, rest);
        true
    }

    /// The first batch that is not taken yet.
    #[must_use]
    pub fn first(&self) -> Option<&Batch> {
        self.batches.front()
    }

    /// Takes the first batch, if it is downloaded. It is done then.
    pub fn take_first(&mut self) -> Option<Batch> {
        match self.first()?.state() {
            BatchState::Downloaded { .. } => self.batches.pop_front(),
            _ => None,
        }
    }

    /// `request_id` is open. The request of a peer that left is not.
    #[must_use]
    pub fn is_open(&self, request_id: u64) -> bool {
        self.batches.iter().any(|b| is_request(b, request_id))
    }

    /// The batches that a peer has now.
    #[must_use]
    pub fn open_requests(&self) -> usize {
        self.batches.iter().filter_map(Batch::asked).count()
    }

    /// A batch waits, and no request is open. After [`next_batches`](Self::next_batches) this means that
    /// only a Status update, or another target, can help.
    #[must_use]
    pub fn is_parked(&self) -> bool {
        self.open_requests() == 0 && self.batches.iter().any(Batch::waits)
    }

    /// Each batch up to the target is taken.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.batches.is_empty() && self.planned >= self.target
    }

    fn peer_for(&self, batch: &Batch) -> Option<PeerId> {
        // A finalized checkpoint at epoch E covers the block that opens that epoch. Slot `target`
        // needs the next epoch when it is not the first slot of its own.
        let epoch = self.target.div_ceil(self.slots_per_epoch);
        let able = || {
            self.peers
                .iter()
                .filter(|(id, peer)| peer.status.serves(batch, epoch) && !batch.excludes(id))
        };
        let fewest = able().map(|(id, _)| batch.failures_of(id)).min()?;
        let paused = batch.attempts() >= MAX_ATTEMPTS;
        if fewest > 0 && (paused || !batch.may_repeat()) {
            return None;
        }
        able()
            .filter(|(id, _)| batch.failures_of(id) == fewest)
            .map(|(id, peer)| (batch.was_cut_at(id), self.open_at(id), peer.turn, id))
            .filter(|(_, open, ..)| *open < self.limits.per_peer)
            .min()
            .map(|(.., id)| id.clone())
    }

    fn open_at(&self, peer: &PeerId) -> usize {
        let asked = self.batches.iter().filter_map(Batch::asked);
        asked.filter(|id| *id == peer).count()
    }

    fn open_request(&mut self, request_id: u64) -> Option<&mut Batch> {
        self.batches.iter_mut().find(|b| is_request(b, request_id))
    }

    fn number(&mut self) -> u64 {
        self.last_number += 1;
        self.last_number
    }
}

fn is_request(batch: &Batch, request_id: u64) -> bool {
    matches!(batch.state(), BatchState::InFlight { request_id: id, .. } if *id == request_id)
}

fn carries(batch: &Batch, request_id: u64) -> bool {
    match batch.state() {
        BatchState::InFlight { request_id: id, .. }
        | BatchState::Downloaded { request_id: id, .. } => *id == request_id,
        _ => false,
    }
}

#[cfg(test)]
mod tests;

//! Which batch backfill asks for next, at which peer, and what an answer proves. No I/O and no time.
//!
//! The root of the next block down is always known: it is the `parent_root` of the lowest block. So an
//! answer links, or it does not, and one that links proves that each slot above its newest block is empty.
//!
//! | The answer | What follows |
//! |---|---|
//! | Its newest block has that root | the blocks link |
//! | Its newest block is in the slot just below, with another root | the peer is proven wrong |
//! | It has blocks that do not link, and there are slots above them | somebody left a block out |
//! | No block | it is held until a block below it links |
//!
//! A peer may leave out a block at the old end of its answer too. Those slots are held as an empty answer
//! of that peer. If somebody left a block out, all that is held is asked again. What each peer said stays as
//! a claim until blocks that link prove or refute it. At the stop slot nothing can prove an empty answer,
//! so another peer is asked too, if there is one.
//!
//! # No peer is locked out
//!
//! Each batch has its own line of peers. The one that was asked goes to the end, and so does a new one. So
//! an honest peer gets each batch again, whatever the others do, and its answer links or is true. Between
//! two Status updates a peer gets a batch at most once. A peer whose answer was cut is at the end of the
//! line for both halves, and it can still get them before the next Status update.

use super::blocks::Lowest;
use crate::range::batch::{Batch, MAX_ATTEMPTS};
use crate::range::peers::{PeerId, PeerStatus, PeerView};
use crate::range::validate::Checked;
use consensus_types::primitives::{Epoch, Root, Slot};
use std::collections::{BTreeMap, VecDeque};

/// What a peer said about some slots, while nothing proves or refutes it.
#[derive(Debug)]
struct Claim {
    peer: PeerId,
    start: Slot,
    last: Slot,
    /// The newest block there. `None` if it said that there is no block.
    tip: Option<(Slot, Root)>,
}

impl Claim {
    fn of(batch: &Batch, tip: Option<(Slot, Root)>) -> Option<Self> {
        Some(Self {
            peer: batch.serving_peer()?.clone(),
            start: batch.start_slot(),
            last: batch.last_slot(),
            tip,
        })
    }

    /// If it is true, by the blocks that link now. `None` if it is about slots below them.
    fn is_true(&self, linked: &[Checked]) -> Option<bool> {
        let lowest = linked.first()?.slot;
        match self.tip {
            Some((slot, _)) if slot < lowest => None,
            Some(tip) => Some(linked.iter().any(|block| (block.slot, block.root) == tip)),
            None if linked
                .iter()
                .any(|block| (self.start..=self.last).contains(&block.slot)) =>
            {
                Some(false)
            }
            None => (lowest <= self.start).then_some(true),
        }
    }
}

/// What an answer proved.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// The blocks link. These peers said something else before.
    Linked { liars: Vec<PeerId> },
    /// It is held, or asked again. Nobody is proven wrong.
    Open,
    /// The peer that sent it is wrong.
    WrongParent,
}

#[derive(Debug)]
struct Peer {
    status: PeerStatus,
    /// When it came.
    joined: u64,
    /// When it was asked last, for any batch.
    turn: u64,
}

/// The way down from the anchor. At most one batch is in flight, the first one of `queue`.
#[derive(Debug)]
pub(super) struct Walk {
    slots_per_epoch: u64,
    /// A peer that finalized this epoch has the anchor, and so each block below it.
    finalized: Epoch,
    lowest: Lowest,
    /// Empty answers below `lowest`, the newest first.
    held: Vec<Batch>,
    /// The batches that wait, below `held`, the newest first.
    queue: VecDeque<Batch>,
    /// At most one for each peer and last slot.
    claims: Vec<Claim>,
    peers: BTreeMap<PeerId, Peer>,
    /// When a peer was asked for the batch with this last slot and gave nothing that links.
    tried: BTreeMap<(Slot, PeerId), u64>,
    /// A batch whose last slot is before this one is new: nobody was tried for it, also no peer that left.
    reached: Slot,
    /// Goes up with each request and each Status. The fields above that say when have a value of it.
    now: u64,
    /// When the last Status update came.
    updated: u64,
    /// The requests without a good answer since blocks linked.
    failures: usize,
}

impl Walk {
    pub(super) fn new(from: Lowest, slots_per_epoch: u64) -> Self {
        Self {
            slots_per_epoch,
            finalized: from.slot.div_ceil(slots_per_epoch.max(1)),
            lowest: from,
            held: Vec::new(),
            queue: VecDeque::new(),
            claims: Vec::new(),
            peers: BTreeMap::new(),
            tried: BTreeMap::new(),
            reached: Slot::MAX,
            now: 0,
            updated: 0,
            failures: 0,
        }
    }

    pub(super) fn lowest(&self) -> Lowest {
        self.lowest
    }

    /// Leaves out the slots before `stop`, and then plans the next batch, if none waits. The batch to ask
    /// for, or `None` if there is none above `stop`. Not to be called while one is in flight.
    pub(super) fn plan(&mut self, stop: Slot) -> Option<&Batch> {
        self.held.retain_mut(|batch| batch.raise(stop));
        self.queue.retain_mut(|batch| batch.raise(stop));
        if self.queue.is_empty() {
            let floor = self.held.last().map_or(self.lowest.slot, Batch::start_slot);
            match Batch::before(floor, stop, self.slots_per_epoch) {
                Some(next) => self.queue.push_back(next),
                None => self.ask_a_second_peer(),
            }
        }
        self.queue.front()
    }

    /// Asks again for each empty answer from the first one on that only one peer gave, if another one can.
    fn ask_a_second_peer(&mut self) {
        let alone = self.held.iter().position(|batch| {
            let last = batch.last_slot();
            let other = |peer| batch.serving_peer() != Some(peer);
            let mut claims = self.claims.iter();
            let agreed = claims.any(|c| c.last == last && c.tip.is_none() && other(&c.peer));
            !agreed
                && self
                    .able(batch)
                    .any(|(id, _)| other(id) && !self.tried.contains_key(&(last, id.clone())))
        });
        if let Some(first) = alone {
            for batch in self.held.split_off(first).into_iter().rev() {
                self.ask_again(batch, None);
            }
        }
    }

    /// Gives the first batch to a peer. `None` if no peer can have it: only a Status update helps then.
    pub(super) fn ask(&mut self) -> Option<(PeerId, Batch)> {
        let id = self.peer_for(self.queue.front()?)?;
        self.now += 1;
        self.peers.get_mut(&id)?.turn = self.now;
        let batch = self.queue.front_mut()?;
        batch.ask(id.clone(), self.now);
        Some((id, batch.clone()))
    }

    fn able<'a>(&'a self, batch: &'a Batch) -> impl Iterator<Item = (&'a PeerId, &'a Peer)> {
        let peers = self.peers.iter();
        peers.filter(|(_, peer)| peer.status.serves(batch, self.finalized))
    }

    /// The first one in the line of `batch`. For a batch that nobody was asked for, the peer that waits
    /// longest for any request.
    fn peer_for(&self, batch: &Batch) -> Option<PeerId> {
        let last = batch.last_slot();
        let line = self.able(batch).filter_map(|(id, peer)| {
            let place = match self.tried.get(&(last, id.clone())) {
                Some(at) if *at > self.updated => return None,
                _ if batch.was_cut_at(id) => peer.turn,
                Some(at) => *at,
                None if last < self.reached => peer.turn,
                None => peer.joined,
            };
            Some((place, peer.turn, id))
        });
        line.min().map(|(.., id)| id.clone())
    }

    /// A Status update. `false` if the peer of the open request is gone: its batch waits again.
    pub(super) fn set_peers(&mut self, view: PeerView) -> bool {
        let mut before = std::mem::take(&mut self.peers);
        for (id, status) in view.into_peers() {
            self.now += 1;
            let old = before.remove(&id);
            let (joined, turn) = old.map_or((self.now, self.now), |p| (p.joined, p.turn));
            self.peers.insert(
                id,
                Peer {
                    status,
                    joined,
                    turn,
                },
            );
        }
        self.updated = self.now;
        self.tried.retain(|(_, id), _| self.peers.contains_key(id));
        self.claims
            .retain(|claim| self.peers.contains_key(&claim.peer));
        let gone = self
            .queue
            .front()
            .and_then(Batch::asked)
            .is_some_and(|id| !self.peers.contains_key(id));
        if gone {
            self.give_back();
        }
        !gone
    }

    /// The open request ended, and its peer did not fail.
    pub(super) fn give_back(&mut self) {
        if let Some(batch) = self.queue.front_mut() {
            batch.give_back();
        }
    }

    /// The open request failed. The batch waits again.
    pub(super) fn fail(&mut self) {
        if let Some(batch) = self.queue.pop_front() {
            self.wait(batch);
        }
        self.alert();
    }

    fn alert(&mut self) {
        self.failures += 1;
        if self.failures.is_multiple_of(MAX_ATTEMPTS) {
            let (slot, failures) = (self.lowest.slot, self.failures);
            tracing::error!(slot, failures, "backfill: no peer gives the blocks below");
        }
    }

    /// `batch` is the first one that waits, and its peer is the last one in its line.
    fn wait(&mut self, mut batch: Batch) {
        self.reached = self.reached.min(batch.last_slot());
        if let Some(id) = batch.serving_peer().cloned() {
            self.tried.insert((batch.last_slot(), id), self.now);
        }
        batch.give_back();
        self.queue.push_front(batch);
    }

    /// The answer is too large for us. The newer half is next. A batch of one slot cannot be cut, and that
    /// is a failure.
    pub(super) fn cut(&mut self) {
        match self.queue.front_mut().and_then(Batch::cut) {
            Some(newer) => self.queue.push_front(newer),
            None => self.fail(),
        }
    }

    /// The open request has an answer, whose blocks are checked and link to each other.
    pub(super) fn answered(&mut self, checked: &[Checked]) -> Step {
        let Some(mut batch) = self.queue.pop_front() else {
            return Step::Open;
        };
        batch.downloaded();
        let (Some(first), Some(tip)) = (checked.first(), checked.last()) else {
            self.held.push(batch);
            return Step::Open;
        };
        if tip.root == self.lowest.parent_root {
            let liars = self.settle(checked);
            self.lowest = Lowest {
                slot: first.slot,
                parent_root: first.parent,
            };
            self.tried.retain(|(last, _), _| *last < first.slot);
            self.failures = 0;
            self.held.clear();
            self.held.extend(batch.until(first.slot));
            return Step::Linked { liars };
        }
        if tip.slot + 1 == self.lowest.slot {
            self.queue.push_front(batch);
            self.fail();
            return Step::WrongParent;
        }
        self.ask_again(batch, Some((tip.slot, tip.root)));
        while let Some(empty) = self.held.pop() {
            self.ask_again(empty, None);
        }
        self.alert();
        Step::Open
    }

    /// What the peer of `batch` said is a claim now, in place of what it said before.
    fn ask_again(&mut self, batch: Batch, tip: Option<(Slot, Root)>) {
        if let Some(claim) = Claim::of(&batch, tip) {
            self.claims
                .retain(|old| (&old.peer, old.last) != (&claim.peer, claim.last));
            self.claims.push(claim);
        }
        self.wait(batch);
    }

    /// Takes out each claim that `linked` proves or refutes. The peers of the false ones, each once.
    fn settle(&mut self, linked: &[Checked]) -> Vec<PeerId> {
        let mut liars = Vec::new();
        self.claims.retain(|claim| {
            let is_true = claim.is_true(linked);
            if is_true == Some(false) && !liars.contains(&claim.peer) {
                liars.push(claim.peer.clone());
            }
            is_true.is_none()
        });
        liars
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPE: u64 = 32;

    fn root(n: u8) -> Root {
        Root::repeat_byte(n)
    }

    /// The block `n` in `slot`, on block `parent`.
    fn block(slot: Slot, parent: u8, n: u8) -> Checked {
        Checked {
            slot,
            parent: root(parent),
            root: root(n),
        }
    }

    fn walk(slot: Slot, parent: u8, peers: &[&str]) -> Walk {
        let mut walk = Walk::new(
            Lowest {
                slot,
                parent_root: root(parent),
            },
            SPE,
        );
        walk.set_peers(view(peers));
        walk
    }

    fn view(peers: &[&str]) -> PeerView {
        let status = PeerStatus {
            finalized_epoch: 99,
            head_slot: 9_999,
            earliest_available_slot: 0,
        };
        peers.iter().map(|id| (PeerId::new(*id), status)).collect()
    }

    /// The next request: its peer, its first slot and its last slot.
    fn ask(walk: &mut Walk) -> Option<(String, Slot, Slot)> {
        ask_above(walk, 1)
    }

    fn ask_above(walk: &mut Walk, stop: Slot) -> Option<(String, Slot, Slot)> {
        walk.plan(stop)?;
        let (peer, batch) = walk.ask()?;
        Some((peer.to_string(), batch.start_slot(), batch.last_slot()))
    }

    fn asked(peer: &str, start: Slot, last: Slot) -> Option<(String, Slot, Slot)> {
        Some((peer.into(), start, last))
    }

    /// Two empty answers are held, and then a block does not link. `c` gave the block, and it is right.
    /// Each batch goes to a peer that said nothing about it, also after a Status update.
    #[test]
    fn a_dispute_asks_each_peer_about_other_slots() {
        let mut walk = walk(384, 9, &["a", "b", "c"]);
        assert_eq!(ask(&mut walk), asked("a", 256, 383));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("b", 128, 255));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("c", 1, 127));
        let below = block(100, 7, 8);
        assert_eq!(walk.answered(&[below]), Step::Open);
        walk.set_peers(view(&["a", "b", "c"]));

        assert_eq!(ask(&mut walk), asked("b", 256, 383));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("a", 128, 255));
        let linked = walk.answered(&[block(200, 8, 9)]);
        assert_eq!(
            linked,
            Step::Linked {
                liars: vec![PeerId::new("b")]
            }
        );
        assert_eq!(
            walk.lowest(),
            Lowest {
                slot: 200,
                parent_root: root(8)
            }
        );
        // The slots 128 to 199 are an empty answer of `a` now. `c` is at the end of the line below them.
        assert_eq!(ask(&mut walk), asked("a", 1, 127));
        assert_eq!(walk.answered(&[below]), Step::Linked { liars: vec![] });
        assert!(walk.claims.is_empty(), "{:?}", walk.claims);
    }

    /// A block that the chain does not have is a lie, if its slot is empty or has another block. A peer may
    /// end its answer early: the block in slot 30 is right, and that peer is not at fault.
    #[test]
    fn only_a_claim_of_another_block_is_refuted() {
        let lies = [block(50, 1, 2), block(90, 1, 2), block(40, 1, 2)].map(|lie| (lie, true));
        for (tip, is_lie) in lies.into_iter().chain([(block(30, 6, 7), false)]) {
            let mut walk = walk(128, 9, &["a", "b"]);
            assert_eq!(ask(&mut walk), asked("a", 1, 127));
            assert_eq!(walk.answered(&[tip]), Step::Open);
            assert_eq!(ask(&mut walk), asked("b", 1, 127));
            let linked = walk.answered(&[block(30, 6, 7), block(50, 7, 8), block(60, 8, 9)]);
            let liars = is_lie.then(|| PeerId::new("a")).into_iter().collect();
            assert_eq!(linked, Step::Linked { liars }, "{tip:?}");
        }
    }

    /// `b` came after `a`, which failed the batch, and its answer is cut. `a` comes first for the next half,
    /// and `b` gets it when `a` does not give it.
    #[test]
    fn a_peer_whose_answer_was_cut_is_last_in_the_line() {
        let mut walk = walk(128, 9, &["a", "b"]);
        assert_eq!(ask(&mut walk), asked("a", 1, 127));
        walk.fail();
        assert_eq!(ask(&mut walk), asked("b", 1, 127));
        walk.cut();
        walk.set_peers(view(&["a", "b"]));
        assert_eq!(ask(&mut walk), asked("a", 64, 127));
        walk.fail();
        assert_eq!(ask(&mut walk), asked("b", 64, 127));
    }

    /// The chain has a block in slot 300 and one in slot 200. `h` is honest. The others fail for the empty
    /// slots between them, and give a block that does not exist below. `true` if slot 200 links before no
    /// peer is left to ask.
    fn round(walk: &mut Walk) -> bool {
        while let Some((peer, start, _)) = ask(walk) {
            match (peer.as_str(), start) {
                ("h", 256) if walk.lowest().slot == 384 => {
                    walk.answered(&[block(300, 8, 9)]);
                }
                ("h", 128) => {
                    let linked = walk.answered(&[block(200, 7, 8)]);
                    return matches!(linked, Step::Linked { .. });
                }
                ("h", _) => drop(walk.answered(&[])),
                (_, 128) => drop(walk.answered(&[block(128, 1, 2)])),
                _ => walk.fail(),
            }
        }
        false
    }

    /// `h` said the truth about the empty slots, and each dispute puts that in doubt again.
    #[test]
    fn malicious_peers_do_not_lock_out_an_honest_one() {
        for peers in [&["h", "m1", "m2"][..], &["h", "m1", "m2", "m3", "m4"]] {
            let mut walk = walk(384, 9, peers);
            let links = (0..9).any(|_| {
                let links = round(&mut walk);
                walk.set_peers(view(peers));
                links
            });
            assert!(links, "{peers:?}");
        }
    }

    /// Four peers use up the attempts before the next Status update, and then they are gone.
    #[test]
    fn the_walk_goes_on_when_the_malicious_peers_leave() {
        let mut walk = walk(384, 9, &["h", "m1", "m2", "m3", "m4"]);
        assert!(!round(&mut walk));
        walk.set_peers(view(&["h"]));
        assert!(round(&mut walk));
    }

    /// Peers with new ids come before each request. They stand behind `h` in the line.
    #[test]
    fn new_peers_do_not_pass_a_peer_that_waits() {
        let mut walk = walk(384, 9, &["h", "m"]);
        round(&mut walk);
        let links = (0..9).any(|n| {
            walk.set_peers(view(&["h", &format!("new {n}")]));
            round(&mut walk)
        });
        assert!(links);
    }

    /// At the stop slot no block below can prove an empty answer, so a second peer is asked.
    #[test]
    fn the_last_empty_answer_needs_a_second_peer() {
        let mut walk = walk(128, 9, &["a", "b", "c"]);
        assert_eq!(ask(&mut walk), asked("a", 1, 127));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("b", 1, 127));
        walk.fail();
        assert_eq!(ask(&mut walk), asked("c", 1, 127));
        let linked = walk.answered(&[block(1, 8, 9)]);
        assert_eq!(
            linked,
            Step::Linked {
                liars: vec![PeerId::new("a")]
            }
        );
        assert!(walk.plan(1).is_none());
    }
    /// Two peers agree, or each peer was asked. Then the walk is over.
    #[test]
    fn a_second_peer_is_enough() {
        for (peers, answers) in [(&["a", "b", "c"][..], true), (&["a", "b"], false)] {
            let mut walk = walk(128, 9, peers);
            ask(&mut walk).unwrap();
            walk.answered(&[]);
            assert_eq!(ask(&mut walk), asked("b", 1, 127));
            if answers {
                walk.answered(&[]);
            } else {
                walk.fail();
                walk.set_peers(view(peers));
                assert_eq!(ask(&mut walk), asked("a", 1, 127));
                walk.answered(&[]);
            }
            assert!(walk.plan(1).is_none(), "{peers:?}");
        }
    }

    #[test]
    fn a_batch_below_the_window_is_dropped() {
        let mut walk = walk(300, 9, &["a"]);
        assert_eq!(walk.plan(1).unwrap().start_slot(), 256);
        let batch = walk.plan(280).unwrap();
        assert_eq!((batch.start_slot(), batch.count()), (280, 20));
        assert!(walk.plan(299).is_some());
        assert!(walk.plan(300).is_none());
    }

    /// The window moved over empty answers that are held. The second peer is asked for the slots that are
    /// still in it, if it has older blocks or not.
    #[test]
    fn a_held_answer_moves_with_the_window() {
        for earliest_available_slot in [0, 450] {
            let mut walk = walk(512, 9, &["a", "b"]);
            assert_eq!(ask_above(&mut walk, 300), asked("a", 384, 511));
            walk.answered(&[]);
            assert_eq!(ask_above(&mut walk, 300), asked("b", 300, 383));
            walk.answered(&[]);
            let peers = view(&["a", "b"]).into_peers().into_iter();
            let moved = |(id, status)| {
                let status = PeerStatus {
                    earliest_available_slot,
                    ..status
                };
                (id, status)
            };
            walk.set_peers(peers.map(moved).collect());
            assert_eq!(ask_above(&mut walk, 450), asked("b", 450, 511));
            walk.answered(&[]);
            assert!(walk.plan(450).is_none());
        }
    }
}

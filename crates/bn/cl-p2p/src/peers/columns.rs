//! What each peer did with our requests for the columns that its custody claims.
//!
//! A peer gives its custody group count itself. So a claim alone does not put a peer first
//! ([`Standing`]), and a peer that claims a column and does not send it rests. A missing column
//! proves nothing: an honest peer may not have it yet, and a block can have columns that nobody
//! published. So it counts only once another peer sent that column of that block, and at most once
//! for each peer and block. The first rest is short, and a peer that rests is still asked when no
//! other one is left.
//!
//! cl-p2p does not know the bid, so cl-chain checks the contents of a column. Until cl-chain confirms
//! a column ([`ColumnRecords::confirmed`]) it counts as one that did not come: it gives its peer no
//! standing, and another peer no miss. [`ColumnRecords::bad`] takes back what a peer had before.
//!
//! A record stays when its peer leaves, so a new connection does not end a rest.

use super::scoring::MAX_PENALISED_PEERS;
use crate::rpc::by_root::Wanted;
use consensus_types::primitives::{ColumnIndex, Root};
use libp2p::PeerId;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::Duration;
use tokio::time::Instant;

/// The rest after the first miss \[est\]. It is twice as long after each more in a row.
pub const COLUMN_MISS_REST: Duration = Duration::from_secs(30);

/// The longest of these rests \[est\].
pub const MAX_COLUMN_MISS_REST: Duration = Duration::from_secs(8 * 60);

/// The answers remembered, of each kind \[est\]. One more drops the oldest.
const MAX_ANSWERS: usize = 2048;

/// How a peer stands for the next request. The greatest goes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    /// It missed a column not long ago.
    Resting,
    /// It missed more than one time in a row, and its rest is over.
    Missed,
    /// Nothing counts for it or against it, or it missed once and its rest is over.
    New,
    /// It sent each column that it was asked for of a block, and no miss counts since.
    Good,
}

/// Columns of one block that a peer sent or was asked for, as a bit for each.
#[derive(Debug, Clone, Copy)]
struct Part {
    root: Root,
    peer: PeerId,
    columns: u128,
}

/// The records of the peers, at most [`MAX_PENALISED_PEERS`].
#[derive(Debug, Clone, Default)]
pub struct ColumnRecords {
    /// The misses in a row, and the end of the rest.
    peers: HashMap<PeerId, (u32, Instant)>,
    /// What is confirmed, the oldest first.
    sent: VecDeque<Part>,
    /// What was asked and is not confirmed, the oldest first: one for each peer and block.
    open: VecDeque<Part>,
    /// The misses that count, the oldest first: one for each peer and block.
    counted: VecDeque<(Root, PeerId)>,
}

impl ColumnRecords {
    /// A request to `peer` for the columns `asked`, which it claims, brought `came` of them. Those are
    /// not confirmed yet.
    pub fn ended(&mut self, peer: PeerId, asked: &Wanted, came: &Wanted, now: Instant) {
        for (root, columns) in asked {
            let (root, columns) = (*root, bits(columns));
            match self.open_part(root, peer) {
                Some(at) => self.open[at].columns |= columns,
                None => push(
                    &mut self.open,
                    Part {
                        root,
                        peer,
                        columns,
                    },
                ),
            }
            let missed = columns & !came.get(&root).map_or(0, bits);
            let others = self.sent.iter();
            let others = others.filter(|part| part.root == root && part.peer != peer);
            if others.fold(0, |all, part| all | part.columns) & missed != 0 {
                self.count(root, peer, now);
            }
        }
    }

    /// cl-chain checked `columns` that `peer` sent, and they are valid. A column that the peer was not
    /// asked for changes nothing.
    pub fn confirmed(&mut self, peer: PeerId, columns: &Wanted, now: Instant) {
        for (root, columns) in columns {
            let root = *root;
            let Some(at) = self.open_part(root, peer) else {
                continue;
            };
            let columns = self.open[at].columns & bits(columns);
            if columns == 0 {
                continue;
            }
            self.open[at].columns &= !columns;
            let whole = self.open[at].columns == 0;
            if whole {
                self.open.remove(at);
            }
            push(
                &mut self.sent,
                Part {
                    root,
                    peer,
                    columns,
                },
            );
            self.count_missing(root, peer, columns, now);
            if whole {
                self.set(peer, 0, now);
            }
        }
    }

    /// A column that `peer` sent is not one of its block. That counts as a miss, and what else it was
    /// asked for does not count any more. Changes nothing for a peer that nothing is known of.
    pub fn bad(&mut self, peer: &PeerId, now: Instant) {
        let before = self.sent.len() + self.open.len();
        self.sent.retain(|part| part.peer != *peer);
        self.open.retain(|part| part.peer != *peer);
        if self.sent.len() + self.open.len() < before || self.peers.contains_key(peer) {
            self.miss(*peer, now);
        }
    }

    /// Where the open columns of block `root` at `peer` are.
    fn open_part(&self, root: Root, peer: PeerId) -> Option<usize> {
        let mut open = self.open.iter();
        open.position(|part| part.root == root && part.peer == peer)
    }

    /// The misses of `peer` in a row.
    #[must_use]
    pub fn misses(&self, peer: &PeerId) -> u32 {
        self.peers.get(peer).map_or(0, |(misses, _)| *misses)
    }

    /// How `peer` stands at `now`.
    #[must_use]
    pub fn standing(&self, peer: &PeerId, now: Instant) -> Standing {
        match self.peers.get(peer) {
            None => Standing::New,
            Some((0, _)) => Standing::Good,
            Some((_, until)) if now < *until => Standing::Resting,
            Some((1, _)) => Standing::New,
            Some(_) => Standing::Missed,
        }
    }

    /// `sender` sent `columns` of block `root`, so each other peer that was asked for one of them and
    /// did not send it missed it.
    fn count_missing(&mut self, root: Root, sender: PeerId, columns: u128, now: Instant) {
        let open = self.open.iter();
        let missed = open
            .filter(|part| part.root == root && part.peer != sender && part.columns & columns != 0);
        let missed: Vec<_> = missed.map(|part| part.peer).collect();
        for peer in missed {
            self.count(root, peer, now);
        }
    }

    /// `peer` missed a column of block `root`, unless that counts already.
    fn count(&mut self, root: Root, peer: PeerId, now: Instant) {
        if !self.counted.contains(&(root, peer)) {
            push(&mut self.counted, (root, peer));
            self.miss(peer, now);
        }
    }

    /// One more miss of `peer`, and its rest.
    fn miss(&mut self, peer: PeerId, now: Instant) {
        let misses = self.misses(&peer).saturating_add(1);
        let times = 1u32.checked_shl(misses - 1).unwrap_or(u32::MAX);
        let rest = COLUMN_MISS_REST.saturating_mul(times);
        self.set(peer, misses, now + rest.min(MAX_COLUMN_MISS_REST));
    }

    /// Writes the record of `peer`. A new one past the bound takes the place of the one whose rest
    /// ends first.
    fn set(&mut self, peer: PeerId, misses: u32, until: Instant) {
        if self.peers.len() >= MAX_PENALISED_PEERS && !self.peers.contains_key(&peer) {
            let first = self.peers.iter().min_by_key(|(_, (_, until))| *until);
            if let Some(first) = first.map(|(peer, _)| *peer) {
                self.peers.remove(&first);
            }
        }
        self.peers.insert(peer, (misses, until));
    }
}

/// `columns` as bits. An index past the 128 columns of a block has none.
fn bits(columns: &BTreeSet<ColumnIndex>) -> u128 {
    let each = columns
        .iter()
        .filter_map(|index| u32::try_from(*index).ok());
    each.filter_map(|index| 1u128.checked_shl(index))
        .fold(0, |all, bit| all | bit)
}

/// Adds `item`, and drops the oldest past [`MAX_ANSWERS`].
fn push<T>(items: &mut VecDeque<T>, item: T) {
    if items.len() >= MAX_ANSWERS {
        items.pop_front();
    }
    items.push_back(item);
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [ColumnIndex; 0] = [];

    fn part(block: u64, columns: &[ColumnIndex]) -> Wanted {
        let root = Root::left_padding_from(&block.to_be_bytes());
        [(root, columns.iter().copied().collect())].into()
    }

    /// A request for columns 1 and 2 of `block` brought `came`, and cl-chain confirms them.
    fn ask(records: &mut ColumnRecords, peer: PeerId, block: u64, came: &[u64], now: Instant) {
        records.ended(peer, &part(block, &[1, 2]), &part(block, came), now);
        records.confirmed(peer, &part(block, came), now);
    }

    fn peers<const N: usize>() -> [PeerId; N] {
        std::array::from_fn(|_| PeerId::random())
    }

    #[test]
    fn a_rest_grows_with_each_miss_and_ends_with_a_whole_answer() {
        let (mut records, [peer, other]) = (ColumnRecords::default(), peers());
        let mut now = Instant::now();
        assert_eq!(records.standing(&peer, now), Standing::New);
        let mut rest = COLUMN_MISS_REST;
        for misses in 1..=40 {
            ask(&mut records, other, misses, &[1, 2], now);
            ask(&mut records, peer, misses, &[1], now);
            assert_eq!(u64::from(records.misses(&peer)), misses);
            let last = now + rest - Duration::from_millis(1);
            assert_eq!(records.standing(&peer, last), Standing::Resting);
            now += rest;
            let after = [Standing::New, Standing::Missed][usize::from(misses > 1)];
            assert_eq!(records.standing(&peer, now), after);
            rest = (rest * 2).min(MAX_COLUMN_MISS_REST);
        }
        assert_eq!(rest, MAX_COLUMN_MISS_REST);
        ask(&mut records, peer, 41, &[1, 2], now);
        assert_eq!(records.standing(&peer, now), Standing::Good);
        assert_eq!(records.misses(&peer), 0);
    }

    /// Nobody sent the columns of block 1, so it says nothing about the peers that were asked.
    #[test]
    fn a_block_that_nobody_sent_counts_for_no_peer() {
        let (mut records, [good, new]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        ask(&mut records, good, 0, &[1, 2], now);
        for _ in 0..5 {
            for peer in [good, new] {
                ask(&mut records, peer, 1, &NONE, now);
            }
        }
        assert_eq!(records.standing(&good, now), Standing::Good);
        assert_eq!(records.standing(&new, now), Standing::New);
    }

    /// A miss counts when another peer sends that column, before it or after it, and once for each
    /// block.
    #[test]
    fn a_miss_counts_once_for_a_column_that_another_peer_sent() {
        let (mut records, [before, after, sender]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        ask(&mut records, before, 1, &[2], now);
        ask(&mut records, sender, 1, &[2], now);
        assert_eq!(records.misses(&before), 0, "nobody sent column 1 yet");
        ask(&mut records, sender, 1, &[1, 2], now);
        for _ in 0..3 {
            ask(&mut records, before, 1, &NONE, now);
            ask(&mut records, after, 1, &[1], now);
            ask(&mut records, sender, 1, &[1, 2], now);
        }
        for peer in [before, after] {
            assert_eq!(records.misses(&peer), 1);
            assert_eq!(records.standing(&peer, now), Standing::Resting);
        }
        assert_eq!(records.standing(&sender, now), Standing::Good);
    }

    /// A peer that did not have a column yet and then sends it missed nothing.
    #[test]
    fn a_column_that_comes_later_is_no_miss() {
        let (mut records, [late, other]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        ask(&mut records, late, 1, &NONE, now);
        ask(&mut records, late, 1, &[1, 2], now);
        ask(&mut records, other, 1, &[1, 2], now);
        assert_eq!(records.standing(&late, now), Standing::Good);
    }

    /// A column counts once it is confirmed: for its peer, and against another one.
    #[test]
    fn a_column_counts_once_it_is_confirmed() {
        let (mut records, [peer, other]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        let both = part(1, &[1, 2]);
        ask(&mut records, other, 1, &NONE, now);
        records.ended(peer, &both, &both, now);
        for id in [&peer, &other] {
            assert_eq!(records.standing(id, now), Standing::New);
        }
        records.confirmed(peer, &part(1, &[1]), now);
        assert_eq!(records.standing(&peer, now), Standing::New, "not column 2");
        assert_eq!(records.misses(&other), 1);
        records.confirmed(peer, &part(1, &[2, 3]), now);
        assert_eq!(records.standing(&peer, now), Standing::Good);
        // Nobody asked it for block 2.
        records.confirmed(other, &part(2, &[1, 2]), now);
        assert_eq!(records.standing(&other, now), Standing::Resting);
    }

    /// Columns that are not confirmed are a miss once another peer sent them.
    #[test]
    fn columns_that_are_not_confirmed_are_a_miss() {
        let (mut records, [peer, other]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        let both = part(1, &[1, 2]);
        records.ended(peer, &both, &both, now);
        ask(&mut records, other, 1, &[1, 2], now);
        assert_eq!(records.standing(&peer, now), Standing::Resting);
        // The check only took longer.
        records.confirmed(peer, &both, now);
        assert_eq!(records.standing(&peer, now), Standing::Good);
    }

    /// A bad column takes the standing of its peer back, and gives other peers no miss.
    #[test]
    fn a_bad_column_takes_the_standing_back() {
        let (mut records, [peer, other, stranger]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        ask(&mut records, peer, 1, &[1, 2], now);
        assert_eq!(records.standing(&peer, now), Standing::Good);
        let both = part(2, &[1, 2]);
        records.ended(peer, &both, &both, now);
        records.bad(&peer, now);
        assert_eq!(records.standing(&peer, now), Standing::Resting);
        for block in [1, 2] {
            ask(&mut records, other, block, &NONE, now);
        }
        assert_eq!(records.standing(&other, now), Standing::New);
        records.bad(&stranger, now);
        assert_eq!(records.standing(&stranger, now), Standing::New);
    }

    #[test]
    fn the_records_are_bounded_and_the_longest_rest_stays() {
        let (mut records, [peer, sender]) = (ColumnRecords::default(), peers());
        let now = Instant::now();
        for block in [0, 1] {
            ask(&mut records, sender, block, &[1, 2], now);
            ask(&mut records, peer, block, &NONE, now);
        }
        for block in 2..=2 * MAX_ANSWERS as u64 {
            ask(&mut records, PeerId::random(), block, &NONE, now);
            ask(&mut records, PeerId::random(), block, &[1, 2], now);
            ask(&mut records, PeerId::random(), 2 * block, &NONE, now);
        }
        assert_eq!(records.peers.len(), MAX_PENALISED_PEERS);
        assert!(records.sent.len() <= MAX_ANSWERS);
        assert!(records.open.len() <= MAX_ANSWERS);
        assert!(records.counted.len() <= MAX_ANSWERS);
        assert_eq!(records.standing(&peer, now), Standing::Resting);
    }
}

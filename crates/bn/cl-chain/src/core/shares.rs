//! The share of each gossip peer in the block queue of the core.
//!
//! Blocks and envelopes of gossip have a queue of their own, so they always go before the other messages.
//! The check of each one comes before its signature check, and an envelope with a valid signature comes
//! again for the park. One peer has at most [`MAX_BLOCK_CHECKS_PER_PEER`] of these in the queue, and all
//! peers together leave the places of the commits free. So the commit of a valid block always has a place,
//! and a check has one while the peers that use the queue are few. A place is back when the core answered
//! the check, also if the caller is gone.

use super::actor::SubmitError;
use super::advance::PeerKey;
use crate::gossip::MAX_GOSSIP_IMPORTS;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// The most checks of blocks and envelopes from one gossip peer that wait in the queue of the core
/// \[est\]. A peer normally has one or two of each for a slot. In node mode eight peers with this many fill the
/// places.
pub const MAX_BLOCK_CHECKS_PER_PEER: usize = 4;

/// The checks in the queue, by peer. A peer without one has no entry, so the queue bounds the map.
#[derive(Clone)]
pub(super) struct Shares {
    /// The most checks of all peers.
    all: usize,
    held: Arc<Mutex<HashMap<PeerKey, usize>>>,
}

impl Shares {
    /// The shares of a queue of `capacity`. The commits keep [`MAX_GOSSIP_IMPORTS`] places, the most that
    /// can wait, but no more than half of a small queue.
    pub(super) fn of_queue(capacity: usize) -> Self {
        Self {
            all: capacity - MAX_GOSSIP_IMPORTS.min(capacity / 2),
            held: Arc::default(),
        }
    }

    /// A place for one check of `peer`, if neither it nor all peers together have their most.
    pub(super) fn take(&self, peer: PeerKey) -> Result<Place, SubmitError> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.get(&peer).copied().unwrap_or_default() >= MAX_BLOCK_CHECKS_PER_PEER {
            return Err(SubmitError::PeerShare);
        }
        if held.values().sum::<usize>() >= self.all {
            return Err(SubmitError::Full);
        }
        *held.entry(peer.clone()).or_default() += 1;
        drop(held);
        Ok(Place {
            shares: self.clone(),
            peer,
        })
    }
}

/// A place of one peer. It is back on the drop.
pub(super) struct Place {
    shares: Shares,
    peer: PeerKey,
}

impl Drop for Place {
    fn drop(&mut self) {
        let held = self.shares.held.lock();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_has_its_share_and_no_more() {
        let shares = Shares::of_queue(64);
        let take = |id| shares.take(PeerKey::new(id));
        let mut held: Vec<_> = (0..MAX_BLOCK_CHECKS_PER_PEER)
            .map(|_| take("a").expect("a place of the share"))
            .collect();
        assert_eq!(take("a").err(), Some(SubmitError::PeerShare));
        let other = take("b").expect("the share of another peer");
        held.pop();
        held.push(take("a").expect("the place that came back"));
        assert_eq!(take("a").err(), Some(SubmitError::PeerShare));
        drop((held, other));
        assert!(shares.held.lock().unwrap().is_empty(), "no peer is kept");
    }

    /// Many peers within their shares leave a place for each commit that can wait.
    #[test]
    fn the_checks_of_all_peers_leave_the_places_of_the_commits() {
        let capacity = 2 * MAX_GOSSIP_IMPORTS + 1;
        let shares = Shares::of_queue(capacity);
        let take = |n: usize| shares.take(PeerKey::new(&n.to_string()));
        let mut held: Vec<_> = (0..capacity).map_while(|n| take(n).ok()).collect();
        assert_eq!(held.len(), capacity - MAX_GOSSIP_IMPORTS);
        assert_eq!(take(capacity).err(), Some(SubmitError::Full));
        held.pop();
        assert!(take(capacity).is_ok());
    }
}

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
use crate::gossip::{MAX_ENVELOPE_DECODED_PER_BYTE, MAX_GOSSIP_IMPORTS};
use consensus_types::caps::{BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE, MAX_PAYLOAD_SIZE};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// The most blocks and envelopes from one gossip peer between their decode and their verdict
/// \[est\]. A peer normally has one or two of each for a slot. In node mode eight peers with this
/// many fill the places.
pub const MAX_BLOCK_CHECKS_PER_PEER: usize = 4;

/// The most heap of the gossip blocks, envelopes and large operations that are decoded and wait for
/// the core or for cl-verify \[est\]. One envelope and one block of `MAX_PAYLOAD_SIZE` fit
/// together.
pub const MAX_GOSSIP_DECODED_BYTES: usize = 64 << 20;

/// The most of [`MAX_GOSSIP_DECODED_BYTES`] that one peer has with two messages or more \[est\].
/// One message alone always fits.
const MAX_DECODED_BYTES_PER_PEER: usize = MAX_GOSSIP_DECODED_BYTES / 4;

const _: () = assert!(
    (MAX_ENVELOPE_DECODED_PER_BYTE + BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE)
        * MAX_PAYLOAD_SIZE
        <= MAX_GOSSIP_DECODED_BYTES
);

/// What one peer has: its messages, and their decoded bytes.
#[derive(Clone, Copy, Default)]
struct Held {
    messages: usize,
    bytes: usize,
}

/// The messages from their decode to their verdict, by peer. A peer without one has no entry, so
/// the queue bounds the map.
#[derive(Clone)]
pub(super) struct Shares {
    /// The most messages of all peers.
    all: usize,
    held: Arc<Mutex<HashMap<PeerKey, Held>>>,
    /// The bytes of [`MAX_GOSSIP_DECODED_BYTES`] that are free.
    room: Arc<Semaphore>,
}

impl Shares {
    /// The shares of a queue of `capacity`. The commits keep [`MAX_GOSSIP_IMPORTS`] places, the most that
    /// can wait, but no more than half of a small queue.
    pub(super) fn of_queue(capacity: usize) -> Self {
        Self {
            all: capacity - MAX_GOSSIP_IMPORTS.min(capacity / 2),
            held: Arc::default(),
            room: Arc::new(Semaphore::new(MAX_GOSSIP_DECODED_BYTES)),
        }
    }

    /// A place for one message of `peer` that takes `bytes` when it is decoded, if neither the peer
    /// nor all peers together have their most. It waits for room until `deadline`, in the order of
    /// the calls.
    pub(super) async fn take(
        &self,
        peer: PeerKey,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Arc<Place>, SubmitError> {
        let mut place = self.share(peer, bytes)?;
        let room = u32::try_from(bytes).map_err(|_| SubmitError::Full)?;
        let room = Arc::clone(&self.room).acquire_many_owned(room);
        let room = tokio::time::timeout_at(deadline, room).await;
        place.room = room.ok().and_then(Result::ok);
        if place.room.is_none() {
            return Err(SubmitError::Full);
        }
        Ok(Arc::new(place))
    }

    fn share(&self, peer: PeerKey, bytes: usize) -> Result<Place, SubmitError> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let own = held.get(&peer).copied().unwrap_or_default();
        let many = own.messages > 0 && own.bytes + bytes > MAX_DECODED_BYTES_PER_PEER;
        if own.messages >= MAX_BLOCK_CHECKS_PER_PEER || many {
            return Err(SubmitError::PeerShare);
        }
        if held.values().map(|held| held.messages).sum::<usize>() >= self.all {
            return Err(SubmitError::Full);
        }
        let own = held.entry(peer.clone()).or_default();
        own.messages += 1;
        own.bytes += bytes;
        drop(held);
        Ok(Place {
            shares: self.clone(),
            peer,
            bytes,
            room: None,
        })
    }
}

/// A place of one peer, and the room of its message. Both are back on the drop. The dispatch and
/// the item in the queue share it: it lasts until the verdict, and also while a late item waits for
/// the core.
pub(crate) struct Place {
    shares: Shares,
    peer: PeerKey,
    bytes: usize,
    room: Option<OwnedSemaphorePermit>,
}

impl Place {
    /// The decoded bytes of its message.
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let held = self.shares.held.lock();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = held.get_mut(&self.peer) {
            own.messages -= 1;
            own.bytes -= self.bytes;
            if own.messages == 0 {
                held.remove(&self.peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const MIB: usize = 1 << 20;

    async fn take(shares: &Shares, id: &str, bytes: usize) -> Result<Arc<Place>, SubmitError> {
        let deadline = Instant::now() + Duration::from_millis(450);
        shares.take(PeerKey::new(id), bytes, deadline).await
    }

    #[tokio::test]
    async fn a_peer_has_its_share_and_no_more() {
        let shares = Shares::of_queue(64);
        let mut held = Vec::new();
        for _ in 0..MAX_BLOCK_CHECKS_PER_PEER {
            held.push(take(&shares, "a", 1).await.expect("a place of the share"));
        }
        let refused = take(&shares, "a", 1).await.err();
        assert_eq!(refused, Some(SubmitError::PeerShare));
        let other = take(&shares, "b", 1).await.expect("another peer");
        held.pop();
        held.push(take(&shares, "a", 1).await.expect("the place came back"));
        let refused = take(&shares, "a", 1).await.err();
        assert_eq!(refused, Some(SubmitError::PeerShare));
        drop((held, other));
        assert!(shares.held.lock().unwrap().is_empty(), "no peer is kept");
    }

    /// Many peers within their shares leave a place for each commit that can wait.
    #[tokio::test]
    async fn the_checks_of_all_peers_leave_the_places_of_the_commits() {
        let capacity = 2 * MAX_GOSSIP_IMPORTS + 1;
        let shares = Shares::of_queue(capacity);
        let mut held = Vec::new();
        while let Ok(place) = take(&shares, &held.len().to_string(), 1).await {
            held.push(place);
        }
        assert_eq!(held.len(), capacity - MAX_GOSSIP_IMPORTS);
        assert_eq!(take(&shares, "x", 1).await.err(), Some(SubmitError::Full));
        held.pop();
        assert!(take(&shares, "x", 1).await.is_ok());
    }

    /// The decoded messages have a budget in bytes. One message of a peer fits, and the next ones
    /// only within the share of the peer. A message of another peer waits for room, and is refused
    /// at its deadline.
    #[tokio::test(start_paused = true)]
    async fn the_decoded_messages_have_a_budget_in_bytes() {
        let shares = Shares::of_queue(64);
        let large = take(&shares, "a", 40 * MIB).await.expect("alone");
        let second = take(&shares, "a", MIB).await.err();
        assert_eq!(second, Some(SubmitError::PeerShare));
        let block = take(&shares, "b", 20 * MIB).await.expect("the rest");
        let started = Instant::now();
        let late = take(&shares, "c", 8 * MIB).await.err();
        assert_eq!(late, Some(SubmitError::Full));
        assert_eq!(started.elapsed(), Duration::from_millis(450), "it waited");

        let waits = take(&shares, "c", 8 * MIB);
        let (_, taken) = tokio::join!(async { drop(large) }, waits);
        drop((taken.expect("the room came back"), block));
        assert_eq!(shares.room.available_permits(), MAX_GOSSIP_DECODED_BYTES);
        assert!(shares.held.lock().unwrap().is_empty(), "no peer is kept");
    }
}

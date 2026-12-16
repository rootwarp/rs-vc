//! Peers that sent an invalid KZG column, kept out of the data-availability
//! candidate set for [`DA_CANDIDATE_COOLDOWN`].
//!
//! The clock is tokio's. A paused runtime advances it, and so does the swarm.
//! This is not a gossipsub penalty: [`rotate_invalid_kzg`] only reads the score.

use super::scoring::{PeerPenalties, MAX_PENALISED_PEERS};
use libp2p::PeerId;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

/// How long a peer that sent an invalid KZG column stays out of the candidate set.
///
/// One epoch of 12 s slots \[est\]. Public so a paused test can advance just under it
/// and just past it.
pub const DA_CANDIDATE_COOLDOWN: Duration = Duration::from_secs(12 * 32);

/// Peers resting after `DisconnectPeer` reason `InvalidKzg`.
#[derive(Debug, Clone)]
pub struct DaCandidates {
    until: HashMap<PeerId, Instant>,
    cooldown: Duration,
}

impl DaCandidates {
    /// An empty set. A disconnected peer rests for `cooldown`.
    #[must_use]
    pub fn new(cooldown: Duration) -> Self {
        Self {
            until: HashMap::new(),
            cooldown,
        }
    }

    /// Rests `peer` until `now + cooldown`. A second call keeps the later instant.
    ///
    /// The table holds at most [`MAX_PENALISED_PEERS`]. A new peer past that drops peers
    /// whose rest has ended, then the peer whose rest ends soonest. Who is connected is
    /// decided by the caller.
    pub fn disconnect_invalid_kzg(&mut self, peer: PeerId, now: Instant) {
        let until = now + self.cooldown;
        if let Some(end) = self.until.get_mut(&peer) {
            if until > *end {
                *end = until;
            }
            return;
        }
        if self.until.len() >= MAX_PENALISED_PEERS {
            self.until.retain(|_, end| now < *end);
            if self.until.len() >= MAX_PENALISED_PEERS {
                let soonest = self
                    .until
                    .iter()
                    .min_by_key(|(_, end)| *end)
                    .map(|(peer, _)| *peer);
                if let Some(soonest) = soonest {
                    self.until.remove(&soonest);
                }
            }
        }
        self.until.insert(peer, until);
    }

    /// Whether `peer` is still resting at `now`.
    #[must_use]
    pub fn resting(&self, peer: &PeerId, now: Instant) -> bool {
        self.until.get(peer).is_some_and(|until| now < *until)
    }

    /// `peers` that are not resting at `now`, in the order given.
    #[must_use]
    pub fn select<'a>(
        &self,
        peers: impl IntoIterator<Item = &'a PeerId>,
        now: Instant,
    ) -> Vec<&'a PeerId> {
        peers
            .into_iter()
            .filter(|peer| !self.resting(peer, now))
            .collect()
    }
}

impl Default for DaCandidates {
    fn default() -> Self {
        Self::new(DA_CANDIDATE_COOLDOWN)
    }
}

/// Cuts `peer` out of the DA set. `scores` is only read: this rotation does not penalize.
#[must_use]
pub fn rotate_invalid_kzg(
    da: &mut DaCandidates,
    peer: PeerId,
    now: Instant,
    scores: &PeerPenalties,
) -> f64 {
    da.disconnect_invalid_kzg(peer, now);
    scores.application_score(&peer)
}

//! What the peers of cl-p2p can serve, by their Status v2 (`fulu/p2p-interface.md` L538–571).

use super::batch::Batch;
use consensus_types::primitives::{Epoch, Slot};
use ethswarm_proto::{common, p2p as pb};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A libp2p peer id, as the base58 text of `common.v1.PeerId`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(String);

impl PeerId {
    /// The peer with the base58 text `id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&PeerId> for common::PeerId {
    fn from(peer: &PeerId) -> Self {
        Self { id: peer.0.clone() }
    }
}

/// The part of a Status v2 that says what the peer can serve. Each value is a claim of the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    /// The epoch of its finalized checkpoint.
    pub finalized_epoch: Epoch,
    /// The slot of its head.
    pub head_slot: Slot,
    /// The first slot from which it has each block.
    pub earliest_available_slot: Slot,
}

impl PeerStatus {
    /// The peer can serve `batch` of a range with its target in `target_epoch`: it has the blocks from
    /// the first slot on, it finalized the target, and its head is not before the last slot.
    ///
    /// The first two are the rule. An honest peer that finalized the target has its head later, so the
    /// third one refuses only a Status that contradicts itself.
    #[must_use]
    pub fn serves(&self, batch: &Batch, target_epoch: Epoch) -> bool {
        self.earliest_available_slot <= batch.start_slot()
            && self.finalized_epoch >= target_epoch
            && self.head_slot >= batch.last_slot()
    }

    /// The Status can be true at the slot `now`: its head is not after that slot, and not before the epoch
    /// that the peer finalized.
    pub(crate) fn counts(&self, now: Slot, slots_per_epoch: u64) -> bool {
        let finalized = self.finalized_epoch.saturating_mul(slots_per_epoch);
        (finalized..=now).contains(&self.head_slot)
    }
}

/// All the peers at one time, with the Status of each. A peer that is not here is gone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerView(BTreeMap<PeerId, PeerStatus>);

impl PeerView {
    /// How many peers there are.
    #[must_use]
    pub fn count(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn contains(&self, peer: &PeerId) -> bool {
        self.0.contains_key(peer)
    }

    /// The last epoch that more than half of the peers finalized, as each one claims. A Status with a head
    /// after the slot `now`, or before the epoch that it finalized, is false and does not count. `None` if no
    /// claim is left.
    ///
    /// So peers that lie set the target only if they are the most. It is a target only: cl-chain
    /// verifies each block on the way.
    #[must_use]
    pub fn finalized_epoch(&self, now: Slot, slots_per_epoch: u64) -> Option<Epoch> {
        self.most(now, slots_per_epoch, |status| status.finalized_epoch)
    }

    /// The last slot that the heads of more than half of the peers reached, with the same rules.
    #[must_use]
    pub fn head_slot(&self, now: Slot, slots_per_epoch: u64) -> Option<Slot> {
        self.most(now, slots_per_epoch, |status| status.head_slot)
    }

    fn most(&self, now: Slot, slots_per_epoch: u64, claim: fn(&PeerStatus) -> u64) -> Option<u64> {
        let claims = self.0.values();
        let claims = claims.filter(|status| status.counts(now, slots_per_epoch));
        let mut claims: Vec<_> = claims.map(claim).collect();
        claims.sort_unstable();
        let last = claims.len().checked_sub(1)?;
        claims.get(last / 2).copied()
    }

    /// Whether a peer that is not in `out` can serve `batch` of a range with its target in `target_epoch`.
    pub(crate) fn has_other(
        &self,
        out: &BTreeSet<PeerId>,
        batch: &Batch,
        target_epoch: Epoch,
    ) -> bool {
        let mut others = self.0.iter().filter(|(peer, _)| !out.contains(*peer));
        others.any(|(_, status)| status.serves(batch, target_epoch))
    }

    /// The peers that are not in `out`, or all of them if none of the others [can serve](Self::has_other)
    /// `batch`.
    pub(crate) fn without(
        mut self,
        out: &BTreeSet<PeerId>,
        batch: &Batch,
        target_epoch: Epoch,
    ) -> Self {
        if self.has_other(out, batch, target_epoch) {
            self.0.retain(|peer, _| !out.contains(peer));
        }
        self
    }

    pub(crate) fn into_peers(self) -> BTreeMap<PeerId, PeerStatus> {
        self.0
    }
}

impl FromIterator<(PeerId, PeerStatus)> for PeerView {
    fn from_iter<I: IntoIterator<Item = (PeerId, PeerStatus)>>(peers: I) -> Self {
        Self(peers.into_iter().collect())
    }
}

/// A peer with no id, no Status or no finalized checkpoint shows nothing that it can serve, so it is
/// left out.
impl From<pb::ListPeersResponse> for PeerView {
    fn from(list: pb::ListPeersResponse) -> Self {
        let peers = list.peers.into_iter().filter_map(|info| {
            let status = info.status?;
            let peer = info.peer.filter(|peer| !peer.id.is_empty())?;
            let status = PeerStatus {
                finalized_epoch: status.finalized?.epoch,
                head_slot: status.head_slot,
                earliest_available_slot: status.earliest_available_slot,
            };
            Some((PeerId(peer.id), status))
        });
        peers.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_targets_are_what_most_peers_claim() {
        for (claims, want) in [
            (&[][..], None),
            (&[7], Some(7)),
            (&[9, 7], Some(7)),
            (&[9, 7, 9], Some(9)),
            (&[9, 7, 8], Some(8)),
            (&[9, 9, 7, 7], Some(7)),
            // 10 is now.
            (&[10, 10], Some(10)),
            (&[11, 7, u64::MAX], Some(7)),
            (&[11], None),
        ] {
            let view = |status: fn(u64) -> PeerStatus| -> PeerView {
                let peers = claims.iter().enumerate();
                let peers = peers.map(|(i, claim)| (PeerId::new(i.to_string()), status(*claim)));
                peers.collect()
            };
            let finalized = view(|finalized_epoch| PeerStatus {
                finalized_epoch,
                head_slot: finalized_epoch.saturating_mul(32),
                earliest_available_slot: 0,
            });
            assert_eq!(finalized.count(), claims.len());
            assert_eq!(finalized.finalized_epoch(351, 32), want, "{claims:?}");
            let heads = view(|head_slot| PeerStatus {
                finalized_epoch: 0,
                head_slot,
                earliest_available_slot: 0,
            });
            assert_eq!(heads.head_slot(10, 32), want, "{claims:?}");
        }
    }

    /// A Status with one part that cannot be true sets neither target.
    #[test]
    fn a_status_counts_as_a_whole() {
        for (head_slot, counts) in [(63, false), (64, true), (100, true), (101, false)] {
            let status = PeerStatus {
                finalized_epoch: 2,
                head_slot,
                earliest_available_slot: 0,
            };
            let peers: PeerView = [(PeerId::new("a"), status)].into_iter().collect();
            let want = counts.then_some((2, head_slot));
            let targets = peers.finalized_epoch(100, 32).zip(peers.head_slot(100, 32));
            assert_eq!(targets, want, "{head_slot}");
        }
    }
}

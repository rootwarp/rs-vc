//! What the peers of cl-p2p can serve, by their Status v2 (`fulu/p2p-interface.md` L538–571).

use super::batch::Batch;
use consensus_types::primitives::{Epoch, Slot};
use ethswarm_proto::{common, p2p as pb};
use std::collections::BTreeMap;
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
}

/// All the peers at one time, with the Status of each. A peer that is not here is gone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerView(BTreeMap<PeerId, PeerStatus>);

impl PeerView {
    pub(super) fn into_peers(self) -> BTreeMap<PeerId, PeerStatus> {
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

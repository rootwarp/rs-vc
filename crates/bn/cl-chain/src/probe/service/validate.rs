//! `GossipService/Validate` in probe mode: cl-p2p hands over the column sidecars that its
//! gossipsub captured, and cl-chain stores its custody columns from them.
//!
//! The probe has no state transition, so it validates nothing: every verdict is IGNORE, never
//! ACCEPT and never REJECT. cl-p2p reports every message IGNORE to gossipsub before it hands it
//! over, so no verdict can make a message travel on. The stream, its contract checks and its
//! fences are those of [`crate::gossip::server`]. Each message, in order:
//!
//! - an envelope that the contract layer dropped (an unknown payload type, or a fork digest
//!   that is not the digest of its slot's epoch): IGNORE, never decoded;
//! - an unknown topic, a topic other than `data_column_sidecar`, or a payload that is not a
//!   `DataColumnSidecar`: IGNORE, never decoded;
//! - a column sidecar: handed to the store ([`ColumnHandOff`]), which decodes it by the fork
//!   of its slot; IGNORE.

use crate::gossip::server::{Judge, Judged};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
use std::collections::BTreeSet;
use std::sync::Arc;

pub use crate::gossip::server::MAX_BATCH_MESSAGES;

/// One column sidecar of a batch, as its gossip message names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GossipColumnBytes<'a> {
    /// The fork digest of its topic, which the envelope carries.
    pub fork_digest: [u8; 4],
    /// The slot that its envelope names.
    pub slot: u64,
    /// The subnet of its `data_column_sidecar_{subnet_id}` topic.
    pub subnet_id: u64,
    /// The sidecar's SSZ.
    pub ssz: &'a [u8],
}

/// What happened to a column sidecar that [`ColumnHandOff::hand_over`] took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandOff {
    /// It was decoded and given to the store, which checks it against its storage contract.
    Stored,
    /// It was dropped before the store, for this reason.
    Dropped(&'static str),
}

impl HandOff {
    /// The reason of an IGNORE verdict for this outcome.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Stored => "probe: IGNORE: handed to the column store",
            Self::Dropped(why) => why,
        }
    }
}

/// Where `Validate` hands the gossip column sidecars: the column store of probe mode.
pub trait ColumnHandOff: Send + Sync {
    /// Takes one column sidecar. The implementation must drop a sidecar whose own slot is not
    /// its envelope's, or whose fork digest is not the digest of its slot's epoch, without
    /// decoding it, and must decode the rest by the fork of their slot.
    fn hand_over(&self, column: GossipColumnBytes<'_>) -> HandOff;
}

/// The reason of an IGNORE verdict for a message that the contract layer dropped.
const DROPPED: &str = "probe: IGNORE: the envelope was dropped undecoded (payload type or digest)";

/// The reason of an IGNORE verdict for a message that is not a column sidecar.
const NOT_A_COLUMN: &str = "probe: IGNORE: not a data column sidecar";

/// Each verdict is IGNORE. The column sidecars go to the hand-off, except the dropped ones.
impl Judge for Arc<dyn ColumnHandOff> {
    async fn judge(
        &self,
        messages: Vec<pb::GossipMessage>,
        dropped: BTreeSet<usize>,
    ) -> Vec<Judged> {
        let reason = |(i, message): (usize, &pb::GossipMessage)| {
            if dropped.contains(&i) {
                return DROPPED;
            }
            column_of(message).map_or(NOT_A_COLUMN, |column| self.hand_over(column).reason())
        };
        messages
            .iter()
            .enumerate()
            .map(|message| (Verdict::Ignore, reason(message).to_owned()))
            .collect()
    }
}

/// The column sidecar that `message` carries, if its topic and its payload are both a data
/// column sidecar's and its envelope has a 4-byte digest.
fn column_of(message: &pb::GossipMessage) -> Option<GossipColumnBytes<'_>> {
    if message.topic != pb::Topic::DataColumnSidecar as i32 {
        return None;
    }
    let Envelope {
        fork_digest,
        slot,
        ssz,
        payload_type,
        ..
    } = message.payload.as_ref()?;
    if *payload_type != PayloadType::DataColumnSidecar as i32 {
        return None;
    }
    Some(GossipColumnBytes {
        fork_digest: fork_digest.as_slice().try_into().ok()?,
        slot: *slot,
        subnet_id: u64::from(message.subnet_id),
        ssz,
    })
}

#[cfg(test)]
mod tests;

//! The gossip messages that cl-chain validates: each one of a subscribed topic.
//!
//! gossipsub reports nothing for a message until its verdict is here
//! ([`crate::gossip::IgnoreAll`]). [`start`] gives the [`Handler`] that takes each message, and the
//! queue of the verdicts, which the owner of the swarm reports:
//!
//! - **The lanes** ([`Lane`]): blocks, payload envelopes, columns, and all the others. Each lane
//!   has a queue, a room and a `Validate` stream of its own, because cl-chain answers the batches of
//!   one stream in order. So neither votes nor an envelope that wait hold up a block.
//! - **The room** of a lane has a limit in messages and in bytes, and one peer has a quarter of it.
//!   One message alone always fits in the share of its peer. A message without room is IGNORE at
//!   once.
//! - **The ticket** ([`Ticket`]): each message that is taken has one, and its drop reports the
//!   verdict. It is IGNORE until cl-chain says ACCEPT or REJECT. So a deadline that passed, a batch
//!   that was not sent, a stream that ended or is not open, and a stop are all IGNORE.
//! - **The place** ([`Place`]) goes back to the room once the owner has the verdict and cl-chain
//!   can send no late one. So the queue of the verdicts has no more than the rooms.

use super::{hand_off, unix_ms, HandOffLimits, HandOffMetrics, Handed, QUEUE_DROPPED};
use crate::gossip::config::MESH_N_HIGH;
use crate::gossip::{Captured, Handled, Handler};
use crate::rpc::limits::largest_column_sidecar;
use consensus_types::caps::{NetworkCaps, MAX_PAYLOAD_SIZE};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::gloas::{PayloadAttestationMessage, SignedExecutionPayloadEnvelope};
use consensus_types::{forked, EthSpec};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, PeerId as WirePeerId, Verdict};
use ipc::Link;
use libp2p::gossipsub::{MessageAcceptance, MessageId};
use libp2p::PeerId;
use p2p_wire::gossip::{GossipKind, GossipTopic};
use p2p_wire::rpc::codec::max_compressed_len;
use prometheus_client::registry::Registry;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tonic::transport::Channel;

/// How far from now the slot of a message without one can be, in epochs \[est\]: more than the
/// grace of a fork digest that ended, and than the lead of the next one.
const NEAR_EPOCHS: u64 = 4;

/// The part of a room that one peer can have.
const PEER_SHARE: usize = 4;

/// Which messages go together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// `beacon_block`.
    Blocks,
    /// `execution_payload`.
    Envelopes,
    /// `data_column_sidecar_{subnet_id}`.
    Columns,
    /// The votes, the bids and the operations.
    Votes,
}

impl Lane {
    /// Every lane. cl-chain serves 5 `Validate` streams at once, so a reconnect has one more.
    pub const ALL: [Self; 4] = [Self::Blocks, Self::Envelopes, Self::Columns, Self::Votes];

    /// The lane of the messages of `kind`.
    #[must_use]
    pub fn of(kind: GossipKind) -> Self {
        match kind {
            GossipKind::BeaconBlock => Self::Blocks,
            GossipKind::ExecutionPayload => Self::Envelopes,
            GossipKind::DataColumnSidecar { .. } => Self::Columns,
            _ => Self::Votes,
        }
    }

    /// The label of its metrics.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Blocks => "blocks",
            Self::Envelopes => "envelopes",
            Self::Columns => "columns",
            Self::Votes => "votes",
        }
    }

    /// The room of the lane \[est\]: the largest block and the largest envelope, each with 2 MiB
    /// for others, the column room at its cap, and the largest attester slashing with 1 MiB for
    /// votes. [`start`] gives the column lane [`column_room`] of the blob limit of the link.
    const fn limits(self) -> Size {
        let (messages, bytes) = match self {
            Self::Blocks | Self::Envelopes => (64, 12 << 20),
            Self::Columns => (512, COLUMN_BYTES_CAP),
            Self::Votes => (8192, 3 << 20),
        };
        Size { messages, bytes }
    }
}

const _: () = assert!(MAX_PAYLOAD_SIZE < Lane::Blocks.limits().bytes);
const _: () = assert!(MAX_PAYLOAD_SIZE < Lane::Envelopes.limits().bytes);

/// Two slots of columns.
const COLUMN_SLOTS: usize = 2;

/// The most bytes of the column room. A larger room puts [`GOSSIP_BYTES`] past the memory table
/// of cl-p2p (`MemoryMax=1152M`, `rpc/by_root.rs`).
const COLUMN_BYTES_CAP: usize = 12_397_829;

/// The room of the column lane for `subnets` column subnets at `blobs` blobs a block.
///
/// The bytes are two slots of one sidecar of that blob count on each subnet, and never more than
/// [`COLUMN_BYTES_CAP`].
fn column_room<E: EthSpec>(subnets: usize, blobs: u64) -> Size {
    let sidecar = largest_column_sidecar::<E>(&NetworkCaps::from_blob_schedule(blobs, &[]));
    let bytes = COLUMN_SLOTS
        .saturating_mul(subnets)
        .saturating_mul(sidecar)
        .min(COLUMN_BYTES_CAP);
    Size {
        messages: Lane::Columns.limits().messages,
        bytes,
    }
}

/// The largest blob count of the fork schedule and of the blob schedule of `link`.
fn blob_limit(link: &Link) -> u64 {
    let hello = link.local();
    hello
        .fork_schedule
        .iter()
        .map(|entry| entry.max_blobs_per_block)
        .chain(
            hello
                .blob_schedule
                .iter()
                .map(|entry| entry.max_blobs_per_block),
        )
        .max()
        .unwrap_or(0)
}

/// The most bytes that the gossip messages hold \[est\], a row of the table at
/// [`MAX_COLUMN_BYTES`](crate::rpc::by_root::MAX_COLUMN_BYTES):
///
/// | what | MiB |
/// |---|---|
/// | the messages in the rooms of the lanes | 38.8 |
/// | their encoded frames | 38.8 |
/// | their wire form, which gossipsub keeps until the verdict | 45.3 |
/// | the wire form of the messages accepted in the last 6 heartbeats: the block and the envelope of a slot (12 of SSZ), and full rooms of columns and votes | 31.3 |
/// | the copies to 12 mesh peers of the messages accepted in a second: one of `MAX_PAYLOAD_SIZE`, half a room of columns and a room of votes. gossipsub drops a copy that waits longer | 264.8 |
pub const GOSSIP_BYTES: usize = {
    let (columns, votes) = (Lane::Columns.limits().bytes, Lane::Votes.limits().bytes);
    let rooms = Lane::Blocks.limits().bytes + Lane::Envelopes.limits().bytes + columns + votes;
    let kept = Lane::Blocks.limits().bytes + columns + votes;
    let second = MAX_PAYLOAD_SIZE + columns / 2 + votes;
    2 * rooms
        + max_compressed_len(rooms)
        + max_compressed_len(kept)
        + MESH_N_HIGH * max_compressed_len(second)
};

/// Some messages, and their SSZ bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Size {
    messages: usize,
    bytes: usize,
}

impl Size {
    fn plus(self, bytes: usize) -> Self {
        Self {
            messages: self.messages + 1,
            bytes: self.bytes + bytes,
        }
    }

    fn fits(self, limit: Self) -> bool {
        self.messages <= limit.messages && self.bytes <= limit.bytes
    }
}

/// The room of one lane.
#[derive(Debug)]
struct Room {
    limit: Size,
    held: Mutex<Occupied>,
}

/// What the messages of a room take. A peer without one has no entry.
#[derive(Debug, Default)]
struct Occupied {
    all: Size,
    peers: HashMap<PeerId, Size>,
}

impl Room {
    fn new(limit: Size) -> Arc<Self> {
        Arc::new(Self {
            limit,
            held: Mutex::default(),
        })
    }

    /// A place for a message of `bytes` from `peer`.
    fn take(self: &Arc<Self>, peer: PeerId, bytes: usize) -> Option<Arc<Place>> {
        let share = Size {
            messages: self.limit.messages / PEER_SHARE,
            bytes: self.limit.bytes / PEER_SHARE,
        };
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let all = held.all.plus(bytes);
        let before = held.peers.get(&peer).copied().unwrap_or_default();
        let own = before.plus(bytes);
        if !all.fits(self.limit) || (before.messages > 0 && !own.fits(share)) {
            return None;
        }
        held.all = all;
        held.peers.insert(peer, own);
        drop(held);
        Some(Arc::new(Place {
            room: Arc::clone(self),
            peer,
            bytes,
        }))
    }
}

/// The place of one message in its room. It is back on the drop.
#[derive(Debug)]
pub struct Place {
    room: Arc<Room>,
    peer: PeerId,
    bytes: usize,
}

impl Drop for Place {
    fn drop(&mut self) {
        let held = self.room.held.lock();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        held.all.messages -= 1;
        held.all.bytes -= self.bytes;
        if let Some(own) = held.peers.get_mut(&self.peer) {
            own.messages -= 1;
            own.bytes -= self.bytes;
            if own.messages == 0 {
                held.peers.remove(&self.peer);
            }
        }
    }
}

/// A message that waits for its verdict. Its drop sends the verdict, IGNORE unless
/// `Self::settle` had another one.
#[derive(Debug)]
pub struct Ticket {
    id: MessageId,
    topic: GossipTopic,
    source: PeerId,
    received: Instant,
    verdict: Verdict,
    verdicts: mpsc::UnboundedSender<Judged>,
    place: Arc<Place>,
}

impl Ticket {
    /// Whether the message came more than `age` ago.
    pub(super) fn is_older(&self, age: Duration) -> bool {
        self.received.elapsed() >= age
    }

    /// The topic that the message came on.
    pub(super) fn topic(&self) -> GossipTopic {
        self.topic
    }

    /// The peer that the message came from.
    pub(super) fn source(&self) -> PeerId {
        self.source
    }

    /// The place, for a caller that keeps it after the verdict.
    pub(super) fn place(&self) -> Arc<Place> {
        Arc::clone(&self.place)
    }

    /// Reports the verdict `verdict` of cl-chain. An unknown one is IGNORE.
    pub(super) fn settle(mut self, verdict: i32) {
        self.verdict = Verdict::try_from(verdict).unwrap_or_default();
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let judged = Judged {
            id: std::mem::replace(&mut self.id, MessageId(Vec::new())),
            source: self.source,
            acceptance: match self.verdict {
                Verdict::Accept => MessageAcceptance::Accept,
                Verdict::Reject => MessageAcceptance::Reject,
                _ => MessageAcceptance::Ignore,
            },
            _place: self.place(),
        };
        // Without its owner the swarm is gone, and gossipsub with it.
        let _ = self.verdicts.send(judged);
    }
}

/// The verdict of one message, for [`crate::gossip::IgnoreAll::report`].
#[derive(Debug)]
pub struct Judged {
    /// The message-id.
    pub id: MessageId,
    /// The peer it came from.
    pub source: PeerId,
    /// What gossipsub does with it.
    pub acceptance: MessageAcceptance,
    _place: Arc<Place>,
}

/// What [`start`] started.
pub struct Judging {
    /// For the gossipsub of the swarm.
    pub handler: Handler,
    /// Each message that the handler took, once.
    pub verdicts: mpsc::UnboundedReceiver<Judged>,
    /// The stream of each lane. They end with the stop, or with the handler.
    pub tasks: Vec<JoinHandle<()>>,
}

/// The sending side of a lane.
struct Sender {
    room: Arc<Room>,
    queue: mpsc::Sender<Handed>,
    metrics: HandOffMetrics,
}

/// Starts the lanes to the cl-chain behind `chain`. `slot` is the slot of the wall clock. The metrics
/// are those of [`HandOffMetrics::register_lanes`] on `registry`. Must be called within a tokio
/// runtime.
pub fn start<E: EthSpec>(
    chain: &Channel,
    link: &Link,
    slot: impl Fn() -> u64 + Send + 'static,
    limits: HandOffLimits,
    registry: &mut Registry,
    stop: &watch::Receiver<bool>,
) -> Judging {
    let (verdicts_tx, verdicts) = mpsc::unbounded_channel();
    let metrics = HandOffMetrics::register_lanes(registry);
    let mut tasks = Vec::new();
    let lanes = Lane::ALL.map(|lane| {
        let metrics = metrics[lane as usize].clone();
        let limit = match lane {
            Lane::Columns => column_room::<E>(NUMBER_OF_COLUMNS as usize, blob_limit(link)),
            _ => lane.limits(),
        };
        // Each message in the queue has a place in the room, so the queue is never full.
        let (queue, handed) = mpsc::channel(limit.messages);
        tasks.push(tokio::spawn(hand_off(
            chain.clone(),
            link.clone(),
            handed,
            metrics.clone(),
            limits,
            stop.clone(),
        )));
        Sender {
            room: Room::new(limit),
            queue,
            metrics,
        }
    });
    let link = link.clone();
    let handler = move |captured: Captured| {
        let Ok(topic) = GossipTopic::parse(&captured.topic) else {
            return Handled::Ignore;
        };
        let lane = &lanes[Lane::of(topic.kind) as usize];
        let Some(place) = lane.room.take(captured.source, captured.data.len()) else {
            lane.metrics.add(QUEUE_DROPPED, 1);
            return Handled::Ignore;
        };
        let ticket = Ticket {
            id: MessageId(captured.message_id.clone()),
            topic,
            source: captured.source,
            received: captured.recv_mono,
            verdict: Verdict::Ignore,
            verdicts: verdicts_tx.clone(),
            place,
        };
        let slot = peek_slot::<E>(topic.kind, &captured.data)
            .unwrap_or_else(|| slot_of_digest(&link, topic.fork_digest, slot()));
        // A lane that ended drops the ticket, which reports IGNORE.
        let _ = lane.queue.try_send(Handed {
            message: gossip_message(&topic, captured, slot),
            ticket,
        });
        Handled::Later
    };
    Judging {
        handler: Box::new(handler),
        verdicts,
        tasks,
    }
}

/// The `Validate` message of `captured`, a message of `topic` whose object is of `slot`. Its `seq`
/// is set when it is sent.
pub(super) fn gossip_message(
    topic: &GossipTopic,
    captured: Captured,
    slot: u64,
) -> pb::GossipMessage {
    let (wire, payload_type, subnet_id) = wire_kind(topic.kind);
    pb::GossipMessage {
        message_id: captured.message_id,
        topic: wire as i32,
        // Both subnet counts are at most 128.
        subnet_id: u32::try_from(subnet_id).unwrap_or(u32::MAX),
        propagation_source: Some(WirePeerId {
            id: captured.source.to_string(),
        }),
        payload: Some(Envelope {
            fork_digest: topic.fork_digest.to_vec(),
            slot,
            ssz: captured.data,
            payload_type: payload_type as i32,
            ..Default::default()
        }),
        received_unix_ms: unix_ms(captured.recv_wall),
    }
}

/// The topic, the payload type and the subnet of the messages of `kind`.
fn wire_kind(kind: GossipKind) -> (pb::Topic, PayloadType, u64) {
    use pb::Topic;
    match kind {
        GossipKind::BeaconBlock => (Topic::BeaconBlock, PayloadType::SignedBeaconBlock, 0),
        GossipKind::BeaconAggregateAndProof => (
            Topic::BeaconAggregateAndProof,
            PayloadType::SignedAggregateAndProof,
            0,
        ),
        GossipKind::BeaconAttestation { subnet_id } => (
            Topic::BeaconAttestation,
            PayloadType::SingleAttestation,
            subnet_id,
        ),
        GossipKind::DataColumnSidecar { subnet_id } => (
            Topic::DataColumnSidecar,
            PayloadType::DataColumnSidecar,
            subnet_id,
        ),
        GossipKind::ExecutionPayloadBid => (
            Topic::ExecutionPayloadBid,
            PayloadType::SignedExecutionPayloadBid,
            0,
        ),
        GossipKind::ExecutionPayload => (
            Topic::ExecutionPayload,
            PayloadType::SignedExecutionPayloadEnvelope,
            0,
        ),
        GossipKind::PayloadAttestationMessage => (
            Topic::PayloadAttestationMessage,
            PayloadType::PayloadAttestationMessage,
            0,
        ),
        GossipKind::VoluntaryExit => (Topic::VoluntaryExit, PayloadType::SignedVoluntaryExit, 0),
        GossipKind::ProposerSlashing => (Topic::ProposerSlashing, PayloadType::ProposerSlashing, 0),
        GossipKind::AttesterSlashing => (Topic::AttesterSlashing, PayloadType::AttesterSlashing, 0),
    }
}

/// The slot of the object `ssz` of `kind`, read without decoding. `None` for an object without one
/// slot (an operation, a bid), and for bytes that are too short.
fn peek_slot<E: EthSpec>(kind: GossipKind, ssz: &[u8]) -> Option<u64> {
    let slot = match kind {
        GossipKind::BeaconBlock => forked::SignedBeaconBlock::<E>::peek_slot(ssz),
        GossipKind::BeaconAggregateAndProof => forked::SignedAggregateAndProof::<E>::peek_slot(ssz),
        GossipKind::BeaconAttestation { .. } => {
            consensus_types::common::SingleAttestation::peek_slot(ssz)
        }
        GossipKind::DataColumnSidecar { .. } => forked::DataColumnSidecar::<E>::peek_slot(ssz),
        GossipKind::ExecutionPayload => SignedExecutionPayloadEnvelope::<E>::peek_slot(ssz),
        GossipKind::PayloadAttestationMessage => PayloadAttestationMessage::peek_slot(ssz),
        GossipKind::ExecutionPayloadBid
        | GossipKind::VoluntaryExit
        | GossipKind::ProposerSlashing
        | GossipKind::AttesterSlashing => return None,
    };
    slot.ok()
}

/// The slot for an object that has none: `now`, or near a change of the fork digest the nearest
/// epoch whose digest is `digest`, the one of the topic. cl-chain decodes by the fork of this slot,
/// and drops an envelope whose digest is not that of its slot.
fn slot_of_digest(link: &Link, digest: [u8; 4], now: u64) -> u64 {
    let epoch = link.slots_per_epoch();
    let near = (1..=NEAR_EPOCHS).flat_map(|n| {
        let away = n * epoch;
        [now.saturating_sub(away), now.saturating_add(away)]
    });
    std::iter::once(now)
        .chain(near)
        .find(|slot| link.fork_digest_at_slot(*slot) == Some(digest))
        .unwrap_or(now)
}

#[cfg(test)]
pub(super) mod tests;

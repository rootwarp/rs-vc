//! `ImportService/BootstrapStream`: cl-sync hands over the weak-subjectivity anchor. A state has up
//! to 1 GiB, so it comes in chunks, and this module puts it together. One stream goes like this:
//!
//! 1. **The hellos**, as on an `ImportBatch` stream ([`crate::import::service`]).
//! 2. **The start**: the block, its payload envelope if there is one, and the length of the state.
//!    A length over [`MAX_STATE_BYTES`] fails the stream before anything is allocated for it.
//! 3. **The chunks**, in order. Each one starts where the one before it ended, and none goes past the
//!    length of the start. cl-sync closes its side after the last byte.
//! 4. **The install** ([`InstallAnchor`]) on a blocking thread, so it blocks no thread of the async
//!    runtime.
//! 5. **The answer**, with the fence of the start.
//!
//! cl-chain trusts none of the bytes. This module checks the wire rules only, and no SSZ: the install
//! ([`crate::import::install`]) decodes the parts and computes each root again.
//!
//! # What an error is
//!
//! | Case | What cl-sync gets |
//! |---|---|
//! | A broken wire rule: a length, an order, a missing part | the stream fails, `ERROR_CODE_CONTRACT_VIOLATION` |
//! | An envelope that the contract layer drops, or one of another type | an answer with an error |
//! | An install that fails | an answer with an error |
//! | No message for [`IDLE_TIMEOUT`], or all of them take more than [`TRANSFER_TIMEOUT`] | the stream fails, `ERROR_CODE_DEADLINE_EXCEEDED` |
//!
//! After an error answer the rest of the stream is still read and checked, and then dropped. So the
//! answer is not lost while cl-sync sends.
//!
//! # One at a time
//!
//! A second stream fails with `RESOURCE_EXHAUSTED` while one is open or its install runs. So the
//! memory is bounded by one state. If cl-sync leaves during the chunks, they are dropped and the place
//! is free. An install that started runs to its end, also if cl-sync leaves: it keeps the place, and
//! cl-sync can ask again after it.

use crate::gossip::server::{stopped, stopping};
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::primitives::Root;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ipc::envelope::EnvelopeError;
use ipc::error::wire_error;
use ipc::fence::{check_request, FencedRequest, FencedResult};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::{stream_hello, Generation};
use ipc::link::{Accepted, Guarded};
use ipc::stub::StubStream;
use ipc::{ContractError, Link};
use pb::bootstrap_stream_request_body::Part;
use pb::bootstrap_stream_response_body::Result as Answer;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, timeout_at, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

/// The longest SSZ of an anchor state: 1 GiB, as `import.proto` says.
pub const MAX_STATE_BYTES: u64 = 1 << 30;

/// The time for the chunks of one anchor \[est\], from the open of the stream: 9 MB/s for the largest
/// state, over a Unix socket. The install has no part in it.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

/// The time for each message of the client \[est\]. A client that stalls holds the place, and the
/// memory for its state, no longer than this.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Why an anchor is not installed.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// The contract layer dropped an envelope: its fork digest is wrong, or its type is unknown.
    #[error("{what}: {why}")]
    Dropped {
        /// The part of the anchor.
        what: &'static str,
        /// Why.
        why: EnvelopeError,
    },
    /// An envelope is of another type than its place asks for.
    #[error("{what}: payload_type {got}")]
    WrongType {
        /// The part of the anchor.
        what: &'static str,
        /// The type of its envelope.
        got: i32,
    },
    /// The network has another fork than Gloas at the slot of the block, or none.
    #[error("slot {slot} is in {fork}, and cl-chain starts from a Gloas anchor only")]
    Fork {
        /// The slot of the block.
        slot: u64,
        /// The fork of the network there.
        fork: String,
    },
    /// Bytes that do not decode.
    #[error("{what}: the SSZ does not decode: {why}")]
    Ssz {
        /// The part of the anchor.
        what: &'static str,
        /// Why.
        why: String,
    },
    /// The slot of an envelope, whose fork digest was checked, is not the one of its SSZ.
    #[error("{what}: slot {ssz}, and its envelope says {envelope}")]
    OtherSlot {
        /// The part of the anchor.
        what: &'static str,
        /// The slot in the SSZ.
        ssz: u64,
        /// The slot of the envelope.
        envelope: u64,
    },
    /// The state is from another network.
    #[error("the state has {field} {got}, which is another network")]
    OtherNetwork {
        /// The field of the state.
        field: &'static str,
        /// Its value.
        got: String,
    },
    /// The state was advanced through empty slots, so its root is not `block.state_root`. One state
    /// and one block do not prove such a state.
    #[error(
        "the state is at slot {state} and its block at slot {block}: it must be the post-state of \
         the block, not one that was advanced through empty slots"
    )]
    AdvancedState {
        /// The slot of the state.
        state: u64,
        /// The slot of the block.
        block: u64,
    },
    /// The state is older than its block. The finalized epoch of fork choice comes from the state, and
    /// the checkpoint on disk from the block.
    #[error("the state is at slot {state}, before its block at slot {block}")]
    EarlierState {
        /// The slot of the state.
        state: u64,
        /// The slot of the block.
        block: u64,
    },
    /// The state does not hash to the `state_root` of the block.
    #[error("the state has the root {computed}, and block.state_root is {block}")]
    RootMismatch {
        /// `block.state_root`.
        block: Root,
        /// The root that cl-chain computed.
        computed: Root,
    },
    /// The state, advanced to its checkpoint, names another block there than the anchor.
    #[error(
        "the checkpoint block of epoch {epoch} is {got} by the state, and the anchor is {anchor}"
    )]
    OtherCheckpoint {
        /// The epoch of the checkpoint.
        epoch: u64,
        /// `get_block_root` of the advanced state.
        got: Root,
        /// The root of the block.
        anchor: Root,
    },
    /// The payload envelope is of another block.
    #[error("the payload envelope is of block {got}, and the anchor is {anchor}")]
    OtherPayload {
        /// `beacon_block_root` of the envelope.
        got: Root,
        /// The root of the block.
        anchor: Root,
    },
    /// The payload envelope is at another slot than the block.
    #[error("the payload envelope is at slot {got}, and its block at slot {block}")]
    OtherPayloadSlot {
        /// The slot of the payload envelope.
        got: u64,
        /// The slot of the block.
        block: u64,
    },
    /// The chain has another anchor already.
    #[error("the chain has the anchor {installed} already, and not {got}")]
    OtherAnchor {
        /// The anchor of the chain.
        installed: Root,
        /// The anchor of this bootstrap.
        got: Root,
    },
    /// The chain has no anchor, and MDBX has a later finalized block. No install leaves that, so the
    /// datadir is of another use of cl-chain, or it lost its file set.
    #[error(
        "the anchor is at slot {slot}, and the store has finalized slot {stored}: remove the datadir \
         to start from an older anchor"
    )]
    OlderThanStore {
        /// The slot of the anchor.
        slot: u64,
        /// The finalized slot of the stamp.
        stored: u64,
    },
    /// cl-chain could not install it, which says nothing about the anchor.
    #[error("{0}")]
    Unavailable(String),
}

impl BootstrapError {
    /// The code of the answer (see `BootstrapStreamResponseBody.error`).
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Dropped { why, .. } => why.code().unwrap_or(ErrorCode::ResourceUnavailable),
            Self::Unavailable(_) => ErrorCode::ResourceUnavailable,
            Self::Ssz { .. } => ErrorCode::SszDecode,
            Self::WrongType { .. }
            | Self::Fork { .. }
            | Self::OtherSlot { .. }
            | Self::OtherNetwork { .. }
            | Self::AdvancedState { .. }
            | Self::EarlierState { .. }
            | Self::RootMismatch { .. }
            | Self::OtherCheckpoint { .. }
            | Self::OtherPayload { .. }
            | Self::OtherPayloadSlot { .. }
            | Self::OtherAnchor { .. }
            | Self::OlderThanStore { .. } => ErrorCode::Invalid,
        }
    }
}

/// Installs an anchor.
pub trait InstallAnchor: Send + Sync {
    /// Installs the whole anchor, or nothing. It runs on a blocking thread, one call at a time. The
    /// `ssz` of `state` is the whole state. Each envelope has the type of its field and the fork
    /// digest of its slot; nothing else of it is checked.
    fn install(&self, anchor: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError>;

    /// Whether the chain has an anchor, or can have one: an install runs, or one wrote its anchor and
    /// failed after that. cl-sync fetches no other one then.
    fn may_have_anchor(&self) -> bool;
}

/// What serves the `BootstrapStream` calls.
#[derive(Clone)]
pub(super) struct BootstrapServer {
    link: Link,
    install: Arc<dyn InstallAnchor>,
    /// The place of the one bootstrap.
    place: Arc<Semaphore>,
}

/// Why the chunks did not become an anchor.
enum Stop {
    /// The stream fails.
    Fail(Status),
    /// The anchor gets an error answer.
    Refuse(BootstrapError),
}

impl From<Status> for Stop {
    fn from(status: Status) -> Self {
        Self::Fail(status)
    }
}

impl From<BootstrapError> for Stop {
    fn from(error: BootstrapError) -> Self {
        Self::Refuse(error)
    }
}

type Requests = Guarded<Streaming<pb::BootstrapStreamRequest>>;
type Responses = mpsc::Sender<Result<pb::BootstrapStreamResponse, Status>>;

impl BootstrapServer {
    pub(super) fn new(link: Link, install: Arc<dyn InstallAnchor>) -> Self {
        Self {
            link,
            install,
            place: Arc::new(Semaphore::new(1)),
        }
    }

    /// [`InstallAnchor::may_have_anchor`], or an anchor is on its way: a stream has the place until its
    /// install is done.
    pub(super) fn may_have_anchor(&self) -> bool {
        self.place.available_permits() == 0 || self.install.may_have_anchor()
    }

    /// Serves one stream on its own task, until its end, `stop`, or the client leaves.
    pub(super) fn serve(
        &self,
        requests: Streaming<pb::BootstrapStreamRequest>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<StubStream<pb::BootstrapStreamResponse>, Status> {
        let place = Arc::clone(&self.place)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("a bootstrap runs already"))?;
        let server = self.clone();
        let (tx, rx) = mpsc::channel(1);
        ipc::spawn_in_span(async move {
            let served = tokio::select! {
                served = server.run(requests, &tx, place) => served,
                () = stopped(&mut stop) => Err(stopping()),
                () = tx.closed() => return,
            };
            if let Err(status) = served {
                let _ = tx.send(Err(status)).await;
            }
        });
        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    /// The frames of one stream (see the module docs). `Err` is the status that the stream ends with.
    async fn run(
        &self,
        requests: Streaming<pb::BootstrapStreamRequest>,
        tx: &Responses,
        place: OwnedSemaphorePermit,
    ) -> Result<(), Status> {
        let deadline = Instant::now() + TRANSFER_TIMEOUT;
        let opened = self.link.open(Inbound::new(requests)).await;
        let mut requests = opened.map_err(|e| e.to_status())?;
        let (generation, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let _ = tx.send(Ok(pb::BootstrapStreamResponse::hello(ours))).await;

        let late = |_| late("the anchor", TRANSFER_TIMEOUT);
        let Some(first) = next(&mut requests).await? else {
            return Ok(());
        };
        let Some(Part::Start(start)) = first.body.part else {
            return Err(self.violation("the first body is not the start"));
        };
        self.check_start(&start, generation)?;
        let mut answer = pb::BootstrapStreamResponseBody {
            request_id: start.request_id,
            ..Default::default()
        };
        answer.stamp(&start.result_fences());

        let anchor = timeout_at(deadline, self.receive(start, first.dropped, &mut requests));
        let (installed, rest) = match anchor.await.map_err(late)? {
            Ok(anchor) => (self.install(anchor, place).await, false),
            Err(Stop::Refuse(error)) => (Err(error), true),
            Err(Stop::Fail(status)) => return Err(status),
        };
        answer.result = Some(match installed {
            Ok(status) => Answer::Status(status),
            Err(error) => {
                tracing::warn!(%error, "the anchor is not installed");
                Answer::Error(wire_error(error.code(), error.to_string()))
            }
        });
        let _ = tx.send(Ok(pb::BootstrapStreamResponse::body(answer))).await;
        if rest {
            let drain = async {
                while next(&mut requests).await?.is_some() {}
                Ok(())
            };
            return timeout_at(deadline, drain).await.map_err(late)?;
        }
        Ok(())
    }

    /// The rules of the start that need no byte of the state.
    fn check_start(
        &self,
        start: &pb::BootstrapStart,
        generation: Generation,
    ) -> Result<(), Status> {
        if start.request_id != 1 {
            return Err(self.violation(format!("request_id {}, want 1", start.request_id)));
        }
        check_request(start, generation).map_err(|e| self.link.fail(&e))?;
        if !(1..=MAX_STATE_BYTES).contains(&start.state_bytes) {
            let bytes = start.state_bytes;
            let why = format!("a state of {bytes} bytes, want 1 to {MAX_STATE_BYTES}");
            return Err(self.violation(why));
        }
        Ok(())
    }

    /// The whole anchor of `start` and the chunks that follow it.
    async fn receive(
        &self,
        start: pb::BootstrapStart,
        dropped: Vec<(usize, EnvelopeError)>,
        requests: &mut Requests,
    ) -> Result<pb::BootstrapRequest, Stop> {
        // The contract layer counts the block first.
        if let Some((at, why)) = dropped.into_iter().next() {
            let what = ["block", "payload envelope"][at.min(1)];
            return Err(BootstrapError::Dropped { what, why }.into());
        }
        for (what, envelope, want) in [
            ("block", &start.block, PayloadType::SignedBeaconBlock),
            (
                "payload envelope",
                &start.payload_envelope,
                PayloadType::SignedExecutionPayloadEnvelope,
            ),
        ] {
            if let Some(envelope) = envelope {
                check_type(what, envelope, want)?;
            }
        }
        let state = self.receive_state(start.state_bytes, requests).await?;
        Ok(pb::BootstrapRequest {
            state: Some(state),
            block: start.block,
            payload_envelope: start.payload_envelope,
        })
    }

    /// The envelope of the whole state of `total` bytes: the one of its first chunk, with the bytes of
    /// each chunk.
    async fn receive_state(&self, total: u64, requests: &mut Requests) -> Result<Envelope, Stop> {
        let no_room = |e: &dyn std::fmt::Display| {
            BootstrapError::Unavailable(format!("no memory for a state of {total} bytes: {e}"))
        };
        let total = usize::try_from(total).map_err(|e| no_room(&e))?;
        let mut whole: Option<Envelope> = None;
        let mut ssz = Vec::new();
        ssz.try_reserve_exact(total).map_err(|e| no_room(&e))?;
        while let Some(accepted) = next(requests).await? {
            let Some(Part::StateChunk(pb::BootstrapStateChunk {
                state: Some(mut chunk),
                offset,
            })) = accepted.body.part
            else {
                return Err(self.violation("a second start").into());
            };
            let (at, len) = (ssz.len(), chunk.ssz.len());
            if offset != at as u64 {
                let why = format!("a chunk at offset {offset}, want {at}");
                return Err(self.violation(why).into());
            }
            if !(1..=MAX_PAYLOAD_SIZE).contains(&len) {
                let why = format!("a chunk of {len} bytes, want 1 to {MAX_PAYLOAD_SIZE}");
                return Err(self.violation(why).into());
            }
            if len > total - at {
                let why = format!("{} bytes of state, {total} announced", at + len);
                return Err(self.violation(why).into());
            }
            if let Some((_, why)) = accepted.dropped.into_iter().next() {
                let what = "state";
                return Err(BootstrapError::Dropped { what, why }.into());
            }
            check_type("state", &chunk, PayloadType::BeaconState)?;
            ssz.append(&mut chunk.ssz);
            let slot = whole.get_or_insert_with(|| chunk.clone()).slot;
            if chunk.slot != slot {
                let why = format!("a chunk of slot {} in a state of slot {slot}", chunk.slot);
                return Err(self.violation(why).into());
            }
        }
        match whole {
            Some(whole) if ssz.len() == total => Ok(Envelope { ssz, ..whole }),
            _ => {
                let why = format!("the state ended after {} of {total} bytes", ssz.len());
                Err(self.violation(why).into())
            }
        }
    }

    /// Runs the install on a blocking thread, which holds `place` until it is done.
    async fn install(
        &self,
        anchor: pb::BootstrapRequest,
        place: OwnedSemaphorePermit,
    ) -> Result<pb::SyncStatus, BootstrapError> {
        let (install, span) = (Arc::clone(&self.install), tracing::Span::current());
        let run = move || {
            let _place = place;
            span.in_scope(|| install.install(anchor))
        };
        tokio::task::spawn_blocking(run)
            .await
            .unwrap_or_else(|e| Err(BootstrapError::Unavailable(format!("the install: {e}"))))
    }

    /// The status of a broken wire rule, counted.
    fn violation(&self, why: impl std::fmt::Display) -> Status {
        self.link
            .fail(&ContractError::violation(format!("bootstrap: {why}")))
    }
}

/// The next body of the client, within [`IDLE_TIMEOUT`].
async fn next(
    requests: &mut Requests,
) -> Result<Option<Accepted<pb::BootstrapStreamRequestBody>>, Status> {
    timeout(IDLE_TIMEOUT, requests.body())
        .await
        .map_err(|_| late("the next message", IDLE_TIMEOUT))?
        .map_err(|e| e.to_status())
}

fn late(what: &str, limit: Duration) -> Status {
    tracing::warn!(?limit, "bootstrap: {what} did not come in time");
    let why = format!("{what} did not come within {limit:?}");
    ContractError::new(ErrorCode::DeadlineExceeded, why).to_status()
}

fn check_type(
    what: &'static str,
    envelope: &Envelope,
    want: PayloadType,
) -> Result<(), BootstrapError> {
    let got = envelope.payload_type;
    if got == want as i32 {
        return Ok(());
    }
    Err(BootstrapError::WrongType { what, got })
}

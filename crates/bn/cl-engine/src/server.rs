//! `ethswarm.engine.v1` server: the trust boundary between cl-chain and the engine queue.
//!
//! [`EngineServer`] forwards JSON params unchanged (ADR-007: consensus types are never decoded;
//! SSZ payloads are refused rather than interpreted). [`serve`] puts it on a Unix socket:
//!
//! - On every accept, before a byte is read, the peer's `SO_PEERCRED` UID is read and checked
//!   against the callers of the method ACL from config. An unreadable credential or a UID that
//!   is not listed closes the connection.
//! - The method ACL ([`ipc::acl::AclLayer`]) runs ahead of the service: exact paths, deny by
//!   default, before the request body is decoded. Each handler checks the UID again.
//! - A gRPC message longer than [`Limits::max_request_bytes`] is refused from its length prefix,
//!   before the buffer is allocated. Each request (body read included) has its method's
//!   deadline ([`Limits::request_timeout`], and a longer one of its own for forkchoiceUpdated,
//!   [`Limits::forkchoice_updated_timeout`]), a connection that sends nothing for
//!   [`Limits::idle_timeout`] is closed, one whose first request has not arrived
//!   [`Limits::first_request_timeout`] after the accept is closed however steadily it sends, and
//!   connections and in-flight requests per connection are capped.
//! - Requests the EL could not take as specified are refused before the queue (and their `seq`
//!   released): lengths of `DATA` fields, at most 128 versioned hashes per getBlobs, and a
//!   caller's `timeout_ms` only ever raises the spec wait (up to the method's request deadline).
//! - A newPayload or forkchoiceUpdated may come with a caller's `grpc-timeout`. It is then sent
//!   to the EL only while its whole EL wait can end inside that timeout. Otherwise it is
//!   answered `TIMEOUT` unsent. The timeout counts only up to the method's request deadline.
//!   newPayload has no gate: one queued before cl-chain's forkchoiceUpdated sender halts still
//!   goes to the EL.
//! - `ForkchoiceUpdatedGated` is forkchoiceUpdated on a stream: the same checks, queue job and
//!   deadlines. Right before the send, the worker asks the caller on the stream ([`Gate`]). The
//!   call goes to the EL only on the caller's "go". The unary `ForkchoiceUpdated` is not gated.
//!   cl-chain's forkchoiceUpdated sender calls only the gated method. So the method ACL must
//!   allow `/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated` for cl-chain. Without it,
//!   each of its calls is refused with `PERMISSION_DENIED`: forkchoiceUpdated fails closed.
//! - `OpenSession` opens a session with a fresh random id and retires the one before it
//!   ([`Queue::open_session`]). Each ordered call names its session, in which its `seq` counts. A
//!   call that names none is a contract violation. One whose session is not the open one is
//!   answered `STALE_SESSION`, unsent. The method ACL must allow
//!   `/ethswarm.engine.v1.EngineService/OpenSession` for cl-chain too.
//! - Errors and logs carry codes, UIDs and fixed text: never the secret or a payload.
//!
//! The socket itself comes from [`ipc::uds::bind`] (owned directory, stale socket removed only
//! after `lstat` shows our own socket).
use crate::client::{
    CallError, FORKCHOICE_UPDATED_TIMEOUT, GET_BLOBS_TIMEOUT, GET_PAYLOAD_TIMEOUT,
    NEW_PAYLOAD_TIMEOUT, NEW_PAYLOAD_V5_TIMEOUT,
};
use crate::queue::{self, Gate, GateAsk, GatePrompt, Queue, GATE_REPLY_TIMEOUT};
use engine_api::methods::{
    FORKCHOICE_UPDATED_V3, FORKCHOICE_UPDATED_V4, GET_BLOBS_V2, GET_BLOBS_V3, GET_BLOBS_V4,
    GET_PAYLOAD_V5, GET_PAYLOAD_V6, NEW_PAYLOAD_V4, NEW_PAYLOAD_V5,
};
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::engine as pb;
use ipc::acl::{AclLayer, MethodAcl};
use ipc::error::{to_status, wire_error};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::{stream_hello, Generation};
use ipc::linger::{Linger, Lingering};
use ipc::link::{Accepted, Guarded};
use ipc::{ContractError, Link};
use pb::engine_service_server::{EngineService, EngineServiceServer};
use pb::forkchoice_updated_gated_request_body::Step as GatedStep;
use pb::forkchoice_updated_gated_response_body::Step as GatedReply;
use prost::Message as _;
use serde_json::Value;
use std::collections::BTreeSet;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use svc_runtime::telemetry::{RuntimeMetrics, TraceLayer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::{Connected, UdsConnectInfo};
use tonic::{Code, Request, Response, Status, Streaming};

/// The Engine API adapter. JSON params go to the EL as JSON-RPC params; the result is copied
/// back into the proto messages without being read as a consensus object.
#[derive(Clone)]
pub struct EngineServer {
    link: Link,
    acl: Arc<MethodAcl>,
    callers: Arc<BTreeSet<u32>>,
    queue: Queue,
    /// Ceiling of a caller's raised wait: the gRPC request deadline ([`Limits::request_timeout`]).
    max_wait: Duration,
    /// [`EngineServer::max_wait`] for forkchoiceUpdated: its own request deadline
    /// ([`Limits::forkchoice_updated_timeout`]).
    forkchoice_max_wait: Duration,
}

impl EngineServer {
    /// `acl` is the method ACL from config (`ipc::acl`, which lets only cl-chain call
    /// cl-engine). Its callers are the only UIDs served.
    #[must_use]
    pub fn new(link: Link, acl: Arc<MethodAcl>, queue: Queue) -> Self {
        Self {
            link,
            callers: Arc::new(acl.callers()),
            acl,
            queue,
            max_wait: Limits::default().request_timeout,
            forkchoice_max_wait: Limits::default().forkchoice_updated_timeout,
        }
    }

    /// The ordered queue.
    #[must_use]
    pub fn queue(&self) -> &Queue {
        &self.queue
    }

    /// Every `ethswarm.engine.v1` service, with the message size caps of `limits`, and its
    /// request deadlines as the ceilings of a caller's raised wait.
    #[must_use]
    pub fn routes(mut self, limits: &Limits) -> tonic::service::Routes {
        self.max_wait = limits.request_timeout;
        self.forkchoice_max_wait = limits.forkchoice_updated_timeout;
        tonic::service::Routes::new(
            EngineServiceServer::new(self)
                .max_decoding_message_size(limits.max_request_bytes)
                .max_encoding_message_size(limits.max_response_bytes),
        )
    }

    fn admit<T>(&self, request: &Request<T>) -> Result<(), Status> {
        self.link.check_unary(&[]).map_err(|err| err.to_status())?;
        authorize(&self.callers, peer_uid(request))
    }

    /// The queue for a call of the caller's `session`. 0 names no session: a contract violation.
    fn queue_of(&self, session: u64) -> Result<Queue, Status> {
        let Some(session) = Generation::new(session) else {
            let err = ContractError::violation("an ordered call names no session");
            return Err(self.link.fail(&err));
        };
        Ok(self.queue.in_session(session))
    }

    /// The queue job of a forkchoiceUpdated, or the refusal of a request the EL could not take.
    /// `None` is IGNORE: an unknown non-zero version or encoding. The `seq` is released.
    async fn forkchoice_job(
        &self,
        req: &pb::ForkchoiceUpdatedRequest,
    ) -> Result<Option<FcuJob>, Status> {
        let queue = self.queue_of(req.session)?;
        let version = req
            .payload_attributes
            .as_ref()
            .map(|attrs| attrs.version)
            .unwrap_or(pb::EngineMethodVersion::GloasAmsterdam as i32);
        let prepared = (|| {
            let Some(method) = forkchoice_method(version)? else {
                return Ok(None);
            };
            if let Some(attrs) = &req.payload_attributes {
                if !require_json(attrs.encoding)? {
                    return Ok(None);
                }
            }
            let params = forkchoice_params(method, req)
                .map_err(|_| contract("forkchoice params are malformed"))?;
            Ok(Some((method, params)))
        })();
        let (method, params) = match prepared {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                let _ = queue.release(req.seq).await;
                return Ok(None);
            }
            Err(status) => return Err(refuse(&queue, req.seq, status).await),
        };
        let timeout = timeout_of(
            req.timeout_ms,
            spec_timeout(method),
            self.forkchoice_max_wait,
        );
        Ok(Some(FcuJob {
            queue,
            seq: req.seq,
            method,
            params,
            timeout,
        }))
    }

    /// Runs `job` in the queue, gated by `gate` if given, and gives its answer. A caller with a
    /// `grpc-timeout` gets a send-by ([`caller_send_by`]).
    async fn forkchoice_answer(
        &self,
        job: FcuJob,
        caller: Option<CallerDeadline>,
        gate: Option<Gate>,
    ) -> pb::ForkchoiceUpdatedResponse {
        let FcuJob {
            queue,
            seq,
            method,
            params,
            timeout,
        } = job;
        let send_by = caller.map(|CallerDeadline(at)| caller_send_by(at, timeout));
        let answer = match gate {
            None => queue.call_by(seq, method, params, timeout, send_by).await,
            Some(gate) => {
                queue
                    .call_gated(seq, method, params, timeout, send_by, gate)
                    .await
            }
        };
        match answer {
            Ok(result) => {
                // `payloadId` is `DATA|null`, 8 bytes (paris.md): anything else is malformed.
                let decoded = result
                    .get("payloadStatus")
                    .and_then(payload_status)
                    .zip(data_or_null(result.get("payloadId"), PAYLOAD_ID_BYTES));
                let (status, payload_id) = decoded.unzip();
                pb::ForkchoiceUpdatedResponse {
                    seq,
                    error: status
                        .is_none()
                        .then(|| failure_error(CallError::BadResponse)),
                    status,
                    payload_id: payload_id.unwrap_or_default(),
                }
            }
            Err(err) => pb::ForkchoiceUpdatedResponse {
                seq,
                status: None,
                payload_id: Vec::new(),
                error: Some(failure_error(err)),
            },
        }
    }
}

/// An admitted request was refused before `queue`: give its `seq` back so later calls do not
/// wait out their deadline behind it. Only admitted callers can release a `seq`.
async fn refuse(queue: &Queue, seq: u64, status: Status) -> Status {
    let _ = queue.release(seq).await;
    status
}

/// A forkchoiceUpdated ready for the queue.
struct FcuJob {
    /// The queue, for the caller's session.
    queue: Queue,
    seq: u64,
    method: &'static str,
    params: Value,
    timeout: Duration,
}

/// The inbound side of a `ForkchoiceUpdatedGated` stream, after the caller's hello.
type GatedInbound = Guarded<Streaming<pb::ForkchoiceUpdatedGatedRequest>>;

/// The frames cl-engine sends on a `ForkchoiceUpdatedGated` stream.
type GatedFrames = mpsc::Sender<Result<pb::ForkchoiceUpdatedGatedResponse, Status>>;

/// A body of a `ForkchoiceUpdatedGated` response.
fn gated_body(step: GatedReply) -> Result<pb::ForkchoiceUpdatedGatedResponse, Status> {
    Ok(pb::ForkchoiceUpdatedGatedResponse::body(
        pb::ForkchoiceUpdatedGatedResponseBody { step: Some(step) },
    ))
}

/// Runs a gated forkchoiceUpdated: the worker's prompt goes to the caller, and its word back.
/// Gives the answer, or `None` once the caller has gone. Dropping `answer` then abandons the job
/// if it was not sent.
async fn relay_gate(
    answer: impl Future<Output = pb::ForkchoiceUpdatedResponse>,
    prompt: GatePrompt,
    inbound: &mut GatedInbound,
    frames: &GatedFrames,
    link: &Link,
) -> Option<pb::ForkchoiceUpdatedResponse> {
    tokio::pin!(answer);
    let prompted = tokio::select! {
        answer = &mut answer => return Some(answer),
        () = frames.closed() => return None,
        prompted = prompt.prompted() => prompted,
    };
    if let Some(mut ask) = prompted {
        let ready = gated_body(GatedReply::Ready(pb::GatedSendReady {}));
        let go =
            frames.send(ready).await.is_ok() && read_word(&mut ask, inbound.body(), link).await;
        ask.answer(go);
    }
    tokio::select! {
        answer = &mut answer => Some(answer),
        () = frames.closed() => None,
    }
}

/// The caller's word on a gated stream, as [`Guarded::body`] reads it.
type GatedWord = Result<Option<Accepted<pb::ForkchoiceUpdatedGatedRequestBody>>, ContractError>;

/// Reads the caller's word on `ask`'s prompt until the worker gives up on it. True only on
/// "go". Once the worker has given up, it is "stop", whether or not a word comes.
async fn read_word(ask: &mut GateAsk, word: impl Future<Output = GatedWord>, link: &Link) -> bool {
    tokio::select! {
        word = word => is_go(word, link),
        () = ask.given_up() => false,
    }
}

/// Whether the caller's word on a gated stream is "go". Anything else is "stop": a closed
/// stream, a broken one, or a body that is neither (a contract violation, recorded).
fn is_go(word: GatedWord, link: &Link) -> bool {
    match word.ok().flatten().and_then(|word| word.body.step) {
        Some(GatedStep::Go(_)) => true,
        Some(GatedStep::Stop(_)) | None => false,
        Some(GatedStep::Request(_)) => {
            link.record(&ContractError::violation(
                "a gated forkchoiceUpdated sent a second request",
            ));
            false
        }
    }
}

#[tonic::async_trait]
impl EngineService for EngineServer {
    async fn open_session(
        &self,
        request: Request<pb::OpenSessionRequest>,
    ) -> Result<Response<pb::OpenSessionResponse>, Status> {
        self.admit(&request)?;
        let session = Generation::random().map_err(|err| self.link.fail(&err))?;
        self.queue.open_session(session);
        tracing::info!("cl-chain opened an engine session");
        Ok(Response::new(pb::OpenSessionResponse {
            session: session.get(),
        }))
    }

    /// A caller with a `grpc-timeout` gets a send-by (`caller_send_by`). Past it, the call is
    /// answered `TIMEOUT` unsent, never `SYNCING` or `ACCEPTED`. newPayload has no gate. So one
    /// queued before cl-chain's forkchoiceUpdated sender halts still reaches the EL. That call
    /// is wasted, not a state change: cl-chain's core refuses every verdict once halted.
    async fn new_payload(
        &self,
        request: Request<pb::NewPayloadRequest>,
    ) -> Result<Response<pb::NewPayloadResponse>, Status> {
        self.admit(&request)?;
        let caller = request.extensions().get::<CallerDeadline>().copied();
        let req = request.into_inner();
        let queue = self.queue_of(req.session)?;
        let prepared = (|| {
            let Some(method) =
                new_payload_method(req.params.as_ref().map(|p| p.version).unwrap_or(0))?
            else {
                return Ok(None);
            };
            let encoding = req.params.as_ref().map(|p| p.encoding).unwrap_or(0);
            if !require_json(encoding)? {
                return Ok(None);
            }
            let params = json_params(
                req.params
                    .as_ref()
                    .map(|p| p.data.as_slice())
                    .unwrap_or(b""),
            )
            .map_err(|_| contract("newPayload params are not JSON"))?;
            Ok(Some((method, params)))
        })();
        let (method, params) = match prepared {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                let _ = queue.release(req.seq).await;
                return Ok(Response::new(pb::NewPayloadResponse {
                    seq: req.seq,
                    status: None,
                    error: None,
                }));
            }
            Err(status) => return Err(refuse(&queue, req.seq, status).await),
        };
        let timeout = timeout_of(req.timeout_ms, spec_timeout(method), self.max_wait);
        let send_by = caller.map(|CallerDeadline(at)| caller_send_by(at, timeout));
        match queue
            .call_by(req.seq, method, params, timeout, send_by)
            .await
        {
            Ok(result) => {
                let status = payload_status(&result);
                Ok(Response::new(pb::NewPayloadResponse {
                    seq: req.seq,
                    error: status
                        .is_none()
                        .then(|| failure_error(CallError::BadResponse)),
                    status,
                }))
            }
            Err(err) => Ok(Response::new(pb::NewPayloadResponse {
                seq: req.seq,
                status: None,
                error: Some(failure_error(err)),
            })),
        }
    }

    async fn forkchoice_updated(
        &self,
        request: Request<pb::ForkchoiceUpdatedRequest>,
    ) -> Result<Response<pb::ForkchoiceUpdatedResponse>, Status> {
        self.admit(&request)?;
        let caller = request.extensions().get::<CallerDeadline>().copied();
        let seq = request.get_ref().seq;
        let Some(job) = self.forkchoice_job(request.get_ref()).await? else {
            return Ok(Response::new(ignored_forkchoice(seq)));
        };
        Ok(Response::new(
            self.forkchoice_answer(job, caller, None).await,
        ))
    }

    type ForkchoiceUpdatedGatedStream =
        ReceiverStream<Result<pb::ForkchoiceUpdatedGatedResponse, Status>>;

    /// The caller's hello and request are read before anything is sent. A request refused
    /// before the queue fails the call, as for `ForkchoiceUpdated`. Then this server's hello
    /// goes out, and the job is queued with a [`Gate`]. The stream ends at the caller's deadline
    /// at the latest (`CallEnds`). The method ACL must allow this path for cl-chain, whose
    /// forkchoiceUpdated sender calls nothing else (see the module docs).
    async fn forkchoice_updated_gated(
        &self,
        request: Request<Streaming<pb::ForkchoiceUpdatedGatedRequest>>,
    ) -> Result<Response<Self::ForkchoiceUpdatedGatedStream>, Status> {
        self.admit(&request)?;
        let caller = request.extensions().get::<CallerDeadline>().copied();
        let ends = request.extensions().get::<CallEnds>().map_or_else(
            || Instant::now() + self.forkchoice_max_wait,
            |CallEnds(at)| *at,
        );
        let inbound = Inbound::new(request.into_inner());
        let mut inbound = self.link.open(inbound).await.map_err(|e| e.to_status())?;
        let req = match inbound.body().await {
            Ok(Some(Accepted {
                body:
                    pb::ForkchoiceUpdatedGatedRequestBody {
                        step: Some(GatedStep::Request(req)),
                    },
                ..
            })) => req,
            Ok(_) => {
                let err =
                    ContractError::violation("a gated forkchoiceUpdated opens without its request");
                return Err(self.link.fail(&err));
            }
            Err(err) => return Err(err.to_status()),
        };
        let job = match self.forkchoice_job(&req).await? {
            Some(job) => job,
            None => {
                let hello = stream_hello(&self.link.local())
                    .map_err(|err| err.to_status())?
                    .1;
                let (frames, rx) = mpsc::channel(2);
                let _ = frames.try_send(Ok(pb::ForkchoiceUpdatedGatedResponse::hello(hello)));
                let ignored = ignored_forkchoice(req.seq);
                let _ = frames.try_send(gated_body(GatedReply::Response(ignored)));
                return Ok(Response::new(ReceiverStream::new(rx)));
            }
        };
        let hello = match stream_hello(&self.link.local()) {
            Ok((_, hello)) => hello,
            Err(err) => return Err(refuse(&job.queue, job.seq, self.link.fail(&err)).await),
        };
        let (frames, rx) = mpsc::channel(2);
        let _ = frames.try_send(Ok(pb::ForkchoiceUpdatedGatedResponse::hello(hello)));
        let server = self.clone();
        ipc::spawn_in_span(async move {
            let (gate, prompt) = queue::gate();
            let answer = server.forkchoice_answer(job, caller, Some(gate));
            let relayed = relay_gate(answer, prompt, &mut inbound, &frames, &server.link);
            match tokio::time::timeout_at(ends, relayed).await {
                Ok(Some(answer)) => {
                    let _ = frames.send(gated_body(GatedReply::Response(answer))).await;
                }
                Ok(None) => {}
                // As the request deadline of a unary call ends it ([`DeadlineLayer`]).
                Err(_) => {
                    let _ = frames.send(Err(Status::cancelled("Timeout expired"))).await;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn get_payload(
        &self,
        request: Request<pb::GetPayloadRequest>,
    ) -> Result<Response<pb::GetPayloadResponse>, Status> {
        self.admit(&request)?;
        let req = request.into_inner();
        let queue = self.queue_of(req.session)?;
        let method = match get_payload_method(req.version) {
            Ok(Some(method)) if req.payload_id.len() == PAYLOAD_ID_BYTES => method,
            Ok(Some(_)) => {
                return Err(refuse(
                    &queue,
                    req.seq,
                    contract("getPayload payload_id is not 8 bytes"),
                )
                .await);
            }
            Ok(None) => {
                let _ = queue.release(req.seq).await;
                return Ok(Response::new(pb::GetPayloadResponse {
                    seq: req.seq,
                    result: None,
                    error: None,
                }));
            }
            Err(status) => return Err(refuse(&queue, req.seq, status).await),
        };
        let id = hex_id(&req.payload_id);
        let params = serde_json::json!([id]);
        let timeout = timeout_of(req.timeout_ms, spec_timeout(method), self.max_wait);
        match queue.call(req.seq, method, params, timeout).await {
            Ok(result) => Ok(Response::new(pb::GetPayloadResponse {
                seq: req.seq,
                result: Some(opaque_json(req.version, &result)),
                error: None,
            })),
            Err(err) => Ok(Response::new(pb::GetPayloadResponse {
                seq: req.seq,
                result: None,
                error: Some(failure_error(err)),
            })),
        }
    }

    async fn get_blobs(
        &self,
        request: Request<pb::GetBlobsRequest>,
    ) -> Result<Response<pb::GetBlobsResponse>, Status> {
        self.admit(&request)?;
        let req = request.into_inner();
        let queue = self.queue_of(req.session)?;
        let prepared = match get_blobs_method(req.version, req.partial) {
            Ok(Some(method)) => get_blobs_params(method, &req).map(|params| Some((method, params))),
            Ok(None) => Ok(None),
            Err(status) => Err(status),
        };
        let (method, params) = match prepared {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                let _ = queue.release(req.seq).await;
                return Ok(Response::new(pb::GetBlobsResponse {
                    seq: req.seq,
                    result: None,
                    error: None,
                }));
            }
            Err(status) => return Err(refuse(&queue, req.seq, status).await),
        };
        let timeout = timeout_of(req.timeout_ms, spec_timeout(method), self.max_wait);
        match queue.call(req.seq, method, params, timeout).await {
            Ok(result) => Ok(Response::new(pb::GetBlobsResponse {
                seq: req.seq,
                result: Some(opaque_json(req.version, &result)),
                error: None,
            })),
            Err(err) => Ok(Response::new(pb::GetBlobsResponse {
                seq: req.seq,
                result: None,
                error: Some(failure_error(err)),
            })),
        }
    }

    async fn exchange_capabilities(
        &self,
        request: Request<pb::ExchangeCapabilitiesRequest>,
    ) -> Result<Response<pb::ExchangeCapabilitiesResponse>, Status> {
        self.admit(&request)?;
        let req = request.into_inner();
        let offered = if req.methods.is_empty() {
            crate::capabilities::ADVERTISED
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            req.methods
        };
        let params = serde_json::json!([offered]);
        match self
            .queue
            .call_now(
                crate::client::EXCHANGE_CAPABILITIES,
                params,
                crate::client::EXCHANGE_CAPABILITIES_TIMEOUT,
            )
            .await
        {
            Ok(result) => {
                let methods: Vec<String> = result
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Err(missing) = crate::capabilities::check(methods.iter().map(String::as_str))
                {
                    return Ok(Response::new(pb::ExchangeCapabilitiesResponse {
                        methods,
                        error: Some(pb::EngineError {
                            kind: pb::EngineErrorKind::Other as i32,
                            rpc_code: 0,
                            message: truncate(&missing.to_string(), 1024),
                        }),
                    }));
                }
                Ok(Response::new(pb::ExchangeCapabilitiesResponse {
                    methods,
                    error: None,
                }))
            }
            Err(err) => Ok(Response::new(pb::ExchangeCapabilitiesResponse {
                methods: Vec::new(),
                error: Some(failure_error(err)),
            })),
        }
    }
}

/// The paths of `ForkchoiceUpdated` and `ForkchoiceUpdatedGated`, the methods with a request
/// deadline of their own ([`Limits::forkchoice_updated_timeout`]).
const FORKCHOICE_UPDATED_PATHS: [&str; 2] = [
    "/ethswarm.engine.v1.EngineService/ForkchoiceUpdated",
    "/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated",
];

/// forkchoiceUpdated's request deadline by default ([`Limits::forkchoice_updated_timeout`]):
/// 12 s. The EL is given 8 s ([`FORKCHOICE_UPDATED_TIMEOUT`]). cl-chain waits 10 s for the
/// answer (its `FCU_CALL_TIMEOUT`) and sends that wait as `grpc-timeout`. tonic then ends the
/// call 10 s after this server reads it. A queued call is sent only if its EL wait and
/// [`RESPONSE_MARGIN`] fit inside the header. So it ends by about 9.5 s, unless this server is
/// stuck. A caller's deadline here is the shorter of its `grpc-timeout` and these 12 s. So 12 s
/// ends a call only when its caller sends no header, or a longer one.
pub const FORKCHOICE_UPDATED_REQUEST_TIMEOUT: Duration = Duration::from_secs(12);

/// What a queued newPayload or forkchoiceUpdated with a caller deadline keeps free after its
/// whole EL wait: the budget for the trip back to the caller and for the caller's clock. The
/// caller started its wait before this server read the `grpc-timeout`. It is a budget for
/// transport and scheduling, not a bound on them. Public so that cl-chain's tests can pin it
/// inside its sender's wait.
pub const RESPONSE_MARGIN: Duration = Duration::from_millis(500);

// The reply bound of a gated call is well inside the margin. For a caller that stays open and
// silent, the real wait can be longer on a slow scheduler: the bound is a floor, not a ceiling.
const _: () = assert!(GATE_REPLY_TIMEOUT.as_millis() * 2 <= RESPONSE_MARGIN.as_millis());

/// The last moment a newPayload or forkchoiceUpdated may be sent for a caller that waits until
/// `caller`. Its EL wait `timeout` and [`RESPONSE_MARGIN`] still fit before then. Already past
/// (saturating) if they never fit. cl-chain waits 10 s for forkchoiceUpdated, whose EL wait is
/// 8 s. It waits 8 s for newPayload, whose EL wait is 6 s. Each leaves 1.5 s of queue wait.
fn caller_send_by(caller: Instant, timeout: Duration) -> Instant {
    caller
        .checked_sub(timeout.saturating_add(RESPONSE_MARGIN))
        .unwrap_or_else(Instant::now)
}

/// Caps on the engine socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest gRPC request message: the proto's 32 MiB JSON bound plus room for the fields.
    pub max_request_bytes: usize,
    /// Largest gRPC response message: the 48 MiB `GetBlobs` bound plus room for the fields.
    pub max_response_bytes: usize,
    /// Connections served at once; one more is closed on accept.
    pub max_connections: usize,
    /// Requests in flight on one connection (HTTP/2 streams).
    pub max_requests_per_connection: u32,
    /// One request, from its headers through reading its body to the response, of every method
    /// but forkchoiceUpdated ([`Limits::forkchoice_updated_timeout`]). A queued engine call can
    /// take up to twice its own timeout: the queue wait, then the EL's response (see
    /// [`crate::queue`]). So a request cut off here may still reach the EL. The caller must
    /// treat it as possibly applied. A newPayload or forkchoiceUpdated with a caller
    /// `grpc-timeout` is the exception. It is sent only while its EL wait and
    /// [`RESPONSE_MARGIN`] fit inside that caller's wait.
    pub request_timeout: Duration,
    /// [`Limits::request_timeout`] for forkchoiceUpdated alone
    /// ([`FORKCHOICE_UPDATED_REQUEST_TIMEOUT`]). A caller's deadline is the shorter of its
    /// `grpc-timeout` and this. So this ends a call whose caller sends no header, or a longer
    /// one. The other methods keep the shared deadline, so a request of theirs is not held
    /// longer.
    pub forkchoice_updated_timeout: Duration,
    /// A connection that sends nothing for this long is closed.
    pub idle_timeout: Duration,
    /// A connection whose first request (the HTTP/2 preface through the end of a request's
    /// header block) has not arrived this long after the accept is closed, however steadily
    /// it sends bytes. Not from any spec: it bounds how long a peer can hold a slot without
    /// asking for anything; once a request has arrived, its method's request deadline and
    /// [`Limits::idle_timeout`] apply.
    pub first_request_timeout: Duration,
}

impl Limits {
    /// The request deadline of the method at `path`: [`Limits::forkchoice_updated_timeout`] for
    /// forkchoiceUpdated, [`Limits::request_timeout`] for every other path.
    fn request_deadline(&self, path: &str) -> Duration {
        if FORKCHOICE_UPDATED_PATHS.contains(&path) {
            self.forkchoice_updated_timeout
        } else {
            self.request_timeout
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_bytes: 32 * 1024 * 1024 + 64 * 1024,
            max_response_bytes: 48 * 1024 * 1024 + 64 * 1024,
            max_connections: 4,
            max_requests_per_connection: 16,
            // Above the longest spec wait of the other methods (newPayloadV4, 8 s).
            request_timeout: Duration::from_secs(10),
            forkchoice_updated_timeout: FORKCHOICE_UPDATED_REQUEST_TIMEOUT,
            idle_timeout: Duration::from_secs(30),
            first_request_timeout: Duration::from_secs(10),
        }
    }
}

/// Serves `server` on `listener` (bound by [`ipc::uds::bind`]) until `shutdown` resolves.
pub async fn serve(
    listener: UnixListener,
    server: EngineServer,
    limits: Limits,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), tonic::transport::Error> {
    serve_counted(
        listener,
        server,
        limits,
        &RuntimeMetrics::default(),
        Linger::default(),
        shutdown,
    )
    .await
}

/// [`serve`] with svc-runtime's telemetry around it, as the process runs it
/// ([`crate::service`]): an `rpc` span with a trace id for each call, and the calls, those in
/// flight and the method ACL's refusals counted into `metrics`. Each connection closes as
/// `linger` says.
pub async fn serve_counted(
    listener: UnixListener,
    server: EngineServer,
    limits: Limits,
    metrics: &RuntimeMetrics,
    linger: Linger,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), tonic::transport::Error> {
    let (tx, rx) = mpsc::channel(1);
    // A `JoinSet` aborts its task when it drops, so the listener closes also when the caller drops
    // this future (svc-runtime at the drain deadline).
    let mut accepting = JoinSet::new();
    accepting.spawn(accept(
        listener,
        Arc::clone(&server.callers),
        limits,
        linger,
        tx,
    ));
    let acl = Arc::clone(&server.acl);
    let denied = metrics.acl_denied.clone();
    // No `Server::timeout`: it is one deadline for every method. `DeadlineLayer` gives each
    // method its own.
    tonic::transport::Server::builder()
        .max_concurrent_streams(limits.max_requests_per_connection)
        .concurrency_limit_per_connection(limits.max_requests_per_connection as usize)
        .layer(TraceLayer)
        .layer(metrics.layer())
        .layer(DeadlineLayer(limits))
        .layer(AclLayer::new(acl).on_denied(move |_| {
            denied.inc();
        }))
        .add_routes(server.routes(&limits))
        .serve_with_incoming_shutdown(ReceiverStream::new(rx), shutdown)
        .await
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Ends each request at its method's deadline ([`Limits::request_deadline`]), from its headers
/// through reading its body to the response, with the answer tonic's own server timeout gives:
/// the error [`tonic::TimeoutExpired`], which tonic sends as `CANCELLED`. A `grpc-timeout` the
/// caller sends still applies too (tonic's, outside this layer). One that parses is also handed
/// to the handler as a [`CallerDeadline`], capped at the method's deadline.
#[derive(Clone, Copy, Debug)]
struct DeadlineLayer(Limits);

impl<S> tower::Layer<S> for DeadlineLayer {
    type Service = Deadline<S>;

    fn layer(&self, inner: S) -> Deadline<S> {
        Deadline {
            inner,
            limits: self.0,
        }
    }
}

/// The service [`DeadlineLayer`] wraps around `S`.
#[derive(Clone, Debug)]
struct Deadline<S> {
    inner: S,
    limits: Limits,
}

impl<S, B, R> tower::Service<http::Request<B>> for Deadline<S>
where
    S: tower::Service<http::Request<B>, Response = http::Response<R>>,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
{
    type Response = http::Response<R>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        let now = Instant::now();
        let limit = self.limits.request_deadline(request.uri().path());
        let deadline = now + limit;
        // The method's deadline ends the call, so a longer caller wait counts only up to it.
        let caller = request
            .headers()
            .get("grpc-timeout")
            .and_then(|value| grpc_timeout(value.as_bytes()))
            .and_then(|wait| now.checked_add(wait.min(limit)));
        if let Some(caller) = caller {
            request.extensions_mut().insert(CallerDeadline(caller));
        }
        request
            .extensions_mut()
            .insert(CallEnds(caller.unwrap_or(deadline)));
        let call = self.inner.call(request);
        Box::pin(async move {
            match tokio::time::timeout_at(deadline, call).await {
                Ok(answer) => answer.map_err(Into::into),
                Err(_) => Err(tonic::TimeoutExpired(()).into()),
            }
        })
    }
}

/// When the caller stops waiting for its answer: its `grpc-timeout` from when [`DeadlineLayer`]
/// read it, capped at the method's request deadline.
#[derive(Clone, Copy, Debug)]
struct CallerDeadline(Instant);

/// When a call ends: its [`CallerDeadline`], else its method's request deadline. [`DeadlineLayer`]
/// ends a call when the handler has answered. A stream goes on after that, so its handler ends
/// it here itself.
#[derive(Clone, Copy, Debug)]
struct CallEnds(Instant);

/// A `grpc-timeout` value in the gRPC over HTTP/2 form. It is 1 to 8 ASCII digits, then one
/// unit: `H`, `M`, `S`, `m`, `u` or `n`. Anything else is no timeout. tonic's server reads it
/// the same way, except that `u64::from_str` also takes a leading `+`. Such a value gives no
/// caller deadline here, and tonic's own timeout still bounds the call.
fn grpc_timeout(value: &[u8]) -> Option<Duration> {
    let (&unit, digits) = value.split_last()?;
    if !(1..=8).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = digits
        .iter()
        .fold(0_u64, |n, digit| n * 10 + u64::from(digit - b'0'));
    Some(match unit {
        b'H' => Duration::from_secs(n * 3600),
        b'M' => Duration::from_secs(n * 60),
        b'S' => Duration::from_secs(n),
        b'm' => Duration::from_millis(n),
        b'u' => Duration::from_micros(n),
        b'n' => Duration::from_nanos(n),
        _ => return None,
    })
}

/// Accepts connections; only a peer whose `SO_PEERCRED` UID is a caller, while a connection
/// slot is free, is handed to the server. Every other stream is dropped (closed) unread.
async fn accept(
    listener: UnixListener,
    callers: Arc<BTreeSet<u32>>,
    limits: Limits,
    linger: Linger,
    tx: mpsc::Sender<io::Result<Admitted>>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                tracing::warn!(kind = ?err.kind(), "engine socket accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(cred) if callers.contains(&cred.uid()) => {}
            Ok(cred) => {
                tracing::warn!(uid = cred.uid(), "engine socket: peer uid refused");
                continue;
            }
            Err(_) => {
                tracing::warn!("engine socket: peer credentials unreadable, refused");
                continue;
            }
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(
                max = limits.max_connections,
                "engine socket: connection limit reached, refused"
            );
            continue;
        };
        let admitted = Admitted {
            stream: linger.wrap(stream),
            idle: limits.idle_timeout,
            deadline: Box::pin(tokio::time::sleep(limits.idle_timeout)),
            first_request: Some((
                FirstRequest::default(),
                Box::pin(tokio::time::sleep(limits.first_request_timeout)),
            )),
            _slot: slot,
        };
        if tx.send(Ok(admitted)).await.is_err() {
            return;
        }
    }
}

/// An accepted connection: holds a connection slot, and fails its read once the peer has sent
/// nothing for `idle`, or has not sent a first request by its absolute deadline.
struct Admitted {
    stream: Lingering<UnixStream>,
    idle: Duration,
    deadline: Pin<Box<Sleep>>,
    /// Until the first request has arrived: where the client's bytes are in it, and the
    /// deadline from the accept.
    first_request: Option<(FirstRequest, Pin<Box<Sleep>>)>,
    _slot: OwnedSemaphorePermit,
}

/// Follows what an HTTP/2 client sends (RFC 9113 §3.4, §4.1) far enough to see its first
/// request: the 24-byte client preface, then frames of a 9-byte header (24-bit length, type,
/// flags, stream id) and a payload. The first request has arrived once a HEADERS (`0x1`) or
/// CONTINUATION (`0x9`) frame with END_HEADERS (`0x4`) has been read whole. Nothing is
/// buffered or allocated, and a frame that is not valid HTTP/2 is hyper's to refuse.
struct FirstRequest {
    /// Bytes still to pass over: the rest of the preface or of a frame payload.
    skip: usize,
    header: [u8; 9],
    have: usize,
    /// The payload being passed over ends a request's header block.
    ends_headers: bool,
}

impl Default for FirstRequest {
    fn default() -> Self {
        Self {
            skip: 24,
            header: [0; 9],
            have: 0,
            ends_headers: false,
        }
    }
}

impl FirstRequest {
    /// Takes the next bytes the client sent; true once its first request has arrived.
    fn arrived(&mut self, mut bytes: &[u8]) -> bool {
        loop {
            let passed = self.skip.min(bytes.len());
            self.skip -= passed;
            bytes = &bytes[passed..];
            if self.skip > 0 {
                return false;
            }
            if self.ends_headers {
                return true;
            }
            if bytes.is_empty() {
                return false;
            }
            let n = (self.header.len() - self.have).min(bytes.len());
            self.header[self.have..self.have + n].copy_from_slice(&bytes[..n]);
            self.have += n;
            bytes = &bytes[n..];
            if self.have < self.header.len() {
                return false;
            }
            self.have = 0;
            let [l0, l1, l2, kind, flags, ..] = self.header;
            self.skip = usize::from(l0) << 16 | usize::from(l1) << 8 | usize::from(l2);
            self.ends_headers = matches!(kind, 0x1 | 0x9) && flags & 0x4 != 0;
        }
    }
}

impl Connected for Admitted {
    type ConnectInfo = UdsConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.stream.connect_info()
    }
}

impl AsyncRead for Admitted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = &mut *self;
        // Polled on every read, not only when the peer is quiet: a peer that keeps sending
        // is still cut off at the deadline.
        if let Some((_, deadline)) = &mut this.first_request {
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        }
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Ready(result) => {
                let read = &buf.filled()[before..];
                if !read.is_empty() {
                    let next = Instant::now() + this.idle;
                    this.deadline.as_mut().reset(next);
                    if this
                        .first_request
                        .as_mut()
                        .is_some_and(|(seen, _)| seen.arrived(read))
                    {
                        this.first_request = None;
                    }
                }
                Poll::Ready(result)
            }
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl AsyncWrite for Admitted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// `PERMISSION_DENIED` unless `peer` is one of `allowed`. A missing credential is refused too.
pub(crate) fn authorize(allowed: &BTreeSet<u32>, peer: Option<u32>) -> Result<(), Status> {
    if peer.is_some_and(|uid| allowed.contains(&uid)) {
        return Ok(());
    }
    let who = peer.map_or_else(
        || "no peer credentials".to_owned(),
        |uid| format!("uid {uid}"),
    );
    let err = wire_error(
        ErrorCode::ContractViolation,
        format!("{who}: only cl-chain may call cl-engine"),
    );
    // Same shape as the method ACL: PERMISSION_DENIED, contract violation in the details.
    // `to_status` would map that code to INVALID_ARGUMENT.
    Err(Status::with_details(
        Code::PermissionDenied,
        err.detail.clone(),
        err.encode_to_vec().into(),
    ))
}

fn peer_uid<T>(request: &Request<T>) -> Option<u32> {
    request
        .extensions()
        .get::<UdsConnectInfo>()
        .and_then(|info| info.peer_cred)
        .map(|cred| cred.uid())
}

fn contract(detail: &str) -> Status {
    to_status(&wire_error(ErrorCode::ContractViolation, detail))
}

/// The caller's `timeout_ms` may raise the spec wait, never shorten it: common.md says the CL
/// MUST wait the method's timeout before aborting and MAY wait longer. A raised wait stops at
/// `ceiling` (the request deadline), unless the spec wait itself is longer.
fn timeout_of(override_ms: u32, spec: Duration, ceiling: Duration) -> Duration {
    Duration::from_millis(u64::from(override_ms))
        .min(ceiling)
        .max(spec)
}

/// The execution-apis timeout of `method`, one of the methods this server routes.
fn spec_timeout(method: &str) -> Duration {
    match method {
        NEW_PAYLOAD_V5 => NEW_PAYLOAD_V5_TIMEOUT,
        NEW_PAYLOAD_V4 => NEW_PAYLOAD_TIMEOUT,
        FORKCHOICE_UPDATED_V4 | FORKCHOICE_UPDATED_V3 => FORKCHOICE_UPDATED_TIMEOUT,
        GET_PAYLOAD_V6 | GET_PAYLOAD_V5 => GET_PAYLOAD_TIMEOUT,
        _ => GET_BLOBS_TIMEOUT,
    }
}

/// The JSON-RPC method of `version`. `None` is an unknown non-zero version: IGNORE.
fn new_payload_method(version: i32) -> Result<Option<&'static str>, Status> {
    match pb::EngineMethodVersion::try_from(version) {
        Ok(pb::EngineMethodVersion::GloasAmsterdam) => Ok(Some(NEW_PAYLOAD_V5)),
        Ok(pb::EngineMethodVersion::FuluOsaka) => Ok(Some(NEW_PAYLOAD_V4)),
        Ok(pb::EngineMethodVersion::Unspecified) => {
            Err(contract("newPayload version is unspecified"))
        }
        Err(_) => Ok(None),
    }
}

/// The JSON-RPC method of `version`. `None` is an unknown non-zero version: IGNORE.
fn forkchoice_method(version: i32) -> Result<Option<&'static str>, Status> {
    match pb::EngineMethodVersion::try_from(version) {
        Ok(pb::EngineMethodVersion::GloasAmsterdam) => Ok(Some(FORKCHOICE_UPDATED_V4)),
        Ok(pb::EngineMethodVersion::FuluOsaka) => Ok(Some(FORKCHOICE_UPDATED_V3)),
        Ok(pb::EngineMethodVersion::Unspecified) => {
            Err(contract("forkchoiceUpdated version is unspecified"))
        }
        Err(_) => Ok(None),
    }
}

/// The JSON-RPC method of `version`. `None` is an unknown non-zero version: IGNORE.
fn get_payload_method(version: i32) -> Result<Option<&'static str>, Status> {
    match pb::EngineMethodVersion::try_from(version) {
        Ok(pb::EngineMethodVersion::GloasAmsterdam) => Ok(Some(GET_PAYLOAD_V6)),
        Ok(pb::EngineMethodVersion::FuluOsaka) => Ok(Some(GET_PAYLOAD_V5)),
        Ok(pb::EngineMethodVersion::Unspecified) => {
            Err(contract("getPayload version is unspecified"))
        }
        Err(_) => Ok(None),
    }
}

/// Versioned hashes per `engine_getBlobsV*` call: the request size every EL must support
/// (cancun.md, osaka.md, amsterdam.md); past it an EL may answer `-38004: Too large request`.
const MAX_BLOB_HASHES: usize = 128;
/// `engine_getBlobsV4` `indices_bitarray`: `DATA`, 16 bytes (amsterdam.md).
const INDICES_BITARRAY_BYTES: usize = 16;
/// `payloadId`: `DATA`, 8 bytes (paris.md).
const PAYLOAD_ID_BYTES: usize = 8;
/// `hash32` (`latestValidHash`, a versioned hash).
const HASH_BYTES: usize = 32;
/// `engine_forkchoiceUpdatedV4` `custodyColumns`: `DATA|null`, 16 bytes (amsterdam.md).
const CUSTODY_COLUMNS_BYTES: usize = 16;

/// JSON-RPC params for `engine_getBlobsV*`. Every `DATA` value is
/// `0x`-prefixed hex (execution-apis `common.md`), including the V4
/// `indices_bitarray`. A request the EL could not take as specified is refused here: more
/// than [`MAX_BLOB_HASHES`] hashes, a hash that is not 32 bytes, or an `indices_bitarray`
/// that is not 16 bytes for V4 (or is set at all for V2/V3, which have no such param).
fn get_blobs_params(method: &str, req: &pb::GetBlobsRequest) -> Result<Value, Status> {
    if req.versioned_hashes.len() > MAX_BLOB_HASHES {
        return Err(contract("getBlobs takes at most 128 versioned hashes"));
    }
    if req.versioned_hashes.iter().any(|h| h.len() != HASH_BYTES) {
        return Err(contract("getBlobs versioned hash is not 32 bytes"));
    }
    let hashes: Vec<String> = req.versioned_hashes.iter().map(|h| hex_id(h)).collect();
    if method == GET_BLOBS_V4 {
        if req.indices_bitarray.len() != INDICES_BITARRAY_BYTES {
            return Err(contract("getBlobsV4 indices_bitarray is not 16 bytes"));
        }
        Ok(serde_json::json!([hashes, hex_id(&req.indices_bitarray)]))
    } else if req.indices_bitarray.is_empty() {
        Ok(serde_json::json!([hashes]))
    } else {
        Err(contract("indices_bitarray is for getBlobsV4 only"))
    }
}

/// The JSON-RPC method of `version`. `None` is an unknown non-zero version: IGNORE.
fn get_blobs_method(version: i32, partial: bool) -> Result<Option<&'static str>, Status> {
    match pb::EngineMethodVersion::try_from(version) {
        Ok(pb::EngineMethodVersion::GloasAmsterdam) => Ok(Some(GET_BLOBS_V4)),
        Ok(pb::EngineMethodVersion::FuluOsaka) if partial => Ok(Some(GET_BLOBS_V3)),
        Ok(pb::EngineMethodVersion::FuluOsaka) => Ok(Some(GET_BLOBS_V2)),
        Ok(pb::EngineMethodVersion::Unspecified) => {
            Err(contract("getBlobs version is unspecified"))
        }
        Err(_) => Ok(None),
    }
}

/// `true` is JSON. `false` is an unknown non-zero encoding: IGNORE, and the bytes stay unread.
fn require_json(encoding: i32) -> Result<bool, Status> {
    match pb::PayloadEncoding::try_from(encoding) {
        Ok(pb::PayloadEncoding::Json) => Ok(true),
        Ok(pb::PayloadEncoding::Ssz) => Err(contract(
            "SSZ engine payloads are not decoded; cl-engine does not decode consensus types",
        )),
        Ok(pb::PayloadEncoding::Unspecified) => Err(contract("payload encoding is unspecified")),
        Err(_) => Ok(false),
    }
}

/// The answer of an IGNORE forkchoiceUpdated: no status, and the EL was not called.
fn ignored_forkchoice(seq: u64) -> pb::ForkchoiceUpdatedResponse {
    pb::ForkchoiceUpdatedResponse {
        seq,
        status: None,
        payload_id: Vec::new(),
        error: None,
    }
}

fn json_params(data: &[u8]) -> Result<Value, ()> {
    if data.is_empty() {
        return Err(());
    }
    serde_json::from_slice(data).map_err(|_| ())
}

/// `payload_attributes` bound from the proto.
const MAX_PAYLOAD_ATTRIBUTES: usize = 64 * 1024;

/// JSON-RPC params for `engine_forkchoiceUpdatedV*`. V4 (amsterdam.md) takes a third
/// `custodyColumns` param, `DATA|null`, 16 bytes: the caller's `custody_columns` as is, or
/// `null` when it is empty. V3 has no such param, so a custody set there is refused.
fn forkchoice_params(method: &str, req: &pb::ForkchoiceUpdatedRequest) -> Result<Value, ()> {
    let hashes = [
        &req.head_block_hash,
        &req.safe_block_hash,
        &req.finalized_block_hash,
    ];
    if hashes.iter().any(|hash| hash.len() != 32) {
        return Err(());
    }
    if req
        .payload_attributes
        .as_ref()
        .is_some_and(|attrs| attrs.data.len() > MAX_PAYLOAD_ATTRIBUTES)
    {
        return Err(());
    }
    let state = serde_json::json!({
        "headBlockHash": hex_id(&req.head_block_hash),
        "safeBlockHash": hex_id(&req.safe_block_hash),
        "finalizedBlockHash": hex_id(&req.finalized_block_hash),
    });
    let attributes = match &req.payload_attributes {
        Some(attrs) if !attrs.data.is_empty() => json_params(&attrs.data)?,
        _ => Value::Null,
    };
    let custody = &req.custody_columns;
    match (method == FORKCHOICE_UPDATED_V4, custody.len()) {
        (true, 0) => Ok(serde_json::json!([state, attributes, Value::Null])),
        (true, CUSTODY_COLUMNS_BYTES) => {
            Ok(serde_json::json!([state, attributes, hex_id(custody)]))
        }
        (false, 0) => Ok(serde_json::json!([state, attributes])),
        _ => Err(()),
    }
}

fn payload_status(value: &Value) -> Option<pb::PayloadStatus> {
    let status = value.get("status")?.as_str()?;
    let kind = match status {
        "VALID" => pb::PayloadStatusKind::Valid,
        "INVALID" => pb::PayloadStatusKind::Invalid,
        "SYNCING" => pb::PayloadStatusKind::Syncing,
        "ACCEPTED" => pb::PayloadStatusKind::Accepted,
        "INVALID_BLOCK_HASH" => pb::PayloadStatusKind::InvalidBlockHash,
        _ => return None,
    };
    let latest_valid_hash = data_or_null(value.get("latestValidHash"), HASH_BYTES)?;
    let validation_error = value
        .get("validationError")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(pb::PayloadStatus {
        status: kind as i32,
        latest_valid_hash,
        validation_error: truncate(&validation_error, 1024),
    })
}

fn opaque_json(version: i32, value: &Value) -> pb::VersionedData {
    let data = serde_json::to_vec(value).unwrap_or_default();
    pb::VersionedData {
        version,
        encoding: pb::PayloadEncoding::Json as i32,
        data,
    }
}

fn failure_error(err: CallError) -> pb::EngineError {
    let (kind, rpc_code) = match &err {
        CallError::Timeout => (pb::EngineErrorKind::Timeout, 0),
        CallError::BodyTooLarge { .. } => (pb::EngineErrorKind::TooLargeRequest, -38004),
        CallError::Rpc { code } => (kind_of(*code), i32::try_from(*code).unwrap_or(0)),
        CallError::StaleSession => (pb::EngineErrorKind::StaleSession, 0),
        CallError::UnsupportedFork => (pb::EngineErrorKind::UnsupportedFork, -38005),
        CallError::Transport | CallError::NotConnected | CallError::Stopped => {
            (pb::EngineErrorKind::ElUnreachable, 0)
        }
        CallError::StaleConnection => (pb::EngineErrorKind::ElUnreachable, 0),
        CallError::Unauthorized => (pb::EngineErrorKind::Other, 401),
        CallError::BadResponse
        | CallError::MissingCaps(_)
        | CallError::Sequence
        | CallError::Overloaded => (pb::EngineErrorKind::Other, 0),
        CallError::HttpStatus { status } => (pb::EngineErrorKind::Other, i32::from(*status)),
    };
    pb::EngineError {
        kind: kind as i32,
        rpc_code,
        message: truncate(&err.to_string(), 1024),
    }
}

fn kind_of(code: i64) -> pb::EngineErrorKind {
    match code {
        -38001 => pb::EngineErrorKind::UnknownPayload,
        -38002 => pb::EngineErrorKind::InvalidForkchoiceState,
        -38003 => pb::EngineErrorKind::InvalidPayloadAttributes,
        -38004 => pb::EngineErrorKind::TooLargeRequest,
        -38005 => pb::EngineErrorKind::UnsupportedFork,
        -32602 => pb::EngineErrorKind::InvalidParams,
        _ => pb::EngineErrorKind::Other,
    }
}

fn hex_id(bytes: &[u8]) -> String {
    format!("0x{}", hex_encode(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// A `DATA|null` field of `len` bytes from the EL: empty for a missing or `null` field, `None`
/// for anything else that is not `0x`-hex of exactly `len` bytes.
fn data_or_null(value: Option<&Value>, len: usize) -> Option<Vec<u8>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(value) => value.as_str().and_then(|text| decode_hex(text, len)),
    }
}

/// The `len` bytes of `0x`-hex `text`. The length is checked before a digit is read.
fn decode_hex(text: &str, len: usize) -> Option<Vec<u8>> {
    let text = text.strip_prefix("0x")?;
    if text.len() != 2 * len {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(*bytes.get(i)?)?;
        let lo = hex_nibble(*bytes.get(i + 1)?)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forkchoice_v4_sends_custody_columns_as_the_third_param() {
        let req = pb::ForkchoiceUpdatedRequest {
            head_block_hash: vec![1; 32],
            safe_block_hash: vec![2; 32],
            finalized_block_hash: vec![3; 32],
            ..Default::default()
        };
        let v4 = forkchoice_params("engine_forkchoiceUpdatedV4", &req).unwrap();
        let v4 = v4.as_array().unwrap();
        assert_eq!(v4.len(), 3);
        // No custody set: `null`.
        assert!(v4[1].is_null() && v4[2].is_null());
        let v3 = forkchoice_params("engine_forkchoiceUpdatedV3", &req).unwrap();
        assert_eq!(v3.as_array().unwrap().len(), 2);
        // The caller's 16-byte custody bitvector goes out as `DATA`.
        let custody = pb::ForkchoiceUpdatedRequest {
            custody_columns: vec![0x0f; 16],
            ..req.clone()
        };
        let v4 = forkchoice_params("engine_forkchoiceUpdatedV4", &custody).unwrap();
        assert_eq!(v4[2], format!("0x{}", "0f".repeat(16)));
        // The whole V4 params without attributes: [state, null, 16 bytes of DATA].
        let state = serde_json::json!({
            "headBlockHash": format!("0x{}", "01".repeat(32)),
            "safeBlockHash": format!("0x{}", "02".repeat(32)),
            "finalizedBlockHash": format!("0x{}", "03".repeat(32)),
        });
        assert_eq!(
            v4,
            serde_json::json!([state, null, format!("0x{}", "0f".repeat(16))])
        );
    }

    #[test]
    fn custody_columns_must_be_16_bytes_and_only_for_v4() {
        let base = pb::ForkchoiceUpdatedRequest {
            head_block_hash: vec![1; 32],
            safe_block_hash: vec![2; 32],
            finalized_block_hash: vec![3; 32],
            ..Default::default()
        };
        for len in [1, 15, 17, 32] {
            let req = pb::ForkchoiceUpdatedRequest {
                custody_columns: vec![0xff; len],
                ..base.clone()
            };
            assert!(
                forkchoice_params("engine_forkchoiceUpdatedV4", &req).is_err(),
                "{len} bytes"
            );
        }
        // V3 has no third param: a custody set there is a caller bug, not something to drop.
        let req = pb::ForkchoiceUpdatedRequest {
            custody_columns: vec![0xff; 16],
            ..base
        };
        assert!(forkchoice_params("engine_forkchoiceUpdatedV3", &req).is_err());
    }

    #[test]
    fn get_blobs_v4_sends_0x_prefixed_indices_bitarray() {
        let req = pb::GetBlobsRequest {
            versioned_hashes: vec![vec![0xab; 32]],
            indices_bitarray: vec![0x01; 16],
            ..Default::default()
        };
        let params = get_blobs_params("engine_getBlobsV4", &req).unwrap();
        let wire = serde_json::to_string(&params).unwrap();
        let hash = format!("0x{}", "ab".repeat(32));
        let bits = format!("0x{}", "01".repeat(16));
        assert_eq!(wire, format!("[[\"{hash}\"],\"{bits}\"]"));
        let req = pb::GetBlobsRequest {
            indices_bitarray: Vec::new(),
            ..req
        };
        let v2 = get_blobs_params("engine_getBlobsV2", &req).unwrap();
        assert_eq!(
            serde_json::to_string(&v2).unwrap(),
            format!("[[\"{hash}\"]]")
        );
    }

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut out = vec![len[1], len[2], len[3], kind, flags, 0, 0, 0, 1];
        out.extend_from_slice(payload);
        out
    }

    fn preface() -> Vec<u8> {
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()
    }

    /// Fed one byte at a time; the index of the byte at which the first request arrived.
    fn arrives_at(bytes: &[u8]) -> Option<usize> {
        let mut seen = FirstRequest::default();
        bytes.iter().position(|byte| seen.arrived(&[*byte]))
    }

    #[test]
    fn the_first_request_arrives_with_the_last_byte_of_its_header_block() {
        let mut bytes = preface();
        bytes.extend(frame(0x4, 0, &[]));
        bytes.extend(frame(0x6, 0, &[0; 8]));
        let start = bytes.len();
        bytes.extend(frame(0x1, 0x4, &[0xaa; 300]));
        assert_eq!(arrives_at(&bytes), Some(bytes.len() - 1));
        // All at once too.
        assert!(FirstRequest::default().arrived(&bytes));
        // Not before: the header block's payload is still being sent.
        assert!(!FirstRequest::default().arrived(&bytes[..bytes.len() - 1]));
        assert!(!FirstRequest::default().arrived(&bytes[..start + 9]));
    }

    #[test]
    fn a_header_block_split_into_continuation_frames_ends_at_end_headers() {
        let mut bytes = preface();
        bytes.extend(frame(0x1, 0x1, &[0xaa; 20]));
        let first = bytes.len();
        bytes.extend(frame(0x9, 0, &[0xbb; 20]));
        bytes.extend(frame(0x9, 0x4, &[0xcc; 20]));
        assert_eq!(arrives_at(&bytes), Some(bytes.len() - 1));
        assert!(!FirstRequest::default().arrived(&bytes[..first]));
    }

    #[test]
    fn frames_that_are_not_a_request_never_count_as_one() {
        let mut bytes = preface();
        for _ in 0..50 {
            bytes.extend(frame(0x6, 0, &[0; 8]));
            bytes.extend(frame(0x0, 0x4, &[0x1; 10]));
            bytes.extend(frame(0x8, 0x4, &[0, 0, 1, 0]));
        }
        assert_eq!(arrives_at(&bytes), None);
        // An empty header block counts as soon as its frame header is read.
        bytes.extend(frame(0x1, 0x5, &[]));
        assert_eq!(arrives_at(&bytes), Some(bytes.len() - 1));
    }

    #[test]
    fn only_the_configured_uid_may_call() {
        let allowed = BTreeSet::from([7]);
        assert!(authorize(&allowed, Some(7)).is_ok());
        let wrong = authorize(&allowed, Some(8)).unwrap_err();
        assert_eq!(wrong.code(), tonic::Code::PermissionDenied);
        assert!(!wrong.message().contains("secret"));
        let missing = authorize(&allowed, None).unwrap_err();
        assert_eq!(missing.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn forkchoice_hashes_and_attributes_are_bounded() {
        let mut req = pb::ForkchoiceUpdatedRequest {
            head_block_hash: vec![1; 32],
            safe_block_hash: vec![2; 32],
            finalized_block_hash: vec![3; 32],
            ..Default::default()
        };
        assert!(forkchoice_params("engine_forkchoiceUpdatedV4", &req).is_ok());
        req.safe_block_hash = vec![2; 31];
        assert!(forkchoice_params("engine_forkchoiceUpdatedV4", &req).is_err());
        req.safe_block_hash = vec![2; 32];
        req.payload_attributes = Some(pb::VersionedData {
            data: vec![b' '; MAX_PAYLOAD_ATTRIBUTES + 1],
            ..Default::default()
        });
        assert!(forkchoice_params("engine_forkchoiceUpdatedV4", &req).is_err());
    }

    /// common.md: the CL MUST wait the method's timeout and MAY wait longer. A caller's
    /// `timeout_ms` raises the wait, never shortens it.
    #[test]
    fn a_caller_timeout_never_shortens_the_spec_wait() {
        let (spec, ceiling) = (Duration::from_secs(8), Duration::from_secs(10));
        assert_eq!(timeout_of(0, spec, ceiling), spec);
        assert_eq!(timeout_of(500, spec, ceiling), spec);
        assert_eq!(timeout_of(9_000, spec, ceiling), Duration::from_secs(9));
    }

    /// A raised wait stops at the gRPC request deadline: past it the caller is gone, and a sent
    /// call would hold the queue for nothing. A deadline below the spec wait never shortens it.
    #[test]
    fn a_caller_timeout_is_capped_at_the_request_deadline() {
        let spec = Duration::from_secs(8);
        assert_eq!(
            timeout_of(u32::MAX, spec, Duration::from_secs(10)),
            Duration::from_secs(10)
        );
        assert_eq!(timeout_of(u32::MAX, spec, Duration::from_secs(1)), spec);
    }

    /// A caller's `grpc-timeout` parses by tonic's server rules, except for a sign. It is up to 8
    /// digits and one of the six units. Anything else (9 digits, no unit, a sign, a fraction, a
    /// space) is no timeout.
    #[test]
    fn a_grpc_timeout_is_read_by_tonics_rules_except_a_sign() {
        for (value, want) in [
            ("1H", Duration::from_secs(3600)),
            ("2M", Duration::from_secs(120)),
            ("10S", Duration::from_secs(10)),
            ("300m", Duration::from_millis(300)),
            ("10000000u", Duration::from_secs(10)),
            ("7n", Duration::from_nanos(7)),
            ("99999999H", Duration::from_secs(99_999_999 * 3600)),
            ("00000001S", Duration::from_secs(1)),
            ("0m", Duration::ZERO),
        ] {
            assert_eq!(grpc_timeout(value.as_bytes()), Some(want), "{value:?}");
        }
        for value in [
            "123456789S",
            "000000001S",
            "15",
            "15s",
            "-1S",
            // tonic takes the sign (1 s); the spec form is digits only, so no caller deadline.
            "+1S",
            "1.5S",
            " 1S",
            "1S ",
            "1SS",
            "S",
            "",
            "\u{0661}S",
        ] {
            assert_eq!(grpc_timeout(value.as_bytes()), None, "{value:?}");
        }
    }

    /// A call for a caller that waits until `caller` may be sent until its EL wait and
    /// [`RESPONSE_MARGIN`] would end there. For a 10 s caller and an 8 s EL wait
    /// (forkchoiceUpdated), that is 1.5 s after the request came. So it is for an 8 s caller and
    /// a 6 s EL wait (newPayload). A caller that waits less than that has a send-by already past.
    #[test]
    fn a_send_by_leaves_the_el_wait_and_the_margin_inside_the_caller_wait() {
        let now = Instant::now();
        let secs = Duration::from_secs;
        for (wait, el) in [(secs(10), secs(8)), (secs(8), secs(6))] {
            assert_eq!(
                caller_send_by(now + wait, el),
                now + Duration::from_millis(1500),
                "{wait:?} {el:?}"
            );
            let short = caller_send_by(now + Duration::from_millis(300), el);
            assert!(short <= Instant::now(), "{short:?}");
        }
    }

    /// execution-apis timeouts: newPayloadV5 6 s (amsterdam.md), newPayloadV4 8 s (prague.md),
    /// forkchoiceUpdatedV3/V4 8 s (cancun.md, amsterdam.md), getBlobsV2/V3/V4 1 s (osaka.md,
    /// amsterdam.md). getPayload has stated none since execution-apis #958 ("served
    /// immediately"); 1 s is this client's own bound.
    #[test]
    fn each_method_waits_its_spec_timeout() {
        let secs = Duration::from_secs;
        for (method, want) in [
            ("engine_newPayloadV5", secs(6)),
            ("engine_newPayloadV4", secs(8)),
            ("engine_forkchoiceUpdatedV4", secs(8)),
            ("engine_forkchoiceUpdatedV3", secs(8)),
            ("engine_getPayloadV6", secs(1)),
            ("engine_getPayloadV5", secs(1)),
            ("engine_getBlobsV4", secs(1)),
            ("engine_getBlobsV3", secs(1)),
            ("engine_getBlobsV2", secs(1)),
        ] {
            assert_eq!(spec_timeout(method), want, "{method}");
        }
    }

    /// Every method this server can route is offered to the EL in the capability exchange.
    #[test]
    fn every_routed_method_is_advertised() {
        let advertised = crate::capabilities::ADVERTISED;
        for version in [
            pb::EngineMethodVersion::FuluOsaka,
            pb::EngineMethodVersion::GloasAmsterdam,
        ] {
            let version = version as i32;
            for method in [
                new_payload_method(version).unwrap().unwrap(),
                forkchoice_method(version).unwrap().unwrap(),
                get_payload_method(version).unwrap().unwrap(),
                get_blobs_method(version, false).unwrap().unwrap(),
                get_blobs_method(version, true).unwrap().unwrap(),
            ] {
                assert!(advertised.contains(&method), "{method}");
            }
        }
    }

    #[test]
    fn versions_name_the_method_the_caller_asked_for() {
        let fulu = pb::EngineMethodVersion::FuluOsaka as i32;
        let gloas = pb::EngineMethodVersion::GloasAmsterdam as i32;
        for (method, want) in [
            (new_payload_method(fulu), "engine_newPayloadV4"),
            (new_payload_method(gloas), "engine_newPayloadV5"),
            (forkchoice_method(fulu), "engine_forkchoiceUpdatedV3"),
            (forkchoice_method(gloas), "engine_forkchoiceUpdatedV4"),
            (get_payload_method(fulu), "engine_getPayloadV5"),
            (get_payload_method(gloas), "engine_getPayloadV6"),
            (get_blobs_method(fulu, false), "engine_getBlobsV2"),
            (get_blobs_method(fulu, true), "engine_getBlobsV3"),
            (get_blobs_method(gloas, false), "engine_getBlobsV4"),
            (get_blobs_method(gloas, true), "engine_getBlobsV4"),
        ] {
            assert_eq!(method.unwrap().unwrap(), want);
        }
        let unspecified = pb::EngineMethodVersion::Unspecified as i32;
        assert!(new_payload_method(unspecified).is_err());
        assert_eq!(new_payload_method(99).unwrap(), None);
        assert!(require_json(pb::PayloadEncoding::Ssz as i32).is_err());
        assert!(require_json(pb::PayloadEncoding::Json as i32).unwrap());
        assert!(!require_json(99).unwrap());
    }

    /// `payloadId` is `DATA|null`, 8 bytes (paris.md).
    #[test]
    fn a_payload_id_has_8_bytes_or_is_null() {
        let read = |id: &Value| data_or_null(Some(id), PAYLOAD_ID_BYTES);
        let id = serde_json::json!("0x00000000021af5Bc");
        assert_eq!(read(&id), Some(vec![0, 0, 0, 0, 0x02, 0x1a, 0xf5, 0xbc]));
        assert_eq!(read(&Value::Null), Some(Vec::new()));
        assert_eq!(data_or_null(None, PAYLOAD_ID_BYTES), Some(Vec::new()));
        for digits in [0, 14, 15, 17, 18, 100_000] {
            let id = serde_json::json!(format!("0x{}", "1".repeat(digits)));
            assert_eq!(read(&id), None, "{digits}");
        }
    }

    #[test]
    fn payload_status_reads_the_engine_strings_only() {
        let hash = format!("0x{}", "11".repeat(32));
        let value = serde_json::json!({
            "status": "VALID",
            "latestValidHash": hash,
            "validationError": null
        });
        let status = payload_status(&value).unwrap();
        assert_eq!(status.status, pb::PayloadStatusKind::Valid as i32);
        assert_eq!(status.latest_valid_hash, vec![0x11; 32]);
        let null = serde_json::json!({"status": "SYNCING", "latestValidHash": null});
        assert!(payload_status(&null).unwrap().latest_valid_hash.is_empty());
        assert!(payload_status(&serde_json::json!({"status": "OTHER"})).is_none());
    }

    /// `latestValidHash` is `DATA|null`, 32 bytes (paris.md): anything else is a malformed
    /// response, not a null hash.
    #[test]
    fn a_latest_valid_hash_that_is_not_32_bytes_is_malformed() {
        for hash in [
            serde_json::json!("0x11"),
            serde_json::json!(format!("0x{}", "11".repeat(33))),
            serde_json::json!(format!("0x{}", "zz".repeat(32))),
            serde_json::json!("11".repeat(32)),
            serde_json::json!(7),
        ] {
            let value = serde_json::json!({"status": "INVALID", "latestValidHash": hash});
            assert!(payload_status(&value).is_none(), "{hash}");
        }
    }

    /// The worker gives up on the caller's word at its bound, and no word has come. The relay
    /// then reports "stop".
    #[tokio::test(start_paused = true)]
    async fn the_relay_reports_stop_once_the_worker_gives_up_on_the_word() {
        let (gate, prompt) = queue::gate();
        let worker = tokio::spawn(gate.ask());
        let mut ask = prompt.prompted().await.expect("the worker asks");
        let link = ipc::testkit::fixture::v1_link();
        let word = read_word(&mut ask, std::future::pending(), &link).await;
        assert!(!word, "the relay reported go once the worker had given up");
        assert!(!worker.await.unwrap());
    }
}

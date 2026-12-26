//! The `proto_<svc>_request` targets: one gRPC call of an `ethswarm.<svc>.v1` package, in process,
//! through the tonic service of the real server, so the request goes through prost, [`FrameGuard`],
//! the `seq` check, the request fence and the handler, as it does on the socket.
//!
//! [`crate::servers`] says what each server has, and which RPC a request does not get through to.
//!
//! Input: the RPC (its index in [`proto_rpcs`], modulo their number), the flags, then the messages,
//! each after its length (`u16 LE`, where `0xffff` takes the rest). Without a flag, the harness is a
//! correct client: it sends the hello, reads the hello of the server, and puts the generation of
//! that stream in each body. So a body of the input gets past the handshake. The flags:
//!
//! - [`PROTO_RAW_BIT`]: the rest is the HTTP body as it is, length prefixes of gRPC included.
//! - [`PROTO_GIVEN_BIT`]: the messages are whole frames, and the harness sends no hello.
//! - [`PROTO_GENERATION_BIT`]: the bodies are sent as they are.
//!
//! The correct client also sets values that an input cannot choose well:
//!
//! - A gossip message with a `received_unix_ms` came just now, by any clock, so it has the whole time
//!   for its validation. A message with the value 0 is late. The same holds for the
//!   `deadline_unix_ms` of a request to cl-verify.
//! - The start of an anchor announces [`MAX_STATE`] bytes at most, if its length is a valid one. The
//!   gate has no memory for a longer state, and no input is that long.
//!
//! With any flags, the finalized epoch of cl-chain in a frame of a key feed is [`FINALIZED`].
//!
//! What holds for each call: no panic; the server answers; a unary call gets one message or an
//! error; a stream sends its hello first and only once, then bodies; a client stream that does not
//! open with a hello gets an error and no body; and a message that claims more than the cap of its
//! service gets an error.
//!
//! All inputs run in one runtime, and each has servers of its own: the semaphores, the queues and the
//! channels are new, and the stores are only read. After an
//! input, the harness drops the call, stops the servers and waits until no task is left. If one is
//! left, the next input has a new runtime. The clock of the runtime is paused, so a deadline on it
//! costs no time.
//!
//! [`FrameGuard`]: ipc::frame::FrameGuard

use crate::servers::{self, Served, Started, STORE_TIMEOUT};
use bytes::Bytes;
use cl_chain::gossip::server::MAX_GOSSIP_REQUEST_BYTES;
use cl_chain::import::bootstrap::MAX_STATE_BYTES;
use cl_chain::import::service::MAX_IMPORT_REQUEST_BYTES;
use cl_verify::caps::{MAX_KZG_MESSAGE_BYTES, MAX_MESSAGE_BYTES};
use ethswarm_proto::chain::bootstrap_stream_request_body::Part;
use ethswarm_proto::chain::{BootstrapStreamRequestBody, GossipMessage, ValidateBatch};
use ethswarm_proto::common::{ErrorCode, Hello};
use ethswarm_proto::verify::{
    builder_key_feed_request, pubkey_feed_request, BuilderKeyFeedRequest, PubkeyFeedRequest,
    RecoverCellsRequestBody, VerifyBlsRequestBody, VerifyKzgRequestBody,
};
use ethswarm_proto::FILE_DESCRIPTOR_SET;
use futures::channel::mpsc;
use futures::StreamExt;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use ipc::error::error_from_status;
use ipc::link::Counts;
use ipc::testkit::own_cred;
use ipc::Link;
use prost::encoding;
use prost::Message;
use prost_types::{DescriptorProto, FileDescriptorProto, FileDescriptorSet};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::rc::Rc;
use std::time::Duration;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::yield_now;
use tokio::time::{sleep, timeout};
use tonic::body::Body;
use tonic::transport::server::UdsConnectInfo;
use tonic::{Code, Status};
use tower::ServiceExt;

/// The rest of the input is the HTTP body of the request.
pub const PROTO_RAW_BIT: u8 = 1;
/// The messages are whole frames: the input gives the hello, or leaves it out.
pub const PROTO_GIVEN_BIT: u8 = 2;
/// The bodies are sent as they are, with the generation that they have.
pub const PROTO_GENERATION_BIT: u8 = 4;

/// The request targets, and the package of each.
const PACKAGES: [(&str, &str); 8] = [
    ("proto_chain_request", "ethswarm.chain.v1"),
    ("proto_store_request", "ethswarm.store.v1"),
    ("proto_engine_request", "ethswarm.engine.v1"),
    ("proto_p2p_request", "ethswarm.p2p.v1"),
    ("proto_discv5_request", "ethswarm.discv5.v1"),
    ("proto_sync_request", "ethswarm.sync.v1"),
    ("proto_verify_request", "ethswarm.verify.v1"),
    ("proto_api_request", "ethswarm.api.v1"),
];

/// The messages of one input at most.
const MAX_MESSAGES: usize = 16;
/// The messages of an answer that are read: a watch stream has no end.
const MAX_ANSWERS: usize = 64;
/// How long the harness waits for the next message, on the paused clock. Each deadline of a server
/// is shorter.
const WAIT: Duration = Duration::from_secs(600);
/// The same for a stream that has no end: it is shorter than each period in which a server looks again.
const IDLE: Duration = Duration::from_secs(1);
/// The turns that the tasks of a call get to end, before the clock moves.
const YIELDS: usize = 8;
/// The largest request of a service that sets no cap: the default of tonic.
const DEFAULT_CAP: usize = 4 << 20;
/// The longest anchor state that a start announces, under the 128 MiB of one allocation in a gate run.
const MAX_STATE: u64 = 64 << 20;
/// The finalized epoch of cl-chain in each frame of a key feed.
pub(crate) const FINALIZED: u64 = 1000;

const HELLO: &str = ".ethswarm.common.v1.Hello";

/// Any streamed message of the contract: `oneof frame { Hello hello = 1; <Body> body = 2; }`.
#[derive(Clone, PartialEq, Message)]
struct RawFrame {
    #[prost(oneof = "Kind", tags = "1, 2")]
    kind: Option<Kind>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum Kind {
    #[prost(message, tag = "1")]
    Hello(Hello),
    #[prost(bytes = "vec", tag = "2")]
    Body(Vec<u8>),
}

impl Kind {
    /// The frame as a gRPC message.
    fn wire(self) -> Bytes {
        prefixed(&RawFrame { kind: Some(self) }.encode_to_vec())
    }
}

/// One RPC, from the descriptor set.
struct Call {
    path: String,
    client_streaming: bool,
    server_streaming: bool,
    /// The field of the in-line hello of a server-streaming request.
    hello: Option<u32>,
    /// The field of the server generation in a body.
    generation: Option<u32>,
    /// The largest request message that the service takes.
    cap: usize,
    /// [`WAIT`] or [`IDLE`].
    wait: Duration,
}

/// The message `name` (`.package.Name`) of `files`.
fn message<'a>(files: &[&'a FileDescriptorProto], name: &str) -> &'a DescriptorProto {
    let name = name.rsplit('.').next().unwrap_or(name);
    files
        .iter()
        .flat_map(|file| &file.message_type)
        .find(|message| message.name() == name)
        .unwrap_or_else(|| panic!("no message {name}"))
}

fn calls(package: &str) -> Vec<Call> {
    let set = FileDescriptorSet::decode(FILE_DESCRIPTOR_SET).expect("the descriptor set decodes");
    let files: Vec<_> = set.file.iter().filter(|f| f.package() == package).collect();
    let mut calls = Vec::new();
    for service in files.iter().flat_map(|file| &file.service) {
        for method in &service.method {
            let request = message(&files, method.input_type());
            let hello = request.field.iter().find(|f| f.type_name() == HELLO);
            let body = request.field.iter().find(|f| f.number() == 2);
            let body = body.filter(|_| method.client_streaming());
            let body = body.map(|body| message(&files, body.type_name()));
            let field = |name| {
                let field = body?.field.iter().find(|f| f.name() == name)?;
                Some(field.number() as u32)
            };
            calls.push(Call {
                path: format!("/{package}.{}/{}", service.name(), method.name()),
                client_streaming: method.client_streaming(),
                server_streaming: method.server_streaming(),
                hello: hello
                    .filter(|_| !method.client_streaming())
                    .map(|f| f.number() as u32),
                generation: field("generation"),
                cap: match (service.name(), method.name()) {
                    ("GossipService", _) => MAX_GOSSIP_REQUEST_BYTES,
                    ("ImportService", _) => MAX_IMPORT_REQUEST_BYTES,
                    ("EngineService", _) => cl_engine::server::Limits::default().max_request_bytes,
                    ("DiscoveryService", _) => cl_discv5::server::MAX_REQUEST_BYTES,
                    ("VerifyService", "VerifyKzg" | "RecoverCells") => MAX_KZG_MESSAGE_BYTES,
                    ("VerifyService", _) => MAX_MESSAGE_BYTES,
                    _ => DEFAULT_CAP,
                },
                wait: match method.name() {
                    "Subscribe" | "WatchSubscriptions" | "WatchPeers" => IDLE,
                    _ => WAIT,
                },
            });
        }
    }
    calls.sort_by(|a, b| a.path.cmp(&b.path));
    calls
}

fn package(target: &str) -> &'static str {
    let found = PACKAGES.iter().find(|(name, _)| *name == target);
    found.unwrap_or_else(|| panic!("no target {target}")).1
}

/// Whether `target` is a request target.
pub(crate) fn is_proto_target(target: &str) -> bool {
    PACKAGES.iter().any(|(name, _)| *name == target)
}

/// The request targets.
pub fn proto_targets() -> impl Iterator<Item = &'static str> {
    PACKAGES.iter().map(|(target, _)| *target)
}

/// The path of each RPC of `target`, in the order of the RPC byte.
pub fn proto_rpcs(target: &str) -> Vec<String> {
    calls(package(target)).into_iter().map(|c| c.path).collect()
}

/// A server, and what its inputs share.
struct Server {
    calls: Vec<Call>,
    /// The link whose hello a correct client sends.
    link: Link,
    /// The services for one input. It is called in `runtime`.
    serve: Box<dyn Fn() -> Served>,
    runtime: RefCell<Runtime>,
}

impl Server {
    fn new(package: &str, (link, serve): Started) -> Self {
        Self {
            calls: calls(package),
            link,
            serve,
            runtime: RefCell::new(runtime()),
        }
    }
}

// One server of each package for each thread, which owns it: at the end of a run, `exit` drops the
// thread-locals before LeakSanitizer looks. A crash ends the process without a destructor.
thread_local! {
    static SERVERS: RefCell<BTreeMap<&'static str, Rc<Server>>> = const { RefCell::new(BTreeMap::new()) };
}

fn server(target: &str) -> Rc<Server> {
    let package = package(target);
    let start = || {
        let started = match target {
            "proto_chain_request" => servers::chain(),
            "proto_store_request" => servers::store(STORE_TIMEOUT),
            "proto_engine_request" => servers::engine(),
            "proto_p2p_request" => servers::p2p(),
            "proto_discv5_request" => servers::discv5(),
            "proto_sync_request" => servers::sync(),
            "proto_verify_request" => servers::verify(),
            _ => servers::api(),
        };
        Rc::new(Server::new(package, started))
    };
    SERVERS.with_borrow_mut(|servers| servers.entry(package).or_insert_with(start).clone())
}

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(4)
        .build()
        .expect("a runtime")
}

/// Starts the server of `target`, so that its start is not a part of the first input.
pub fn proto_init(target: &str) {
    server(target);
}

/// What a server answered.
#[derive(Debug)]
pub struct ProtoAnswer {
    /// The gRPC code; `None` for a stream that is still open.
    pub code: Option<Code>,
    /// The `common.v1` code of an error.
    pub error: Option<ErrorCode>,
    /// The messages, in their order.
    pub messages: Vec<Vec<u8>>,
    /// What the link of the server counted for this call.
    pub counts: Counts,
    /// No task of the call was left at the end.
    pub settled: bool,
}

impl ProtoAnswer {
    /// The bodies of a stream.
    pub fn bodies(&self) -> Vec<Vec<u8>> {
        let frames = self.messages.iter().map(|message| frame(message));
        let body = |kind: Kind| match kind {
            Kind::Body(body) => Some(body),
            Kind::Hello(_) => None,
        };
        frames.filter_map(body).collect()
    }
}

fn frame(message: &[u8]) -> Kind {
    let frame = RawFrame::decode(message).expect("an answer of a stream is a frame");
    frame.kind.expect("a frame is a hello or a body")
}

/// A `proto_<svc>_request` target: see the module docs. `None` for an input with no RPC or no flags.
pub fn proto_request(target: &str, data: &[u8]) -> Option<ProtoAnswer> {
    request(&server(target), data)
}

fn request(server: &Server, data: &[u8]) -> Option<ProtoAnswer> {
    let (&[rpc, flags], data) = data.split_first_chunk::<2>()?;
    let call = &server.calls[usize::from(rpc) % server.calls.len()];
    let mut runtime = server.runtime.borrow_mut();
    let answer = runtime.block_on(async {
        let answer = ask(server, call, flags, data).await;
        let settled = settle().await;
        ProtoAnswer { settled, ..answer }
    });
    if !answer.settled {
        *runtime = self::runtime();
    }
    check(call, flags, data, &answer);
    Some(answer)
}

/// Waits until the async tasks of the last call ended, so that none runs in the next input. `false` if
/// one is still there after [`WAIT`]. A read on a blocking thread is not counted: it can still end in
/// the next input, but only its own call has its answer.
async fn settle() -> bool {
    let metrics = Handle::current().metrics();
    for _ in 0..YIELDS {
        if metrics.num_alive_tasks() == 0 {
            return true;
        }
        yield_now().await;
    }
    for _ in 0..WAIT.as_secs() {
        if metrics.num_alive_tasks() == 0 {
            return true;
        }
        sleep(Duration::from_secs(1)).await;
    }
    false
}

/// The messages of an input: see the module docs.
fn split(mut data: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();
    while let Some((len, rest)) = data.split_first_chunk::<2>() {
        if messages.len() == MAX_MESSAGES {
            break;
        }
        let len = match u16::from_le_bytes(*len) {
            u16::MAX => rest.len(),
            len => rest.len().min(len.into()),
        };
        let (message, rest) = rest.split_at(len);
        messages.push(message);
        data = rest;
    }
    messages
}

/// `message` after the length prefix of gRPC.
fn prefixed(message: &[u8]) -> Bytes {
    let len = u32::try_from(message.len()).expect("under 4 GiB");
    [&[0], &len.to_be_bytes()[..], message].concat().into()
}

/// `wire` with the epoch [`FINALIZED`] in each body of a key feed. A message that does not decode here
/// does not decode in cl-verify.
fn pinned(call: &Call, wire: Bytes) -> Bytes {
    let pin = match call.path.rsplit('/').next() {
        Some("PubkeyFeed") => |message: &[u8]| {
            let mut frame = PubkeyFeedRequest::decode(message).ok()?;
            if let Some(pubkey_feed_request::Frame::Body(body)) = &mut frame.frame {
                body.chain_finalized_epoch = FINALIZED;
            }
            Some(frame.encode_to_vec())
        },
        Some("BuilderKeyFeed") => |message: &[u8]| {
            let mut frame = BuilderKeyFeedRequest::decode(message).ok()?;
            if let Some(builder_key_feed_request::Frame::Body(body)) = &mut frame.frame {
                body.chain_finalized_epoch = FINALIZED;
            }
            Some(frame.encode_to_vec())
        },
        _ => return wire,
    };
    let (mut pinned, mut rest) = (Vec::new(), &wire[..]);
    while let Some((&[0, a, b, c, d], tail)) = rest.split_first_chunk::<5>() {
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        let Some((message, tail)) = tail.split_at_checked(len) else {
            break;
        };
        let message = pin(message).map_or_else(|| prefixed(message), |frame| prefixed(&frame));
        pinned.extend(message);
        rest = tail;
    }
    pinned.extend(rest);
    pinned.into()
}

/// `body` with the last deadline that there is, if it has one that is not 0.
fn in_time<M: Message + Default>(body: &[u8], deadline: fn(&mut M) -> &mut u64) -> Vec<u8> {
    let Ok(mut message) = M::decode(body) else {
        return body.to_vec();
    };
    let deadline = deadline(&mut message);
    if *deadline != 0 {
        *deadline = u64::MAX;
    }
    message.encode_to_vec()
}

/// `body` as a correct client sends it on the stream `generation`: see the module docs.
fn correct(call: &Call, body: &[u8], generation: u64) -> Vec<u8> {
    if call.path.ends_with("/Validate") {
        if let Ok(mut batch) = ValidateBatch::decode(body) {
            batch.generation = generation;
            let timed = |message: &&mut GossipMessage| message.received_unix_ms != 0;
            for message in batch.messages.iter_mut().filter(timed) {
                message.received_unix_ms = u64::MAX;
            }
            return batch.encode_to_vec();
        }
    }
    if call.path.ends_with("/BootstrapStream") {
        if let Ok(mut body) = BootstrapStreamRequestBody::decode(body) {
            if let Some(Part::Start(start)) = &mut body.part {
                start.generation = generation;
                if start.state_bytes <= MAX_STATE_BYTES {
                    start.state_bytes = start.state_bytes.min(MAX_STATE);
                }
            }
            return body.encode_to_vec();
        }
    }
    let mut body = match call.path.rsplit('/').next() {
        Some("VerifyBls") => in_time(body, |b: &mut VerifyBlsRequestBody| &mut b.deadline_unix_ms),
        Some("VerifyKzg") => in_time(body, |b: &mut VerifyKzgRequestBody| &mut b.deadline_unix_ms),
        Some("RecoverCells") => in_time(body, |b: &mut RecoverCellsRequestBody| {
            &mut b.deadline_unix_ms
        }),
        _ => body.to_vec(),
    };
    if let Some(field) = call.generation {
        encoding::uint64::encode(field, &generation, &mut body);
    }
    body
}

async fn ask(server: &Server, call: &Call, flags: u8, data: &[u8]) -> ProtoAnswer {
    let before = server.link.metrics().counts();
    let given = flags & PROTO_GIVEN_BIT != 0;
    let messages = split(data);
    let hello = server.link.local();
    let mut sent = Vec::new();
    // The bodies go out after the hello of the server, with its generation.
    let mut later = false;
    if flags & PROTO_RAW_BIT != 0 {
        sent.push(Bytes::copy_from_slice(data));
    } else if !call.client_streaming {
        let mut request = messages.first().map_or_else(Vec::new, |m| m.to_vec());
        if let Some(field) = call.hello.filter(|_| !given) {
            encoding::message::encode(field, &hello, &mut request);
        }
        sent.push(prefixed(&request));
    } else if given {
        sent.extend(messages.iter().map(|message| prefixed(message)));
    } else {
        sent.push(Kind::Hello(hello).wire());
        // cl-engine reads the request of a gated call before it says hello.
        let gated = call.path.ends_with("/ForkchoiceUpdatedGated");
        later = flags & PROTO_GENERATION_BIT == 0 && !gated;
        if !later {
            let bodies = messages.iter().map(|body| Kind::Body(body.to_vec()));
            sent.extend(bodies.map(Kind::wire));
        }
    }

    let (wire, body) = mpsc::unbounded();
    for bytes in sent {
        let bytes = pinned(call, bytes);
        wire.unbounded_send(bytes).expect("the request is open");
    }
    // Without bodies to come, the request ends here.
    let mut later = later.then_some(wire);
    let body = StreamBody::new(body.map(|bytes| Ok::<_, Infallible>(Frame::data(bytes))));
    let mut request = http::Request::post(&call.path)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .body(Body::new(body))
        .expect("a request");
    request.extensions_mut().insert(UdsConnectInfo {
        peer_addr: None,
        peer_cred: Some(own_cred()),
    });

    // A server lives longer than its calls.
    let (routes, _stop) = (server.serve)();
    let _server = routes.clone();
    let response = timeout(WAIT, routes.oneshot(request)).await;
    let response = response
        .expect("the call has an answer")
        .unwrap_or_else(|never| match never {});
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut messages_out = Vec::new();
    let mut status = Status::from_header_map(response.headers());
    let mut reader = Reader {
        body: response.into_body(),
        read: Vec::new(),
        wait: call.wait,
    };
    while status.is_none() && messages_out.len() < MAX_ANSWERS {
        match reader.next().await {
            Next::Message(message) => {
                if let Some(wire) = later.take() {
                    let generation = match frame(&message) {
                        Kind::Hello(hello) => hello.generation,
                        Kind::Body(_) => 0,
                    };
                    for body in &messages {
                        let body = correct(call, body, generation);
                        // The server can have ended the stream already.
                        let _ = wire.unbounded_send(pinned(call, Kind::Body(body).wire()));
                    }
                }
                messages_out.push(message);
            }
            Next::End(end) => status = Some(end),
            Next::Nothing => break,
        }
    }
    let after = server.link.metrics().counts();
    let error = status.as_ref().filter(|s| s.code() != Code::Ok);
    ProtoAnswer {
        code: status.as_ref().map(Status::code),
        error: error.and_then(|s| ErrorCode::try_from(error_from_status(s).code).ok()),
        messages: messages_out,
        counts: Counts {
            contract_violations: after.contract_violations - before.contract_violations,
            version_mismatches: after.version_mismatches - before.version_mismatches,
            digest_mismatches: after.digest_mismatches - before.digest_mismatches,
            ignored: after.ignored - before.ignored,
            accepted: after.accepted - before.accepted,
        },
        settled: false,
    }
}

enum Next {
    Message(Vec<u8>),
    End(Status),
    /// Nothing within the wait of the call.
    Nothing,
}

/// The gRPC messages of a response.
struct Reader {
    body: Body,
    read: Vec<u8>,
    wait: Duration,
}

impl Reader {
    async fn next(&mut self) -> Next {
        loop {
            if let Some(message) = self.message() {
                return Next::Message(message);
            }
            let Ok(next) = timeout(self.wait, self.body.frame()).await else {
                return Next::Nothing;
            };
            let next = next.expect("an answer ends with a status");
            match next.expect("an answer does not break off").into_data() {
                Ok(data) => self.read.extend_from_slice(&data),
                Err(next) => {
                    let trailers = next.into_trailers().expect("data or trailers");
                    let status = Status::from_header_map(&trailers);
                    return Next::End(status.expect("trailers have a status"));
                }
            }
        }
    }

    /// The first whole message of what was read.
    fn message(&mut self) -> Option<Vec<u8>> {
        let (&[compressed, a, b, c, d], rest) = self.read.split_first_chunk::<5>()?;
        assert_eq!(compressed, 0, "no server compresses");
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        let message = rest.get(..len)?.to_vec();
        self.read.drain(..5 + len);
        Some(message)
    }
}

/// What holds for each answer: see the module docs.
fn check(call: &Call, flags: u8, data: &[u8], answer: &ProtoAnswer) {
    let path = &call.path;
    let failed = answer.code.is_some_and(|code| code != Code::Ok);
    if call.server_streaming {
        let mut frames = answer.messages.iter().map(|message| frame(message));
        match frames.next() {
            Some(Kind::Hello(hello)) => assert_ne!(hello.generation, 0, "{path}: the generation"),
            Some(Kind::Body(_)) => panic!("{path}: a stream opens with a hello"),
            None => {}
        }
        assert!(
            frames.all(|frame| matches!(frame, Kind::Body(_))),
            "{path}: only bodies after the hello"
        );
    } else {
        let want = usize::from(answer.code == Some(Code::Ok));
        assert!(answer.code.is_some(), "{path}: a unary call ends");
        assert_eq!(
            answer.messages.len(),
            want,
            "{path}: one answer or an error"
        );
    }

    let refused = failed && answer.messages.len() <= 1;
    if flags & PROTO_RAW_BIT != 0 {
        if let Some((&[0, a, b, c, d], _)) = data.split_first_chunk::<5>() {
            let len = u32::from_be_bytes([a, b, c, d]) as usize;
            assert!(len <= call.cap || refused, "{path}: took {len} bytes");
        }
    } else if flags & PROTO_GIVEN_BIT != 0 && call.client_streaming {
        let first = split(data).first().and_then(|m| RawFrame::decode(*m).ok());
        let opened = first.is_some_and(|frame| matches!(frame.kind, Some(Kind::Hello(_))));
        assert!(opened || refused, "{path}: took a stream without a hello");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seeds;

    /// The time of a read counts from the start of its call on the real clock, however far the paused
    /// clock of the runtime is behind it.
    #[test]
    fn a_read_of_cl_store_starts_its_time_on_the_real_clock() {
        let timeout = Duration::from_secs(1);
        let server = Server::new("ethswarm.store.v1", servers::store(timeout));
        std::thread::sleep(timeout);
        let seeds = seeds::all(&[]);
        let mut columns = seeds.iter().filter(|s| s.target == "proto_store_request");
        let columns = columns.find(|s| s.name == "columns-by-range");
        let answer = request(&server, &columns.expect("the seed").bytes).expect("an answer");
        assert_eq!(answer.code, Some(Code::Ok), "{answer:?}");
        assert_eq!(answer.bodies().len(), servers::COLUMNS.len());
    }

    /// The leak of #1566: `exit` drops the thread-locals before the last check of LeakSanitizer, so a
    /// server that they only point to has no owner then.
    #[test]
    fn a_server_is_dropped_with_its_thread() {
        for target in proto_targets() {
            let start = move || server(target).runtime.borrow().handle().clone();
            let runtime = std::thread::spawn(start).join().expect("the server starts");
            // A runtime that is dropped cancels a new task at once. A leaked one keeps it.
            assert!(runtime.spawn(async {}).is_finished(), "{target}");
        }
    }
}

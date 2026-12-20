//! The `proto_<svc>_request` targets: one gRPC call of an `ethswarm.<svc>.v1` package, in process,
//! through the tonic service of the real server, so the request goes through prost, [`FrameGuard`],
//! the `seq` check, the request fence and the handler, as it does on the socket.
//!
//! [`crate::servers`] says what each server has, and which RPC a request does not get through to.
//! `ethswarm.api.v1` has no target yet.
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
//! For the correct client, a gossip message with a `received_unix_ms` came just now, by any clock, so
//! it has the whole time for its validation. A message with the value 0 is late.
//!
//! What holds for each call: no panic; the server answers; a unary call gets one message or an
//! error; a stream sends its hello first and only once, then bodies; a client stream that does not
//! open with a hello gets an error and no body; and a message that claims more than the cap of its
//! service gets an error.
//!
//! All inputs run in one runtime, and each has servers of its own: the semaphores, the queues and the
//! channels are new, and the stores are only read. After an input, the harness drops the call, stops
//! the servers and waits until no task is left. If one is left, the next input has a new runtime. The
//! clock of the runtime is paused, so a deadline on it costs no time.
//!
//! [`FrameGuard`]: ipc::frame::FrameGuard

use crate::servers::{self, Served, Started, STORE_TIMEOUT};
use bytes::Bytes;
use cl_chain::gossip::server::MAX_GOSSIP_REQUEST_BYTES;
use cl_chain::import::service::MAX_IMPORT_REQUEST_BYTES;
use ethswarm_proto::chain::{GossipMessage, ValidateBatch};
use ethswarm_proto::common::{ErrorCode, Hello};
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
const PACKAGES: [(&str, &str); 2] = [
    ("proto_chain_request", "ethswarm.chain.v1"),
    ("proto_store_request", "ethswarm.store.v1"),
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
            let generation = body.filter(|_| method.client_streaming()).and_then(|body| {
                let body = message(&files, body.type_name());
                body.field.iter().find(|f| f.name() == "generation")
            });
            calls.push(Call {
                path: format!("/{package}.{}/{}", service.name(), method.name()),
                client_streaming: method.client_streaming(),
                server_streaming: method.server_streaming(),
                hello: hello
                    .filter(|_| !method.client_streaming())
                    .map(|f| f.number() as u32),
                generation: generation.map(|f| f.number() as u32),
                cap: match service.name() {
                    "GossipService" => MAX_GOSSIP_REQUEST_BYTES,
                    "ImportService" => MAX_IMPORT_REQUEST_BYTES,
                    _ => DEFAULT_CAP,
                },
                wait: match method.name() {
                    "Subscribe" | "WatchSubscriptions" => IDLE,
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

// One server of each package for each thread. It lives as long as the process: libFuzzer ends it
// without a destructor, so none may be needed.
thread_local! {
    static SERVERS: RefCell<BTreeMap<&'static str, &'static Server>> = const { RefCell::new(BTreeMap::new()) };
}

fn server(target: &str) -> &'static Server {
    let package = package(target);
    let start = || {
        let started = match target {
            "proto_chain_request" => servers::chain(),
            _ => servers::store(STORE_TIMEOUT),
        };
        &*Box::leak(Box::new(Server::new(package, started)))
    };
    SERVERS.with_borrow_mut(|servers| *servers.entry(package).or_insert_with(start))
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
    request(server(target), data)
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
    let mut body = body.to_vec();
    if let Some(field) = call.generation {
        // The last value of a field wins.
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
        later = flags & PROTO_GENERATION_BIT == 0;
        if !later {
            let bodies = messages.iter().map(|body| Kind::Body(body.to_vec()));
            sent.extend(bodies.map(Kind::wire));
        }
    }

    let (wire, body) = mpsc::unbounded();
    for bytes in sent {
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
                        let _ = wire.unbounded_send(Kind::Body(body).wire());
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
}

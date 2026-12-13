//! What each mode of the fixture checkpoint providers serves, read over a raw connection.
//! `cl-sync/tests/checkpoint_providers.rs` runs the real anchor fetch against them.

use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use network_config::digest::{compute_fork_data_root, compute_fork_digest};
use serde_json::Value;
use ssz::Decode;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::time::Duration;
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::{CheckpointServer, Mode, CLOCK};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tree_hash::TreeHash;

/// The roots of the blocks at slots 15 and 16, from `testing/replay/minimal-gloas/export.toml`.
const KAT_BLOCK_15: &str = "0xc5107e6fd6bba60642ccfebacc46efa419a5ed406a0ea995ce35ad29fe78697c";
const KAT_BLOCK_16: &str = "0x80dc3339cb8f475babdf421524ee0233a13f03ff873d225664fce11cb8d08c3a";
/// The fork digest of epoch 0, from the same file.
const KAT_DIGEST: [u8; 4] = [0xab, 0x88, 0x9b, 0x2b];
/// The weak-subjectivity period of the devnet state, by hand from `gloas/weak-subjectivity.md`:
/// 64 validators of 32 ETH make t = 2,048 ETH; delta = 2 * 128 / 3 + 128 / 3 + 2,048 / 32 = 192
/// ETH; 256 + 10 * 2,048 / (2 * 192 * 100) = 256 + 0.
const WS_PERIOD: u64 = 256;

const SSZ: &str = "application/octet-stream";
const FINALITY: &str = "/eth/v1/beacon/states/finalized/finality_checkpoints";
const HEADERS: &str = "/eth/v1/beacon/headers";
const BLOCKS: &str = "/eth/v2/beacon/blocks";
const STATES: &str = "/eth/v2/debug/beacon/states";

struct Reply {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Reply {
    fn content_length(&self) -> usize {
        self.headers["content-length"].parse().unwrap()
    }
}

fn request(path: &str, accept: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nhost: fixture\r\naccept: {accept}\r\nconnection: close\r\n\r\n")
}

/// One GET, read until the server closes the connection.
async fn get(server: &CheckpointServer, path: &str, accept: &str) -> Reply {
    let mut stream = TcpStream::connect(server.addr()).await.unwrap();
    let request = request(path, accept);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
    let mut lines = head.lines();
    let status = lines.next().unwrap().split(' ').nth(1).unwrap();
    Reply {
        status: status.parse().unwrap(),
        headers: lines
            .map(|line| line.split_once(": ").unwrap())
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect(),
        body: raw[end + 4..].to_vec(),
    }
}

async fn json(server: &CheckpointServer, path: &str) -> Value {
    let reply = get(server, path, "application/json").await;
    assert_eq!(reply.status, 200, "{path}");
    assert_eq!(reply.headers["content-type"], "application/json", "{path}");
    serde_json::from_slice(&reply.body).unwrap()
}

async fn ssz(server: &CheckpointServer, path: &str) -> Vec<u8> {
    let reply = get(server, path, SSZ).await;
    assert_eq!(reply.status, 200, "{path}");
    assert_eq!(reply.headers["content-type"], SSZ, "{path}");
    assert_eq!(reply.headers["eth-consensus-version"], "gloas", "{path}");
    assert_eq!(reply.body.len(), reply.content_length(), "{path}");
    reply.body
}

async fn start(mode: Mode) -> CheckpointServer {
    CheckpointServer::start(mode).await.unwrap()
}

/// Provider A on 127.0.0.1 and provider B on ::1.
async fn pair(a: Mode, b: Mode) -> (CheckpointServer, CheckpointServer) {
    let b = CheckpointServer::start_on(Ipv6Addr::LOCALHOST.into(), b).await;
    (start(a).await, b.unwrap())
}

/// What one provider serves, by the requests of the anchor fetch.
struct Served {
    block_root: String,
    /// The `state_root` of its header.
    state_root: String,
    block: SignedBeaconBlock<Minimal>,
    state: BeaconState<Minimal>,
}

/// Reads `server` as the anchor fetch does, and checks all that holds in every mode: one
/// checkpoint at epoch 2, a canonical header that is the block's, the block under its root, and a
/// state that is the block's post-state by its slot and latest header.
async fn read(server: &CheckpointServer) -> Served {
    let finalized = json(server, FINALITY).await["data"]["finalized"].clone();
    assert_eq!(finalized["epoch"], "2");
    let block_root = finalized["root"].as_str().unwrap().to_owned();
    let anchor = server.anchor();
    assert_eq!(anchor.ws_checkpoint(), format!("{block_root}:2"));

    let header = json(server, &format!("{HEADERS}/{block_root}")).await;
    for id in ["finalized".to_owned(), anchor.slot.to_string()] {
        assert_eq!(json(server, &format!("{HEADERS}/{id}")).await, header);
    }
    let header = &header["data"];
    assert_eq!(header["root"], *block_root);
    assert_eq!(header["canonical"], true);
    let message = &header["header"]["message"];
    let state_root = message["state_root"].as_str().unwrap().to_owned();
    assert_eq!(state_root, format!("{:#x}", anchor.state_root));

    let bytes = ssz(server, &format!("{BLOCKS}/{block_root}")).await;
    let block = SignedBeaconBlock::<Minimal>::from_ssz_bytes(&bytes).unwrap();
    let m = &block.message;
    assert_eq!(format!("{:#x}", m.tree_hash_root()), block_root);
    assert_eq!(message["slot"], m.slot.to_string());
    assert_eq!(message["proposer_index"], m.proposer_index.to_string());
    assert_eq!(message["parent_root"], format!("{:#x}", m.parent_root));
    assert_eq!(message["state_root"], format!("{:#x}", m.state_root));
    let body_root = m.body.tree_hash_root();
    assert_eq!(message["body_root"], format!("{body_root:#x}"));

    let bytes = ssz(server, &format!("{STATES}/{state_root}")).await;
    let state = BeaconState::<Minimal>::from_ssz_bytes(&bytes).unwrap();
    assert_eq!(state.slot, m.slot);
    assert_eq!(state.latest_block_header.body_root, body_root);
    assert_eq!(state.latest_block_header.state_root, Root::ZERO);
    Served {
        block_root,
        state_root,
        block,
        state,
    }
}

impl Served {
    /// The root of the state it serves is the one its header and block say.
    fn assert_state_matches(&self) {
        assert_eq!(
            format!("{:#x}", self.state.tree_hash_root()),
            self.state_root
        );
    }

    /// The epoch at [`CLOCK`], by the genesis time of the state (6 s slots, 8 slots an epoch).
    fn clock_epoch(&self) -> u64 {
        (CLOCK - self.state.genesis_time) / 6 / 8
    }

    /// `compute_fork_digest` with the version and the validators root of the state.
    fn fork_digest(&self) -> [u8; 4] {
        let config = pinned_export().unwrap().config;
        let digest = |version, root: Root| -> [u8; 4] {
            let data = compute_fork_data_root(version, &root.0);
            [data[0], data[1], data[2], data[3]]
        };
        // The blob-parameter mask is the same for each version and root.
        let root = Root::repeat_byte(0x42);
        let devnet = compute_fork_digest(&config, &root.0, 2).unwrap();
        let base = digest([7, 0, 0, 1], root);
        let served = digest(
            self.state.fork.current_version,
            self.state.genesis_validators_root,
        );
        std::array::from_fn(|i| served[i] ^ base[i] ^ devnet[i])
    }
}

#[tokio::test]
async fn match_serves_the_devnet_anchor_on_both_providers() {
    let (a, b) = pair(Mode::Match, Mode::Match).await;
    assert_ne!(a.addr().ip(), b.addr().ip());
    let (from_a, from_b) = (read(&a).await, read(&b).await);
    assert_eq!(from_a.block_root, KAT_BLOCK_16);
    from_a.assert_state_matches();
    assert_eq!(from_a.clock_epoch(), 4);
    assert_eq!(from_a.fork_digest(), KAT_DIGEST);
    assert_eq!(from_b.block_root, from_a.block_root);
    assert_eq!(from_b.block, from_a.block);
    assert_eq!(from_b.state, from_a.state);
}

#[tokio::test]
async fn mismatch_block_root_serves_another_consistent_block() {
    let (a, b) = pair(Mode::Match, Mode::MismatchBlockRoot).await;
    let (a, b) = (read(&a).await, read(&b).await);
    assert_ne!(b.block_root, a.block_root);
    assert_eq!(b.block.message.slot, a.block.message.slot);
    assert_eq!(b.block.message.parent_root, a.block.message.parent_root);
    b.assert_state_matches();
}

#[tokio::test]
async fn mismatch_state_root_serves_a_state_the_header_does_not_name() {
    let (a, b) = pair(Mode::Match, Mode::MismatchStateRoot).await;
    let (a, b) = (read(&a).await, read(&b).await);
    assert_eq!(b.block_root, a.block_root);
    assert_eq!(b.state_root, a.state_root);
    assert_eq!(b.block, a.block);
    assert_ne!(b.state.tree_hash_root(), a.state.tree_hash_root());
}

#[tokio::test]
async fn stale_is_past_the_weak_subjectivity_period_by_the_given_epochs() {
    for epochs_past in [0, 1, 1000] {
        let mode = Mode::Stale { epochs_past };
        let (a, b) = pair(mode, mode).await;
        let (a, b) = (read(&a).await, read(&b).await);
        a.assert_state_matches();
        assert_eq!(a.state.slot / 8, 2);
        assert_eq!(a.clock_epoch(), 2 + WS_PERIOD + epochs_past);
        assert_eq!(b.block_root, a.block_root, "two stale providers must agree");
    }
    // A genesis before 1970 has no `genesis_time`.
    for epochs_past in [CLOCK, u64::MAX] {
        let started = CheckpointServer::start(Mode::Stale { epochs_past }).await;
        let kind = started.err().map(|e| e.kind());
        assert_eq!(kind, Some(std::io::ErrorKind::InvalidInput));
    }
}

#[tokio::test]
async fn wrong_network_serves_another_genesis_validators_root_value() {
    let served = read(&start(Mode::WrongNetwork).await).await;
    served.assert_state_matches();
    assert_ne!(
        served.state.genesis_validators_root,
        Root::repeat_byte(0x42)
    );
    assert_eq!(served.state.fork.current_version, [7, 0, 0, 1]);
}

#[tokio::test]
async fn wrong_fork_digest_serves_the_network_with_another_fork_version() {
    let served = read(&start(Mode::WrongForkDigest).await).await;
    served.assert_state_matches();
    assert_eq!(
        served.state.genesis_validators_root,
        Root::repeat_byte(0x42)
    );
    assert_ne!(served.fork_digest(), KAT_DIGEST);
}

#[tokio::test]
async fn oversize_serves_a_state_of_the_given_length() {
    // Not a multiple of any chunk size.
    const BYTES: u64 = (3 << 20) + 1;
    let server = start(Mode::Oversize { bytes: BYTES }).await;
    let root = server.anchor().state_root;
    let state = ssz(&server, &format!("{STATES}/{root:#x}")).await;
    assert_eq!(state.len() as u64, BYTES);
    assert_eq!(server.anchor().ws_checkpoint(), format!("{KAT_BLOCK_16}:2"));
    let block = ssz(&server, &format!("{BLOCKS}/{KAT_BLOCK_16}")).await;
    SignedBeaconBlock::<Minimal>::from_ssz_bytes(&block).unwrap();
}

/// On the paused clock only the server's own pauses take time.
#[tokio::test(start_paused = true)]
async fn slow_serves_both_bodies_at_the_given_rate() {
    const RATE: u64 = 1000;
    let honest = start(Mode::Match).await;
    let slow = start(Mode::Slow { bytes_per_s: RATE }).await;
    let anchor = slow.anchor();
    for path in [
        format!("{BLOCKS}/{:#x}", anchor.block_root),
        format!("{STATES}/{:#x}", anchor.state_root),
    ] {
        let expected = ssz(&honest, &path).await;
        let began = tokio::time::Instant::now();
        assert_eq!(ssz(&slow, &path).await, expected);
        let took = began.elapsed();
        let at_rate = Duration::from_millis(expected.len() as u64 * 1000 / RATE);
        assert!(took >= at_rate, "{path}: {took:?} < {at_rate:?}");
        assert!(took < at_rate * 11 / 10, "{path}: {took:?}, {at_rate:?}");
    }
    let stopped = CheckpointServer::start(Mode::Slow { bytes_per_s: 0 }).await;
    let kind = stopped.err().map(|e| e.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::InvalidInput));
}

#[tokio::test]
async fn drop_mid_stream_closes_after_half_of_each_body() {
    let (honest, faulty) = pair(Mode::Match, Mode::DropMidStream).await;
    let anchor = faulty.anchor();
    for path in [
        format!("{BLOCKS}/{:#x}", anchor.block_root),
        format!("{STATES}/{:#x}", anchor.state_root),
    ] {
        let whole = ssz(&honest, &path).await;
        let cut = get(&faulty, &path, SSZ).await;
        assert_eq!(cut.status, 200);
        assert_eq!(cut.content_length(), whole.len(), "{path}");
        assert_eq!(cut.body, whole[..whole.len() / 2], "{path}");
    }
    json(&faulty, FINALITY).await;
}

#[tokio::test]
async fn empty_boundary_serves_the_block_before_an_empty_epoch_start() {
    let server = start(Mode::EmptyBoundary).await;
    let served = read(&server).await;
    assert_eq!(served.block_root, KAT_BLOCK_15);
    assert_eq!(served.block.message.slot, 15);
    served.assert_state_matches();
    for path in [format!("{HEADERS}/16"), format!("{BLOCKS}/16")] {
        assert_eq!(get(&server, &path, SSZ).await.status, 404, "{path}");
    }
    // The checkpoint state: the same block, one empty slot later.
    let bytes = ssz(&server, &format!("{STATES}/finalized")).await;
    let boundary = BeaconState::<Minimal>::from_ssz_bytes(&bytes).unwrap();
    assert_eq!(boundary.slot, 16);
    assert_eq!(
        format!("{:#x}", boundary.latest_block_header.tree_hash_root()),
        KAT_BLOCK_15,
        "process_slot fills in the state root of the block"
    );
    let root = boundary.tree_hash_root();
    assert_ne!(format!("{root:#x}"), served.state_root);
    for id in ["16".to_owned(), format!("{root:#x}")] {
        assert_eq!(ssz(&server, &format!("{STATES}/{id}")).await, bytes, "{id}");
    }
}

#[tokio::test]
async fn non_empty_boundary_serves_the_block_at_the_epoch_start() {
    let server = start(Mode::NonEmptyBoundary).await;
    let served = read(&server).await;
    assert_eq!(served.block_root, KAT_BLOCK_16);
    assert_eq!(served.block.message.slot, 16);
    served.assert_state_matches();
    let by_root = ssz(&server, &format!("{STATES}/{}", served.state_root)).await;
    for id in ["finalized", "16"] {
        let state = ssz(&server, &format!("{STATES}/{id}")).await;
        assert_eq!(state, by_root, "{id}");
    }
}

#[tokio::test]
async fn refuses_what_it_does_not_serve() {
    let server = start(Mode::Match).await;
    for path in [
        "/",
        "/eth/v1/beacon/headers/15",
        "/eth/v2/beacon/blocks/head",
    ] {
        let reply = get(&server, path, SSZ).await;
        assert_eq!(reply.status, 404, "{path}");
        let error: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error["code"], 404, "{path}");
    }
    let state = format!("{STATES}/finalized");
    let reply = get(&server, &state, "application/json").await;
    assert_eq!(reply.status, 406);
}

#[tokio::test]
async fn listens_on_loopback_only() {
    let any: IpAddr = Ipv4Addr::UNSPECIFIED.into();
    let started = CheckpointServer::start_on(any, Mode::Match).await;
    let kind = started.err().map(|e| e.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::InvalidInput));
}

#[tokio::test]
async fn stop_closes_one_provider_and_its_connections() {
    let (a, b) = pair(Mode::Oversize { bytes: 1 << 40 }, Mode::Match).await;
    let addr = a.addr();
    let mut open = TcpStream::connect(addr).await.unwrap();
    let path = format!("{STATES}/finalized");
    open.write_all(request(&path, SSZ).as_bytes())
        .await
        .unwrap();
    open.read_exact(&mut [0; 12]).await.unwrap();
    a.stop().await;
    let refused = TcpStream::connect(addr).await.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    // The rest of the open transfer ends early, by a close or a reset.
    let mut buffer = vec![0; 1 << 20];
    while matches!(open.read(&mut buffer).await, Ok(n) if n > 0) {}
    assert_eq!(read(&b).await.block_root, KAT_BLOCK_16);
}

/// Set for the child process of [`oversize_streams_lazily`]: the length of its state.
const CHILD_BYTES: &str = "TESTKIT_CHECKPOINT_SERVER_OVERSIZE_BYTES";

/// The server process of [`oversize_streams_lazily`], which runs this test alone in a child. It
/// serves until its stdin closes. Without [`CHILD_BYTES`] there is nothing to do.
#[tokio::test]
async fn oversize_server_process() {
    let Ok(bytes) = std::env::var(CHILD_BYTES) else {
        return;
    };
    let bytes = bytes.parse().unwrap();
    let server = start(Mode::Oversize { bytes }).await;
    println!("\nlistening {}", server.addr());
    let _ = tokio::io::stdin().read(&mut [0]).await;
}

/// The resident memory of process `pid`, in bytes. `ps` counts in KiB on Linux and on macOS.
fn rss(pid: u32) -> u64 {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    text.trim().parse::<u64>().expect("ps must give the RSS") * 1024
}

/// The client stops after each 128 MiB to read the server's RSS, so a server that makes the body
/// before it sends it, or ahead of the client, holds it at that time.
#[test]
fn oversize_streams_lazily() {
    const BYTES: u64 = 2 << 30;
    const LIMIT: u64 = 64 << 20;
    const STEP: u64 = 128 << 20;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "oversize_server_process", "--nocapture"])
        .env(CHILD_BYTES, BYTES.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let addr: SocketAddr = lines
        .find_map(|line| Some(line.unwrap().strip_prefix("listening ")?.parse().unwrap()))
        .expect("the child must listen");

    let mut stream = BufReader::new(std::net::TcpStream::connect(addr).unwrap());
    let request = request(&format!("{STATES}/finalized"), SSZ);
    stream.get_mut().write_all(request.as_bytes()).unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut head).unwrap(), 0, "{head}");
    }
    assert!(
        head.contains(&format!("content-length: {BYTES}\r\n")),
        "{head}"
    );

    let mut buffer = vec![0; 1 << 20];
    let (mut received, mut peak) = (0, 0);
    while received < BYTES {
        let n = stream.read(&mut buffer).unwrap() as u64;
        assert_ne!(n, 0, "the body ended after {received} bytes");
        if received / STEP != (received + n) / STEP {
            let now = rss(child.id());
            peak = peak.max(now);
            assert!(now < LIMIT, "RSS {now} after {received} bytes");
        }
        received += n;
    }
    assert_eq!(received, BYTES);
    println!("peak RSS of the server: {} KiB", peak / 1024);
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

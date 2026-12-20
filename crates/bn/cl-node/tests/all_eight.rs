//! `cl-node launch --foreground` as root with the eight real services, each as the user of its unit.
//!
//! It needs no network, no anchor and no execution client: cl-engine is ready only once an execution
//! client answered, so the test answers as one ([`execution_client`]).
//!
//! The services read `/etc/ethswarm` and write `/var/lib/ethswarm-*`, so the test runs only in a
//! throwaway container: CI's root-tests job, which makes the users and sets `ETHSWARM_BN_BIN_DIR` to
//! the directory of the built services. Without that variable it is skipped, or fails
//! with `ETHSWARM_ROOT_TESTS=1`, which that job sets.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{chown, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The start order of `launch`.
const SERVICES: [&str; 8] = [
    "verify", "engine", "chain", "store", "discv5", "p2p", "sync", "api",
];

const CONFIG: &str = "/etc/ethswarm";

/// The node ID of the secret key 1: keccak256 of the secp256k1 generator.
const NODE_ID: &str = "0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf";

/// Sepolia's genesis time and genesis validators root, which a genesis state starts with.
const GENESIS_TIME: u64 = 1_655_733_600;
const GENESIS_VALIDATORS_ROOT: &str =
    "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078";

/// The id of `name` in `/etc/passwd` or `/etc/group`.
fn id(file: &str, name: &str) -> u32 {
    let table = fs::read_to_string(file).unwrap();
    let entry = table.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(name)).then(|| fields.nth(1).unwrap().parse().unwrap())
    });
    entry.unwrap_or_else(|| panic!("no {name} in {file}"))
}

fn uid(svc: &str) -> u32 {
    id("/etc/passwd", &format!("ethswarm-{svc}"))
}

fn gid(svc: &str) -> u32 {
    id("/etc/group", &format!("ethswarm-{svc}"))
}

fn hex(text: &str) -> Vec<u8> {
    let digit = |i: usize| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(digit).collect()
}

/// Writes root's file `name` below [`CONFIG`].
fn write(name: &str, mode: u32, content: impl AsRef<[u8]>) {
    let path = Path::new(CONFIG).join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

fn make_dir(path: &str, mode: u32, owner: u32, group: u32) {
    fs::create_dir(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    chown(path, Some(owner), Some(group)).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// `[methods]` lines that give each of `methods` of `service` to `callers`.
fn methods(service: &str, methods: &[&str], callers: &[&str]) -> String {
    let line = |method: &&str| format!("\"/ethswarm.{service}/{method}\" = {callers:?}\n");
    methods.iter().map(line).collect()
}

/// The config of `svc`: what each has, its `callers` and their `methods`, and its own `table`.
fn config(svc: &str, metrics_port: u16, callers: &[(&str, u32)], methods: &str, table: &str) {
    let callers: String = callers
        .iter()
        .map(|(name, uid)| format!("{name} = {uid}\n"))
        .collect();
    let text = format!(
        "network_dir = \"{CONFIG}/network\"\nmetrics_port = {metrics_port}\n\
         [socket]\ngroup = {}\n[callers]\n{callers}[methods]\n{methods}{table}",
        gid(svc)
    );
    write(&format!("cl-{svc}.toml"), 0o644, text);
}

/// Everything below `/etc/ethswarm`: the network, the credentials and the config of each service.
fn write_config(execution_client: &str) {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let copy = |from: &str, to: &str| write(to, 0o644, fs::read(repo.join(from)).unwrap());
    make_dir(CONFIG, 0o755, 0, 0);
    make_dir(&format!("{CONFIG}/network"), 0o755, 0, 0);
    make_dir(&format!("{CONFIG}/credentials"), 0o700, 0, 0);
    copy(
        "crates/common/network-config/networks/sepolia/config.yaml",
        "network/config.yaml",
    );
    copy(
        "crates/bn/crypto-kzg/data/trusted_setup_4096.json",
        "trusted_setup_4096.json",
    );
    copy("crates/bn/cl-p2p/gossip-topics.toml", "gossip-topics.toml");
    let mut genesis = GENESIS_TIME.to_le_bytes().to_vec();
    genesis.extend(hex(GENESIS_VALIDATORS_ROOT));
    write("network/genesis.ssz", 0o644, genesis);
    write("credentials/jwt", 0o600, "11".repeat(32));
    let mut key = [0u8; 32];
    key[31] = 1;
    write("credentials/nodekey", 0o600, key);

    let [verify, engine, chain, store, discv5, p2p, sync, api] = SERVICES.map(uid);
    config(
        "engine",
        9104,
        &[("cl-chain", chain)],
        &methods(
            "engine.v1.EngineService",
            &["OpenSession", "NewPayload", "ForkchoiceUpdatedGated"],
            &["cl-chain"],
        ),
        &format!("[engine]\nurl = \"{execution_client}\"\n"),
    );
    let chain_methods = [
        methods(
            "chain.v1.ReqRespService",
            &[
                "GetStatus",
                "BlocksByRange",
                "BlocksByRoot",
                "PayloadEnvelopesByRange",
                "PayloadEnvelopesByRoot",
                "DataColumnsByRange",
                "DataColumnsByRoot",
            ],
            &["cl-p2p"],
        ),
        methods(
            "chain.v1.GossipService",
            &["WatchSubscriptions", "Validate"],
            &["cl-p2p"],
        ),
        methods(
            "chain.v1.EventsService",
            &["Subscribe"],
            &["cl-store", "cl-api"],
        ),
        methods(
            "chain.v1.ImportService",
            &["BootstrapStream", "ImportBatch"],
            &["cl-sync"],
        ),
        methods(
            "chain.v1.ImportService",
            &["GetChainStatus"],
            &["cl-sync", "cl-api"],
        ),
        methods(
            "chain.v1.QueryService",
            &["GetStateSummary", "NoteNodeValidators"],
            &["cl-api"],
        ),
    ];
    config(
        "chain",
        9102,
        &[
            ("cl-p2p", p2p),
            ("cl-store", store),
            ("cl-sync", sync),
            ("cl-api", api),
        ],
        &chain_methods.concat(),
        &format!(
            "[chain]\nmode = \"node\"\nnode_id = \"{NODE_ID}\"\n\
             verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"\nverify_uid = {verify}\n\
             [chain.engine]\nuid = {engine}\n"
        ),
    );
    config(
        "store",
        9106,
        &[("cl-api", api), ("cl-sync", sync), ("cl-p2p", p2p)],
        &methods(
            "store.v1.StoreService",
            &[
                "GetBlock",
                "GetState",
                "GetValidators",
                "GetStateSsz",
                "GetDataColumns",
                "GetPayloadEnvelope",
                "GetBlocksByRange",
                "GetDataColumnsByRange",
                "GetChainHead",
                "GetBlocksByHead",
                "GetBlocksByRoot",
                "GetEnvelopesByRange",
                "GetEnvelopesByRoot",
            ],
            &["cl-api", "cl-sync", "cl-p2p"],
        ),
        &format!(
            "[store]\nstore_dir = \"/var/lib/ethswarm-chain/store\"\n\
             columns_dir = \"/var/lib/ethswarm-chain/columns/env\"\nchain_uid = {chain}\n"
        ),
    );
    config(
        "discv5",
        9103,
        &[("cl-p2p", p2p)],
        &methods(
            "discv5.v1.DiscoveryService",
            &[
                "WatchPeers",
                "GetLocalEnr",
                "FindPeers",
                "UpdateEnr",
                "SetBannedNodes",
            ],
            &["cl-p2p"],
        ),
        "[discv5]\nmode = \"local\"\nbootnodes = []\nlisten_ip = \"127.0.0.1\"\n",
    );
    let p2p_methods = [
        methods(
            "p2p.v1.NetworkService",
            &[
                "ListPeers",
                "RequestBlocksByRange",
                "RequestPayloadEnvelopesByRange",
                "RequestDataColumnsByRange",
                "ReportPeer",
            ],
            &["cl-sync"],
        ),
        methods(
            "p2p.v1.NetworkService",
            &[
                "RequestBlocksByRoot",
                "RequestDataColumnsByRoot",
                "RequestPayloadEnvelopesByRoot",
                "ConfirmDataColumns",
                "DisconnectPeer",
            ],
            &["cl-chain"],
        ),
    ];
    config(
        "p2p",
        9101,
        &[("cl-chain", chain), ("cl-sync", sync)],
        &p2p_methods.concat(),
        &format!(
            "[p2p]\nlisten = [\"/ip4/127.0.0.1/tcp/0\"]\nmode = \"local\"\nchain_uid = {chain}\n\
             discv5_uid = {discv5}\nstore_socket = \"/run/ethswarm/cl-store/cl-store.sock\"\n\
             store_uid = {store}\nserve_envelopes = true\n"
        ),
    );
    config(
        "sync",
        9108,
        &[("cl-api", api)],
        &methods(
            "sync.v1.SyncService",
            &["GetSyncProgress", "StartBackfill"],
            &["cl-api"],
        ),
        &format!("[sync]\nchain_uid = {chain}\np2p_uid = {p2p}\n"),
    );
    // cl-node itself is the caller of cl-api, as root.
    config(
        "api",
        9105,
        &[("supervisor", 0)],
        &methods("api.v1.ApiService", &["GetHealth"], &["supervisor"]),
        &format!(
            "[api]\nhttp_listen = \"127.0.0.1:0\"\nchain_uid = {chain}\n\
             store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"\nstore_uid = {store}\n"
        ),
    );
}

/// What `StateDirectory=` and the `ExecStartPre=` lines of the units make.
fn make_state_dirs() {
    let chain = "/var/lib/ethswarm-chain";
    let envs = gid("chain-store");
    make_dir(chain, 0o710, uid("chain"), gid("chain"));
    make_dir(&format!("{chain}/store"), 0o700, uid("chain"), envs);
    make_dir(&format!("{chain}/columns"), 0o710, uid("chain"), envs);
    for svc in ["verify", "discv5", "p2p", "sync"] {
        let dir = format!("/var/lib/ethswarm-{svc}");
        make_dir(&dir, 0o700, uid(svc), gid(svc));
    }
}

/// Answers the requests of one connection: each with the two Engine API methods that cl-engine needs,
/// which is the result of `engine_exchangeCapabilities`.
fn answer(stream: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    loop {
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            let line = line.trim().to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let body = String::from_utf8(body).unwrap();
        let (_, id) = body.split_once("\"id\":").expect("a request id");
        let id: String = id.chars().take_while(char::is_ascii_digit).collect();
        let result = r#"["engine_newPayloadV5","engine_forkchoiceUpdatedV4"]"#;
        let body = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#);
        write!(
            writer,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )?;
    }
}

/// Serves [`answer`] on loopback until the test ends; returns its URL.
fn execution_client() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(|| answer(stream.unwrap()));
        }
    });
    url
}

/// cl-node, killed with its services if the test fails.
struct Node {
    child: Child,
    stderr: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Node {
    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap()
    }

    /// The rest of each line of cl-node itself that starts with `prefix`.
    fn said(&self, prefix: &str) -> Vec<String> {
        let prefix = format!("cl-node: {prefix}");
        let said = self.stderr();
        said.lines()
            .filter_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .collect()
    }

    /// Waits until `done`, at most `limit`.
    fn until(&mut self, what: &str, limit: Duration, done: impl Fn(&mut Self) -> bool) {
        let deadline = Instant::now() + limit;
        while !done(self) {
            let late = Instant::now() > deadline;
            let ended = self.child.try_wait().unwrap();
            assert!(
                !late && (ended.is_none() || done(self)),
                "{what}: late {late}, cl-node {ended:?}\n{}",
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The numbers of the line `key` of `/proc/<pid>/status`.
fn status(pid: &str, key: &str) -> Vec<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix(key)).unwrap();
    line.split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect()
}

#[test]
fn starts_all_eight() {
    let Some(bin_dir) = std::env::var_os("ETHSWARM_BN_BIN_DIR") else {
        let required = std::env::var("ETHSWARM_ROOT_TESTS").is_ok_and(|v| v == "1");
        assert!(!required, "ETHSWARM_ROOT_TESTS=1 needs ETHSWARM_BN_BIN_DIR");
        eprintln!("starts_all_eight: skipped (ETHSWARM_BN_BIN_DIR is not set)");
        return;
    };
    assert!(
        rustix::process::geteuid().is_root(),
        "ETHSWARM_BN_BIN_DIR needs root"
    );
    assert!(
        !Path::new(CONFIG).exists(),
        "{CONFIG} exists: run this in a throwaway container only"
    );
    write_config(&execution_client());
    make_state_dirs();

    let dir = tempfile::tempdir().unwrap();
    let stderr = dir.path().join("stderr");
    let child = Command::new(env!("CARGO_BIN_EXE_cl-node"))
        .args(["launch", "--foreground", "--network", "sepolia"])
        .args(["--ready-timeout", "120", "--stop-grace", "30", "--bin-dir"])
        .arg(bin_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let mut node = Node { child, stderr };

    // cl-node prints it after READY=1 of each service and the GetHealth of cl-api.
    let connected = |n: &mut Node| n.said("cl-api is connected to cl-chain").len() == 1;
    node.until("the start", Duration::from_secs(600), connected);
    let started: Vec<(String, String)> = node
        .said("started cl-")
        .iter()
        .map(|line| {
            let (svc, pid) = line.split_once(" (pid ").unwrap();
            (svc.to_owned(), pid.trim_end_matches(')').to_owned())
        })
        .collect();
    let order: Vec<&str> = started.iter().map(|(svc, _)| svc.as_str()).collect();
    assert_eq!(order, SERVICES);
    for (svc, pid) in &started {
        assert_eq!(status(pid, "Uid:"), [uid(svc); 4], "{svc}");
        assert_eq!(status(pid, "Gid:"), [gid(svc); 4], "{svc}");
        assert!(!status(pid, "Groups:").contains(&0), "{svc}");
    }

    let pid = rustix::process::Pid::from_child(&node.child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let ended = |n: &mut Node| n.child.try_wait().unwrap().is_some();
    node.until("the stop", Duration::from_secs(300), ended);
    let code = node.child.wait().unwrap().code();
    assert_eq!(code, Some(0), "{}", node.stderr());
    let mut reversed = SERVICES;
    reversed.reverse();
    assert_eq!(node.said("stopping cl-"), reversed);
    assert!(!node.stderr().contains("SIGKILL"), "{}", node.stderr());
    for (svc, pid) in &started {
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "{svc}");
    }
}

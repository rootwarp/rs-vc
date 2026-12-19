//! `devnet-probe`: the probe's discovery, transport, Status and range checks against the
//! reference CLs of a local Kurtosis devnet.
//!
//! ```text
//! devnet-probe <discover|connect|status|fetch-epoch|all>
//!              (--network-dir DIR | --config PATH [--genesis PATH])
//!              [--api URL]... [--peer MULTIADDR]... [--enr ENR]... [--bootnode ENR]...
//!              [--discv5-listen IP:PORT] [--discover-secs N] [--connect-secs N]
//!              [--status-secs N] [--hold-secs N] [--ping-secs N] [--fetch-secs N] [--epoch N]
//! devnet-probe serve (--network-dir DIR | --config PATH [--genesis PATH]) --api URL...
//!              --peer MULTIADDR... --columns-dir DIR --socket-dir DIR --verify-socket PATH
//!              [--verify-uid UID] [--listen MULTIADDR]... [--serve-secs N]
//!              [--answer-prefix-v4 BITS] [--answer-prefix-v6 BITS]
//! devnet-probe answers (--network-dir DIR | --config PATH [--genesis PATH])
//!              --probe MULTIADDR --columns-dir DIR --node-id 0x<64 hex> [--behind-slots N]
//! devnet-probe --help
//! ```
//!
//! Each check prints one `PASS` or `FAIL` line per thing it judged and a summary line, and the
//! run ends with one `verdict:` line (`devnet_probe::report`). The checks are in
//! `devnet_probe`: `discover`, `connect`, `status` and `fetch-epoch`; `all` runs the
//! four in that order. `serve` (`devnet_probe::serve`) runs on its own: it stores our custody
//! columns from gossip and serves them, then checks its answers against its store. `answers`
//! (`devnet_probe::answers`) asks a probe that runs as its units for its custody columns, as
//! a peer would, and judges the answers against the store it serves from. A `setup` check runs first: the config parses, and the genesis (from the
//! genesis state and every `--api`) is one, and for the checks that dial, every `--api`'s node
//! is one of the `--peer`s.
//!
//! Exit codes: 0 every check passed, 1 a check failed, 2 usage (an `--api` node no `--peer`
//! names included), 3 diagnostic: every check passed, but `status` held less than
//! [`status::ACCEPTANCE_HOLD`], so it printed `DIAGNOSTIC` instead of `PASS`.
//!
//! A recorded deviation (a `connect` peer on mplex, which offers no yamux) is still a pass and
//! exits 0, but the check's summary and the verdict name it:
//! `verdict: PASS (2/2 checks; 1 recorded deviation: connect mplex)`.
//!
//! The report lines go to stdout. Logs are svc-runtime's JSON lines on stderr, at INFO,
//! through its bounded writer, and a usage error's plain text goes through the same queue: a
//! stderr nobody reads drops lines instead of blocking the probe, and every exit waits for the
//! queue at most [`LOG_FLUSH_DEADLINE`]. If that writer cannot start, the probe exits at once
//! with [`EXIT_NO_LOG_WRITER`](svc_runtime::telemetry::EXIT_NO_LOG_WRITER) (71), writing
//! nothing.

use cl_chain::probe::BeaconApi;
use cl_chain::verify::client::KzgClient;
use cl_discv5::enr::{Enr, EnrFields};
use cl_p2p::gossip::capture_tap;
use cl_p2p::m2a_session::PinnedPeer;
use cl_p2p::rpc::answer_bucket::AnswerPrefixes;
use consensus_types::primitives::U256;
use consensus_types::{EthSpec, Mainnet, Minimal};
use devnet_probe::answers::{self, AnswersPlan};
use devnet_probe::api::{ProbeApi, DEFAULT_API_TIMEOUT};
use devnet_probe::connect::{self, ConnectPlan};
use devnet_probe::devnet::{is_devnet_ip, parse_peer, read_config, read_genesis, Devnet, Preset};
use devnet_probe::discover::{self, DiscoverPlan};
use devnet_probe::fetch::{self, FetchPlan};
use devnet_probe::ours::{Clock, DEFAULT_REFRESH_INTERVAL};
use devnet_probe::report::{verdict, Check, Outcome};
use devnet_probe::serve::{self, ServePlan};
use devnet_probe::status::{self, StatusPlan};
use libp2p::{Multiaddr, PeerId};
use network_config::{Epoch, Genesis};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use svc_runtime::lifecycle::LOG_FLUSH_DEADLINE;
use svc_runtime::telemetry::{flush_logs, init_binary_tracing, queue_stderr};
use testkit::collector::ReferenceApiUrl;
use tracing::level_filters::LevelFilter;

const USAGE: &str = "\
usage: devnet-probe <discover|connect|status|fetch-epoch|all>
                    (--network-dir DIR | --config PATH [--genesis PATH])
                    [--api URL]... [--peer MULTIADDR]... [--enr ENR]... [--bootnode ENR]...
                    [--discv5-listen IP:PORT] [--discover-secs N] [--connect-secs N]
                    [--status-secs N] [--hold-secs N] [--ping-secs N] [--fetch-secs N]
                    [--epoch N]
       devnet-probe serve (--network-dir DIR | --config PATH [--genesis PATH]) --api URL...
                    --peer MULTIADDR... --columns-dir DIR --socket-dir DIR
                    --verify-socket PATH [--verify-uid UID] [--listen MULTIADDR]...
                    [--serve-secs N] [--answer-prefix-v4 BITS] [--answer-prefix-v6 BITS]
       devnet-probe answers (--network-dir DIR | --config PATH [--genesis PATH])
                    --probe MULTIADDR --columns-dir DIR --node-id 0x<64 hex>
                    [--behind-slots N]
       devnet-probe --help";
const HELP: &str = "\
Check our probe against the reference CLs of a local devnet. Every address must be local
(loopback, private, link-local, CGNAT, IPv6 unique-local): the probe talks to a local devnet
only.

  discover      our discv5 (local mode: it queries local addresses only), seeded with
                --bootnode, must find every reference CL's record (--enr, and the ENR of
                every --api's /eth/v1/node/identity)
  connect       each --peer: TCP, Noise XX (the peer ID) and the muxer, which must be yamux
                (mplex passes, as a recorded deviation, for a peer that refuses yamux and
                then answers our identify over mplex)
  status        each --peer: our Status v2 answered, its Status answered, then the
                connection held --hold-secs with a Ping every --ping-secs and no Goodbye
  fetch-epoch   a finalized epoch by BlocksByRange v2 from the --peers; every slot's root
                must equal the first --api's /eth/v1/beacon/blocks/{slot}/root (404: empty)
  all           the four, in that order
  serve         store our custody columns from the --peers' gossip (the first --api vouches
                for each block root, cl-verify at --verify-socket checks the cells) and serve
                them by DataColumnSidecarsByRange/ByRoot for --serve-secs, cl-p2p asking
                cl-chain over cl-chain's socket under --socket-dir; then ask ourselves for
                them as a peer would: every answer must be what the store holds
  answers       ask a probe that runs as its units (--probe) for its custody columns of
                --node-id, as a peer would, by range from its Status's earliest_available_slot
                to --behind-slots before the clock, and by root: every answer must be what its
                store (--columns-dir, opened read-only) holds

  --network-dir DIR      the devnet's genesis data: DIR/config.yaml and DIR/genesis.ssz
  --config PATH          the devnet's config.yaml (PRESET_BASE picks the preset)
  --genesis PATH         the genesis state (genesis.ssz): genesis time and validators root
  --api URL              a reference CL's beacon API, http:// to a loopback host; repeatable.
                         The first is the reference: our Status, finality and the roots.
                         For connect, status and fetch-epoch, every --api's node must be
                         one of the --peers (exit 2 otherwise)
  --peer MULTIADDR       a reference CL, /ip4/<ip>/tcp/<port>/p2p/<peer id>; repeatable
  --enr ENR              a reference CL's record (enr:...), to be found; repeatable
  --bootnode ENR         a record our discv5 starts from; repeatable
  --discv5-listen IP:PORT  our discv5 UDP address (default 0.0.0.0:9000)
  --discover-secs N      how long discover looks (default 60)
  --connect-secs N       how long each connect dial may take (default 30)
  --status-secs N        how long the peers have to answer our Status (default 30)
  --hold-secs N          how long status holds each connection (default 600); under 600
                         the status check is diagnostic only, never an acceptance pass
  --ping-secs N          our Ping cadence while holding (default 15)
  --fetch-secs N         how long fetch-epoch's range fetch may take (default 120)
  --epoch N              the epoch fetch-epoch fetches (default: finalized epoch - 1)
  --columns-dir DIR      serve: the column store, created; it must not exist yet (every run
                         serves under a fresh node key, which its custody columns follow),
                         on a path without symlinks no other user can change
  --socket-dir DIR       serve: the socket root, an absolute path without symlinks writable
                         only by us; cl-chain's socket is DIR/cl-chain/cl-chain.sock
  --verify-socket PATH   serve: cl-verify's socket (cl-verify --socket PATH --peer-uid <our UID>
                         --network-dir <the devnet's DIR>), waited for up to 30 s to accept
  --verify-uid UID       serve: the UID cl-verify runs as (default: ours)
  --listen MULTIADDR     serve: where the probe swarm listens, repeatable
                         (default /ip4/0.0.0.0/tcp/9000)
  --serve-secs N         serve: how long it serves before it checks its answers (default 300);
                         cut short to end before the next fork digest, which it does not cross
  --answer-prefix-v4 BITS  serve: the IPv4 prefix whose peers share 2 column answer places,
                         1 to 32 (default 24; 32 on a devnet, whose CLs share one /24)
  --answer-prefix-v6 BITS  serve: the same for IPv6, 1 to 128 (default 48)
  --probe MULTIADDR      answers: the probe's libp2p address, /ip4|ip6/<addr>/tcp/<port>,
                         no peer ID (Noise proves it)
  --node-id 0x<64 hex>   answers: the probe's node ID, whose custody columns it serves
  --behind-slots N       answers: the range ends N slots before the clock (default 2 epochs)

Every -secs flag takes 1 to 86400.

Exit codes: 0 every check passed (an acceptance pass), 1 a check failed, 2 usage (including an
--api node no --peer names), 3 diagnostic: every check passed but one ran outside the
acceptance rules (a hold under 600 s), so it prints DIAGNOSTIC, never PASS.

A recorded deviation (connect mplex) is still a pass, with exit 0, but the verdict names every
recorded deviation, as each check's summary does:
  verdict: PASS (2/2 checks; 1 recorded deviation: connect mplex)";

const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;
/// Every check passed, but one ran outside the acceptance rules (a hold under
/// [`status::ACCEPTANCE_HOLD`]): never an acceptance pass.
const EXIT_DIAGNOSTIC: u8 = 3;

/// Which checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Discover,
    Connect,
    Status,
    FetchEpoch,
    All,
    Serve,
    Answers,
}

impl Command {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "discover" => Self::Discover,
            "connect" => Self::Connect,
            "status" => Self::Status,
            "fetch-epoch" => Self::FetchEpoch,
            "all" => Self::All,
            "serve" => Self::Serve,
            "answers" => Self::Answers,
            _ => return None,
        })
    }

    fn runs(self, check: Self) -> bool {
        self == check || (self == Self::All && ![Self::Serve, Self::Answers].contains(&check))
    }

    /// Whether it dials the `--peer`s.
    fn dials(self) -> bool {
        [Self::Connect, Self::Status, Self::FetchEpoch, Self::Serve]
            .into_iter()
            .any(|c| self.runs(c))
    }
}

/// A parsed command line.
#[derive(Debug, PartialEq)]
enum Parsed {
    Help,
    Run(Box<Args>),
}

#[derive(Debug, PartialEq)]
struct Args {
    command: Command,
    config: PathBuf,
    genesis: Option<PathBuf>,
    apis: Vec<ReferenceApiUrl>,
    peers: Vec<PinnedPeer>,
    enrs: Vec<Enr>,
    bootnodes: Vec<Enr>,
    discv5_listen: SocketAddr,
    discover: Duration,
    connect: Duration,
    status_deadline: Duration,
    hold: Duration,
    ping: Duration,
    fetch: Duration,
    epoch: Option<Epoch>,
    serve: ServeArgs,
    answers: AnswersArgs,
}

/// The flags of `answers` alone (it shares `--columns-dir` with `serve`).
#[derive(Debug, Default, PartialEq)]
struct AnswersArgs {
    probe: Option<Multiaddr>,
    node_id: Option<U256>,
    behind_slots: Option<u64>,
}

impl Args {
    /// The plan of `answers`, once its flags are all there.
    fn answers_plan(&self) -> Option<AnswersPlan> {
        Some(AnswersPlan {
            probe: self.answers.probe.clone()?,
            columns_dir: self.serve.columns_dir.clone()?,
            node_id: self.answers.node_id?,
            behind_slots: self.answers.behind_slots,
        })
    }
}

/// The probe address of `answers`: `/ip4|ip6/<a local addr>/tcp/<port>`, without a peer ID.
fn parse_probe(text: &str) -> Result<Multiaddr, String> {
    use libp2p::multiaddr::Protocol;
    let addr: Multiaddr = text
        .parse()
        .map_err(|_| "--probe: not a multiaddr".to_owned())?;
    let mut parts = addr.iter();
    let ip = match parts.next() {
        Some(Protocol::Ip4(ip)) => IpAddr::V4(ip),
        Some(Protocol::Ip6(ip)) => IpAddr::V6(ip),
        _ => return Err("--probe: want /ip4|ip6/<addr>/tcp/<port>".into()),
    };
    match (parts.next(), parts.next()) {
        (Some(Protocol::Tcp(_)), None) => {}
        (Some(Protocol::Tcp(_)), Some(Protocol::P2p(_))) => {
            return Err("--probe: no peer ID: Noise proves whichever peer listens there".into())
        }
        _ => return Err("--probe: want /ip4|ip6/<addr>/tcp/<port>".into()),
    }
    if !is_devnet_ip(ip) {
        return Err(format!(
            "--probe: {addr} is not a local address (loopback, private, link-local, CGNAT, \
             IPv6 unique-local): the probe talks to a local devnet only"
        ));
    }
    Ok(addr)
}

/// A node ID: `0x` and 64 hex digits, big-endian.
fn parse_node_id(text: &str) -> Result<U256, String> {
    let bad = || "--node-id: want 0x and 64 hex digits".to_owned();
    let hex = text.strip_prefix("0x").ok_or_else(bad)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut bytes = [0u8; 32];
    for (n, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).map_err(|_| bad())?;
    }
    Ok(U256::from_be_bytes(bytes))
}

/// The flags of `serve` alone.
#[derive(Debug, Clone, PartialEq)]
struct ServeArgs {
    columns_dir: Option<PathBuf>,
    socket_dir: Option<PathBuf>,
    verify_socket: Option<PathBuf>,
    verify_uid: Option<u32>,
    listen: Vec<Multiaddr>,
    serve_for: Duration,
    answer_prefixes: AnswerPrefixes,
    /// How long `serve` waits for `--verify-socket` to accept ([`serve::VERIFY_SOCKET_WAIT`]).
    verify_wait: Duration,
}

/// The error for an argument the probe does not take: only a flag's key is named, never a
/// value, which may be a URL with a key in it.
fn unknown_argument(arg: &str) -> String {
    let key = arg.split_once('=').map_or(arg, |(key, _)| key);
    let flag_like = key.len() <= 32
        && key.strip_prefix("--").is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if flag_like {
        format!("unknown argument {key} (a flag and its value are two arguments)")
    } else {
        "unknown argument (not shown: it may hold a URL)".into()
    }
}

/// The longest duration a flag takes: one day.
const MAX_SECONDS: u64 = 86_400;

fn seconds(flag: &str, value: &str) -> Result<Duration, String> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    match digits.then(|| value.parse::<u64>().ok()).flatten() {
        None => Err(format!("{flag}: not a number")),
        Some(0) => Err(format!("{flag} must be at least 1")),
        Some(s) if s > MAX_SECONDS => Err(format!("{flag} must be at most {MAX_SECONDS}")),
        Some(s) => Ok(Duration::from_secs(s)),
    }
}

/// A prefix length of 1 to `max` bits.
fn prefix_bits(flag: &str, value: &str, max: u8) -> Result<u8, String> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    match digits.then(|| value.parse::<u8>().ok()).flatten() {
        Some(bits) if (1..=max).contains(&bits) => Ok(bits),
        _ => Err(format!("{flag}: want 1 to {max} bits")),
    }
}

/// A record given on the command line: `enr:` text with a secp256k1 key and an `eth2` field.
fn parse_enr(flag: &str, text: &str) -> Result<Enr, String> {
    let enr: Enr = text
        .parse()
        .map_err(|e: String| format!("{flag}: not a node record: {e}"))?;
    EnrFields::read(&enr).map_err(|e| format!("{flag}: {e}"))?;
    Ok(enr)
}

/// A bootnode: a record at local addresses only ([`is_devnet_ip`]).
fn parse_bootnode(text: &str) -> Result<Enr, String> {
    let enr = parse_enr("--bootnode", text)?;
    let ips: Vec<IpAddr> = enr
        .ip4()
        .map(IpAddr::V4)
        .into_iter()
        .chain(enr.ip6().map(IpAddr::V6))
        .collect();
    if ips.is_empty() || !ips.iter().all(|ip| is_devnet_ip(*ip)) {
        return Err(format!(
            "--bootnode {}: not at a local address (loopback, private, link-local, CGNAT, IPv6 \
             unique-local): the probe talks to a local devnet only",
            devnet_probe::api::hex0x(&enr.node_id().raw())
        ));
    }
    Ok(enr)
}

fn parse(argv: &[String]) -> Result<Parsed, String> {
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Parsed::Help);
    }
    let command = match argv.first() {
        None => return Err("no command".into()),
        Some(c) => Command::parse(c).ok_or_else(|| {
            "unknown command (want discover, connect, status, fetch-epoch, all, serve or answers)"
                .to_owned()
        })?,
    };
    let (mut network_dir, mut config, mut genesis) = (None, None, None);
    let mut args = Args {
        command,
        config: PathBuf::new(),
        genesis: None,
        apis: Vec::new(),
        peers: Vec::new(),
        enrs: Vec::new(),
        bootnodes: Vec::new(),
        discv5_listen: discover::DEFAULT_LISTEN,
        discover: discover::DEFAULT_DEADLINE,
        connect: connect::DEFAULT_TIMEOUT,
        status_deadline: status::DEFAULT_STATUS_DEADLINE,
        hold: status::DEFAULT_HOLD,
        ping: status::DEFAULT_PING_INTERVAL,
        fetch: fetch::DEFAULT_FETCH_TIMEOUT,
        epoch: None,
        serve: ServeArgs {
            columns_dir: None,
            socket_dir: None,
            verify_socket: None,
            verify_uid: None,
            listen: Vec::new(),
            serve_for: serve::DEFAULT_SERVE,
            answer_prefixes: AnswerPrefixes::default(),
            verify_wait: serve::VERIFY_SOCKET_WAIT,
        },
        answers: AnswersArgs::default(),
    };
    let mut it = argv[1..].iter();
    while let Some(flag) = it.next() {
        if !flag.starts_with("--") {
            return Err(unknown_argument(flag));
        }
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))
            .map(String::as_str);
        match flag.as_str() {
            "--network-dir" => network_dir = Some(PathBuf::from(value?)),
            "--config" => config = Some(PathBuf::from(value?)),
            "--genesis" => genesis = Some(PathBuf::from(value?)),
            "--api" => args
                .apis
                .push(ReferenceApiUrl::parse(value?).map_err(|e| format!("--api: {e}"))?),
            "--peer" => args
                .peers
                .push(parse_peer(value?).map_err(|e| format!("--peer: {e}"))?),
            "--enr" => args.enrs.push(parse_enr("--enr", value?)?),
            "--bootnode" => args.bootnodes.push(parse_bootnode(value?)?),
            "--discv5-listen" => {
                args.discv5_listen = value?
                    .parse()
                    .map_err(|_| "--discv5-listen: want IP:PORT".to_owned())?;
            }
            "--discover-secs" => args.discover = seconds(flag, value?)?,
            "--connect-secs" => args.connect = seconds(flag, value?)?,
            "--status-secs" => args.status_deadline = seconds(flag, value?)?,
            "--hold-secs" => args.hold = seconds(flag, value?)?,
            "--ping-secs" => args.ping = seconds(flag, value?)?,
            "--fetch-secs" => args.fetch = seconds(flag, value?)?,
            "--serve-secs" => args.serve.serve_for = seconds(flag, value?)?,
            "--answer-prefix-v4" => {
                args.serve.answer_prefixes.ipv4 = prefix_bits(flag, value?, 32)?;
            }
            "--answer-prefix-v6" => {
                args.serve.answer_prefixes.ipv6 = prefix_bits(flag, value?, 128)?;
            }
            "--columns-dir" => args.serve.columns_dir = Some(PathBuf::from(value?)),
            "--socket-dir" => args.serve.socket_dir = Some(PathBuf::from(value?)),
            "--verify-socket" => args.serve.verify_socket = Some(PathBuf::from(value?)),
            "--verify-uid" => {
                let v = value?;
                let uid = v
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| v.parse().ok())
                    .flatten()
                    .ok_or("--verify-uid: not a UID")?;
                args.serve.verify_uid = Some(uid);
            }
            "--listen" => args.serve.listen.push(
                value?
                    .parse()
                    .map_err(|_| "--listen: not a multiaddr".to_owned())?,
            ),
            "--probe" => args.answers.probe = Some(parse_probe(value?)?),
            "--node-id" => args.answers.node_id = Some(parse_node_id(value?)?),
            "--behind-slots" => {
                let v = value?;
                let slots = v
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| v.parse().ok())
                    .flatten()
                    .ok_or("--behind-slots: not a number")?;
                args.answers.behind_slots = Some(slots);
            }
            "--epoch" => {
                let v = value?;
                let epoch = v
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| v.parse().ok())
                    .flatten()
                    .ok_or("--epoch: not a number")?;
                args.epoch = Some(epoch);
            }
            other => return Err(unknown_argument(other)),
        }
    }
    match (network_dir, config) {
        (Some(_), Some(_)) => return Err("give --network-dir or --config, not both".into()),
        (Some(dir), None) => {
            args.config = dir.join("config.yaml");
            args.genesis = Some(genesis.unwrap_or_else(|| dir.join("genesis.ssz")));
        }
        (None, Some(path)) => {
            args.config = path;
            args.genesis = genesis;
        }
        (None, None) => return Err("give --config or --network-dir".into()),
    }
    if args.genesis.is_none() && args.apis.is_empty() {
        return Err("the genesis comes from --genesis or --api: give one".into());
    }
    let cmd = args.command;
    if cmd.runs(Command::Discover) {
        if args.bootnodes.is_empty() {
            return Err("discover needs --bootnode".into());
        }
        if args.enrs.is_empty() && args.apis.is_empty() {
            return Err("discover needs the records to find: --enr or --api".into());
        }
    }
    let wants_peers = [Command::Connect, Command::Status, Command::FetchEpoch];
    if wants_peers.iter().any(|c| cmd.runs(*c)) && args.peers.is_empty() {
        return Err("connect, status and fetch-epoch need --peer".into());
    }
    if (cmd.runs(Command::Status) || cmd.runs(Command::FetchEpoch)) && args.apis.is_empty() {
        return Err("status and fetch-epoch need the reference --api".into());
    }
    if cmd == Command::Answers {
        let only_the_store = ServeArgs {
            columns_dir: None,
            ..args.serve.clone()
        };
        if only_the_store != ServeArgs::unset() {
            return Err(
                "--socket-dir, --verify-socket, --verify-uid, --listen, --serve-secs and \
                 --answer-prefix-v4/v6 are serve's only"
                    .into(),
            );
        }
        for (missing, flag) in [
            (args.answers.probe.is_none(), "--probe"),
            (args.serve.columns_dir.is_none(), "--columns-dir"),
            (args.answers.node_id.is_none(), "--node-id"),
        ] {
            if missing {
                return Err(format!("answers needs {flag}"));
            }
        }
        return Ok(Parsed::Run(Box::new(args)));
    }
    if args.answers != AnswersArgs::default() {
        return Err("--probe, --node-id and --behind-slots are answers' only".into());
    }
    if cmd == Command::Serve {
        let s = &args.serve;
        if args.apis.is_empty() || args.peers.is_empty() {
            return Err("serve needs the reference --api and the --peers to gossip with".into());
        }
        if s.columns_dir.is_none() || s.socket_dir.is_none() || s.verify_socket.is_none() {
            return Err("serve needs --columns-dir, --socket-dir and --verify-socket".into());
        }
    } else if args.serve != ServeArgs::unset() {
        return Err(
            "--columns-dir, --socket-dir, --verify-socket, --verify-uid, --listen, \
                    --serve-secs and --answer-prefix-v4/v6 are serve's only"
                .into(),
        );
    }
    Ok(Parsed::Run(Box::new(args)))
}

impl ServeArgs {
    /// No `serve` flag given.
    fn unset() -> Self {
        Self {
            columns_dir: None,
            socket_dir: None,
            verify_socket: None,
            verify_uid: None,
            listen: Vec::new(),
            serve_for: serve::DEFAULT_SERVE,
            answer_prefixes: AnswerPrefixes::default(),
            verify_wait: serve::VERIFY_SOCKET_WAIT,
        }
    }
}

/// The default listen address of `serve`: cl-p2p's.
fn default_listen() -> Multiaddr {
    "/ip4/0.0.0.0/tcp/9000".parse().expect("a multiaddr")
}

/// The `serve` check: cl-verify at `--verify-socket` for the KZG checks, the first `--api` as
/// the reference.
async fn serve_check<E: EthSpec>(args: &Args, devnet: &Devnet) -> Check {
    let s = &args.serve;
    let (Some(columns_dir), Some(socket_root), Some(verify_socket)) =
        (&s.columns_dir, &s.socket_dir, &s.verify_socket)
    else {
        return Check::failed(serve::NAME, "serve needs its directories and cl-verify");
    };
    let url = &args.apis[0];
    if !url.base_path().is_empty() {
        return Check::failed(serve::NAME, "the reference --api must have no base path");
    }
    let reference =
        match BeaconApi::new(&format!("http://{}", url.authority()), DEFAULT_API_TIMEOUT) {
            Ok(api) => api,
            Err(e) => return Check::failed(serve::NAME, e.to_string()),
        };
    let uid = s
        .verify_uid
        .unwrap_or_else(|| ipc::uds::Ownership::current().uid);
    if let Err(e) = serve::check_verify_socket_dir(verify_socket, uid) {
        return Check::failed(serve::NAME, e);
    }
    let channel = match serve::connect_verify(verify_socket, uid, s.verify_wait).await {
        Ok(channel) => channel,
        Err(e) => {
            return Check::failed(
                serve::NAME,
                format!(
                    "cl-verify at {}: {}",
                    verify_socket.display(),
                    serve::error_chain(&e)
                ),
            )
        }
    };
    // The clock of the run: every deadline of `serve` starts here. The verify.v1 hello is
    // computed again at each stream open, so it follows each digest change.
    let now = system_ms();
    let kzg = serve::verify_client(devnet, channel);
    let plan = ServePlan {
        listen: if s.listen.is_empty() {
            vec![default_listen()]
        } else {
            s.listen.clone()
        },
        peers: args.peers.clone(),
        serve_for: s.serve_for,
        columns_dir: columns_dir.clone(),
        socket_root: socket_root.clone(),
        verify_timeout: serve::DEFAULT_VERIFY_TIMEOUT,
        answer_prefixes: s.answer_prefixes,
    };
    let tap = capture_tap(serve::TAP_CAPACITY);
    serve::serve::<E, KzgClient>(devnet, reference, kzg, &plan, tap, now).await
}

/// Unix milliseconds of the system clock.
fn system_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// The `setup` check: the devnet from the config and the one genesis every source names.
async fn setup(args: &Args) -> (Check, Option<Devnet>) {
    let mut check = Check::new("setup");
    let yaml = match read_config(&args.config) {
        Ok(yaml) => yaml,
        Err(e) => return (Check::failed("setup", format!("config: {e}")), None),
    };
    let mut genesis: Option<(Genesis, String)> = None;
    if let Some(path) = &args.genesis {
        match read_genesis(path) {
            Ok(g) => genesis = Some((g, format!("the genesis state {}", path.display()))),
            Err(e) => return (Check::failed("setup", format!("genesis: {e}")), None),
        }
    }
    let mut api_genesis = Vec::new();
    for (n, url) in args.apis.iter().enumerate() {
        let api = ProbeApi::new(url.clone(), DEFAULT_API_TIMEOUT);
        match api.genesis().await {
            Ok(g) => api_genesis.push((n, g)),
            Err(e) => check.fail(format!("api {n} ({url:?}): {e}")),
        }
    }
    if genesis.is_none() {
        genesis = api_genesis
            .first()
            .map(|(n, g)| (g.genesis, format!("api {n}")));
    }
    let Some((genesis, source)) = genesis else {
        check.fail("no genesis: neither a genesis state nor an API answered");
        return (check, None);
    };
    let devnet = match Devnet::new(&yaml, genesis) {
        Ok(devnet) => devnet,
        Err(e) => {
            check.fail(format!("config {}: {e}", args.config.display()));
            return (check, None);
        }
    };
    let hex = |b: &[u8]| devnet_probe::api::hex0x(b);
    check.pass(format!(
        "config {} ({}, preset {}), genesis time {} and validators root {} from {source}",
        args.config.display(),
        devnet.config().config_name(),
        devnet.config().preset_base(),
        genesis.genesis_time,
        hex(&genesis.genesis_validators_root)
    ));
    for (n, g) in api_genesis {
        let fork_version = devnet.config().genesis_fork_version();
        check.record(
            g.genesis == genesis && g.fork_version == fork_version,
            format!(
                "api {n}: genesis time {}, validators root {}, fork version {} (want {}, {}, {})",
                g.genesis.genesis_time,
                hex(&g.genesis.genesis_validators_root),
                hex(&g.fork_version),
                genesis.genesis_time,
                hex(&genesis.genesis_validators_root),
                hex(&fork_version)
            ),
        );
    }
    let ok = check.passed();
    (check, ok.then_some(devnet))
}

/// The records `discover` must find: every `--enr` and every `--api`'s node identity.
async fn expected_records(args: &Args, check: &mut Check) -> Vec<Enr> {
    let mut expected = args.enrs.clone();
    for (n, url) in args.apis.iter().enumerate() {
        let api = ProbeApi::new(url.clone(), DEFAULT_API_TIMEOUT);
        match api.identity().await {
            Ok(identity) => match parse_enr("identity", &identity.enr) {
                Ok(enr) if expected.iter().all(|e| e.node_id() != enr.node_id()) => {
                    expected.push(enr);
                }
                Ok(_) => {}
                Err(e) => check.fail(format!("api {n}: its identity's ENR: {e}")),
            },
            Err(e) => check.fail(format!("api {n}: {e}")),
        }
    }
    expected
}

/// Runs the checks of `args` under the preset `E`, writing each one's lines as it ends.
async fn checks<E: EthSpec>(args: &Args, devnet: &Devnet, out: &mut dyn Write) -> Vec<Check> {
    let clock: Clock = Arc::new(system_ms);
    let reference = || ProbeApi::new(args.apis[0].clone(), DEFAULT_API_TIMEOUT);
    let mut done = Vec::new();
    let mut emit = |check: Check, out: &mut dyn Write| {
        for line in check.render() {
            let _ = writeln!(out, "{line}");
        }
        let _ = out.flush();
        done.push(check);
    };
    if args.command.runs(Command::Discover) {
        let check = match devnet.fork_fields(system_ms()) {
            Ok(fork) => {
                let mut sources = Check::new(discover::NAME);
                let expected = expected_records(args, &mut sources).await;
                let plan = DiscoverPlan {
                    fork,
                    listen: args.discv5_listen,
                    bootnodes: args.bootnodes.clone(),
                    expected,
                    deadline: args.discover,
                };
                let mut check = discover::discover(&plan).await;
                for line in sources.lines() {
                    check.record(line.pass, line.detail.clone());
                }
                check
            }
            Err(e) => Check::failed(discover::NAME, format!("our record's fork fields: {e}")),
        };
        emit(check, out);
    }
    if args.command.runs(Command::Connect) {
        let plan = ConnectPlan {
            peers: args.peers.clone(),
            timeout: args.connect,
        };
        emit(connect::connect::<E>(devnet, &plan).await, out);
    }
    if args.command.runs(Command::Status) {
        let plan = StatusPlan {
            peers: args.peers.clone(),
            hold: args.hold,
            ping_interval: args.ping,
            status_deadline: args.status_deadline,
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            listen: Vec::new(),
        };
        let mut check = status::status::<E>(devnet, reference(), Arc::clone(&clock), &plan).await;
        if args.hold < status::ACCEPTANCE_HOLD {
            check.mark_diagnostic(format!(
                "hold {} s < {} s",
                args.hold.as_secs(),
                status::ACCEPTANCE_HOLD.as_secs()
            ));
        }
        emit(check, out);
    }
    if args.command == Command::Serve {
        emit(serve_check::<E>(args, devnet).await, out);
    }
    if args.command == Command::Answers {
        let check = match args.answers_plan() {
            Some(plan) => answers::answers::<E>(devnet, &plan, system_ms()).await,
            None => Check::failed(
                answers::NAME,
                "answers needs --probe, --columns-dir and --node-id",
            ),
        };
        emit(check, out);
    }
    if args.command.runs(Command::FetchEpoch) {
        let plan = FetchPlan {
            peers: args.peers.clone(),
            epoch: args.epoch,
            status_deadline: args.status_deadline,
            fetch_timeout: args.fetch,
        };
        emit(
            fetch::fetch_epoch::<E>(devnet, reference(), Arc::clone(&clock), &plan).await,
            out,
        );
    }
    done
}

/// The whole run for `argv`; returns the exit code.
fn run(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let args = match parse(argv) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Help) => {
            let _ = writeln!(out, "{USAGE}\n\n{HELP}");
            return 0;
        }
        Err(e) => {
            let _ = writeln!(err, "devnet-probe: {e}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(err, "devnet-probe: tokio runtime: {e}");
            return EXIT_FAILED;
        }
    };
    let ran = runtime.block_on(async {
        let (mut setup, devnet) = setup(&args).await;
        let mut missing = Vec::new();
        if devnet.is_some() && args.command.dials() {
            for (n, node) in api_nodes(&args, &mut setup).await {
                if !args.peers.iter().any(|p| p.peer_id == node) {
                    missing.push(format!("api {n} is node {node}, which no --peer names"));
                }
            }
        }
        for line in setup.render() {
            let _ = writeln!(out, "{line}");
        }
        if !missing.is_empty() {
            return Err(missing);
        }
        let ok = setup.passed();
        let mut all = vec![setup];
        if let (Some(devnet), true) = (devnet, ok) {
            let ran = match devnet.preset() {
                Preset::Minimal => checks::<Minimal>(&args, &devnet, out).await,
                Preset::Mainnet => checks::<Mainnet>(&args, &devnet, out).await,
            };
            all.extend(ran);
        }
        Ok(all)
    });
    let all = match ran {
        Ok(all) => all,
        Err(missing) => {
            let _ = writeln!(
                err,
                "devnet-probe: {}: every reference CL must be dialled: give its --peer",
                missing.join("; ")
            );
            return EXIT_USAGE;
        }
    };
    let (outcome, line) = verdict(&all);
    let _ = writeln!(out, "{line}");
    match outcome {
        Outcome::Pass => 0,
        Outcome::Fail => EXIT_FAILED,
        Outcome::Diagnostic => EXIT_DIAGNOSTIC,
    }
}

/// The libp2p peer ID of every `--api`'s node (`/eth/v1/node/identity`), by `--api` index; a
/// read that fails, or an ID that does not parse, is a failed line of `check`.
async fn api_nodes(args: &Args, check: &mut Check) -> Vec<(usize, PeerId)> {
    let mut nodes = Vec::new();
    for (n, url) in args.apis.iter().enumerate() {
        let api = ProbeApi::new(url.clone(), DEFAULT_API_TIMEOUT);
        match api.identity().await.map(|i| i.peer_id.parse::<PeerId>()) {
            Ok(Ok(node)) => {
                check.pass(format!("api {n}: node {node}"));
                nodes.push((n, node));
            }
            Ok(Err(e)) => check.fail(format!("api {n}: identity: peer_id: {e}")),
            Err(e) => check.fail(format!("api {n}: identity: {e}")),
        }
    }
    nodes
}

fn main() -> ExitCode {
    if let Err(no_log_writer) = init_binary_tracing(LevelFilter::INFO) {
        return no_log_writer;
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // `run` writes its usage errors here just before it returns; they reach stderr unchanged,
    // queued behind the logs, so a stderr nobody reads cannot block the exit either.
    let mut err = Vec::new();
    let code = run(&argv, &mut std::io::stdout(), &mut err);
    if !err.is_empty() {
        queue_stderr(&err);
    }
    flush_logs(LOG_FLUSH_DEADLINE);
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use devnet_probe::fixtures;
    use ipc::testkit::devnet::write_network_file;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A record at `ip` with the fixture devnet's fork fields now, as `enr:` text.
    fn enr_at(ip: std::net::Ipv4Addr) -> String {
        let key = cl_discv5::enr::CombinedKey::generate_secp256k1();
        let fork = fixtures::devnet().fork_fields(fixtures::now_ms()).unwrap();
        let addr = cl_discv5::enr::LocalAddr::new(ip);
        cl_discv5::enr::build_local_enr(&key, &fork, 4, &addr)
            .unwrap()
            .to_base64()
    }

    const PEER: &str =
        "/ip4/127.0.0.1/tcp/4000/p2p/16Uiu2HAmUoDUVzvvH5ZJwz3o6z2ZRQb2hR1LwVV3ZLfxgy8pskqk";

    #[test]
    fn arguments() {
        let enr = enr_at(std::net::Ipv4Addr::LOCALHOST);
        let public_enr = enr_at(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let (good, public) = (enr.as_str(), public_enr.as_str());
        let a = parse(&args(&["connect", "--network-dir", "/net", "--peer", PEER])).unwrap();
        let Parsed::Run(a) = a else { panic!("{a:?}") };
        assert_eq!(a.command, Command::Connect);
        assert_eq!(a.config, PathBuf::from("/net/config.yaml"));
        assert_eq!(a.genesis, Some(PathBuf::from("/net/genesis.ssz")));
        assert_eq!(a.peers.len(), 1);
        assert_eq!(a.hold, status::DEFAULT_HOLD);
        assert_eq!(a.ping, status::DEFAULT_PING_INTERVAL);
        assert_eq!(a.discv5_listen, discover::DEFAULT_LISTEN);
        let full = args(&[
            "all",
            "--config",
            "/c.yaml",
            "--api",
            "http://127.0.0.1:5052",
            "--api",
            "http://localhost:4000",
            "--peer",
            PEER,
            "--enr",
            good,
            "--bootnode",
            good,
            "--discv5-listen",
            "127.0.0.1:9100",
            "--discover-secs",
            "5",
            "--connect-secs",
            "6",
            "--status-secs",
            "7",
            "--hold-secs",
            "8",
            "--ping-secs",
            "9",
            "--fetch-secs",
            "10",
            "--epoch",
            "3",
        ]);
        let Parsed::Run(a) = parse(&full).unwrap() else {
            panic!()
        };
        assert_eq!(a.command, Command::All);
        assert_eq!(a.config, PathBuf::from("/c.yaml"));
        assert_eq!(a.genesis, None);
        assert_eq!(a.apis.len(), 2);
        assert_eq!(a.enrs.len(), 1);
        assert_eq!(a.bootnodes.len(), 1);
        assert_eq!(a.discv5_listen, "127.0.0.1:9100".parse().unwrap());
        assert_eq!(
            [
                a.discover,
                a.connect,
                a.status_deadline,
                a.hold,
                a.ping,
                a.fetch
            ],
            [5, 6, 7, 8, 9, 10].map(Duration::from_secs)
        );
        assert_eq!(a.epoch, Some(3));
        assert_eq!(parse(&args(&["--help"])).unwrap(), Parsed::Help);
        for (bad, why) in [
            (&["bogus"][..], "unknown command"),
            (&[], "no command"),
            (&["connect", "--peer", PEER], "--config or --network-dir"),
            (
                &["connect", "--network-dir", "/n", "--config", "/c"],
                "not both",
            ),
            (&["connect", "--network-dir", "/n"], "--peer"),
            (&["status", "--network-dir", "/n", "--peer", PEER], "--api"),
            (
                &["fetch-epoch", "--network-dir", "/n", "--peer", PEER],
                "--api",
            ),
            (
                &["discover", "--network-dir", "/n", "--enr", good],
                "--bootnode",
            ),
            (
                &["discover", "--network-dir", "/n", "--bootnode", good],
                "--enr or --api",
            ),
            (
                &["connect", "--config", "/c", "--peer", PEER],
                "--genesis or --api",
            ),
            (
                &["connect", "--network-dir", "/n", "--peer"],
                "needs a value",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    "/ip4/8.8.8.8/tcp/1/p2p/16Uiu2HAmUoDUVzvvH5ZJwz3o6z2ZRQb2hR1LwVV3ZLfxgy8pskqk",
                ],
                "not a local address",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--api",
                    "https://127.0.0.1",
                ],
                "--api",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--hold-secs",
                    "x",
                ],
                "not a number",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--ping-secs",
                    "0",
                ],
                "at least 1",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--hold-secs",
                    "86401",
                ],
                "at most 86400",
            ),
            (
                &[
                    "discover",
                    "--network-dir",
                    "/n",
                    "--bootnode",
                    good,
                    "--enr",
                    good,
                    "--discover-secs",
                    "18446744073709551615",
                ],
                "at most 86400",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--discv5-listen",
                    "x",
                ],
                "--discv5-listen",
            ),
            (
                &[
                    "discover",
                    "--network-dir",
                    "/n",
                    "--bootnode",
                    "enr:-x",
                    "--enr",
                    good,
                ],
                "--bootnode",
            ),
            (
                &[
                    "discover",
                    "--network-dir",
                    "/n",
                    "--bootnode",
                    public,
                    "--enr",
                    good,
                ],
                "not at a local address",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "--frobnicate",
                    "1",
                ],
                "unknown argument --frobnicate",
            ),
            (
                &[
                    "connect",
                    "--network-dir",
                    "/n",
                    "--peer",
                    PEER,
                    "http://key@x",
                ],
                "not shown",
            ),
        ] {
            let err = parse(&args(bad)).unwrap_err();
            assert!(err.contains(why), "{bad:?}: {err}");
        }
    }

    /// A devnet directory: the fixture config and a genesis state prefix.
    fn network_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write_network_file(
            dir.path().join("config.yaml"),
            testkit::export_blocks::fixtures::CONFIG,
        );
        let genesis = fixtures::devnet().genesis();
        let mut state = genesis.genesis_time.to_le_bytes().to_vec();
        state.extend_from_slice(&genesis.genesis_validators_root);
        state.extend_from_slice(&[0xee; 64]);
        write_network_file(dir.path().join("genesis.ssz"), state);
        dir
    }

    fn run_args(list: &[&str]) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args(list), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    fn peer_arg(p: &PinnedPeer) -> String {
        format!("{}/p2p/{}", p.addr, p.peer_id)
    }

    /// `serve`'s command line: its own flags, required together, and taken by no other
    /// command; `all` never runs it.
    #[test]
    fn serve_arguments() {
        let base = [
            "serve",
            "--network-dir",
            "/net",
            "--api",
            "http://127.0.0.1:5052",
            "--peer",
            PEER,
        ];
        let serving = [
            "--columns-dir",
            "/state/columns",
            "--socket-dir",
            "/run/probe",
            "--verify-socket",
            "/run/verify.sock",
        ];
        let full: Vec<&str> = base
            .iter()
            .chain(&serving)
            .chain(&[
                "--verify-uid",
                "990",
                "--listen",
                "/ip4/127.0.0.1/tcp/9100",
                "--listen",
                "/ip6/::1/tcp/9100",
                "--serve-secs",
                "30",
                "--answer-prefix-v4",
                "32",
                "--answer-prefix-v6",
                "128",
            ])
            .copied()
            .collect();
        let Parsed::Run(a) = parse(&args(&full)).unwrap() else {
            panic!()
        };
        assert_eq!(a.command, Command::Serve);
        assert!(a.command.dials(), "every --api's node must be a --peer");
        assert_eq!(a.serve.columns_dir, Some(PathBuf::from("/state/columns")));
        assert_eq!(a.serve.socket_dir, Some(PathBuf::from("/run/probe")));
        assert_eq!(
            a.serve.verify_socket,
            Some(PathBuf::from("/run/verify.sock"))
        );
        assert_eq!(a.serve.verify_uid, Some(990));
        assert_eq!(a.serve.listen.len(), 2);
        assert_eq!(a.serve.serve_for, Duration::from_secs(30));
        assert_eq!(
            a.serve.answer_prefixes,
            AnswerPrefixes {
                ipv4: 32,
                ipv6: 128
            }
        );
        let defaults: Vec<&str> = base.iter().chain(&serving).copied().collect();
        let Parsed::Run(a) = parse(&args(&defaults)).unwrap() else {
            panic!()
        };
        assert_eq!(a.serve.serve_for, serve::DEFAULT_SERVE);
        assert!(a.serve.listen.is_empty());
        assert_eq!(a.serve.answer_prefixes, AnswerPrefixes::default());
        assert_eq!(default_listen().to_string(), "/ip4/0.0.0.0/tcp/9000");
        let err = parse(&args(&base)).unwrap_err();
        assert!(
            err.contains("--columns-dir, --socket-dir and --verify-socket"),
            "{err}"
        );
        let no_peer: Vec<&str> = base[..5].iter().chain(&serving).copied().collect();
        assert!(parse(&args(&no_peer)).unwrap_err().contains("--peers"));
        for (flag, value) in [
            ("--verify-uid", "x"),
            ("--listen", "nonsense"),
            ("--serve-secs", "0"),
            ("--answer-prefix-v4", "0"),
            ("--answer-prefix-v4", "33"),
            ("--answer-prefix-v6", "129"),
            ("--answer-prefix-v6", "x"),
        ] {
            let mut bad = defaults.clone();
            bad.extend([flag, value]);
            assert!(parse(&args(&bad)).unwrap_err().contains(flag), "{flag}");
        }
        let mut connect = vec!["connect", "--network-dir", "/net", "--peer", PEER];
        connect.extend(&serving);
        assert!(parse(&args(&connect)).unwrap_err().contains("serve's only"));
        assert!(!Command::All.runs(Command::Serve));
        assert!(Command::All.runs(Command::FetchEpoch));
    }

    /// `answers` takes the probe's address, its store and its node ID, and nothing of serve's
    /// own but the store.
    #[test]
    fn answers_arguments() {
        let node_id = format!("0x{}07", "00".repeat(31));
        let full = [
            "answers",
            "--network-dir",
            "/net",
            "--probe",
            "/ip4/127.0.0.1/tcp/9000",
            "--columns-dir",
            "/var/lib/ethswarm-chain/columns",
            "--node-id",
            node_id.as_str(),
            "--behind-slots",
            "4",
        ];
        let Parsed::Run(a) = parse(&args(&full)).unwrap() else {
            panic!()
        };
        assert_eq!(a.command, Command::Answers);
        assert!(!a.command.dials(), "no reference CL is dialled");
        assert!(!Command::All.runs(Command::Answers));
        let plan = a.answers_plan().unwrap();
        assert_eq!(plan.probe.to_string(), "/ip4/127.0.0.1/tcp/9000");
        assert_eq!(
            plan.columns_dir,
            PathBuf::from("/var/lib/ethswarm-chain/columns")
        );
        assert_eq!(plan.node_id, consensus_types::primitives::U256::from(7u64));
        assert_eq!(plan.behind_slots, Some(4));
        let Parsed::Run(a) = parse(&args(&full[..9])).unwrap() else {
            panic!()
        };
        assert_eq!(a.answers_plan().unwrap().behind_slots, None);
        for (n, want) in [(3, "--probe"), (5, "--columns-dir"), (7, "--node-id")] {
            let mut short = full[..9].to_vec();
            short.drain(n..n + 2);
            let err = parse(&args(&short)).unwrap_err();
            assert!(err.contains(want), "{want}: {err}");
        }
        for (flag, value, want) in [
            ("--probe", "/ip4/8.8.8.8/tcp/9000", "local"),
            ("--probe", PEER, "peer ID"),
            ("--probe", "nonsense", "--probe"),
            ("--node-id", "0x07", "--node-id"),
            ("--behind-slots", "x", "--behind-slots"),
        ] {
            let mut bad = full[..9].to_vec();
            if let Some(at) = bad.iter().position(|a| *a == flag) {
                bad.drain(at..at + 2);
            }
            bad.extend([flag, value]);
            let err = parse(&args(&bad)).unwrap_err();
            assert!(err.contains(want), "{flag} {value}: {err}");
        }
        // Serve's other flags, and answers' own elsewhere, are refused.
        let mut socket = full.to_vec();
        socket.extend(["--socket-dir", "/run/probe"]);
        assert!(parse(&args(&socket)).unwrap_err().contains("serve's only"));
        let connect = [
            "connect",
            "--network-dir",
            "/net",
            "--peer",
            PEER,
            "--probe",
            "/ip4/127.0.0.1/tcp/9000",
        ];
        assert!(parse(&args(&connect))
            .unwrap_err()
            .contains("answers' only"));
    }

    /// `serve` refuses a reference with a base path, and a cl-verify it cannot reach, before
    /// anything is opened.
    #[test]
    fn serve_needs_its_reference_and_cl_verify() {
        let rt = runtime();
        let devnet = fixtures::devnet();
        let tmp = tempfile::tempdir().unwrap();
        // Named without symlinks, as the store's path must be (macOS's `/var` is one).
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let argv = |api: &str| {
            args(&[
                "serve",
                "--config",
                "/c.yaml",
                "--api",
                api,
                "--peer",
                PEER,
                "--columns-dir",
                &path("columns"),
                "--socket-dir",
                &path("run"),
                "--verify-socket",
                &path("verify.sock"),
            ])
        };
        let check = |api: &str| {
            let Parsed::Run(mut a) = parse(&argv(api)).unwrap() else {
                panic!()
            };
            assert_eq!(a.serve.verify_wait, serve::VERIFY_SOCKET_WAIT);
            // A cl-verify that is not there is not waited for here.
            a.serve.verify_wait = Duration::ZERO;
            rt.block_on(serve_check::<Minimal>(&a, &devnet))
        };
        let based = check("http://127.0.0.1:5052/base");
        assert!(
            based.lines()[0].detail.contains("no base path"),
            "{:?}",
            based.lines()
        );
        let unreachable = check("http://127.0.0.1:5052");
        assert!(!unreachable.passed());
        assert!(
            unreachable.lines()[0].detail.contains("cl-verify at"),
            "{:?}",
            unreachable.lines()
        );
        assert!(!dir.join("columns").exists(), "nothing opened");
        // With cl-verify there, serve starts: this config has no serve range, so it ends there.
        // cl-verify binds its socket only after serve starts: serve waits for it.
        let socket = dir.join("verify.sock");
        let (served, _listener) = rt.block_on(async {
            let listener = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                tokio::net::UnixListener::bind(socket).unwrap()
            });
            let served = tokio::time::timeout(Duration::from_secs(30), async {
                let Parsed::Run(a) = parse(&argv("http://127.0.0.1:5052")).unwrap() else {
                    panic!()
                };
                serve_check::<Minimal>(&a, &devnet).await
            })
            .await
            .unwrap();
            (served, listener.await.unwrap())
        });
        assert!(!served.passed());
        assert!(
            served.lines()[0]
                .detail
                .contains("MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS"),
            "{:?}",
            served.lines()
        );
    }

    #[test]
    fn help_and_usage() {
        let (code, out, _) = run_args(&["--help"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("usage: devnet-probe"), "{out}");
        assert!(out.contains("fetch-epoch"), "{out}");
        assert!(
            out.contains("the verdict names every\nrecorded deviation"),
            "{out}"
        );
        let (code, _, err) = run_args(&["connect"]);
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("--config or --network-dir"), "{err}");
    }

    #[test]
    fn connect_against_a_stand_in() {
        let rt = runtime();
        let devnet = fixtures::devnet();
        let cl = rt.block_on(fixtures::StandIn::spawn::<Minimal>(&devnet, None));
        let dir = network_dir();
        let dir_arg = dir.path().to_str().unwrap();
        let good = peer_arg(&cl.pinned());
        let (code, out, _) = run_args(&["connect", "--network-dir", dir_arg, "--peer", &good]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("setup: PASS config"), "{out}");
        assert!(out.contains("connect: PASS peer"), "{out}");
        assert!(out.contains("/yamux/1.0.0"), "{out}");
        assert!(out.ends_with("verdict: PASS (2/2 checks)\n"), "{out}");
        // A peer offering mplex only passes, exit 0, its deviation recorded in the PASS line,
        // the check's summary and the verdict.
        let mplex = peer_arg(&rt.block_on(fixtures::mplex_only_peer()));
        let (code, out, _) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--peer",
            &good,
            "--peer",
            &mplex,
        ]);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("muxer=/mplex/6.7.0 (peer offers no yamux: recorded deviation)"),
            "{out}"
        );
        assert!(
            out.contains("\nconnect: PASS (2/2; 1 recorded deviation: mplex)\n"),
            "{out}"
        );
        assert!(
            out.ends_with("verdict: PASS (2/2 checks; 1 recorded deviation: connect mplex)\n"),
            "{out}"
        );
        let closed = peer_arg(&fixtures::closed_port_peer());
        let (code, out, _) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--peer",
            &good,
            "--peer",
            &closed,
        ]);
        assert_eq!(code, EXIT_FAILED, "{out}");
        assert!(
            out.ends_with("verdict: FAIL (1/2 checks; failed: connect)\n"),
            "{out}"
        );
        // A preset this probe has no spec for is a failed setup.
        write_network_file(
            dir.path().join("config.yaml"),
            testkit::export_blocks::fixtures::CONFIG.replace("'minimal'", "'gnosis'"),
        );
        let (code, out, _) = run_args(&["connect", "--network-dir", dir_arg, "--peer", &good]);
        assert_eq!(code, EXIT_FAILED);
        assert!(out.contains("setup: FAIL config"), "{out}");
        assert!(!out.contains("connect:"), "{out}");
    }

    #[test]
    fn setup_refuses_a_second_genesis() {
        let rt = runtime();
        let chain = fixtures::FixtureChain::default();
        let other = Genesis {
            genesis_validators_root: [0x43; 32],
            ..fixtures::devnet().genesis()
        };
        chain.with(|s| s.genesis = Some((other, [0, 0, 0, 1])));
        let server = rt.block_on(chain.serve());
        let api = format!("http://{}", server.addr);
        let dir = network_dir();
        let peer = peer_arg(&fixtures::closed_port_peer());
        let dir_arg = dir.path().to_str().unwrap();
        let (code, out, _) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--peer",
            &peer,
            "--api",
            &api,
        ]);
        assert_eq!(code, EXIT_FAILED);
        assert!(out.contains("setup: FAIL api 0: genesis time"), "{out}");
        assert!(!out.contains("connect:"), "{out}");
        // Unreadable inputs, and an API that does not answer while no genesis state is given.
        let missing = dir.path().join("none.yaml");
        let (code, out, _) = run_args(&[
            "connect",
            "--config",
            missing.to_str().unwrap(),
            "--api",
            &api,
            "--peer",
            &peer,
        ]);
        assert_eq!(code, EXIT_FAILED);
        assert!(out.contains("setup: FAIL config"), "{out}");
        let bad_genesis = dir.path().join("short.ssz");
        write_network_file(&bad_genesis, [1, 2, 3]);
        let config = dir.path().join("config.yaml");
        let (code, out, _) = run_args(&[
            "connect",
            "--config",
            config.to_str().unwrap(),
            "--genesis",
            bad_genesis.to_str().unwrap(),
            "--peer",
            &peer,
        ]);
        assert_eq!(code, EXIT_FAILED);
        assert!(out.contains("setup: FAIL genesis"), "{out}");
        chain.with(|s| s.down = true);
        let (code, out, _) = run_args(&[
            "connect",
            "--config",
            config.to_str().unwrap(),
            "--api",
            &api,
            "--peer",
            &peer,
        ]);
        assert_eq!(code, EXIT_FAILED);
        assert!(out.contains("no genesis"), "{out}");
    }

    /// A reference API answering `devnet`'s genesis, finalized at epoch 4 (slot 32, root
    /// `0xf4…`), whose node is `peer`.
    fn reference_api(
        rt: &tokio::runtime::Runtime,
        peer: libp2p::PeerId,
    ) -> (
        fixtures::FixtureChain,
        testkit::collector::testing::FixtureServer,
    ) {
        let chain = fixtures::FixtureChain::default();
        chain.finalize(4, consensus_types::primitives::Root::repeat_byte(0xf4), 32);
        chain.with(|s| {
            s.genesis = Some((fixtures::devnet().genesis(), [0, 0, 0, 1]));
            s.identity = Some((peer.to_string(), "enr:-unused".into()));
        });
        let server = rt.block_on(chain.serve());
        (chain, server)
    }

    /// The Status of a CL that matches ours against [`reference_api`].
    fn matching_status(devnet: &Devnet) -> p2p_wire::rpc::messages::StatusV2 {
        let finalized = consensus_types::primitives::Root::repeat_byte(0xf4);
        p2p_wire::rpc::messages::StatusV2 {
            fork_digest: devnet.fork_digest(fixtures::now_ms()).unwrap(),
            finalized_root: finalized,
            finalized_epoch: 4,
            head_root: finalized,
            head_slot: 32,
            earliest_available_slot: 0,
        }
    }

    /// A hold shorter than the acceptance hold prints no PASS for status, and the run exits 3,
    /// never 0.
    #[test]
    fn a_short_hold_is_diagnostic_only() {
        let rt = runtime();
        let devnet = fixtures::devnet();
        let script = fixtures::Script {
            restatus_after: Some(Duration::from_millis(200)),
            ..fixtures::Script::default()
        };
        let cl = rt.block_on(fixtures::StandIn::scripted::<Minimal>(
            &devnet,
            Some(matching_status(&devnet)),
            script,
        ));
        let (_chain, server) = reference_api(&rt, cl.id);
        let api = format!("http://{}", server.addr);
        let dir = network_dir();
        let peer = peer_arg(&cl.pinned());
        let (code, out, _) = run_args(&[
            "status",
            "--network-dir",
            dir.path().to_str().unwrap(),
            "--api",
            &api,
            "--peer",
            &peer,
            "--hold-secs",
            "1",
            "--ping-secs",
            "1",
        ]);
        assert_eq!(code, EXIT_DIAGNOSTIC, "{out}");
        assert!(!out.contains("status: PASS"), "{out}");
        assert!(
            out.contains("status: DIAGNOSTIC (1/1; hold 1 s < 600 s)"),
            "{out}"
        );
        assert!(out.contains("verdict: DIAGNOSTIC ("), "{out}");
    }

    /// Every reference API's node must be among the `--peer`s: leaving one out is a usage
    /// error, not a pass over the rest.
    #[test]
    fn every_api_node_needs_its_peer() {
        let rt = runtime();
        let devnet = fixtures::devnet();
        let cl = rt.block_on(fixtures::StandIn::spawn::<Minimal>(&devnet, None));
        let other = libp2p::PeerId::random();
        let (chain, server) = reference_api(&rt, other);
        let api = format!("http://{}", server.addr);
        let dir = network_dir();
        let dir_arg = dir.path().to_str().unwrap();
        let peer = peer_arg(&cl.pinned());
        let (code, out, err) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--api",
            &api,
            "--peer",
            &peer,
        ]);
        assert_eq!(code, EXIT_USAGE, "{out}");
        assert!(
            err.contains(&other.to_string()) && err.contains("no --peer"),
            "{err}"
        );
        assert!(!out.contains("connect:"), "{out}");
        // Its own peer given, the run goes on; an identity the API does not serve fails setup.
        chain.with(|s| s.identity = Some((cl.id.to_string(), "enr:-unused".into())));
        let (code, out, _) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--api",
            &api,
            "--peer",
            &peer,
        ]);
        assert_eq!(code, 0, "{out}");
        chain.with(|s| s.identity = None);
        let (code, out, _) = run_args(&[
            "connect",
            "--network-dir",
            dir_arg,
            "--api",
            &api,
            "--peer",
            &peer,
        ]);
        assert_eq!(code, EXIT_FAILED, "{out}");
        assert!(out.contains("setup: FAIL api 0: identity"), "{out}");
    }

    /// What an `all` run against the fixture reference CL reports, check by check.
    const ALL_EXPECTED: [&str; 5] = [
        "setup: PASS",
        "discover: PASS",
        "connect: PASS",
        // A 1 s hold is no acceptance hold.
        "status: DIAGNOSTIC",
        // The stand-in stores no blocks: it does not listen for BlocksByRange ([`NOT_SERVED`]).
        "fetch-epoch: FAIL",
    ];

    /// The summary line of each check in `out`, in order.
    fn summaries(out: &str) -> Vec<&str> {
        out.lines()
            .filter(|l| l.ends_with(')') && !l.starts_with("verdict"))
            .filter(|l| {
                [": PASS (", ": FAIL (", ": DIAGNOSTIC ("]
                    .iter()
                    .any(|w| l.contains(w))
            })
            .collect()
    }

    /// The FAIL detail lines of check `name` in `out`: every FAIL line but its summary.
    fn fail_details<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
        let (fail, summary) = (format!("{name}: FAIL "), format!("{name}: FAIL ("));
        out.lines()
            .filter(|l| l.starts_with(&fail) && !l.starts_with(&summary))
            .collect()
    }

    /// Whether `line` is a fetch-epoch failure in which every request was refused in
    /// negotiation, as the fixture reference CL (which stores no blocks) refuses.
    fn every_fetch_refused(line: &str) -> bool {
        let mut parts = line.split("; ");
        let _epoch = parts.next();
        let failures: Vec<&str> = parts.collect();
        !failures.is_empty()
            && failures.iter().all(|f| {
                f.ends_with(": request failed: The remote supports none of the requested protocols")
            })
    }

    /// Whether an `all` run with `--discv5-listen listen` lost nothing but its port: our node
    /// found `listen` itself taken and that is discover's only failure (an `--api` identity
    /// failure recorded on the same check is a result), fetch-epoch failed only with the
    /// fixture's refusal in negotiation, and every check other than discover reported what
    /// [`ALL_EXPECTED`] says. Only such a run is run again; any other is a result.
    fn only_the_port_was_taken(out: &str, listen: &str) -> bool {
        let ours = format!("discover: FAIL discv5 on {listen}: ");
        let only_taken = matches!(
            fail_details(out, discover::NAME).as_slice(),
            [line] if line.starts_with(&ours) && fixtures::port_taken(line)
        );
        let fetch_refused = matches!(
            fail_details(out, fetch::NAME).as_slice(),
            [line] if every_fetch_refused(line)
        );
        let summaries = summaries(out);
        let rest_as_expected = summaries.len() == ALL_EXPECTED.len()
            && summaries
                .iter()
                .zip(ALL_EXPECTED)
                .all(|(line, want)| want.starts_with("discover:") || line.starts_with(want));
        only_taken && fetch_refused && rest_as_expected
    }

    /// The fixture reference CL's answer to fetch-epoch, as the check reports it: it stores no
    /// blocks, so it does not listen for BlocksByRange.
    const NOT_SERVED: &str = "fetch-epoch: FAIL epoch 3 (slots 24..=31): no peer left to ask for \
                               the blocks from slot 24 (2 failed requests); 16Uiu2HAmPeer: request \
                               failed: The remote supports none of the requested protocols; \
                               16Uiu2HAmPeer: request failed: The remote supports none of the \
                               requested protocols";

    /// An `all` run's output: `discover` is its discover lines, and every other check reports
    /// `connect` for connect, `fetch` as fetch-epoch's failure and what [`ALL_EXPECTED`] says
    /// for the rest.
    fn all_output(discover: &[&str], connect: &str, fetch: &str) -> String {
        let (line, summary) = (
            format!("connect: {connect} peer 0: yamux"),
            format!("connect: {connect} (1/1)"),
        );
        let mut out = vec!["setup: PASS api 0: identity", "setup: PASS (1/1)"];
        out.extend_from_slice(discover);
        out.extend([
            line.as_str(),
            summary.as_str(),
            "status: DIAGNOSTIC peer 0: held 1.0 s",
            "status: DIAGNOSTIC (1/1; hold under the acceptance hold)",
            "fetch-epoch: PASS peer 0: Status-valid",
            fetch,
            "fetch-epoch: FAIL (1/2)",
            "verdict: FAIL (3/5 checks; failed: discover, fetch-epoch)",
        ]);
        out.iter().map(|l| format!("{l}\n")).collect()
    }

    /// Our node's start on 127.0.0.1:9100 finding the port taken, as the discover check
    /// reports it.
    const TAKEN: &str = "discover: FAIL discv5 on 127.0.0.1:9100: discv5 did not start: \
                         Io(Os { code: 48, kind: AddrInUse, message: \"Address already in use\" })";

    #[test]
    fn an_all_run_that_lost_only_its_port_is_run_again() {
        let out = all_output(&[TAKEN, "discover: FAIL (0/1)"], "PASS", NOT_SERVED);
        assert!(only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
    }

    /// A taken port must not hide a real failure elsewhere in the same run.
    #[test]
    fn an_all_run_with_a_taken_port_and_another_failure_is_a_result() {
        let out = all_output(&[TAKEN, "discover: FAIL (0/1)"], "FAIL", NOT_SERVED);
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
        // A check that never reported is no match either.
        let short: String = out.lines().take(4).map(|l| format!("{l}\n")).collect();
        assert!(
            !only_the_port_was_taken(&short, "127.0.0.1:9100"),
            "{short}"
        );
    }

    /// The taken port must be this run's own listen address.
    #[test]
    fn an_all_run_whose_taken_port_is_not_its_own_is_a_result() {
        let out = all_output(&[TAKEN, "discover: FAIL (0/1)"], "PASS", NOT_SERVED);
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9101"), "{out}");
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:910"), "{out}");
        // A discover failure that is not a taken port is a result.
        let other = "discover: FAIL discv5 on 127.0.0.1:9100: discv5 did not start: refused";
        let out = all_output(&[other, "discover: FAIL (0/1)"], "PASS", NOT_SERVED);
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
        // AddrInUse from another check, with discover passing, is a result.
        let elsewhere = "discover: PASS kind: AddrInUse";
        let out = all_output(&[elsewhere, "discover: PASS (1/1)"], "PASS", NOT_SERVED);
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
    }

    /// A taken port must not hide an identity failure of the same discover check: an attempt
    /// whose discover also failed an `--api` identity is a result, never run again.
    #[test]
    fn an_all_run_with_a_taken_port_and_an_identity_failure_is_a_result() {
        let identity = "discover: FAIL api 0: identity: timed out";
        let out = all_output(
            &[TAKEN, identity, "discover: FAIL (0/2)"],
            "PASS",
            NOT_SERVED,
        );
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
        let out = all_output(
            &[identity, TAKEN, "discover: FAIL (0/2)"],
            "PASS",
            NOT_SERVED,
        );
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
    }

    /// fetch-epoch fails against the fixture only with a refusal in negotiation (it stores no
    /// blocks): any other fetch failure in an attempt with a taken port is a result.
    #[test]
    fn an_all_run_with_a_taken_port_and_another_fetch_failure_is_a_result() {
        let discover = [TAKEN, "discover: FAIL (0/1)"];
        let timed_out = "fetch-epoch: FAIL epoch 3 (slots 24..=31): not fetched within 5s";
        let mixed = "fetch-epoch: FAIL epoch 3 (slots 24..=31): no peer left to ask for the \
                     blocks from slot 24 (2 failed requests); 16Uiu2HAmPeer: request failed: \
                     The remote supports none of the requested protocols; 16Uiu2HAmPeer: request \
                     failed: Timeout while waiting for a response";
        let server_error = "fetch-epoch: FAIL epoch 3 (slots 24..=31): no peer left to ask for \
                            the blocks from slot 24 (1 failed requests); 16Uiu2HAmPeer: error \
                            response ServerError: busy";
        for fetch in [timed_out, mixed, server_error] {
            let out = all_output(&discover, "PASS", fetch);
            assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
        }
        // A second fetch failure beside the expected one is a result too.
        let twice = format!("{NOT_SERVED}\nfetch-epoch: FAIL unconfirmed: slots 24..32");
        let out = all_output(&discover, "PASS", &twice);
        assert!(!only_the_port_was_taken(&out, "127.0.0.1:9100"), "{out}");
    }

    #[test]
    fn all_runs_every_check_in_order() {
        let rt = runtime();
        let devnet = fixtures::devnet();
        // A reference CL: its discv5 node (found through itself as the bootnode), its probe
        // swarm (which re-Statuses us and holds the connection, but serves no blocks), and its
        // beacon API.
        let fork = devnet.fork_fields(fixtures::now_ms()).unwrap();
        let (node, _events) = rt.block_on(fixtures::discv5_node(&fork));
        let record = node.local_enr();
        let finalized = consensus_types::primitives::Root::repeat_byte(0xf4);
        let ours = p2p_wire::rpc::messages::StatusV2 {
            fork_digest: devnet.fork_digest(fixtures::now_ms()).unwrap(),
            finalized_root: finalized,
            finalized_epoch: 4,
            head_root: finalized,
            head_slot: 32,
            earliest_available_slot: 0,
        };
        let script = fixtures::Script {
            restatus_after: Some(Duration::from_millis(200)),
            ..fixtures::Script::default()
        };
        let cl = rt.block_on(fixtures::StandIn::scripted::<Minimal>(
            &devnet,
            Some(ours),
            script,
        ));
        let chain = fixtures::FixtureChain::default();
        chain.finalize(4, finalized, 32);
        chain.with(|s| {
            s.genesis = Some((devnet.genesis(), [0, 0, 0, 1]));
            s.identity = Some((cl.id.to_string(), record.to_base64()));
        });
        let server = rt.block_on(chain.serve());
        let api = format!("http://{}", server.addr);
        let dir = network_dir();
        let peer = peer_arg(&cl.pinned());
        let boot = record.to_base64();
        // `run` builds its own runtime, so the retry runs off any tokio runtime; our discv5
        // node moves to a fresh port while it finds that very port taken and every other
        // check reported what it should (`only_the_port_was_taken`). Any other run is the
        // result, so a race on the port never hides a failure elsewhere in the same run.
        let all = |port: u16| {
            let listen = format!("127.0.0.1:{port}");
            let (code, out, _) = run_args(&[
                "all",
                "--network-dir",
                dir.path().to_str().unwrap(),
                "--api",
                &api,
                "--peer",
                &peer,
                "--bootnode",
                &boot,
                "--discv5-listen",
                &listen,
                "--discover-secs",
                "5",
                "--hold-secs",
                "1",
                "--ping-secs",
                "1",
                "--status-secs",
                "5",
                "--fetch-secs",
                "5",
            ]);
            if only_the_port_was_taken(&out, &listen) {
                Err(out)
            } else {
                Ok((code, out))
            }
        };
        let (code, out) = futures::executor::block_on(fixtures::on_free_udp_port(|port| {
            std::future::ready(all(port))
        }));
        assert_eq!(code, EXIT_FAILED, "{out}");
        let summaries = summaries(&out);
        assert_eq!(summaries.len(), ALL_EXPECTED.len(), "{out}");
        for (line, want) in summaries.iter().zip(ALL_EXPECTED) {
            assert!(line.starts_with(want), "{want}: {out}");
        }
        assert!(
            out.ends_with("verdict: FAIL (4/5 checks; failed: fetch-epoch)\n"),
            "{out}"
        );
    }
}

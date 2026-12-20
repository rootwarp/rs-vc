//! The command line: `cl-node units ...`, `cl-node launch --foreground ...` and
//! `cl-node wait-ready ...` ([`USAGE`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::process::Pid;

use crate::units::{
    Config, Health, Unit, CONFIG_DIR, CREDENTIALS_DIR, DEFAULT_BIN_DIR, DEFAULT_NETWORK,
    DEFAULT_RUNTIME_DIR, DEFAULT_RVC_CONFIG, DEFAULT_RVC_METRICS_PORT, DEFAULT_SIGNER_CONFIG,
    DEFAULT_SIGNER_METRICS_PORT, DEFAULT_SIGNER_PORT, DEFAULT_STATE_DIR, VC_READY_TIMEOUT_SECS,
};

pub const USAGE: &str = "\
usage: cl-node units --out <dir> [--network <name>] [--supernode] [--bin-dir <dir>]
                     [--chain-uid <uid>] [<vc>]
       cl-node launch --foreground --network <name> [--bin-dir <dir>] [--config-dir <dir>]
                      [--credentials-dir <dir>] [--runtime-dir <dir>] [--state-dir <dir>]
                      [--ready-timeout <secs>] [--stop-grace <secs>] [<vc>]
       cl-node wait-ready --pid <pid> --http <addr>/<path> [--tcp <addr>]

  units   write the eight services' systemd units and ethswarm.target into <dir>, whose path
          only trusted users may be able to change: a symlinked directory on it is followed
          --network   names the network in Description= (default mainnet)
          --supernode cl-p2p's supernode memory profile (MemoryHigh=1280M, MemoryMax=1536M)
          --bin-dir   where ExecStart= finds cl-<svc> (default /usr/local/bin)
          --chain-uid the UID of ethswarm-chain, the only caller of cl-verify (default: the one
                      of this host)
  launch  run the eight services as children, in start order, each ready before the next
          (containers; crates/bn/cl-node/README.md)
          --config-dir       for tests: where the config files must be, and cl-verify's setup
                             and network (default /etc/ethswarm, which the others always read)
          --credentials-dir  the jwt and nodekey sources (default /etc/ethswarm/credentials)
          --runtime-dir      the services' runtime directories (default /run/ethswarm)
          --state-dir        for tests: the parent of ethswarm-verify, the directory of
                             cl-verify's snapshot (default /var/lib)
          --ready-timeout    seconds for each READY=1 (default 90, the units' TimeoutStartSec=)
          --stop-grace       seconds from SIGTERM to SIGKILL (default 30, TimeoutStopSec=;
                             rvc always gets at least 300)
  <vc>    the validator client too (off by default; docs/single-host-full-node.md)
          --with-rvc                 add rvc
          --rvc-config               its config file (default /etc/rvc/config.toml)
          --rvc-metrics-port         its metrics and health port (default 8080)
          --with-rvc-signer          add rvc-signer; with --with-rvc, rvc signs through it
          --rvc-signer-config        its config file (default /etc/rvc-signer/config.toml)
          --rvc-signer-port          its gRPC port (default 50052)
          --rvc-signer-metrics-port  its metrics port (default 9201)
          --vc-ready-timeout         seconds for each to be ready (default 300)
  wait-ready  wait until <addr>/<path> answers 2xx and --tcp accepts a connection; fail once
          <pid> is gone (the ExecStartPost= of rvc-signer.service)

Exit status: 0 done (launch: stopped by SIGTERM or SIGINT), 1 a failure, 2 a usage error,
12 launch: rvc exited 12, a doppelganger was detected (do not restart; docs/running-guide.md).";

/// What `cl-node launch --foreground` runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The network and `--bin-dir`, checked as for the units.
    pub config: Config,
    /// Where each service's config files must be ([`crate::launch`]).
    pub config_dir: PathBuf,
    pub credentials_dir: PathBuf,
    pub runtime_dir: PathBuf,
    /// The parent of cl-verify's state directory.
    pub state_dir: PathBuf,
    pub ready_timeout: Duration,
    pub stop_grace: Duration,
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Units { out: PathBuf, config: Config },
    Launch(Launch),
    WaitReady { pid: Pid, health: Health },
}

/// The flags that take a value, by command.
const UNITS_FLAGS: [&str; 4] = ["--out", "--network", "--bin-dir", "--chain-uid"];
const LAUNCH_FLAGS: [&str; 8] = [
    "--network",
    "--bin-dir",
    "--config-dir",
    "--credentials-dir",
    "--runtime-dir",
    "--state-dir",
    "--ready-timeout",
    "--stop-grace",
];

/// The validator client's flags, for both commands: the switches, and those that take a value.
const WITH_RVC: &str = "--with-rvc";
const WITH_SIGNER: &str = "--with-rvc-signer";
const VC_FLAGS: [&str; 6] = [
    "--rvc-config",
    "--rvc-metrics-port",
    "--rvc-signer-config",
    "--rvc-signer-port",
    "--rvc-signer-metrics-port",
    "--vc-ready-timeout",
];

type Values = BTreeMap<String, OsString>;

/// The whole seconds of `flag`, up to a day.
fn seconds(values: &mut Values, flag: &str, default: u64) -> Result<u64, String> {
    let value = values
        .remove(flag)
        .map(|v| v.to_string_lossy().parse::<u64>());
    match value.unwrap_or(Ok(default)) {
        Ok(s @ 1..=86_400) => Ok(s),
        _ => Err(format!("{flag}: want whole seconds, 1 to 86400")),
    }
}

/// `config` with the validator client that `switches` ask for. A flag of a program that is not
/// asked for is an error, so a forgotten `--with-rvc` is not silent.
fn with_vc(
    mut config: Config,
    switches: &BTreeSet<String>,
    values: &mut Values,
) -> Result<Config, String> {
    let (rvc, signer) = (switches.contains(WITH_RVC), switches.contains(WITH_SIGNER));
    let path = |value: Option<OsString>, default: &str| {
        PathBuf::from(value.unwrap_or_else(|| default.into()))
    };
    let port = |values: &mut Values, flag: &str, default| {
        let value = values.remove(flag).map(|v| v.to_string_lossy().parse());
        value
            .unwrap_or(Ok(default))
            .map_err(|e| format!("{flag}: want a port: {e}"))
    };
    if signer {
        let grpc = port(values, "--rvc-signer-port", DEFAULT_SIGNER_PORT)?;
        let default = DEFAULT_SIGNER_METRICS_PORT;
        let metrics = port(values, "--rvc-signer-metrics-port", default)?;
        let file = path(values.remove("--rvc-signer-config"), DEFAULT_SIGNER_CONFIG);
        let with = config.with_rvc_signer(&file, grpc, metrics);
        config = with.map_err(|e| e.to_string())?;
    }
    if rvc {
        let metrics = port(values, "--rvc-metrics-port", DEFAULT_RVC_METRICS_PORT)?;
        let file = path(values.remove("--rvc-config"), DEFAULT_RVC_CONFIG);
        let with = config.with_rvc(&file, metrics);
        config = with.map_err(|e| e.to_string())?;
    }
    if rvc || signer {
        config.vc_ready_secs = seconds(values, "--vc-ready-timeout", VC_READY_TIMEOUT_SECS)?;
    }
    match VC_FLAGS.iter().find(|f| values.contains_key(**f)) {
        Some(f) if f.starts_with("--rvc-signer") => Err(format!("{f} needs {WITH_SIGNER}")),
        Some(f) => Err(format!("{f} needs {WITH_RVC}")),
        None => Ok(config),
    }
}

/// The arguments of `wait-ready`.
fn parse_wait_ready(args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let (mut pid, mut http, mut tcp) = (None, None, None);
    let mut args = args.map(|a| a.to_string_lossy().into_owned());
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        let refused = |_| format!("{flag} {value}: want <ip>:<port>");
        match flag.as_str() {
            "--pid" => {
                pid = value
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .and_then(Pid::from_raw)
            }
            "--http" => {
                let (addr, path) = value.split_once('/').ok_or("--http needs a /<path>")?;
                http = Some((addr.parse().map_err(refused)?, format!("/{path}")));
            }
            "--tcp" => tcp = Some(value.parse().map_err(refused)?),
            _ => return Err(format!("unknown argument {flag:?}")),
        }
    }
    let pid = pid.ok_or("wait-ready needs --pid <pid>")?;
    let (http, path) = http.ok_or("wait-ready needs --http <addr>/<path>")?;
    let health = Health { http, path, tcp };
    Ok(Command::WaitReady { pid, health })
}

/// Parses the arguments after the program name. The message is printed with [`USAGE`].
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let sub = args.next().ok_or("no command")?;
    let (launch, flags, switch) = match sub.to_str() {
        Some("-h" | "--help") => return Ok(Command::Help),
        Some("units") => (false, &UNITS_FLAGS[..], "--supernode"),
        Some("launch") => (true, &LAUNCH_FLAGS[..], "--foreground"),
        Some("wait-ready") => return parse_wait_ready(args),
        _ => return Err(format!("unknown command {sub:?}")),
    };
    let (mut values, mut switches) = (Values::new(), BTreeSet::new());
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some(s) if [switch, WITH_RVC, WITH_SIGNER].contains(&s) => {
                switches.insert(s.to_owned());
            }
            Some(f) if flags.contains(&f) || VC_FLAGS.contains(&f) => {
                let value = args.next().ok_or(format!("{f} needs a value"))?;
                values.insert(f.to_owned(), value);
            }
            _ => return Err(format!("unknown argument {flag:?}")),
        }
    }
    let switched = switches.contains(switch);
    let mut take = |f: &str| values.remove(f);
    let network = match (take("--network"), launch) {
        (Some(n), _) => n,
        (None, false) => DEFAULT_NETWORK.into(),
        (None, true) => return Err("launch needs --network <name>".into()),
    };
    let network = network
        .to_str()
        .ok_or_else(|| format!("network {network:?} is not UTF-8"))?;
    let bin_dir = take("--bin-dir").unwrap_or_else(|| DEFAULT_BIN_DIR.into());
    let config = Config::new(network, switched && !launch, Path::new(&bin_dir))
        .map_err(|e| e.to_string())?;
    let mut config = with_vc(config, &switches, &mut values)?;
    let mut take = |f: &str| values.remove(f);
    if !launch {
        let out = take("--out").ok_or("units needs --out <dir>")?;
        if let Some(uid) = take("--chain-uid") {
            let uid = uid.to_str().and_then(|uid| uid.parse::<u32>().ok());
            let uid = uid.ok_or("--chain-uid: want a UID")?;
            let with = config.with_chain_uid(uid);
            config = with.map_err(|e| format!("--chain-uid: {e}"))?;
        }
        return Ok(Command::Units {
            out: out.into(),
            config,
        });
    }
    if !switched {
        return Err("launch needs --foreground (the only mode)".into());
    }
    let mut dir = |f: &str, default: &str| {
        let dir = PathBuf::from(take(f).unwrap_or_else(|| default.into()));
        if dir.is_absolute() {
            Ok(dir)
        } else {
            Err(format!("{f} {}: not an absolute path", dir.display()))
        }
    };
    let config_dir = dir("--config-dir", CONFIG_DIR)?;
    let credentials_dir = dir("--credentials-dir", CREDENTIALS_DIR)?;
    let runtime_dir = dir("--runtime-dir", DEFAULT_RUNTIME_DIR)?;
    let state_dir = dir("--state-dir", DEFAULT_STATE_DIR)?;
    let mut secs = |f: &str, default| seconds(&mut values, f, default).map(Duration::from_secs);
    Ok(Command::Launch(Launch {
        config,
        config_dir,
        credentials_dir,
        runtime_dir,
        state_dir,
        ready_timeout: secs("--ready-timeout", crate::units::START_TIMEOUT_SECS)?,
        stop_grace: secs("--stop-grace", crate::units::STOP_TIMEOUT_SECS)?,
    }))
}

/// Writes each unit into `dir` (created if missing) through a temporary file and a rename, so a
/// reader never sees half a unit. Refuses, before writing anything, if a unit's path holds
/// anything but a regular file (a symlink, a directory): a rename would replace it.
pub fn write_units(dir: &Path, units: &[Unit]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for unit in units {
        let path = dir.join(&unit.name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a regular file", path.display()),
                ));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    for unit in units {
        let path = dir.join(&unit.name);
        let tmp = dir.join(format!(".{}.{}.tmp", unit.name, std::process::id()));
        let written = (|| {
            // create_new: never follows or reuses whatever is at the temporary name.
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(unit.text.as_bytes())?;
            // Unit files are not secret: 0644 like `install -m 0644`, whatever the umask.
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
            file.sync_all()?;
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display())));
        }
    }
    fs::File::open(dir)?.sync_all()
}

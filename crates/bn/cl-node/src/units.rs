//! The systemd units of the eight services, and `ethswarm.target` that groups them.
//!
//! One unit per service (`ethswarm-<svc>.service`), each with its own user and primary group
//! `ethswarm-<svc>`. That group is also the group of the service's socket
//! (`/run/ethswarm/cl-<svc>/cl-<svc>.sock`, 0660 in a 0750 directory): svc-runtime refuses a
//! socket group that is not the process's primary group, because changing it would need a chown
//! that `SystemCallFilter=~@privileged` kills. So a caller reaches a socket by holding the
//! callee's group as a supplementary group, and the units list exactly the groups of ARCH V-9.
//!
//! On request ([`Config::with_rvc`], [`Config::with_rvc_signer`]) the validator client's two
//! programs get units too: `rvc.service` and `rvc-signer.service` (README, "The validator
//! client"). [`Config::ports`] is the port table of a host that runs them all.
//!
//! The text is deterministic: no timestamps, fixed key order, one trailing newline.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::Path;

/// The unit that wants all eight services.
pub const TARGET: &str = "ethswarm.target";
/// Where `ExecStart=` looks for the service binaries unless `--bin-dir` says otherwise.
pub const DEFAULT_BIN_DIR: &str = "/usr/local/bin";
/// The network unless `--network` says otherwise. It only names itself in `Description=`.
pub const DEFAULT_NETWORK: &str = "mainnet";
/// Where the config files are: `cl-<svc>.toml` for each service but cl-verify, which has none
/// ([`TRUSTED_SETUP`], [`NETWORK_DIR`]). The services read this path themselves, so it is no option of the units.
pub const CONFIG_DIR: &str = "/etc/ethswarm";
/// The parent of the services' runtime directories (ipc's socket root).
pub const DEFAULT_RUNTIME_DIR: &str = "/run/ethswarm";
/// The parent of the services' state directories (`StateDirectory=`).
pub const DEFAULT_STATE_DIR: &str = "/var/lib";
/// Where `LoadCredential=` reads the secrets from (root-owned, ADR-009).
pub const CREDENTIALS_DIR: &str = "/etc/ethswarm/credentials";

/// `RestrictAddressFamilies=` of the loopback-only units (cl-verify, cl-chain and cl-store):
/// AF_UNIX for the sockets, AF_INET for the /metrics svc-runtime binds on 127.0.0.1 before READY=1.
/// With `IPAddressAllow=localhost` and `IPAddressDeny=any`. No AF_INET6: nothing of theirs uses it
/// (the ruling may change: then add it here, nowhere else).
pub const LOOPBACK_ADDRESS_FAMILIES: &str = "AF_UNIX AF_INET";

/// rvc's and rvc-signer's config files unless `--rvc-config` and `--rvc-signer-config` say
/// otherwise.
pub const DEFAULT_RVC_CONFIG: &str = "/etc/rvc/config.toml";
pub const DEFAULT_SIGNER_CONFIG: &str = "/etc/rvc-signer/config.toml";
/// rvc's metrics and health port (its own default).
pub const DEFAULT_RVC_METRICS_PORT: u16 = 8080;
/// rvc-signer's gRPC port (its own default).
pub const DEFAULT_SIGNER_PORT: u16 = 50052;
/// rvc-signer's metrics port. Its own default, 9101, is cl-p2p's metrics port on one host.
pub const DEFAULT_SIGNER_METRICS_PORT: u16 = 9201;
/// Where rvc-signer's optional Web3Signer HTTP API listens, if its config enables it. Its own
/// default, TCP 9000, is cl-p2p's libp2p port.
pub const SIGNER_HTTP_PORT: u16 = 9202;
/// The metrics ports svc-runtime lets the eight services use: no port of the validator client.
pub const BN_METRICS_PORTS: RangeInclusive<u16> = 9100..=9199;

/// rvc's exit status once a doppelganger detection is durable (docs/running-guide.md). Each
/// later start exits with it too, until an operator clears the detection: never restart on it.
pub const DOPPELGANGER_EXIT: i32 = 12;

/// The eight services, and the validator client's two programs (opt-in).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Service {
    Verify,
    Engine,
    Chain,
    Store,
    Discv5,
    P2p,
    Sync,
    Api,
    RvcSigner,
    Rvc,
}

use Service::*;

impl Service {
    /// The start order of the eight (issue #205): each service is ready before the next one
    /// starts. The validator client comes after them ([`Config::services`]).
    pub const START_ORDER: [Service; 8] = [Verify, Engine, Chain, Store, Discv5, P2p, Sync, Api];

    /// `chain` for cl-chain.
    pub const fn short(self) -> &'static str {
        match self {
            Verify => "verify",
            Engine => "engine",
            Chain => "chain",
            Store => "store",
            Discv5 => "discv5",
            P2p => "p2p",
            Sync => "sync",
            Api => "api",
            RvcSigner => "rvc-signer",
            Rvc => "rvc",
        }
    }

    /// Whether this is a program of the validator client: no `sd_notify`, a command line of its
    /// own, and its own name for its binary, user, unit and state directory.
    pub const fn is_vc(self) -> bool {
        matches!(self, RvcSigner | Rvc)
    }

    /// The binary and service name, `cl-chain`.
    pub fn binary(self) -> String {
        let prefix = if self.is_vc() { "" } else { "cl-" };
        format!("{prefix}{}", self.short())
    }

    /// The service's user, which is also its primary group and its socket's group.
    pub fn user(self) -> String {
        let prefix = if self.is_vc() { "" } else { "ethswarm-" };
        format!("{prefix}{}", self.short())
    }

    /// `ethswarm-chain.service`.
    pub fn unit_name(self) -> String {
        format!("{}.service", self.user())
    }

    /// ARCH V-9: the services that call this one. cl-api's caller is the operator (cl-node),
    /// which is no unit: an operator account joins `ethswarm-api` by hand.
    pub const fn callers(self) -> &'static [Service] {
        match self {
            Chain => &[P2p, Sync, Api, Store],
            Verify | Engine => &[Chain],
            Store => &[Api, Sync, P2p],
            P2p => &[Chain, Sync, Api],
            Discv5 => &[P2p, Api],
            Sync => &[Api],
            Api | RvcSigner | Rvc => &[],
        }
    }

    /// The groups this service joins to call others, sorted.
    pub fn caller_groups(self) -> Vec<String> {
        let mut groups: Vec<String> = Self::START_ORDER
            .into_iter()
            .filter(|callee| callee.callers().contains(&self))
            .map(Service::user)
            .collect();
        groups.sort();
        groups
    }

    /// `SupplementaryGroups=`, sorted: [`Self::caller_groups`], and [`STORE_GROUP`] for cl-chain and
    /// cl-store.
    pub fn groups(self) -> Vec<String> {
        let mut groups = self.caller_groups();
        if matches!(self, Chain | Store) {
            groups.push(STORE_GROUP.to_owned());
            groups.sort();
        }
        groups
    }

    /// ADR-009: the credentials this service gets, by systemd credential name. No other
    /// service gets one. rvc's depend on where the keys are: [`Config::credentials`].
    pub const fn credentials(self) -> &'static [&'static str] {
        match self {
            Engine => &["jwt"],
            P2p | Discv5 => &["nodekey"],
            RvcSigner => &[
                "rvc-signer-password",
                "rvc-signer-server.pem",
                "rvc-signer-server-key.pem",
                "rvc-signer-ca.pem",
            ],
            _ => &[],
        }
    }

    /// Whether this service talks to the network beyond this host: its unit starts after
    /// [`NETWORK_ONLINE`]. The others are loopback only. rvc and rvc-signer start after cl-api or
    /// talk to this host only.
    const fn needs_network(self) -> bool {
        matches!(self, Engine | Discv5 | P2p | Sync | Api)
    }

    /// ARCH: the services that keep state (`StateDirectory=ethswarm-<svc>`, 0700, and 0710 for
    /// cl-chain, whose store cl-store reads). rvc and
    /// rvc-signer keep their keystores and slashing databases there, rvc its doppelganger
    /// markers too.
    const fn stateful(self) -> bool {
        matches!(self, Chain | Verify | P2p | Discv5 | Sync | RvcSigner | Rvc)
    }

    /// `RestrictAddressFamilies=`: AF_UNIX for the sockets, IP for the services that talk to
    /// the network (the EL, peers, discovery, checkpoint providers, the REST API),
    /// [`LOOPBACK_ADDRESS_FAMILIES`] for the others.
    const fn address_families(self) -> &'static str {
        match self {
            // libp2p-tcp watches the interfaces (if-watch) through a netlink route socket for
            // its wildcard listen; without AF_NETLINK the listen fails at start.
            P2p => "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            _ if self.loopback_only() => LOOPBACK_ADDRESS_FAMILIES,
            _ => "AF_UNIX AF_INET AF_INET6",
        }
    }

    /// IP on loopback only (`IPAddressAllow=localhost`, `IPAddressDeny=any`): a service that
    /// talks to none of the EL, peers, discovery, checkpoint providers or REST clients still needs
    /// IP for its /metrics on 127.0.0.1, which svc-runtime binds before READY=1.
    const fn loopback_only(self) -> bool {
        match self {
            // rvc-signer holds the keys and serves rvc on this host only.
            Verify | Chain | Store | RvcSigner => true,
            // cl-sync gets the anchor from its two checkpoint providers (HTTPS). rvc may call other
            // beacon nodes, remote signers, proposer-config and tracing URLs.
            Engine | Discv5 | P2p | Sync | Api | Rvc => false,
        }
    }

    /// ARCH §9: `(MemoryHigh, MemoryMax, MemorySwapMax=0)`. Only cl-chain gets a soft limit
    /// and no swap; the supernode profile (off by default) raises cl-p2p for its columns, and
    /// its soft limit stays above the `MemoryMax` of the default profile. cl-sync has 1536M, not the 1G of
    /// ARCH, for the state of the anchor fetch. None for the validator
    /// client: ARCH sets no limit, and the OOM killer's SIGKILL would lose a doppelganger
    /// detection that is not on disk yet.
    const fn memory(self, supernode: bool) -> Option<(Option<&'static str>, &'static str, bool)> {
        Some(match self {
            RvcSigner | Rvc => return None,
            Chain => (Some("2G"), "3G", true),
            P2p if supernode => (Some("1280M"), "1536M", false),
            P2p => (None, "1152M", false),
            Verify | Store => (None, "512M", false),
            Engine => (None, "256M", false),
            Discv5 => (None, "128M", false),
            Sync => (None, "1536M", false),
            Api => (None, "1G", false),
        })
    }

    /// `After=` (ruling: ordering only, no Requires=/BindsTo=, so one service's failure never
    /// stops another): each service after the ones before it in [`Self::START_ORDER`] that it
    /// calls, and rvc after its beacon node and its signer (if that has a unit). cl-chain also calls
    /// cl-p2p, which starts later: it does not wait for it. cl-discv5 calls no one, and starts after
    /// cl-chain as in the start order.
    fn after(self) -> &'static [Service] {
        match self {
            Verify | Engine | RvcSigner => &[],
            Chain => &[Verify, Engine],
            Store | Discv5 => &[Chain],
            P2p => &[Chain, Store, Discv5],
            Sync => &[Chain, Store, P2p],
            Api => &[Chain, Store, Discv5, P2p, Sync],
            Rvc => &[Api, RvcSigner],
        }
    }
}

/// cl-verify's trusted setup and network directory, below [`CONFIG_DIR`].
pub const TRUSTED_SETUP: &str = "trusted_setup_4096.json";
pub const NETWORK_DIR: &str = "network";

/// Whether a service can run as the user or group `id`: not root's, and not `u32::MAX`, which is -1
/// and names nobody.
#[must_use]
pub const fn is_service_id(id: u32) -> bool {
    id != 0 && id != u32::MAX
}

/// The target that the units of the services on the network start after.
const NETWORK_ONLINE: &str = "network-online.target";

/// The directories that a command line names ([`Config::args`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dirs<'a> {
    /// [`CONFIG_DIR`], or `--config-dir` of `launch`.
    pub config: &'a str,
    /// [`DEFAULT_RUNTIME_DIR`], or `--runtime-dir` of `launch`.
    pub runtime: &'a str,
    /// [`DEFAULT_STATE_DIR`], or `--state-dir` of `launch`.
    pub state: &'a str,
    /// The directory of the service's credentials.
    pub credentials: &'a str,
}

impl Dirs<'static> {
    /// The directories in a unit.
    pub const UNIT: Self = Self {
        config: CONFIG_DIR,
        runtime: DEFAULT_RUNTIME_DIR,
        state: DEFAULT_STATE_DIR,
        credentials: "${CREDENTIALS_DIRECTORY}",
    };
}

/// One listener of [`Config::ports`]: its service, `tcp` or `udp`, the port, and what for.
pub type Port = (Service, &'static str, u16, &'static str);

/// How a program without `sd_notify` shows that it is ready: `http` answers `GET path` with a
/// 2xx status, then `tcp` (if any) accepts a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub http: SocketAddr,
    pub path: String,
    pub tcp: Option<SocketAddr>,
}

/// Why a [`Config`] value was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// What the units depend on. The fields are checked by [`Config::new`]: systemd would expand
/// `%` specifiers, `$` variables, quotes, backslashes and whitespace in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    network: String,
    supernode: bool,
    bin_dir: String,
    rvc: Option<Vc>,
    signer: Option<Vc>,
    /// [`Config::with_chain_uid`].
    chain_uid: Option<u32>,
    /// How long rvc and rvc-signer may take to be ready.
    pub vc_ready_secs: u64,
}

/// rvc's or rvc-signer's part of a [`Config`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Vc {
    config: String,
    metrics: u16,
    /// rvc-signer's gRPC port; rvc has no such port.
    port: u16,
}

impl Config {
    /// `network`: 1 to 32 of `a-z 0-9 . _ -`. `bin_dir`: an absolute path of `A-Z a-z 0-9 . _ + -`
    /// components, none `.` or `..`, not `/` itself.
    pub fn new(network: &str, supernode: bool, bin_dir: &Path) -> Result<Self, ConfigError> {
        let network_ok = (1..=32).contains(&network.len())
            && network
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if !network_ok {
            return Err(ConfigError(format!(
                "network {network:?}: want 1 to 32 of a-z 0-9 . _ -"
            )));
        }
        Ok(Self {
            network: network.to_owned(),
            supernode,
            bin_dir: Self::path("bin dir", bin_dir)?,
            ..Self::default()
        })
    }

    /// `bin_dir` (or another `what`) as a unit may hold it, without its extra slashes.
    fn path(what: &str, bin_dir: &Path) -> Result<String, ConfigError> {
        let refused = || ConfigError(format!("{what} {bin_dir:?}: {}", Self::PATH_RULE));
        let raw = bin_dir.to_str().ok_or_else(refused)?;
        let parts: Vec<&str> = raw.split('/').filter(|p| !p.is_empty()).collect();
        let part_ok = |p: &&str| {
            *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        };
        if !raw.starts_with('/')
            || raw.len() > 200
            || parts.is_empty()
            || !parts.iter().all(part_ok)
        {
            return Err(refused());
        }
        Ok(format!("/{}", parts.join("/")))
    }

    const PATH_RULE: &'static str =
        "want an absolute path of A-Z a-z 0-9 . _ + - components, none . or .., not /";

    /// The directory `ExecStart=` runs the binaries from.
    pub fn bin_dir(&self) -> &Path {
        Path::new(&self.bin_dir)
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    /// Adds the UID that cl-chain runs as, the only one that cl-verify serves. [`generate`] needs it.
    ///
    /// # Errors
    ///
    /// `uid` is not the UID of a service ([`is_service_id`]).
    pub fn with_chain_uid(mut self, uid: u32) -> Result<Self, ConfigError> {
        if !is_service_id(uid) {
            let user = Chain.user();
            return Err(ConfigError(format!(
                "cl-chain cannot run as UID {uid}: want the UID of {user}, not root's"
            )));
        }
        self.chain_uid = Some(uid);
        Ok(self)
    }

    /// The UID of [`Config::with_chain_uid`].
    pub fn chain_uid(&self) -> Option<u32> {
        self.chain_uid
    }

    /// Adds rvc: its config file and its metrics and health port (on 127.0.0.1).
    pub fn with_rvc(mut self, config: &Path, metrics: u16) -> Result<Self, ConfigError> {
        let config = Self::path("rvc config", config)?;
        self.rvc = Some(Vc {
            config,
            metrics,
            port: 0,
        });
        self.check_ports()
    }

    /// Adds rvc-signer: its config file, its gRPC port and its metrics port (on 127.0.0.1). rvc,
    /// if it is there too, then signs through it and holds no keystore password.
    pub fn with_rvc_signer(
        mut self,
        config: &Path,
        port: u16,
        metrics: u16,
    ) -> Result<Self, ConfigError> {
        let config = Self::path("rvc-signer config", config)?;
        self.signer = Some(Vc {
            config,
            metrics,
            port,
        });
        self.check_ports()
    }

    /// The validator client's services this config asks for, in start order.
    pub fn vc_services(&self) -> Vec<Service> {
        let signer = self.signer.iter().map(|_| RvcSigner);
        signer.chain(self.rvc.iter().map(|_| Rvc)).collect()
    }

    /// Every service this config asks for, in start order.
    pub fn services(&self) -> Vec<Service> {
        let mut services = Service::START_ORDER.to_vec();
        services.extend(self.vc_services());
        services
    }

    /// [`Config::services`] in words.
    pub fn described(&self) -> &'static str {
        match (&self.signer, &self.rvc) {
            (None, None) => "the eight services",
            (None, Some(_)) => "the eight services and rvc",
            (Some(_), None) => "the eight services and rvc-signer",
            (Some(_), Some(_)) => "the eight services, rvc-signer and rvc",
        }
    }

    /// The credentials of `svc`, by systemd credential name: [`Service::credentials`], and for
    /// rvc the passwords of its keystores, or its mTLS material for rvc-signer.
    pub fn credentials(&self, svc: Service) -> &'static [&'static str] {
        match svc {
            Rvc if self.signer.is_some() => &[
                "rvc-signer-client.pem",
                "rvc-signer-client-key.pem",
                "rvc-signer-ca.pem",
            ],
            Rvc => &["rvc-keystore-passwords"],
            _ => svc.credentials(),
        }
    }

    /// The command-line arguments of `svc`, with the directories of `dirs`. Of the eight only
    /// cl-verify takes any, and it gets none (which it refuses) without [`Config::with_chain_uid`]. rvc and
    /// rvc-signer get every address that [`Config::ports`] moves or a health check needs here, where
    /// it wins over their config file.
    pub fn args(&self, svc: Service, dirs: &Dirs<'_>) -> Vec<String> {
        let Dirs {
            config,
            runtime,
            state,
            credentials,
        } = dirs;
        // `@<name>` is a credential. No other word can hold an `@` or a space.
        let line = match svc {
            Verify => {
                let Some(uid) = self.chain_uid else {
                    return Vec::new();
                };
                let flags = [
                    ("--trusted-setup", format!("{config}/{TRUSTED_SETUP}")),
                    ("--socket", format!("{runtime}/cl-verify/cl-verify.sock")),
                    ("--peer-uid", uid.to_string()),
                    // In its `StateDirectory=`: only its own user may be able to write there.
                    (
                        "--pubkey-snapshot",
                        format!("{state}/{}/pubkeys.bin", svc.user()),
                    ),
                    ("--network-dir", format!("{config}/{NETWORK_DIR}")),
                ];
                // Not through the words below: a directory of `launch` can have a space.
                return flags
                    .into_iter()
                    .flat_map(|(flag, value)| [flag.to_owned(), value])
                    .collect();
            }
            Rvc => {
                let Some(rvc) = &self.rvc else {
                    return Vec::new();
                };
                let keys = match &self.signer {
                    // The signer's certificate must name localhost.
                    Some(signer) => format!(
                        "--grpc-signer-url https://localhost:{} \
                         --grpc-signer-tls-cert @rvc-signer-client.pem \
                         --grpc-signer-tls-key @rvc-signer-client-key.pem \
                         --grpc-signer-tls-ca-cert @rvc-signer-ca.pem",
                        signer.port
                    ),
                    None => "--password-file @rvc-keystore-passwords".to_owned(),
                };
                format!(
                    "start --config {} --metrics-address 127.0.0.1 --metrics-port {} {keys}",
                    rvc.config, rvc.metrics
                )
            }
            RvcSigner => {
                let Some(signer) = &self.signer else {
                    return Vec::new();
                };
                format!(
                    "serve --config {} --listen-address 127.0.0.1:{} \
                     --metrics-address 127.0.0.1:{} \
                     --http-listen-address 127.0.0.1:{SIGNER_HTTP_PORT} \
                     --password-file @rvc-signer-password --tls-cert @rvc-signer-server.pem \
                     --tls-key @rvc-signer-server-key.pem --tls-ca-cert @rvc-signer-ca.pem",
                    signer.config, signer.port, signer.metrics
                )
            }
            _ => return Vec::new(),
        };
        let words = line.split(' ').map(|word| match word.strip_prefix('@') {
            Some(name) => format!("{credentials}/{name}"),
            None => word.to_owned(),
        });
        words.collect()
    }

    /// The health check of `svc`; none for the eight, which send READY=1.
    pub fn health(&self, svc: Service) -> Option<Health> {
        let local = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let (vc, path) = match svc {
            // Not /readyz: that also needs a validator key, which may be imported later.
            Rvc => (self.rvc.as_ref()?, "/livez"),
            RvcSigner => (self.signer.as_ref()?, "/metrics"),
            _ => return None,
        };
        Some(Health {
            http: local(vc.metrics),
            path: path.into(),
            // It binds gRPC after it serves /metrics, and rvc tries to connect only once.
            tcp: (svc == RvcSigner).then(|| local(vc.port)),
        })
    }

    /// The port table of one host. rvc's and rvc-signer's ports are the ones this config gives
    /// them (their defaults without them); the eight's metrics ports are the ones to set in
    /// their config files, the rest are their defaults.
    pub fn ports(&self) -> Vec<Port> {
        let (rvc, signer) = (self.rvc.as_ref(), self.signer.as_ref());
        let rvc_metrics = rvc.map_or(DEFAULT_RVC_METRICS_PORT, |r| r.metrics);
        let signer_grpc = signer.map_or(DEFAULT_SIGNER_PORT, |s| s.port);
        let signer_metrics = signer.map_or(DEFAULT_SIGNER_METRICS_PORT, |s| s.metrics);
        vec![
            (P2p, "tcp", 9101, "metrics"),
            (Chain, "tcp", 9102, "metrics"),
            (Discv5, "tcp", 9103, "metrics"),
            (Engine, "tcp", 9104, "metrics"),
            (Api, "tcp", 9105, "metrics"),
            (Store, "tcp", 9106, "metrics"),
            (Verify, "tcp", 9107, "metrics"),
            (Sync, "tcp", 9108, "metrics"),
            (P2p, "tcp", 9000, "libp2p"),
            (P2p, "udp", 9001, "quic"),
            (Discv5, "udp", 9000, "discv5"),
            (Api, "tcp", 5052, "Beacon API"),
            (RvcSigner, "tcp", signer_grpc, "gRPC"),
            (RvcSigner, "tcp", signer_metrics, "metrics"),
            (RvcSigner, "tcp", SIGNER_HTTP_PORT, "Web3Signer HTTP API"),
            (Rvc, "tcp", rvc_metrics, "metrics and health"),
            (Rvc, "tcp", 5062, "Keymanager API"),
        ]
    }

    /// Refuses a port of the validator client that is 0, in [`BN_METRICS_PORTS`] or another
    /// listener's.
    fn check_ports(self) -> Result<Self, ConfigError> {
        let mut seen = BTreeSet::new();
        for (service, protocol, port, purpose) in self.ports() {
            let why = if port == 0 || (service.is_vc() && BN_METRICS_PORTS.contains(&port)) {
                "want a port that is not 0 and not in 9100 to 9199"
            } else if !seen.insert((protocol, port)) {
                "another listener of this host has it"
            } else {
                continue;
            };
            let name = service.binary();
            return Err(ConfigError(format!("{name} {purpose} port {port}: {why}")));
        }
        Ok(self)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: DEFAULT_NETWORK.into(),
            supernode: false,
            bin_dir: DEFAULT_BIN_DIR.into(),
            rvc: None,
            signer: None,
            chain_uid: None,
            vc_ready_secs: VC_READY_TIMEOUT_SECS,
        }
    }
}

/// One unit file: its name and its full text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub name: String,
    pub text: String,
}

const HEADER: &str =
    "# Generated by `cl-node units`. Do not edit: regenerate it (crates/bn/cl-node/README.md).\n";

/// `TimeoutStartSec=`, and `launch`'s default ready timeout: covers cl-chain's 30 s wait for
/// cl-verify and opening its store.
pub const START_TIMEOUT_SECS: u64 = 90;
/// `TimeoutStopSec=`, and `launch`'s default grace before SIGKILL: covers svc-runtime's 10 s
/// drain and cl-verify's snapshot flush.
pub const STOP_TIMEOUT_SECS: u64 = 30;
/// How long rvc and rvc-signer may take to be ready unless `--vc-ready-timeout` says otherwise:
/// the start period of their images' health checks (they decrypt their keystores first).
pub const VC_READY_TIMEOUT_SECS: u64 = 300;
/// rvc's `TimeoutStopSec=`, and the least grace `launch` gives it. After a doppelganger
/// detection rvc does not exit until a marker is fsynced: a SIGKILL before that loses the
/// detection. It joins its tasks for 5 s, then each round of writes takes up to 5 s and the waits
/// between them double from 1 s to 30 s. So 300 s is the six waits up to the longest one (91 s
/// with their rounds), then five more rounds at the longest wait.
pub const RVC_STOP_TIMEOUT_SECS: u64 = 300;

/// Type=exec for the validator client, which has no sd_notify. rvc-signer's `ExecStartPost=` then
/// holds back its `After=` units until it is ready, within `TimeoutStartSec=`: rvc connects to it
/// once, at its start, and runs without the signer's keys if that fails.
fn vc_lifecycle(svc: Service, config: &Config) -> String {
    let restart = "Restart=on-failure\nRestartSec=5s\n";
    match config.health(svc) {
        Some(Health {
            http,
            path,
            tcp: Some(tcp),
        }) => format!(
            "Type=exec\n# Ready once it answers here: units after it wait for this.\n\
             TimeoutStartSec={}s\nExecStartPost={}/cl-node wait-ready --pid ${{MAINPID}} \\\n    \
             --http {http}{path} --tcp {tcp}\nTimeoutStopSec={STOP_TIMEOUT_SECS}s\n{restart}",
            config.vc_ready_secs, config.bin_dir
        ),
        _ => format!(
            "Type=exec\nTimeoutStartSec={START_TIMEOUT_SECS}s\n\
             # Long enough to fsync a doppelganger marker: SIGKILL before that loses it.\n\
             TimeoutStopSec={RVC_STOP_TIMEOUT_SECS}s\n{restart}\
             # A doppelganger was detected: an operator must clear it (docs/running-guide.md).\n\
             RestartPreventExitStatus={DOPPELGANGER_EXIT}\n"
        ),
    }
}

/// Type=notify: ready when the service sends READY=1 (its socket is bound with its final owner
/// and mode). RestartSec=5s stays under the default start limit, so a crash loop keeps retrying.
fn lifecycle(svc: Service) -> String {
    let prevent = if matches!(svc, Chain | Store | Sync) {
        CONFIG_PREVENT
    } else {
        ""
    };
    format!(
        "Type=notify\nNotifyAccess=main\nTimeoutStartSec={START_TIMEOUT_SECS}s\n\
         TimeoutStopSec={STOP_TIMEOUT_SECS}s\nRestart=on-failure\nRestartSec=5s\n{prevent}"
    )
}

/// The exit codes of cl-chain, cl-store and cl-sync (the `service` module of each) that only an
/// operator can fix. Not 1: in cl-chain a store that is still locked gives it too, and that goes away
/// by itself. Not for cl-p2p: its 2 can also come from custody columns that cl-chain names.
const CONFIG_PREVENT: &str = "\
# A refused config (2) or argument (64): only an operator can fix it.
RestartPreventExitStatus=2 64
";

/// The group of the directories of the two envs. Only cl-chain, which writes them, and cl-store are in it.
/// The other callers of cl-chain are in its socket's group, which also owns the files. They cannot
/// pass the directory (0750), so they can neither read the env nor hold a lock on it: a lock would
/// stop the writer's next open.
pub const STORE_GROUP: &str = "ethswarm-chain-store";

/// cl-chain cannot give its directory to another group itself (`~@privileged`). `mkdir` makes it
/// closed, as cl-chain's user. `chgrp -h` runs as root and follows no symlink in place of it.
/// The column env is one directory deeper. So `columns` opens to the group only after the `chgrp`,
/// also one that an earlier start made.
const STORE_PROVISION: &str = "\
# The store's own group: only cl-chain and cl-store pass its directories.
ExecStartPre=/usr/bin/mkdir -p -m 0700 /var/lib/ethswarm-chain/store
ExecStartPre=+/usr/bin/chgrp -h ethswarm-chain-store /var/lib/ethswarm-chain/store
ExecStartPre=/usr/bin/mkdir -p -m 0700 /var/lib/ethswarm-chain/columns
ExecStartPre=+/usr/bin/chgrp -h ethswarm-chain-store /var/lib/ethswarm-chain/columns
ExecStartPre=/usr/bin/chmod 0710 /var/lib/ethswarm-chain/columns
";

/// cl-store's way into the two envs of cl-chain. `ProtectSystem=strict` makes the directories
/// read-only, and MDBX then reads without its lock file. The modes of the files still let cl-store
/// write `mdbx.lck` only. No `-` before the path: cl-store does not start without the directories,
/// which the unit of cl-chain makes before ([`STORE_PROVISION`]).
const STORE_PATHS: &str = "\
# MDBX readers write mdbx.lck. The file modes keep mdbx.dat read-only.
ReadWritePaths=/var/lib/ethswarm-chain/store /var/lib/ethswarm-chain/columns
";

/// The hardening block (Vera, M4). UMask=0077: ipc sets the socket (0660), its
/// directory (0750) and lock (0600) modes explicitly, store-schema's writer the store env's
/// (directory 0750, `mdbx.dat` 0640, `mdbx.lck` 0660), and systemd sets RuntimeDirectoryMode=
/// and StateDirectoryMode=, so nothing needs a looser umask.
const HARDENING: &str = "\
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
";

/// The service units in start order, then [`TARGET`].
///
/// # Errors
///
/// `config` has no UID of cl-chain ([`Config::with_chain_uid`]).
pub fn generate(config: &Config) -> Result<Vec<Unit>, ConfigError> {
    if config.chain_uid.is_none() {
        let user = Chain.user();
        return Err(ConfigError(format!(
            "the unit of cl-verify needs the UID of {user}: create the user first, or give \
             --chain-uid <uid>"
        )));
    }
    let mut units: Vec<Unit> = config
        .services()
        .into_iter()
        .map(|svc| service_unit(svc, config))
        .collect();
    units.push(target_unit(config));
    Ok(units)
}

/// `After=` of `svc`: the units of `config` it comes after, and [`NETWORK_ONLINE`].
fn after(svc: Service, config: &Config) -> String {
    let services = config.services();
    let after = svc.after().iter().filter(|s| services.contains(s));
    let mut names: Vec<String> = after.map(|s| s.unit_name()).collect();
    if svc.needs_network() {
        names.push(NETWORK_ONLINE.to_owned());
    }
    names.join(" ")
}

fn service_unit(svc: Service, config: &Config) -> Unit {
    // Writing to a String cannot fail.
    let mut t = String::from(HEADER);
    let bin = svc.binary();
    let _ = write!(
        t,
        "[Unit]\nDescription=ETH Swarm ({}): {bin}\n",
        config.network
    );
    if svc.needs_network() {
        let _ = writeln!(t, "Wants={NETWORK_ONLINE}");
    }
    let after = after(svc, config);
    if !after.is_empty() {
        let _ = writeln!(t, "After={after}");
    }
    let lifecycle = if svc.is_vc() {
        vc_lifecycle(svc, config)
    } else {
        lifecycle(svc)
    };
    let _ = write!(t, "PartOf={TARGET}\n\n[Service]\n{lifecycle}");
    if matches!(svc, Chain) {
        t.push_str(STORE_PROVISION);
    }
    let args = config.args(svc, &Dirs::UNIT);
    if args.is_empty() {
        let _ = writeln!(
            t,
            "# It takes no argument: it reads {CONFIG_DIR}/{bin}.toml."
        );
    }
    if matches!(svc, Verify) {
        let _ = writeln!(
            t,
            "# --peer-uid is the UID of {}. If that UID changes, generate the units again.",
            Chain.user()
        );
    }
    let _ = write!(t, "ExecStart={}/{bin}", config.bin_dir);
    // The subcommand, then one `--flag value` per line.
    for arg in args {
        let gap = if arg.starts_with("--") {
            " \\\n    "
        } else {
            " "
        };
        let _ = write!(t, "{gap}{arg}");
    }
    t.push('\n');
    let user = svc.user();
    let _ = write!(t, "User={user}\nGroup={user}\n");
    let groups = svc.groups();
    if !groups.is_empty() {
        t.push_str("# The groups of the sockets it calls (ARCH V-9).\n");
        if matches!(svc, Chain | Store) {
            t.push_str("# And the group of cl-chain's store.\n");
        }
        let _ = writeln!(t, "SupplementaryGroups={}", groups.join(" "));
    }
    let _ = write!(
        t,
        "RuntimeDirectory=ethswarm/{bin}\nRuntimeDirectoryMode=0750\n"
    );
    if svc.stateful() {
        // cl-store passes through cl-chain's directory to the store env, as a member of its group.
        let mode = if matches!(svc, Chain) { "0710" } else { "0700" };
        let _ = write!(t, "StateDirectory={user}\nStateDirectoryMode={mode}\n");
    }
    if matches!(svc, Store) {
        t.push_str(STORE_PATHS);
    }
    for name in config.credentials(svc) {
        let _ = writeln!(t, "LoadCredential={name}:{CREDENTIALS_DIR}/{name}");
    }
    if let Some((high, max, no_swap)) = svc.memory(config.supernode) {
        if let Some(high) = high {
            let _ = writeln!(t, "MemoryHigh={high}");
        }
        let _ = writeln!(t, "MemoryMax={max}");
        if no_swap {
            t.push_str("MemorySwapMax=0\n");
        }
    }
    let _ = writeln!(t, "RestrictAddressFamilies={}", svc.address_families());
    if svc.loopback_only() {
        let what = if svc.is_vc() {
            "gRPC and /metrics"
        } else {
            "/metrics"
        };
        let _ = writeln!(
            t,
            "# IP only for {what} on 127.0.0.1 (crates/bn/cl-node/README.md)."
        );
        t.push_str("IPAddressAllow=localhost\nIPAddressDeny=any\n");
    }
    let _ = write!(t, "{HARDENING}\n[Install]\nWantedBy={TARGET}\n");
    Unit {
        name: svc.unit_name(),
        text: t,
    }
}

fn target_unit(config: &Config) -> Unit {
    let mut t = String::from(HEADER);
    let _ = writeln!(
        t,
        "[Unit]\nDescription=ETH Swarm beacon node ({}): {}",
        config.network,
        config.described()
    );
    for svc in config.services() {
        let _ = writeln!(t, "Wants={}", svc.unit_name());
    }
    t.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    Unit {
        name: TARGET.into(),
        text: t,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// The supernode profile gives cl-p2p `MemoryHigh=1280M` and `MemoryMax=1536M`.
    #[test]
    fn supernode_caps() {
        let config = Config::new("mainnet", true, Path::new("/usr/local/bin"))
            .unwrap()
            .with_chain_uid(1000)
            .unwrap();
        let units = generate(&config).unwrap();
        let p2p = units
            .iter()
            .find(|unit| unit.name.contains("p2p"))
            .expect("the p2p unit");
        assert!(
            p2p.text.contains("MemoryHigh=1280M"),
            "supernode cl-p2p MemoryHigh:\n{}",
            p2p.text
        );
        assert!(
            p2p.text.contains("MemoryMax=1536M"),
            "supernode cl-p2p MemoryMax:\n{}",
            p2p.text
        );
        let default = Config::new("mainnet", false, Path::new("/usr/local/bin"))
            .unwrap()
            .with_chain_uid(1000)
            .unwrap();
        let default_p2p = generate(&default)
            .unwrap()
            .into_iter()
            .find(|unit| unit.name.contains("p2p"))
            .expect("the p2p unit");
        assert!(
            !default_p2p.text.contains("MemoryHigh=1280M"),
            "the default profile is not the supernode profile"
        );
        assert!(default_p2p.text.contains("MemoryMax=1152M"));
    }
}

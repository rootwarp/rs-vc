//! Fetch and check the operator's checkpoint anchor from two providers.
//!
//! The rule: the operator names the anchor, as a weak-subjectivity checkpoint
//! ([`WsCheckpoint`], `block_root:epoch`). Two providers run by different operators must both
//! confirm it, then the block and the state are fetched by root, or the run aborts. The
//! providers are a consistency check: they never supply or replace the operator's root.
//! Equality is the fork-choice anchor condition
//! `anchor_block.state_root == hash_tree_root(anchor_state)`.
//!
//! 0. **Independence.** Both providers' hosts are resolved once; a common address (one
//!    machine behind two names) is refused ([`AnchorError::SameAddress`]) before any request,
//!    and every request then dials exactly those addresses (TLS and `Host` keep the name).
//! 1. **Resolve.** `GET /eth/v1/beacon/states/finalized/finality_checkpoints` on both (equal
//!    epochs with different roots: [`AnchorError::ProvidersDisagree`]). Each must have
//!    finalized the operator's epoch `E` ([`AnchorError::WsNotFinalized`]). Then each is asked
//!    for its own checkpoint block of `E`: `GET /eth/v1/beacon/headers/{slot}` at the first
//!    slot of `E`, and one slot back for each 404 (an empty slot), one epoch at most. The slot
//!    is finalized, so the answer cannot move during the run. The two headers must be canonical
//!    and equal, and their root must be the operator's ([`AnchorError::WsRootMismatch`]). Every
//!    later request is by root.
//! 2. **Fetch.** The block from A (`/eth/v2/beacon/blocks/{root}`) and the state from B
//!    (`/eth/v2/debug/beacon/states/{state_root}`), both SSZ with `Eth-Consensus-Version:
//!    gloas`, so no single provider supplies both. Bodies stream into `<out>/quarantine/` under
//!    the byte cap, the time limit and the floor of free disk space
//!    ([`crate::checkpoint::http`]).
//! 3. **Check.** `hash_tree_root(block.message) == root`; `block.message.state_root` equals
//!    the headers' `state_root` (and the other header fields match the block); the state is the
//!    post-block state (its slot is the block's and its `latest_block_header` is the block's
//!    with a zero `state_root`, not an epoch-boundary state); `hash_tree_root(state) ==
//!    state_root`, after `apply_updates()` on every milhouse field.
//!
//!    **The operator's epoch.** The spec asserts that the canonical block at epoch `E` has the
//!    operator's root (`phase0/weak-subjectivity.md`, sync procedure, step 2). Step 1 checks
//!    exactly that, at each provider, so a right root with a wrong epoch is refused. The block
//!    and the state are then bound to that header's slot. Their own epoch can be lower than
//!    `E`: the state is the block's post-state, not one advanced to the first slot of `E`. So
//!    the two asserts of `is_within_weak_subjectivity_period` do not apply to it as it is; they
//!    need `process_slots`, and the install checks them.
//! 4. **Refuse.** The proven state must be of the operator's network, have its fork digest, and
//!    be within its weak-subjectivity period by the operator's clock ([`checks`]). This is the
//!    last check, and no file is published before it. [`AnchorError::refusal`] gives the
//!    [`RefusalReason`] of these and of the mismatch and size refusals of the steps before.
//! 5. **Write.** The run log must name both providers ([`runlog::verify`]); then `publish`
//!    hard-links `block.ssz` and `state.ssz` out of quarantine and `anchor.json` from a new,
//!    uniquely named, fsynced temp file, none of them replacing an existing file, and fsyncs
//!    the directory. A failed step removes what was published; if that cleanup fails too, the
//!    error is [`AnchorError::PublishRolledBackIncompletely`] and lists the files left behind.
//!
//! **`anchor.json` is the commit marker.** It is linked last, so a crash (SIGKILL, power loss)
//! between the links can leave `block.ssz` or `state.ssz` without it, but never a partial
//! `anchor.json`. A consumer must ignore `block.ssz` and `state.ssz` unless an `anchor.json`
//! next to them names their sha256 values and they match.
//!
//! The output directory is opened once, with `O_DIRECTORY | O_NOFOLLOW`, and refused
//! ([`AnchorError::UnsafePath`]) if it is a symlink, owned by another user, or writable by
//! group or other; so is `quarantine/`. Every later file operation is relative to those held
//! descriptors ([`crate::checkpoint::outdir`]), so another user cannot redirect a write by
//! renaming a path after the checks.
//!
//! The run holds an exclusive `flock` on `<out>/.lock` from before the run log is opened until
//! publication, so two runs never share an output directory; each run also streams into its
//! own `quarantine/<random>/`.
//!
//! Any failure aborts with a named [`AnchorError`], deletes the quarantined bodies, records an
//! `abort` line in the run log, and leaves no `anchor.json` this run published, unless the
//! rollback of a failed publish fails too: then the error and the `abort` line's `left` list
//! name every file that may remain, and the operator deletes them.
//!
//! **A run that is dropped**, as on a SIGTERM of cl-sync, deletes its quarantined bodies too. It writes no
//! `abort` line.
//!
//! **A killed run** deletes nothing. Its `quarantine/<random>/` stays, with bodies that no check
//! passed or that were not published. Nothing reads them, as a consumer starts at `anchor.json`. The
//! next run into the directory removes them before its first request, and so does [`discard`]: it holds
//! the lock, so each such directory is of a run that is gone. The temp file of a cut publish goes too.
//! It removes only a directory with the name of a run that has nothing but `block.ssz` and `state.ssz`,
//! as regular files. Any other one stays as it is. If the run died while it published, with no
//! `anchor.json`, the links that it made in the output directory go too: each is one file with the one in
//! quarantine, so it is of that run. A `block.ssz` from anywhere else is never deleted, and it refuses
//! the run ([`AnchorError::OutputExists`]).
//!
//! [`check`] compares the two providers only. It takes no operator checkpoint and gives no
//! anchor: its candidate is the finalized checkpoint that both report, with the header asked
//! for by root. It has no network, so it does not run step 4. It runs the rest of steps 0 to 3 and
//! the run-log check, and writes nothing: no
//! output directory, run log file or anchor. Its bodies stream into a fresh private scratch directory
//! that is removed before it returns, and its run log stays in memory (echoed to stderr). It
//! is `anchor-fetch --check`, for the `ExecStartPre=` of a unit.
//!
//! The SSZ is decoded with the Gloas shape, the fork this fetcher requests; a response that
//! names another fork in `Eth-Consensus-Version` is refused ([`AnchorError::WrongFork`]).

use crate::checkpoint::api::{Checkpoint, FinalityResponse, HeaderData, HeaderResponse};
use crate::checkpoint::checks::{self, Chain, RefusalReason};
use crate::checkpoint::config::{Config, Provider};
use crate::checkpoint::http::{Client, Download};
use crate::checkpoint::outdir::{Dir, UnsafeReason};
use crate::checkpoint::runlog::{self, RunLog, RunLogError};
use crate::checkpoint::ws::WsCheckpoint;
use consensus_types::common::BeaconBlockHeader;
use consensus_types::primitives::Root;
use consensus_types::{forked, gloas, EthSpec, ForkName};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::json;
use state_transition::Preset;
use std::future::Future;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::SystemTime;
use tree_hash::TreeHash;

/// The anchor record, in the output directory.
pub const ANCHOR_FILE: &str = "anchor.json";
/// The run log, in the output directory (appended to on every run).
pub const RUN_LOG_FILE: &str = "run.log";
/// The anchor block's SSZ, in the output directory.
pub const BLOCK_FILE: &str = "block.ssz";
/// The anchor state's SSZ, in the output directory.
pub const STATE_FILE: &str = "state.ssz";
/// Where bodies are streamed before they pass every check: each run gets its own
/// `quarantine/<random>/` (mode 0700), removed when the run ends.
pub const QUARANTINE_DIR: &str = "quarantine";
/// `flock`ed by the run that owns the output directory, from before the run log is opened
/// until the anchor is published. Never deleted, so the lock is always on one inode.
pub const LOCK_FILE: &str = ".lock";

/// The fork this fetcher requests and decodes.
const FORK: ForkName = ForkName::Gloas;
const FINALITY_PATH: &str = "/eth/v1/beacon/states/finalized/finality_checkpoints";

/// Why an anchor fetch aborted. [`AnchorError::name`] is the name written to the run log and
/// printed by the binary; [`AnchorError::exit_code`] is never 0.
#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    /// The config is malformed.
    #[error("config: {0}")]
    Config(String),
    /// Both providers name the same operator.
    #[error("providers {a} and {b} are both run by operator {operator:?}")]
    SameOperator {
        a: String,
        b: String,
        operator: String,
    },
    /// Both providers sit on the same host.
    #[error("providers {a} and {b} share the host {host:?}")]
    SameHost { a: String, b: String, host: String },
    /// Both providers' host names end in the same two DNS labels (one domain, likely one
    /// operator; no public-suffix list is consulted).
    #[error("providers {a} and {b} are both under the domain {domain:?}")]
    SameDomain {
        a: String,
        b: String,
        domain: String,
    },
    /// The providers' host names resolve to a common address: one machine behind two names.
    #[error("providers {a} and {b} both resolve to {addr}")]
    SameAddress {
        a: String,
        b: String,
        addr: std::net::IpAddr,
    },
    /// The output directory already holds an anchor, block or state.
    #[error("{} already exists; an anchor is never replaced", path.display())]
    OutputExists { path: PathBuf },
    /// The output directory, its quarantine, or a file the run opens in it is a symlink, of
    /// the wrong type, owned by another user, or writable by group or other.
    #[error("{} {reason}; refusing to use it", path.display())]
    UnsafePath { path: PathBuf, reason: UnsafeReason },
    /// Another run holds the output directory's lock.
    #[error("{} is in use by another anchor-fetch run", path.display())]
    OutDirBusy { path: PathBuf },
    /// The request did not complete: connect, TLS or HTTP failure.
    #[error("{provider}: GET {path}: {reason}")]
    Transport {
        provider: String,
        path: String,
        reason: String,
    },
    /// The request or its body timed out.
    #[error("{provider}: GET {path}: timed out")]
    Timeout { provider: String, path: String },
    /// The provider answered with a status other than 200.
    #[error("{provider}: GET {path}: HTTP {status}")]
    HttpStatus {
        provider: String,
        path: String,
        status: u16,
    },
    /// The response is not what the beacon API specifies, or not about the asked-for object.
    #[error("{provider}: GET {path}: {reason}")]
    BadResponse {
        provider: String,
        path: String,
        reason: String,
    },
    /// The body is over the cap: by its `Content-Length` (nothing was read) or while reading
    /// (the partial file was deleted).
    #[error("{provider}: GET {path}: body over the {limit}-byte cap (Content-Length {content_length:?})")]
    BodyTooLarge {
        provider: String,
        path: String,
        limit: u64,
        content_length: Option<u64>,
    },
    /// The body, or its next bytes, would take the free space under the floor. The partial file was
    /// deleted.
    #[error(
        "{}: {free} bytes are free, {more} more are needed, and {floor} must stay free",
        path.display()
    )]
    DiskFloor {
        path: PathBuf,
        free: u64,
        more: u64,
        floor: u64,
    },
    /// The providers do not agree on the finalized root or its header.
    #[error("providers disagree: {0}")]
    ProvidersDisagree(String),
    /// The providers' checkpoint block is not the operator's: one of them is wrong, or the
    /// operator's root or epoch is.
    #[error(
        "{provider}: the checkpoint block of epoch {epoch} is {got}, the operator's \
         weak-subjectivity checkpoint says {expected}"
    )]
    WsRootMismatch {
        provider: String,
        epoch: u64,
        expected: Root,
        got: Root,
    },
    /// A provider has not finalized the operator's checkpoint epoch, so it cannot confirm it.
    #[error(
        "{provider}: finalized epoch {finalized} is before epoch {epoch} of the operator's \
         weak-subjectivity checkpoint"
    )]
    WsNotFinalized {
        provider: String,
        epoch: u64,
        finalized: u64,
    },
    /// A provider reports the candidate block as not canonical.
    #[error("{provider}: block {root} is not canonical")]
    NotCanonical { provider: String, root: Root },
    /// The response's `Eth-Consensus-Version` is not the requested fork; its body was not read.
    #[error("{provider}: GET {path}: Eth-Consensus-Version {got:?}, expected {expected}")]
    WrongFork {
        provider: String,
        path: String,
        expected: String,
        got: String,
    },
    /// A body is not valid Gloas SSZ.
    #[error("{what}: {reason}")]
    Decode { what: &'static str, reason: String },
    /// `hash_tree_root(block.message)` is not the agreed root.
    #[error("block root mismatch: hash_tree_root(block.message) is {got}, expected {expected}")]
    BlockRootMismatch { expected: Root, got: Root },
    /// `block.message.state_root` is not the headers' `state_root`.
    #[error("header state_root mismatch: the headers say {header}, the block says {block}")]
    HeaderStateRootMismatch { header: Root, block: Root },
    /// Another header field is not the block's.
    #[error("the agreed header's {field} is not the block's")]
    HeaderBlockMismatch { field: &'static str },
    /// The state is not the block's post-block state (e.g. an epoch-boundary state).
    #[error("the state is not the block's post-block state: {reason}")]
    StateNotPostBlock { reason: String },
    /// `hash_tree_root(state)` is not the agreed `state_root`.
    #[error("state root mismatch: hash_tree_root(state) is {got}, expected {expected}")]
    StateRootMismatch { expected: Root, got: Root },
    /// The anchor is past its weak-subjectivity period ([`checks::ws_period`]).
    #[error(
        "stale anchor: the clock is in epoch {current_epoch}, the weak-subjectivity period of the \
         anchor ended with epoch {} (state epoch {state_epoch} + {ws_period})",
        state_epoch.saturating_add(*ws_period)
    )]
    Stale {
        current_epoch: u64,
        state_epoch: u64,
        ws_period: u64,
    },
    /// The anchor is later than the clock, so its age is unknown. `current_epoch` is `None`
    /// before the network's genesis.
    #[error(
        "anchor from the future: the checkpoint is of epoch {epoch}, the clock is {}",
        current_epoch.map_or("before genesis".to_owned(), |e| format!("in epoch {e}"))
    )]
    FutureAnchor {
        epoch: u64,
        current_epoch: Option<u64>,
    },
    /// The state is of another network than the operator's.
    #[error("wrong network: the state's {field} is {got}, {network} has {expected}")]
    WrongNetwork {
        network: String,
        field: &'static str,
        expected: String,
        got: String,
    },
    /// The state's fork, and so its fork digest, is not the network's at the anchor's epoch.
    #[error("wrong fork digest at epoch {epoch}: the state has {got}, {network} has {expected}")]
    WrongForkDigest {
        network: String,
        epoch: u64,
        expected: String,
        got: String,
    },
    /// A run log does not name both providers.
    #[error("run log: {0}")]
    RunLog(#[from] RunLogError),
    /// A local file operation failed.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    /// Publishing failed (`cause`) and so did removing what it had published (`cleanup`): the
    /// files in `left` may still be in the output directory. Recovery: delete them by hand.
    #[error(
        "{cause}; the rollback failed too ({cleanup}): delete these files by hand: {}",
        display_paths(left)
    )]
    PublishRolledBackIncompletely {
        cause: Box<AnchorError>,
        cleanup: String,
        left: Vec<PathBuf>,
    },
}

impl AnchorError {
    /// The error's name in the run log and on stderr.
    pub fn name(&self) -> &'static str {
        match self {
            AnchorError::Config(_) => "config",
            AnchorError::SameOperator { .. } => "same_operator",
            AnchorError::SameHost { .. } => "same_host",
            AnchorError::SameDomain { .. } => "same_domain",
            AnchorError::SameAddress { .. } => "same_address",
            AnchorError::OutputExists { .. } => "output_exists",
            AnchorError::UnsafePath { .. } => "unsafe_path",
            AnchorError::OutDirBusy { .. } => "out_dir_busy",
            AnchorError::Transport { .. } => "transport",
            AnchorError::Timeout { .. } => "timeout",
            AnchorError::HttpStatus { .. } => "http_status",
            AnchorError::BadResponse { .. } => "bad_response",
            AnchorError::BodyTooLarge { .. } => "body_too_large",
            AnchorError::DiskFloor { .. } => "disk_floor",
            AnchorError::ProvidersDisagree(_) => "providers_disagree",
            AnchorError::WsRootMismatch { .. } => "ws_root_mismatch",
            AnchorError::WsNotFinalized { .. } => "ws_not_finalized",
            AnchorError::NotCanonical { .. } => "not_canonical",
            AnchorError::WrongFork { .. } => "wrong_fork",
            AnchorError::Decode { .. } => "decode",
            AnchorError::BlockRootMismatch { .. } => "block_root_mismatch",
            AnchorError::HeaderStateRootMismatch { .. } => "header_state_root_mismatch",
            AnchorError::HeaderBlockMismatch { .. } => "header_block_mismatch",
            AnchorError::StateNotPostBlock { .. } => "state_not_post_block",
            AnchorError::StateRootMismatch { .. } => "state_root_mismatch",
            AnchorError::Stale { .. } => "stale",
            AnchorError::FutureAnchor { .. } => "future_anchor",
            AnchorError::WrongNetwork { .. } => "wrong_network",
            AnchorError::WrongForkDigest { .. } => "wrong_fork_digest",
            AnchorError::RunLog(_) => "run_log",
            AnchorError::Io { .. } => "io",
            AnchorError::PublishRolledBackIncompletely { .. } => "publish_rollback_incomplete",
        }
    }

    /// The files a failed rollback left in the output directory (empty for every other
    /// error); the operator deletes them.
    pub fn left_behind(&self) -> &[PathBuf] {
        match self {
            AnchorError::PublishRolledBackIncompletely { left, .. } => left,
            _ => &[],
        }
    }

    /// The process exit code: 1 a provider served something that fails a check, 2 the config
    /// or output directory is refused, 3 a provider could not be reached or refused the
    /// request, 4 a local I/O or run-log failure, or no room on the disk.
    pub fn exit_code(&self) -> u8 {
        match self {
            AnchorError::Config(_)
            | AnchorError::SameOperator { .. }
            | AnchorError::SameHost { .. }
            | AnchorError::SameDomain { .. }
            | AnchorError::SameAddress { .. }
            | AnchorError::OutputExists { .. }
            | AnchorError::UnsafePath { .. }
            | AnchorError::OutDirBusy { .. } => 2,
            AnchorError::Transport { .. }
            | AnchorError::Timeout { .. }
            | AnchorError::HttpStatus { .. } => 3,
            AnchorError::RunLog(_)
            | AnchorError::DiskFloor { .. }
            | AnchorError::Io { .. }
            | AnchorError::PublishRolledBackIncompletely { .. } => 4,
            AnchorError::BadResponse { .. }
            | AnchorError::BodyTooLarge { .. }
            | AnchorError::ProvidersDisagree(_)
            | AnchorError::WsRootMismatch { .. }
            | AnchorError::WsNotFinalized { .. }
            | AnchorError::NotCanonical { .. }
            | AnchorError::WrongFork { .. }
            | AnchorError::Decode { .. }
            | AnchorError::BlockRootMismatch { .. }
            | AnchorError::HeaderStateRootMismatch { .. }
            | AnchorError::HeaderBlockMismatch { .. }
            | AnchorError::StateNotPostBlock { .. }
            | AnchorError::StateRootMismatch { .. }
            | AnchorError::Stale { .. }
            | AnchorError::FutureAnchor { .. }
            | AnchorError::WrongNetwork { .. }
            | AnchorError::WrongForkDigest { .. } => 1,
        }
    }

    /// The reason code if this is a refusal of the anchor itself; `None` for every other abort
    /// (config, transport, local I/O, a malformed response). A refusal exits 1.
    pub fn refusal(&self) -> Option<RefusalReason> {
        match self {
            AnchorError::Stale { .. } => Some(RefusalReason::Stale),
            AnchorError::FutureAnchor { .. } => Some(RefusalReason::FutureAnchor),
            AnchorError::WrongNetwork { .. } => Some(RefusalReason::WrongNetwork),
            AnchorError::WrongForkDigest { .. } => Some(RefusalReason::WrongForkDigest),
            AnchorError::ProvidersDisagree(_)
            | AnchorError::WsRootMismatch { .. }
            | AnchorError::BlockRootMismatch { .. }
            | AnchorError::HeaderStateRootMismatch { .. }
            | AnchorError::HeaderBlockMismatch { .. }
            | AnchorError::StateNotPostBlock { .. }
            | AnchorError::StateRootMismatch { .. } => Some(RefusalReason::ProviderMismatch),
            AnchorError::BodyTooLarge { .. } => Some(RefusalReason::Oversize),
            _ => None,
        }
    }
}

/// A provider, as recorded in `anchor.json`, with the root pair it reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRecord {
    /// `a` (block) or `b` (state).
    pub role: String,
    pub name: String,
    pub operator: String,
    /// `scheme://host:port`, plus `/…` for a base path: never the path, which may hold a key.
    pub url: String,
    /// The block root of this provider's own header, `0x` hex.
    pub block_root: String,
    /// The `state_root` of this provider's own header, `0x` hex.
    pub state_root: String,
}

/// A downloaded body, as recorded in `anchor.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// File name in the output directory.
    pub file: String,
    /// sha256 of the file, lower-case hex.
    pub sha256: String,
    /// File length.
    pub bytes: u64,
    /// Name of the provider it came from.
    pub provider: String,
}

/// `anchor.json`: the checked anchor, for checkpoint sync to start from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// The operator's weak-subjectivity checkpoint, as given: `block_root:epoch`.
    pub ws_checkpoint: String,
    /// The anchor block root, `0x` hex: the operator's, and both providers'.
    pub block_root: String,
    /// The block's (and post-block state's) slot.
    pub slot: u64,
    /// `compute_epoch_at_slot(slot)`, the fork-choice anchor epoch. Lower than the epoch of
    /// `ws_checkpoint` when that epoch's first slot is empty.
    pub epoch: u64,
    /// The operator's checkpoint epoch, which both providers have finalized.
    pub finalized_epoch: u64,
    /// `block.message.state_root == hash_tree_root(state)`, `0x` hex.
    pub state_root: String,
    /// The fork of both bodies.
    pub fork: String,
    pub block: FileRecord,
    pub state: FileRecord,
    /// Both providers, A then B.
    pub providers: Vec<ProviderRecord>,
    /// When the anchor was written, UTC RFC 3339.
    pub fetched_at: String,
}

/// What `anchor-fetch --check` found both providers agree on. It is no anchor: no operator
/// checkpoint confirms it, and nothing was written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreement {
    /// The agreed block root, `0x` hex.
    pub block_root: String,
    /// The block's (and post-block state's) slot.
    pub slot: u64,
    /// The finalized checkpoint epoch the root was taken from.
    pub finalized_epoch: u64,
    /// `block.message.state_root == hash_tree_root(state)` == both headers' `state_root`.
    pub state_root: String,
    /// The fork of both bodies.
    pub fork: String,
    /// Both providers, A (block) then B (state), their URLs redacted.
    pub providers: Vec<ProviderRecord>,
    /// When the check passed, UTC RFC 3339.
    pub checked_at: String,
}

/// `0x` + 64 lower-case hex digits.
pub fn root_hex(root: &Root) -> String {
    format!("0x{}", alloy_primitives::hex::encode(root))
}

/// Runs one fetch of the operator's checkpoint `ws` on `chain`: reads `config_path`, writes into
/// `out_dir` (created mode 0700 if missing), appends to its run log (echoed to stderr with `echo`). On success `anchor.json` exists and
/// is returned; on any error the error is the run log's last line and this run published
/// nothing, unless the publish's rollback failed
/// ([`AnchorError::PublishRolledBackIncompletely`] lists what may remain).
///
/// After a refusal ([`AnchorError::refusal`]) `out_dir` holds the run log, the unlocked lock file
/// and an empty `quarantine/`: the bodies stream into quarantine before the decision and are
/// deleted with it.
///
/// An unsafe `out_dir` (a symlink, another user's, or group/other-writable) or `run.log` is
/// refused with [`AnchorError::UnsafePath`] before anything is written. The run holds an
/// exclusive `flock` on `<out>/.lock` throughout; a second run into the same directory fails
/// at once with [`AnchorError::OutDirBusy`] and leaves the run log alone.
pub async fn run<E: Preset>(
    config_path: &Path,
    out_dir: &Path,
    ws: WsCheckpoint,
    chain: &Chain<'_>,
    echo: bool,
) -> Result<Anchor, AnchorError> {
    run_with::<E>(
        Source::File(config_path),
        out_dir,
        ws,
        chain,
        echo,
        &RealFs,
        &SystemResolver,
    )
    .await
}

/// [`run`] with a `config` that is loaded already, and no echo.
pub async fn run_config<E: Preset>(
    config: &Config,
    out_dir: &Path,
    ws: WsCheckpoint,
    chain: &Chain<'_>,
) -> Result<Anchor, AnchorError> {
    let config = Source::Loaded(config);
    run_with::<E>(config, out_dir, ws, chain, false, &RealFs, &SystemResolver).await
}

/// Removes the anchor of an earlier run from `out_dir`, if it is there: `anchor.json` first, as it
/// is the commit marker. What a killed run left goes as the module docs say. The run log stays.
///
/// # Errors
///
/// `out_dir` is not safe to use or another run has its lock, or a file cannot be removed.
pub fn discard(out_dir: &Path) -> Result<(), AnchorError> {
    // `open_out` creates a directory that is not there.
    if !out_dir.exists() {
        return Ok(());
    }
    let out = Dir::open_out(out_dir)?;
    let _lock = lock_out_dir(&out)?;
    for file in [ANCHOR_FILE, STATE_FILE, BLOCK_FILE] {
        if out.exists(file)? {
            out.unlink(file)
                .map_err(|e| io_err("remove", &out.join(file), e))?;
        }
    }
    remove_temp_files(&out)?;
    if out.exists(QUARANTINE_DIR)? {
        let quarantine = out.open_child(QUARANTINE_DIR, false)?;
        Fetch::remove_leftovers(&out, &quarantine, |_, _| Ok(()))?;
    }
    out.sync().map_err(|e| io_err("fsync", out.path(), e))
}

/// Where a run has its config from.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// The file at this path, which the run reads.
    File(&'a Path),
    /// The caller.
    Loaded(&'a Config),
}

/// [`run`] with the publish step's file operations from `fs`.
pub(crate) async fn run_with<E: Preset>(
    config: Source<'_>,
    out_dir: &Path,
    ws: WsCheckpoint,
    chain: &Chain<'_>,
    echo: bool,
    fs: &dyn PublishFs,
    resolver: &dyn Resolve,
) -> Result<Anchor, AnchorError> {
    let out = Dir::open_out(out_dir)?;
    let lock = lock_out_dir(&out)?;
    let mut log = RunLog::open_in(&out, RUN_LOG_FILE, echo)?;
    log_event(
        &mut log,
        "start",
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "config": match config {
                Source::File(path) => path.display().to_string(),
                Source::Loaded(_) => "(given)".to_owned(),
            },
            "out_dir": out_dir.display().to_string(),
            "ws_checkpoint": ws.to_string(),
            "network": chain.config.config_name(),
        }),
    )?;
    let mut fetch = Fetch {
        mode: Mode::Fetch(ws),
        log,
        out,
        quarantine: None,
    };
    let result = fetch.run::<E>(config, ws, chain, fs, resolver).await;
    let _lock = remove(fetch.quarantine.take(), lock).await;
    result.map_err(|e| abort(&mut fetch.log, e))
}

/// Runs the provider checks of [`run`] against the providers of `config` and writes nothing:
/// no output directory, no `anchor.json`, block, state or run log. Unlike [`run`], it has no
/// operator checkpoint: both providers must report the same finalized checkpoint (one ahead of
/// the other is refused), and that is what it checks. The bodies stream into a new private directory (mode
/// 0700) under `scratch_parent`, removed before this returns, pass or fail, and when the
/// returned future is dropped (a cancelled check). The run log is kept in memory and, with `echo`, written to stderr; it names both
/// providers by their redacted URL. `Ok` only if both providers agree on the finalized root
/// and its header, `hash_tree_root(block.message)` is that root, the block's `state_root` is
/// the headers', and `hash_tree_root(state)` is that state root; every error is
/// [`AnchorError`], with its non-zero [`AnchorError::exit_code`].
pub async fn check<E: EthSpec>(
    config: &Config,
    scratch_parent: &Path,
    echo: bool,
) -> Result<Agreement, AnchorError> {
    check_logged::<E>(
        config,
        scratch_parent,
        RunLog::in_memory(echo),
        &SystemResolver,
    )
    .await
    .0
}

/// [`check`] into `log`, which is handed back.
pub(crate) async fn check_logged<E: EthSpec>(
    config: &Config,
    scratch_parent: &Path,
    mut log: RunLog,
    resolver: &dyn Resolve,
) -> (Result<Agreement, AnchorError>, RunLog) {
    let start = log_event(
        &mut log,
        "start",
        json!({"version": env!("CARGO_PKG_VERSION"), "mode": "check"}),
    );
    if let Err(e) = start {
        return (Err(e), log);
    }
    // Removed when it goes out of scope, so a cancelled check (a signal, a dropped future)
    // leaves nothing behind either.
    let mut scratch = match Scratch::create(scratch_parent) {
        Ok(s) => s,
        Err(e) => return (Err(abort(&mut log, e)), log),
    };
    let Some(out) = scratch.dir.take() else {
        let e = io_err("open", &scratch.path, io::Error::other("not opened"));
        return (Err(abort(&mut log, e)), log);
    };
    let mut fetch = Fetch {
        mode: Mode::Check,
        log,
        out,
        quarantine: None,
    };
    let result = fetch.check_anchor::<E>(config, resolver).await;
    remove(fetch.quarantine.take(), ()).await;
    let Fetch { mut log, out, .. } = fetch;
    drop(out);
    // A check writes nothing: a scratch directory it cannot remove fails it.
    let removed = scratch.remove();
    match result.and_then(|agreement| removed.map(|()| agreement)) {
        Ok(agreement) => match log_event(
            &mut log,
            "agreed",
            serde_json::to_value(&agreement).unwrap_or_default(),
        ) {
            Ok(()) => (Ok(agreement), log),
            Err(e) => (Err(e), log),
        },
        Err(e) => (Err(abort(&mut log, e)), log),
    }
}

/// Records `e` as the run's `abort` line (best effort: the error already says what went
/// wrong) and returns it.
fn abort(log: &mut RunLog, e: AnchorError) -> AnchorError {
    let mut fields = json!({"error": e.name(), "message": e.to_string()});
    if let Some(reason) = e.refusal() {
        fields["refusal"] = json!(reason.code());
        fields["operator_text"] = json!(reason.operator_text());
    }
    let left = e.left_behind();
    if !left.is_empty() {
        let left: Vec<_> = left.iter().map(|p| p.display().to_string()).collect();
        fields["left"] = json!(left);
    }
    let _ = log.event("abort", fields);
    e
}

/// The private directory a check streams its bodies into: `<parent>/anchor-fetch-check.<random>`,
/// created mode 0700 (never an existing one) and checked like an output directory. Dropping
/// it removes it with everything in it.
pub(crate) struct Scratch {
    pub(crate) path: PathBuf,
    /// Taken by the check that streams into it.
    dir: Option<Dir>,
    /// [`Scratch::remove`] already ran.
    removed: bool,
}

impl Scratch {
    pub(crate) fn create(parent: &Path) -> Result<Self, AnchorError> {
        let path = parent.join(format!("anchor-fetch-check.{}", random_name()?));
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&path)
            .map_err(|e| io_err("create", &path, e))?;
        let mut scratch = Self {
            path,
            dir: None,
            removed: false,
        };
        // On a refusal, dropping `scratch` removes the directory again.
        scratch.dir = Some(Dir::open_out(&scratch.path)?);
        Ok(scratch)
    }

    /// Removes the directory and everything in it (never following a symlink in it).
    fn remove(&mut self) -> Result<(), AnchorError> {
        self.dir = None;
        self.removed = true;
        std::fs::remove_dir_all(&self.path).map_err(|e| io_err("remove", &self.path, e))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.remove();
        }
    }
}

/// Opens `<out>/.lock` (mode 0600, never through a symlink) and takes an exclusive,
/// non-blocking `flock` on it; the lock lasts as long as the returned file.
fn lock_out_dir(out: &Dir) -> Result<std::fs::File, AnchorError> {
    use rustix::fs::FlockOperation;
    let file = out.open_private_file(LOCK_FILE, OFlags::RDWR)?;
    match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => Err(AnchorError::OutDirBusy {
            path: out.path().to_owned(),
        }),
        Err(e) => Err(io_err("flock", &out.join(LOCK_FILE), e.into())),
    }
}

/// A boxed resolution, so [`Resolve`] stays object safe.
pub(crate) type Resolution<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// Resolves a provider's host to its addresses, so tests can answer from a table.
pub(crate) trait Resolve: Sync {
    /// The addresses of `host` (a name or an IP literal) at `port`.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Resolution<'a>;
}

/// The system resolver (`getaddrinfo` through tokio).
pub(crate) struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Resolution<'a> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

/// The file operations of the publish step and its rollback, so tests can fail one of them.
pub(crate) trait PublishFs: Sync {
    /// Hard-links `name` in `from` to `to_name` in `to`, failing with `AlreadyExists` rather
    /// than replacing it.
    fn link(&self, from: &Dir, name: &str, to: &Dir, to_name: &str) -> io::Result<()>;
    /// Removes the file `name` in `dir`.
    fn unlink(&self, dir: &Dir, name: &str) -> io::Result<()>;
    /// fsyncs the directory `dir`.
    fn sync_dir(&self, dir: &Dir) -> io::Result<()>;
}

/// The real file system.
pub(crate) struct RealFs;

impl PublishFs for RealFs {
    fn link(&self, from: &Dir, name: &str, to: &Dir, to_name: &str) -> io::Result<()> {
        from.link(name, to, to_name)
    }

    fn unlink(&self, dir: &Dir, name: &str) -> io::Result<()> {
        dir.unlink(name)
    }

    fn sync_dir(&self, dir: &Dir) -> io::Result<()> {
        dir.sync()
    }
}

/// `quarantine/` and this run's own `quarantine/<random>/` in it, which goes with it: after a failure the
/// bodies are untrusted, and after publishing they are hard-linked into the output directory.
struct Quarantine {
    parent: Dir,
    name: String,
    /// `None` only in the drop.
    run: Option<Dir>,
}

/// Drops `quarantine` on a blocking thread, as a state can have 512 MiB to free, and gives `lock` back.
/// The thread has the lock until then, also if this future is dropped.
async fn remove<L: Send + 'static>(quarantine: Option<Quarantine>, lock: L) -> Option<L> {
    let remove = move || {
        drop(quarantine);
        lock
    };
    tokio::task::spawn_blocking(remove).await.ok()
}

/// For a run that is dropped or that panics. Else [`remove`] does it.
impl Drop for Quarantine {
    fn drop(&mut self) {
        // Some file systems refuse to remove a directory that is open.
        drop(self.run.take());
        let _ = self.parent.remove_child(&self.name);
    }
}

/// Everything both providers agreed on, every check passed.
struct Agreed<E: EthSpec> {
    resolved: Resolved,
    /// The block's body in quarantine, from A.
    block: Download,
    /// The state's body in quarantine, from B.
    state: Download,
    /// The decoded state.
    anchor_state: Box<gloas::BeaconState<E>>,
}

/// The agreed candidate after resolution.
struct Resolved {
    root: Root,
    finalized_epoch: u64,
    /// Both providers with the root pair each reported, A then B.
    providers: Vec<ProviderRecord>,
    header: BeaconBlockHeader,
}

/// What a run does with an agreed anchor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// [`run`]: publish it, if it is the operator's checkpoint.
    Fetch(WsCheckpoint),
    /// [`check`]: only report it. Both providers must report the same finalized checkpoint.
    Check,
}

struct Fetch {
    mode: Mode,
    log: RunLog,
    out: Dir,
    /// Opened first thing in [`Fetch::run`].
    quarantine: Option<Quarantine>,
}

impl Fetch {
    fn event(&mut self, event: &str, fields: serde_json::Value) -> Result<(), AnchorError> {
        log_event(&mut self.log, event, fields)
    }

    fn check(&mut self, check: &str, ok: bool) -> Result<(), AnchorError> {
        self.event("check", json!({"check": check, "ok": ok}))
    }

    /// Opens `quarantine/` (mode 0700, created if missing), removes what killed runs left in it, and
    /// creates this run's own `quarantine/<random>/` (mode 0700). Both are refused unless safe.
    fn open_quarantine(&mut self) -> Result<(), AnchorError> {
        let parent = self.out.open_child(QUARANTINE_DIR, true)?;
        parent.make_private()?;
        remove_temp_files(&self.out)?;
        let Self { out, log, .. } = self;
        Self::remove_leftovers(out, &parent, |name, files| {
            let fields = json!({"quarantine": name, "files": files});
            log_event(log, "leftover_removed", fields)
        })?;
        let name = random_name()?;
        let run = Some(parent.create_child(&name)?);
        self.quarantine = Some(Quarantine { parent, name, run });
        Ok(())
    }

    /// Removes what killed runs left in `quarantine`, and the links of a publish that one of them did
    /// not end (see the module docs). `removed` gets the name and the files of each directory. The
    /// caller holds the lock of `out`, so no such run is alive.
    fn remove_leftovers(
        out: &Dir,
        quarantine: &Dir,
        mut removed: impl FnMut(&str, &[&str]) -> Result<(), AnchorError>,
    ) -> Result<(), AnchorError> {
        for name in quarantine.names()? {
            let Some(name) = name.to_str().filter(|n| is_random_name(n)) else {
                continue;
            };
            // A symlink, a file or a directory of another user is of no run.
            let Ok(run) = quarantine.open_child(name, false) else {
                continue;
            };
            let Some(files) = run.only_files(&[BLOCK_FILE, STATE_FILE])? else {
                continue;
            };
            if !out.exists(ANCHOR_FILE)? {
                for file in &files {
                    if run.same_file(file, out)? {
                        let path = out.join(file);
                        out.unlink(file).map_err(|e| io_err("remove", &path, e))?;
                    }
                }
                // Before the proof that they are of that run goes.
                out.sync().map_err(|e| io_err("fsync", out.path(), e))?;
            }
            for file in &files {
                run.unlink(file)
                    .map_err(|e| io_err("remove", &run.join(file), e))?;
            }
            quarantine
                .remove_empty(name)
                .map_err(|e| io_err("remove", run.path(), e))?;
            removed(name, &files)?;
        }
        Ok(())
    }

    /// This run's quarantine directory.
    fn run_dir(&self) -> Result<&Dir, AnchorError> {
        self.quarantine
            .as_ref()
            .and_then(|q| q.run.as_ref())
            .ok_or_else(|| AnchorError::Io {
                context: "quarantine".into(),
                source: io::Error::other("not opened"),
            })
    }

    /// Names both providers in the run log, by redacted URL.
    fn log_providers(&mut self, config: &Config) -> Result<(), AnchorError> {
        for (role, p) in [("a", &config.a), ("b", &config.b)] {
            self.event(
                "provider",
                json!({"role": role, "name": p.name, "operator": p.operator, "url": p.redacted_url()}),
            )?;
        }
        Ok(())
    }

    /// Resolves, fetches and checks the anchor (the bodies stay in quarantine), then checks
    /// that the run log names both providers.
    async fn agree<E: EthSpec>(
        &mut self,
        config: &Config,
        resolver: &dyn Resolve,
    ) -> Result<Agreed<E>, AnchorError> {
        let pins = self.addresses_apart(config, resolver).await?;
        if config.allow_insecure_http {
            self.event("insecure_http_allowed", json!({}))?;
        }
        // Every request dials the addresses just checked, never a fresh lookup.
        let client = Client::new(
            config.request_timeout,
            config.body_timeout,
            config.min_free_disk_bytes,
        )?
        .pinned(pins);

        let resolved = self.resolve::<E>(&client, config).await?;
        let (block, block_download) = self.fetch_block::<E>(&client, config, &resolved).await?;
        let (anchor_state, state) = self
            .fetch_state::<E>(&client, config, &resolved, &block)
            .await?;

        self.log.verify()?;
        self.check("run_log_names_providers", true)?;
        Ok(Agreed {
            resolved,
            block: block_download,
            state,
            anchor_state,
        })
    }

    /// Resolves both providers' hosts, once, and refuses them if they share an address (one
    /// machine behind two names), before any request. Returns host → addresses, which the
    /// client is pinned to, so a later answer cannot put both on one machine.
    async fn addresses_apart(
        &mut self,
        config: &Config,
        resolver: &dyn Resolve,
    ) -> Result<std::collections::HashMap<String, Vec<IpAddr>>, AnchorError> {
        let mut sets = Vec::with_capacity(2);
        for p in [&config.a, &config.b] {
            let path = "(name resolution)";
            let unresolved = |reason: String| AnchorError::Transport {
                provider: p.name.clone(),
                path: path.into(),
                reason,
            };
            let lookup = resolver.resolve(&p.host, p.port);
            let mut addrs: Vec<IpAddr> = tokio::time::timeout(config.request_timeout, lookup)
                .await
                .map_err(|_| AnchorError::Timeout {
                    provider: p.name.clone(),
                    path: path.into(),
                })?
                .map_err(|e| unresolved(format!("resolve: {e}")))?
                .into_iter()
                .map(|ip| ip.to_canonical())
                .collect();
            addrs.sort_unstable();
            addrs.dedup();
            if addrs.is_empty() {
                return Err(unresolved("resolved to no address".into()));
            }
            self.event(
                "addresses",
                json!({"provider": p.name, "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>()}),
            )?;
            sets.push(addrs);
        }
        let shared = sets[0].iter().find(|ip| sets[1].contains(ip)).copied();
        self.check("providers_resolve_apart", shared.is_none())?;
        match shared {
            Some(addr) => Err(AnchorError::SameAddress {
                a: config.a.name.clone(),
                b: config.b.name.clone(),
                addr,
            }),
            None => Ok([&config.a, &config.b]
                .into_iter()
                .map(|p| p.host.clone())
                .zip(sets)
                .collect()),
        }
    }

    /// [`check`]: every check, nothing published.
    async fn check_anchor<E: EthSpec>(
        &mut self,
        config: &Config,
        resolver: &dyn Resolve,
    ) -> Result<Agreement, AnchorError> {
        self.open_quarantine()?;
        self.log_providers(config)?;
        let Agreed { resolved, .. } = self.agree::<E>(config, resolver).await?;
        Ok(Agreement {
            block_root: root_hex(&resolved.root),
            slot: resolved.header.slot,
            finalized_epoch: resolved.finalized_epoch,
            state_root: root_hex(&resolved.header.state_root),
            fork: FORK.as_str().into(),
            providers: resolved.providers,
            checked_at: runlog::rfc3339_utc(SystemTime::now()),
        })
    }

    async fn run<E: Preset>(
        &mut self,
        config: Source<'_>,
        ws: WsCheckpoint,
        chain: &Chain<'_>,
        fs: &dyn PublishFs,
        resolver: &dyn Resolve,
    ) -> Result<Anchor, AnchorError> {
        self.open_quarantine()?;
        let config = match config {
            Source::File(path) => Config::load(path)?,
            Source::Loaded(config) => config.clone(),
        };
        self.log_providers(&config)?;
        // Checked up front so a run does not download for nothing; publish enforces it.
        for file in [ANCHOR_FILE, BLOCK_FILE, STATE_FILE] {
            if self.out.exists(file)? {
                return Err(AnchorError::OutputExists {
                    path: self.out.join(file),
                });
            }
        }
        let Agreed {
            resolved,
            block,
            state,
            anchor_state,
        } = self.agree::<E>(&config, resolver).await?;
        self.refuse_unfit(chain, ws, &anchor_state)?;
        drop(anchor_state);

        let file = |file: &str, d: &Download, p: &Provider| FileRecord {
            file: file.into(),
            sha256: alloy_primitives::hex::encode(d.sha256),
            bytes: d.len,
            provider: p.name.clone(),
        };
        let anchor = Anchor {
            ws_checkpoint: ws.to_string(),
            block_root: root_hex(&resolved.root),
            slot: resolved.header.slot,
            epoch: E::epoch_at_slot(resolved.header.slot),
            finalized_epoch: resolved.finalized_epoch,
            state_root: root_hex(&resolved.header.state_root),
            fork: FORK.as_str().into(),
            block: file(BLOCK_FILE, &block, &config.a),
            state: file(STATE_FILE, &state, &config.b),
            providers: resolved.providers,
            fetched_at: runlog::rfc3339_utc(SystemTime::now()),
        };
        let text = serde_json::to_vec_pretty(&anchor).map_err(|e| AnchorError::Io {
            context: "serialize anchor.json".into(),
            source: e.into(),
        })?;
        // Logged first: publishing is the last fallible step, and it rolls itself back (or
        // reports what it could not remove).
        self.event("anchor", serde_json::to_value(&anchor).unwrap_or_default())?;
        publish(fs, self.run_dir()?, &self.out, &text)?;
        Ok(anchor)
    }

    /// The bootstrap checks of the proven anchor `state`, the last ones before the publish: its
    /// network, its fork digest and its age ([`checks`]).
    fn refuse_unfit<E: Preset>(
        &mut self,
        chain: &Chain<'_>,
        ws: WsCheckpoint,
        state: &gloas::BeaconState<E>,
    ) -> Result<(), AnchorError> {
        let network = checks::network(chain, state);
        self.check("network", network.is_ok())?;
        network?;
        let digest = checks::fork_digest(chain, state);
        self.check("fork_digest", digest.is_ok())?;
        digest?;
        let fresh = checks::freshness(chain, ws.epoch, state);
        self.check("weak_subjectivity_period", fresh.is_ok())?;
        let fresh = fresh?;
        self.event(
            "fresh",
            json!({
                "current_epoch": fresh.current_epoch, "state_epoch": fresh.state_epoch,
                "ws_period": fresh.ws_period,
            }),
        )
    }

    async fn resolve<E: EthSpec>(
        &mut self,
        client: &Client,
        config: &Config,
    ) -> Result<Resolved, AnchorError> {
        let mut finalized = Vec::with_capacity(2);
        for p in [&config.a, &config.b] {
            let f: FinalityResponse = client.get_json(p, FINALITY_PATH).await?;
            let cp = f.data.finalized;
            self.event(
                "finality",
                json!({"provider": p.name, "epoch": cp.epoch, "root": root_hex(&cp.root)}),
            )?;
            if cp.root == Root::ZERO {
                return Err(bad_response(
                    p,
                    FINALITY_PATH,
                    "no finalized checkpoint yet",
                ));
            }
            finalized.push(cp);
        }
        let common = common_checkpoint(finalized[0], finalized[1])?;
        if self.mode == Mode::Check && finalized[0].epoch != finalized[1].epoch {
            return Err(AnchorError::ProvidersDisagree(format!(
                "{} is finalized at epoch {} and {} at epoch {}; a check needs both at the same \
                 checkpoint",
                config.a.name, finalized[0].epoch, config.b.name, finalized[1].epoch
            )));
        }
        let candidate = match self.mode {
            Mode::Fetch(WsCheckpoint { root, epoch }) => Checkpoint { epoch, root },
            Mode::Check => common,
        };
        self.event(
            "candidate",
            json!({"root": root_hex(&candidate.root), "finalized_epoch": candidate.epoch}),
        )?;
        let [a, b] = match self.mode {
            Mode::Fetch(ws) => self.ws_headers::<E>(client, config, ws, &finalized).await?,
            Mode::Check => {
                self.finalized_headers::<E>(client, config, candidate)
                    .await?
            }
        };
        let (header, other) = (
            BeaconBlockHeader::from(a.header.message),
            BeaconBlockHeader::from(b.header.message),
        );
        if let Some(field) = differing_field(&header, &other) {
            return Err(AnchorError::ProvidersDisagree(format!(
                "{} and {} return headers for {} with different {field}",
                config.a.name,
                config.b.name,
                root_hex(&candidate.root)
            )));
        }
        self.check("headers_agree", true)?;
        Ok(Resolved {
            root: candidate.root,
            finalized_epoch: candidate.epoch,
            providers: vec![
                provider_record("a", &config.a, &a),
                provider_record("b", &config.b, &b),
            ],
            header,
        })
    }

    /// Both providers' headers of the operator's checkpoint, A then B. Each provider must have
    /// finalized its epoch, and must by itself name the operator's root as the checkpoint
    /// block of that epoch.
    async fn ws_headers<E: EthSpec>(
        &mut self,
        client: &Client,
        config: &Config,
        ws: WsCheckpoint,
        finalized: &[Checkpoint],
    ) -> Result<[HeaderData; 2], AnchorError> {
        let mismatch = |p: &Provider, got: Root| AnchorError::WsRootMismatch {
            provider: p.name.clone(),
            epoch: ws.epoch,
            expected: ws.root,
            got,
        };
        for (p, cp) in [&config.a, &config.b].into_iter().zip(finalized) {
            if cp.epoch < ws.epoch {
                return Err(AnchorError::WsNotFinalized {
                    provider: p.name.clone(),
                    epoch: ws.epoch,
                    finalized: cp.epoch,
                });
            }
            if cp.epoch == ws.epoch && cp.root != ws.root {
                return Err(mismatch(p, cp.root));
            }
        }
        let a = self
            .checkpoint_header::<E>(client, &config.a, ws.epoch)
            .await?;
        let b = self
            .checkpoint_header::<E>(client, &config.b, ws.epoch)
            .await?;
        if a.root != b.root {
            return Err(AnchorError::ProvidersDisagree(format!(
                "the checkpoint block of epoch {} is {} at {} and {} at {}",
                ws.epoch,
                root_hex(&a.root),
                config.a.name,
                root_hex(&b.root),
                config.b.name
            )));
        }
        self.check("ws_checkpoint", a.root == ws.root)?;
        if a.root != ws.root {
            return Err(mismatch(&config.a, a.root));
        }
        Ok([a, b])
    }

    /// The header of `p`'s checkpoint block of the finalized `epoch`: the canonical block at
    /// the epoch's first slot, or the last one before it. An empty slot answers 404; the search
    /// goes back one epoch at most. `p` is asked by slot, so its root is its own answer, not
    /// an echo of the operator's.
    async fn checkpoint_header<E: EthSpec>(
        &mut self,
        client: &Client,
        p: &Provider,
        epoch: u64,
    ) -> Result<HeaderData, AnchorError> {
        let boundary = E::start_slot_at_epoch(epoch);
        let first = boundary.saturating_sub(E::slots_per_epoch() - 1);
        for slot in (first..=boundary).rev() {
            let path = header_path(slot);
            let header = match self.header(client, p, &path).await {
                Err(AnchorError::HttpStatus { status: 404, .. }) => {
                    self.event("empty_slot", json!({"provider": p.name, "slot": slot}))?;
                    continue;
                }
                other => other?,
            };
            let got = header.header.message.slot;
            if got != slot {
                return Err(bad_response(p, &path, &format!("header of slot {got}")));
            }
            return canonical(p, header);
        }
        Err(bad_response(
            p,
            &header_path(boundary),
            &format!("no block at slots {first}..={boundary}"),
        ))
    }

    /// Both providers' headers of their common finalized checkpoint `cp`, A then B.
    async fn finalized_headers<E: EthSpec>(
        &mut self,
        client: &Client,
        config: &Config,
        cp: Checkpoint,
    ) -> Result<[HeaderData; 2], AnchorError> {
        let a = self.finalized_header::<E>(client, &config.a, cp).await?;
        let b = self.finalized_header::<E>(client, &config.b, cp).await?;
        Ok([a, b])
    }

    async fn finalized_header<E: EthSpec>(
        &mut self,
        client: &Client,
        p: &Provider,
        cp: Checkpoint,
    ) -> Result<HeaderData, AnchorError> {
        let path = header_path(root_hex(&cp.root));
        let header = self.header(client, p, &path).await?;
        if header.root != cp.root {
            let reason = format!("header for {}", root_hex(&header.root));
            return Err(bad_response(p, &path, &reason));
        }
        // The checkpoint block is the last one at or before the epoch's first slot.
        let slot = header.header.message.slot;
        if slot > E::start_slot_at_epoch(cp.epoch) {
            let reason = format!(
                "header slot {slot} is after the start of finalized epoch {}",
                cp.epoch
            );
            return Err(bad_response(p, &path, &reason));
        }
        canonical(p, header)
    }

    /// GETs one header and logs it.
    async fn header(
        &mut self,
        client: &Client,
        p: &Provider,
        path: &str,
    ) -> Result<HeaderData, AnchorError> {
        let h = client.get_json::<HeaderResponse>(p, path).await?.data;
        let m = h.header.message;
        self.event(
            "header",
            json!({
                "provider": p.name, "root": root_hex(&h.root),
                "canonical": h.canonical, "slot": m.slot,
                "parent_root": root_hex(&m.parent_root),
                "state_root": root_hex(&m.state_root),
            }),
        )?;
        Ok(h)
    }

    /// Downloads `path` from `provider` into quarantine as `file` (a response naming another
    /// fork is refused before its body is read), logs it, and returns it with its bytes.
    async fn download(
        &mut self,
        client: &Client,
        config: &Config,
        provider: &Provider,
        what: &'static str,
        path: &str,
        file: &str,
    ) -> Result<(Download, Vec<u8>), AnchorError> {
        let run_dir = self.run_dir()?;
        let d = client
            .download_ssz(
                provider,
                path,
                FORK.as_str(),
                run_dir,
                file,
                config.max_body_bytes,
            )
            .await?;
        self.event(
            "fetch",
            json!({
                "what": what, "provider": provider.name, "path": path, "bytes": d.len,
                "sha256": alloy_primitives::hex::encode(d.sha256),
                "consensus_version": d.consensus_version,
            }),
        )?;
        // The file is at most `max_body_bytes`; decoding needs it in memory.
        let run_dir = self.run_dir()?;
        let bytes = read_whole(run_dir, file, d.len)
            .await
            .map_err(|e| io_err("read", &run_dir.join(file), e))?;
        Ok((d, bytes))
    }

    /// The block from A, checked against the agreed root and header.
    async fn fetch_block<E: EthSpec>(
        &mut self,
        client: &Client,
        config: &Config,
        resolved: &Resolved,
    ) -> Result<(gloas::SignedBeaconBlock<E>, Download), AnchorError> {
        let path = format!("/eth/v2/beacon/blocks/{}", root_hex(&resolved.root));
        let (d, bytes) = self
            .download(client, config, &config.a, "block", &path, BLOCK_FILE)
            .await?;
        let block = match forked::SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&bytes, FORK) {
            Ok(forked::SignedBeaconBlock::Gloas(b)) => b,
            Ok(other) => return Err(decode("block", format!("decoded as {}", other.fork_name()))),
            Err(e) => return Err(decode("block", e)),
        };
        drop(bytes);

        let got = block.message.tree_hash_root();
        self.check("block_root", got == resolved.root)?;
        if got != resolved.root {
            return Err(AnchorError::BlockRootMismatch {
                expected: resolved.root,
                got,
            });
        }
        let header = &resolved.header;
        let same = block.message.state_root == header.state_root;
        self.check("header_state_root", same)?;
        if !same {
            return Err(AnchorError::HeaderStateRootMismatch {
                header: header.state_root,
                block: block.message.state_root,
            });
        }
        let m = &block.message;
        let derived = BeaconBlockHeader {
            slot: m.slot,
            proposer_index: m.proposer_index,
            parent_root: m.parent_root,
            state_root: m.state_root,
            body_root: m.body.tree_hash_root(),
        };
        let mismatch = differing_field(&derived, header);
        self.check("header_matches_block", mismatch.is_none())?;
        if let Some(field) = mismatch {
            return Err(AnchorError::HeaderBlockMismatch { field });
        }
        Ok((block, d))
    }

    /// The state from B, checked to be the block's post-block state with the agreed root.
    async fn fetch_state<E: EthSpec>(
        &mut self,
        client: &Client,
        config: &Config,
        resolved: &Resolved,
        block: &gloas::SignedBeaconBlock<E>,
    ) -> Result<(Box<gloas::BeaconState<E>>, Download), AnchorError> {
        let state_root = resolved.header.state_root;
        let path = format!("/eth/v2/debug/beacon/states/{}", root_hex(&state_root));
        let (d, bytes) = self
            .download(client, config, &config.b, "state", &path, STATE_FILE)
            .await?;
        let mut state = match forked::BeaconState::<E>::from_ssz_bytes_for_fork(&bytes, FORK) {
            Ok(forked::BeaconState::Gloas(s)) => Box::new(s),
            Ok(other) => return Err(decode("state", format!("decoded as {}", other.fork_name()))),
            Err(e) => return Err(decode("state", e)),
        };
        drop(bytes);
        state
            .apply_updates()
            .map_err(|e| decode("state", format!("milhouse: {e:?}")))?;

        let post_block = post_block_mismatch(&state, &block.message);
        self.check("state_is_post_block", post_block.is_none())?;
        if let Some(reason) = post_block {
            return Err(AnchorError::StateNotPostBlock { reason });
        }
        let got = state.tree_hash_root();
        self.check("state_root", got == state_root)?;
        if got != state_root {
            return Err(AnchorError::StateRootMismatch {
                expected: state_root,
                got,
            });
        }
        Ok((state, d))
    }
}

/// The file `name` in `dir`, which has `len` bytes. The buffer has that length at once and never grows: a
/// buffer that grows holds a state two times.
async fn read_whole(dir: &Dir, name: &str, len: u64) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let len = usize::try_from(len).map_err(io::Error::other)?;
    let mut file = tokio::fs::File::from_std(dir.open_read(name)?);
    let mut bytes = vec![0u8; len];
    file.read_exact(&mut bytes).await?;
    match file.read(&mut [0u8]).await? {
        0 => Ok(bytes),
        _ => Err(io::Error::other("it grew after the download")),
    }
}

/// A provider as recorded in `anchor.json` and an [`Agreement`], its URL redacted.
fn provider_record(role: &str, p: &Provider, header: &HeaderData) -> ProviderRecord {
    ProviderRecord {
        role: role.into(),
        name: p.name.clone(),
        operator: p.operator.clone(),
        url: p.redacted_url(),
        block_root: root_hex(&header.root),
        state_root: root_hex(&header.header.message.state_root),
    }
}

fn header_path(block_id: impl std::fmt::Display) -> String {
    format!("/eth/v1/beacon/headers/{block_id}")
}

/// `header`, unless `p` reports its block as not canonical.
fn canonical(p: &Provider, header: HeaderData) -> Result<HeaderData, AnchorError> {
    if header.canonical {
        return Ok(header);
    }
    Err(AnchorError::NotCanonical {
        provider: p.name.clone(),
        root: header.root,
    })
}

/// Why `state` is not `block`'s post-block state, if it is not: `process_block_header` leaves
/// the state at the block's slot with `latest_block_header` the block's header and a zero
/// `state_root` (filled in by the next `process_slot`).
fn post_block_mismatch<E: EthSpec>(
    state: &gloas::BeaconState<E>,
    block: &gloas::BeaconBlock<E>,
) -> Option<String> {
    if state.slot != block.slot {
        return Some(format!(
            "state slot {}, block slot {}",
            state.slot, block.slot
        ));
    }
    let expected = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: Root::ZERO,
        body_root: block.body.tree_hash_root(),
    };
    differing_field(&state.latest_block_header, &expected)
        .map(|field| format!("latest_block_header.{field} is not the block's"))
}

fn decode(what: &'static str, reason: impl std::fmt::Display) -> AnchorError {
    AnchorError::Decode {
        what,
        reason: reason.to_string(),
    }
}

/// The lower of two finalized checkpoints. Equal epochs must have equal roots.
fn common_checkpoint(a: Checkpoint, b: Checkpoint) -> Result<Checkpoint, AnchorError> {
    if a.epoch == b.epoch && a.root != b.root {
        return Err(AnchorError::ProvidersDisagree(format!(
            "finalized epoch {} has roots {} and {}",
            a.epoch,
            root_hex(&a.root),
            root_hex(&b.root)
        )));
    }
    Ok(if a.epoch <= b.epoch { a } else { b })
}

/// The first field in which two headers differ.
fn differing_field(a: &BeaconBlockHeader, b: &BeaconBlockHeader) -> Option<&'static str> {
    [
        ("slot", a.slot == b.slot),
        ("proposer_index", a.proposer_index == b.proposer_index),
        ("parent_root", a.parent_root == b.parent_root),
        ("state_root", a.state_root == b.state_root),
        ("body_root", a.body_root == b.body_root),
    ]
    .into_iter()
    .find_map(|(field, same)| (!same).then_some(field))
}

fn log_event(log: &mut RunLog, event: &str, fields: serde_json::Value) -> Result<(), AnchorError> {
    log.event(event, fields)
        .map_err(|e| io_err("write", log.path(), e))
}

fn display_paths(paths: &[PathBuf]) -> String {
    let shown: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
    shown.join(", ")
}

fn io_err(what: &str, path: &Path, source: io::Error) -> AnchorError {
    AnchorError::Io {
        context: format!("{what} {}", path.display()),
        source,
    }
}

fn bad_response(p: &Provider, path: &str, reason: &str) -> AnchorError {
    AnchorError::BadResponse {
        provider: p.name.clone(),
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

/// 32 random hex digits from the OS RNG.
fn random_name() -> Result<String, AnchorError> {
    let draw = || getrandom::u64().map_err(|e| io::Error::other(e.to_string()));
    let (hi, lo) = (draw(), draw());
    match (hi, lo) {
        (Ok(hi), Ok(lo)) => Ok(format!("{hi:016x}{lo:016x}")),
        (Err(e), _) | (_, Err(e)) => Err(AnchorError::Io {
            context: "draw a random name".into(),
            source: e,
        }),
    }
}

/// Whether [`random_name`] can give `name`.
fn is_random_name(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Removes the temp files that killed runs left in `out`. The caller holds its lock.
fn remove_temp_files(out: &Dir) -> Result<(), AnchorError> {
    for name in out.names()? {
        let Some(name) = name.to_str().filter(|n| is_temp_name(n)) else {
            continue;
        };
        if out.is_file(name)? {
            out.unlink(name)
                .map_err(|e| io_err("remove", &out.join(name), e))?;
        }
    }
    Ok(())
}

/// Whether [`publish`] can give `name` to its temp file.
fn is_temp_name(name: &str) -> bool {
    name.strip_prefix('.')
        .and_then(|n| n.strip_prefix(ANCHOR_FILE))
        .and_then(|n| n.strip_prefix('.'))
        .and_then(|n| n.strip_suffix(".tmp"))
        .is_some_and(is_random_name)
}

/// Publishes the checked bodies in `run_dir` and `anchor_json` into `out`, never replacing an
/// existing file: `block.ssz` and `state.ssz` are hard-linked in, `anchor.json` is written to a
/// new uniquely named temp file (fsynced) and hard-linked in last, then the directory is
/// fsynced. `anchor.json` is the commit marker: a crash between the links can leave the
/// bodies without it, never the reverse.
///
/// A failed step is rolled back: the temp file and every file this call published are
/// removed (newest first) and `out` is fsynced again. When that cleanup succeeds `out` holds
/// none of this call's files and the step's error is returned. When it fails (an unlink
/// error, or an fsync error that leaves the removals not durable) the error is
/// [`AnchorError::PublishRolledBackIncompletely`], whose `left` lists every file that may
/// remain; the operator deletes those files by hand.
pub(crate) fn publish(
    fs: &dyn PublishFs,
    run_dir: &Dir,
    out: &Dir,
    anchor_json: &[u8],
) -> Result<(), AnchorError> {
    let tmp = format!(".{ANCHOR_FILE}.{}.tmp", random_name()?);
    let mut progress = Progress::default();
    match publish_steps(fs, run_dir, out, &tmp, anchor_json, &mut progress) {
        Ok(()) => Ok(()),
        Err(cause) => Err(roll_back(fs, out, &tmp, &progress, cause)),
    }
}

/// How far [`publish_steps`] got.
#[derive(Default)]
struct Progress {
    /// The names linked into the output directory, in order.
    published: Vec<&'static str>,
    /// The temp file was unlinked, not yet durably (that is the final fsync's job).
    tmp_removed: bool,
}

fn publish_steps(
    fs: &dyn PublishFs,
    run_dir: &Dir,
    out: &Dir,
    tmp: &str,
    anchor_json: &[u8],
    progress: &mut Progress,
) -> Result<(), AnchorError> {
    for file in [BLOCK_FILE, STATE_FILE] {
        link_new(fs, run_dir, file, out, file)?;
        progress.published.push(file);
    }
    write_new(out, tmp, anchor_json).map_err(|e| io_err("write", &out.join(tmp), e))?;
    link_new(fs, out, tmp, out, ANCHOR_FILE)?;
    progress.published.push(ANCHOR_FILE);
    fs.unlink(out, tmp)
        .map_err(|e| io_err("remove", &out.join(tmp), e))?;
    progress.tmp_removed = true;
    fs.sync_dir(out).map_err(|e| io_err("fsync", out.path(), e))
}

/// Removes the temp file and the published names (newest first) from `out` and fsyncs it,
/// after `cause`. Returns `cause` if that worked, else the incomplete rollback with every
/// file that may be left: those it could not remove and, if the fsync failed, every removal
/// not yet on disk (the temp file's included, even when [`publish_steps`] removed it).
fn roll_back(
    fs: &dyn PublishFs,
    out: &Dir,
    tmp: &str,
    progress: &Progress,
    cause: AnchorError,
) -> AnchorError {
    let mut failures = Vec::new();
    let mut left = Vec::new();
    let mut removed = Vec::new();
    if progress.tmp_removed {
        removed.push(out.join(tmp));
    }
    let names = std::iter::once(tmp).chain(progress.published.iter().rev().copied());
    for name in names {
        match fs.unlink(out, name) {
            Ok(()) => removed.push(out.join(name)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                failures.push(format!("remove {}: {e}", out.join(name).display()));
                left.push(out.join(name));
            }
        }
    }
    if let Err(e) = fs.sync_dir(out) {
        // The removals may not be on disk: after a crash every removed file can come back.
        failures.push(format!("fsync {}: {e}", out.path().display()));
        left.extend(removed);
    }
    if failures.is_empty() {
        return cause;
    }
    AnchorError::PublishRolledBackIncompletely {
        cause: Box::new(cause),
        cleanup: failures.join("; "),
        left,
    }
}

fn link_new(
    fs: &dyn PublishFs,
    from: &Dir,
    name: &str,
    to: &Dir,
    to_name: &str,
) -> Result<(), AnchorError> {
    match fs.link(from, name, to, to_name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(AnchorError::OutputExists {
            path: to.join(to_name),
        }),
        Err(e) => Err(io_err("link", &to.join(to_name), e)),
    }
}

/// Writes `bytes` to the file `name` in `dir`, which must not exist yet (`O_CREAT | O_EXCL`,
/// so a planted symlink is refused, not followed), mode 0600, and fsyncs it.
pub(crate) fn write_new(dir: &Dir, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut f = dir.create_new(name)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests;

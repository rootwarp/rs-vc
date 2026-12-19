//! Architecture documentation generator and shared cargo-metadata helpers.
//!
//! The standing CI gate for ARCHITECTURE.md is:
//! `tests/architecture_doc_matches_graph.rs` — generated block must equal the
//! in-file block between `<!-- BEGIN GENERATED -->` / `<!-- END GENERATED -->`.
//!
//! Regenerate with:
//! ```text
//! make architecture-doc
//! # or
//! cargo run -p rvc-architecture-tests --bin generate-architecture-md
//! ```

mod rust_source;
mod tracked_files;

pub use rust_source::{
    byte_in_code, enclosing_item, ident_boundary_before, is_rust_ws, mask_comments_and_strings,
    mask_cooked_string, non_code_spans, try_mask_char_literal, try_mask_raw_string, ItemId,
    ResolveError, SourceItems,
};
pub use tracked_files::{
    git_command, read_tracked_file, repo_rel, tracked_file, tracked_files, tracked_repo,
    FixtureRepo, TrackedFile,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Markers that delimit the auto-generated section of `ARCHITECTURE.md`.
pub const BEGIN_GENERATED: &str = "<!-- BEGIN GENERATED -->";
pub const END_GENERATED: &str = "<!-- END GENERATED -->";

/// Exact command printed on mismatch and documented in ARCHITECTURE.md.
pub const REGENERATE_COMMAND: &str =
    "make architecture-doc   # or: cargo run -p rvc-architecture-tests --bin generate-architecture-md";

/// Layer used for mermaid node styling (human judgement; edges come from cargo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Binary entry points (`bin/*`).
    Binary,
    /// Core orchestrator library (`rvc`).
    Orchestrator,
    /// Domain crates (duty-specific logic).
    Domain,
    /// Base crates (pure leaves; Base may depend only on Base).
    Base,
    /// Infra crates (I/O services; must not depend on Domain).
    Infra,
    /// Dev/meta crates (tests, harnesses) — not production runtime.
    Meta,
}

impl Layer {
    fn mermaid_style(self) -> &'static str {
        match self {
            Layer::Binary => "fill:#4a9eff,color:#fff",
            Layer::Orchestrator => "fill:#ff6b6b,color:#fff",
            Layer::Domain => "fill:#ffd43b,color:#333",
            Layer::Base => "fill:#51cf66,color:#fff",
            Layer::Infra => "fill:#20c997,color:#fff",
            Layer::Meta => "fill:#adb5bd,color:#333",
        }
    }
}

/// Directory group from the monorepo decision.
///
/// `Bin` is `bin/` at the repository root. The layer rule treats it like `tools`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Common,
    Bn,
    Vc,
    Tools,
    Bin,
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Group::Common => "common",
            Group::Bn => "bn",
            Group::Vc => "vc",
            Group::Tools => "tools",
            Group::Bin => "bin",
        }
    }
}

/// Which product's layer rules apply to a package.
///
/// Beacon-node crates use [`Product::BeaconNode`]. Validator-client rules
/// such as G-5a do not apply to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    ValidatorClient,
    BeaconNode,
    Shared,
    Tool,
}

/// `true` when G-5a and the other validator-client layer rules apply.
pub fn vc_layer_rules_apply(product: Product) -> bool {
    product == Product::ValidatorClient
}

/// Normal dependency or dev-dependency. Build-dependencies are out of the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    Normal,
    Dev,
}

impl DepKind {
    fn name(self) -> &'static str {
        match self {
            DepKind::Normal => "normal",
            DepKind::Dev => "dev",
        }
    }
}

/// One workspace dependency that the group layer rule checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDep {
    pub from: String,
    pub from_group: Group,
    pub to: String,
    pub to_group: Group,
    pub kind: DepKind,
}

/// Violations of the group layer rule. An empty list means the edges are allowed.
pub fn group_layer_violations(deps: &[GroupDep]) -> Vec<String> {
    deps.iter().filter_map(group_layer_violation).collect()
}

fn group_layer_violation(dep: &GroupDep) -> Option<String> {
    let allowed = match dep.from_group {
        Group::Common => dep.to_group == Group::Common,
        Group::Bn => dep.to_group != Group::Vc,
        Group::Vc => dep.to_group != Group::Bn,
        Group::Tools | Group::Bin => true,
    };
    if allowed {
        return None;
    }
    let rule = match dep.from_group {
        Group::Common => "a common crate depends only on common crates",
        Group::Bn => "a bn crate does not depend on a vc crate",
        Group::Vc => "a vc crate does not depend on a bn crate",
        Group::Tools | Group::Bin => "tools and bin may depend on any group",
    };
    Some(format!(
        "group layer ({}): {} package '{}' depends on {} package '{}'; {rule}",
        dep.kind.name(),
        dep.from_group.name(),
        dep.from,
        dep.to_group.name(),
        dep.to,
    ))
}

/// Group of a workspace-relative manifest directory or `Cargo.toml` path.
///
/// # Errors
///
/// Returns an error when the path is not `bin/<crate>` or `crates/<group>/<crate>`.
pub fn group_of_manifest_dir(rel: &str) -> Result<Group, String> {
    let rel = rel.trim_matches('/');
    let rel = rel.strip_suffix("/Cargo.toml").unwrap_or(rel);
    let parts: Vec<&str> = rel.split('/').filter(|part| !part.is_empty()).collect();
    match parts.as_slice() {
        ["bin", _] => Ok(Group::Bin),
        ["crates", "common", _] => Ok(Group::Common),
        ["crates", "bn", _] => Ok(Group::Bn),
        ["crates", "vc", _] => Ok(Group::Vc),
        ["crates", "tools", _] => Ok(Group::Tools),
        _ => Err(format!("manifest is not in a group: {rel}")),
    }
}

/// Normal and dev workspace edges from `cargo metadata` packages.
///
/// A dependency with `kind` `build`, or with no `path`, is not an edge.
///
/// # Errors
///
/// Returns an error when a path dependency is not in a group.
pub fn group_deps_from_metadata(
    root: &Path,
    packages: &[serde_json::Value],
) -> Result<Vec<GroupDep>, String> {
    let mut deps = Vec::new();
    for pkg in packages {
        let from = pkg["name"]
            .as_str()
            .ok_or_else(|| "package name is not a string".to_string())?
            .to_string();
        let manifest = pkg["manifest_path"]
            .as_str()
            .ok_or_else(|| format!("package '{from}' has no manifest_path"))?;
        let from_group = group_of_manifest_dir(&relative_to_root(root, manifest)?)?;
        let arr = pkg["dependencies"]
            .as_array()
            .ok_or_else(|| format!("package '{from}' dependencies are not an array"))?;
        for dep in arr {
            let kind = if dep["kind"].is_null() {
                DepKind::Normal
            } else if dep["kind"].as_str() == Some("dev") {
                DepKind::Dev
            } else if dep["kind"].as_str() == Some("build") {
                continue;
            } else {
                return Err(format!(
                    "package '{from}' has an unknown dependency kind {}",
                    dep["kind"]
                ));
            };
            let Some(path) = dep["path"].as_str() else {
                continue;
            };
            let to = dep["name"]
                .as_str()
                .ok_or_else(|| format!("package '{from}' has a dependency with no name"))?
                .to_string();
            let to_group = group_of_manifest_dir(&relative_to_root(root, path)?)?;
            deps.push(GroupDep { from: from.clone(), from_group, to, to_group, kind });
        }
    }
    Ok(deps)
}

fn relative_to_root(root: &Path, path: &str) -> Result<String, String> {
    let path = Path::new(path);
    let rel = path
        .strip_prefix(root)
        .map_err(|_| format!("{} is outside {}", path.display(), root.display()))?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

/// Checked-in classification of one workspace package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrateClass {
    pub layer: Layer,
    /// `common`, `bn`, `vc`, `tools`, or `bin`.
    pub group: Group,
    /// Beacon-node crates use [`Product::BeaconNode`]. G-5a does not apply to them.
    pub product: Product,
    pub label: &'static str,
    pub blurb: &'static str,
}

const fn class(
    layer: Layer,
    group: Group,
    product: Product,
    label: &'static str,
    blurb: &'static str,
) -> CrateClass {
    CrateClass { layer, group, product, label, blurb }
}

const fn vc(layer: Layer, label: &'static str, blurb: &'static str) -> CrateClass {
    class(layer, Group::Vc, Product::ValidatorClient, label, blurb)
}

/// Checked-in classification: package name → layer, group, product, label, blurb.
///
/// Every workspace package from `cargo metadata` must appear here. Adding a
/// crate without updating this table fails generation (and thus CI).
const CLASSIFICATION: &[(&str, CrateClass)] = &[
    // Unchanged — CLI entry point.
    (
        "rvc-bin",
        class(Layer::Binary, Group::Bin, Product::ValidatorClient, "bin/rvc", "CLI entry point"),
    ),
    // Unchanged — key generation binary.
    (
        "rvc-keygen",
        class(
            Layer::Binary,
            Group::Bin,
            Product::ValidatorClient,
            "bin/rvc-keygen",
            "key generation",
        ),
    ),
    // Unchanged — gRPC signing server binary.
    (
        "rvc-signer-bin",
        class(
            Layer::Binary,
            Group::Bin,
            Product::ValidatorClient,
            "bin/rvc-signer",
            "gRPC signing server",
        ),
    ),
    // Unchanged — composition root.
    ("rvc", vc(Layer::Orchestrator, "rvc", "orchestrator")),
    // Duty logic: block proposal.
    ("rvc-block-service", vc(Layer::Domain, "block-service", "block proposals")),
    // Duty logic: MEV registration.
    ("rvc-builder", vc(Layer::Domain, "builder", "MEV registration")),
    // Duty-safety policy: duplicate detection.
    ("rvc-doppelganger", vc(Layer::Domain, "doppelganger", "duplicate detection")),
    // Duty cache.
    ("rvc-duty-tracker", vc(Layer::Domain, "duty-tracker", "duty cache")),
    // Safe-signing choke point (C9 anchor 2/5).
    ("rvc-signer", vc(Layer::Domain, "signer", "safe signing")),
    // Remote-signing library over the domain signing stack.
    ("rvc-signer-server", vc(Layer::Domain, "signer-server", "remote signing lib")),
    // Domain is deliberate (A-4.2): operator config names duty/slashing/proposer
    // concepts (Network, SlashedAction, slashing/proposer/builder sections). Sole
    // WS edge is eth-types, so G-5a does not force Domain. Phase 4 member; draft
    // 28-row table is pre-rvc-config.
    ("rvc-config", vc(Layer::Domain, "config", "operator config names domain concepts")),
    // Reclassified Domain → Base (VD-3): pure slot arithmetic; sole WS out-edge
    // is eth-types (Base). No I/O, no duty policy. Lock-step with DOMAIN_PACKAGES.
    ("rvc-timing", vc(Layer::Base, "timing", "slot clock")),
    // Beacon-API consensus types. One production out-edge: consensus-types
    // (shared Base). G-5a is Base -> Base. ESM-3.1a.
    ("rvc-eth-types", vc(Layer::Base, "eth-types", "consensus types")),
    // One production out-edge: common-metrics (shared Base). Tension (A-6-3): axum listener in server.rs.
    ("rvc-metrics", vc(Layer::Base, "metrics", "OpenMetrics")),
    // Logging-field registry + redaction helpers; zero out-edges, already pinned.
    ("rvc-observability", vc(Layer::Base, "observability", "logging helpers")),
    // Generated protobuf types only; zero out-edges, already pinned.
    ("rvc-signer-proto", vc(Layer::Base, "signer-proto", "gRPC protobuf")),
    // Const sign-type table; already pinned. Review omits this member (VD-A1).
    ("rvc-signer-registry", vc(Layer::Base, "signer-registry", "sign type table")),
    // OTel/subscriber construction; zero out-edges, already pinned.
    ("rvc-telemetry", vc(Layer::Base, "telemetry", "OTel tracing")),
    // Pure serde wire types; sole out-edge eth-types (Base).
    ("rvc-web3signer-wire", vc(Layer::Base, "web3signer-wire", "remote sign wire")),
    // BLS + EIP-2333 + keystore. ARCH-6f extracted remote_signer/ (reqwest +
    // web3signer-wire). WS out-edges: crypto-bls, observability, eth-types (Base).
    ("rvc-crypto", vc(Layer::Base, "crypto", "BLS, EIP-2333, keystore")),
    // Shared subgroup-checked BLS. Lives in crates/common. No workspace dependency.
    (
        "crypto-bls",
        class(Layer::Base, Group::Common, Product::Shared, "crypto-bls", "subgroup-checked BLS"),
    ),
    // Beacon-API HTTP client — network I/O.
    ("beacon", vc(Layer::Infra, "beacon", "HTTP client")),
    // Multi-BN pool, failover, SSE — network I/O.
    ("rvc-bn-manager", vc(Layer::Infra, "bn-manager", "multi-BN")),
    // tonic/gRPC client — network I/O. Review omits this member (VD-A1).
    ("rvc-grpc-signer", vc(Layer::Infra, "grpc-signer", "gRPC signer client")),
    // Key-management REST surface — network I/O.
    ("rvc-keymanager-api", vc(Layer::Infra, "keymanager-api", "key mgmt REST")),
    // Web3Signer HTTP client; reqwest — network I/O. Out-edges crypto(Base)/
    // eth-types/web3signer-wire/observability: Infra→Base only (ARCH-6f).
    (
        "rvc-remote-signer-client",
        vc(Layer::Infra, "remote-signer-client", "Web3Signer HTTP client"),
    ),
    // Cloud KMS clients — network I/O.
    ("rvc-secret-provider", vc(Layer::Infra, "secret-provider", "cloud key mgmt")),
    // EIP-3076 SQLite store. Structurally Base-eligible; deliberately Infra (A-6-8).
    ("rvc-slashing", vc(Layer::Infra, "slashing", "EIP-3076")),
    // Persists validator config to disk. Structurally Base-eligible; deliberately Infra (A-6-8).
    ("rvc-validator-store", vc(Layer::Infra, "validator-store", "validator config")),
    // Dev-only gate harness (C9 anchor 1). Lives in crates/tools.
    (
        "rvc-architecture-tests",
        class(Layer::Meta, Group::Tools, Product::Tool, "architecture-tests", "DAG + doc gates"),
    ),
    // Workspace-root walk. Lives in crates/tools. No production callers outside tools.
    (
        "repo-root",
        class(Layer::Meta, Group::Tools, Product::Tool, "repo-root", "workspace root walk"),
    ),
    // Capture and replay tooling. Lives in crates/tools.
    ("testkit", class(Layer::Meta, Group::Tools, Product::Tool, "testkit", "capture and replay")),
    // Consensus-spec and ssz-specs vector runner. Lives in crates/tools.
    (
        "spec-tests",
        class(Layer::Meta, Group::Tools, Product::Tool, "spec-tests", "consensus spec runner"),
    ),
    // Workflow hardening and lockfile gates. Lives in crates/tools.
    (
        "ci-checks",
        class(Layer::Meta, Group::Tools, Product::Tool, "ci-checks", "workflow and lockfile gates"),
    ),
    // Kurtosis devnet acceptance probe. Lives in crates/tools.
    (
        "devnet-probe",
        class(Layer::Meta, Group::Tools, Product::Tool, "devnet-probe", "devnet acceptance probe"),
    ),
    // In-process validator client against cl-engine, cl-chain and cl-api.
    (
        "vc-bn-e2e",
        class(Layer::Meta, Group::Tools, Product::Tool, "vc-bn-e2e", "VC against the beacon node"),
    ),
    // The real cl-p2p and cl-verify with a cl-chain process.
    (
        "bn-e2e",
        class(Layer::Meta, Group::Tools, Product::Tool, "bn-e2e", "beacon node services together"),
    ),
    // Fulu and Gloas containers. Shared base. One edge, to network-config.
    (
        "consensus-types",
        class(
            Layer::Base,
            Group::Common,
            Product::Shared,
            "consensus-types",
            "Fulu and Gloas containers",
        ),
    ),
    // Pinned eth-clients network configs. Shared leaf. No workspace edges.
    (
        "network-config",
        class(
            Layer::Base,
            Group::Common,
            Product::Shared,
            "network-config",
            "pinned network configs",
        ),
    ),
    // Beacon API JSON shared by the validator client and the beacon node.
    (
        "beacon-api-types",
        class(Layer::Base, Group::Common, Product::Shared, "beacon-api-types", "Beacon API JSON"),
    ),
    // Shared OpenMetrics registry, encoder, and handles over prometheus-client. No workspace edges.
    (
        "common-metrics",
        class(
            Layer::Base,
            Group::Common,
            Product::Shared,
            "common-metrics",
            "shared OpenMetrics primitives",
        ),
    ),
    // Dev-only PKI/mTLS harness; already zero-out-edge pinned. Lives in crates/vc.
    ("rvc-test-support", vc(Layer::Meta, "test-support", "PKI + mTLS harness")),
    // Integration-only spec vectors + KAT codegen; zero workspace out-edges.
    ("rvc-spec-vectors", vc(Layer::Meta, "spec-vectors", "spec vectors + KAT codegen")),
    // Pinned JSON trusted setup and the PeerDAS cell API. No workspace out-edge.
    ("crypto-kzg", class(Layer::Base, Group::Bn, Product::BeaconNode, "crypto-kzg", "pinned KZG")),
    // Engine API JSON for Gloas. Beacon-node base. One edge, to consensus-types.
    (
        "engine-api",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "engine-api", "Engine API JSON"),
    ),
    // Beacon-node protobuf. Generated from proto/ethswarm. No workspace out-edge.
    (
        "ethswarm-proto",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "ethswarm-proto", "ethswarm protobuf"),
    ),
    // Req/resp and gossip wire codecs. Beacon-node base.
    // Edges to consensus-types and network-config.
    (
        "p2p-wire",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "p2p-wire", "req/resp and gossip wire"),
    ),
    // Pure Gloas state transition. One edge, to consensus-types. No I/O and no blst.
    (
        "state-transition",
        class(
            Layer::Base,
            Group::Bn,
            Product::BeaconNode,
            "state-transition",
            "Gloas state transition",
        ),
    ),
    // MDBX env layout shared by the writer and the readers. One edge, to consensus-types.
    (
        "store-schema",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "store-schema", "MDBX store schema"),
    ),
    // Column sidecars in the shared MDBX env. One edge, to store-schema.
    (
        "cl-chain-columns",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-chain-columns", "MDBX column store"),
    ),
    // Finalized validator pubkey cache. A leaf. No BLS library and no state transition.
    (
        "cl-verify-cache",
        class(
            Layer::Base,
            Group::Bn,
            Product::BeaconNode,
            "cl-verify-cache",
            "finalized pubkey cache",
        ),
    ),
    // secp256k1 node key from the systemd credential. No workspace out-edge.
    (
        "node-key",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "node-key", "systemd node key"),
    ),
    // Service contract layer. Edges to ethswarm-proto, consensus-types, and network-config.
    ("ipc", class(Layer::Base, Group::Bn, Product::BeaconNode, "ipc", "service contract layer")),
    // Pure Gloas fork choice. Edges to consensus-types and state-transition. No I/O and no BLS.
    (
        "fork-choice",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "fork-choice", "Gloas fork choice"),
    ),
    // Ordered Engine API transport. Edges to engine-api, ethswarm-proto, ipc, and svc-runtime.
    (
        "cl-engine",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-engine", "Engine API transport"),
    ),
    // Pure Gloas gossip validation. Edges to consensus-types, fork-choice, and state-transition.
    // No I/O and no BLS.
    (
        "gossip-validation",
        class(
            Layer::Base,
            Group::Bn,
            Product::BeaconNode,
            "gossip-validation",
            "Gloas gossip validation",
        ),
    ),
    // BLS and KZG verification service. Edges to cl-verify-cache, crypto-kzg,
    // ethswarm-proto, and ipc in bn, and to network-config in common.
    (
        "cl-verify",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-verify", "BLS and KZG verification"),
    ),
    // Service bootstrap. Edges to ethswarm-proto and ipc in bn, and to
    // network-config in common.
    (
        "svc-runtime",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "svc-runtime", "service bootstrap"),
    ),
    // discv5 peer discovery. Edges to ethswarm-proto, ipc, p2p-wire, node-key,
    // and svc-runtime in bn, and to consensus-types and network-config in common.
    (
        "cl-discv5",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-discv5", "discv5 peer discovery"),
    ),
    // ethswarm.sync.v1 and the checkpoint anchor fetcher. Edges to ethswarm-proto
    // and ipc in bn, and to consensus-types in common.
    ("cl-sync", class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-sync", "checkpoint sync")),
    // Chain service. Edges to ethswarm-proto, ipc, cl-chain-columns, store-schema,
    // state-transition, engine-api, fork-choice, gossip-validation, and svc-runtime
    // in bn, and to network-config, crypto-bls, and consensus-types in common.
    (
        "cl-chain",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-chain", "consensus chain service"),
    ),
    // Read-only store service. Edges to ethswarm-proto, ipc, store-schema, and
    // svc-runtime in bn.
    (
        "cl-store",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-store", "read-only store service"),
    ),
    // Beacon API on HTTP and ethswarm.api.v1. Edges to ethswarm-proto, ipc,
    // and svc-runtime in bn, and to network-config in common.
    (
        "cl-api",
        class(Layer::Base, Group::Bn, Product::BeaconNode, "cl-api", "Beacon API front end"),
    ),
    // ethswarm.p2p.v1, the outbound req/resp codec, and the pinned-peer
    // m2a-session. Edges to ethswarm-proto, ipc, p2p-wire, svc-runtime, and
    // node-key in bn, and to consensus-types and network-config in common.
    // Dev-deps cl-chain, cl-chain-columns, cl-store, and store-schema stay
    // dev-only: check-m2a-deps.sh reads the normal graph.
    (
        "cl-p2p",
        class(
            Layer::Base,
            Group::Bn,
            Product::BeaconNode,
            "cl-p2p",
            "libp2p service and pinned-peer session",
        ),
    ),
    // Systemd units and the container launcher. No workspace out-edge: it links
    // no service crate. The launch path is Linux-only.
    (
        "cl-node",
        class(
            Layer::Base,
            Group::Bn,
            Product::BeaconNode,
            "cl-node",
            "systemd units and container launcher",
        ),
    ),
];

/// Workspace package snapshot used by generators and gates.
#[derive(Debug, Clone)]
pub struct WorkspaceGraph {
    /// Package name → sorted production workspace dependency names.
    pub edges: BTreeMap<String, BTreeSet<String>>,
}

impl WorkspaceGraph {
    pub fn package_count(&self) -> usize {
        self.edges.len()
    }

    /// Application binaries from the classification table (not cargo target kinds).
    ///
    /// A package may expose an incidental `[[bin]]` (e.g. the architecture-doc
    /// regenerator on `rvc-architecture-tests`) without being an operator-facing
    /// binary. Layer::Binary is the human-facing inventory split; the **total**
    /// package count still matches `cargo metadata` exactly.
    pub fn binary_count(&self) -> usize {
        let class = classification_map();
        self.edges
            .keys()
            .filter(|name| class.get(name.as_str()).is_some_and(|row| row.layer == Layer::Binary))
            .count()
    }

    pub fn library_count(&self) -> usize {
        self.package_count().saturating_sub(self.binary_count())
    }
}

/// Resolve the workspace root from this crate's manifest directory.
///
/// Walks upward until a `Cargo.toml` contains a `[workspace]` table. The
/// depth is not hard-coded, so the crate can live under `crates/tools/`.
pub fn workspace_root() -> PathBuf {
    repo_root::workspace_root_from(Path::new(env!("CARGO_MANIFEST_DIR")))
        .expect("workspace Cargo.toml above the architecture-tests manifest")
}

/// Which package trees a walk includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeScope {
    /// `bin/`, every group under `crates/`, and a flat `crates/<crate>`.
    Workspace,
    /// `bin/` and `crates/vc/` only.
    ValidatorClient,
}

/// Package directories in `scope`.
///
/// A group directory such as `crates/vc` has no `Cargo.toml`. Its children
/// are the packages. A directory `crates/<name>` that has a `Cargo.toml`
/// is a flat package. [`TreeScope::Workspace`] includes that flat package.
/// [`TreeScope::ValidatorClient`] does not.
pub fn package_dirs(root: &Path, scope: TreeScope) -> Vec<PathBuf> {
    let mut out = Vec::new();
    push_packages(&root.join("bin"), &mut out);
    match scope {
        TreeScope::ValidatorClient => {
            push_packages(&root.join("crates").join("vc"), &mut out);
        }
        TreeScope::Workspace => {
            let crates = root.join("crates");
            let Ok(entries) = std::fs::read_dir(&crates) else {
                out.sort();
                return out;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if path.join("Cargo.toml").is_file() {
                    out.push(path);
                } else {
                    push_packages(&path, &mut out);
                }
            }
        }
    }
    out.sort();
    out
}

fn push_packages(parent: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("Cargo.toml").is_file() {
            out.push(path);
        }
    }
}

/// `src` directories of the packages in `scope`.
pub fn package_src_dirs(root: &Path, scope: TreeScope) -> Vec<PathBuf> {
    package_dirs(root, scope)
        .into_iter()
        .map(|dir| dir.join("src"))
        .filter(|src| src.is_dir())
        .collect()
}

/// `true` when `rel` is `bin`, `crates/vc`, or a path under either.
pub fn vc_tree_rel(rel: &str) -> bool {
    let rel = rel.trim_start_matches("./");
    rel == "bin" || rel.starts_with("bin/") || rel == "crates/vc" || rel.starts_with("crates/vc/")
}

/// Path to root `ARCHITECTURE.md`.
pub fn architecture_md_path() -> PathBuf {
    workspace_root().join("ARCHITECTURE.md")
}

/// Run `cargo metadata --format-version=1 --no-deps` and parse packages.
pub fn load_cargo_metadata() -> serde_json::Value {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version=1", "--no-deps"])
        .current_dir(workspace_root())
        .output()
        .expect("cargo metadata must run; cargo must be on PATH");

    assert!(
        output.status.success(),
        "cargo metadata exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata output must be valid JSON");

    let version = metadata["version"].as_u64().expect("metadata 'version' field must be a number");
    assert!(
        version == 1,
        "cargo metadata format version 1 expected, got {version}; update the generator if the schema changed"
    );

    metadata
}

/// Build a deterministic workspace-internal production edge map.
///
/// Production deps only: `path` is present and `kind` is null (not dev/build).
pub fn build_workspace_graph(packages: &[serde_json::Value]) -> WorkspaceGraph {
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pkg in packages {
        let name = pkg["name"].as_str().expect("package must have a string name").to_string();

        let deps = pkg["dependencies"].as_array().expect("package dependencies must be an array");
        let ws_production: BTreeSet<String> = deps
            .iter()
            .filter(|dep| dep["path"].as_str().is_some() && dep["kind"].is_null())
            .map(|dep| {
                dep["name"].as_str().expect("dependency must have a string name").to_string()
            })
            .collect();
        edges.insert(name, ws_production);
    }

    WorkspaceGraph { edges }
}

/// Load graph from a live `cargo metadata` invocation.
pub fn load_workspace_graph() -> WorkspaceGraph {
    let metadata = load_cargo_metadata();
    let packages =
        metadata["packages"].as_array().expect("metadata 'packages' field must be an array");
    build_workspace_graph(packages)
}

/// Package name → layer, group, product, label, and blurb.
pub fn classification_map() -> HashMap<&'static str, CrateClass> {
    CLASSIFICATION.iter().map(|(name, row)| (*name, *row)).collect()
}

/// Mermaid node id: alphanumeric + underscore (hyphens are awkward unquoted).
fn node_id(package_name: &str) -> String {
    package_name.chars().map(|c| if c == '-' { '_' } else { c }).collect::<String>().to_uppercase()
}

/// Render the generated ARCHITECTURE.md section (no surrounding markers).
pub fn generate_architecture_section(graph: &WorkspaceGraph) -> String {
    let class = classification_map();

    // Every cargo package must be classified.
    let mut missing: Vec<&String> =
        graph.edges.keys().filter(|name| !class.contains_key(name.as_str())).collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "CLASSIFICATION is missing workspace package(s): {missing:?}. \
         Add each to crates/tools/architecture-tests/src/lib.rs CLASSIFICATION \
         (layer is a human judgement; edges come from cargo metadata)."
    );

    // Classification must not list packages that no longer exist.
    let mut stale: Vec<&str> =
        class.keys().copied().filter(|name| !graph.edges.contains_key(*name)).collect();
    stale.sort_unstable();
    assert!(
        stale.is_empty(),
        "CLASSIFICATION lists package(s) absent from cargo metadata: {stale:?}. \
         Remove them from CLASSIFICATION."
    );

    let n = graph.package_count();
    let bins = graph.binary_count();
    let libs = graph.library_count();

    let mut out = String::new();
    // Note: body must NOT contain the literal BEGIN/END marker strings, or
    // extract_generated_body would truncate early on the first END occurrence.
    out.push_str(&format!(
        "RVC is a Rust-based Ethereum Validator Client built as a modular workspace of \
         {n} crates ({bins} binaries + {libs} libraries).\n\
         \n\
         > **Generated section.** Crate count and the dependency graph below are produced from \
         `cargo metadata --format-version=1 --no-deps`. Do not hand-edit this block \
         (the HTML comment markers that wrap it). Regenerate with:\n\
         > ```\n\
         > {REGENERATE_COMMAND}\n\
         > ```\n\
         \n\
         ## Crate Dependency Graph\n\
         \n\
         ```mermaid\n\
         graph TD\n"
    ));

    // Nodes: stable package-name order.
    for name in graph.edges.keys() {
        let row = class[name.as_str()];
        let id = node_id(name);
        let label = row.label;
        let blurb = row.blurb;
        out.push_str(&format!("    {id}[\"{label}<br/><i>{blurb}</i>\"]\n"));
    }
    out.push('\n');

    // Edges: from-package order, then to-package order.
    for (from, deps) in &graph.edges {
        let from_id = node_id(from);
        for to in deps {
            // Only draw workspace edges (deps already filtered).
            if graph.edges.contains_key(to) {
                let to_id = node_id(to);
                out.push_str(&format!("    {from_id} --> {to_id}\n"));
            }
        }
    }
    out.push('\n');

    // Styles.
    for name in graph.edges.keys() {
        let row = class[name.as_str()];
        let id = node_id(name);
        out.push_str(&format!("    style {id} {}\n", row.layer.mermaid_style()));
    }

    out.push_str(
        "```\n\
         \n\
         **Layer colors:**\n\
         - **Blue** — Binary entry point\n\
         - **Red** — Core orchestrator (depends on domain + base/infra crates)\n\
         - **Yellow** — Domain crates (duty-specific logic)\n\
         - **Green** — Base crates (pure leaves; no I/O)\n\
         - **Teal** — Infra crates (I/O services; no domain orchestration)\n\
         - **Gray** — Meta / dev-only crates (architecture gates, test harnesses)\n",
    );

    out
}

/// Wrap generated body with markers (as stored in ARCHITECTURE.md).
pub fn generated_block_with_markers(body: &str) -> String {
    format!("{BEGIN_GENERATED}\n{body}{END_GENERATED}")
}

/// Extract the body between markers (without the marker lines themselves).
pub fn extract_generated_body(doc: &str) -> Result<String, String> {
    let begin = doc
        .find(BEGIN_GENERATED)
        .ok_or_else(|| format!("ARCHITECTURE.md missing marker `{BEGIN_GENERATED}`"))?;
    let after_begin = begin + BEGIN_GENERATED.len();
    // Body starts after the newline following BEGIN.
    let body_start =
        if doc[after_begin..].starts_with('\n') { after_begin + 1 } else { after_begin };
    let end_rel = doc[body_start..]
        .find(END_GENERATED)
        .ok_or_else(|| format!("ARCHITECTURE.md missing marker `{END_GENERATED}`"))?;
    let body = &doc[body_start..body_start + end_rel];
    Ok(body.to_string())
}

/// Replace the generated region in `doc` with `new_block` (markers included).
pub fn replace_generated_region(doc: &str, new_block: &str) -> Result<String, String> {
    let begin = doc
        .find(BEGIN_GENERATED)
        .ok_or_else(|| format!("ARCHITECTURE.md missing marker `{BEGIN_GENERATED}`"))?;
    let end = doc
        .find(END_GENERATED)
        .ok_or_else(|| format!("ARCHITECTURE.md missing marker `{END_GENERATED}`"))?;
    let end_inclusive = end + END_GENERATED.len();
    let mut out = String::with_capacity(doc.len() + new_block.len());
    out.push_str(&doc[..begin]);
    out.push_str(new_block);
    // Preserve trailing content; if END was not followed by newline and new_block
    // already ends at the marker, keep the rest as-is.
    out.push_str(&doc[end_inclusive..]);
    Ok(out)
}

/// Write generated section into ARCHITECTURE.md on disk. Returns true if file changed.
pub fn regenerate_architecture_md() -> Result<bool, String> {
    let path = architecture_md_path();
    let doc =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let graph = load_workspace_graph();
    let body = generate_architecture_section(&graph);
    let block = generated_block_with_markers(&body);
    let updated = replace_generated_region(&doc, &block)?;
    if updated == doc {
        return Ok(false);
    }
    std::fs::write(&path, updated).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(true)
}

/// Production edges that must never appear in the workspace graph.
///
/// Kept here (and consumed by `architecture_no_cycles` + the doc policy
/// cross-check) so the generated ARCHITECTURE.md cannot contradict the DAG gate.
pub const FORBIDDEN_EDGES: &[(&str, &str)] = &[
    ("rvc-slashing", "rvc-doppelganger"),
    ("rvc-signer", "rvc-keymanager-api"),
    // RF6-25 / F112: block-service must not pull the MEV builder crate for one type.
    ("rvc-block-service", "rvc-builder"),
];

/// Domain package names (`Layer::Domain` in `CLASSIFICATION`).
///
/// Used by the no-domain→domain edge rule. Keep in lock-step with CLASSIFICATION
/// yellow nodes; the unit test `domain_packages_match_classification` enforces this.
pub const DOMAIN_PACKAGES: &[&str] = &[
    "rvc-block-service",
    "rvc-builder",
    "rvc-config",
    "rvc-doppelganger",
    "rvc-duty-tracker",
    "rvc-signer",
    "rvc-signer-server",
];

/// Domain→domain edges that are intentionally allowed (grandfathered).
///
/// Enumerated from `cargo metadata` after removing `block-service → builder`
/// (RF6-25). Do **not** add entries to silence new peer-duty edges — fix the
/// edge (shared type in a non-domain home) or document a genuine exception.
pub const DOMAIN_EDGE_ALLOWLIST: &[(&str, &str)] = &[
    // Duty services take the signing trait from the domain signing crate.
    ("rvc-block-service", "rvc-signer"),
    ("rvc-builder", "rvc-signer"),
    // Issue 1.5: enablement gate lives in doppelganger (REQUIRED_EDGE).
    ("rvc-signer", "rvc-doppelganger"),
    // Shared `[fork_schedule]` parse with the VC (FU-33 / 4.14). Not an island/BN edge.
    ("rvc-signer-server", "rvc-config"),
    // Remote signing library wraps the in-process signing stack.
    ("rvc-signer-server", "rvc-signer"),
];

/// Cross-check generated edges against standing policy tables used by
/// `architecture_no_cycles` (REQUIRED / FORBIDDEN). Shared so the doc cannot
/// contradict the DAG gate (F109: signer→doppelganger was missing from the doc).
pub fn assert_generated_agrees_with_policy(graph: &WorkspaceGraph) {
    // REQUIRED_EDGE from architecture_no_cycles.rs
    const REQUIRED: (&str, &str) = ("rvc-signer", "rvc-doppelganger");
    let (from, to) = REQUIRED;
    let deps = graph
        .edges
        .get(from)
        .unwrap_or_else(|| panic!("package '{from}' missing from workspace graph"));
    assert!(
        deps.contains(to),
        "required edge missing from cargo metadata (and thus from generated doc): {from} -> {to}"
    );

    // FORBIDDEN edges must not appear.
    for (f, t) in FORBIDDEN_EDGES {
        if let Some(deps) = graph.edges.get(*f) {
            assert!(!deps.contains(*t), "forbidden edge present in cargo metadata: {f} -> {t}");
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn crypto_bls_is_a_common_base_crate() {
        let map = classification_map();
        assert!(map.contains_key("crypto-bls"), "crypto-bls is classified");
        let row = map["crypto-bls"];
        assert_eq!(row.layer, Layer::Base);
        assert_eq!(row.group, Group::Common);
        assert_eq!(row.product, Product::Shared);
    }

    #[test]
    fn crypto_kzg_is_a_beacon_node_base_crate() {
        let map = classification_map();
        assert!(map.contains_key("crypto-kzg"), "crypto-kzg is classified");
        let row = map["crypto-kzg"];
        assert_eq!(row.layer, Layer::Base);
        assert_eq!(row.group, Group::Bn);
        assert_eq!(row.product, Product::BeaconNode);
    }

    #[test]
    fn classification_covers_unique_names() {
        let mut seen = BTreeSet::new();
        for (name, _) in CLASSIFICATION {
            assert!(seen.insert(*name), "duplicate CLASSIFICATION entry: {name}");
        }
    }

    #[test]
    fn domain_packages_match_classification() {
        let from_class: BTreeSet<&str> = CLASSIFICATION
            .iter()
            .filter(|(_, row)| row.layer == Layer::Domain)
            .map(|(name, _)| *name)
            .collect();
        let from_const: BTreeSet<&str> = DOMAIN_PACKAGES.iter().copied().collect();
        assert_eq!(
            from_class, from_const,
            "DOMAIN_PACKAGES must match CLASSIFICATION Layer::Domain entries"
        );
    }

    #[test]
    fn network_config_is_a_shared_base_crate() {
        let row = classification_map().get("network-config").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Common
                    && row.product == Product::Shared
            }),
            "network-config must be a shared Base crate in common, got {row:?}"
        );
    }

    #[test]
    fn consensus_types_is_a_shared_base_crate() {
        let row = classification_map().get("consensus-types").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Common
                    && row.product == Product::Shared
            }),
            "consensus-types must be a shared Base crate in common, got {row:?}"
        );
    }

    #[test]
    fn engine_api_is_a_beacon_node_base_crate() {
        let row = classification_map().get("engine-api").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "engine-api must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn state_transition_is_a_beacon_node_base_crate() {
        let row = classification_map().get("state-transition").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "state-transition must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn engine_api_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/engine-api/Cargo.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "engine-api must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "engine-api must opt in to workspace lints");
        assert!(
            lines.contains(&"consensus-types = { workspace = true }"),
            "engine-api must depend on consensus-types through the workspace"
        );
        assert!(
            lines.contains(&"regex = { workspace = true }"),
            "engine-api must use the workspace regex dependency"
        );
    }

    #[test]
    fn state_transition_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/state-transition/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "state-transition must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "state-transition must opt in to workspace lints");
        assert!(
            text.contains("consensus-types = { workspace = true }"),
            "state-transition must take consensus-types from the workspace"
        );
        assert!(
            text.contains("ethereum_hashing = { workspace = true }"),
            "state-transition must take ethereum_hashing from the workspace"
        );
    }

    #[test]
    fn store_schema_is_a_beacon_node_base_crate() {
        let row = classification_map().get("store-schema").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "store-schema must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_verify_cache_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-verify-cache").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-verify-cache must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn store_schema_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/store-schema/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "store-schema must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "store-schema must opt in to workspace lints");
        assert!(
            lines.contains(&"consensus-types = { workspace = true }"),
            "store-schema must depend on consensus-types through the workspace"
        );
        assert!(
            lines.contains(&"libmdbx.workspace = true"),
            "store-schema must use the workspace libmdbx dependency"
        );
        assert!(
            lines.contains(&"thiserror.workspace = true"),
            "store-schema must use the workspace thiserror dependency"
        );
        for name in [
            "mdbx-sys",
            "proptest",
            "tempfile",
            "alloy-primitives",
            "ethereum_ssz",
            "ssz_types",
            "tree_hash",
        ] {
            assert!(
                lines.contains(&format!("{name}.workspace = true").as_str()),
                "store-schema must use the workspace {name} dependency"
            );
        }
        assert!(
            lines.contains(&"network-config = { workspace = true }"),
            "store-schema must depend on network-config through the workspace"
        );
        assert!(
            lines.iter().any(|line| line.starts_with("store-schema = { path = \".\"")),
            "the test-hooks dev-dependency stays a path dependency"
        );
    }

    #[test]
    fn store_schema_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "store-schema = { path = \"crates/bn/store-schema\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin store-schema at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/store-schema\""),
            "workspace members must include crates/bn/store-schema"
        );
        assert!(
            text.contains("libmdbx = \"=0.5.6\""),
            "workspace dependencies must pin libmdbx =0.5.6"
        );
        assert!(
            text.contains("mdbx-sys = \"=12.13.2\""),
            "workspace dependencies must pin mdbx-sys =12.13.2"
        );
    }

    #[test]
    fn cl_chain_columns_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-chain-columns").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-chain-columns must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_chain_columns_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-chain-columns/Cargo.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-chain-columns must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-chain-columns must opt in to workspace lints");
        assert!(
            lines.contains(&"libmdbx.workspace = true"),
            "cl-chain-columns must use the workspace libmdbx dependency"
        );
        assert!(
            lines.contains(&"thiserror.workspace = true"),
            "cl-chain-columns must use the workspace thiserror dependency"
        );
        assert!(
            lines.contains(&"store-schema = { workspace = true }"),
            "cl-chain-columns must depend on store-schema through the workspace"
        );
        assert!(
            lines.iter().any(|line| line.starts_with("cl-chain-columns = { path = \".\"")),
            "the test-hooks dev-dependency stays a path dependency"
        );
        assert!(
            lines.contains(&"store-schema = { workspace = true, features = [\"test-hooks\"] }"),
            "the store-schema dev-dependency must enable test-hooks through the workspace"
        );
        for name in [
            "mdbx-sys",
            "proptest",
            "tempfile",
            "alloy-primitives",
            "ethereum_ssz",
            "ssz_types",
            "tree_hash",
        ] {
            assert!(
                lines.contains(&format!("{name}.workspace = true").as_str()),
                "cl-chain-columns must use the workspace {name} dependency"
            );
        }
        assert!(
            lines.contains(&"consensus-types = { workspace = true }"),
            "cl-chain-columns must depend on consensus-types through the workspace"
        );
        assert!(
            lines.contains(&"network-config = { workspace = true }"),
            "cl-chain-columns must depend on network-config through the workspace"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-chain-columns must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_chain_columns_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "cl-chain-columns = { path = \"crates/bn/cl-chain-columns\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin cl-chain-columns at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-chain-columns\""),
            "workspace members must include crates/bn/cl-chain-columns"
        );
    }

    #[test]
    fn cl_chain_columns_unsafe_stays_in_test_code() {
        let root = workspace_root().join("crates/bn/cl-chain-columns");
        let sole = std::fs::read_to_string(root.join("tests/sole_writer.rs")).unwrap_or_default();
        assert!(
            sole.contains("#![allow(unsafe_code)]"),
            "tests/sole_writer.rs must allow unsafe_code for the test-only MDBX calls"
        );
        let lib = std::fs::read_to_string(root.join("src/lib.rs")).unwrap_or_default();
        assert!(!lib.contains("allow(unsafe_code)"), "src/lib.rs must not allow unsafe_code");
        for rel in ["src/env.rs", "src/reader.rs", "src/writer.rs"] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap_or_default();
            assert!(text.contains("unsafe"), "{rel} must exist and keep its test unsafe calls");
            assert!(
                !text.contains("#![allow(unsafe_code)]"),
                "{rel} must not allow unsafe_code for the whole file"
            );
            let production = text.split("#[cfg(test)]").next().unwrap_or("");
            let production_unsafe = production.lines().any(|line| {
                let code = line.split("//").next().unwrap_or("");
                code.contains("unsafe")
            });
            assert!(!production_unsafe, "{rel} must not use unsafe outside #[cfg(test)]");
        }
        let env = std::fs::read_to_string(root.join("src/env.rs")).unwrap_or_default();
        let reader = std::fs::read_to_string(root.join("src/reader.rs")).unwrap_or_default();
        let writer = std::fs::read_to_string(root.join("src/writer.rs")).unwrap_or_default();
        for (label, text, name) in [
            ("src/env.rs", env.as_str(), "unstamped_probe_store"),
            ("src/reader.rs", reader.as_str(), "reader_env_is_read_only"),
            ("src/writer.rs", writer.as_str(), "make_legacy_for_test"),
            ("src/writer.rs", writer.as_str(), "env_opens_with_max_tables"),
        ] {
            assert!(allows_unsafe_on_fn(text, name), "{label} must allow unsafe_code on {name}");
        }
    }

    fn allows_unsafe_on_fn(text: &str, name: &str) -> bool {
        let Some(at) = text.find(&format!("fn {name}")) else {
            return false;
        };
        text[..at].lines().rev().take(6).any(|line| line.contains("allow(unsafe_code)"))
    }

    #[test]
    fn store_schema_unsafe_is_only_in_the_test_files() {
        let root = workspace_root().join("crates/bn/store-schema");
        let mut src_hits = Vec::new();
        collect_unsafe_lines(&root.join("src"), &root, &mut src_hits);
        assert!(
            src_hits.is_empty(),
            "production store-schema source must not use unsafe: {src_hits:?}"
        );
        for rel in ["tests/env.rs", "tests/finalized.rs"] {
            let text = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("read {rel}: {e}"));
            assert!(
                text.contains("#![allow(unsafe_code)]"),
                "{rel} must allow unsafe_code for the test-only MDBX calls"
            );
        }
    }

    #[test]
    fn cl_verify_cache_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "cl-verify-cache = { path = \"crates/bn/cl-verify-cache\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin cl-verify-cache at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-verify-cache\""),
            "workspace members must include crates/bn/cl-verify-cache"
        );
    }

    #[test]
    fn cl_verify_cache_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-verify-cache/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-verify-cache must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-verify-cache must opt in to workspace lints");
        for dep in ["thiserror = { workspace = true }", "sha2 = { workspace = true }"] {
            assert!(text.contains(dep), "cl-verify-cache must use the workspace {dep}");
        }
    }

    #[test]
    fn ipc_is_a_beacon_node_base_crate() {
        let row = classification_map().get("ipc").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "ipc must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn ipc_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("ipc = { path = \"crates/bn/ipc\", version = \"0.9.0\" }"),
            "workspace dependency must pin ipc at version 0.9.0"
        );
        assert!(text.contains("\"crates/bn/ipc\""), "workspace members must include crates/bn/ipc");
        assert!(text.contains("http = \"1\""), "workspace dependencies must provide http 1");
        assert!(
            text.contains("hyper-util = { version = \"0.1\", features = [\"tokio\"] }"),
            "workspace dependencies must provide hyper-util 0.1 with the tokio feature"
        );
    }

    #[test]
    fn ipc_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/ipc/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.contains(&"version.workspace = true"), "ipc must use the workspace version");
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "ipc must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "network-config = { workspace = true }",
            "consensus-types = { workspace = true }",
            "tonic = { workspace = true }",
            "prost = { workspace = true }",
            "http = { workspace = true }",
            "hyper-util = { workspace = true }",
            "thiserror = { workspace = true }",
            "sha2 = { workspace = true }",
        ] {
            assert!(text.contains(dep), "ipc must use the workspace {dep}");
        }
        assert!(
            lines.iter().any(|line| line.starts_with("ipc = { path = \".\"")),
            "the testkit dev-dependency stays a path dependency"
        );
    }

    #[test]
    fn fork_choice_is_a_beacon_node_base_crate() {
        let row = classification_map().get("fork-choice").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "fork-choice must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_verify_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-verify").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-verify must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn fork_choice_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "fork-choice = { path = \"crates/bn/fork-choice\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin fork-choice at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/fork-choice\""),
            "workspace members must include crates/bn/fork-choice"
        );
    }

    #[test]
    fn cl_verify_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-verify = { path = \"crates/bn/cl-verify\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-verify at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-verify\""),
            "workspace members must include crates/bn/cl-verify"
        );
    }

    #[test]
    fn fork_choice_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/fork-choice/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "fork-choice must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "fork-choice must opt in to workspace lints");
        for dep in [
            "consensus-types = { workspace = true }",
            "state-transition = { workspace = true }",
            "thiserror = { workspace = true }",
            "sha2 = { workspace = true }",
            "testkit = { workspace = true }",
            "network-config = { workspace = true }",
            "state-transition = { workspace = true, features = [\"testing\"] }",
        ] {
            assert!(text.contains(dep), "fork-choice must use the workspace {dep}");
        }
        assert!(
            lines.iter().any(|line| line.starts_with("fork-choice = { path = \".\"")),
            "the testing dev-dependency stays a path dependency"
        );
        assert!(
            !text.contains("path = \"../"),
            "fork-choice must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_verify_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-verify/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-verify must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-verify must opt in to workspace lints");
        for dep in [
            "cl-verify-cache = { workspace = true }",
            "crypto-kzg = { workspace = true, features = [\"recover\"] }",
            "network-config = { workspace = true }",
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "blst = { workspace = true }",
            "tonic = { workspace = true }",
            "prost = { workspace = true }",
            "tokio = { workspace = true }",
            "thiserror = { workspace = true }",
            "tracing = { workspace = true }",
            "prometheus-client = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-verify must use the workspace {dep}");
        }
        assert!(
            lines.iter().any(|line| line.starts_with("cl-verify = { path = \".\"")),
            "the test-backends dev-dependency stays a path dependency"
        );
        assert!(
            text.contains("ipc = { workspace = true, features = [\"testkit\"] }"),
            "the ipc dev-dependency must enable testkit through the workspace"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-verify must not use a relative path to another crate"
        );
    }

    #[test]
    fn fork_choice_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/fork-choice");
        let src = root.join("src");
        assert!(src.is_dir(), "fork-choice source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production fork-choice source must not use unsafe: {hits:?}");
    }

    #[test]
    fn cl_engine_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-engine").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-engine must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_engine_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-engine = { path = \"crates/bn/cl-engine\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-engine at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-engine\""),
            "workspace members must include crates/bn/cl-engine"
        );
    }

    #[test]
    fn cl_engine_manifest_uses_workspace_lints_and_sha2_hmac() {
        let path = workspace_root().join("crates/bn/cl-engine/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-engine must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-engine must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "tonic = { workspace = true }",
            "prost = { workspace = true }",
            "hmac = { workspace = true }",
            "sha2-hmac = { workspace = true }",
            "hyper-util = { workspace = true }",
            "http = { workspace = true }",
            "thiserror = { workspace = true }",
            "rustix = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-engine must use the workspace {dep}");
        }
        assert!(
            lines.iter().any(|line| line.starts_with("cl-engine = { path = \".\"")),
            "the test-support dev-dependency stays a path dependency"
        );
        assert!(
            !text.contains("sha2 = { workspace = true }"),
            "cl-engine must not depend on sha2 0.10"
        );
        let jwt = std::fs::read_to_string(workspace_root().join("crates/bn/cl-engine/src/jwt.rs"))
            .expect("jwt.rs");
        assert!(jwt.contains("use sha2_hmac::Sha256"), "jwt.rs must import Sha256 from sha2_hmac");
        assert!(!jwt.contains("use sha2::Sha256"), "jwt.rs must not import sha2 0.10");
    }

    #[test]
    fn gossip_validation_is_a_beacon_node_base_crate() {
        let row = classification_map().get("gossip-validation").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "gossip-validation must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn gossip_validation_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "gossip-validation = { path = \"crates/bn/gossip-validation\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin gossip-validation at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/gossip-validation\""),
            "workspace members must include crates/bn/gossip-validation"
        );
    }

    #[test]
    fn gossip_validation_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/gossip-validation/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "gossip-validation must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "gossip-validation must opt in to workspace lints");
        for dep in [
            "consensus-types = { workspace = true }",
            "fork-choice = { workspace = true }",
            "state-transition = { workspace = true }",
            "state-transition = { workspace = true, features = [\"testing\"] }",
        ] {
            assert!(text.contains(dep), "gossip-validation must use the workspace {dep}");
        }
        assert!(
            !text.contains("path = \"../"),
            "gossip-validation must not use a relative path to another crate"
        );
    }

    #[test]
    fn gossip_validation_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/gossip-validation");
        let src = root.join("src");
        assert!(src.is_dir(), "gossip-validation source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(
            hits.is_empty(),
            "production gossip-validation source must not use unsafe: {hits:?}"
        );
    }

    #[test]
    fn cl_verify_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/cl-verify");
        let src = root.join("src");
        assert!(src.is_dir(), "cl-verify source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production cl-verify source must not use unsafe: {hits:?}");
    }

    #[test]
    fn spec_tests_is_a_tools_meta_crate() {
        let row = classification_map().get("spec-tests").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Meta
                    && row.group == Group::Tools
                    && row.product == Product::Tool
            }),
            "spec-tests must be a tools Meta crate, got {row:?}"
        );
    }

    #[test]
    fn spec_tests_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "spec-tests = { path = \"crates/tools/spec-tests\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin spec-tests at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/tools/spec-tests\""),
            "workspace members must include crates/tools/spec-tests"
        );
        assert!(
            text.contains("libtest-mimic = \"0.8\""),
            "workspace dependencies must provide libtest-mimic 0.8"
        );
        assert!(
            text.contains("yaml-rust2 = { version = \"0.13\", default-features = false }"),
            "workspace dependencies must provide yaml-rust2 0.13 with default features off"
        );
    }

    #[test]
    fn spec_tests_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/tools/spec-tests/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "spec-tests must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "spec-tests must opt in to workspace lints");
        for dep in [
            "consensus-types = { workspace = true }",
            "state-transition = { workspace = true }",
            "fork-choice = { workspace = true }",
            "gossip-validation = { workspace = true }",
            "network-config = { workspace = true }",
            "crypto-kzg = { workspace = true, features = [\"recover\"] }",
            "crypto-bls = { workspace = true, features = [\"verify\", \"aggregate\", \"test-vectors\"] }",
            "yaml-rust2.workspace = true",
            "libtest-mimic.workspace = true",
            "state-transition = { workspace = true, features = [\"testing\"] }",
        ] {
            assert!(text.contains(dep), "spec-tests must use the workspace {dep}");
        }
        assert!(
            !text.contains("path = \"../"),
            "spec-tests must not use a relative path to another crate"
        );
    }

    #[test]
    fn svc_runtime_is_a_beacon_node_base_crate() {
        let row = classification_map().get("svc-runtime").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "svc-runtime must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn ci_checks_is_a_tools_meta_crate() {
        let row = classification_map().get("ci-checks").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Meta
                    && row.group == Group::Tools
                    && row.product == Product::Tool
            }),
            "ci-checks must be a tools Meta crate, got {row:?}"
        );
    }

    #[test]
    fn svc_runtime_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains(
                "svc-runtime = { path = \"crates/bn/svc-runtime\", version = \"0.9.0\" }"
            ),
            "workspace dependency must pin svc-runtime at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/svc-runtime\""),
            "workspace members must include crates/bn/svc-runtime"
        );
    }

    #[test]
    fn ci_checks_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("ci-checks = { path = \"crates/tools/ci-checks\", version = \"0.9.0\" }"),
            "workspace dependency must pin ci-checks at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/tools/ci-checks\""),
            "workspace members must include crates/tools/ci-checks"
        );
    }

    #[test]
    fn svc_runtime_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/svc-runtime/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "svc-runtime must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "svc-runtime must opt in to workspace lints");
        for dep in [
            "ipc = { workspace = true }",
            "network-config = { workspace = true }",
            "ethswarm-proto = { workspace = true }",
            "prost = { workspace = true }",
            "tonic = { workspace = true }",
            "axum = { workspace = true }",
            "tokio = { workspace = true }",
            "hyper = { workspace = true, features = [\"server\", \"http1\"] }",
            "prometheus-client = { workspace = true }",
            "tracing = { workspace = true }",
            "tracing-subscriber = { workspace = true, features = [\"json\"] }",
            "thiserror = { workspace = true }",
            "rustix = { workspace = true }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
        ] {
            assert!(text.contains(dep), "svc-runtime must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            lines.contains(&"[target.'cfg(target_os = \"linux\")'.dev-dependencies]"),
            "the Linux dev-dependency must stay target-gated"
        );
        assert!(
            lines.contains(&"rustix = { workspace = true, features = [\"thread\"] }"),
            "the Linux rustix dev-dependency must add the thread feature"
        );
        assert!(
            !text.contains("path = \"../"),
            "svc-runtime must not use a relative path to another crate"
        );
    }

    #[test]
    fn ci_checks_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/tools/ci-checks/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "ci-checks must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "ci-checks must opt in to workspace lints");
        for dep in [
            "yaml-rust2 = { workspace = true }",
            "toml = { workspace = true }",
            "tempfile = { workspace = true }",
        ] {
            assert!(text.contains(dep), "ci-checks must use the workspace {dep}");
        }
        assert!(
            !text.contains("path = \"../"),
            "ci-checks must not use a relative path to another crate"
        );
    }

    #[test]
    fn svc_runtime_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/svc-runtime");
        let src = root.join("src");
        assert!(src.is_dir(), "svc-runtime source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production svc-runtime source must not use unsafe: {hits:?}");
    }

    #[test]
    fn cl_discv5_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-discv5").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-discv5 must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_discv5_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-discv5 = { path = \"crates/bn/cl-discv5\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-discv5 at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-discv5\""),
            "workspace members must include crates/bn/cl-discv5"
        );
        assert!(
            text.contains("discv5 = \"0.12.0\""),
            "workspace dependencies must provide discv5 0.12.0 with no features"
        );
        assert!(text.contains("enr = \"0.14\""), "workspace dependencies must provide enr 0.14");
        assert!(
            text.contains("alloy-rlp = \"0.3\""),
            "workspace dependencies must provide alloy-rlp 0.3"
        );
        let discv5_enables_libp2p = text.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("discv5") && trimmed.contains("libp2p")
        });
        assert!(
            !discv5_enables_libp2p,
            "the discv5 workspace entry must not enable the libp2p feature"
        );
    }

    #[test]
    fn cl_discv5_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-discv5/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-discv5 must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-discv5 must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "tonic = { workspace = true }",
            "p2p-wire = { workspace = true }",
            "consensus-types = { workspace = true }",
            "discv5 = { workspace = true }",
            "enr = { workspace = true }",
            "alloy-rlp = { workspace = true }",
            "tokio = { workspace = true }",
            "prometheus-client = { workspace = true }",
            "thiserror = { workspace = true }",
            "node-key = { workspace = true }",
            "tracing = { workspace = true }",
            "svc-runtime = { workspace = true }",
            "network-config = { workspace = true }",
            "serde = { workspace = true }",
            "tokio-stream = { workspace = true }",
            "cl-discv5 = { path = \".\", features = [\"test-config\"] }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
            "svc-runtime = { workspace = true, features = [\"testkit\"] }",
            "tokio = { workspace = true, features = [\"test-util\"] }",
            "tempfile = { workspace = true }",
            "data-encoding = { workspace = true }",
            "rustix = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-discv5 must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.lines().any(|line| {
                let trimmed = line.trim();
                !trimmed.starts_with('#')
                    && trimmed.contains("discv5")
                    && trimmed.contains("libp2p")
            }),
            "cl-discv5 must not enable discv5's libp2p feature"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-discv5 must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_discv5_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/cl-discv5");
        let src = root.join("src");
        assert!(src.is_dir(), "cl-discv5 source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production cl-discv5 source must not use unsafe: {hits:?}");
    }

    #[test]
    fn cl_sync_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-sync").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-sync must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_sync_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-sync = { path = \"crates/bn/cl-sync\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-sync at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-sync\""),
            "workspace members must include crates/bn/cl-sync"
        );
        assert!(
            text.contains(
                "rustls = { version = \"0.23\", default-features = false, features = [\"ring\", \"std\", \"tls12\"] }"
            ),
            "workspace dependencies must pin rustls 0.23 with ring, std, and tls12"
        );
        assert!(
            text.contains(
                "tokio-rustls = { version = \"0.26\", default-features = false, features = [\"ring\", \"tls12\"] }"
            ),
            "workspace dependencies must pin tokio-rustls 0.26 with ring and tls12"
        );
        assert!(
            text.contains("webpki-roots = \"1\""),
            "workspace dependencies must provide webpki-roots 1"
        );
    }

    #[test]
    fn cl_sync_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-sync/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-sync must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-sync must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "tonic = { workspace = true }",
            "consensus-types = { workspace = true }",
            "tokio = { workspace = true }",
            "hyper = { workspace = true, features = [\"client\", \"http1\"] }",
            "hyper = { workspace = true, features = [\"server\", \"http1\"] }",
            "rustls = { workspace = true }",
            "tokio-rustls = { workspace = true }",
            "webpki-roots = { workspace = true }",
            "rustix = { workspace = true }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
        ] {
            assert!(text.contains(dep), "cl-sync must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-sync must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_sync_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/cl-sync");
        let src = root.join("src");
        assert!(src.is_dir(), "cl-sync source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production cl-sync source must not use unsafe: {hits:?}");
    }

    #[test]
    fn cl_chain_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-chain").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-chain must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_chain_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-chain = { path = \"crates/bn/cl-chain\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-chain at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-chain\""),
            "workspace members must include crates/bn/cl-chain"
        );
    }

    #[test]
    fn cl_chain_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-chain/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-chain must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-chain must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "tonic = { workspace = true }",
            "network-config = { workspace = true }",
            "tokio = { workspace = true }",
            "tokio-stream = { workspace = true }",
            "prost = { workspace = true }",
            "crypto-bls = { workspace = true, features = [\"aggregate\"] }",
            "thiserror = { workspace = true }",
            "tracing = { workspace = true }",
            "cl-chain-columns = { workspace = true }",
            "store-schema = { workspace = true }",
            "consensus-types = { workspace = true }",
            "state-transition = { workspace = true }",
            "engine-api = { workspace = true }",
            "fork-choice = { workspace = true }",
            "gossip-validation = { workspace = true }",
            "tree_hash = { workspace = true }",
            "ethereum_ssz = { workspace = true }",
            "hyper = { workspace = true, features = [\"client\", \"http1\"] }",
            "hyper-util = { workspace = true }",
            "http = { workspace = true }",
            "http-body-util = { workspace = true }",
            "bytes = { workspace = true }",
            "serde = { workspace = true }",
            "serde_json = { workspace = true }",
            "hex = { workspace = true }",
            "prometheus-client = { workspace = true }",
            "rustix = { workspace = true }",
            "svc-runtime = { workspace = true }",
            "cl-chain = { path = \".\", features = [\"test-config\", \"test-hooks\"] }",
            "store-schema = { workspace = true, features = [\"test-hooks\"] }",
            "libmdbx = { workspace = true }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
            "svc-runtime = { workspace = true, features = [\"testkit\"] }",
            "cl-chain-columns = { workspace = true, features = [\"test-hooks\"] }",
            "tokio = { workspace = true, features = [\"test-util\"] }",
            "tempfile = { workspace = true }",
            "cl-discv5 = { workspace = true }",
            "p2p-wire = { workspace = true, features = [\"testkit\"] }",
            "cl-verify = { workspace = true }",
            "crypto-kzg = { workspace = true }",
            "fork-choice = { workspace = true, features = [\"testing\"] }",
            "testkit = { workspace = true, features = [\"test-support\", \"mock-el\", \"da-peers\"] }",
            "cl-engine = { workspace = true, features = [\"test-support\"] }",
            "tokio-stream = { workspace = true, features = [\"net\"] }",
            "milhouse = { workspace = true }",
            "ssz_types = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-chain must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.lines().any(|line| {
                let trimmed = line.trim();
                !trimmed.starts_with('#') && trimmed.contains("crypto-bls/verify")
            }),
            "cl-chain must not enable crypto-bls/verify"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-chain must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_chain_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/cl-chain");
        let src = root.join("src");
        assert!(src.is_dir(), "cl-chain source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production cl-chain source must not use unsafe: {hits:?}");
        let fixture = std::fs::read_to_string(root.join("tests/finalized_index.rs"))
            .expect("tests/finalized_index.rs");
        assert!(
            fixture.contains("#![allow(unsafe_code)]"),
            "tests/finalized_index.rs must allow unsafe_code for the test-only table drop"
        );
    }

    #[test]
    fn cl_store_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-store").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-store must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_store_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-store = { path = \"crates/bn/cl-store\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-store at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-store\""),
            "workspace members must include crates/bn/cl-store"
        );
    }

    #[test]
    fn cl_store_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-store/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-store must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-store must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "libmdbx = { workspace = true }",
            "prometheus-client = { workspace = true }",
            "serde = { workspace = true }",
            "store-schema = { workspace = true }",
            "snap = { workspace = true }",
            "serde_json = { workspace = true }",
            "svc-runtime = { workspace = true }",
            "thiserror = { workspace = true }",
            "tokio = { workspace = true }",
            "tokio-stream = { workspace = true }",
            "tonic = { workspace = true }",
            "prost = { workspace = true }",
            "tracing = { workspace = true }",
            "cl-chain = { workspace = true }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
            "network-config = { workspace = true }",
            "store-schema = { workspace = true, features = [\"test-hooks\"] }",
            "mdbx-sys = { workspace = true }",
            "tempfile = { workspace = true }",
            "tokio = { workspace = true, features = [\"test-util\"] }",
            "tokio-stream = { workspace = true, features = [\"net\"] }",
            "alloy-primitives = { workspace = true }",
            "consensus-types = { workspace = true }",
            "ethereum_ssz = { workspace = true }",
            "ssz_types = { workspace = true }",
            "ssz_types = { workspace = true, optional = true }",
            "network-config = { workspace = true, optional = true }",
            "tree_hash = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-store must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-store must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_api_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-api").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-api must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_p2p_is_a_beacon_node_base_crate() {
        let row = classification_map().get("cl-p2p").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "cl-p2p must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn cl_api_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-api = { path = \"crates/bn/cl-api\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-api at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-api\""),
            "workspace members must include crates/bn/cl-api"
        );
        assert!(
            text.contains("form_urlencoded = \"1\""),
            "workspace dependencies must provide form_urlencoded 1"
        );
        assert!(
            text.contains("futures-util = { version = \"0.3\", default-features = false }"),
            "workspace dependencies must pin futures-util 0.3 with default features off"
        );
    }

    #[test]
    fn cl_p2p_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("cl-p2p = { path = \"crates/bn/cl-p2p\", version = \"0.9.0\" }"),
            "workspace dependency must pin cl-p2p at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/cl-p2p\""),
            "workspace members must include crates/bn/cl-p2p"
        );
    }

    #[test]
    fn cl_api_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-api/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-api must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-api must opt in to workspace lints");
        for dep in [
            "axum = { workspace = true }",
            "beacon-api-types = { workspace = true }",
            "ethswarm-proto = { workspace = true }",
            "form_urlencoded = { workspace = true }",
            "futures-util = { workspace = true }",
            "http = { workspace = true }",
            "hyper-util = { workspace = true, features = [\"http1\", \"server\", \"service\"] }",
            "ipc = { workspace = true }",
            "network-config = { workspace = true }",
            "serde = { workspace = true }",
            "serde_json = { workspace = true }",
            "svc-runtime = { workspace = true }",
            "thiserror = { workspace = true }",
            "tokio = { workspace = true }",
            "tonic = { workspace = true }",
            "tracing = { workspace = true }",
            "cl-chain = { workspace = true }",
            "cl-store = { workspace = true, features = [\"test-hooks\"] }",
            "consensus-types = { workspace = true }",
            "http-body-util = { workspace = true }",
            "hyper = { workspace = true, features = [\"client\", \"http1\"] }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
            "tempfile = { workspace = true }",
            "tokio-stream = { workspace = true, features = [\"net\"] }",
            "tower = { workspace = true, features = [\"util\"] }",
            "libc = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-api must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-api must not use a relative path to another crate"
        );
    }

    #[test]
    fn cl_api_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/cl-api");
        let src = root.join("src");
        assert!(src.is_dir(), "cl-api source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production cl-api source must not use unsafe: {hits:?}");
    }

    #[test]
    fn cl_p2p_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/cl-p2p/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "cl-p2p must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "cl-p2p must opt in to workspace lints");
        for dep in [
            "ethswarm-proto = { workspace = true }",
            "ipc = { workspace = true }",
            "p2p-wire = { workspace = true }",
            "consensus-types = { workspace = true }",
            "tree_hash = { workspace = true }",
            "network-config = { workspace = true }",
            "libp2p = { workspace = true, features = [\"quic\", \"secp256k1\"] }",
            "libp2p-mplex = { workspace = true }",
            "prometheus-client = { workspace = true }",
            "tonic = { workspace = true }",
            "futures = { workspace = true }",
            "tokio = { workspace = true }",
            "tracing = { workspace = true }",
            "tracing-subscriber = { workspace = true, features = [\"fmt\", \"std\"] }",
            "svc-runtime = { workspace = true }",
            "rustix = { workspace = true }",
            "libc = { workspace = true }",
            "thiserror = { workspace = true }",
            "zeroize = { workspace = true }",
            "node-key = { workspace = true }",
            "serde = { workspace = true }",
            "toml = { workspace = true }",
            "http = { workspace = true }",
            "hyper = { workspace = true, features = [\"client\", \"http1\"] }",
            "hyper-util = { workspace = true }",
            "http-body-util = { workspace = true }",
            "bytes = { workspace = true }",
            "serde_json = { workspace = true }",
            "data-encoding = { workspace = true }",
            "cl-p2p = { path = \".\", features = [\"testkit\", \"test-run-as\", \"test-config\"] }",
            "svc-runtime = { workspace = true, features = [\"testkit\"] }",
            "ipc = { workspace = true, features = [\"testkit\"] }",
            "hyper = { workspace = true, features = [\"server\", \"http1\"] }",
            "p2p-wire = { workspace = true, features = [\"testkit\"] }",
            "tokio = { workspace = true, features = [\"test-util\"] }",
            "tempfile = { workspace = true }",
            "ethereum_ssz = { workspace = true }",
            "bs58 = { workspace = true }",
            "proptest = { workspace = true }",
            "cl-chain = { workspace = true }",
            "cl-chain-columns = { workspace = true, features = [\"test-hooks\"] }",
            "cl-store = { workspace = true, features = [\"test-hooks\"] }",
            "store-schema = { workspace = true, features = [\"test-hooks\"] }",
            "prost = { workspace = true }",
        ] {
            assert!(text.contains(dep), "cl-p2p must use the workspace {dep}");
        }
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            !text.contains("path = \"../"),
            "cl-p2p must not use a relative path to another crate"
        );
    }

    #[test]
    fn testkit_is_a_tools_meta_crate() {
        let row = classification_map().get("testkit").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Meta
                    && row.group == Group::Tools
                    && row.product == Product::Tool
            }),
            "testkit must be a tools Meta crate, got {row:?}"
        );
    }

    #[test]
    fn testkit_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("testkit = { path = \"crates/tools/testkit\", version = \"0.9.0\" }"),
            "workspace dependency must pin testkit at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/tools/testkit\""),
            "workspace members must include crates/tools/testkit"
        );
        assert!(
            text.contains("base64 = \"0.22\""),
            "workspace dependencies must provide base64 0.22"
        );
        assert!(text.contains("hmac = \"0.13\""), "workspace dependencies must provide hmac 0.13");
        assert!(
            text.contains("prometheus-client = \"0.25.1\""),
            "workspace dependencies must provide prometheus-client 0.25.1"
        );
        assert!(
            text.contains("sha2-hmac = { package = \"sha2\", version = \"0.11\" }"),
            "workspace dependencies must provide sha2 0.11 as sha2-hmac"
        );
    }

    #[test]
    fn testkit_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/tools/testkit/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "testkit must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "testkit must opt in to workspace lints");
        for dep in [
            "consensus-types = { workspace = true }",
            "network-config = { workspace = true }",
            "p2p-wire = { workspace = true }",
            "engine-api = { workspace = true, optional = true }",
            "ipc = { workspace = true, optional = true }",
            "ethswarm-proto = { workspace = true, optional = true }",
            "crypto-bls = { workspace = true, optional = true, features = [\"verify\", \"aggregate\"] }",
            "state-transition = { workspace = true, optional = true }",
            "sha2 = { workspace = true }",
            "prometheus-client = { workspace = true, optional = true }",
            "hmac = { workspace = true, optional = true }",
            "sha2-hmac = { workspace = true, optional = true }",
            "base64 = { workspace = true, optional = true }",
        ] {
            assert!(text.contains(dep), "testkit must use the workspace {dep}");
        }
        assert!(
            lines.iter().any(|line| line.starts_with("testkit = { path = \".\"")),
            "the dev-dependency on this crate stays a path dependency"
        );
        assert!(
            !text.contains("path = \"../"),
            "testkit must not use a relative path to another crate"
        );
    }

    #[test]
    fn testkit_unsafe_is_only_in_the_export_state_bound_test() {
        let root = workspace_root().join("crates/tools/testkit");
        let src = root.join("src");
        assert!(src.is_dir(), "testkit source tree must exist");
        let mut src_hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut src_hits);
        assert!(src_hits.is_empty(), "production testkit source must not use unsafe: {src_hits:?}");
        let bound =
            std::fs::read_to_string(root.join("tests/export_state_bound.rs")).unwrap_or_default();
        assert!(
            bound.contains("#![allow(unsafe_code)]"),
            "tests/export_state_bound.rs must allow unsafe_code for the counting allocator"
        );
    }

    #[test]
    fn engine_api_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("engine-api = { path = \"crates/bn/engine-api\", version = \"0.9.0\" }"),
            "workspace dependency must pin engine-api at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/engine-api\""),
            "workspace members must include crates/bn/engine-api"
        );
        assert!(text.contains("regex = \"1\""), "workspace dependencies must provide regex 1");
    }

    #[test]
    fn p2p_wire_is_a_beacon_node_base_crate() {
        let row = classification_map().get("p2p-wire").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "p2p-wire must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn p2p_wire_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/p2p-wire/Cargo.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "p2p-wire must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "p2p-wire must opt in to workspace lints");
        assert!(
            lines.contains(&"consensus-types = { workspace = true }"),
            "p2p-wire must depend on consensus-types through the workspace"
        );
        assert!(
            lines.contains(&"network-config = { workspace = true }"),
            "p2p-wire must depend on network-config through the workspace"
        );
        assert!(
            lines.contains(&"snap.workspace = true"),
            "p2p-wire must use the workspace snap dependency"
        );
        assert!(
            lines.contains(&"sha2 = { workspace = true }"),
            "p2p-wire must use the workspace sha2 dependency"
        );
        assert!(
            lines.contains(&"thiserror = { workspace = true }"),
            "p2p-wire must use the workspace thiserror dependency"
        );
        assert!(
            text.contains("path = \".\""),
            "p2p-wire must keep the testkit dev-dependency on itself"
        );
    }

    #[test]
    fn p2p_wire_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("p2p-wire = { path = \"crates/bn/p2p-wire\", version = \"0.9.0\" }"),
            "workspace dependency must pin p2p-wire at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/p2p-wire\""),
            "workspace members must include crates/bn/p2p-wire"
        );
    }

    #[test]
    fn p2p_wire_unsafe_is_only_in_the_alloc_bound_test() {
        let root = workspace_root().join("crates/bn/p2p-wire");
        let src = root.join("src");
        assert!(src.is_dir(), "p2p-wire source tree must exist");
        let mut src_hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut src_hits);
        assert!(
            src_hits.is_empty(),
            "production p2p-wire source must not use unsafe: {src_hits:?}"
        );
        let alloc = std::fs::read_to_string(root.join("tests/alloc_bound.rs")).unwrap_or_default();
        assert!(
            alloc.contains("#![allow(unsafe_code)]"),
            "tests/alloc_bound.rs must allow unsafe_code for the counting allocator"
        );
    }

    #[test]
    fn node_key_is_a_beacon_node_base_crate() {
        let row = classification_map().get("node-key").copied();
        assert!(
            row.is_some_and(|row| {
                row.layer == Layer::Base
                    && row.group == Group::Bn
                    && row.product == Product::BeaconNode
            }),
            "node-key must be a beacon-node Base crate in bn, got {row:?}"
        );
    }

    #[test]
    fn node_key_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/bn/node-key/Cargo.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "node-key must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "node-key must opt in to workspace lints");
        assert!(
            lines.contains(&"rustix = { workspace = true }"),
            "node-key must take rustix from the workspace"
        );
        assert!(
            lines.contains(&"zeroize = { workspace = true }"),
            "node-key must take zeroize from the workspace"
        );
        assert!(
            lines.contains(&"thiserror = { workspace = true }"),
            "node-key must take thiserror from the workspace"
        );
        assert!(
            lines.contains(&"tracing = { workspace = true }"),
            "node-key must take tracing from the workspace"
        );
        assert!(
            lines.contains(&"tempfile = { workspace = true }"),
            "node-key must take tempfile from the workspace"
        );
        assert!(
            lines.contains(&"data-encoding = { workspace = true }"),
            "node-key must take data-encoding from the workspace"
        );
        assert!(
            lines.contains(
                &"tracing-subscriber = { workspace = true, features = [\"fmt\", \"std\"] }"
            ),
            "node-key must take tracing-subscriber from the workspace"
        );
        assert!(
            !text.contains("default-features = false"),
            "a workspace dependency cannot turn default features off"
        );
        assert!(
            lines.contains(&"[target.'cfg(target_os = \"linux\")'.dev-dependencies]"),
            "the Linux dev-dependency must stay target-gated"
        );
        assert!(
            lines.contains(&"rustix = { workspace = true, features = [\"thread\"] }"),
            "the Linux rustix dev-dependency must add the thread feature"
        );
    }

    #[test]
    fn node_key_workspace_dependency_pins_version_0_9_0() {
        let path = workspace_root().join("Cargo.toml");
        let text = std::fs::read_to_string(&path).expect("root Cargo.toml");
        assert!(
            text.contains("node-key = { path = \"crates/bn/node-key\", version = \"0.9.0\" }"),
            "workspace dependency must pin node-key at version 0.9.0"
        );
        assert!(
            text.contains("\"crates/bn/node-key\""),
            "workspace members must include crates/bn/node-key"
        );
        assert!(
            text.contains("data-encoding = \"2\""),
            "workspace dependencies must provide data-encoding 2"
        );
    }

    #[test]
    fn node_key_production_source_has_no_unsafe() {
        let root = workspace_root().join("crates/bn/node-key");
        let src = root.join("src");
        assert!(src.is_dir(), "node-key source tree must exist");
        let mut hits = Vec::new();
        collect_unsafe_lines(&src, &root, &mut hits);
        assert!(hits.is_empty(), "production node-key source must not use unsafe: {hits:?}");
    }

    #[test]
    fn consensus_types_manifest_uses_workspace_lints_and_version() {
        let path = workspace_root().join("crates/common/consensus-types/Cargo.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(
            lines.contains(&"version.workspace = true"),
            "consensus-types must use the workspace version"
        );
        let lints = lines.windows(2).any(|pair| pair == ["[lints]", "workspace = true"]);
        assert!(lints, "consensus-types must opt in to workspace lints");
    }

    #[test]
    fn consensus_types_unsafe_is_only_in_the_cap_test() {
        let root = workspace_root().join("crates/common/consensus-types");
        let mut src_hits = Vec::new();
        collect_unsafe_lines(&root.join("src"), &root, &mut src_hits);
        assert!(
            src_hits.is_empty(),
            "production consensus-types source must not use unsafe: {src_hits:?}"
        );
        let caps = std::fs::read_to_string(root.join("tests/caps.rs")).expect("tests/caps.rs");
        assert!(
            caps.contains("#![allow(unsafe_code)]"),
            "tests/caps.rs must allow unsafe_code for the counting allocator"
        );
    }

    fn has_unsafe_word(code: &str) -> bool {
        let bytes = code.as_bytes();
        let word = b"unsafe";
        bytes.windows(word.len()).enumerate().any(|(index, window)| {
            window == word
                && (index == 0 || !is_ident_byte(bytes[index - 1]))
                && bytes.get(index + word.len()).is_none_or(|byte| !is_ident_byte(*byte))
        })
    }

    fn is_ident_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    fn collect_unsafe_lines(dir: &std::path::Path, root: &std::path::Path, hits: &mut Vec<String>) {
        let entries =
            std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_unsafe_lines(&path, root, hits);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            for (index, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                // The word `unsafe`, not a name such as `unsafe_path`.
                if has_unsafe_word(code) {
                    let rel = path.strip_prefix(root).unwrap_or(&path).display();
                    hits.push(format!("{rel}:{}", index + 1));
                }
            }
        }
    }

    #[test]
    fn every_classification_row_has_a_reason() {
        let graph = load_workspace_graph();
        assert_eq!(
            CLASSIFICATION.len(),
            graph.package_count(),
            "CLASSIFICATION.len() must equal cargo metadata member count"
        );
        for (name, row) in CLASSIFICATION {
            assert!(!row.blurb.trim().is_empty(), "empty CLASSIFICATION blurb for {name}");
        }
    }

    #[test]
    fn extract_roundtrip() {
        let body = "hello\nworld\n";
        let doc = format!("pre\n{}\npost\n", generated_block_with_markers(body));
        let extracted = extract_generated_body(&doc).unwrap();
        assert_eq!(extracted, body);
    }
}

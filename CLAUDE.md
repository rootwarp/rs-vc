# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

rs-vc is a Rust-based Validator Client.

## Monorepo

This repository holds the validator client and the beacon node.
The decision record is `docs/decisions/eth-swarm-monorepo.md`.

- Shared crates live in `crates/common/`.
- Beacon-node crates live in `crates/bn/`.
- Validator-client crates live in `crates/vc/`.
- Tool crates live in `crates/tools/`.
- `bin/` stays.
- The layer rule applies to normal dependencies and to dev-dependencies.
- A crate in `crates/common/` depends only on crates in `crates/common/`.
- A crate in `crates/bn/` does not depend on a crate in `crates/vc/`.
- A crate in `crates/vc/` does not depend on a crate in `crates/bn/`.
- A crate in `crates/tools/` or in `bin/` may depend on any group.
- AGENTS.md states the migration exception for the line cap. Stop at 1,800 adapted lines. The Red check applies to new tests only.
- The phase plan and the per-crate recipe are in `plan/eth-swarm-migration/README.md`.

The commands and the rules in the eth-swarm `CLAUDE.md` move into a beacon-node section of this file and of AGENTS.md.
Move one part with each crate that needs that part.

## Beacon node

`proto/README.md` is normative for the ethswarm service contracts. Read it before a change to a `.proto` file.

```bash
(cd proto && buf lint && buf build)
scripts/buf-breaking.sh refs/remotes/origin/develop
bash scripts/check-proto-baseline.sh
```

`scripts/buf-breaking.sh` compares `proto/` with a fully qualified ref. The default ref is `refs/heads/develop`, otherwise `refs/remotes/origin/develop`. `--baseline` compares with `proto/.baseline/v1.binpb`. When that commit has no `proto/buf.yaml`, the script compares with `proto/.baseline/v1.binpb`.

Each proto package belongs to the service that serves it.

- cl-chain is the single writer for state transition, fork choice, DA status, and ePBS. It serves gossip validation, req/resp, import, query, and sequenced events. It feeds only its finalized builder registry over `BuilderKeyFeed` (`crates/bn/cl-chain/src/verify/pubkey_feed.rs`, frames of 4,096, overwrites allowed). A builder above finality is inline on import and never inline on gossip.
- cl-store opens MDBX read-only and has no write RPC. It follows the head and finalized events from chain, so a head read can be one write behind. Every response carries a `ReadMeta` stamp `(as_of_seq, as_of_root, as_of_slot)`.
- cl-engine is the only holder of the JWT secret, and only cl-chain calls it. Chain owns optimistic status and fcU ordering.
- cl-verify is called only by cl-chain. It runs BLS and KZG checks. It is stateless apart from the append-only pubkey cache.

Wire rules apply to every package. The full list is in `proto/README.md`.

- An `*_UNSPECIFIED` value of 0 on any enum is `ERROR_CODE_CONTRACT_VIOLATION`. An unknown non-zero value is IGNORE and is never decoded.
- Timeout, overload, or an unavailable core means IGNORE, never ACCEPT. REJECT is reserved for a proven spec violation.
- Decode SSZ by the fork of the object slot, never the current fork. A fork-digest mismatch means drop the message without decoding. From Fulu the digest also changes at BPO epochs.
- Every streamed message is `oneof frame { Hello hello = 1; <Msg>Body body = 2; }`. Each direction sends exactly one hello, and that hello is first. `Envelope.seq` increases strictly from 1. A unary call carries no Hello.
- Every `bytes` field documents its maximum size in a comment. Use `TODO(vera)` when the spec has no limit yet.
- Changes are additive only. Put a removed field in `reserved`, with its number and its name. Do not reuse a field number. A breaking change is a new `v2` package served next to `v1`.
- A re-baseline (`buf build -o .baseline/v1.binpb` from `proto/`) is allowed only before v1. Keep that re-baseline in its own commit. The commit touches only the baseline file and one line in the README re-baseline log.

### Spec-vector runner (`crates/tools/spec-tests`)

Fetch the pinned archives, then run the `vectors` target (`harness = false`):

```bash
PRESETS="general minimal" testing/fetch-vectors.sh
INCLUDE_OPTIONAL=1 testing/fetch-vectors.sh
SPEC_SETS="ssz-specs general minimal" cargo test -p spec-tests --locked --test vectors
cargo test -p spec-tests --release --locked --test vectors
cargo test -p spec-tests --locked --test vectors -- gloas_ssz_static_minimal::BeaconState
cargo test -p spec-tests --locked --test vectors -- ssz_generic::test_basic_types
```

`testing/fetch-vectors.sh` checks each selected tag against its pinned commit, checks sha256, and extracts under `target/spec-vectors`. That tree is also the `crates/vc/rvc-spec-vectors` cache. `testing/generated.lock` names the same consensus-specs tag as `testing/vectors.manifest.toml`. `PRESETS` keeps consensus-specs assets whose file stem is `general`, `minimal`, `mainnet`, or `comptests`. `INCLUDE_OPTIONAL=1` also fetches the optional assets: mainnet, cryptography-specs, bls12-381-tests, and comptests. `ssz-specs` is fetched on every run.

`SPEC_SETS` is a space-separated or comma-separated list of `ssz-specs`, `general`, `minimal`, `mainnet`, `cryptography-specs`, `bls12-381-tests`, and `comptests`. Each named set is required. With `SPEC_SETS` unset, `ssz-specs` and `minimal` are required and the other sets run when their trees are present. `SPEC_VECTORS_DIR` replaces `target/spec-vectors`.

A missing vector directory skips `crates/tools/spec-tests/tests/vectors.rs`, including `nextest --list`. `RVC_SPEC_VECTORS_REQUIRED=1` makes that missing directory a setup failure. The `spec-vectors` CI job sets the variable. A directory that exists and holds no files still fails each required set.

Trial names are `ssz_generic::<handler>::<case>`, `<fork>_<runner>_<preset>::<handler>::<case>`, `cryptography_specs_<runner>::<handler>::<case>`, `bls12_381::<handler>::<case>`, and `comptests_<fork>_<runner>_<preset>::<handler>::<case>`. A name filter, `--skip`, `--ignored`, `--list`, or `--bench` turns the coverage guard off. The full CI set runs `cargo test -p spec-tests --locked --test vectors` with `SPEC_SETS="ssz-specs general minimal"` and no name filter, then `cargo nextest run -p rvc-spec-vectors --locked`. The nightly workflow (`spec-vectors-nightly.yml`) fetches every manifest source (`INCLUDE_OPTIONAL=1`), runs all seven sets in `--release` for spec-tests, regenerates the pyspec artifacts, and runs the nightly dependency `policy` job (`cargo audit`, `cargo deny`, `check-ssz-revs.sh`, `check-libp2p-revs.sh`). The workspace test run has `testkit`'s `mock_el` tests; `.github/workflows/replay-nightly.yml` runs `testkit`'s `replay` binary against `testing/replay.manifest.toml`. nextest supplies a filter for each trial, so the spec-tests step uses `cargo test`.

`crates/tools/spec-tests/src/suite.rs` walks each extracted set. `crates/tools/spec-tests/src/plan.rs` applies `testing/skip.toml`. `crates/tools/spec-tests/tests/vectors.rs` runs one libtest trial per case, then the coverage guard. `crates/tools/spec-tests/src/ssz_generic.rs` reads the ssz-specs JSON fixtures. `crates/tools/spec-tests/src/ssz_static.rs` decodes, re-encodes to the same bytes, and compares `hash_tree_root`. `crates/tools/spec-tests/src/kzg.rs` runs the cell handlers through `crates/bn/crypto-kzg` (`TrustedSetup::load_pinned`). `crates/tools/spec-tests/src/bls.rs` runs every handler except the skipped `hash_to_G2`, through `crates/common/crypto-bls`. `sign`, `aggregate`, and `aggregate_verify` use the `test-vectors` feature. A required set with no files, or without a runnable subtree, fails setup. Setup errors exit non-zero under a name filter. An unknown handler directory under `bls/` or `kzg/` fails the run. A skip entry leaves that failure in place.

`crates/tools/spec-tests/src/coverage.rs` records each vector file a runner opens through `Reads`. After an unfiltered run, a file under a scanned root that no runner read fails the run and is listed. A skipped case is exempt. A skip entry with a `file` field excuses that file, and the case still runs.

The run fails when a case is neither runnable nor skipped, when a skip entry is past its `expires` date (current entries expire on 2027-07-01), or when a skip entry matches no case in a set that was scanned. Every entry needs `reason`, `owner`, `issue`, and `expires`. `source` and `preset` must be known values. A matching skip entry takes the case ahead of a handler. Delete that entry when you add the type, or the type stays skipped.

To make an `ssz_static` handler runnable:

1. Add the container in `crates/common/consensus-types/src/fulu/mod.rs` or `crates/common/consensus-types/src/gloas/mod.rs`. A container both forks share goes in `crates/common/consensus-types/src/common/mod.rs`. A new preset-dependent length goes on `EthSpec` in `crates/common/consensus-types/src/preset.rs`, for `Minimal` and for `Mainnet`.
2. Add the type name to the `fork_table!` and `with_common!` lists in `crates/tools/spec-tests/src/ssz_static.rs`.

ssz-specs types go in the `(handler, type_name)` table in `crates/tools/spec-tests/src/ssz_generic.rs`. The key is the pair, because filler modules reuse a type name with a different definition. The `ssz_static` types are the containers in `crates/common/consensus-types`. The ssz-specs sample types stay in `crates/tools/spec-tests/src/ssz_generic.rs`.

### CI checks (`crates/tools/ci-checks`)

```bash
bash scripts/check-workflows.sh
bash scripts/tests/check-locked.test.sh && bash scripts/check-locked.sh
bash scripts/tests/check-release-inputs.test.sh && bash scripts/check-release-inputs.sh
cargo test -p ci-checks
```

`scripts/check-workflows.sh` parses `.github/workflows`. `scripts/check-locked.sh` requires `--locked` on cargo commands that resolve the lockfile. `scripts/check-release-inputs.sh` checks the release pin: `rust-toolchain.toml`, `--locked` on the image build, digest-pinned `FROM` lines, `SOURCE_DATE_EPOCH`, path remaps, and `codegen-units = 1`. `release.yml` runs it and rejects a runner path in the `repro-stamp` release binary. `cargo audit`, `cargo machete`, and `cargo tree` are classified there. `cargo llvm-cov report` reads no lockfile. `deny.toml` fails on a second version of a crate, dev-dependencies included. Unify the split, or add the exact older version to `[bans] skip` with a reason, and never a `libp2p*` crate. `scripts/check-deny-negative.sh` proves that the rule fails. Reviewed job permissions and `secrets.NAME` entries live in `crates/tools/ci-checks`, and `scripts/tests/test_workflow_hardening.py` reads that list. The fuzz key tests are `crates/tools/ci-checks/tests/fuzz_keys.rs`. The Kurtosis pin tests run against `testing/kurtosis/gloas-genesis.yaml`.

### Decoder fuzz (`fuzz/`)

`fuzz/` is a standalone workspace. The root workspace does not list it. `fuzz/rust-toolchain.toml` pins `nightly-2026-10-17` (rustc `5d8fec0669a64607db9ccbf663e7c23125bf4748`). cargo-fuzz is 0.13.2. `fuzz/regen-lock.sh` rebuilds `fuzz/Cargo.lock` from the root `Cargo.lock`. `scripts/check-fuzz-lock.sh` fails when the two disagree. The `fuzz-build` job builds the targets in two shards. Shard 1 runs the seed-corpus tests. Shard 2 runs the gate scripts. `ci.yml` sets `CARGO_PROFILE_DEV_DEBUG` on every job. `scripts/fuzz-ci-build.sh` drops that variable and then runs `fuzz/build-m2a.sh`. A local `fuzz/build-m2a.sh` still rejects the variable. `.github/workflows/fuzz-nightly.yml` runs gate 1, gate 2a, gate 2b, the prefilter gate, the requests gate, the store gate, the contracts gate, and the services gate. Each run builds the targets of its gate only. The root `.cargo/config.toml` is the reviewed developer config and is in the decoder key (`fuzz/m2a-common.sh`). cargo-fuzz 0.13.2 builds its own `RUSTFLAGS` and does not apply that file. `crates/tools/ci-checks/tests/fuzz_keys.rs` checks the key. The job installs protoc with `./.github/actions/install-protoc`.

```bash
bash fuzz/regen-lock.sh
bash scripts/check-fuzz-lock.sh
bash fuzz/build-m2a.sh
```

### Ops and the Kurtosis devnet

```bash
bash ops/ref-node/tests/ref-node.test.sh
bash ops/collector/tests/collector-unit.test.sh
bash ops/tests/early-exit-guard.test.sh
bash testing/kurtosis/tests/check-devnet.test.sh
bash testing/kurtosis/tests/run-pair.test.sh
bash testing/kurtosis/tests/exit8.test.sh
bash scripts/check-kurtosis-pins.sh
ETHSWARM_REQUIRE_SYSTEMD_ANALYZE=1 bash crates/bn/cl-node/tests/units-verify.test.sh
```

The scripts job runs the first six. The `kurtosis-units` job runs the pin check and the units-verify script. `docs/devnet-testbed.md` is the validator-client Electra testbed (`scripts/devnet/`). `ops/` and `testing/kurtosis/` stay separate from it.

### IPC benchmark (`bench/verify-ipc`)

`bench/verify-ipc` is a standalone workspace. Its `Cargo.toml` has an empty `[workspace]` table. The root workspace does not list this bench, and pull-request CI does not run it. `tonic-prost-build` needs `protoc`. The bench measures BLS batch verification over a Unix socket. It compares gRPC with raw frames. `cargo run --release --locked --manifest-path bench/verify-ipc/Cargo.toml` runs the bench and starts its own `server` child. The proto package `ethswarm.benchverify.v1` is local to the bench. The service contract stays in `proto/ethswarm/verify/v1`.

```bash
cargo build --locked --manifest-path bench/verify-ipc/Cargo.toml
cargo test --locked --manifest-path bench/verify-ipc/Cargo.toml
```

## Commands

```bash
# Build
cargo build
cargo build --release

# Check and lint
cargo check
cargo fmt
make clippy        # The CI clippy commands: AGENTS.md "Before opening the PR"

# Test (the pre-PR gate in AGENTS.md is nextest: one process per test)
cargo nextest run --workspace --all-features
cargo nextest run -p <crate> test_name     # Run single test
cargo nextest run --no-capture             # Run with output
# Plain `cargo test` is best-effort: one process per test binary, so
# process-global metrics can race.
```

## Git Workflow

- `main` branch: primary branch
- `develop` branch: development branch
- Agent workflow rules (branching, one commit per issue, PR into develop, no self-review): see AGENTS.md

## Code Conventions

### Naming
- `snake_case` for functions, methods, variables, modules, and crates
- `PascalCase` for types, traits, and enum variants
- `SCREAMING_SNAKE_CASE` for constants and statics
- Prefix unused variables with `_`

### Error Handling
- Use `Result<T, E>` for recoverable errors
- Use `?` operator for error propagation
- Define custom error types with `thiserror` for libraries or `anyhow` for applications
- Avoid `.unwrap()` in production code; prefer `.expect("reason")` when panicking is intentional

### Style
- Run `cargo fmt` before committing
- Run `make clippy` (the CI clippy commands that AGENTS.md lists) and address warnings
- Prefer `impl Trait` over `dyn Trait` when possible
- Use `Self` to refer to the implementing type in impl blocks
- Prefer iterators and combinators over manual loops when clearer

### Documentation
- Use `///` for public API documentation
- Use `//!` for module-level documentation
- Minimize comments if there is no epecific reasons. Code is the document itself
- Include examples in doc comments for public functions

## Testing

### Organization
- Place unit tests in a `#[cfg(test)]` module at the bottom of each file
- Place integration tests in `tests/` directory
- Use descriptive test names: `test_function_does_expected_behavior`

### KAT-first policy (signing / container roots)

Every test that covers a **signing root** or **container `hash_tree_root`** must assert against a
**known-answer vector** sourced from a reference client, `remerkleable`, or the official
consensus-spec tests (`EXTERNAL_*` / `KAT_*` / `SPEC_*` constants). Self-consistency-only
assertions (`compute_x(a) == a.tree_hash_root()`) are never the sole coverage for a spec-defined
value — that pattern shipped green tests for wrong tree-hash / field-order bugs (F122).

CI enforces a name-pattern scan (`.*(tree_hash|signing_root|_root)$`) in
`crates/tools/architecture-tests/tests/kat_policy.rs`. New matches need a KAT constant in the body, a
documented `// kat_exempt: <reason>` marker, or (exceptional) a **removal** from the shrinking-only
`EXEMPTIONS` list — never a silent addition.

**Review checklist:** for any PR that adds or renames a `*_root` / `*tree_hash*` / `*signing_root*`
test, confirm it is KAT-anchored or explicitly `kat_exempt` with a reason.

### TDD Cycle (Kent Beck)

Follow the RED → GREEN → REFACTOR cycle:

1. **RED**: Write a failing test first
   - Define the expected behavior before writing implementation
   - Run the test and confirm it fails for the right reason

2. **GREEN**: Write the minimum code to make the test pass
   - Focus only on making the test pass
   - Don't worry about elegance or optimization yet

3. **REFACTOR**: Improve the code while keeping tests green
   - Remove duplication
   - Improve naming and structure
   - Ensure all tests still pass after changes

Repeat this cycle for each new piece of functionality.

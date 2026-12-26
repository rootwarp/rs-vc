# AGENTS.md

Guidance for coding agents (Cursor, Claude Code, Codex) working in rvc. `CLAUDE.md` holds project commands and code conventions; this file adds the workflow. Both apply.

## Workflow (hard rules)
- One issue = one branch, created from **current `develop`** (never `main`, never another feature branch).
- Scope = that issue only. Adjacent problems go in a new issue, not this branch.
- Exactly **one commit ahead of `develop`** when the PR opens. Squash first. Review fixes amend that commit and force-push the same branch; never open a superseding branch/PR.
- Commit author: `Joonkyo Kim <rootwarp@gmail.com>`.
- PR base = `develop`, linked to the issue. Body states acceptance criteria and how tests cover them, plus the pre-PR self-check below.
- Merge into `develop` is fast-forward/rebase only, done by the lead. Agents do not merge.
- **No self-review.** Do not run a code-review or review pass on your own PR. Reviews are done only by Harper (Codex code reviewer) and the Rust Security Auditor.

## Before opening the PR
- `cargo fmt --all -- --check`
- The four clippy commands of the CI `check` job, as `ci.yml` gives them. Without `--workspace`, clippy checks only the `default-members`, with a different feature set. `make clippy` runs the same commands. `scripts/tests/test_agents_clippy_parity.py` keeps this list and the `Makefile` the same as `ci.yml`. The other developer docs point to this list.
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`
  - `cargo clippy --locked -p rvc-signer-bin --all-targets --features dvt -- -D warnings`
  - `cargo clippy --locked --workspace --lib --bins -- -D warnings` builds no dev-dependencies, so `test-utils` and `test-fixtures` stay off. It finds a helper that only test-gated code calls, and a binary that calls a `test-utils` item.
- `cargo nextest run --workspace --all-features` (or `-p` for touched crates plus dependents)
- Use gitleaks 8.21.2, the release that `scripts/install_gitleaks.sh` installs in CI. The strict configs hold its rules, but the local binary runs them. Release 8.24.0 and later report a `generic-api-key` secret without a digit, so they show findings that CI does not. `gitleaks_strict_config.py` writes a warning when `$GITLEAKS_BIN` (default `gitleaks`) is a different release. Give the 8.21.2 binary to the range scan with `GITLEAKS_BIN`.
- `python3 scripts/gitleaks_strict_config.py --out-dir target/gitleaks` writes the strict configs that CI scans with. `useDefault` alone merges default allowlist entries that hide real secrets, so do not scan with `.gitleaks.toml` directly.
- `gitleaks detect --no-git --source . --config target/gitleaks/gitleaks.toml --ignore-gitleaks-allow --redact --no-banner --exit-code 1`
- History scan: `./scripts/gitleaks_range_scan.sh "$PWD/target/gitleaks/gitleaks.toml" --history`. Run it in a full clone, not a shallow or `blob:none` clone. CI runs it weekly in `secret-history-scan.yml`.
- Canary scripts: set `RVC_GITLEAKS_CONFIG="$PWD/target/gitleaks/gitleaks.toml"`. They refuse a config that is not strict.
- `git diff --shortstat develop...HEAD` = N gross lines; cap 2,000 including tests and generated content; stop at 1,800 and report.
- Migration exception. A commit with a `Migrated-From:` trailer counts only the adapted lines. `scripts/esm/check-provenance.sh` (ESM-0.3, #1353) reports that count. Stop at 1,800 adapted lines. The Red check applies to new tests only. A copied test does not need a Red check.
- Self-check (paste into PR body):
  - [ ] Red check: each new acceptance test shown failing on base or with the fix removed.
  - [ ] Measurement claims ("no regression") come from a scenario where unfixed code scores worse.
  - [ ] Repo-wide grep for every changed symbol/pattern the issue targets.
  - [ ] Signing-root / `hash_tree_root` tests are KAT-anchored or `kat_exempt` with a reason.

## Tests
`cargo nextest run --workspace --all-features` is the gate, and the pre-PR line above names it. Plain `cargo test` is best-effort: it shares one process per test binary, so process-global metrics can race. Timing tests use paused tokio time. Do not synchronize a test on a wall-clock sleep.

A stress or flake run that a pull request reports is at 2× CPU load: at least two CPU hogs for each core (for example `stress-ng --cpu $((2 * $(nproc)))`), and a full `cargo nextest run --workspace --all-features` in a loop at the same time. One hog for each core is 1× load, which is not a stress run. The pull request gives `nproc`, the hog count, the concurrent nextest and the number of rounds.

## Coding
Follow `.cursor/rules/rust-code.mdc` (TDD, idiomatic Rust, conventions) and `CLAUDE.md`.

## Monorepo

The validator client and the beacon node share this repository.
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
- The line-cap bullet states the migration exception. Stop at 1,800 adapted lines. The Red check applies to new tests only.
- The phase plan and the per-crate recipe are in `plan/eth-swarm-migration/README.md`.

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

`testing/fetch-vectors.sh` extracts pinned archives into `target/spec-vectors`. That tree is the cache for `crates/tools/spec-tests` and for `crates/vc/rvc-spec-vectors`. `testing/generated.lock` names the same consensus-specs tag as `testing/vectors.manifest.toml`. `PRESETS` limits consensus-specs stems to `general`, `minimal`, `mainnet`, and `comptests`. `INCLUDE_OPTIONAL=1` also fetches the optional assets. `SPEC_SETS` (`ssz-specs`, `general`, `minimal`, `mainnet`, `cryptography-specs`, `bls12-381-tests`, `comptests`) selects the sets and makes each named set required. With `SPEC_SETS` unset, `ssz-specs` and `minimal` are required. `SPEC_VECTORS_DIR` replaces the fetch root. A missing root skips `crates/tools/spec-tests/tests/vectors.rs`, including `nextest --list`, unless `RVC_SPEC_VECTORS_REQUIRED=1`. The `spec-vectors` job of the full CI set sets that variable, fetches once, and runs `cargo test -p spec-tests --locked --test vectors` with `SPEC_SETS="ssz-specs general minimal"` and no name filter, then `cargo nextest run -p rvc-spec-vectors --locked`. The nightly workflow (`spec-vectors-nightly.yml`) fetches every manifest source (`INCLUDE_OPTIONAL=1`), runs all seven sets in `--release` for spec-tests, regenerates the pyspec artifacts, and runs the nightly dependency `policy` job (`cargo audit`, `cargo deny`, `check-ssz-revs.sh`, `check-libp2p-revs.sh`). The workspace test run has `testkit`'s `mock_el` tests; `.github/workflows/replay-nightly.yml` runs `testkit`'s `replay` binary against `testing/replay.manifest.toml`. A name filter, `--skip`, `--ignored`, `--list`, or `--bench` turns the coverage guard off. Trial names are `ssz_generic::<handler>::<case>`, `<fork>_<runner>_<preset>::<handler>::<case>`, `cryptography_specs_<runner>::<handler>::<case>`, `bls12_381::<handler>::<case>`, and `comptests_<fork>_<runner>_<preset>::…`.

`crates/tools/spec-tests/src/suite.rs` walks each set, `crates/tools/spec-tests/src/plan.rs` applies `testing/skip.toml`, and `crates/tools/spec-tests/src/coverage.rs` fails an unfiltered run when a scanned file was never read. The run also fails on a case that is neither runnable nor skipped, on a skip entry past its `expires` date (current entries expire on 2027-07-01), and on a skip entry that matches nothing in a scanned set. Each entry needs `reason`, `owner`, `issue`, and `expires`. An unknown handler directory under `bls/` or `kzg/` fails setup, and a skip entry leaves that failure in place. A matching skip entry takes a known case ahead of its handler.

An `ssz_static` handler runs after its container is added in `crates/common/consensus-types/src/fulu/mod.rs`, `crates/common/consensus-types/src/gloas/mod.rs`, or `crates/common/consensus-types/src/common/mod.rs` (a new length goes on `EthSpec` in `crates/common/consensus-types/src/preset.rs`, for `Minimal` and for `Mainnet`) and its name is on the `fork_table!` and `with_common!` lists in `crates/tools/spec-tests/src/ssz_static.rs`. Delete the matching skip entry in the same change. ssz-specs types go in the `(handler, type_name)` table in `crates/tools/spec-tests/src/ssz_generic.rs`.

### CI checks (`crates/tools/ci-checks`)

`scripts/check-workflows.sh` parses `.github/workflows`. `scripts/check-locked.sh` requires `--locked` on cargo commands that resolve the lockfile. `scripts/check-release-inputs.sh` checks the release pin: `rust-toolchain.toml`, `--locked` on the image build, digest-pinned `FROM` lines, `SOURCE_DATE_EPOCH`, path remaps, and `codegen-units = 1`. `release.yml` runs it and rejects a runner path in the `repro-stamp` release binary. `cargo audit`, `cargo machete`, and `cargo tree` are classified there. `cargo llvm-cov report` reads no lockfile. `deny.toml` fails on a second version of a crate, dev-dependencies included. Unify the split, or add the exact older version to `[bans] skip` with a reason, and never a `libp2p*` crate. `scripts/check-deny-negative.sh` proves that the rule fails. Reviewed job permissions and `secrets.NAME` entries live in `crates/tools/ci-checks`, and `scripts/tests/test_workflow_hardening.py` reads that list. The fuzz key tests are `crates/tools/ci-checks/tests/fuzz_keys.rs`. The Kurtosis pin tests run against `testing/kurtosis/gloas-genesis.yaml`. Run `bash scripts/check-workflows.sh`, `bash scripts/tests/check-locked.test.sh && bash scripts/check-locked.sh`, and `cargo test -p ci-checks`.

`ci.yml` has two levels. `scripts/ci-area.sh` selects the level.

- Fast set: each push to a pull request. It runs `cargo fmt`, `scripts/ci-source-checks.sh`, clippy with all features, rustdoc with both feature sets, the Proto job, the secret scan, and the tests of the changed crates and of each crate that depends on them (`scripts/ci-fast-tests.sh`). It runs the Scripts job only when the change touches `scripts/`, `ops/`, `.github/` or `testing/kurtosis/`. A change to `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.github/` or `scripts/ci-area.sh` tests the whole workspace, and so does a path that no crate owns.
- Full set: a pull request with the label `full-ci`, and a push to `develop` or `main`. Add the label before the merge. Each later push to that pull request runs the full set too.

The job `Full CI` is the result of the full set. It fails when a job failed or was skipped. A fast run skips it and has the result `Fast CI`. A merge needs a `Full CI` check with the conclusion `success` on the head commit. A missing check or the conclusion `skipped` is not sufficient. When you add a job to `ci.yml`, add it to the `needs` of `full-result` and of `fast-result`. A pull-request run starts with `scripts/ci_noop_guard.py`. When the tree of the pull-request head equals the tree of the last successful Full CI run of that pull request, the pipeline skips and `Full CI` reports success. A lookup error runs the pipeline. A push run does not skip.

Runners are the limit. A new push to a pull request cancels its old `ci.yml` run. A run of a pull request saves no Rust cache, because all caches share 10 GB. A push to `develop` saves them, and a nightly job on `main` saves its own. `coverage.yml` runs on a push to `develop`. It is the only run of the workspace tests with default features, and a failed test makes that run red. The `test-all-features` job tests the workspace with all features in three groups that build at the same time (`scripts/ci-test-group.sh`). The groups `bn-1` and `bn-2` split the crates of `crates/bn/` and each crate that depends on one. The group `vc` has the other crates, with the architecture tests. `vc-bn-e2e` is in no group, because the `vc-bn-e2e` job runs its tests. `scripts/ci_test_group.py` reads the groups from `cargo metadata`, so a new crate needs no change. The fork-transition check is in `vc`, and each beacon-node shard checks the ipc contract suites of its crates. The signer DVT run is in the `vc-bn-e2e` job. `scripts/run-parallel.sh` runs shell test suites at the same time. Give it only suites that share no file and no port. `scripts/tests/test_ci_cost.py` checks these rules.

nextest runs one process for each test. A fixture that takes seconds is built again in each process, so build it only when a test needs it. `[profile.dev.package]` in the root `Cargo.toml` gives an `opt-level` to the crates whose code takes most of the CPU time of the tests.

### Decoder fuzz (`fuzz/`)

`fuzz/` is a standalone workspace. The root workspace does not list it. `fuzz/rust-toolchain.toml` pins `nightly-2026-10-17` (rustc `5d8fec0669a64607db9ccbf663e7c23125bf4748`). cargo-fuzz is 0.13.2. `fuzz/regen-lock.sh` rebuilds `fuzz/Cargo.lock` from the root `Cargo.lock`. `scripts/check-fuzz-lock.sh` fails when the two disagree. The `fuzz-build` job builds the targets in two shards. Shard 1 runs the seed-corpus tests. Shard 2 runs the gate scripts. `ci.yml` sets `CARGO_PROFILE_DEV_DEBUG` on every job. `scripts/fuzz-ci-build.sh` drops that variable and then runs `fuzz/build-m2a.sh`. A local `fuzz/build-m2a.sh` still rejects the variable. `.github/workflows/fuzz-nightly.yml` runs gate 1, gate 2a, gate 2b, the prefilter gate, the requests gate, the store gate, the contracts gate, and the services gate. Each run builds the targets of its gate only. The root `.cargo/config.toml` is the reviewed developer config and is in the decoder key (`fuzz/m2a-common.sh`). cargo-fuzz 0.13.2 builds its own `RUSTFLAGS` and does not apply that file. `crates/tools/ci-checks/tests/fuzz_keys.rs` checks the key. The job installs protoc with `./.github/actions/install-protoc`.

```bash
bash fuzz/regen-lock.sh
bash scripts/check-fuzz-lock.sh
bash fuzz/build-m2a.sh
```

### Ops and the Kurtosis devnet

`ops/` holds the collector and reference-node units. `testing/kurtosis/` holds the pinned Gloas devnet. `scripts/check-kurtosis-pins.sh` checks that every image in `testing/kurtosis/*.yaml` is `repo:tag@sha256:<64 hex>`. The scripts job runs the seven offline suites: `ops/ref-node/tests/ref-node.test.sh`, `ops/collector/tests/collector-unit.test.sh`, `ops/tests/early-exit-guard.test.sh`, `testing/kurtosis/tests/check-devnet.test.sh`, `testing/kurtosis/tests/run-pair.test.sh`, `testing/kurtosis/tests/exit8.test.sh`, and `testing/kurtosis/tests/fulu-to-gloas.test.sh`. The `kurtosis-units` job runs `scripts/check-kurtosis-pins.sh` and `crates/bn/cl-node/tests/units-verify.test.sh` with `ETHSWARM_REQUIRE_SYSTEMD_ANALYZE=1`. On a host without `systemd-analyze`, that script skips unless the variable is `1`. `docs/devnet-testbed.md` is the validator-client Electra testbed (`scripts/devnet/`). The two harnesses stay separate.

### IPC benchmark (`bench/verify-ipc`)

`bench/verify-ipc` is a standalone workspace. Its `Cargo.toml` has an empty `[workspace]` table. The root workspace does not list this bench, and pull-request CI does not run it. `tonic-prost-build` needs `protoc`. The bench measures BLS batch verification over a Unix socket. It compares gRPC with raw frames. `cargo run --release --locked --manifest-path bench/verify-ipc/Cargo.toml` runs the bench and starts its own `server` child. The proto package `ethswarm.benchverify.v1` is local to the bench. The service contract stays in `proto/ethswarm/verify/v1`.

```bash
cargo build --locked --manifest-path bench/verify-ipc/Cargo.toml
cargo test --locked --manifest-path bench/verify-ipc/Cargo.toml
```

## Spawn census
`plan/tracing-2026-08-06/spawn-census.md` is checked by `census_anchors_match_sources`. Classify new spawn sites; anchors follow the code. A new executor or bn-manager spawn needs a content row (file, enclosing item, and task or call). A line number is not a key.

## Runtime images
The `rvc`, `rvc-signer`, `rvc-keygen` and `ethswarm-bn` stages of `Dockerfile` start from one pinned `alpine:<version>@sha256:<digest>` image. The `chef` stage starts from a pinned `lukemathwalker/cargo-chef:<tag>@sha256:<digest>` image. Use the digest of the multi-platform image index, not the digest of one platform manifest. Change the four runtime `FROM` lines together. If you change a pinned image, update `RUNTIME_BASE` or `BUILDER_BASE` in the test, and give registry evidence for `linux/amd64` and `linux/arm64` in the pull request. For the builder, also record the Rust and cargo-chef versions.
A runtime stage installs only `ca-certificates`. On arm64, it also installs `libgcc`.
The `ethswarm-bn` image contains the eight beacon-node services and `cl-node`. Its entrypoint is `cl-node launch --foreground`, and it runs as `ethswarm` (uid and gid 10002). The rvc images run as `rvc` (10001). The `cook` and `builder` stages build that package set with one `-p` list, and the two lists must be the same.
The `cook` stage installs `protoc` and `clang-dev` (bindgen of `mdbx-sys`). `scripts/docker-rustc-wrapper.sh` is the `RUSTC_WRAPPER` of the two stages. It links the build scripts dynamically, because bindgen loads libclang with dlopen and a static musl binary has no dlopen. It does not change a compile with `--target`.
The `chef` stage maps `TARGETARCH` (`amd64` or `arm64`) to `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` in `/rust-target`. Each `cargo chef cook` and `cargo build` sets `--target "$rust_target"`. The amd64 binaries are static PIE. rustc has no static PIE for `aarch64-unknown-linux-musl`, thus the arm64 binaries link musl and `libgcc_s` dynamically. They are PIE too.
`.cargo/config.toml` sets `target-cpu=native` for developer builds. One `ENV` in the `chef` stage sets `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` for the two musl targets (`target-cpu=x86-64` and `target-cpu=generic`). Those flags also remap `/app`, `/usr/local/cargo` and `/usr/local/rustup`, and pass `--build-id=none`. The stage sets `SOURCE_DATE_EPOCH` and `CARGO_INCREMENTAL=0`. `cargo chef cook` and `cargo build` pass `--locked`. `.dockerignore` excludes `rust-toolchain.toml`, so rustup does not replace that image's compiler. The image's Rust release is the channel of `rust-toolchain.toml`. Cargo then ignores `build.rustflags`. Do not set `RUSTFLAGS` or `target-cpu=native` in `Dockerfile`: an image binary must run on each CPU of its platform.
The binaries use the musl allocator. Do not add jemalloc or mimalloc without the approval of the lead.
`scripts/tests/test_dockerfile_runtime_base.py` checks these rules. `crates/tools/architecture-tests/tests/docker_healthcheck_routes.rs` checks that each `HEALTHCHECK` uses a route that its service serves.

## CI action pins
Each `uses:` in `.github/workflows` is a full commit SHA with a `# vX.Y.Z` comment on the same line. First-party `actions/*` and `github/*` actions are not exempt. No action keeps a tag. `test_every_action_is_sha_pinned` (`scripts/tests/test_workflow_hardening.py`) fails on a tag ref such as `@v4`.
Tagging and releases are lead-only. Do not retag or re-run a release whose workflow still names a missing action ref. Publish images from a tag that contains the corrected workflow.
Resolve a pin with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`. If `object.type` is `tag`, dereference `git/tags/<object.sha>` and pin the commit, not the tag object. Confirm the ref exists before pushing. Confirm the commit is on the upstream default branch: `gh api repos/<owner>/<repo>/compare/<default>...<sha>` must report `status` `behind` or `identical`. Reject an annotated tag whose `tagger.date` is within 7 days, and treat a lightweight tag whose commit is only a few days old as not yet reviewed.
`dtolnay/rust-toolchain` SHAs must be in `master` history (tag `v1` today); set `with: toolchain: stable`. The root `rust-toolchain.toml` overrides that for every `cargo` and `rustc` in this checkout, including CI jobs and `bench/verify-ipc`. The override is deliberate: those commands use the pinned release. `fuzz/rust-toolchain.toml` wins inside `fuzz/`. The coverage job (`coverage.yml`) adds `llvm-tools-preview` to the pin. It does not set `RUSTUP_TOOLCHAIN`. That name would ignore `rust-toolchain.toml`. `release.yml` compares `rustup run <channel>` with the file. A bare `rustc` cannot fail. The name `stable` is not the pin when a later stable release exists. `taiki-e/install-action` is the `v2` release commit; set `with: tool:`.
`docker-scan.yml` runs only on a pull request into `main`, a push of a `v*` tag, and `workflow_dispatch`. It does not run on a pull request into `develop`, and it has no schedule.
`aquasecurity/trivy-action` is pinned in both `docker.yml` and `docker-scan.yml`. Keep those `uses:` lines identical. SARIF output ignores `severity` unless `limit-severities-for-sarif: true`, so each Trivy step sets that flag. The `docker-scan.yml` job (`pr-scan`) has two gates and a table report:
- Gate A sets `severity: CRITICAL`, `exit-code: '1'` and `ignore-unfixed: false`. Each CRITICAL finding fails the job. This includes a finding without a fix.
- Gate B sets `severity: HIGH`, `exit-code: '1'` and `ignore-unfixed: true`. A HIGH finding fails the job only when a fixed version exists.
- The table report sets `severity: HIGH,CRITICAL`, `exit-code: '0'` and `ignore-unfixed: false`. The job summary shows each HIGH and CRITICAL finding. This includes a HIGH finding without a fix.

The `docker.yml` scan job has one gate. It sets `severity: HIGH,CRITICAL` and `exit-code: '1'`, and it does not set `ignore-unfixed`. Each HIGH and CRITICAL finding fails that job. `TRIVY_STEP_PLAN` in `scripts/tests/test_workflow_hardening.py` gives the reviewed policy of each Trivy step. `.trivyignore.yaml` is the only ignore file. It allows only CVE-2023-45853 in the Debian `zlib1g` package (`purls: [pkg:deb/debian/zlib1g]`), with `expired_at: 2027-01-18`. Debian marks the bug `will_not_fix`: the bug is in minizip, which `zlib1g` does not contain. The same CVE in a different package remains visible. The Alpine runtime images contain no Debian package, thus this entry matches no finding in them. On the `expired_at` date, Trivy reports the CVE again, and the scan fails until a new review changes the date. Set `ignore-unfixed: true` only on Gate B.
The Trivy gate in `scripts/tests/test_workflow_hardening.py` is an allow-list: only the listed Trivy inputs, `image-ref: ${{ matrix.target }}:scan` or `input: image`, and the listed checkout, download, Docker setup and build actions may come before the last SARIF gate. A job with `input: image` must download that image before its first Trivy step, without `if` or `continue-on-error`. No `run:` step goes before that gate, and no `run:` step in a Trivy job touches the ignore file, a Trivy config, `GITHUB_ENV` or `GITHUB_PATH`, or runs `trivy`.
Dependabot waits 7 days after a release before it proposes an action update (`cooldown.default-days: 7`).

# Decision record: one monorepo for the validator client and the beacon node

- Status: accepted
- Date: 2026-12-08
- Issue: #1351
- Epic: #1342
- Source: `rootwarp/eth-swarm` commit `a0b8f25` (`a0b8f2571410cac670fd2057ac356a7f05b3a688`)

## Context

eth-swarm is the beacon-node client.
It moves into this repository.
The design notes of eth-swarm said that the validator client is a separate project.
Those notes are not in the eth-swarm repository.
This record states that fact here.
This decision supersedes the separate-project decision.
The decisions below were taken on 2026-12-08.

## Decision

### Scope

This repository is one monorepo for the validator client and the beacon node.
The earlier decision, that the validator client is a separate project, is superseded.

### Layout

Shared crates live in `crates/common/`.
Beacon-node crates live in `crates/bn/`.
Validator-client crates live in `crates/vc/`.
Tool crates live in `crates/tools/`.
Those four directories do not exist yet.
`bin/` stays at the repository root.
#1354 moves the current crates into `crates/vc/` and `crates/tools/`.
The first crate that needs `crates/common/` or `crates/bn/` creates that directory.

### Layer rule

The rule applies to normal dependencies and to dev-dependencies.

- A crate in `crates/common/` depends only on crates in `crates/common/`.
- A crate in `crates/bn/` does not depend on a crate in `crates/vc/`.
- A crate in `crates/vc/` does not depend on a crate in `crates/bn/`.
- A crate in `crates/tools/` or in `bin/` may depend on any group.

End-to-end tests that use both sides live under `crates/tools/` or `bin/`.

### Naming

Beacon-node crates keep their eth-swarm names.
They do not take an `rvc-` prefix.
The repository name stays `rvc`.

### Toolchain

The toolchain policy of this repository stays.
CI sets `toolchain: stable`.
The MSRV stays 1.92.
`rust-version` in the root `Cargo.toml` records 1.92.
`msrv` in `clippy.toml` records the same value.
`rust-toolchain.toml` pins rustc 1.100.1 (`20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`), the stable release on 2026-11-27.
Rustup applies that file to every `cargo` and `rustc` in this checkout, including every CI job and `bench/verify-ipc`.
That override is deliberate.
`fuzz/rust-toolchain.toml` wins inside `fuzz/`.
The coverage job adds `llvm-tools-preview` to the pin in `rust-toolchain.toml`. It does not set `RUSTUP_TOOLCHAIN`. That name would ignore the file.
`release.yml` compares `rustup run <channel>` with the file. A bare `rustc` cannot fail, because the file would hide a missing pin.
The name `stable` is not the pin when a later stable release exists. The cargo-chef image still bakes the pin.
The release image is the digest-pinned cargo-chef image `latest-rust-1.100.1-alpine3.24` (cargo-chef 0.1.78, Rust 1.100.1, index `sha256:a7945ca573f690174afe26b575b5838f2dca94e5a444c6da3e9d0a7a554fe8ee`, `linux/amd64` and `linux/arm64`).
`.dockerignore` excludes `rust-toolchain.toml`, so the build uses that image's compiler and does not download one.
The eth-swarm pin `1.99.0` is not carried over.
`fuzz/` keeps its own nightly pin.

### Unsafe

The workspace lint stays `unsafe_code = "deny"`.
Use `deny`, not `forbid`, so one file can override the lint.
Production `unsafe` in a beacon-node crate is allowed per file.
The file sets `#![allow(unsafe_code)]`.
Each `unsafe` block has a `// SAFETY:` comment.
The file is on the reviewed allow-list.
The test-only allow-list stays.
That list covers GlobalAlloc counters and `env::set_var` in tests.
The comment in the root `Cargo.toml` names both allow-lists.

### Documents

Documents for the beacon node live in this repository.
A README moves with the code that it describes.
Move the README of each crate.
Also move the READMEs for `proto/`, `testing/`, `testing/kurtosis/`, `ops/*`, and `bench/verify-ipc/RESULTS.md`.
Do not copy a one-line stub that only says "Moved to vault".
Those stubs are `DECISIONS.md`, `arch/`, `onboarding/`, and the root `cl-*.md` files.

### trybuild

Pin `trybuild` with the exact requirement `=1.0.122`.
When the stable rustc in CI changes a diagnostic, refresh the `.stderr` snapshots.
Do that refresh in its own pull request.
Set `TRYBUILD=overwrite` for that refresh.

### History

Copy a tree with this commit trailer:

```text
Migrated-From: rootwarp/eth-swarm@a0b8f25 <path>
```

`<path>` is the source path in eth-swarm.
eth-swarm then stays as a read-only archive.
Blame stays available in that archive.
The archive step is lead-only (#1406).
That step has no pull request in this repository.

### Metrics

The goal is one metrics library.
libp2p-gossipsub needs `prometheus-client`.
ESM-7.4 (#1405) makes that decision from evidence.
The lead accepted that choice in `docs/decisions/metrics-library.md`.
The accepted library is `prometheus-client`.
`prometheus` stays until the follow-up pull requests remove it.
Until #1405, both libraries stay.

### Commands from eth-swarm

The commands and the rules in the eth-swarm `CLAUDE.md` move into this repository.
Put those commands and rules in a beacon-node section of `CLAUDE.md` and of `AGENTS.md`.
Move one part with each crate that needs that part.
This record does not copy those commands.

### Plan

The phase plan and the per-crate recipe are in `plan/eth-swarm-migration/README.md`.

## Consequences

Later migration issues point at this record and at the recipe.
This issue does not move any code.

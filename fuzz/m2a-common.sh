# Shared by fuzz/build-m2a.sh, fuzz/run-m2a-gate.sh, fuzz/check-m2a-gate.sh and
# fuzz/coverage-m2a.sh (and so by fuzz/run-gate1.sh and fuzz/check-gate1.sh, which run the gate
# scripts with --gate gate1, fuzz/run-gate2a.sh and fuzz/check-gate2a.sh, with --gate gate2a,
# fuzz/run-gate2b.sh and fuzz/check-gate2b.sh, with --gate gate2b, and
# fuzz/run-prefilter-gate.sh and fuzz/check-prefilter-gate.sh, with --gate prefilter, and fuzz/run-requests-gate.sh and
# fuzz/check-requests-gate.sh, with --gate requests, and fuzz/run-store-gate.sh and
# fuzz/check-store-gate.sh, with --gate store, and fuzz/run-contracts-gate.sh and
# fuzz/check-contracts-gate.sh, with --gate contracts, and fuzz/run-services-gate.sh and
# fuzz/check-services-gate.sh, with --gate services).
# Source it; it sets `repo` and `fuzz_dir` from its own location, and
# selects the m2a gate (gate_select below). Every git call goes through m2a_git (a scrubbed
# environment and config).
# Works on bash 3.2.

fuzz_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$fuzz_dir/.." && pwd)

# The four response decoders the m2a-session binary runs on peer bytes.
M2A_TARGETS=(status_v2 metadata_v3 ping_goodbye blocks_by_range_resp)

# Gate 1: the probe's control decoders in both directions (Status, MetaData, Ping and Goodbye
# through the timed codec), one req/resp chunk of any protocol, the gossip transform with the
# Gloas block decode, the message-id, and the ENR fields.
GATE1_TARGETS=(rpc_chunk gossip_transform message_id enr_fields status_v2 metadata_v3 ping_goodbye)

# Gate 2a: the column decoders. The Gloas DataColumnSidecar as gossip (the snappy transform, then
# the bounded decode) and as a response chunk of both column protocols (the chunk decoder, the
# scanners and the timed codec), on the pinned Sepolia blob schedule's caps, then the gossip
# validation of each sidecar that decodes (gossip-validation, on stores made for it); and the two
# column requests (DataColumnSidecarsByRange v1, DataColumnSidecarsByRoot v1) through the timed codec
# and the request decoder, then the admission check.
GATE2A_TARGETS=(data_column_sidecar columns_by_range_req columns_by_root_req)

# Gate 2b: the column path of node mode. Gossip columns, the fetch of columns that peers give,
# a temporary cl-chain-columns env, and the two column requests of ColumnServer.
GATE2B_TARGETS=(node_columns)

# The prefilter gate: the store-free checks and the bounded decode of a gossip message
# (p2p-wire's Prefilter), one target for each topic that cl-p2p subscribes.
PREFILTER_TARGETS=(prefilter_beacon_block prefilter_execution_payload
  prefilter_payload_attestation_message prefilter_beacon_aggregate_and_proof
  prefilter_beacon_attestation prefilter_data_column_sidecar prefilter_voluntary_exit
  prefilter_proposer_slashing prefilter_attester_slashing)

# The requests gate: whole requests from outside. A peer's req/resp request of any protocol through
# cl-p2p's codec, checks and responders over a fixture chain, and the path and query parameters of a
# Beacon API request through cl-api's router.
REQUESTS_TARGETS=(responder api_params)

# The store gate: the node's own disk. One hostile row of any table of the store env (store-schema's
# TABLES), or a hostile import.log or anchor file, through the readers of cl-store and cl-chain.
STORE_TARGETS=(store_values)

# The contracts gate: the IPC contracts. An envelope through ipc's open_envelope, and a gRPC request
# to cl-chain, cl-store and cl-api, through the contract layer and the handlers of the server.
CONTRACTS_TARGETS=(open_envelope proto_chain_request proto_store_request proto_api_request)

# The services gate: the same for a request to each other service. It is a gate of its own so that
# the servers of both do not share the memory of one runner.
SERVICES_TARGETS=(proto_engine_request proto_p2p_request proto_discv5_request proto_sync_request
  proto_verify_request)

# Release, with debug assertions and overflow checks (an overflow is a crash, not a wrap), and
# AddressSanitizer (cargo-fuzz's default). The gate runs exactly what build-m2a.sh builds.
M2A_BUILD_FLAGS=(-O -a)

# The gate's decoder key: what the fuzzed decoder and its harness are built and run from. A
# change to any of these makes a gate file stale. `git rev-parse HEAD:<path>` of each path, plus
# the sha256 of both lockfiles.
#
# The workspace crates in the key are the closure of the harness: every workspace crate that
# fuzz/Cargo.toml depends on, transitively, through normal and build dependencies. Each crate is
# keyed as its whole directory: its sources, build script, tests, binaries and docs. So no
# import form can reach an unkeyed crate, a #[path] or include! whose target is in a crate
# directory reads a keyed file, and a gate goes stale when any crate of the closure changes. The
# closure is the same for every gate: the fuzz targets are the binaries of one package, so each
# target links the harness library and every crate that it depends on, with the features that
# the whole graph unifies.
#   - Build dependencies are followed: a build script runs when its crate is built, and the code
#     that it generates is compiled into the crate. proto/ethswarm is keyed with ethswarm-proto,
#     whose build script compiles it (PROTOC and PROTOC_* are refused below).
#   - Dev-dependencies are not followed: cargo builds them only for the tests, benches and
#     examples of their own crate, which neither cargo-fuzz nor a dependent crate builds.
# crates/tools/ci-checks/tests/fuzz_keys.rs reads these keys from bash after gate_select, computes the
# closure from `cargo metadata`, and fails if a key does not hold one of these:
#   - a crate of the closure, whole;
#   - the directory of the root file of each built target (a [lib] path, [[bin]] path or build
#     can be outside the crate directory);
#   - a file outside a crate that a build script reads, and each proto import;
#   - root Cargo.toml, Cargo.lock and fuzz/Cargo.lock.
# The harness itself (fuzz/, where the fuzz build writes target/ and artifacts/) is keyed by its
# manifest and the directories of its library and its targets (a root file such as a build.rs as
# its file). The test refuses a #[path] or include! in the harness, which could read an unkeyed
# fuzz/tests or fuzz/examples. A symlink under a keyed path makes the tree dirty
# (m2a_worktree_diff).
# A #[path] or include! that leaves the crate directory of a crate of the closure is not found;
# no crate has one outside its test code.
#
# The root manifest is in the key because features (root [workspace.dependencies] included)
# change the build without changing the lockfile; the harness, seeds and these scripts (limits,
# build flags) because a weaker run must not keep an old gate. fuzz/Cargo.lock is what the
# targets link; the root Cargo.lock is what the session binary links, so a root bump (snap, say)
# makes the gate stale before fuzz/Cargo.lock follows it (scripts/check-fuzz-lock.sh keeps the
# two alike).
# .cargo/config.toml is the reviewed developer config: [build] rustflags
# ["-C", "target-cpu=native"], [target.x86_64-unknown-linux-gnu] rustflags
# ["-C", "link-arg=-fuse-ld=lld"], and [target.aarch64-apple-darwin] rustflags
# []. m2a_require_clean_env allows that file only when those tables match.
# cargo-fuzz 0.13.2 builds its own RUSTFLAGS and does not apply config rustflags.
M2A_KEY_PATHS=(
  Cargo.toml
  .cargo/config.toml
  crates/bn/cl-api
  crates/bn/cl-chain
  crates/bn/cl-chain-columns
  crates/bn/cl-discv5
  crates/bn/cl-engine
  crates/bn/cl-p2p
  crates/bn/cl-store
  crates/bn/cl-sync
  crates/bn/cl-verify
  crates/bn/cl-verify-cache
  crates/common/beacon-api-types
  crates/common/consensus-types
  crates/common/crypto-bls
  crates/bn/crypto-kzg
  crates/bn/engine-api
  crates/bn/ethswarm-proto
  crates/bn/fork-choice
  crates/bn/gossip-validation
  crates/bn/ipc
  crates/common/network-config
  crates/bn/node-key
  crates/bn/p2p-wire
  crates/bn/state-transition
  crates/bn/store-schema
  crates/bn/svc-runtime
  proto/ethswarm
  fuzz/Cargo.toml
  fuzz/rust-toolchain.toml
  fuzz/src
  fuzz/fuzz_targets
  fuzz/corpus
  fuzz/corpus-slow
  fuzz/m2a-common.sh
  fuzz/build-m2a.sh
  fuzz/run-m2a-gate.sh
)
M2A_KEY_FILES=(Cargo.lock fuzz/Cargo.lock)

# Gate 1's key: the m2a key (the closure holds the record reader, cl-discv5, and cl-p2p's gossip
# transform and message-id hook), plus fuzz/run-gate1.sh. Both lockfiles are keyed as for m2a.
GATE1_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-gate1.sh
)

# Gate 2a's key: the m2a key (the closure holds the column protocols and bounds of p2p-wire, the
# column codec and answers of cl-p2p, and the request bounds of cl-chain), plus
# fuzz/run-gate2a.sh. Both lockfiles are keyed as for m2a.
GATE2A_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-gate2a.sh
)

# Gate 2b's key: the m2a key (the closure holds cl-chain and cl-chain-columns), plus
# fuzz/run-gate2b.sh. Both lockfiles are keyed as for m2a.
GATE2B_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-gate2b.sh
)

# The prefilter gate's key: the m2a key (the closure holds p2p-wire's prefilter and the decoders of
# consensus-types), plus fuzz/run-prefilter-gate.sh. Both lockfiles are keyed as for m2a.
PREFILTER_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-prefilter-gate.sh
)

# The requests gate's key: the m2a key (the closure holds cl-p2p's responders and cl-api), plus
# fuzz/run-requests-gate.sh. Both lockfiles are keyed as for m2a.
REQUESTS_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-requests-gate.sh
)

# The store gate's key: the m2a key (the closure holds store-schema, cl-store, cl-chain,
# cl-chain-columns and fork-choice), plus fuzz/run-store-gate.sh. Both lockfiles are keyed as for m2a.
STORE_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-store-gate.sh
)

# The contracts gate's key: the m2a key (the closure holds ipc, ethswarm-proto and each server), plus
# fuzz/run-contracts-gate.sh. Both lockfiles are keyed as for m2a.
CONTRACTS_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-contracts-gate.sh
)

# The services gate's key: the m2a key, as for the contracts gate, plus fuzz/run-services-gate.sh.
SERVICES_KEY_PATHS=(
  "${M2A_KEY_PATHS[@]}"
  fuzz/run-services-gate.sh
)

# gate_select <m2a|gate1|gate2a|gate2b|prefilter|requests|store|contracts|services>: the gate the scripts run and check. Sets GATE_ID (the gate file's
# "gate"), GATE_LABEL (for messages), GATE_TARGETS, GATE_KEY_PATHS (the files are M2A_KEY_FILES
# for every gate), GATE_FILE (the default gate file under fuzz/artifacts/), GATE_WORK (the run's work
# directory under fuzz/target/), and GATE_RUNNER and GATE_CHECKER (the scripts, for messages).
# Status 1 for another name.
gate_select() {
  case $1 in
    m2a)
      GATE_ID=m2a-fuzz GATE_LABEL="m2a gate" GATE_FILE=m2a-gate.json GATE_WORK=m2a-gate
      GATE_RUNNER=fuzz/run-m2a-gate.sh GATE_CHECKER=fuzz/check-m2a-gate.sh
      GATE_TARGETS=("${M2A_TARGETS[@]}")
      GATE_KEY_PATHS=("${M2A_KEY_PATHS[@]}")
      ;;
    gate1)
      GATE_ID=gate1-fuzz GATE_LABEL="gate 1" GATE_FILE=gate1.json GATE_WORK=gate1
      GATE_RUNNER=fuzz/run-gate1.sh GATE_CHECKER=fuzz/check-gate1.sh
      GATE_TARGETS=("${GATE1_TARGETS[@]}")
      GATE_KEY_PATHS=("${GATE1_KEY_PATHS[@]}")
      ;;
    gate2a)
      GATE_ID=gate2a-fuzz GATE_LABEL="gate 2a" GATE_FILE=gate2a.json GATE_WORK=gate2a
      GATE_RUNNER=fuzz/run-gate2a.sh GATE_CHECKER=fuzz/check-gate2a.sh
      GATE_TARGETS=("${GATE2A_TARGETS[@]}")
      GATE_KEY_PATHS=("${GATE2A_KEY_PATHS[@]}")
      ;;
    gate2b)
      GATE_ID=gate2b-fuzz GATE_LABEL="gate 2b" GATE_FILE=gate2b.json GATE_WORK=gate2b
      GATE_RUNNER=fuzz/run-gate2b.sh GATE_CHECKER=fuzz/check-gate2b.sh
      GATE_TARGETS=("${GATE2B_TARGETS[@]}")
      GATE_KEY_PATHS=("${GATE2B_KEY_PATHS[@]}")
      ;;
    prefilter)
      GATE_ID=prefilter-fuzz GATE_LABEL="prefilter gate" GATE_FILE=prefilter-gate.json
      GATE_WORK=prefilter-gate
      GATE_RUNNER=fuzz/run-prefilter-gate.sh GATE_CHECKER=fuzz/check-prefilter-gate.sh
      GATE_TARGETS=("${PREFILTER_TARGETS[@]}")
      GATE_KEY_PATHS=("${PREFILTER_KEY_PATHS[@]}")
      ;;
    requests)
      GATE_ID=requests-fuzz GATE_LABEL="requests gate" GATE_FILE=requests-gate.json
      GATE_WORK=requests-gate
      GATE_RUNNER=fuzz/run-requests-gate.sh GATE_CHECKER=fuzz/check-requests-gate.sh
      GATE_TARGETS=("${REQUESTS_TARGETS[@]}")
      GATE_KEY_PATHS=("${REQUESTS_KEY_PATHS[@]}")
      ;;
    store)
      GATE_ID=store-fuzz GATE_LABEL="store gate" GATE_FILE=store-gate.json
      GATE_WORK=store-gate
      GATE_RUNNER=fuzz/run-store-gate.sh GATE_CHECKER=fuzz/check-store-gate.sh
      GATE_TARGETS=("${STORE_TARGETS[@]}")
      GATE_KEY_PATHS=("${STORE_KEY_PATHS[@]}")
      ;;
    contracts)
      GATE_ID=contracts-fuzz GATE_LABEL="contracts gate" GATE_FILE=contracts-gate.json
      GATE_WORK=contracts-gate
      GATE_RUNNER=fuzz/run-contracts-gate.sh GATE_CHECKER=fuzz/check-contracts-gate.sh
      GATE_TARGETS=("${CONTRACTS_TARGETS[@]}")
      GATE_KEY_PATHS=("${CONTRACTS_KEY_PATHS[@]}")
      ;;
    services)
      GATE_ID=services-fuzz GATE_LABEL="services gate" GATE_FILE=services-gate.json
      GATE_WORK=services-gate
      GATE_RUNNER=fuzz/run-services-gate.sh GATE_CHECKER=fuzz/check-services-gate.sh
      GATE_TARGETS=("${SERVICES_TARGETS[@]}")
      GATE_KEY_PATHS=("${SERVICES_KEY_PATHS[@]}")
      ;;
    *) return 1 ;;
  esac
}
gate_select m2a

# A gate needs this long per target.
M2A_REQUIRED_SECONDS=3600

# libFuzzer limits of a gate run, the same for every gate; the checkers refuse a file with any
# other value.
#
# -malloc_limit_mb=128 is the declared allocation bound. One chunk's receive buffer is at most
# 1 + 4 + 10 + max_compressed_len(10 MiB) (about 11.7 MiB), its SSZ at most MAX_PAYLOAD_SIZE
# (10 MiB), and a decoded block's largest vector at most 6 x its SSZ (24-byte list entries per
# 4-byte offset), so any single allocation of 128 MiB or more is sized by something other than
# a checked length. The gossip targets hold the same: a message decompresses to at most its
# topic's cap (at most MAX_PAYLOAD_SIZE), checked from its header before decompressing, and the
# block it may hold decodes as above; a node record is at most 300 bytes. The column targets hold
# it too: a sidecar's SSZ is at most its fork's cap (Gloas: compute_max_data_column_sidecar_size()
# of the Sepolia schedule, 44,072 B; Fulu: its type bound, under MAX_PAYLOAD_SIZE), its lists are
# of fixed-size items, and a column request is at most 136,192 B. The env of store_values
# is a memory map, not an allocation. -rss_limit_mb=2048 bounds the whole process, that env
# included. -timeout=10 s per input.
#
# -max_len (m2a_max_len): without it libFuzzer caps inputs at the largest seed (49,379 B), and
# a BlocksByRange stream could never grow past that. blocks_by_range_resp gets 2 MiB: room for
# multi-block responses and blocks well into their bound, and at most ~21 x that (snappy's best
# ratio, ~42 MiB) decompressed per input, under the malloc limit per allocation. The gossip
# targets get the same 2 MiB for one message: blocks well into their cap, bombs past every topic
# cap. rpc_chunk gets 1 MiB for one chunk of any protocol: blocks well into their bound and 16
# full 64 KiB frames. The single-chunk targets get 4096 B: their largest valid chunk is an error
# chunk of 1 + 2 + max_compressed_len(256) = 333 B (a Status is 132 B), so 4096 B is over 12 x
# any valid chunk, past every max_compressed_len cut-off they have, and holds the 3,098 B
# snappy-bomb seed. enr_fields gets 4096 B too: over 13 x a record's 300 bytes.
# data_column_sidecar gets 1 MiB, as rpc_chunk: one gossip message (the Sepolia column cap
# compresses to at most max_compressed_len(44,072) = 51,449 B) or one response chunk (Fulu
# sidecars of hundreds of cells, Gloas ones past the cap, bombs past every bound).
# columns_by_root_req gets 256 KiB: its bound is 136,192 B (128 identifiers of 128 columns), at
# most 158,922 B compressed plus frame headers, so a whole request fits even sent uncompressed.
# columns_by_range_req gets 4096 B: its bound is 1,044 B (1,250 B compressed), so 4096 B is over
# 3 x that and holds its 3,096 B snappy-bomb seed.
# The prefilter targets of the topics with a large cap (a block, an envelope, an attester slashing)
# get 2 MiB, as the other gossip targets. An aggregate (16,829 B) and a column sidecar (45,380 B,
# at most 52,975 B compressed) get 64 KiB. The fixed-size messages (at most 416 B) get 4096 B.
# responder gets 256 KiB, as columns_by_root_req: the largest request of any protocol is that one.
# api_params gets 4096 B: room for more than the 64 validator indices that one query may hold.
# store_values gets 64 KiB: most inputs are an edit of a valid value that the target holds.
# open_envelope and the request targets get 64 KiB: a batch of many messages. proto_verify_request
# gets 256 KiB: a row of 64 cells for RecoverCells has 131,072 B of cells.
# node_columns gets 64 KiB: a sequence of column operations, a gossip sidecar at the Sepolia
# cap, or one wrapped column request of gate 2a.
M2A_RSS_LIMIT_MB=2048
M2A_MALLOC_LIMIT_MB=128
M2A_TIMEOUT_S=10
m2a_max_len() {
  case $1 in
    blocks_by_range_resp | gossip_transform | message_id) echo 2097152 ;;
    prefilter_beacon_block | prefilter_execution_payload | prefilter_attester_slashing) echo 2097152 ;;
    prefilter_beacon_aggregate_and_proof | prefilter_data_column_sidecar | store_values | node_columns) echo 65536 ;;
    proto_verify_request) echo 262144 ;;
    open_envelope | proto_*_request) echo 65536 ;;
    rpc_chunk | data_column_sidecar) echo 1048576 ;;
    columns_by_root_req | responder) echo 262144 ;;
    *) echo 4096 ;;
  esac
}

# The coverage-feature floor (libFuzzer's `ft:` once the seed corpus is loaded, the INITED line)
# a target must reach, so a run whose target body never executes cannot pass. Measured on the
# committed seeds (rustc 5d8fec066): status_v2 2,065, metadata_v3 1,803, ping_goodbye 1,861 (the
# timed codec in both directions), blocks_by_range_resp 5,257, rpc_chunk 2,352,
# gossip_transform 3,226, message_id 1,471, enr_fields 4,151, data_column_sidecar 3,841,
# columns_by_range_req 1,429, columns_by_root_req 1,895,
# prefilter_beacon_block 3,340, and the one-topic prefilter
# targets 1,676 (prefilter_voluntary_exit) to 2,267; a target that returns at once
# (RUST_LIBFUZZER_DEBUG_PATH set) has 66-103. The floors sit at well under half of the real
# values and well over the no-op ones. responder, api_params, store_values and the targets of the
# contracts and services gates are not measured yet, so they have the default floor, which is over the no-op values
# only.
m2a_min_seed_ft() {
  case $1 in
    blocks_by_range_resp) echo 2000 ;;
    gossip_transform | enr_fields | data_column_sidecar | prefilter_beacon_block) echo 1500 ;;
    prefilter_*) echo 700 ;;
    columns_by_root_req) echo 800 ;;
    columns_by_range_req) echo 600 ;;
    rpc_chunk) echo 1000 ;;
    status_v2 | metadata_v3 | ping_goodbye) echo 800 ;;
    message_id) echo 600 ;;
    *) echo 200 ;;
  esac
}

# The cargo-fuzz release, and the rustc commit of the fuzz/rust-toolchain.toml channel
# (nightly-2026-10-17 is rustc 1.101.0-nightly 5d8fec066 2026-10-16). Change them with the pin;
# build-m2a.sh refuses to build with anything else, so CI catches a drift.
M2A_CARGO_FUZZ_VERSION=0.13.2
M2A_RUSTC_COMMIT=5d8fec0669a64607db9ccbf663e7c23125bf4748

# Tool overrides: a fuzz run may use them only for a smoke run (under M2A_REQUIRED_SECONDS), and
# the gate file records them; fuzz/check-m2a-gate.sh refuses a file that records any.
M2A_OVERRIDE_VARS=(CARGO RUSTC FUZZ_TOOLCHAIN RUSTUP_TOOLCHAIN)

# m2a_require_python: exit 2 unless python3 is 3.11 or later (tomllib, which the guard below
# needs). macOS's /usr/bin/python3 is 3.9.
m2a_require_python() {
  local version re='^Python ([0-9]+)\.([0-9]+)'
  # stdout only: with LD_AUDIT or LD_PRELOAD set, ld.so writes its own errors to stderr, and the
  # guard below must still name that variable.
  version=$(python3 -V 2>/dev/null) || version=${version:-no python3}
  if [[ $version =~ $re ]] &&
    { ((BASH_REMATCH[1] > 3)) || { ((BASH_REMATCH[1] == 3)) && ((BASH_REMATCH[2] >= 11)); }; }; then
    return 0
  fi
  echo "ERROR: python3 >= 3.11 needed (tomllib); python3 -V says: ${version:-nothing}"
  exit 2
}

# m2a_require_clean_env: exit 2 unless nothing in the environment or a cargo config file can
# change how the targets are built or run behind the recorded policy:
#   - compiler and linker flags, wrappers and profiles: RUSTFLAGS, RUSTDOCFLAGS,
#     CARGO_ENCODED_RUSTFLAGS, CARGO_ENCODED_RUSTDOCFLAGS (set, even empty, it replaces
#     RUSTFLAGS and so drops cargo-fuzz's sanitizer and coverage flags), RUSTC_WRAPPER,
#     RUSTC_WORKSPACE_WRAPPER and every CARGO_BUILD_*, CARGO_TARGET_* (per-target rustflags,
#     runner, linker, and the target dir), CARGO_HOST_*, CARGO_PROFILE_*, CARGO_UNSTABLE_*;
#   - which command `cargo fuzz` is: every CARGO_ALIAS_* (CARGO_ALIAS_FUZZ would run instead of
#     cargo-fuzz), and an alias named fuzz in a cargo config file (below);
#   - how libFuzzer itself is built (libfuzzer-sys 0.4.13's build.rs, through the cc crate):
#     CUSTOM_LIBFUZZER_PATH and CUSTOM_LIBFUZZER_STD_CXX (link that library instead of the
#     bundled libFuzzer), every LIBFUZZER_*, and cc's compiler, archiver and flags variables in
#     all four of cc's spellings (CC, CC_<target>, CC_<target_with_underscores>, HOST_CC or
#     TARGET_CC): CC, CXX, CFLAGS, CXXFLAGS, AR, ARFLAGS, RANLIB, RANLIBFLAGS, NVCC, CXXSTDLIB,
#     CXXSTDLIB_STATIC, every CC_* (CC_FORCE_DISABLE, CC_SHELL_ESCAPED_FLAGS, ...), plus
#     CRATE_CC_NO_DEFAULTS, CROSS_COMPILE, SDKROOT and MACOSX_DEPLOYMENT_TARGET (cc turns it
#     into libFuzzer's -mmacosx-version-min). The <target> forms hold '-' and '.', so they are
#     no shell identifiers and bash does not list them: the names come from python;
#   - the proto build (ethswarm-proto's build script, through prost-build): PROTOC and every
#     PROTOC_* (PROTOC_INCLUDE, say), which pick another protoc or other well-known types;
#   - the lockfile pre-flight (m2a_lock_preflight): FUZZ_LOCK_CARGO, which replaces cargo in
#     scripts/check-fuzz-lock.sh's resolution check (its tests' stub);
#   - the run itself: RUST_LIBFUZZER_DEBUG_PATH (libfuzzer-sys then writes each input to that
#     file and returns before the target body runs), the sanitizer options (ASAN_OPTIONS,
#     UBSAN_OPTIONS, LSAN_OPTIONS, MSAN_OPTIONS, TSAN_OPTIONS, HWASAN_OPTIONS; none is set by
#     these scripts, so none is allowed), and library interposition (LD_PRELOAD, LD_AUDIT,
#     DYLD_INSERT_LIBRARIES), which could replace the allocator the malloc limit watches;
#   - a CARGO_HOME that is not an absolute path (cargo runs in fuzz/, so a relative one names
#     another directory than the one checked here);
#   - cargo config files cargo reads for a command run in fuzz/: .cargo/config and
#     .cargo/config.toml in fuzz/ and every directory above it, and in CARGO_HOME (default
#     ~/.cargo). Only tables that change neither the build nor the run are allowed (alias, doc,
#     http, net, registries, registry, term, cargo-new, credential-alias,
#     future-incompat-report, install, cache, and build.jobs), and alias without a fuzz key.
#     The repository root .cargo/config.toml is the one exception, and only when its [build]
#     and [target] tables are exactly the reviewed developer config named above the decoder
#     key. Any other file, including fuzz/.cargo and CARGO_HOME, stays strict. An extra key
#     in the reviewed file fails too.
# Needs python3 >= 3.11 (m2a_require_python runs first).
m2a_require_clean_env() {
  if [[ -n ${CARGO_HOME+set} && $CARGO_HOME != /* ]]; then
    echo "ERROR: CARGO_HOME='$CARGO_HOME' is not an absolute path; cargo would read it from fuzz/"
    exit 2
  fi
  m2a_require_python
  local name names bad=()
  names=$(python3 -I -c 'import os; print("\n".join(sorted(os.environ)))') || exit 2
  while IFS= read -r name; do
    case $name in
      RUSTFLAGS | RUSTDOCFLAGS | CARGO_ENCODED_RUSTFLAGS | CARGO_ENCODED_RUSTDOCFLAGS | \
        RUSTC_WRAPPER | RUSTC_WORKSPACE_WRAPPER | CARGO_BUILD_* | CARGO_TARGET_* | \
        CARGO_HOST_* | CARGO_PROFILE_* | CARGO_UNSTABLE_* | CARGO_ALIAS_* | \
        RUST_LIBFUZZER_DEBUG_PATH | \
        ASAN_OPTIONS | UBSAN_OPTIONS | LSAN_OPTIONS | MSAN_OPTIONS | TSAN_OPTIONS | \
        HWASAN_OPTIONS | LD_PRELOAD | LD_AUDIT | DYLD_INSERT_LIBRARIES | \
        CUSTOM_LIBFUZZER_* | LIBFUZZER_* | \
        CC | CC_* | CXX | CXX_* | CFLAGS | CFLAGS_* | CXXFLAGS | CXXFLAGS_* | CXXSTDLIB* | \
        AR | AR_* | ARFLAGS | ARFLAGS_* | RANLIB* | NVCC | NVCC_* | \
        HOST_CC* | HOST_CXX* | HOST_CFLAGS | HOST_AR* | HOST_RANLIB* | HOST_NVCC | \
        TARGET_CC* | TARGET_CXX* | TARGET_CFLAGS | TARGET_AR* | TARGET_RANLIB* | TARGET_NVCC | \
        CRATE_CC_NO_DEFAULTS | CROSS_COMPILE | SDKROOT | MACOSX_DEPLOYMENT_TARGET | \
        PROTOC | PROTOC_* | FUZZ_LOCK_CARGO)
        bad+=("$name")
        ;;
    esac
  done <<<"$names"
  if ((${#bad[@]})); then
    echo "ERROR: the environment would change the fuzz build or run; unset: ${bad[*]}"
    exit 2
  fi
  local dir=$fuzz_dir configs=()
  while :; do
    configs+=("$dir/.cargo/config" "$dir/.cargo/config.toml")
    [[ $dir == / ]] && break
    dir=$(dirname "$dir")
  done
  local home=${CARGO_HOME:-$HOME/.cargo}
  configs+=("$home/config" "$home/config.toml")
  python3 -I - "$repo" "${configs[@]}" <<'PY' || exit 2
import os, sys, tomllib
repo = os.path.abspath(sys.argv[1])
ALLOWED = {"alias", "doc", "http", "net", "registries", "registry", "term", "cargo-new",
           "credential-alias", "future-incompat-report", "install", "cache"}
# Exact tables of the repository root .cargo/config.toml. Any other key fails.
REVIEWED_BUILD = {"rustflags": ["-C", "target-cpu=native"]}
REVIEWED_TARGET = {
    "x86_64-unknown-linux-gnu": {"rustflags": ["-C", "link-arg=-fuse-ld=lld"]},
    "aarch64-apple-darwin": {"rustflags": []},
}
errors = []
for path in sys.argv[2:]:
    try:
        with open(path, "rb") as f:
            config = tomllib.load(f)
    except FileNotFoundError:
        continue
    except (OSError, tomllib.TOMLDecodeError) as e:
        errors.append(f"{path}: does not parse ({e})")
        continue
    reviewed_root = os.path.abspath(path) == os.path.join(repo, ".cargo", "config.toml")
    for key, value in config.items():
        if reviewed_root and key == "build" and value == REVIEWED_BUILD:
            continue
        if reviewed_root and key == "target" and value == REVIEWED_TARGET:
            continue
        if key == "build" and isinstance(value, dict) and set(value) <= {"jobs"}:
            continue
        if key == "alias" and not isinstance(value, dict):
            errors.append(f"{path}: alias is not a table")
            continue
        if key == "alias" and "fuzz" in value:
            errors.append(f"{path}: [alias] fuzz would run instead of cargo-fuzz")
            continue
        if key not in ALLOWED:
            what = f"{key}.{', '.join(sorted(value))}" if key == "build" and isinstance(value, dict) else key
            errors.append(f"{path}: [{what}] would change the fuzz build or run")
for e in errors:
    print(f"ERROR: {e}")
sys.exit(1 if errors else 0)
PY
}

# m2a_lock_preflight: exit 2 unless scripts/check-fuzz-lock.sh passes: fuzz/Cargo.lock (what
# the targets link) resolves every shared crate as the root Cargo.lock (what the session binary
# links) does, and satisfies its manifests. Both locks are in the decoder key, but only this
# ties one to the other: without it a tree committed with another root snap 1.x would get a
# fresh gate for a version that was never fuzzed. Offline (CARGO_NET_OFFLINE=true): by then the
# sources are fetched (build-m2a.sh's `cargo metadata --locked`, CI's online lock check).
m2a_lock_preflight() {
  if ! CARGO_NET_OFFLINE=true bash "$repo/scripts/check-fuzz-lock.sh" "$repo"; then
    echo "ERROR: fuzz/Cargo.lock does not agree with Cargo.lock (scripts/check-fuzz-lock.sh," \
      "offline): run fuzz/regen-lock.sh, or fetch the sources (cargo fetch --locked in fuzz/)"
    exit 2
  fi
}

# The channel fuzz/rust-toolchain.toml pins.
m2a_toolchain_pin() {
  sed -n 's/^channel = "\(.*\)"$/\1/p' "$fuzz_dir/rust-toolchain.toml"
}

# The limits a run of the selected gate must use, as one JSON object.
m2a_limits_json() {
  local t out sep=''
  out="{\"rss_limit_mb\": $M2A_RSS_LIMIT_MB, \"malloc_limit_mb\": $M2A_MALLOC_LIMIT_MB"
  out="$out, \"timeout_s\": $M2A_TIMEOUT_S, \"build_flags\": ["
  for t in "${M2A_BUILD_FLAGS[@]}"; do out="$out$sep\"$t\""; sep=', '; done
  out="$out], \"max_len\": {"
  sep=''
  for t in "${GATE_TARGETS[@]}"; do out="$out$sep\"$t\": $(m2a_max_len "$t")"; sep=', '; done
  printf '%s}}\n' "$out"
}

# m2a_sha256 <file|->: the hex sha256 of a file, or of stdin.
m2a_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# m2a_corpus_sha256 <dir>: sha256 over "<sha256 of file>  <name>" lines of every file in dir,
# sorted by name (C locale).
m2a_corpus_sha256() {
  local name
  (
    cd "$1"
    LC_ALL=C ls -A | while IFS= read -r name; do
      if [[ -f $name ]]; then printf '%s  %s\n' "$(m2a_sha256 "$name")" "$name"; fi
    done
  ) | m2a_sha256 -
}

# cargo in fuzz/, so fuzz/rust-toolchain.toml picks the nightly; FUZZ_TOOLCHAIN overrides it.
m2a_cargo() {
  (cd "$fuzz_dir" && "${CARGO:-cargo}" ${FUZZ_TOOLCHAIN:+"+$FUZZ_TOOLCHAIN"} "$@")
}

m2a_rustc() {
  (cd "$fuzz_dir" && "${RUSTC:-rustc}" ${FUZZ_TOOLCHAIN:+"+$FUZZ_TOOLCHAIN"} "$@")
}

# m2a_git <args>: git in the repository, run the way crates/bn/cl-p2p/build_support.rs runs it
# (child_env): an environment cleared but for PATH, so no inherited GIT_DIR, GIT_WORK_TREE,
# GIT_INDEX_FILE, GIT_CONFIG_* (or HOME and XDG_CONFIG_HOME, which locate the global config,
# ignore and attributes files) can point git at another tree or filter what it sees; no system
# or global config or attributes (GIT_CONFIG_NOSYSTEM, GIT_CONFIG_GLOBAL=/dev/null,
# GIT_ATTR_NOSYSTEM); no optional index writes (GIT_OPTIONAL_LOCKS=0); and no fsmonitor, whose
# hook would tell git which files changed (-c core.fsmonitor=false). Every git call in the fuzz
# scripts goes through it. As in build_support.rs, safe.directory is not read, so a checkout
# owned by another user fails git's ownership check (fail closed).
m2a_git() {
  env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
    GIT_OPTIONAL_LOCKS=0 git -C "$repo" -c core.fsmonitor=false "$@"
}

# m2a_worktree_diff: prints how the keyed paths on disk differ from HEAD, byte for byte and
# without git's view of the working tree: every file HEAD has under a keyed path is read from
# $repo and its blob id computed over the raw bytes (what `git hash-object --no-filters` gives)
# and compared with HEAD's ("content differs from HEAD", "missing", "type differs from HEAD").
# A symlink that HEAD has under a keyed path is listed ("symlink"): git keys it by its link
# text, but rustc and include! read its target, which can be outside every key. Every file on
# disk under a keyed path that HEAD lacks is listed ("not in HEAD"), whatever .gitignore or
# .git/info/exclude say. So none of
# what git still reads from the repository itself (.git/config filters, core.worktree,
# .git/info/attributes, the index's stat data, assume-unchanged or skip-worktree) can make a
# changed file look clean. Fails closed: a checkout whose bytes legitimately differ from the
# blobs (eol conversion, a smudge filter such as LFS) counts as dirty. Needs python3.
m2a_worktree_diff() {
  local format
  format=$(m2a_git rev-parse --show-object-format) || {
    echo "ERROR: git rev-parse --show-object-format failed" >&2
    return 1
  }
  (
    set -o pipefail
    m2a_git ls-tree -r -z --full-tree HEAD -- "${GATE_KEY_PATHS[@]}" "${M2A_KEY_FILES[@]}" |
      python3 -I -c '
import hashlib, os, stat, sys

repo, fmt, keyed = os.fsencode(sys.argv[1]), sys.argv[2], sys.argv[3:]
head = {}
for rec in sys.stdin.buffer.read().split(b"\0"):
    if rec:
        meta, path = rec.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        head[path] = (mode, kind, oid.decode())

def blob_id(data):
    h = hashlib.new(fmt)
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()

out = []
for path, (mode, kind, oid) in sorted(head.items()):
    shown, full = os.fsdecode(path), os.path.join(repo, path)
    if kind != b"blob":
        out.append(f"not a file in HEAD: {shown}")
        continue
    if mode == b"120000":
        out.append(f"symlink: {shown} (keyed by its link text, but the build reads its target)")
        continue
    try:
        st = os.lstat(full)
    except FileNotFoundError:
        out.append(f"missing: {shown}")
        continue
    link = mode == b"120000"
    if link != stat.S_ISLNK(st.st_mode) or not (link or stat.S_ISREG(st.st_mode)):
        out.append(f"type differs from HEAD: {shown}")
        continue
    if link:
        data = os.readlink(full)
    else:
        with open(full, "rb") as f:
            data = f.read()
    if blob_id(data) != oid:
        out.append(f"content differs from HEAD: {shown}")
for k in keyed:
    top = os.path.join(repo, os.fsencode(k))
    if os.path.isdir(top) and not os.path.islink(top):
        for dirpath, dirs, files in os.walk(top):
            for name in files + [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]:
                rel = os.path.relpath(os.path.join(dirpath, name), repo)
                if rel not in head:
                    out.append(f"not in HEAD: {os.fsdecode(rel)}")
    elif os.path.lexists(top) and os.fsencode(k) not in head:
        out.append(f"not in HEAD: {k}")
for line in out:
    print(line)
' "$repo" "$format" "${GATE_KEY_PATHS[@]}" "${M2A_KEY_FILES[@]}"
  ) || {
    echo "ERROR: comparing the keyed paths with HEAD failed" >&2
    return 1
  }
}

# Prints the keyed paths that differ from HEAD, if any: what `git status` shows (modified,
# staged or untracked), the keyed files git is told not to look at (assume-unchanged, which
# `git ls-files -v` prints in lowercase, or skip-worktree, tag S: `git status` skips an edit to
# either, so the flag itself counts as dirty, edited or not), and m2a_worktree_diff's byte
# comparison. The comparison is what the check rests on: git status trusts the index's stat
# cache, which a status run through a hiding filter can leave stale, and runs the repository's
# own filters; its lines only add to the list (a staged change, say), they never clear it.
# Fails (status 1, message on stderr) if git or the comparison does.
m2a_dirty_paths() {
  local status listed diff tag path
  status=$(m2a_git status --porcelain --untracked-files=all -- \
    "${GATE_KEY_PATHS[@]}" "${M2A_KEY_FILES[@]}") || {
    echo "ERROR: git status failed" >&2
    return 1
  }
  listed=$(m2a_git ls-files -v -- "${GATE_KEY_PATHS[@]}" "${M2A_KEY_FILES[@]}") || {
    echo "ERROR: git ls-files failed" >&2
    return 1
  }
  diff=$(m2a_worktree_diff) || return 1
  [[ -z $status ]] || printf '%s\n' "$status"
  while IFS= read -r tag; do
    path=${tag#* }
    case ${tag%% *} in
      S) echo "skip-worktree: $path" ;;
      s) printf 'skip-worktree: %s\nassume-unchanged: %s\n' "$path" "$path" ;;
      # Spelled out: [a-z] follows the locale's collation in bash 3.2 and can match H.
      [abcdefghijklmnopqrstuvwxyz]) echo "assume-unchanged: $path" ;;
    esac
  done <<<"$listed"
  [[ -z $diff ]] || printf '%s\n' "$diff"
}

# m2a_key_json [COMMIT]: prints the selected gate's decoder key of HEAD (or of COMMIT) as one JSON
# object; fails if a keyed path is not in it. With no argument the lockfiles are hashed as they
# are on disk (the dirty check holds them to HEAD's); at COMMIT they are read from git, so the
# working tree is never touched.
m2a_key_json() {
  local rev=${1:-HEAD} path sha out='{"git": {'
  local sep=''
  for path in "${GATE_KEY_PATHS[@]}"; do
    sha=$(m2a_git rev-parse --verify --quiet "$rev:$path") || {
      echo "ERROR: $path is not in $rev" >&2
      return 1
    }
    out="$out$sep\"$path\": \"$sha\""
    sep=', '
  done
  out="$out}, \"sha256\": {"
  sep=''
  for path in "${M2A_KEY_FILES[@]}"; do
    if (($# == 0)); then
      [[ -f $repo/$path ]] || {
        echo "ERROR: $path missing" >&2
        return 1
      }
      sha=$(m2a_sha256 "$repo/$path")
    else
      m2a_git cat-file -e "$rev:$path" 2>/dev/null || {
        echo "ERROR: $path is not in $rev" >&2
        return 1
      }
      sha=$( (set -o pipefail; m2a_git show "$rev:$path" | m2a_sha256 -)) || return 1
    fi
    out="$out$sep\"$path\": \"$sha\""
    sep=', '
  done
  printf '%s}}\n' "$out"
}

# m2a_key_heads: prints, as one JSON array, HEAD and every ancestor of it (git rev-list HEAD,
# newest first) whose decoder key is HEAD's: each keyed path names the same object there as in
# HEAD (git cat-file --batch-check of <commit>:<path>; for the lockfiles the same blob, so the
# same sha256). These are the commits a gate file of this tree may name as its `head`, the set
# the checker's head rule accepts; the m2a-session binary, which has no git at run time, embeds
# it. Fails if git or python3 does.
m2a_key_heads() {
  (
    set -o pipefail
    m2a_git rev-list HEAD |
      python3 -I -c '
import sys
paths = sys.argv[1:]
for rev in ["HEAD"] + sys.stdin.read().split():
    for p in paths:
        print(f"{rev}:{p} {rev}")
' "${GATE_KEY_PATHS[@]}" "${M2A_KEY_FILES[@]}" |
      m2a_git cat-file --batch-check='%(objectname) %(rest)' |
      python3 -I -c '
import json, sys
keys = {}
for line in sys.stdin.read().splitlines():
    if line.endswith(" missing"):
        rev, oid = line.split(":", 1)[0], None
    else:
        oid, rev = line.split(" ", 1)
    keys.setdefault(rev, []).append(oid)
head = keys.pop("HEAD")
print(json.dumps([rev for rev, key in keys.items() if key == head]))
'
  ) || {
    echo "ERROR: listing the commits with HEAD's decoder key failed" >&2
    return 1
  }
}

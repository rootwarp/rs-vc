# Running rvc - Rust Validator Client

To run rvc and rvc-signer with the beacon node on one host, see
[single-host-full-node.md](single-host-full-node.md).

To estimate consensus-layer performance of a validator set from a beacon node (without running `rvc`), see [validator-perf.md](validator-perf.md).

## Prerequisites

- Rust toolchain (edition 2021, MSRV 1.92)
- A running Ethereum beacon node (Lighthouse, Prysm, Teku, Nimbus, or Lodestar)
- EIP-2335 keystore files for your validators

## Building

```bash
# Debug build
cargo build

# Release build (recommended for production)
cargo build --release
```

Binary locations:
- Debug: `target/debug/rvc`, `target/debug/rvc-signer`
- Release: `target/release/rvc`, `target/release/rvc-signer`

To build with DVT support for `rvc-signer`:

```bash
cargo build --release -p rvc-signer --features dvt
```

## Quick Start

```bash
# Minimal invocation (uses defaults: mainnet, localhost:5052)
rvc start

# With a config file
rvc start -c config.toml

# With CLI overrides
rvc start --beacon-url http://localhost:5052 \
          --keystore-path ./keystores \
          --password-file ./passwords.txt \
          --network mainnet
```

## Commands

### `rvc start` - Run the Validator Client

```
rvc start [OPTIONS]
```

#### Core Options

| Flag | Default | Description |
|------|---------|-------------|
| `-c, --config <PATH>` | none | TOML configuration file |
| `--beacon-url <URL>` | `http://localhost:5052` | Beacon node HTTP endpoint |
| `--beacon-nodes <URL,URL,...>` | none | Comma-separated beacon node URLs (multi-BN failover). An optional `#name` at the end of a URL names the node in metrics (1 to 32 letters, digits, `-` or `_`) |
| `--keystore-path <PATH>` | `./keystores` | Directory containing EIP-2335 keystore JSON files |
| `--password-file <PATH>` | none | Password file for keystore decryption |
| `--slashing-db-path <PATH>` | `./slashing_protection.sqlite` | Slashing protection SQLite database |
| `--init-slashing-db` | false | Allow creating a **fresh empty** slashing DB if the path is missing (SEC-3). Dangerous on a previously-active validator (zero history → double-sign risk). Use only for genuine first deploy; 0-byte/corrupt files always abort. Config equivalent: `allow_fresh_db = true` |
| `--network <NETWORK>` | `mainnet` | Network preset: `mainnet`, `sepolia`, `holesky`, `goerli`, `custom` |

If every configured beacon node disagrees with the chain identity agreed at
startup — genesis validators root, genesis time, genesis fork version, slot
duration, slots per epoch, the fork schedule, or the deposit contract
(`DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS`) — duties stop and the
process stays up. The log line is `no admitted beacon node; duties halted`. One
timeout or HTTP 5xx does not revoke a node. The third consecutive re-check
pass (one each epoch) with no evidence revokes it, logs `beacon node identity
re-check had no evidence for consecutive passes; node revoked`, and adds one
to `rvc_bn_transient_revocations_total`. Duties resume when a node matches
that identity again. For a new fork that a node schedules, see
[gloas-upgrade.md](gloas-upgrade.md).

rvc reads the spec and genesis of each node again once per epoch. When such a
pass has no identity evidence (a timeout, a connect error, an HTTP error, or a
body that does not parse), `rvc_bn_identity_unverified_passes{endpoint,pool}`
increases by one. The third such pass in sequence revokes the node, as above.
A pass or a probe that matches, or that finds a mismatch, sets the gauge to 0.

A link loss is a failed connect to a node, or an event stream that broke with a
transport error. After a link loss, the node may have restarted on another
chain. rvc then gives that node no duty and does not open its event stream
until it reads its spec and genesis again. It starts this read less than one
second after the loss, and does not wait for the next epoch. A match lets the
node serve duties again. A mismatch revokes it. A read with no evidence keeps
the node out of duties and keeps its admission, and rvc tries again after 1 s,
2 s, 4 s, and so on, up to 16 s. When every node is held out, a duty fails with
`NoEligibleBn`. An event stream that the node ends itself is not a link loss:
the node keeps serving duties, and rvc probes its identity in the same way. A
mismatch revokes it.

`proposer_nodes` is an optional block-production pool. Each proposer node is
admitted only when its spec and genesis match the main pool's agreed
identity. A mismatch, or a failed read at boot, leaves that node unadmitted
and does not fail startup. The boot pass reads all proposer nodes at the
same time, and each read ends 5 s after the pass starts, so an unreachable
node does not delay the others. If that boot pass admits nobody, proposals use
the main pool and startup logs one warning: `no admitted proposer node;
block production uses the main pool`. A later parsed mismatch revokes the
node, including the last one, and proposals use the main pool. A monitor
pass that finds no admitted proposer node logs that same sentence, and does
not log `no admitted beacon node; duties halted`. A timeout or an HTTP 5xx
leaves admission unchanged when neither response parses a disagreement, until
the third consecutive re-check pass with no evidence revokes the node. A
revoked node is still probed and is admitted again when it matches. Block
duties fail closed when the main pool has no admitted node, even if a
proposer node is admitted. When a proposer pool is configured, the block
fence watches both revocation generations, including when that pool has no
admitted node. Produce still asks whichever pool is admitted when the block
is requested, so a proposer node granted after that fence can be asked. The
publish goes to the pool that produced the block: a proposer node granted
after the produce does not get it. When the proposer pool that produced the
block has no admitted node at publish time, the main pool publishes it. If
either watched generation moves before the signer's last check before BLS
(for the header, after the slashing-protection reservation), the header is
not signed. A BLS call already started is not stopped. For Gloas, a move
before the signer's entry check for the envelope drops the envelope; a move
after that check, or after it is signed, does not stop its publish. A
parent-capture fence that no longer holds signs no RANDAO. With no proposer
pool, the fence watches only the main generation. The proposer sync monitor
publishes health tiers for admitted proposer endpoints on the same one-epoch
interval. An empty list builds no proposer pool.

#### Server Options

| Flag | Default | Description |
|------|---------|-------------|
| `--metrics-port <PORT>` | `8080` | Prometheus metrics HTTP port (`/metrics`, `/health`, `/livez`, `/readyz`) |

#### Validator Options

| Flag | Default | Description |
|------|---------|-------------|
| `--graffiti <STRING>` | none | Block graffiti (max 32 bytes) |
| `--no-doppelganger-detection` | false | Disable doppelganger detection (enabled by default) |
| `--log-level <LEVEL>` | `info` | Log level: `trace`, `debug`, `info`, `warn`, `error` |
| `--log-format <FMT>` | `pretty` | Console output format: `pretty` (human-readable) or `json` (structured, for log aggregation). When the flag is absent, `RVC_LOG_FORMAT` sets the format. See OPERATOR_GUIDE §6. |
| `--enable-log-reload` | false | On `SIGHUP`, read `log_level` from the config file again and install it without a restart. Requires `--config`. A `RUST_LOG` value from startup and `--log-level` win over the file. See OPERATOR_GUIDE §2.1. |

#### Keymanager API Options

| Flag | Default | Description |
|------|---------|-------------|
| `--keymanager-enabled` | false | Enable the Keymanager API server |
| `--no-keymanager` | false | Disable Keymanager API (overrides config file) |
| `--keymanager-address <ADDR>` | `127.0.0.1:5062` | Keymanager API listen address |
| `--keymanager-token-file <PATH>` | `./keymanager-api-token.txt` | Bearer token file |
| `--remote-signer-url <URL>` | none | Web3Signer URL. At startup and then every 384 s, rvc loads the keys that this Web3Signer lists. See [With Remote Signer (Web3Signer)](#with-remote-signer-web3signer) |

#### gRPC Remote Signer Options

| Flag | Default | Description |
|------|---------|-------------|
| `--grpc-signer-url <URL>` | none | gRPC remote signer URL (e.g., `https://signer.example.com:50052`) |
| `--grpc-signer-tls-cert <PATH>` | none | Client TLS certificate for mTLS (required if URL set) |
| `--grpc-signer-tls-key <PATH>` | none | Client TLS private key for mTLS (required if URL set) |
| `--grpc-signer-tls-ca-cert <PATH>` | none | CA certificate for mTLS verification (required if URL set) |

All three TLS flags are required when `--grpc-signer-url` is set.

#### Security Options

| Flag | Default | Description |
|------|---------|-------------|
| `--strict-permissions` | false | Exit if slashing DB has unsafe file permissions |
| `--strict-slashing-semantics` | false | Reject null-root re-signs (strict EIP-3076) |

#### Timeout Options (seconds)

| Flag | Default | Description |
|------|---------|-------------|
| `--block-production-timeout` | 3 | Block production deadline |
| `--attestation-timeout` | 4 | Attestation fetch deadline |
| `--aggregate-timeout` | 2 | Aggregate fetch/submit deadline |
| `--duty-fetch-timeout` | 10 | Duty resolution deadline |

#### Secret Provider Options

| Flag | Default | Description |
|------|---------|-------------|
| `--secret-provider <NAME>` | none | Secret provider to use for loading validator keys (e.g., `gcp`) |
| `--gcp-project-id <ID>` | none | GCP project ID (required when `--secret-provider` includes `gcp`) |
| `--gcp-secret-prefix <PREFIX>` | `validator-key-` | Case-sensitive prefix the GCP secret id must start with; ids whose suffix is not a pubkey load with one warning. An empty prefix reads every secret of the project as a key |
| `--secret-refresh-interval <SECS>` | `0` | Interval in seconds to refresh keys from secret providers (0 = disabled) |

#### Tracing Options (OpenTelemetry)

| Flag | Default | Description |
|------|---------|-------------|
| `--tracing-endpoint <URL>` | none | OTLP endpoint (enables tracing when set) |
| `--tracing-exporter <KIND>` | `otlp` | Exporter: `otlp` or `gcp` |
| `--tracing-sample-rate <FLOAT>` | `0.01` | Head-based sampling ratio (0.0–1.0) |
| `--tracing-max-queue-size <N>` | `2048` | Max spans queued for export |
| `--tracing-max-export-batch-size <N>` | `512` | Max spans per export batch |
| `--tracing-service-name <NAME>` | `rvc` | OpenTelemetry `service.name` (Jaeger Service dropdown) |

#### Genesis Overrides (for custom networks)

| Flag | Description |
|------|-------------|
| `--genesis-time <UNIX_TS>` | Genesis time as Unix timestamp |
| `--genesis-validators-root <HEX>` | Genesis validators root (0x-prefixed hex) |

---

### `rvc voluntary-exit` - Submit a Voluntary Exit

```
rvc voluntary-exit [OPTIONS]
```

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `--pubkey <HEX>` | yes | - | Validator public key (hex, 0x optional) |
| `--keystore-path <PATH>` | yes | - | Keystore directory |
| `--password-file <PATH>` | yes | - | Password file |
| `--epoch <N>` | no | current | Exit epoch |
| `--confirm` | no | false | Skip confirmation prompt |
| `--beacon-url <URL>` | no | `http://localhost:5052` | Beacon node URL |
| `--slashing-db-path <PATH>` | no | none | Slashing DB path |
| `--network <NETWORK>` | no | `mainnet` | Network preset |
| `--genesis-validators-root <HEX>` | no | none | Override genesis root |
| `--log-level <LEVEL>` | no | `info` | Log level |

Example:
```bash
rvc voluntary-exit \
  --pubkey 0xabcd1234... \
  --keystore-path ./keystores \
  --password-file ./passwords.txt \
  --confirm
```

`rvc voluntary-exit` and `rvc prepare-exit` sign with the local keystore. They
are offline and are not doppelganger-gated. A voluntary exit is not a slashable
duty, and the command logs a warning when it signs. `prepare-exit` writes the
signed message to a file and does not broadcast it. `voluntary-exit` submits
the signed exit to the beacon node after `--confirm`.

- `--network` defaults to `mainnet`.
- The command refuses when the beacon node's genesis validators root does not match the local root.
- On a named network it refuses when the beacon node's Capella epoch or fork version does not match the preset. Custom networks are not checked against a preset, so use the name of the network if it has one.
- It refuses an explicit `--epoch` before the Capella fork epoch, and every explicit epoch when Capella is unscheduled (`u64::MAX`). On a named network it also refuses when the local clock is before Capella.

## Configuration File

Create a TOML file (see `config.example.toml`).

Gloas-scheduled networks need extra keys that this sample does not set. See
[gloas-upgrade.md](gloas-upgrade.md) for `[fork_schedule]`, the six Gloas
`*_DUE_BPS*` timing keys, the `SECONDS_PER_SLOT` → `SLOT_DURATION_MS` diff,
the `network = "custom"` devnet fragment, rollback status, and the remote-signer
gap. Pre-fork alerting rules and dashboard panels:
[gloas-observability.md](gloas-observability.md).

```toml
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing_protection.sqlite"
# allow_fresh_db = true   # only for genuine first deploy (prefer --init-slashing-db once)
metrics_port = 8080
network = "mainnet"
log_level = "info"

# Optional
# password_file = "./passwords.txt"
# graffiti = "rvc"
# doppelganger_detection = true

# Multi-BN failover
# beacon_nodes = ["http://bn1:5052", "http://bn2:5052"]

# Optional proposer pool. Admitted only when spec and genesis match the main
# pool. Empty builds no pool. No admitted proposer node uses beacon_nodes.
# The block fence watches that pool's revocation generation even when it is
# empty. Produce may still ask a node granted later. If either watched
# generation moves before the signer's last check before BLS, the block is
# not signed; a BLS call already started is not stopped.
# proposer_nodes = ["http://proposer:5052"]

# Keymanager API
# keymanager_enabled = true
# keymanager_address = "127.0.0.1:5062"
# keymanager_token_file = "./keymanager-api-token.txt"
# remote_signer_url = "https://web3signer:9000"

# gRPC remote signer (rvc-signer)
# grpc_signer_url = "https://signer.example.com:50052"
# grpc_signer_tls_cert = "./certs/client.pem"
# grpc_signer_tls_key = "./certs/client-key.pem"
# grpc_signer_tls_ca_cert = "./certs/ca.pem"

# Secret provider (tables last: a key below a table header belongs to it)
# [secret_provider]
# providers = ["gcp"]
# refresh_interval = 3600
#
# [secret_provider.gcp]
# project_id = "my-project"
# secret_prefix = "validator-key-"
```

CLI flags override config file values.

Unknown config keys fail startup. A key that is not a field of its table is an
error and names the key and the file.

### `[timing]` — duty deadlines (TOML only)

These keys have no CLI flags. Values are basis points of the slot duration
read from the beacon node's `/eth/v1/config/spec` as `SLOT_DURATION_MS`
(milliseconds). A legacy `SECONDS_PER_SLOT` spelling is still accepted and
converted (`seconds * 1000`). Deadline milliseconds are
`bps * slot_duration_ms / 10000`. On mainnet (12000 ms) the pre-Gloas
defaults are 3999 ms (attestation) and 8000 ms (aggregation).

Gloas keys parse and validate at startup so a devnet can change
`aggregate_due_bps_gloas` without a rebuild. Runtime selection is
`DeadlineSchedule::for_fork` (`>= Gloas` takes the Gloas set). Pre-Gloas
deadlines stay 3999 / 8000 ms on a 12 s slot. Full Gloas operator keys,
rollback status, and the remote-signer gap: [gloas-upgrade.md](gloas-upgrade.md).

Unknown keys under `[timing]` fail startup and name the offending key.

| Key | Default | Description |
|-----|---------|-------------|
| `attestation_due_bps` | 3333 | Attestation deadline (pre-Gloas) |
| `aggregate_due_bps` | 6667 | Aggregation deadline (pre-Gloas) |
| `attestation_due_bps_gloas` | 2500 | Attestation deadline after Gloas |
| `aggregate_due_bps_gloas` | 5000 | Aggregation deadline after Gloas (devnets may set 6667) |
| `sync_message_due_bps_gloas` | 2500 | Sync-committee message deadline after Gloas |
| `contribution_due_bps_gloas` | 5000 | Sync-committee contribution deadline after Gloas |
| `payload_due_bps` | 5000 | Payload deadline (Gloas) |
| `payload_attestation_due_bps` | 7500 | Payload attestation deadline (Gloas) |

```toml
[timing]
attestation_due_bps = 3333
aggregate_due_bps = 6667
attestation_due_bps_gloas = 2500
aggregate_due_bps_gloas = 5000
sync_message_due_bps_gloas = 2500
contribution_due_bps_gloas = 5000
payload_due_bps = 5000
payload_attestation_due_bps = 7500
```

### Validators file

`validators.toml` (`--validators-config`) uses the same unknown-key failure as
`config.toml`: startup names the key and the file, and
`enable` must be written `enabled`. A reload of that file refuses a
missing or zero `[defaults] fee_recipient`. There is still no reload trigger.
The keys are in [validators-config.md](validators-config.md).

When a proposer-config URL owns a field, a reload that repeats that field at
its baseline keeps the URL value in memory. The baseline is the live value
when the URL started owning the field. It can differ from the last saved file
when an `update_config` that was not saved came before that claim. A hand edit
that changes the field wins over the URL. The reload compares the file value
with the baseline, so it cannot tell an untouched field from an edit back to
the baseline: deleting `builder_proposals = false`, or deleting a
`[defaults] gas_limit` whose 30000000 fallback equals the baseline, keeps the
URL value. `set_default_graffiti` ends the URL ownership of the default
graffiti, also when it writes the remote bytes. A later reload thus takes the
graffiti from the file, and the remote graffiti does not come back.

## Password File Format

One entry per line. Comments (`#`) and blank lines are ignored, and a leading
`0x` prefix on a pubkey is stripped automatically.
rvc removes the whitespace at the start and at the end of each password. Do not
start or end a password with a space. See "Keystore passwords" in
`docs/keygen-guide.md`.

```
# Comments start with #
# Format: pubkey=password (one per line, 0x prefix stripped automatically)
abcd1234=mypassword
0x5678efgh=anotherpassword
```

### Wildcard default password

A line whose key is `*` sets a single default password applied to any keystore
that does not have its own `pubkey=password` line. This lets you decrypt many
keystores with one shared password while still overriding individual validators:

```
# Default password for every keystore...
*=mySharedPassword
# ...with a per-validator override for this one
0xabcd1234=differentPassword
```

The password for each keystore is resolved in this order:

1. a persisted keymanager import secret for that pubkey, under
   `<keystore_path>/.rvc.keymanager-secrets/0x<pubkey>` (file mode `0600`,
   directory mode `0700`), when that file is present — it wins over the
   password file;
2. the exact `pubkey=password` entry for that validator, if present;
3. otherwise the `*` wildcard entry, if present;
4. otherwise the keystore is skipped with a `No password found for public key …`
   warning.

A secret that is unreadable, has the wrong mode, or does not decrypt its
keystore aborts startup. The error names the file and does not print the
password. A secret with no keystore is a warning.

Startup also checks each key that has an import secret and did not load. If
the keystore of that key appeared, disappeared, or became valid or invalid
during startup, startup aborts with `keystore directory changed during boot`
and names the secret file. It also aborts if the secrets directory appeared
during startup. The usual cause is a copy into `keystore_path` that still runs.
Let the copy finish, then restart. Startup does not look for changes to a key
that loaded.

Existing password files that use only `pubkey=password` lines keep working
unchanged — the wildcard is purely additive.

> **Shared-secret blast radius:** the `*` password decrypts *every* keystore
> that lacks its own entry, so anyone who can read the password file effectively
> holds all of those un-overridden validator keys. Keep the file `chmod 600` and
> scope the shared password to a trust boundary you are comfortable with.

Set restrictive permissions: `chmod 600 passwords.txt`

## Supported Networks

| Network | Genesis Time | Genesis Validators Root |
|---------|-------------|------------------------|
| mainnet | 1606824023 | `0x4b363db9...` |
| sepolia | 1655733600 | `0xd8ea171f...` |
| holesky | 1695902400 | `0x9143aa7c...` |
| goerli | 1616508000 | `0x043db0d9...` |
| custom | must specify | must specify |

## Endpoints

### Metrics (default port 8080)

| Path | Description |
|------|-------------|
| `/metrics` | OpenMetrics 1.0.0 metrics (`application/openmetrics-text; version=1.0.0; charset=utf-8`) |
| `/health` | JSON diagnostic (`200` when ready, `503` otherwise). Same readiness predicate as `/readyz`. Not a Kubernetes probe. |
| `/livez` | Kubernetes liveness (always process-up) |
| `/readyz` | Kubernetes readiness |

`/health` and `/readyz` read the live state on each request. rvc is ready when
all of these items are true:

- At least one beacon node is live.
- At least one validator key is loaded.
- The slashing database is open.

A beacon node is live when its health score is above the limit and the last
sync check did not find it unreachable. A beacon node that is not in sync also
counts as live. The sync check runs one time per epoch. Thus, when all beacon
nodes stop, `/readyz` can take up to one epoch (about 6.4 minutes on mainnet)
to fail. When a beacon node starts again, `/readyz` can take the same time to
pass.

The gRPC healthz / DutyTracker listener is gone. Leftover `grpc_port` /
`grpc_address` keys fail startup. Point probes at `/health`, `/livez`, and
`/readyz` on this metrics port.

### Doppelganger liveness metrics

During the doppelganger window, rvc asks each admitted beacon node for the
liveness of each pending key. A live answer from any node wins. A not-live
answer counts only from a synced witness. Two counters show the answers that
did not count. Each has the label `endpoint`:

| Family | One increment for |
|--------|-------------------|
| `rvc_doppelganger_not_live_unwitnessed_total` | A liveness answer with a not-live entry from a node that was not a synced witness, or whose admission moved before the merge. A live entry in the same answer still counts. |
| `rvc_doppelganger_liveness_revoked_in_flight_total` | A liveness result that was dropped because the node was revoked while the request was in flight. A live answer is also dropped. |

A live answer from a node revoked in flight does not detect a doppelganger.
The decision record
[doppelganger-revoked-live-answer.md](decisions/doppelganger-revoked-live-answer.md)
gives the reasons.

### Container health check

The images do not install `curl`. Each rvc `HEALTHCHECK` runs the `health`
subcommand of its binary. The subcommand sends one `GET` and stops after 3 s.
It exits 0 on a 2xx status and 1 on any other result. It does not follow a
redirect and it does not use a proxy.

| Image | Command | Default `--url` |
|-------|---------|-----------------|
| `rvc` | `rvc health` | `http://127.0.0.1:8080/livez` |
| `rvc-signer` | `rvc-signer health` | `http://127.0.0.1:9101/metrics` |

Each health check has a start period of 300 s. During the start period, a
failed probe does not count, and the first passed probe marks the container
healthy. The probed listener starts late:

- rvc serves `/livez` only after it connects to a beacon node, loads and
  decrypts the keystores, and builds its services.
- rvc-signer serves `/metrics` only after it decrypts the keystores.

If a start takes more than 300 s (for example, many scrypt keystores, a slow
secret provider, or a slow beacon node), the container becomes unhealthy. An
orchestrator can then restart it in a loop. In that case, set a longer start
period, for example `docker run --health-start-period=600s` or
`start_period: 600s` in compose.

If you change the metrics address or port, give the same address to `--url`.
The probe trusts the process that answers on that address inside the
container's network namespace. In a Kubernetes pod with a sidecar, or with
`network_mode: host`, another process in the same namespace can own the port.

The `ethswarm-bn` image has a different health check. See
`crates/bn/cl-node/README.md`, "Container image".

### Keymanager API (default port 5062, when enabled)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/eth/v1/keystores` | List local keystores |
| POST | `/eth/v1/keystores` | Import keystores |
| DELETE | `/eth/v1/keystores` | Delete keystores |
| GET | `/eth/v1/remotekeys` | List remote keys |
| POST | `/eth/v1/remotekeys` | Import remote keys |
| DELETE | `/eth/v1/remotekeys` | Delete remote keys |

Requires bearer token authentication.

## Startup Sequence

1. Initialize logging and telemetry (if `--tracing-endpoint` set)
2. Validate CLI timeouts (must be > 0)
3. Load config file (or defaults) and merge CLI overrides
4. Open slashing protection database
5. Run integrity check on slashing DB
6. Apply strict slashing semantics (if `--strict-slashing-semantics`)
7. Check file permissions (if `--strict-permissions`)
8. Create beacon client and BnManager (multi-BN layer)
9. Validate genesis root against beacon node
10. Check beacon reachability and log beacon node version
11. Load validator keys from keystores
12. Load keys from secret providers (if `--secret-provider` configured)
13. Start periodic key refresh (if `--secret-refresh-interval` > 0)
14. Connect gRPC remote signer (if `--grpc-signer-url` configured). Failure is non-fatal and is not retried until the next process start.
    Then load the keys of the Web3Signer (if `--remote-signer-url` configured). Failure is non-fatal. The Web3Signer key refresh lists the keys again every 384 s.
15. Run doppelganger detection (if enabled, ~2 epochs). A quick restart can skip the window of a key: see [Restart and the doppelganger window](#restart-and-the-doppelganger-window)
16. Build services (signer, propagator, duty tracker, builder)
17. Start Keymanager API server (if enabled)
18. Start duty orchestrator (slot-by-slot validation)
19. Start gRPC and metrics servers

## Environment Variables

```bash
# Override log filter (takes precedence over --log-level)
RUST_LOG=debug rvc start

# Per-crate filtering
RUST_LOG=rvc=trace,rvc_bn_manager=debug rvc start
```

> For reading the log stream, `RUST_LOG` recipes with verified target names, the
> canonical field reference, following a `request_id` across the `:9000` signer hop, the
> healthy `info` heartbeat, and the file-more-verbose-than-console recipe, see the
> [Operator Guide](../plan/logging/OPERATOR_GUIDE.md).

### `RVC_ALLOW_NON_WAL_SLASHING_DB` (danger — durability escape hatch)

By default the slashing-protection SQLite DB **must** open in WAL journal mode.
If the underlying filesystem cannot support WAL (tmpfs, NFSv3, SMB, some FUSE
mounts), startup aborts with a `JournalMode` error rather than signing with a
weaker durability guarantee.

To override (temporary workaround only):

```bash
RVC_ALLOW_NON_WAL_SLASHING_DB=true rvc start -c config.toml
# same env var is honoured by rvc-signer
```

What this disables:

- The hard-fail that refuses a non-WAL journal mode.
- You still get `synchronous=EXTRA` (and macOS `fullfsync=ON`), but crash
  recovery after a host power loss is **degraded**. On shared/network storage,
  two processes can also more easily see inconsistent DB state.

Risk (same-key-two-places):

- Slashing protection only works if **one** process owns the DB and that DB
  survives restarts on durable local storage. Setting this flag to run on
  shared storage (NFS/SMB) does **not** make multi-host active-active safe —
  it only silences the WAL check. Running the same validator keys on two hosts
  (or two DBs) remains a double-sign risk regardless of this flag.
- Prefer moving the DB to a WAL-capable local volume instead of using the
  escape hatch in production.

### One slashing DB, one process

`rvc`, `rvc-signer` and each `rvc` command that opens the slashing DB (for
example `rvc slashing prune` and `rvc voluntary-exit`) take an exclusive lock
on `<db file>.lock` when they open it. `<db file>` is the canonical path of
the DB file, so a relative path, a symlink to the DB or to its directory, and a
symlink to a DB that does not exist yet all get the same lock. When another
process holds the DB, the open fails with "slashing protection database at ...
is in use", and the process does not read or write the DB. Stop the other
process first. To sign an exit while `rvc` runs, use
`POST /eth/v1/validator/{pubkey}/voluntary_exit` of the keymanager API.

A hard link is a second path to the same DB with its own lock file. Thus the
open is refused when the DB file, its `-wal` or its `-shm` has more than one
link. A hard-link backup (for example `cp -al` or rsnapshot) of a live DB
directory also makes a second link: remove it, and back up with a copy. A
SQLite `file:` URI is refused: give the file path.

The kernel releases the lock when the process stops, also after a crash or
`SIGKILL`, so a restart does not need a manual step. Do not delete the
`.lock` file. The `--disable-keystore-locking` flag does not disable this
lock. The lock is advisory. On a network filesystem it possibly does not see a
holder on a different host, which is one more reason to keep the DB on a
local volume.

### Schema v4 refusal

rvc v0.1.0 and v0.2.0 stored a slashing pubkey and a signing root as bare hex
(signer) or as the interchange text (import), and the v3 migration copied the
bare GVR of that release into each row. The first open by a later rvc writes
each pubkey, `signing_root` and `genesis_validators_root` in the canonical
form `0x` + lowercase hex (schema v4). Before the first change, it writes
`<db file>.bak-v4.<UNIX_TS>`. An interchange import also writes each pubkey
and `signing_root` in this form. It refuses a file with a pubkey that is not
48 bytes of hex or a `signing_root` that is not 32 bytes of hex. The error
names the record (`data[<i>]`, `signed_attestations[<j>]` or
`signed_blocks[<j>]`) and gives the length of the value, not its characters.

The open is refused in two cases. Then the DB stays at schema v3, rvc does not
start, and no backup is written. A restart changes nothing, and it does not
write a file.

- A `signing_root` or `genesis_validators_root` is not 32 bytes of hex. The
  error names the table, the row id, the pubkey and the column. See "A root
  that is not 32 bytes" below.
- One key has two **different** messages at one target epoch
  (`attestations`) or one slot (`blocks`). The error names the table, the two
  row ids, the pubkey, the epoch or slot, and the columns that differ.

Two different messages mean that the key signed twice for that epoch or slot,
probably once before and once after the upgrade. Look for a slashing of the
validator on a beacon chain explorer.

Both rows are slashing protection. Do not delete a row before step 3:

1. Stop rvc, and stop its restart policy.
2. Copy the DB file, for example
   `cp slashing_protection.sqlite slashing_protection.sqlite.before-v4`.
3. Put the two rows into watermarks, then delete the **second** row id of the
   error. That is the row that the migration was changing; it has a legacy
   form. In `sqlite3` on the stopped DB, with `<pk>` the pubkey of the error
   (it is `0x` + lowercase hex) and `<id>` the second row id:

   ```sql
   -- attestations: <S> = the larger source_epoch of the two rows, <T> = the target epoch
   INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('<pk>', 'att_source', <S>)
     ON CONFLICT(pubkey, watermark_type) DO UPDATE
     SET value = CASE WHEN value < 0 THEN value ELSE max(value, excluded.value) END;
   INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('<pk>', 'att_target', max(<S>, <T>))
     ON CONFLICT(pubkey, watermark_type) DO UPDATE
     SET value = CASE WHEN value < 0 THEN value ELSE max(value, excluded.value) END;
   DELETE FROM attestations WHERE id = <id>;
   ```

   ```sql
   -- blocks: <N> = the slot
   INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('<pk>', 'block', <N>)
     ON CONFLICT(pubkey, watermark_type) DO UPDATE
     SET value = CASE WHEN value < 0 THEN value ELSE max(value, excluded.value) END;
   DELETE FROM blocks WHERE id = <id>;
   ```

   The watermarks refuse each message that either row refused, so the delete
   removes no protection. The statements never lower a watermark: a stored
   negative `value` is a value of 2^63 or more, and they keep it.
4. Start rvc. The migration continues with the next row.

A root that is not 32 bytes: stop rvc and copy the DB file as in steps 1 and 2.
In `sqlite3`, run the statement of the column in the error, with `<table>` and
`<id>` from the error:

```sql
-- signing_root: NULL is an unknown root. It refuses each new signature at
-- that epoch or slot, so it keeps the protection of the row.
UPDATE <table> SET signing_root = NULL WHERE id = <id>;
-- genesis_validators_root: give the row the root of its chain, for example
-- the value of metadata.genesis_validators_root with `0x` before it.
UPDATE <table> SET genesis_validators_root = '0x<64 hex digits>' WHERE id = <id>;
```

### `keystore_path` / `slashing_db_path` must travel together

These two paths are **independently settable** in config and CLI:

| Setting | Default | Role |
|---------|---------|------|
| `keystore_path` / `--keystore-path` | `./keystores` | EIP-2335 keys + process lock (`<keystore_path>/.rvc.lock`) + deletion denylist + doppelganger marker + record of completed doppelganger windows (`.rvc.doppelganger_windows`). Must be a persistent, writable volume (compose: `/data/keystores` on `rvc-data`) |
| `slashing_db_path` / `--slashing-db-path` | `./slashing_protection.sqlite` | EIP-3076 signing history |

Footgun — **copied data-dir deployments**:

- A common ops mistake is to rsync/snapshot only the keystore directory (or only
  the DB file) onto a new host. Keys without their slashing history re-sign
  already-broadcast messages → **slashable**. History without the matching keys
  is useless and can mask the real risk when keys are restored later from a
  different path.
- Keep both on the **same durable volume** and treat them as one unit when
  migrating, restoring, or cloning a validator. Never run the same keys on two
  live hosts.
- On Unix, startup logs a **warning** when the two paths resolve to different
  filesystems (`st_dev` differs). Heed that warning: it often means one path is
  on ephemeral storage (container layer, tmpfs) while the other is on a mount.

Recommended layout:

```toml
keystore_path = "/var/lib/rvc/keystores"
slashing_db_path = "/var/lib/rvc/slashing_protection.sqlite"
```

## Shutdown

Send `SIGINT` (Ctrl+C) or `SIGTERM` for graceful shutdown. The client will:
1. Stop the duty orchestrator
2. Close beacon node connections
3. Persist slashing DB state
4. Shut down metrics and gRPC servers

Doppelganger detection exits `12` without a signal, and only after a
write and its fsync have succeeded. Before any signing, startup pre-allocates a
fixed-size `.rvc.doppelganger_record` in the keystore directory and fsyncs
it. The file starts as `not-detected`. On detection the process overwrites
that file in place and fsyncs it. An in-place overwrite does not allocate a
new directory entry. On copy-on-write or thin storage (btrfs, ZFS, thin LVM)
it can still allocate a new block. It also writes
`.rvc.doppelganger_detected` in the keystore directory
and, when that directory is not the parent of `slashing_db_path`, the same
marker beside the slashing database. The running liveness loop writes the
record, the keystore marker and that fallback marker on each attempt, as the
shutdown drain does. Each path has its own blocking thread and a 5 s
timeout. A path whose earlier write still runs gets no new write in that
attempt. The loop requests exit 12 after each path returns or times out and
at least one path is durable. Until one of those writes succeeds the
process stays up and refuses every new signature. Each failed path logs one
error line with its path and its error. It increments
`rvc_doppelganger_marker_write_failures_total` one time. One attempt can add
up to 3. From the moment of
detection, new signatures are refused. A slashable signature is checked
again after its slashing-protection row is reserved and before the BLS call.
That check is the admission boundary. It is not atomic with the BLS call.
If detection landed before that check, the BLS call is not made and the
reserved row stays. Detection after that check does not stop the BLS call. The
call, including a request to a remote signer, can still return within the sign
timeout.
A non-slashable signature that passed its check before detection can still
finish inside that timeout. A false positive stops every validator this
process runs. If a secret-provider refresh waits for a keystore import, the
shutdown drain stops that refresh after 0.5 s and continues.

The marker is written in the validator data directory (the keystore
directory). The file records the detected public keys, the epoch, and the
time. `keystore_path` must be a persistent, writable volume. In the shipped
compose file that is `/data/keystores` on the `rvc-data` volume. With
detection enabled, startup refuses to run (exit 1) when that directory is not
writable, when the slashing database directory is a different directory and
cannot take a test write, and when the fixed-size detection record cannot be
pre-allocated.
The latch cannot be guaranteed without that file. The next start reads the
marker and the record before a signer or the keymanager API is built and
exits 12 again when the marker is present or the record is `detected`.
Restart-skip and a keymanager import cannot skip the forward window while a
marker is present, and a `detected` record stops boot before any key is
registered. A file that cannot be read, a symlink or FIFO at that
path, or a file that is not valid also refuses to start.

Clear it only after the other instance is no longer signing these keys. The
refusal log prints this command with the absolute keystore and database
paths of the process that refused. Each path is in single quotes. If a path
is not valid UTF-8 or has a control character, the log gives no command, and
you type each path yourself. The
command takes the keystore lock and refuses while a process holds it. A
validator client started with `--disable-keystore-locking` holds no
`.rvc.lock`, so the command cannot see that process. Stop it before
clearing. The command also resets `.rvc.doppelganger_record` in place to
`not-detected`. The next start runs a full forward window and does not
restart-skip. That forced window covers every key that the start loads, except
a key with an unfinished keymanager import. That key runs its own full window.
rvc removes `.rvc.doppelganger_force_window` when a key finishes a window, no
covered key is still in its window, and no detection occurred. The first key to
finish does not clear it for the others.
If you delete a covered key mid-window through the keymanager API, the file
stays until a window completes. If none completes, the next start runs a full
window again.
A key that has no beacon index cannot finish a forward window. It keeps
`.rvc.doppelganger_force_window` until it gets an index and finishes a window.

When the database is in the keystore directory, `--slashing-db-path` has no
effect, so one command fits both layouts:

```bash
rvc doppelganger clear-detection \
  --datadir /var/lib/rvc/keystores \
  --slashing-db-path /var/lib/rvc/slashing_protection.sqlite \
  --confirm
```

If shutdown wrote a fallback marker beside the slashing database, pass that
database too. Otherwise the next start still exits 12.

```bash
rvc doppelganger clear-detection \
  --datadir /var/lib/rvc/keystores \
  --slashing-db-path /var/lib/rvc/slashing_protection.sqlite \
  --confirm
```

If the keystore and database directories differ, the drain also writes the
marker beside the database as `.rvc.doppelganger_detected.<db file name>`.
The file records the keystore path. Earlier releases used the name
`.rvc.doppelganger_detected` there. Nothing writes that name now. Boot stops
while either file exists. The database path must be the only name of the
database: no symlink and no `..` in the directory path, and one hard link for
the database file. Else boot stops with exit code 1. For a bare file name,
the marker is in the working directory.
`clear-detection --slashing-db-path <db>` removes only the owned file that
belongs to `--datadir`. Give `--datadir` with the same path as the validator
client, because the file records that path. It keeps a file that belongs to
another keystore and prints its path and owner. If the command cannot read or
parse the owned
file, if the file records no owner, or if a legacy file exists, the command
stops and prints the path. Stop each validator client whose slashing
database is in that directory. Make sure that its validators do not run in
another place. Remove the file. Run the clear command for each of those
clients before it starts again. Do not install an older release until you
clear the detection.
Before you remove a legacy file, make sure that no client uses that
directory as its keystore directory. A keystore marker has the same name.

Deleting only `.rvc.doppelganger_detected` by hand leaves a detected
`.rvc.doppelganger_record` in place. The next start still exits 12, and that
deletion does not force a fresh window.

`clear-detection` resets a detected record in place. It replaces a record
that does not parse when the record is a regular file. The command refuses a
symlink, directory, or FIFO at the record path. The error names the path,
and the marker stays. Stop the process. Remove that path. Run the command
again:

```bash
rm /var/lib/rvc/keystores/.rvc.doppelganger_record      # a symlink or a FIFO only
rmdir /var/lib/rvc/keystores/.rvc.doppelganger_record   # an empty directory only
rvc doppelganger clear-detection \
  --datadir /var/lib/rvc/keystores \
  --slashing-db-path /var/lib/rvc/slashing_protection.sqlite \
  --confirm
```

Do this only for a symlink, directory or FIFO at the record path. Examine a
directory that is not empty before you remove it. A valid `detected` record
is reset by the command. Deleting that file by hand skips the force-window
file.

systemd should not restart this exit:

```
Restart=on-failure
RestartPreventExitStatus=12
```

Docker Compose `restart: unless-stopped` cannot exclude one exit code. The
process stays up and refuses signing until a write and its fsync have
succeeded, then exits 12. A restarted container finds that record or marker
and exits 12 again, which is why `keystore_path` has to survive the restart.

`SIGINT`, `SIGTERM`, or cancellation after a write and its fsync have
succeeded exits 12. The drain overwrites the pre-allocated record first,
then tries the keystore marker and the fallback marker. Durability is that
completed fsync, including the directory fsync after a marker rename. A
later rewrite failure still exits 12 and does not retry. Reading the file
back is not enough: a `pwrite` that reached the page cache and then failed
to fsync is not durable, and neither is an unreadable file. The drain retries
with a back-off up to 30 s after tasks have been joined, and does not exit
0 or 16, until a write returns success. `SIGKILL`, or any stop that does
not let that first fsync finish, loses the latch: the next start has no
durable record and can give the detected key a fresh window. On
copy-on-write or thin storage (btrfs, ZFS, thin LVM), an overwrite can fail
with `ENOSPC`. The drain then retries the write. Do not send `SIGKILL` during
a retry. The metrics server does not run during the
drain, so `rvc_doppelganger_marker_write_failures_total` is not served then.
Watch the logs for the up-front line "will not exit until a detection record
is durable". Do not stop the node after that line
appears until it exits 12. Boot
still reads the files and refuses a detected record or a marker before a
signer is built and again after the keystore lock. A panic in a registered
task while the latch is set takes the same path. The counter counts each
failed path of each attempt, in the running loop and in the drain. A second `SIGINT` or `SIGTERM` does not force an exit
while the drain waits for a durable record. The process exits 12 only after
a write and its fsync return success.

### Restart and the doppelganger window

With doppelganger detection on, a key does not sign until its doppelganger
window ends. At a start, rvc skips the window of a key only when both of these
conditions are true:

- The slashing database has an attestation of the key that is not more than 2
  epochs old.
- `.rvc.doppelganger_windows` in the keystore directory says that the key
  completed a window.

Each other key runs a full window. This includes a keystore that you copied into
the directory by hand, and a new key of a secret provider, of the gRPC remote
signer or of the Web3Signer. (A start in epoch 0 of a confirmed genesis has no window. rvc
does not record such a key, so the first restart after epoch 0 runs a full
window.)

rvc writes the file again in each epoch and when a key completes its window. The
file is not valid, and each key runs a full window, when one of these conditions
is true:

- The file is missing, damaged or unreadable, or another version wrote it.
- rvc was stopped for more than 2 epochs (about 13 minutes on mainnet).
- The file belongs to another slashing database or another chain. If you copy
  the keystore directory to another host and import the slashing history there,
  the file does not skip a window.

The file names only keys that rvc has the right to sign for. In each slot, rvc
takes out a key that is disabled: `enabled = false` in the validators file, a
slashed validator, a key of a `DELETE` that failed, or an import that still
waits. Another client can sign for such a key, and rvc does not look for that
after the window. Thus, when you enable the key later and restart rvc, the key
runs a full window. A beacon node outage and `--disable-attesting` do not take
a key out.

A key also leaves the file when you delete it, when you import it again, and when
a start does not load it. A start with `--no-doppelganger-detection` removes the
file. If rvc cannot write the file, it logs a warning and continues. The only
effect is a full window at the next start.

It is safe to delete the file while rvc is stopped. Do not write or copy it.
If you copy the slashing database together with the keystore directory, the copy
also skips the window. Stop the first client before you start the copy.

### An import hold that ends late

An imported key stays disabled for 2 epochs (`doppelganger_hold_until` in the
validators file). Its doppelganger window is longer, so the key usually waits for
the window and not for this hold. The hold can end later than the window when rvc
cannot write the validators file, or when the wall clock steps back.

When the hold ends more than 60 seconds after the window, rvc starts a new window
for the key and logs this warning with the public key and the time since the window
(`window_age`):

`doppelganger: the import hold ended long after the window of the key; the key runs a new window before it signs`

The time that the computer sleeps counts. rvc also starts a new window when it
cannot measure the time, and when the wall clock stepped back or moved more than 60
seconds since the end of the window.

The key signs nothing until the new window ends, also no voluntary exit. No action
is necessary for the key. Repair the cause: the error
`doppelganger re-enable was not persisted; retrying` shows that rvc cannot write
the validators file. The error
`doppelganger: the import hold stays, because the key cannot leave the record of completed windows`
shows that rvc cannot write or remove `.rvc.doppelganger_windows` in the keystore
directory. rvc tries again each second.

rvc also takes the key out of that record before it loads an imported or refreshed
key. When it cannot, it refuses the key, because a later start could skip the window.
It then changes no file and no row of the key. The answer of the import, or the log for
a refreshed key, says
`the key cannot leave the record of completed doppelganger windows`. The log also names
the file in the error
`cannot remove the key from the record of completed doppelganger windows`. Make the
keystore directory writable, or remove the file, and import the key again. A key from a
secret provider or from the Web3Signer is tried again at the next refresh.

### A key import whose client disconnects

`POST /eth/v1/keystores` can lose its client (a timeout, a closed connection)
before it sends its answer. With detection on, the keystore that rvc imports at that moment is
then on disk and loaded, but **disabled**. rvc does not enable it in this run and
logs this warning with the public key:

`imported key is disabled: the client disconnected before the import finished; restart rvc to enable the key`

1. Restart rvc. The key runs a full doppelganger window and then signs. This is
   also true when the window of the import ended before the restart, because rvc
   does not record the window of a disabled key.
2. Send the keystores that came after this one in the request again. rvc did
   not import them.

A second import of the disabled key gives `duplicate` and does not enable it. Do
not load the key into another validator client while rvc has it: the two clients
could sign with the same key.

## Example Configurations

### Single Beacon Node (Testnet)

```bash
rvc start \
  --beacon-url http://localhost:5052 \
  --keystore-path ./keystores \
  --password-file ./passwords.txt \
  --network holesky \
  --log-level debug
```

### Multi-BN Production Setup

```bash
rvc start -c config.prod.toml \
  --beacon-nodes http://bn1:5052,http://bn2:5052,http://bn3:5052 \
  --strict-permissions \
  --strict-slashing-semantics \
  --log-level info
```

### With Remote Signer (Web3Signer)

```bash
rvc start \
  --keymanager-enabled \
  --remote-signer-url https://web3signer:9000 \
  --keymanager-address 127.0.0.1:5062
```

At startup, rvc lists the keys of the Web3Signer once (`GET /api/v1/eth2/publicKeys`) and signs for
each listed key through that Web3Signer. These keys go through the same startup steps as keystore
keys: doppelganger detection (when it is on), the validator-store registration and slashing
protection. rvc does not load a listed key in these cases:

- The key is on the deletion denylist (a key that `DELETE /eth/v1/keystores` deleted).
- A keystore, a secret provider or the gRPC remote signer already gives the key. The log line
  `Web3Signer key is already loaded from another source` names it.
- The entry is not a valid BLS public key.

The list request times out after 12 s, and rvc does not follow a redirect. If the list request fails, rvc logs `Failed to list the keys of the Web3Signer; no Web3Signer key is
loaded` at `error` level and starts without these keys. The line `Loaded the keys of the Web3Signer`
gives the counts when the list succeeds.

#### Keys added to the Web3Signer after startup

rvc lists the keys of the Web3Signer again every 384 s (one epoch of 32 slots of 12 s). The first
list of this refresh is 384 s after startup. You do not have to restart rvc for a key that you add to
the Web3Signer. The refresh loads each listed key that no keystore, secret provider, gRPC signer or
Keymanager import gives, with these steps:

- Doppelganger detection (when it is on): the key does not sign until its doppelganger window
  ends. In this run, the window has no restart skip and no epoch-0 bypass, as for a key that the
  Keymanager API imports. rvc writes no doppelganger hold for the key, so a restart during the
  window starts a new full window, as for each key with no record of a completed window (see
  [Restart and the doppelganger window](#restart-and-the-doppelganger-window)).
- The validator-store registration and slashing protection, as at startup.

The refresh does not load a key that is on the deletion denylist, a key that `DELETE
/eth/v1/remotekeys` removed after rvc started, or an entry that is not a BLS public key. Thus a key
that you delete through the Keymanager API does not come back until the next start, also when the
Web3Signer still lists it. The line `Loaded new keys of the Web3Signer` gives the number of keys
that a refresh loaded. If a list request fails, rvc logs `Failed to list the keys of the Web3Signer; the next refresh tries
again` at `warn` level and keeps the keys that it has. Thus, when the list failed at startup, the
next successful refresh loads the keys.

The refresh does not remove a key. A key that you remove from the Web3Signer stays in rvc until the
next start, and its sign requests fail.

An `http://` URL needs `RVC_REMOTE_SIGNER_ALLOW_INSECURE=true`, as for a Web3Signer key that the
Keymanager API imports. The host allowlist (`--remote-signer-allowed-hosts`) and the private-address
check apply only to `POST /eth/v1/remotekeys`, not to this operator-set URL.

The Keymanager API lists these keys with `readonly: true` and refuses to delete them, because the
next start loads them again. This applies also to the keys that the refresh loads. `DELETE
/eth/v1/remotekeys` and `DELETE /eth/v1/keystores` give the message `read-only: loaded from the
Web3Signer of --remote-signer-url; remove the key from that Web3Signer, or remove the flag, and
restart the validator client`. To stop signing for such a key, remove the key from the Web3Signer
(or remove `--remote-signer-url`) and restart rvc. Keys that `POST /eth/v1/remotekeys` imports are
not affected.

### With GCP Secret Manager

```bash
# Requires building with --features gcp-secret
rvc start -c config.toml \
  --secret-provider gcp \
  --gcp-project-id my-gcp-project \
  --gcp-secret-prefix validator-key- \
  --secret-refresh-interval 3600
```

The GCP secret id must start with the configured prefix (case-sensitive); a
secret whose id only contains the prefix is not loaded. A secret whose id ends
with `-password` is not a key: it is the password of a keystore secret.

If two fleets share a project, do not let the prefix of one fleet start with the
prefix of the other fleet. For example, `validator-key-` also loads the secrets
of `validator-key-b-`, and then two fleets sign with the same keys.

An empty prefix reads every secret of the project as a key, and rvc logs a
warning at startup. rvc does not start with a prefix that no GCP secret id can
have, for example a prefix with a space.

### With OpenTelemetry Tracing

```bash
rvc start -c config.toml \
  --tracing-endpoint http://localhost:4318 \
  --tracing-sample-rate 0.1
```

For GCP Cloud Trace (requires `--features gcp-trace`):

```bash
rvc start -c config.toml \
  --tracing-exporter gcp \
  --tracing-sample-rate 0.01
```

The `gcp` exporter sends OTLP/HTTP to the Cloud Telemetry API
(`https://telemetry.googleapis.com/v1/traces`). It ignores `--tracing-endpoint`.
It uses Application Default Credentials (ADC). It finds the project ID in this
order: `GCP_PROJECT`, `PROJECT_ID`, `GCP_PROJECT_ID`, the `quota_project_id` of
the ADC file, and the metadata server. It sets the `gcp.project_id` resource
attribute.

Operator changes from v0.8.0 (the exporter used the Cloud Trace API before):

1. Enable the Telemetry API in the destination project:
   `gcloud services enable telemetry.googleapis.com`.
2. Keep the Cloud Trace API (`cloudtrace.googleapis.com`) enabled in the
   destination project. If it is disabled, Google discards the trace data.
3. Grant `roles/telemetry.tracesWriter` to the application principal on the
   destination project.
4. Grant `roles/serviceusage.serviceUsageConsumer` to that principal on the
   quota project.
5. For user ADC credentials, set a quota project:
   `gcloud auth application-default set-quota-project <project>`.
6. Set `GCP_PROJECT` when the destination project is not the ADC quota project.
7. The exporter keeps the OpenTelemetry span attribute names. The resource
   attributes (`service.name`, `service.version`, `network.name`) now stay in
   the OTLP resource, not in the label map of each span. Examine your Cloud
   Trace filters and dashboards after the upgrade.

#### Local Jaeger v2 (docker compose `tracing` profile)

Bare `docker compose up` stays on `rvc` + `rvc-signer` only. Jaeger v2 is
opt-in behind `profiles: ["tracing"]`. Compose publishes host-local OTLP/HTTP
`:4318` and the UI on `127.0.0.1:16686`. The operator recipe below does not
start a second stack: `scripts/trace-e2e.sh --part 2` brings up that Jaeger,
then host `bin/rvc` and `bin/rvc-signer` with `OTEL_TRACES_SAMPLER_ARG=1.0`.

Four-step recipe (executed 2026-10-03 against part 2 on develop
`8fab00400df79c4f111ec69e8e7cb4d633295710`, release binaries, `TRACE_E2E_KEEP=1`):

```bash
TRACE_E2E_KEEP=1 ./scripts/trace-e2e.sh --part 2
```

The run printed `trace-e2e: part 2 ok` and wrote
`target/trace-e2e/spans.json` (Jaeger `GET /api/traces?service=rvc&limit=50`)
before tearing the stack down.

1. **A warn line that carries a `trace_id`.** From the part-2 `rvc.log`:

   ```text
   trace_id=90bbcb5135671861a60ac8e363070de8 span_id=7b557055a7f8b910 2026-10-03T14:31:20.490491Z  WARN slot.process{slot=0 epoch=0}:slot.phase.aggregation{time_into_slot=8003}:aggregation.produce{slot=0 validator_index=0 pubkey=0x97f1d3a731...db22c6bb aggregation.fork="electra"}:sign.selection_proof{duty=aggregate}: rvc_signer: Signing failed pubkey=0x97f1d3a731...db22c6bb error=signing rejected locally (no remote contact): raw-root signing is not supported for gRPC remote signers; use TypedSigner::sign_block / sign_attestation / etc. signing_type="selection_proof"
   ```

2. **That id in Jaeger.** While the part-2 stack was still up:

   ```text
   GET http://127.0.0.1:16686/api/traces/90bbcb5135671861a60ac8e363070de8
   ```

   returned the trace (32853 bytes; `traceID` `90bbcb5135671861a60ac8e363070de8`).
   After the script's flush, the same id is in `target/trace-e2e/spans.json`
   (96 spans, process `serviceName` values `rvc` and `rvc-signer`).
   `./scripts/assert-trace-continuity.sh target/trace-e2e/spans.json` exited 0.

3. **Phase breakdown with `time_into_slot`.** Same trace in that Jaeger
   document (tag on the span, duration in microseconds):

   | Span | `service.name` | `time_into_slot` |
   |---|---|---|
   | `slot.phase.block` | `rvc` | 2 |
   | `slot.phase.attestation` | `rvc` | 4003 |
   | `slot.phase.aggregation` | `rvc` | 8003 |
   | `slot.process` | `rvc` | (root span; duration 8009223) |

   `slot.phase.payload_attestation` is present on `rvc` and has no
   `time_into_slot` tag (pre-Gloas; the phase does not stamp).

4. **Signer span under `rvc-signer`, distinct from `rvc`.** In the same
   trace, `signer.v2.sign_attestation_data` has process `serviceName`
   `rvc-signer` (spanID `83d1dab614c8e6ad`, duration 5562 µs). The VC side of
   the hop is `sign.grpc_remote_typed` on `rvc`. Jaeger `GET /api/services`
   during the run listed `jaeger`, `rvc`, and `rvc-signer`. The signer log
   carried the same id on `grpc.sign` / `otel.name="signer.v2.sign_attestation_data"`.

> **Warning:** Compose binds the Jaeger UI to `127.0.0.1:16686` only. Do not
> republish `16686` on all interfaces. Remote access needs an SSH tunnel
> (e.g. `ssh -f -N -o ExitOnForwardFailure=yes -L 127.0.0.1:16686:127.0.0.1:16686 …`) or an authenticated reverse proxy.

**4317 by design:** OTLP/gRPC port `4317` is **not** published. Use
OTLP/HTTP on `4318` only. Do not set `COLLECTOR_OTLP_ENABLED` — that is a
Jaeger v1 env trap; v2 enables OTLP by default.

Tear down with `docker compose --profile tracing down` (or plain
`docker compose down` after stopping).

#### Dev/demo tail sampling (`tracing-tailsample` profile)

Head sampling decides keep or drop when the root span is created. The
`"Missed attestation deadline"` warn
(`crates/vc/rvc/src/orchestrator/coordinator/mod.rs`, `warn_if_attestation_overrun`
at line 977, `warn!` at line 981) fires seconds later. A head sampler cannot
go back and keep a trace it already dropped. Collector-side tail sampling
can: it holds the trace briefly, then decides.

This is a **dev/demo topology, not a production recommendation**. A
production sampler needs a load-balancing tier so every span of one trace
lands on the same collector, plus durable storage. That topology is out of
scope. In-process tail sampling is not added. ADR-005's
`DEFAULT_TRACING_SAMPLE_RATE` stays **`0.01`**. The `tracing` profile's
`OTEL_TRACES_SAMPLER_ARG=1.0` is unchanged. Volume context for a 1.0 head
rate is `plan/tracing-2026-08-06/spans-per-slot.md` (TRC-1f); that
measurement does not move the default.

The profile uses the same pinned image as `jaeger`
(`cr.jaegertracing.io/jaegertracing/jaeger:2.11.0`, digest
`sha256:b585df1b6299bbbd16bf7c679da30389349736e4b6bc8f4f500142a75bf26ca8`).
That image's `components` list includes the `tail_sampling` processor, so
the stack does not add `otel-collector-contrib`. Config is
`config/jaeger/tail-sampling.yaml`. `docker compose up` and
`docker compose --profile tracing` do not start this service and do not
change the other services.

Do not combine `--profile tracing-tailsample` with `--profile tracing`.
Both publish `127.0.0.1:16686` and `127.0.0.1:4318`. OTLP/gRPC `4317` stays
unpublished. The service is DNS-aliased as `jaeger` on `rvc-net`, so the
compose endpoint `http://jaeger:4318` reaches it when the `tracing` profile
is off.

Policy (any match keeps the trace):

| Trace | Decision |
|---|---|
| Contains a span event named `Missed attestation deadline` | keep 100% |
| Contains any span with status `ERROR` | keep 100% |
| Anything else | keep 10% (`sampling_percentage: 10`) |

The 10% figure is this collector's remainder rate. It is not the ADR-005
head rate. `tracing-opentelemetry` records the warn as that span event
only when a span is current; a warn with no current span is a log line
only and this processor never sees it. `decision_wait` is 20s so spans
that arrive later in the slot are present before the decision.

```bash
docker compose --profile tracing-tailsample up -d jaeger-tailsample
```

UI and query: `http://127.0.0.1:16686`. OTLP/HTTP: `http://127.0.0.1:4318`.
Tear down with `docker compose --profile tracing-tailsample down`.

Same-run check on 2026-10-04 against the pinned image (one OTLP/HTTP
export, then `decision_wait`). Both trace ids sit in the 10% policy's
drop bucket, so a keep is the event or status policy:

| Trace | Id | Jaeger `GET /api/traces/{id}` |
|---|---|---|
| Span event `Missed attestation deadline` | `9e3779b97f4a7c15d1b54a32d192ed02` | 200, event present |
| No warn event, status unset | `3c6ef372fe94f82ad1b54a32d192ed01` | 404, trace not found |

The same export also sent an `ERROR`-status trace
(`daa66d2c7ddf743fd1b54a32d192ed00`, kept) and one remainder-bucket trace
with no warn and no error (`4e115049ec25924cd1b54a32d192ed1f`, kept). The
collector counted 4 traces received, 3 sampled, 1 not sampled
(`otelcol_processor_tail_sampling_global_count_traces_sampled_total`).

### With gRPC Remote Signer (rvc-signer)

```bash
# Start rvc-signer first
rvc-signer serve \
  --keystore-dir ./signer-keystores \
  --password-file ./signer-password.txt \
  --tls-cert ./certs/server.pem \
  --tls-key ./certs/server-key.pem \
  --tls-ca-cert ./certs/ca.pem \
  --listen-address 0.0.0.0:50052

# Then start rvc pointing to the signer
rvc start -c config.toml \
  --grpc-signer-url https://signer.example.com:50052 \
  --grpc-signer-tls-cert ./certs/client.pem \
  --grpc-signer-tls-key ./certs/client-key.pem \
  --grpc-signer-tls-ca-cert ./certs/ca.pem
```

---

## `rvc-signer` — Remote BLS Signing Server

Standalone gRPC signing server for key isolation. Keeps validator keys on a dedicated machine while `rvc` handles duty orchestration and slashing protection.

### `rvc-signer serve` — Start the Signing Server

```
rvc-signer serve [OPTIONS]
```

#### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--config <PATH>` | none | TOML configuration file |
| `--listen-address <ADDR>` | `127.0.0.1:50052` | gRPC listen address |
| `--keystore-dir <PATH>` | none | Directory containing EIP-2335 keystore files |
| `--password-file <PATH>` | none | Password file for all keystores (required) |
| `--tls-cert <PATH>` | none | Server TLS certificate (PEM) |
| `--tls-key <PATH>` | none | Server TLS private key (PEM) |
| `--tls-ca-cert <PATH>` | none | CA certificate for client authentication (PEM) |
| `--backend <TYPE>` | `basic` | Signing backend: `basic` or `dvt` (requires `dvt` feature) |
| `--metrics-address <ADDR>` | `127.0.0.1:9101` | OpenMetrics 1.0.0 listen address (`GET /metrics`. Other paths get `404`.) |
| `--reload-interval <SECS>` | `30` | Keystore hot-reload interval (0 to disable) |
| `--dry-run` | false | Validate configuration and exit |
| `--insecure` | false | Allow starting without TLS (NOT recommended for production) |

The configuration file of `rvc-signer` has the sections `[signer]`, `[signer.dvt]` and `[signer.http]`. An unknown key in these sections stops the start, and the message names the key. The signer ignores other sections, but it reads `[fork_schedule]`. On `hoodi` and `sepolia`, an empty `[fork_schedule]` uses the Gloas pair of the preset, as in rvc (see [gloas-upgrade.md](gloas-upgrade.md)). Set `network` on a Hoodi or Sepolia signer: without it, the signer assumes `mainnet` and logs a warning, and a `hoodi`, `holesky` or `sepolia` genesis validators root stops the start. It logs a warning for a key of `[signer]` at the top level.

TLS is required by default. The server refuses to start without `--tls-cert`, `--tls-key`, and `--tls-ca-cert` unless `--insecure` is explicitly set.

#### DVT Options (requires `--features dvt`)

| Flag | Default | Description |
|------|---------|-------------|
| `--dvt-peers <ADDR,ADDR,...>` | none | Comma-separated DVT peer addresses |
| `--dvt-threshold <N>` | none | Threshold for signature reconstruction |
| `--dvt-index <N>` | none | This node's share index |
| `--dvt-timeout <MS>` | `2000` | Per-peer RPC timeout in milliseconds |

### `rvc-signer split-key` — Split Key into Shares (requires `--features dvt`)

Splits a BLS secret key into Shamir shares stored as EIP-2335 keystores.

```
rvc-signer split-key [OPTIONS]
```

| Flag | Required | Description |
|------|----------|-------------|
| `--keystore <PATH>` | yes | Source EIP-2335 keystore |
| `--password <STRING>` | no | Source keystore password |
| `--password-file <PATH>` | no | Source keystore password file |
| `--threshold <N>` | yes | Threshold (t) for Shamir secret sharing |
| `--shares <N>` | yes | Total number of shares (n) to generate |
| `--output-dir <PATH>` | yes | Output directory for share keystores |
| `--output-password <STRING>` | one of the two | Password for output share keystores |
| `--output-password-file <PATH>` | one of the two | Password file for output share keystores |

Example:

```bash
# Split a key into 3 shares with threshold of 2
rvc-signer split-key \
  --keystore ./validator.json \
  --password-file ./password.txt \
  --threshold 2 \
  --shares 3 \
  --output-dir ./shares \
  --output-password-file ./share-password.txt
```

Use `--password-file` and `--output-password-file`, with mode `0600`. Other
users can see a password on the command line in the process list, and the shell
can save it in its history. An output password that is empty after EIP-2335
processing is refused.

#### Replace shares that have an empty password

`v0.8.0` and earlier releases wrote share keystores with an empty password if you
gave no output password. Anyone who can read `--threshold` of these shares can
rebuild the validator key.

> **Warning:** If someone can have read or copied `--threshold` old shares, exit
> the validator now. New shares do not help, because a new split keeps the same
> validator key. The exposed key can cause a slashing until the validator is
> withdrawable.

To exit, use `rvc voluntary-exit` with the original keystore.

If no one can have read that many old shares, replace them:

1. Split the key of each validator in the keystore directory again. Use a new, empty
   output directory for each validator, and the same `--threshold` and `--shares` as
   before. Use one strong output password for all of them, because `split-key` has no
   minimum length.
2. Stop all `rvc-signer` nodes. Never run the old and the new cluster at the same
   time, because they can sign two different messages for one duty.
3. On each node, move every old share file out of the keystore directory. Then copy
   the new shares of the node into it:
   - Give each node the share number that it had before, for each validator.
   - `split-key` always writes `keystore.json`. Give the share of each validator its
     own name, for example `<pubkey>.json`.
   - Copy one `share-meta.json`. It applies to all shares in the directory, so they
     must all have the same share number, `--threshold` and `--shares`.
4. Keep the slashing database (`signer-slashing.db`) of each node. Its default place
   is the parent of the keystore directory, so do not move that directory. Do not
   use `--init-slashing-db`.
5. On each node, write the new password to the password file, with mode `0600`.
   One password opens all shares in the keystore directory.
6. Start all nodes. Shares of two splits do not work together.
7. Delete the old shares and their backups.

If the original keystore is gone, make it again from the mnemonic with
`rvc-keygen existing-mnemonic` (see `docs/keygen-guide.md`). Do not load that
keystore in a validator client, and do not deposit again.

### DVT Multi-Node Setup

```bash
# Node 1
rvc-signer serve \
  --backend dvt \
  --keystore-dir ./shares/node1 \
  --password-file ./password.txt \
  --tls-cert ./certs/node1.pem \
  --tls-key ./certs/node1-key.pem \
  --tls-ca-cert ./certs/ca.pem \
  --listen-address 0.0.0.0:50052 \
  --dvt-peers node2:50052,node3:50052 \
  --dvt-threshold 2 \
  --dvt-index 0

# Node 2 and Node 3 similar with their own shares and index
```

An unreachable peer is not a startup failure. `rvc-signer` logs one warning per configured peer (`DVT peer configured, not yet reachable`) and keeps serving; `rvc_dvt_peer_ready{peer}` is 0 until the first successful RPC to that address, then 1. A misconfigured peer is fatal: a missing allow-list entry, or an empty SNI hostname when TLS is on, still aborts startup.

### gRPC Services

| Service | RPC | Description |
|---------|-----|-------------|
| `SignerService` | `Sign` | Produce BLS signature over a 32-byte signing root |
| `SignerService` | `ListPublicKeys` | List all available public keys |
| `SignerService` | `GetStatus` | Check readiness, backend type, key count |
| `PeerSignerService` | `PartialSign` | DVT partial signature for threshold signing |

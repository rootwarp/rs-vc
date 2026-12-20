# Decision record: one metrics library

- Status: accepted
- Date: 2026-12-12
- Issue: #1405
- Epic: #1342
- Measured at: `6a6abb2f77c7392809c7814951b59307e69736e0`
- Rechecked at: `84a81c3864c674cc0be8daf9c3c3ca8f73b51a4c`

The lead approved option (b) on 2026-12-12.
This record does not move a call site.

Library convergence is complete.
Follow-ups 1 to 5 are done, and no manifest and no `Cargo.lock` entry names `prometheus`.
`prometheus-client` is the only metrics library.
`crates/tools/architecture-tests/tests/metrics_library.rs` fails if `prometheus` returns.
Follow-up 6 (#1658) is done too: each validator-client process owns its registry, and no global registry exists.
The text below describes the tree at the measured commits, before the convergence.

`crates/bn/cl-node` arrived in `d7f58fc8`.
It names neither `prometheus` nor `prometheus-client`.
`crates/tools/vc-bn-e2e` arrived in `84a81c38`.
It names neither library.
The counts below are unchanged.

## Context

The monorepo serves metrics from two libraries.

The validator client uses `prometheus` 0.14.0.
The workspace requirement is `prometheus = { version = "0.14", default-features = false }`.
`Cargo.lock` pins 0.14.0.

The beacon node uses `prometheus-client` 0.25.2.
The workspace requirement is `prometheus-client = "0.25.1"`.
`Cargo.lock` pins 0.25.2.

`libp2p` 0.58.0 is built with the `metrics` feature.
`libp2p-metrics` is git revision `6c5a10b4102a7a04f56d6cf65ea58eeff929cefa`.
`gossipsub::Behaviour::with_metrics` takes `&mut prometheus_client::registry::Registry`.
The production call is in `crates/bn/cl-p2p/src/gossip/ignore_all.rs`.
`crates/bn/cl-p2p/src/gossip/config.rs` sets `max_never_subscribed_topics` to 0.
That revision of gossipsub registers 30 families on that registry: 7 gauges, 19 counters, and 4 histograms.

`crates/common/` does not use either library.
A beacon-node crate cannot depend on `crates/vc/metrics`.
That crate is the validator-client registry, and the layer rule forbids the edge.

## Census

### Wire

`prometheus` 0.14 encodes Prometheus text 0.0.4.
Its `TEXT_FORMAT` constant is `text/plain; version=0.0.4`.
The validator client adds the charset.
`crates/vc/metrics/src/server.rs` and `crates/vc/signer-server/src/metrics.rs` send `text/plain; version=0.0.4; charset=utf-8`.
A counter's name is the name the author registered.
The author includes `_total`.
The `# TYPE` line uses that same name.
Sample lines use that same name.

`prometheus-client` 0.25.2 encodes OpenMetrics 1.0.0.
`crates/bn/svc-runtime/src/telemetry.rs` sets the content type to `application/openmetrics-text; version=1.0.0; charset=utf-8`.
The encoder appends `_total` to every counter sample, including a name that already ends in `_total`.
The `# HELP` line and the `# TYPE` line use the registered name, without that suffix.
The exposition ends with `# EOF`.
A `u64` counter value is encoded as an integer.
No registration in this repository sets a unit, so the encoder adds no unit suffix.
`prometheus` is built with `default-features = false`, so the process collector is off.
The only `Collector` implementation is `BudgetMetrics` in `crates/bn/cl-chain/src/persist/budget.rs`.

### Validator client

`rvc-metrics` lives at `crates/vc/metrics`.
`crates/vc/metrics/src/lib.rs` keeps one process-global `REGISTRY`.
`register_metric` returns the stored handle when the name, the type, the help, and the labels match.
Three direct dependencies name the `prometheus` crate: `rvc-metrics`, `crates/vc/signer-server`, and `crates/vc/secret-provider`.

These crates depend on `rvc-metrics`: `bin/rvc`, `crates/vc/beacon`, `crates/vc/block-service`, `crates/vc/bn-manager`, `crates/vc/duty-tracker`, `crates/vc/keymanager-api`, `crates/vc/metrics`, `crates/vc/rvc`, `crates/vc/secret-provider`, `crates/vc/signer`, `crates/vc/signer-server`, and `crates/vc/slashing`.
`crates/vc/keymanager-api` defines no family.
`bin/rvc` calls `init_metrics`.
`crates/vc/rvc` serves the global registry.

Production code declares 97 metric constructors.
Those sites use 93 distinct names.
One name is a second family: `rvc_signer_rejections_total` is on the global registry and again on the signer registry.
The family count is 94: 55 counters, 20 gauges, and 19 histograms.

Three names are declared twice on the global registry.
Registration is idempotent, so each name is one family.
The names are `rvc_bn_capability_state` (`crates/vc/bn-manager` and `crates/vc/beacon`), `rvc_produce_block_fee_recipient_penalty_total` (`crates/vc/bn-manager` and `crates/vc/block-service`), and `rvc_signer_slashing_tx_hold_duration_ms` (`crates/vc/metrics/src/definitions.rs` and `crates/vc/signer`).

`crates/vc/metrics/tests/metric_name_stability.rs` pins 80 names.
Thirteen production names are outside that pin.
Three are in `crates/vc/secret-provider/src/metrics.rs`.
Ten are on the signer registry in `crates/vc/signer-server/src/metrics.rs`: six families that exist in every signer build, and four DVT families.
`rvc_dvt_peer_ready` is in the pin and is also on the signer registry.

`crates/vc/signer-server` owns a second registry.
It is per process, not the global `REGISTRY`.
The listen address is `127.0.0.1:9101`.
The same text encoder and the same content type serve it.

Production code calls `with_label_values` 178 times.

| Crate | Production calls |
| --- | ---: |
| `crates/vc/rvc` | 50 |
| `crates/vc/signer-server` | 41 |
| `crates/vc/signer` | 31 |
| `crates/vc/bn-manager` | 22 |
| `crates/vc/secret-provider` | 12 |
| `crates/vc/block-service` | 9 |
| `crates/vc/slashing` | 7 |
| `crates/vc/metrics` | 3 |
| `crates/vc/duty-tracker` | 2 |
| `crates/vc/beacon` | 1 |

The files that construct or serve these families are 3,268 lines.
That count is `crates/vc/metrics/src/lib.rs`, `crates/vc/metrics/src/server.rs`, `crates/vc/metrics/src/definitions.rs`, `crates/vc/metrics/tests/metric_name_stability.rs`, `crates/vc/signer-server/src/metrics.rs`, `crates/vc/signer-server/src/dvt/peer_ready.rs`, and `crates/vc/secret-provider/src/metrics.rs`.
A later diff is the edited lines of those files.
It is not this line count.

### Beacon node

Files that name `prometheus-client` or `prometheus_client`:

| Crate | Files | Rust files | Lines in those rust files |
| --- | ---: | ---: | ---: |
| `crates/bn/cl-p2p` | 31 | 30 | 37,283 |
| `crates/bn/cl-chain` | 12 | 11 | 14,222 |
| `crates/bn/svc-runtime` | 10 | 8 | 4,885 |
| `crates/tools/devnet-probe` | 7 | 6 | 4,447 |
| `crates/bn/cl-verify` | 6 | 5 | 2,726 |
| `crates/bn/cl-store` | 3 | 2 | 1,227 |
| `crates/tools/testkit` | 3 | 2 | 608 |
| `crates/bn/cl-discv5` | 2 | 1 | 111 |

The eight crates sum to 74 files.
The issue counted about 73, with 9 files in `crates/bn/svc-runtime`.
This tree has 10 there: 8 rust files, `Cargo.toml`, and `README.md`.
The 65 rust files are 65,509 lines.
That is the size of the files, and the later diff is the edited lines.
`crates/tools/architecture-tests` names the crate once, in a dependency pin, and serves nothing.
`crates/bn/cl-api` has no `prometheus-client` import.
Its `metrics_port` is 9105, and `crates/bn/svc-runtime` serves that port.

Direct `prometheus-client` dependencies: `crates/bn/svc-runtime`, `crates/bn/cl-store`, `crates/bn/cl-discv5`, `crates/bn/cl-chain`, `crates/bn/cl-verify`, `crates/bn/cl-p2p`, `crates/tools/devnet-probe`, and `crates/tools/testkit`.
The testkit dependency is optional, behind the `soak` feature.

`crates/bn/svc-runtime/src/lifecycle.rs` builds two registries for each process.
`Hooks::registry` uses the prefix `ethswarm`.
`Hooks::unprefixed` has no prefix.
Both are encoded on `GET /metrics`.
`RuntimeMetrics::register` runs on the prefixed registry.
The five families are `rpc_requests` (counter), `rpc_inflight` (gauge), `acl_denied` (counter), `ready` (gauge), and `log_lines_dropped` (counter).
On the wire the prefix makes `ethswarm_rpc_requests_total` and the other four names.

Production registrations on `hooks.unprefixed`:

`crates/bn/cl-p2p` registers 23 families of its own, and gossipsub registers 30 more.
The 23 are 16 counters and 7 gauges.
There is no histogram of our own.
The counters are `p2p_gossip_handoff`, `p2p_gossip_verdicts`, `p2p_conn_budget_exceeded`, `rpc_timeouts`, `rpc_invalid_data`, `p2p_goodbye_sent`, `p2p_goodbye_received`, `rpc_rate_limited`, `rpc_inbound_unsupported`, `rpc_column_unrequested`, `rpc_column_sidecars_answered`, `rpc_inbound_streams_refused`, `rpc_block_lookup_failures`, `queue_dropped`, `p2p_dial_failures`, and `p2p_ledger_feed_dropped`.
The gauges are `p2p_gossip_stream_open`, `p2p_status_valid_peers`, `rpc_outbound_inflight`, `rpc_column_answers`, `rpc_column_answer_bytes`, `rpc_block_window_gap_slots`, and `p2p_peers`.
Scrape tests assert the OpenMetrics shape, for example `# TYPE p2p_conn_budget_exceeded counter` and the sample `p2p_conn_budget_exceeded_total`.

`crates/bn/cl-discv5` registers `discv5_table_evictions` from `process::serve`.
`process::main` calls that serve path.

`crates/bn/cl-chain` probe mode registers on the caller's registry.
`serve` passes `hooks.unprefixed`, so those families are on `/metrics`.
With no disk-floor watcher, the budget collector encodes four families: `chain_disk_budget_bytes`, `chain_disk_budget_cap_bytes`, and `chain_disk_budget_reached` (gauges), and `chain_disk_budget_refusals` (counter).
The collector can also encode `chain_disk_free_bytes` and `chain_disk_floor_reached` when a floor watcher is present.
`ProbeService::open` passes no watcher.
`probe_column_dropped` is a counter.
The ingest queue adds `probe_column_queue_dropped` and `probe_column_stored` (counters) and `probe_column_buffer_bytes` and `probe_column_buffer_alert` (gauges).
That is 9 families on the probe scrape: 4 counters and 5 gauges.

`crates/tools/devnet-probe` passes its own registry into the same probe open path.
It encodes that registry to read `probe_column_dropped_total` for its report.
It does not open a second `/metrics` listener.

Update 2026-12-20: #1503 deleted probe mode, its families, and the `serve` command of `crates/tools/devnet-probe`.

Families that exist and are not on a production `/metrics` response:

`crates/bn/cl-verify` registers two gauges, `verify_pubkey_feed_lag_epochs` and `verify_pubkey_feed_lag_alert`, on a private registry.
`metrics_registry` is public.
`/metrics` of cl-verify encodes that registry after the memory series.

`crates/bn/cl-store` can register seven families.
Five gauges and one counter are `store_follower_*`.
`store_reopen_attempts` is a counter.
No caller invokes those `register` methods.

`FcuMetrics` (three counters) and `NewPayloadMetrics` (one counter family) are registered from tests.
The chain service does not construct those clients.

`crates/tools/testkit` registers ten `head_lag_*` gauges on its own registry when the `soak` feature is on.
`Monitor::metrics` encodes that registry to a string.

Production `get_or_create` calls: 40 in `crates/bn/cl-p2p`, 8 in `crates/bn/cl-chain`, 3 in `crates/bn/cl-discv5`, and 2 in `crates/bn/cl-verify`.
The sum is 53.
`crates/tools/devnet-probe` adds 3 calls, all in tests.

### Dashboards, alerts, documents, and scrape tests

The repository has no Grafana dashboard JSON and no `PrometheusRule` file.
The `schemaVersion` hits are image manifests.

`docs/gloas-observability.md` holds the alert text.
The eight alerts are `RvcForkNextActivationUnscheduled`, `RvcForkNextActivationSoon`, `RvcForkCurrentIdAbsent`, `RvcPtcSubmissionRateLow`, `RvcPtcDutiesDropped`, `RvcBnCapabilityIncapable`, `RvcSignerRejections`, and `RvcValidatorSlashed`.
Each expression uses a sample name (`rvc_fork_current_id`, `rvc_*_total`, or `rvc_bn_capability_state`).

Operator documents that name `rvc_` metrics: `docs/gloas-observability.md`, `docs/devnet-testbed.md`, `docs/running-guide.md`, `docs/validator-perf.md`, `docs/decisions/doppelganger-revoked-live-answer.md`, and `docs/releases/UNRELEASED.md`.
Older files under `docs/releases/` and under `plan/` record history.
A convergence pull request leaves those historical files as they are.

`scripts/devnet_report.py` and `scripts/devnet_scorecard.py` parse Prometheus text.
A `# EOF` line is a comment, and both parsers skip it.
A counter `# TYPE` name that differs from the sample name becomes a second family.
The samples stay under the sample name, and the scorecard marks that family untyped when no `# TYPE` uses the sample name.
`scripts/devnet_report.py` does the same unless the sample name is the `# TYPE` name.

The parser fixtures under `scripts/tests/fixtures/` are hand-written text 0.0.4.
The counter fixtures use one name on the `# TYPE` line and on the sample.
The fixture names are `rvc_metrics__start.txt`, `rvc_metrics__end.txt`, `rvc_metrics__end_blocked.txt`, `rvc_metrics__end_k8_absent.txt`, `rvc_metrics__ok.txt`, five `scorecard_metrics__` files, `soak_metrics__pass.txt`, and the `k8_metrics__` files.
Those files are parser input.
They stay valid while the parsers accept text 0.0.4.

Rust scrape assertions that name the content type are in `crates/vc/metrics/src/server.rs` and `crates/vc/signer-server/src/metrics.rs`.
Beacon-node tests assert OpenMetrics `# TYPE` lines and `_total` samples.
`crates/vc/metrics/tests/metric_name_stability.rs` gathers names through the `prometheus` registry.

## Decision

### Choice

Use option (b).

Move the validator client onto `prometheus-client` through a new crate under `crates/common/`.
Keep gossipsub on the registry it already requires.
Remove the `prometheus` crate when nothing in the workspace names it.

Option (a) cannot remove `prometheus-client`, because `with_metrics` requires that registry.
A bridge would keep both crates, and it would re-encode 30 families, including 4 histograms whose buckets gossipsub chooses.
Option (a) would also change the beacon-node scrape, which is the larger served surface, from OpenMetrics to Prometheus text.

Option (c) keeps both crates.
A facade that emits one encoding has already chosen (a) or (b), and then it adds types.
`cl-p2p` still needs the concrete `prometheus_client::Registry` for gossipsub.

The beacon node already uses a registry per process.
The signer already uses a second registry.
The remaining process-global registry is `REGISTRY` in `crates/vc/metrics`.
Replacing that global is a later set of pull requests, after the library swap.
The swap can keep a process-wide registry behind the current `define_*` functions, so the 178 `with_label_values` call sites stay until those later pull requests.

### Option (a)

Move each beacon-node family onto `prometheus`, give each process its own registry, and bridge gossipsub.

The per-process registries already exist.
`Hooks` is one pair per process.
The bridge is the new piece.
`with_metrics` writes straight into a `prometheus_client::Registry`.
A bridge that copies samples at scrape time has to read those 30 families back out.
Histogram buckets, labels, and any exemplar would have to be copied into `prometheus` types.
The `prometheus-client` crate stays in the graph for as long as the `metrics` feature of `libp2p` stays.

The served wire would change on every beacon-node `/metrics`.
The content type would become Prometheus text 0.0.4.
`# EOF` would disappear.
A counter whose `# TYPE` line is the base name today would carry `_total` on that line once the name is registered in `prometheus`, because that library does not append the suffix itself.
The tests that expect `# TYPE p2p_conn_budget_exceeded counter` and the sample `p2p_conn_budget_exceeded_total` would change.
The `ethswarm_` prefix is `Registry::with_prefix`.
The `prometheus` registry has no matching prefix, so each runtime name would be prefixed at registration.

The 65 rust files that mention the crate are 65,509 lines.
The edit is the 53 production `get_or_create` calls, each `register`, and the encoder in `crates/bn/svc-runtime`.
`crates/bn/cl-p2p` is 30 of those rust files and 37,283 of those lines.
One pull request cannot carry that crate and stay under 1,800 gross lines.
A split by module (transport, req/resp, gossip bridge, service) is at least four pull requests, plus the probe collector, the runtime encoder, and the discv5 counter.
After that work, both libraries remain.

The layer rule allows the bridge in a crate under `crates/common/`.
Both libraries are external.
No beacon-node crate has to depend on a validator-client crate.
The rule is satisfied, and the tree still has two metrics libraries.

### Option (b)

Move the validator client onto `prometheus-client`.
Put the shared types in a new crate under `crates/common/`.
That crate depends on `prometheus-client` only.

The public surface of `rvc-metrics` stays for the first code change.
`define_*` still returns a handle with `with_label_values`, `inc`, `set`, `observe`, and `get`.
Counter registration strips one trailing `_total` before it calls `prometheus-client`.
The sample line stays `rvc_attestations_total`.
The `# HELP` line and the `# TYPE` line use `rvc_attestations`.
Gauge names and histogram names are unchanged, because the encoder appends a suffix only for counters.
The content type of the validator scrape and of the signer scrape becomes `application/openmetrics-text; version=1.0.0; charset=utf-8`.
The body gains a `# EOF` line.
Integer counter values stay integers.
Histogram bucket bounds can render with a decimal because the encoder uses `dtoa`.
`scripts/devnet_report.py` parses `le` as a float, so `1` and `1.0` are the same value.
A string snapshot of a `# TYPE` line or of a bucket label is the line that changes.

The alert expressions and the operator documents name samples.
Those strings stay if registration strips `_total`.
The eight alerts need no expression edit for the suffix.
A document that shows a `# TYPE` line or the content type is updated in the pull request that changes that line.
`docs/releases/UNRELEASED.md` is updated in that same pull request when it states the exposition format.
Historical release notes and `plan/` stay historical.

The parser fixtures stay.
The parsers learn that a counter `# TYPE` of `name` owns samples `name_total`, in the pull request that changes the live encoder.
Until that parser change, a live scrape still yields samples under `name_total`, and the family type on that sample name is untyped.

`crates/vc/metrics/tests/metric_name_stability.rs` gathers through `prometheus`.
That test moves to the OpenMetrics encoding in the encoder pull request.
The 80 pinned names stay the sample names.

The direct `prometheus` dependencies are three crates.
Their family files are 3,268 lines, and the diff is the encoder and the type imports, not a rewrite of every `with_label_values` call.
The 178 call sites move only when a crate leaves the process-global registry.

Gossipsub stays on `with_metrics`.
There is no bridge.
After the three crates stop naming `prometheus`, the workspace can drop that crate.
`prometheus-client` remains, which is the library `libp2p` already requires.

Per-process registries are a second step.
The signer registry is already separate.
The validator global registry becomes a registry owned by the process, then a registry passed into each crate.
The order is one crate per pull request: `crates/vc/duty-tracker`, `crates/vc/beacon`, `crates/vc/slashing`, `crates/vc/block-service`, `crates/vc/secret-provider`, `crates/vc/bn-manager`, `crates/vc/signer`, `crates/vc/signer-server`, and `crates/vc/rvc`.
The table above is the production `with_label_values` count for each.
`crates/vc/rvc` is 50 calls in 26 files.
`crates/vc/bn-manager` is 22 calls, and `manager.rs` is large, so that pull request is split again if the gross diff reaches 1,800 lines.

The layer rule holds.
The new crate sits under `crates/common/` and depends on an external crate.
Validator-client crates depend on it.
Beacon-node crates already depend on `prometheus-client` and may later depend on the same common crate.
No beacon-node crate depends on a validator-client crate.
No validator-client crate depends on a beacon-node crate.

### Option (c)

Keep both libraries behind a facade in a new crate under `crates/common/`.

The facade can live in that layer.
Both dependencies are external, and the layer rule allows them.
The facade does not remove either crate.
`cl-p2p` still passes a `prometheus_client::Registry` into `with_metrics`, so the concrete type stays visible.

A facade with its own method set rewrites the 178 validator `with_label_values` calls and the 53 beacon-node `get_or_create` calls.
A facade that only re-exports both libraries changes no call site and leaves two encodings, two content types, and the `_total` rule.
A facade that encodes one format is option (a) or option (b), plus the facade types.

Two registries would still be served if both backends stay live.
`crates/bn/svc-runtime` encodes every registry with one content type.
A mixed process cannot send Prometheus text and OpenMetrics on one response.

### Follow-up pull requests

Each follow-up stays at or under 1,800 gross lines.
The migration exception does not apply.
These pull requests are a refactor, and they do not use a `Migrated-From` trailer.
The lead accepted this record on 2026-12-12.
Follow-ups 1 to 4 say `Part of #1405`, and follow-up 5 closes it.
Follow-up 6 says `Part of #1658`, and its last pull request closes #1658.

1. Add the crate under `crates/common/`.
   It owns the registry newtype, the OpenMetrics encoder, the content type, the `with_label_values` handles, and the counter-name strip of one trailing `_total`.
   Tests pin a counter sample, the `# TYPE` line, the content type, and `# EOF`.
   No validator crate moves in this pull request.

2. Point `crates/vc/metrics` at that crate.
   Keep `REGISTRY` and the `define_*` signatures.
   Update the server content type, the server test, and the gather path in `crates/vc/metrics/tests/metric_name_stability.rs`.
   Leave the 80 pinned sample names in place.
   Teach `scripts/devnet_report.py` and `scripts/devnet_scorecard.py` the counter `# TYPE` rule in this same pull request.
   If that gross diff reaches 1,800 lines, the parser edit is the next pull request and it merges before this encoder is released.

3. Move `crates/vc/signer-server` off `prometheus`, including the `:9101` registry and the DVT families.
   `crates/vc/signer-server/src/metrics.rs` is 1,413 lines.
   If the gross diff reaches 1,800, the DVT families move in the following pull request.

4. Move `crates/vc/secret-provider/src/metrics.rs` the same way.
   The file is 158 lines.

5. Delete the `prometheus` workspace dependency and its `Cargo.lock` entries.
   This waits until no crate names it.
   This pull request closes #1405.

6. Replace the process-global registry with a registry argument, one validator crate per pull request, in the order listed under option (b).
   Split a crate whose diff reaches 1,800 lines.
   `crates/vc/rvc` and `crates/vc/bn-manager` are the crates that may need that split.
   #1658 tracked this work, and it is complete for each crate in that list.
   The crate has a `<Crate>Metrics` struct of handles, and `register(&Registry)` builds it.
   The constructors of the crate take that struct.
   `ProcessMetrics` in `crates/vc/rvc/src/metrics.rs` registers the struct of each crate once, on one `Registry`.
   `bin/rvc` builds it at startup, and gives it to `run`, or to the exit and slashing commands.
   `serve_metrics_on` takes the registry that it serves.
   A unit test registers on a `Registry::new()` of its own.
   `BeaconMetrics` is the one declaration of `rvc_bn_capability_state`.
   `BnManagerMetrics` registers it and holds the handles, because the manager builds the pool clients and writes the same family.
   `bin/rvc` takes the handles of its exit clients from the same struct.
   `BnManagerMetrics` also declares `rvc_bn_health_tier` and `rvc_bn_admitted`, which `crates/vc/metrics/src/definitions.rs` declared before.
   `crates/vc/signer-server` registers the slashing and gate families on a private registry that `:9101` does not serve, because `rvc_signer_rejections_total` is also a family of the `:9101` registry.
   `BlockServiceMetrics` is the one declaration of `rvc_produce_block_fee_recipient_penalty_total`, because `crates/vc/bn-manager` never incremented its copy.
   `KeySourceManager` and `RefreshService` of `crates/vc/secret-provider` each take the struct, and `crates/vc/rvc` gives the two the same handles.
   `RvcMetrics` in `crates/vc/rvc/src/metrics.rs` declares each family of that crate, and the families that `crates/vc/metrics/src/definitions.rs` declared before.
   That file now holds label vocabularies only, and `init_metrics` is gone.
   `TaskExecutor::new` takes `&RvcMetrics`, and `KeymanagerDeps` takes the `rvc_attesting_enabled` gauge.
   The last pull request removed the statics, the global registry, and the functions that declared a family on it.

A later pull request may point a beacon-node crate at the shared encoder.
That pull request is optional.
The single library does not depend on it.
One beacon-node crate per pull request, and the served names stay.

## Consequences

The served beacon-node scrape stays OpenMetrics, including gossipsub.
The validator scrape and the signer scrape change content type, gain `# EOF`, and keep counter sample names by stripping one `_total` at registration.
`# TYPE` and `# HELP` for those counters use the base name.
Dashboards are not in this repository.
The eight alerts keep their sample names.
Operator documents that quote a `# TYPE` line or the content type change with the encoder pull request.

`prometheus` left the workspace with follow-up 5.
`prometheus-client` stays.
Follow-up 6 (#1658) replaced the process-global validator registry with one registry for each process.

What a metric measures does not change.
A family that is defined and not scraped today stays unscraped.
Wiring `crates/bn/cl-store` or the engine-client metrics onto `/metrics` is a separate issue.
The cl-verify registry is on `/metrics` (#1948).

# svc-runtime

The bootstrap every ETH Swarm service process runs: config and method ACL, the service socket,
JSON tracing through a bounded stderr writer, loopback `/metrics`, `sd_notify` and the SIGTERM
drain. The crate docs (`src/lib.rs`) describe each module.

## The config file

A deployed binary reads `/etc/ethswarm/<service>.toml` through `Config::load_root_owned`. The
file is read only if root owns it and every directory on its path, and the service user can
write none of them (`owned::read_root_owned`, the walk that `m2a-session` also uses). The
network is `network` (pinned) or `network_dir` (a devnet's directory). Each of cl-chain,
cl-discv5, cl-p2p, cl-api, cl-store and cl-engine reads its own table (`[chain]`, `[discv5]`,
`[p2p]`, `[api]`, `[store]`, `[engine]`) with `Config::section`, and a table of another service
is refused.

## A service with its own accept loop

`run_with` serves a `Services` value through tonic's own accept loop. cl-engine checks each
peer's UID at the accept and caps its connections, so it has its own loop. It calls
`run_server` instead: the same socket, `/metrics`, `READY=1`, `STOPPING=1` and drain, around the
server it gives.

Each connection closes in two steps (`ipc::linger`), in both loops: the server ends its side after
the last frame, then waits up to 2 s for the client to close. A drain deadline that finds only such
connections is a clean stop. Without the wait, a client that
writes a WINDOW_UPDATE at that moment gets a broken pipe and loses the frames it has not read yet.

## Two registries on `/metrics`

`Hooks::registry` has the prefix `ethswarm_` and holds the runtime's own metrics.
`Hooks::unprefixed` holds the service's metrics whose names readers outside the service fix,
such as `topic_msg_sent_counts` or `p2p_goodbye_received_total`. `/metrics` serves both, in
that order, with one `# EOF`.

## Memory of the cgroup

`run_server` starts a watcher (`src/memory.rs`) for each service. Every 5 s it reads
`memory.current`, `memory.events` and `memory.stat` of the service's own cgroup v2 directory:

| Metric | Value |
|---|---|
| `ethswarm_memory_watch_up` | 1 if the last read of all files was good, 0 if not or if the watcher is off |
| `ethswarm_memory_last_read_timestamp_seconds` | the Unix time of the last good read of all files |
| `ethswarm_memory_current_bytes` | `memory.current`, page cache included |
| `ethswarm_memory_anon_bytes` | `anon` of `memory.stat`: the heap and the stacks |
| `ethswarm_memory_file_bytes` | `file` of `memory.stat`: the page cache |
| `ethswarm_memory_events_total{event}` | `high`, `max`, `oom`, `oom_kill` |
| `ethswarm_memory_alert{level}` | `warn` (1.5 GiB) and `page` (1.8 GiB), only for cl-chain |
| `ethswarm_memory_alert_off` | 1 if the levels of cl-chain are off, else 0. Only for cl-chain |

A change of the alert level gives one log line. Without cgroup v2 (macOS, a v1 host) the watcher
is off, with one log line, and only `ethswarm_memory_watch_up` is there, with
`ethswarm_memory_alert_off` for cl-chain. A file that is missing, has a bad value or does not answer within 2 s also gives one line,
and the other metrics keep their last values. None of this stops the service.

The levels use `memory.current`, so a large page cache of MDBX can raise them. `anon` and `file`
show which of the two it is. A soak run decides whether the levels change (#1916).

- systemd makes a new cgroup at each start of a unit, so the counters start at 0 again. An
  `oom_kill` that ended the service is in the journal, not in these counters.
- Under `cl-node launch` and in the container image, all services are in one cgroup. The values
  are then the sum of all of them, and the alert levels of cl-chain are off.
- cl-verify has its own bootstrap. It serves `/metrics` through `memory::serve`, with these
  metrics and the pubkey feed lag gauges, on port 9107 (`--metrics-port`).

## Logging when the writer cannot start

`telemetry::try_init_tracing_with` starts one `log-writer` thread that owns stderr. The first
call settles the process's logging. If that thread cannot start:

- no subscriber is installed, so nothing is logged;
- the panic hook drops each panic's message (counted in `ethswarm_log_lines_dropped_total`)
  instead of writing it to stderr, so no thread ever blocks on a stalled stderr. If another
  subscriber is already the global default, its owner's panic hook is left in place;
- `run` returns `RuntimeError::LogWriter` before binding anything, and `exit_code` makes it
  `EXIT_NO_LOG_WRITER` (71, `EX_OSERR`);
- the binaries (`cl-p2p`, `cl-discv5`, `m2a-session`, `devnet-probe`) call
  `init_binary_tracing` and exit 71 at once.

Nothing is written to stderr on this path, because stderr may be the reason the thread could
not start. An owner that would rather run without logs calls `try_init_tracing` itself first
and carries on past `TracingInitError::WriterUnavailable`. Later calls, `run`'s included, then
find logging settled and go on.

Calls are serialized, and the first one holds the others until its panic hook is installed.
So a call that finds logging settled, from any thread, returns only after the bounded hook is
in place.

## What `m2a-session` links through this crate

cl-p2p and cl-discv5 depend on svc-runtime as a normal dependency for the bounded log writer
and telemetry only. So the `m2a-session` binary links the whole service bootstrap, although it
uses none of the socket, ACL, `/metrics`, `sd_notify` or drain code. Measured with
`cargo tree -p cl-p2p -e normal --target all`, with and without `--prune svc-runtime`, and with
`cargo metadata` for the requested features:

- **Crates that only svc-runtime brings into cl-p2p's graph:** `svc-runtime` itself,
  `prost-types`, and `rand` 0.8 with `rand_chacha` 0.3, `rand_core` 0.6, `ppv-lite86` and
  `zerocopy`/`zerocopy-derive`. `rand` makes the random trace ids, and `prost-types` reads the
  descriptor set for the ACL check. Everything else it uses (`ipc`, `ethswarm-proto`, `tonic`,
  `axum`, `hyper`, `hyper-util`, `tower`, `tokio-stream`, `prometheus-client`, `toml`,
  `network-config`, `serde`, `thiserror`) is already in the graph through cl-p2p's own
  dependencies.
- **Features that only svc-runtime turns on:** tokio `rt-multi-thread` (`run`'s runtime) and
  `signal` (SIGTERM/SIGINT), and tracing-subscriber `json` (the JSON log lines). No other crate
  in cl-p2p's normal graph asks for these.

`scripts/check-m2a-deps.sh` still passes: none of these is discv5 or a store crate. If the
M2-α audit wants a minimal surface, a small crate holding `log_writer` and `telemetry`'s
tracing init and panic hooks, used by cl-p2p and cl-discv5, would drop the crates above,
`rt-multi-thread` and `signal`. `json` would stay, because the log lines are JSON.

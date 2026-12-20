#!/usr/bin/env bash
# The m2a fuzz gate: runs the four response-decoder targets under cargo-fuzz and writes the gate
# file that fuzz/check-m2a-gate.sh verifies. With --gate gate1 (fuzz/run-gate1.sh) it runs gate 1
# instead: the seven targets of GATE1_TARGETS (fuzz/m2a-common.sh), with the same limits, into
# fuzz/artifacts/gate1.json, which fuzz/check-gate1.sh verifies, with --gate gate2a
# (fuzz/run-gate2a.sh) gate 2a: the three column targets of GATE2A_TARGETS into
# fuzz/artifacts/gate2a.json, which fuzz/check-gate2a.sh verifies. With --gate prefilter
# (fuzz/run-prefilter-gate.sh) it runs the nine gossip prefilter targets of PREFILTER_TARGETS into
# fuzz/artifacts/prefilter-gate.json, which fuzz/check-prefilter-gate.sh verifies, and with
# --gate requests (fuzz/run-requests-gate.sh) the two targets of REQUESTS_TARGETS into
# fuzz/artifacts/requests-gate.json, which fuzz/check-requests-gate.sh verifies. With --gate store
# (fuzz/run-store-gate.sh) it runs the one target of STORE_TARGETS into
# fuzz/artifacts/store-gate.json, which fuzz/check-store-gate.sh verifies. With --gate contracts
# (fuzz/run-contracts-gate.sh) it runs the four targets of CONTRACTS_TARGETS into
# fuzz/artifacts/contracts-gate.json, which fuzz/check-contracts-gate.sh verifies; with --gate services
# (fuzz/run-services-gate.sh) the five targets of SERVICES_TARGETS into fuzz/artifacts/services-gate.json,
# which fuzz/check-services-gate.sh verifies. Everything below holds for
# every gate; the target lists, keys, file names and work directories are gate_select's.
#
# Builds the targets of the gate with fuzz/build-m2a.sh, then runs each (in parallel unless --sequential) as
#   cargo fuzz run -O -a <target> <work corpus> fuzz/corpus/<target> -- \
#     -max_total_time=<seconds> -rss_limit_mb=2048 -malloc_limit_mb=128 -timeout=10 \
#     -max_len=<m2a_max_len: 2 MiB for blocks_by_range_resp, the gossip targets and the prefilter
#     targets of the large topics, 1 MiB for rpc_chunk and data_column_sidecar, 256 KiB for
#     columns_by_root_req, responder and proto_verify_request, 64 KiB for the prefilter targets of
#     an aggregate and a column, store_values and the other targets of the contracts and
#     services gates, 4096 B
#     otherwise>
#     -print_final_stats=1
# The limits, -max_len and the build flags are the policy in fuzz/m2a-common.sh, which explains
# each value; fuzz/check-m2a-gate.sh refuses a file with any other. A seed longer than its
# target's -max_len stops the run (libFuzzer would cut it silently).
# fuzz/corpus-slow is not fuzzed from: its seeds take seconds per execution (the ResponseTooLarge
# byte budget) and would starve the run; fuzz/coverage-m2a.sh and the tests run them.
# New inputs go to the work corpus under fuzz/target/m2a-gate/<target>/ (gate 1:
# fuzz/target/gate1/, gate 2a: fuzz/target/gate2a/), so the committed seeds stay as they are; crash, OOM and timeout inputs
# land in fuzz/artifacts/<target>/.
#
# The gate file (default fuzz/artifacts/m2a-gate.json; gate 1: fuzz/artifacts/gate1.json; gate
# 2a: fuzz/artifacts/gate2a.json) records the gate
# ("m2a-fuzz", "gate1-fuzz" or "gate2a-fuzz") and the commit (head), and per target: seconds
# (libFuzzer's "Done ... in N second(s)"), execs (stat::number_of_executed_units), crashes, ooms, timeouts,
# whether the run completed (to the end, with exit 0 and no file in fuzz/artifacts/<target>/; a run
# that left no files of its own did not), the exit code, the crash inputs, the sha256 of the seed corpus and
# the largest input the run kept; plus the decoder key (fuzz/check-m2a-gate.sh --print-key), the
# toolchain (channel, rustc commit), cargo-fuzz and the limits. The log (default: the gate file
# with .log) keeps libFuzzer's seed-corpus and final stats lines of a target that ran to the end.
#
# The input of a failed run stays off the log and off stdout. For such a target both say only the
# commit, the executions, the number of crash files and the libFuzzer seed: run it again on a
# private host. The full output is in run.log beside the target's work corpus, and the crash files
# are in fuzz/artifacts/<target>/. A workflow must not print or upload them
# (scripts/tests/test_fuzz_run_output.py).
#
# Usage: fuzz/run-m2a-gate.sh [--gate m2a|gate1|gate2a|gate2b|prefilter|requests|store|contracts|services] [--seconds N] [--out FILE] [--log FILE]
#                             [--sequential] [--allow-dirty]
#   --gate NAME    the gate to run (default m2a; fuzz/run-gate1.sh passes gate1,
#                  fuzz/run-gate2a.sh gate2a)
#   --seconds N    per target (default 3600; less is a smoke run, which the checker refuses)
#   --allow-dirty  run although a keyed path has uncommitted changes (the file says dirty: true)
# Exit: 0 every target clean, 1 a crash, OOM, timeout, incomplete run or a target that did not
# exercise its decoder, 2 usage or setup error.
#
# Refuses (exit 2) any environment variable or cargo config file that would change the build or
# the run behind the recorded policy (m2a_require_clean_env in fuzz/m2a-common.sh lists them),
# and lockfiles that disagree (scripts/check-fuzz-lock.sh, offline, before anything is built).
# The dirty check and the key read git through m2a_git (no inherited GIT_* variable, no global
# or system config) and compare the keyed files with HEAD byte for byte (m2a_worktree_diff).
# The tool overrides CARGO, RUSTC, FUZZ_TOOLCHAIN and RUSTUP_TOOLCHAIN are allowed only for a
# smoke run (--seconds under 3600), and the gate file records them in `overrides`.
#
# A target counts as exercised when libFuzzer's coverage features once the seeds are loaded (ft:
# on the INITED line) reach its floor (m2a_min_seed_ft) and the final count (the DONE line) is no
# lower. Both are recorded per target, with the final cov:.
# Needs git and python3 >= 3.11.
# Works on bash 3.2.
set -euo pipefail
# shellcheck source=m2a-common.sh
. "$(dirname "$0")/m2a-common.sh"

usage() {
  echo "Usage: fuzz/run-m2a-gate.sh [--gate m2a|gate1|gate2a|gate2b|prefilter|requests|store|contracts|services] [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]"
  exit 2
}

gate=""
seconds=$M2A_REQUIRED_SECONDS
out=""
log=""
parallel=1
allow_dirty=0
while (($#)); do
  case $1 in
    --gate) (($# >= 2)) && [[ -z $gate ]] || usage; gate=$2; shift 2 ;;
    --seconds) (($# >= 2)) || usage; seconds=$2; shift 2 ;;
    --out) (($# >= 2)) || usage; out=$2; shift 2 ;;
    --log) (($# >= 2)) || usage; log=$2; shift 2 ;;
    --sequential) parallel=0; shift ;;
    --allow-dirty) allow_dirty=1; shift ;;
    *) usage ;;
  esac
done
[[ $seconds =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: --seconds wants a positive integer"; usage; }
gate_select "${gate:-m2a}" || { echo "ERROR: --gate wants services, contracts, store, requests, prefilter, m2a, gate1, gate2a or gate2b, not '$gate'"; usage; }
[[ -n $out ]] || out="$fuzz_dir/artifacts/$GATE_FILE"

m2a_require_clean_env
overrides=()
for name in "${M2A_OVERRIDE_VARS[@]}"; do
  if [[ -n ${!name+set} ]]; then overrides+=("$name"); fi
done
if ((${#overrides[@]})) && ((seconds >= M2A_REQUIRED_SECONDS)); then
  echo "ERROR: ${overrides[*]} set: tool overrides are for smoke runs (--seconds under $M2A_REQUIRED_SECONDS) only"
  exit 2
fi
overrides_json='{'
sep=''
for name in ${overrides[@]+"${overrides[@]}"}; do
  overrides_json="$overrides_json$sep$(OVERRIDE_NAME=$name OVERRIDE_VALUE=${!name} python3 -I -c \
    'import json, os; print(json.dumps(os.environ["OVERRIDE_NAME"]) + ": " + json.dumps(os.environ["OVERRIDE_VALUE"]))')"
  sep=', '
done
overrides_json="$overrides_json}"
# The two lockfiles agree (scripts/check-fuzz-lock.sh, offline), or no gate is written.
m2a_lock_preflight
[[ $out == /* ]] || out="$PWD/$out"
[[ -n $log ]] || log="${out%.json}.log"
[[ $log == /* ]] || log="$PWD/$log"

dirty_paths=$(m2a_dirty_paths)
dirty=false
if [[ -n $dirty_paths ]]; then
  if ((!allow_dirty)); then
    echo "ERROR: keyed paths have uncommitted changes (commit them, or --allow-dirty for a smoke run):"
    printf '%s\n' "$dirty_paths" | sed 's/^/  /'
    exit 2
  fi
  dirty=true
fi
key=$(m2a_key_json) || exit 2

for target in "${GATE_TARGETS[@]}"; do
  max=$(m2a_max_len "$target")
  for seed in "$fuzz_dir/corpus/$target"/*; do
    size=$(wc -c < "$seed" | tr -d ' ')
    if ((size > max)); then
      echo "ERROR: fuzz/corpus/$target/${seed##*/} is $size B, over its -max_len of $max B"
      exit 2
    fi
  done
done

bash "$fuzz_dir/build-m2a.sh" "${GATE_TARGETS[@]}" || { echo "ERROR: build failed"; exit 2; }
channel=${FUZZ_TOOLCHAIN:-${RUSTUP_TOOLCHAIN:-$(m2a_toolchain_pin)}}
floors='{'
sep=''
for target in "${GATE_TARGETS[@]}"; do floors="$floors$sep\"$target\": $(m2a_min_seed_ft "$target")"; sep=', '; done
floors="$floors}"
rustc_commit=$(m2a_rustc -vV | sed -n 's/^commit-hash: //p')
rustc_version=$(m2a_rustc -V)
cargo_fuzz=$(m2a_cargo fuzz --version 2>/dev/null || echo unknown)
limits=$(m2a_limits_json)

work="$fuzz_dir/target/$GATE_WORK"
run_one() {
  local target=$1 dir="$work/$1" rc=0
  rm -rf "$dir"
  mkdir -p "$dir/corpus"
  m2a_corpus_sha256 "$fuzz_dir/corpus/$target" > "$dir/seed_sha256"
  date +%s > "$dir/start"
  m2a_cargo fuzz run "${M2A_BUILD_FLAGS[@]}" "$target" "$dir/corpus" "$fuzz_dir/corpus/$target" -- \
    -max_total_time="$seconds" -rss_limit_mb=$M2A_RSS_LIMIT_MB \
    -malloc_limit_mb=$M2A_MALLOC_LIMIT_MB -timeout=$M2A_TIMEOUT_S -max_len="$(m2a_max_len "$target")" \
    -print_final_stats=1 > "$dir/run.log" 2>&1 || rc=$?
  date +%s > "$dir/end"
  echo "$rc" > "$dir/exit"
}

echo "$GATE_LABEL: fuzzing ${GATE_TARGETS[*]} for $seconds s each ($([[ $parallel == 1 ]] && echo parallel || echo sequential))"
if ((parallel)); then
  pids=()
  for target in "${GATE_TARGETS[@]}"; do
    run_one "$target" &
    pids+=($!)
  done
  for pid in "${pids[@]}"; do wait "$pid" || true; done
else
  # A shell of its own, as above: a target that stops early does not stop the report.
  for target in "${GATE_TARGETS[@]}"; do run_one "$target" & wait $! || true; done
fi

mkdir -p "$(dirname "$out")" "$(dirname "$log")"
KEY=$key DIRTY=$dirty SECONDS_REQ=$seconds CARGO_FUZZ=$cargo_fuzz LIMITS=$limits \
  OVERRIDES=$overrides_json FLOORS=$floors \
  CHANNEL=$channel RUSTC_COMMIT=$rustc_commit RUSTC_VERSION=$rustc_version \
  HEAD_SHA=$(m2a_git rev-parse HEAD) TARGETS="${GATE_TARGETS[*]}" GATE_ID=$GATE_ID \
  python3 -I - "$work" "$fuzz_dir" "$out" "$log" <<'PY'
import json, os, re, sys

work, fuzz_dir, out, log_path = sys.argv[1:5]
env = os.environ

def files(d):
    names = os.listdir(d) if os.path.isdir(d) else []
    return sorted(f for f in names if os.path.isfile(os.path.join(d, f)))

# A run that was killed, or had no disk space, can leave a file out or empty.
def read(d, name):
    try:
        with open(os.path.join(d, name), errors="replace") as f:
            return f.read()
    except OSError:
        return ""

def number(text):
    return int(text) if text.strip().isdigit() else None

def stat(text, name):
    m = re.findall(rf"^stat::{name}:\s*(\d+)", text, re.M)
    return int(m[-1]) if m else None

floors = json.loads(env["FLOORS"])
targets, log, report = [], [], []
for name in env["TARGETS"].split():
    d = os.path.join(work, name)
    text = read(d, "run.log")
    rc, start, end = (number(read(d, f)) for f in ("exit", "start", "end"))
    whole = None not in (rc, start, end)
    done = re.findall(r"^Done (\d+) runs in (\d+) second", text, re.M)
    oom = "ERROR: libFuzzer: out-of-memory" in text
    timed_out = "ERROR: libFuzzer: timeout" in text
    crashed = not oom and not timed_out and (
        rc not in (0, None) or re.search(r"ERROR: (libFuzzer: deadly signal|AddressSanitizer|LeakSanitizer)|panicked at", text) is not None)
    art_dir = os.path.join(fuzz_dir, "artifacts", name)
    since = os.stat(os.path.join(d, "start")).st_mtime_ns if start is not None else 0
    artifacts = [a for a in files(art_dir) if os.stat(os.path.join(art_dir, a)).st_mtime_ns >= since]
    completed = whole and bool(done) and rc == 0 and not (oom or timed_out or crashed or artifacts)
    inited = re.findall(r"^#\d+\s+INITED\s+cov: (\d+) ft: (\d+)", text, re.M)
    final = re.findall(r"^#\d+\s+DONE\s+cov: (\d+) ft: (\d+)", text, re.M)
    seed_ft = int(inited[-1][1]) if inited else 0
    final_cov, final_ft = (int(final[-1][0]), int(final[-1][1])) if final else (0, 0)
    exercised = seed_ft >= floors[name] and final_ft >= seed_ft
    execs = stat(text, "number_of_executed_units")
    if execs is None:
        pulses = re.findall(r"^#(\d+)\s", text, re.M)
        execs = int(pulses[-1]) if pulses else 0
    seed_sha = read(d, "seed_sha256").strip()
    seed_files = len(files(os.path.join(fuzz_dir, "corpus", name)))
    found_dir = os.path.join(d, "corpus")
    found = len(files(found_dir))
    largest = max((os.path.getsize(os.path.join(found_dir, f)) for f in files(found_dir)), default=0)
    targets.append({
        "target": name,
        "seconds": int(done[-1][1]) if done else end - start if whole else 0,
        "execs": execs,
        "crashes": int(crashed),
        "ooms": int(oom),
        "timeouts": int(timed_out),
        "completed": completed,
        "exercised": exercised,
        "seed_ft": seed_ft,
        "final_ft": final_ft,
        "final_cov": final_cov,
        "exit_code": rc,
        "peak_rss_mb": stat(text, "peak_rss_mb"),
        "new_units": stat(text, "new_units_added"),
        "artifacts": artifacts,
        "corpus_sha256": seed_sha,
        "corpus_files": seed_files,
        "found_corpus_files": found,
        "largest_found_input": largest,
    })
    keep = [l for l in text.splitlines()
            if l.startswith(("stat::", "Done ", "INFO: seed corpus")) or re.match(r"#\d+\s+(INITED|DONE)\s", l)]
    if completed:
        status = "clean" if exercised else (
            f"NOT CLEAN: not exercised (seed ft {seed_ft} < floor {floors[name]} or final ft {final_ft} < seed ft)")
        log.append(f"== {name}: {status}, {targets[-1]['seconds']} s\n" + "\n".join(keep) + "\n")
        report.append(f"{name:22} {targets[-1]['seconds']:>6} s {execs:>12} execs  largest kept input {largest} B"
                      f"  ft {seed_ft}->{final_ft}{'' if exercised else '  NOT CLEAN'}")
    else:
        # Nothing of the input, of the error or of the stack: see the header.
        seed = re.findall(r"^INFO: Seed: (\d+)", text, re.M)
        report.append(f"{name}: NOT CLEAN at {env['HEAD_SHA']}: {execs} execs, {len(artifacts)} crash files, "
                      f"libFuzzer seed {seed[0] if seed else 'unknown'}. Run it again on a private host.")
        log.append(f"== {report[-1]}\n")

# First, so a disk that is full does not hide it.
print("\n".join(report), flush=True)
gate = {
    "gate": env["GATE_ID"],
    "format": 1,
    "requested_seconds": int(env["SECONDS_REQ"]),
    "head": env["HEAD_SHA"],
    "dirty": env["DIRTY"] == "true",
    "decoder_key": json.loads(env["KEY"]),
    "toolchain": {"channel": env["CHANNEL"], "rustc_commit": env["RUSTC_COMMIT"], "rustc": env["RUSTC_VERSION"]},
    "cargo_fuzz": env["CARGO_FUZZ"],
    "limits": json.loads(env["LIMITS"]),
    "overrides": json.loads(env["OVERRIDES"]),
    "targets": targets,
}
with open(out, "w") as f:
    json.dump(gate, f, indent=2)
    f.write("\n")
with open(log_path, "w") as f:
    f.write("\n".join(log))
print(f"wrote {out} and {log_path}")
sys.exit(0 if all(t["completed"] and t["exercised"] for t in targets) else 1)
PY

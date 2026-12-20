#!/usr/bin/env bash
# Shared by the fuzz gate script tests (run-m2a-gate, run-gate1, check-m2a-gate, check-gate1):
# offline stand-ins for cargo-fuzz, the compiler and git. Source it. Works on bash 3.2.

fixture_real_git=$(command -v git)

# fake_git <bin dir> <bash lines>: writes a `git` there (put it first on PATH) that runs the
# lines, then the real git with the same arguments. The scripts run git with a cleared
# environment (m2a_git), so the lines hold their values themselves, quoted (printf %q).
fake_git() {
  mkdir -p "$1"
  printf '#!/usr/bin/env bash\n%s\nexec %q "$@"\n' "$2" "$fixture_real_git" > "$1/git"
  chmod +x "$1/git"
}

# fake_fuzz_tools <bin dir>: writes a fake `cargo` and `rustc` there (put it first on PATH).
#   - cargo logs each call to $CALLS (an offline call once more, as "offline: <args>"), then
#     acts like cargo / cargo-fuzz: `fuzz run` prints libFuzzer's output for the outcome
#     FAKE_<target> picks (ok, crash, oom, timeout, cut, noop, shrink, slow or lost; default ok)
#     and writes a unit to the work corpus; `slow` ends clean but leaves an artifact, and `lost`
#     leaves no file of the run; FAKE_METADATA_RC and FAKE_CARGO_FUZZ change `metadata` and
#     `fuzz --version`;
#   - rustc prints a version, and FAKE_RUSTC_COMMIT (default the pinned commit) as its commit.
# The heredocs stay at column 0: their bodies are the scripts.
fake_fuzz_tools() {
  cat > "$1/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
[[ ${CARGO_NET_OFFLINE:-} != true ]] || echo "offline: $*" >> "$CALLS"
[[ ${1:-} == +* ]] && shift
case "$1 ${2:-}" in
  "metadata "*) echo '{}'; exit "${FAKE_METADATA_RC:-0}" ;;
  "fuzz --version") echo "cargo-fuzz ${FAKE_CARGO_FUZZ:-0.13.2}"; exit 0 ;;
  "fuzz build") echo "Finished"; exit 0 ;;
  "fuzz run") ;;
  *) echo "fake cargo: unexpected $*" >&2; exit 99 ;;
esac
shift 2
flags=() target="" corpus=""
while (($#)); do
  case $1 in
    -O|-a) flags+=("$1") ;;
    --) shift; break ;;
    *) if [[ -z $target ]]; then target=$1; elif [[ -z $corpus ]]; then corpus=$1; fi ;;
  esac
  shift
done
# A unit "found" in the work corpus, so the largest input can be reported.
printf '0123456789' > "$corpus/found-unit"
secs=0
for a in "$@"; do case $a in -max_total_time=*) secs=${a#*=} ;; esac; done
var="FAKE_$target"
outcome=${!var:-ok}
seed_ft=6000 final_ft=7000
if [[ $outcome == noop ]]; then seed_ft=66 final_ft=66; fi
if [[ $outcome == shrink ]]; then final_ft=5000; fi
echo "INFO: Seed: 1"
echo "#2	INITED cov: 3000 ft: $seed_ft corp: 1/4b exec/s: 0 rss: 30Mb"
case $outcome in
  lost)
    rm -rf "$(dirname "$corpus")"
    exit 0 ;;
  ok|noop|shrink|slow)
    if [[ $outcome == slow ]]; then
      mkdir -p artifacts/"$target" && printf 'boom' > artifacts/"$target"/slow-unit-abc
    fi
    echo "#4242	DONE   cov: 3100 ft: $final_ft corp: 3/12b lim: 4096 exec/s: 42 rss: 99Mb"
    echo "Done 4242 runs in $((secs + 1)) second(s)"
    printf 'stat::number_of_executed_units: 4242\nstat::average_exec_per_sec:     42\n'
    printf 'stat::new_units_added:          7\nstat::slowest_unit_time_sec:    0\nstat::peak_rss_mb:              99\n'
    exit 0 ;;
  crash)
    echo "thread '<unnamed>' panicked at src/lib.rs:1:1:"
    echo "==1== ERROR: libFuzzer: deadly signal"
    echo "    #0 0x1 in fake_frame src/lib.rs:1:1"
    echo "SUMMARY: libFuzzer: deadly signal"
    printf 'stat::number_of_executed_units: 17\nstat::peak_rss_mb:              50\n'
    mkdir -p artifacts/"$target" && printf 'boom' > artifacts/"$target"/crash-abc
    echo "artifact_prefix='artifacts/$target/'; Test unit written to artifacts/$target/crash-abc"
    echo "Base64: Ym9vbQ=="
    exit 77 ;;
  oom)
    echo "==1== ERROR: libFuzzer: out-of-memory (malloc(200000000))"
    echo "Base64: Ym9vbQ=="
    exit 71 ;;
  timeout)
    echo "==1== ERROR: libFuzzer: timeout after 10 seconds"
    echo "Base64: Ym9vbQ=="
    exit 70 ;;
  cut)
    echo "#100	pulse  cov: 10 ft: 10 corp: 1/4b exec/s: 0 rss: 30Mb"
    exit 0 ;;
esac
EOF
  cat > "$1/rustc" <<'EOF'
#!/usr/bin/env bash
[[ ${1:-} == +* ]] && shift
case ${1:-} in
  -V) echo "rustc 0.0.0-fake" ;;
  -vV) printf 'rustc 0.0.0-fake\ncommit-hash: %s\nhost: fake\n' "${FAKE_RUSTC_COMMIT:-5d8fec0669a64607db9ccbf663e7c23125bf4748}" ;;
esac
EOF
  chmod +x "$1/cargo" "$1/rustc"
}

# deadline <seconds> <command...>: runs the command, and kills it and its children (status 124)
# if it is still running after that many seconds, so a check that blocks fails the test instead
# of hanging it.
deadline() {
  local secs=$1 pid ticks=0
  shift
  "$@" &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if ((ticks >= secs * 10)); then
      pkill -P "$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      echo "deadline: still running after $secs s: $*"
      return 124
    fi
    sleep 0.1
    ticks=$((ticks + 1))
  done
  wait "$pid"
}

# gate_file_size_cases <passing gate file> <dir>: writes the size cases of a gate file there:
# at-limit.json (the passing file padded with spaces to exactly 1 MiB, still valid),
# over-limit.json (padded to 1 MiB + 1 byte) and sparse.json (a 64 MiB sparse file).
gate_file_size_cases() {
  python3 -I - "$1" "$2" 1048576 <<'PY'
import os, sys
src, out, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(src, "rb") as f:
    data = f.read()
for name, size in (("at-limit.json", limit), ("over-limit.json", limit + 1)):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data + b" " * (size - len(data)))
with open(os.path.join(out, "sparse.json"), "wb") as f:
    f.truncate(64 << 20)
PY
}

# fixture_key_dirs <repo>: puts a placeholder file in each directory of the m2a decoder key under
# crates/ and proto/ (M2A_KEY_PATHS of <repo>/fuzz/m2a-common.sh) that holds no file yet, so the
# fixture's commit holds every keyed workspace crate. A keyed .cargo/config.toml that is missing
# is a comment, which is an empty table and stays allowed. Gates 1, 2a and 2b key the same crates.
fixture_key_dirs() {
  local path list
  list=$(bash -c '. "$1/fuzz/m2a-common.sh" && printf "%s\n" "${M2A_KEY_PATHS[@]}"' fixture "$1") || return 1
  while IFS= read -r path; do
    case $path in
      .cargo/config.toml)
        if [[ ! -f $1/$path ]]; then
          mkdir -p "$1/.cargo"
          printf '# keyed\n' > "$1/$path"
        fi
        ;;
      crates/* | proto/*)
        if [[ -z $(find "$1/$path" -type f 2>/dev/null | head -n 1) ]]; then
          mkdir -p "$1/$path"
          echo "// $path" > "$1/$path/placeholder.rs"
        fi
        ;;
    esac
  done <<<"$list"
}

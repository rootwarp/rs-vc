#!/usr/bin/env bash
# Tests for scripts/double-build-one.sh. Works on bash 3.2.
# sudo, id, and docker are stubs. This does not build an image.
# The script's PATH is only the stub directory plus the tools it calls.
# /usr/bin is not on that PATH, so a real docker or sudo cannot run.
# A poison docker sits on this test's own PATH and fails if the script inherits it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../double-build-one.sh"
tmp=$(mktemp -d)
cleanup() {
  local dir
  if [[ -n ${STUB_PRIVATE:-} && -f $STUB_PRIVATE ]]; then
    while IFS= read -r dir; do
      [[ -n $dir && -d $dir ]] && chmod 755 "$dir" || true
    done < "$STUB_PRIVATE" || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

passed=0
failed=0

run_check() {
  local expect=$1 desc=$2 rc=0 out
  shift 2
  out=$("$@" 2>&1) || rc=$?
  if [[ $rc -eq $expect ]]; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc (exit $rc, want $expect)"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

# Resolve tools before the poison docker is prepended to this test's PATH.
bash_bin=$(command -v bash)
case $bash_bin in
  /*) ;;
  *)
    echo "ERROR: bash did not resolve to an absolute path" >&2
    exit 1
    ;;
esac

mkdir -p "$tmp/bin" "$tmp/src" "$tmp/poison"
printf 'FROM scratch\n' > "$tmp/src/Dockerfile"
export STUB_LOG="$tmp/stub.log"
export STUB_PRIVATE="$tmp/private"
: > "$STUB_PRIVATE"
poison_mark="$tmp/poison-called"

link_tool() {
  local name=$1 src
  src=$(command -v "$name") || {
    echo "ERROR: required tool $name is not on PATH" >&2
    exit 1
  }
  case $src in
    /*) ;;
    *)
      echo "ERROR: $name did not resolve to an absolute path" >&2
      exit 1
      ;;
  esac
  ln -s "$src" "$tmp/bin/$name"
}

# The script calls these directly or through the sudo stub. docker and sudo
# are never linked from the system.
for tool in mkdir rm cp env dirname chmod mv; do
  link_tool "$tool"
done

cat > "$tmp/poison/docker" << EOF
#!/bin/sh
echo poison > "$poison_mark"
echo "POISON docker was invoked" >&2
exit 99
EOF
chmod +x "$tmp/poison/docker"
PATH="$tmp/poison:$PATH"

cat > "$tmp/bin/id" << 'EOF'
#!/bin/sh
case ${1:-} in
  -u)
    printf '%s\n' 4242
    ;;
  -g)
    printf '%s\n' 4242
    ;;
  *)
    exit 1
    ;;
esac
EOF
# chown to the build user makes that tree mode 000, which is what HOME_MODE 0750
# owned by another user means to the caller. Root (plain sudo) can still enter.
# sudo -u can write only inside that tree. docker cp into the caller's directory
# is EACCES.
cat > "$tmp/bin/sudo" << 'EOF'
#!/bin/bash
set -euo pipefail
printf '%s\n' "sudo $*" >> "${STUB_LOG:?}"

actor=root
if [[ ${1:-} == -u ]]; then
  actor=${2:-}
fi
printf 'actor %s\n' "$actor" >> "$STUB_LOG"

unlock_private() {
  local dir
  [[ -f ${STUB_PRIVATE:-} ]] || return 0
  while IFS= read -r dir; do
    [[ -n $dir && -d $dir ]] || continue
    chmod 755 "$dir"
  done < "$STUB_PRIVATE" || true
}

lock_private() {
  local dir
  [[ -f ${STUB_PRIVATE:-} ]] || return 0
  while IFS= read -r dir; do
    [[ -n $dir && -d $dir ]] || continue
    chmod 000 "$dir"
  done < "$STUB_PRIVATE" || true
}

is_under_private() {
  local path=$1 dir
  [[ -f ${STUB_PRIVATE:-} ]] || return 1
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    case $path in
      "$dir"|"$dir"/*) return 0 ;;
    esac
  done < "$STUB_PRIVATE" || true
  return 1
}

drop_private() {
  local drop=$1 dir kept
  kept=${STUB_PRIVATE}.new
  : > "$kept"
  if [[ -f $STUB_PRIVATE ]]; then
    while IFS= read -r dir; do
      [[ -n $dir && $dir != "$drop" ]] || continue
      printf '%s\n' "$dir" >> "$kept"
    done < "$STUB_PRIVATE" || true
  fi
  mv "$kept" "$STUB_PRIVATE"
}

if [[ $1 == useradd || $1 == usermod ]]; then
  exit 0
fi

if [[ $1 == chown ]]; then
  shift
  if [[ ${1:-} == -R ]]; then
    shift
  fi
  owner=${1:-}
  path=${2:-}
  case $owner in
    [0-9]*:[0-9]*)
      unlock_private
      drop_private "$path"
      if [[ -e $path ]]; then
        chmod -R u+rwX "$path"
      fi
      lock_private
      ;;
    *)
      if ! is_under_private "$path"; then
        printf '%s\n' "$path" >> "$STUB_PRIVATE"
      fi
      lock_private
      ;;
  esac
  exit 0
fi

if [[ $1 == mkdir || $1 == rm || $1 == cp ]]; then
  cmd=$1
  shift
  if [[ ${1:-} == -- ]]; then
    shift
  fi
  unlock_private
  set +e
  command "$cmd" "$@"
  rc=$?
  set -e
  lock_private
  exit "$rc"
fi

if [[ $1 == -u ]]; then
  shift 2
  if [[ ${1:-} != -H || ${2:-} != env ]]; then
    echo "bad sudo -u: $*" >&2
    exit 1
  fi
  shift 2
  args=("$@")
  i=0
  while [[ $i -lt ${#args[@]} ]]; do
    word=${args[$i]}
    if [[ $word == -* || $word == *=* ]]; then
      i=$((i + 1))
      continue
    fi
    break
  done
  cmd=
  sub=
  if [[ $i -lt ${#args[@]} ]]; then
    cmd=${args[$i]}
  fi
  if [[ $((i + 1)) -lt ${#args[@]} ]]; then
    sub=${args[$((i + 1))]}
  fi
  if [[ $cmd == docker && $sub == cp ]]; then
    dest=${args[${#args[@]} - 1]}
    if ! is_under_private "$dest"; then
      echo "ERROR: $actor cannot write $dest" >&2
      exit 1
    fi
  fi
  unlock_private
  set +e
  env "$@"
  rc=$?
  set -e
  lock_private
  exit "$rc"
fi

echo "unexpected sudo: $*" >&2
exit 1
EOF
# The path is baked in. env -i hides STUB_LOG from docker, which is the point.
cat > "$tmp/bin/docker" << EOF
#!/bin/bash
printf '%s\\n' "docker \$*" >> "$STUB_LOG"
printf 'docker-env HOME=%s BUILD_DATE=%s\\n' "\${HOME-}" "\${BUILD_DATE-unset}" >> "$STUB_LOG"
cmd=\$1
shift
case \$cmd in
  build)
    exit 0
    ;;
  create)
    printf '%s\\n' "cid-stub"
    ;;
  cp)
    dest=\$2
    mkdir -p "\$dest"
    printf 'BUILD_TIME=%s\\n' "1700000000" > "\$dest/repro-stamp"
    printf 'same\\n' > "\$dest/cl-node"
    ;;
  rm | rmi)
    exit 0
    ;;
  *)
    echo "unexpected docker \$cmd" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$tmp/bin/id" "$tmp/bin/sudo" "$tmp/bin/docker"

run_build() {
  local home=$1 user=$2 out=$3 rc=0 output
  output=$(PATH="$tmp/bin" \
    SOURCE_DATE_EPOCH=1700000000 \
    BUILD_HOME="$home" \
    BUILD_USER="$user" \
    OUT_DIR="$out" \
    DOUBLE_BUILD_ROOT="$tmp/src" \
    BUILD_DATE=wall \
    "$bash_bin" "$script" 2>&1) || rc=$?
  if [[ $rc -ne 0 || ! -r $out/cl-node || ! -r $out/repro-stamp ]]; then
    failed=$((failed + 1))
    echo "FAIL - caller can read $user artifacts (exit $rc)"
    printf '%s\n' "$output" | sed 's/^/       /'
    return 0
  fi
  passed=$((passed + 1))
  echo "ok   - caller can read $user artifacts"
}

: > "$STUB_LOG"
run_build "$tmp/homes/left" builder-left "$tmp/out-left"
run_build "$tmp/homes/right" builder-right "$tmp/out-right"

assert_log() {
  local desc=$1 needle=$2
  if grep -F -q -- "$needle" "$STUB_LOG"; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc"
    echo "       missing: $needle"
  fi
}

assert_log "left workspace path is the docker context" \
  "docker build --no-cache --target builder --file $tmp/homes/left/work/Dockerfile --build-arg SOURCE_DATE_EPOCH=1700000000 --tag double-build-builder-left $tmp/homes/left/work"
assert_log "right workspace path is the docker context" \
  "docker build --no-cache --target builder --file $tmp/homes/right/work/Dockerfile --build-arg SOURCE_DATE_EPOCH=1700000000 --tag double-build-builder-right $tmp/homes/right/work"
assert_log "left user is created at the left home" \
  "sudo useradd --create-home --home-dir $tmp/homes/left --shell /usr/sbin/nologin builder-left"
assert_log "right user is created at the right home" \
  "sudo useradd --create-home --home-dir $tmp/homes/right --shell /usr/sbin/nologin builder-right"
assert_log "the builder is in the docker group" "sudo usermod -aG docker builder-left"
assert_log "docker sees the left home" "docker-env HOME=$tmp/homes/left BUILD_DATE=unset"
assert_log "docker sees the right home" "docker-env HOME=$tmp/homes/right BUILD_DATE=unset"
assert_log "docker cp writes into the build user's home" \
  "docker cp cid-stub:/app/dist/. $tmp/homes/left/dist"
assert_log "root copies the dist out for the caller" \
  "sudo cp -a $tmp/homes/left/dist/. $tmp/out-left/"
assert_log "root returns the dist to the caller" \
  "sudo chown -R 4242:4242 $tmp/out-left"
if grep -F -q -- "docker cp cid-stub:/app/dist/. $tmp/out-left" "$STUB_LOG" \
  || grep -F -q -- "docker cp cid-stub:/app/dist/. $tmp/out-right" "$STUB_LOG"; then
  failed=$((failed + 1))
  echo "FAIL - docker cp writes into the caller's directory"
else
  passed=$((passed + 1))
  echo "ok   - docker cp does not write into the caller's directory"
fi

if grep -F -q -- "BUILD_DATE=wall" "$STUB_LOG" || grep -F -q -- "--cache" "$STUB_LOG"; then
  failed=$((failed + 1))
  echo "FAIL - the build forwards a wall clock or a cache flag"
else
  passed=$((passed + 1))
  echo "ok   - the build has no wall clock and no cache flag"
fi

run_check 0 "the two outputs match" \
  bash "$here/../compare-build-artifacts.sh" --require-files --report "$tmp/report.txt" \
  "$tmp/out-left" "$tmp/out-right"

run_check 0 "help exits 0" env PATH="$tmp/bin" "$bash_bin" "$script" --help
run_check 2 "missing inputs fail" \
  env -u SOURCE_DATE_EPOCH PATH="$tmp/bin" "$bash_bin" "$script"
run_check 2 "a home inside the source fails" \
  env PATH="$tmp/bin" SOURCE_DATE_EPOCH=1 BUILD_HOME="$tmp/src/inside" \
  BUILD_USER=builder-left OUT_DIR="$tmp/out-bad" DOUBLE_BUILD_ROOT="$tmp/src" \
  "$bash_bin" "$script"

# Same lookup the script uses: command -v docker. This directory has the sudo
# stub and no docker, and it does not inherit /usr/bin.
mkdir -p "$tmp/bin-nodocker"
cp "$tmp/bin/sudo" "$tmp/bin/id" "$tmp/bin-nodocker/"
printf '%s\n' "MARKER nodocker" >> "$STUB_LOG"
run_check 3 "missing docker fails" \
  env PATH="$tmp/bin-nodocker" SOURCE_DATE_EPOCH=1 \
  BUILD_HOME="$tmp/homes/nodocker" BUILD_USER=builder-left \
  OUT_DIR="$tmp/out-nodocker" DOUBLE_BUILD_ROOT="$tmp/src" \
  "$bash_bin" "$script"
if grep -A 100 -F "MARKER nodocker" "$STUB_LOG" | grep -q '^sudo '; then
  failed=$((failed + 1))
  echo "FAIL - missing docker still called sudo"
else
  passed=$((passed + 1))
  echo "ok   - missing docker does not set up a user"
fi

if grep -F -q 'command -v docker' "$script" \
  && grep -F -q 'command -v sudo' "$script" \
  && ! grep -F -q '/usr/bin/docker' "$script" \
  && ! grep -F -q '/usr/bin/sudo' "$script" \
  && ! grep -F -q '/bin/docker' "$script" \
  && ! grep -F -q '/bin/sudo' "$script"; then
  passed=$((passed + 1))
  echo "ok   - the script resolves docker and sudo with command -v"
else
  failed=$((failed + 1))
  echo "FAIL - the script resolves docker and sudo with command -v"
fi

if [[ -e $poison_mark ]]; then
  failed=$((failed + 1))
  echo "FAIL - poison docker was invoked"
else
  passed=$((passed + 1))
  echo "ok   - a poison docker on the test PATH was not invoked"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]

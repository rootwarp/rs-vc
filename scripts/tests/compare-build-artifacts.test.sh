#!/usr/bin/env bash
# Tests for scripts/compare-build-artifacts.sh. Works on bash 3.2.
# A stub diffoscope stands in for the real program, which is not required here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../compare-build-artifacts.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0
failed=0

run_check() {
  local expect=$1 desc=$2 rc=0 out path
  shift 2
  path=${CHECK_PATH:-$tmp/bin:$PATH}
  out=$(PATH="$path" bash "$script" "$@" 2>&1) || rc=$?
  if [[ $rc -eq $expect ]]; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc (exit $rc, want $expect)"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

mkdir -p "$tmp/bin"
cat > "$tmp/bin/diffoscope" << 'EOF'
#!/bin/sh
# Record the invocation and write a report the comparison script cannot forge.
printf '%s\n' "$*" >> "${STUB_LOG:?}"
out=
while [ $# -gt 0 ]; do
  case $1 in
    --text)
      out=$2
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      shift
      ;;
  esac
done
left=$1
right=$2
{
  printf '%s\n' "DIFFOSCOPE-STUB"
  diff -ru "$left" "$right" || true
} > "$out"
exit 0
EOF
chmod +x "$tmp/bin/diffoscope"

write_tree() {
  local dest=$1 stamp=$2
  mkdir -p "$dest/bin"
  printf 'BUILD_TIME=%s\n' "$stamp" > "$dest/bin/repro-stamp"
  printf 'same\n' > "$dest/bin/cl-node"
}

report="$tmp/report.txt"
export STUB_LOG="$tmp/diffoscope.log"

write_tree "$tmp/same-a" 1700000000
write_tree "$tmp/same-b" 1700000000
rm -f "$report" "$STUB_LOG"
run_check 0 "identical artifacts pass" --report "$report" "$tmp/same-a" "$tmp/same-b"
if [[ -e $report || -e $STUB_LOG ]]; then
  failed=$((failed + 1))
  echo "FAIL - a match must not call diffoscope"
else
  passed=$((passed + 1))
  echo "ok   - a match does not call diffoscope"
fi

write_tree "$tmp/time-a" 1700000001
write_tree "$tmp/time-b" 1700000002
rm -f "$report" "$STUB_LOG"
run_check 1 "an embedded build time fails" --require-files --report "$report" "$tmp/time-a" "$tmp/time-b"
if [[ -f $report ]] && grep -q DIFFOSCOPE-STUB "$report" \
  && grep -q 'BUILD_TIME=1700000001' "$report" \
  && grep -q 'BUILD_TIME=1700000002' "$report"; then
  passed=$((passed + 1))
  echo "ok   - the diffoscope report shows both build times"
else
  failed=$((failed + 1))
  echo "FAIL - the diffoscope report does not show both build times"
  sed 's/^/       /' "$report" 2>/dev/null || true
fi

rm -f "$report"
CHECK_PATH="/usr/bin:/bin" run_check 3 "a mismatch without diffoscope fails" \
  --report "$report" "$tmp/time-a" "$tmp/time-b"
unset CHECK_PATH

mkdir -p "$tmp/extra-a/bin" "$tmp/extra-b/bin"
printf 'same\n' > "$tmp/extra-a/bin/cl-node"
printf 'same\n' > "$tmp/extra-b/bin/cl-node"
printf 'only-right\n' > "$tmp/extra-b/bin/extra"
rm -f "$report" "$STUB_LOG"
run_check 1 "a file on only one side fails" --report "$report" "$tmp/extra-a" "$tmp/extra-b"

mkdir -p "$tmp/empty-a" "$tmp/empty-b"
run_check 0 "two empty trees match" --report "$tmp/empty-report.txt" "$tmp/empty-a" "$tmp/empty-b"
run_check 1 "empty trees fail when files are required" \
  --require-files --report "$tmp/empty-required.txt" "$tmp/empty-a" "$tmp/empty-b"

mkdir -p "$tmp/link-a" "$tmp/link-b"
printf 'x\n' > "$tmp/link-a/file"
printf 'x\n' > "$tmp/link-b/file"
ln -s file "$tmp/link-a/alias"
run_check 1 "a symlink fails" --report "$tmp/link-report.txt" "$tmp/link-a" "$tmp/link-b"

run_check 0 "help exits 0" --help
run_check 2 "no arguments fail"

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]

#!/usr/bin/env bash
# Compare two artifact trees by the sha256 of every regular file.
# A mismatch exits 1 and writes a diffoscope report. Metadata is not compared.
# Usage: compare-build-artifacts.sh [--require-files] --report FILE LEFT RIGHT
# Exit: 0 match, 1 mismatch, symlink, or no files when --require-files is set,
#       2 usage, 3 diffoscope is missing or wrote no report.
# Works on bash 3.2.
set -euo pipefail

usage() {
  echo "usage: compare-build-artifacts.sh [--require-files] --report FILE LEFT RIGHT" >&2
}

if [[ ${1:-} == --help ]]; then
  usage
  exit 0
fi

require=0
report=
while [[ $# -gt 0 ]]; do
  case $1 in
    --require-files)
      require=1
      shift
      ;;
    --report)
      if [[ $# -lt 2 || -z ${2:-} ]]; then
        usage
        exit 2
      fi
      report=$2
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      usage
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [[ $# -ne 2 || -z $report ]]; then
  usage
  exit 2
fi
left=$1
right=$2
if [[ ! -d $left || ! -d $right ]]; then
  echo "ERROR: both arguments must be directories" >&2
  exit 2
fi

reject_links() {
  local root=$1 found
  found=$(find "$root" -type l -print || true)
  if [[ -n $found ]]; then
    echo "ERROR: symlink in $root" >&2
    printf '%s\n' "$found" >&2
    exit 1
  fi
}

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | cut -d' ' -f1
  else
    shasum -a 256 -- "$1" | cut -d' ' -f1
  fi
}

# One manifest line is "<sha256><tab><relative path>", sorted by path.
write_manifest() {
  local root=$1 dest=$2
  find "$root" -type f | LC_ALL=C sort | while IFS= read -r file; do
    if [[ -z $file ]]; then
      continue
    fi
    rel=${file#"$root"/}
    hash=$(file_sha256 "$file")
    printf '%s\t%s\n' "$hash" "$rel"
  done > "$dest"
}

reject_links "$left"
reject_links "$right"

manifest_left=$(mktemp)
manifest_right=$(mktemp)
trap 'rm -f "$manifest_left" "$manifest_right"' EXIT

write_manifest "$left" "$manifest_left"
write_manifest "$right" "$manifest_right"

if [[ $require -eq 1 ]]; then
  if [[ ! -s $manifest_left || ! -s $manifest_right ]]; then
    echo "ERROR: no artifacts to compare" >&2
    exit 1
  fi
fi

if cmp -s "$manifest_left" "$manifest_right"; then
  exit 0
fi

echo "ERROR: artifact sha256 mismatch" >&2
if ! command -v diffoscope >/dev/null 2>&1; then
  echo "ERROR: diffoscope is not installed" >&2
  exit 3
fi
mkdir -p -- "$(dirname -- "$report")"
set +e
diffoscope --no-progress --text "$report" -- "$left" "$right"
rc=$?
set -e
if [[ ! -s $report ]]; then
  echo "ERROR: diffoscope wrote no report (exit $rc)" >&2
  exit 3
fi
exit 1

#!/usr/bin/env bash
# Build the release dist binaries once, in a clean workspace.
# BUILD_HOME/work is the Docker context and BUILD_USER owns it, so two calls
# can use different paths and users. --no-cache keeps the builds from sharing
# a layer cache. env -i passes SOURCE_DATE_EPOCH and no other clock.
# The Dockerfile pins the compiler digest, --locked, the path remap, and
# CARGO_INCREMENTAL=0. This script only copies /app/dist out of the builder stage.
#
# Env: SOURCE_DATE_EPOCH, BUILD_HOME, BUILD_USER, OUT_DIR.
# DOUBLE_BUILD_ROOT selects the source tree (default: this repository).
# Usage: double-build-one.sh
# Exit: 0 built, 2 usage, 3 docker or the workspace setup failed.
# Works on bash 3.2.
set -euo pipefail

usage() {
  echo "usage: SOURCE_DATE_EPOCH=... BUILD_HOME=... BUILD_USER=... OUT_DIR=... double-build-one.sh" >&2
}

if [[ ${1:-} == --help ]]; then
  usage
  exit 0
fi
if [[ $# -ne 0 ]]; then
  usage
  exit 2
fi

epoch=${SOURCE_DATE_EPOCH:-}
home=${BUILD_HOME:-}
user=${BUILD_USER:-}
out=${OUT_DIR:-}
if [[ ! $epoch =~ ^[0-9]+$ || -z $home || -z $user || -z $out ]]; then
  usage
  exit 2
fi
if [[ ! $user =~ ^[a-z][-a-z0-9]*$ ]]; then
  echo "ERROR: BUILD_USER must be a lowercase name" >&2
  exit 2
fi

absolute_tree() {
  case $1 in
    /*) ;;
    *)
      echo "ERROR: $2 must be absolute" >&2
      exit 2
      ;;
  esac
  case $1 in
    *..*)
      echo "ERROR: $2 must not contain .." >&2
      exit 2
      ;;
  esac
  local rest tail
  rest=${1#/}
  tail=${rest#*/}
  case $rest in
    */*) ;;
    *)
      echo "ERROR: $2 needs three path components" >&2
      exit 2
      ;;
  esac
  case $tail in
    */*) ;;
    *)
      echo "ERROR: $2 needs three path components" >&2
      exit 2
      ;;
  esac
}

absolute_tree "$home" BUILD_HOME
absolute_tree "$out" OUT_DIR

root=${DOUBLE_BUILD_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
root=$(cd "$root" && pwd)
case $home/ in
  "$root"/*)
    echo "ERROR: BUILD_HOME is inside the source" >&2
    exit 2
    ;;
esac
case $root/ in
  "$home"/*)
    echo "ERROR: the source is inside BUILD_HOME" >&2
    exit 2
    ;;
esac
case $out/ in
  "$root"/*|"$home"/*)
    echo "ERROR: OUT_DIR must sit outside the source and the workspace" >&2
    exit 2
    ;;
esac

if ! command -v sudo >/dev/null 2>&1 || ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: sudo and docker are required" >&2
  exit 3
fi

# useradd creates BUILD_HOME mode 0750, owned by BUILD_USER. The caller cannot
# search it. Check the Dockerfile in the source tree, which the caller can read.
if [[ ! -f $root/Dockerfile ]]; then
  echo "ERROR: no Dockerfile in the source" >&2
  exit 3
fi

work=$home/work
stage=$home/dist
tag=double-build-$user

if ! id "$user" >/dev/null 2>&1; then
  sudo useradd --create-home --home-dir "$home" --shell /usr/sbin/nologin "$user"
fi
sudo usermod -aG docker "$user"
sudo mkdir -p "$home"
sudo rm -rf "$work" "$stage"
sudo cp -a "$root" "$work"
sudo chown -R "$user:$user" "$home"

# A clean environment: the runner's clock and home do not reach the builder.
run_docker() {
  sudo -u "$user" -H env -i \
    PATH="$PATH" \
    HOME="$home" \
    SOURCE_DATE_EPOCH="$epoch" \
    DOCKER_BUILDKIT=1 \
    docker "$@"
}

run_docker build \
  --no-cache \
  --target builder \
  --file "$work/Dockerfile" \
  --build-arg "SOURCE_DATE_EPOCH=$epoch" \
  --tag "$tag" \
  "$work"

cid=$(run_docker create "$tag") || exit 3
if [[ -z $cid ]]; then
  echo "ERROR: docker create returned no container id" >&2
  exit 3
fi

# docker cp runs as BUILD_USER and cannot write the caller's OUT_DIR.
# Land the dist in the user's home, then copy it out and give it back.
sudo mkdir -p "$stage"
sudo chown "$user:$user" "$stage"
run_docker cp "$cid:/app/dist/." "$stage"
run_docker rm "$cid"
run_docker rmi "$tag"

rm -rf "$out"
mkdir -p "$out"
sudo cp -a "$stage/." "$out/"
sudo chown -R "$(id -u):$(id -g)" "$out"

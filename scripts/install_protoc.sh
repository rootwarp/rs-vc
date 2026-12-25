#!/usr/bin/env bash
# Install the pinned protoc release on a Linux x64 or arm64 runner and add it to
# GITHUB_PATH. Each CI job that builds crates/vc/signer-proto calls this script
# through .github/actions/install-protoc, so all jobs use one pin.
#
# The script makes no GitHub API call. When PROTOC_CACHE_DIR holds the release
# zip with the pinned checksum (an actions/cache hit), it does not download.
# Otherwise it downloads the zip from the fixed release URL, verifies it and
# puts it in PROTOC_CACHE_DIR.
set -euo pipefail

PROTOC_VERSION=27.5
PROTOC_SHA256=33abede6330dd22fb9af47c2d9804ead3d86c82e025b9eef361a9ac2e955ecce
PROTOC_SHA256_ARM64=9fdb165737b6dc8138473fa6a18e8a9e21a85f567102f3ab20d4e70442eef6db

cache_dir=${PROTOC_CACHE_DIR:?PROTOC_CACHE_DIR is not set}
install_dir=${PROTOC_INSTALL_DIR:?PROTOC_INSTALL_DIR is not set}
asset="protoc-${PROTOC_VERSION}-linux-x86_64.zip"
case "$(uname -m)" in
  aarch64 | arm64)
    asset="protoc-${PROTOC_VERSION}-linux-aarch_64.zip"
    PROTOC_SHA256=$PROTOC_SHA256_ARM64
    ;;
esac
url="https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/${asset}"
zip="$cache_dir/$asset"

verified() {
  echo "${PROTOC_SHA256}  $1" | sha256sum -c --status -
}

mkdir -p "$cache_dir"
if [[ -f "$zip" ]] && verified "$zip"; then
  echo "protoc ${PROTOC_VERSION}: the cached zip is verified, no download"
else
  rm -f "$zip"
  part=$(mktemp "$cache_dir/.download.XXXXXX")
  trap 'rm -f "$part"' EXIT
  curl -sSfL --retry 5 --retry-all-errors --connect-timeout 20 --max-time 300 \
    -o "$part" "$url"
  if ! verified "$part"; then
    echo "::error::${asset} does not have the pinned checksum ${PROTOC_SHA256}" >&2
    exit 1
  fi
  mv "$part" "$zip"
fi

rm -rf "$install_dir"
mkdir -p "$install_dir"
unzip -q "$zip" -d "$install_dir"
reported=$("$install_dir/bin/protoc" --version)
if [[ "$reported" != "libprotoc ${PROTOC_VERSION}" ]]; then
  echo "::error::protoc reports '${reported}', not libprotoc ${PROTOC_VERSION}" >&2
  exit 1
fi
echo "$install_dir/bin" >> "${GITHUB_PATH:?GITHUB_PATH is not set}"
echo "$reported"

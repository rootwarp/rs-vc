#!/usr/bin/env bash
# Install the pinned gitleaks release into /usr/local/bin on a Linux x64 or arm64
# runner. Both secret-scan workflows call this script, so they use one pin.
# scripts/gitleaks_strict_config.py pins the default config of this version.
set -euo pipefail

GITLEAKS_VERSION=8.21.2
GITLEAKS_SHA256=5bc41815076e6ed6ef8fbecc9d9b75bcae31f39029ceb55da08086315316e3ba
GITLEAKS_SHA256_ARM64=654c935542c89f565aabe7bf7c6c500830f116c114f0aeb509d2460c1ac2e6da
GITLEAKS_ARCH=x64
case "$(uname -m)" in
  aarch64 | arm64)
    GITLEAKS_ARCH=arm64
    GITLEAKS_SHA256=$GITLEAKS_SHA256_ARM64
    ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz" -o "$tmp/gitleaks.tar.gz"
echo "${GITLEAKS_SHA256}  $tmp/gitleaks.tar.gz" | sha256sum -c -
sudo tar -xz -C /usr/local/bin -f "$tmp/gitleaks.tar.gz" gitleaks
gitleaks version

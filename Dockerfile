# === Tier 1: Dependency Preparation ===

# Stage 1: chef — Alpine (musl) base image with cargo-chef
# The digest is the digest of the image index (linux/amd64 and linux/arm64) of
# cargo-chef 0.1.78 with Rust 1.100.1. Change the tag and the digest together.
# .dockerignore excludes rust-toolchain.toml, so this baked compiler builds
# the release. Rustup does not download another.
FROM lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine3.24@sha256:a7945ca573f690174afe26b575b5838f2dca94e5a444c6da3e9d0a7a554fe8ee AS chef
WORKDIR /app

# Write the musl target of the image platform to /rust-target. BuildKit sets
# TARGETARCH. The legacy builder does not set it, thus the apk architecture of
# the builder is the fallback.
ARG TARGETARCH
RUN arch="${TARGETARCH:-$(apk --print-arch)}" && \
    case "$arch" in \
        amd64|x86_64) echo x86_64-unknown-linux-musl ;; \
        arm64|aarch64) echo aarch64-unknown-linux-musl ;; \
        *) echo "no musl target for architecture: $arch" >&2; exit 1 ;; \
    esac > /rust-target

# .cargo/config.toml sets target-cpu=native in build.rustflags. Cargo uses the
# target.<triple>.rustflags values in place of build.rustflags. Thus cargo chef
# cook and each cargo build use the baseline CPU of the platform.
# rustc has no static PIE for aarch64-unknown-linux-musl. Thus the arm64
# binaries link musl dynamically, and the kernel loads them at a random address.
# Remap the work dir, the cargo home and the rustup sysroot so a release
# binary has no builder path. Drop the GNU build id. The CPU baseline stays.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-cpu=x86-64 --remap-path-prefix=/app=/build --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup -C link-arg=-Wl,--build-id=none" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-cpu=generic -C target-feature=-crt-static --remap-path-prefix=/app=/build --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup -C link-arg=-Wl,--build-id=none"

# Commit time of the source, passed by the workflow. Zero is only the default
# for a build that does not set the arg. Incremental compilation stays off.
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0

# Stage 2: planner — generate dependency recipe
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# Stage 3: cook — compile dependencies (cached until Cargo.toml/Cargo.lock change)
FROM chef AS cook

# The chef image has gcc and musl-dev. protoc compiles the protobuf files.
# mdbx-sys runs bindgen, which loads libclang from clang-dev.
RUN apk add --no-cache clang-dev protoc

# bindgen loads libclang with dlopen, and a static musl binary has no dlopen.
# The wrapper links the build scripts dynamically. It does not change the
# crates that cargo compiles with --target.
COPY scripts/docker-rustc-wrapper.sh /usr/local/bin/docker-rustc-wrapper
ENV RUSTC_WRAPPER=/usr/local/bin/docker-rustc-wrapper

# Set release profile overrides for smaller binaries
ENV CARGO_PROFILE_RELEASE_STRIP=true
ENV CARGO_PROFILE_RELEASE_LTO=true

# Cook dependencies from recipe (cached until Cargo.toml/Cargo.lock change).
# The first command cooks the default members (rvc). The second command cooks the
# packages of ethswarm-bn, with the same list as the builder.
COPY --from=planner /app/recipe.json recipe.json
RUN rust_target="$(cat /rust-target)" && \
    cargo chef cook --release --locked --target "$rust_target" --recipe-path recipe.json && \
    cargo chef cook --release --locked --target "$rust_target" --recipe-path recipe.json \
        -p cl-engine -p cl-verify -p cl-store \
        -p cl-chain -p cl-p2p -p cl-discv5 \
        -p cl-sync -p cl-api -p cl-node

# === Tier 2: Source Compilation ===

# Stage 4: builder — compile all binaries
FROM cook AS builder
COPY . .
# Features are package-specific and allow-listed by
# scripts/docker-cargo-features.sh. A build-arg cannot enable test-utils.
#   rvc-bin: gcp-trace, gcp-secret
#   rvc-signer-bin: dvt
#   rvc-keygen: (none)
#   ethswarm-bn packages: (none)
ARG RVC_FEATURES=""
ARG SIGNER_FEATURES=""
RUN rust_target="$(cat /rust-target)" && \
    rvc_feats="$(sh scripts/docker-cargo-features.sh rvc "$RVC_FEATURES")" && \
    signer_feats="$(sh scripts/docker-cargo-features.sh signer "$SIGNER_FEATURES")" && \
    cargo build --release --locked --target "$rust_target" -p rvc-bin --bin rvc \
        ${rvc_feats:+--features "$rvc_feats"} && \
    cargo build --release --locked --target "$rust_target" -p rvc-signer-bin --bin rvc-signer \
        ${signer_feats:+--features "$signer_feats"} && \
    cargo build --release --locked --target "$rust_target" -p rvc-keygen --bin rvc-keygen && \
    cargo build --release --locked --target "$rust_target" \
        -p cl-engine -p cl-verify -p cl-store \
        -p cl-chain -p cl-p2p -p cl-discv5 \
        -p cl-sync -p cl-api -p cl-node \
        --bin cl-engine --bin cl-verify --bin cl-store \
        --bin cl-chain --bin cl-p2p --bin cl-discv5 \
        --bin cl-sync --bin cl-api --bin cl-node && \
    mkdir -p /app/dist && \
    cp "target/$rust_target/release/rvc" "target/$rust_target/release/rvc-signer" \
        "target/$rust_target/release/rvc-keygen" \
        "target/$rust_target/release/cl-engine" \
        "target/$rust_target/release/cl-verify" \
        "target/$rust_target/release/cl-store" \
        "target/$rust_target/release/cl-chain" \
        "target/$rust_target/release/cl-p2p" \
        "target/$rust_target/release/cl-discv5" \
        "target/$rust_target/release/cl-sync" \
        "target/$rust_target/release/cl-api" \
        "target/$rust_target/release/cl-node" /app/dist/

# === Tier 3: Runtime Images ===

# Stage 5: rvc — validator client runtime
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS rvc

LABEL org.opencontainers.image.title="rvc" \
      org.opencontainers.image.description="Rust Ethereum Validator Client" \
      org.opencontainers.image.url="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.source="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ARG VERSION=""
ARG GIT_SHA=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}"

# The arm64 binaries link musl dynamically. They need libgcc_s from libgcc.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    if [ "$(apk --print-arch)" = aarch64 ]; then apk add --no-cache libgcc; fi

RUN addgroup -g 10001 rvc && \
    adduser -u 10001 -G rvc -s /sbin/nologin -D rvc

RUN mkdir -p /data/keystores /config /certs && \
    chown -R rvc:rvc /data /config /certs

COPY --from=builder /app/dist/rvc /usr/local/bin/rvc

VOLUME ["/data", "/config"]

EXPOSE 8080 5062

# `rvc health` probes /livez one time (3 s limit). The image has no curl.
# /livez answers only after the beacon connect and the keystore decrypt, so the
# start period is long. See docs/running-guide.md "Container health check".
HEALTHCHECK --interval=30s --timeout=5s --start-period=300s --retries=3 \
    CMD ["rvc", "health", "--url", "http://127.0.0.1:8080/livez"]

USER rvc

ENTRYPOINT ["/usr/local/bin/rvc"]

# Stage 6: rvc-signer — remote signer runtime
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS rvc-signer

LABEL org.opencontainers.image.title="rvc-signer" \
      org.opencontainers.image.description="Rust Ethereum Validator Remote Signer" \
      org.opencontainers.image.url="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.source="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ARG VERSION=""
ARG GIT_SHA=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}"

# The arm64 binaries link musl dynamically. They need libgcc_s from libgcc.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    if [ "$(apk --print-arch)" = aarch64 ]; then apk add --no-cache libgcc; fi

RUN addgroup -g 10001 rvc && \
    adduser -u 10001 -G rvc -s /sbin/nologin -D rvc

RUN mkdir -p /data /config /certs && \
    chown -R rvc:rvc /data /config /certs

COPY --from=builder /app/dist/rvc-signer /usr/local/bin/rvc-signer

VOLUME ["/data", "/config", "/certs"]

EXPOSE 50051 9101

# `rvc-signer health` probes /metrics one time (3 s limit). The image has no curl.
# The metrics listener starts only after the keystores are decrypted.
HEALTHCHECK --interval=30s --timeout=5s --start-period=300s --retries=3 \
    CMD ["rvc-signer", "health", "--url", "http://127.0.0.1:9101/metrics"]

USER rvc

ENTRYPOINT ["/usr/local/bin/rvc-signer"]

# Stage 7: rvc-keygen — key generation CLI
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS rvc-keygen

LABEL org.opencontainers.image.title="rvc-keygen" \
      org.opencontainers.image.description="Rust Ethereum Validator Key Generator" \
      org.opencontainers.image.url="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.source="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ARG VERSION=""
ARG GIT_SHA=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}"

# The arm64 binaries link musl dynamically. They need libgcc_s from libgcc.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    if [ "$(apk --print-arch)" = aarch64 ]; then apk add --no-cache libgcc; fi

RUN addgroup -g 10001 rvc && \
    adduser -u 10001 -G rvc -s /sbin/nologin -D rvc

RUN mkdir -p /data/keystores && \
    chown -R rvc:rvc /data

COPY --from=builder /app/dist/rvc-keygen /usr/local/bin/rvc-keygen

VOLUME ["/data"]

USER rvc

ENTRYPOINT ["/usr/local/bin/rvc-keygen"]

# Stage 8: ethswarm-bn — beacon node runtime (cl-node and its eight services)
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ethswarm-bn

LABEL org.opencontainers.image.title="ethswarm-bn" \
      org.opencontainers.image.description="Rust Ethereum Beacon Node" \
      org.opencontainers.image.url="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.source="https://github.com/rootwarp/rvc" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ARG VERSION=""
ARG GIT_SHA=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}"

# The arm64 binaries link musl dynamically. They need libgcc_s from libgcc.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    if [ "$(apk --print-arch)" = aarch64 ]; then apk add --no-cache libgcc; fi

# cl-node runs as a non-root user, thus it runs each service as that user. The
# uid is not the uid of the rvc images, because those images own signing keys.
RUN addgroup -g 10002 ethswarm && \
    adduser -u 10002 -G ethswarm -s /sbin/nologin -D ethswarm

# /etc/ethswarm stays the property of root: a service refuses a config file that
# its own user can change. The state directories are the StateDirectory= paths of
# the systemd units.
RUN mkdir -p /etc/ethswarm/credentials && \
    install -d -o ethswarm -g ethswarm -m 0755 /run/ethswarm && \
    install -d -o ethswarm -g ethswarm -m 0700 \
        /var/lib/ethswarm-chain /var/lib/ethswarm-discv5 /var/lib/ethswarm-p2p \
        /var/lib/ethswarm-sync /var/lib/ethswarm-verify

COPY --from=builder \
    /app/dist/cl-engine /app/dist/cl-verify /app/dist/cl-store \
    /app/dist/cl-chain /app/dist/cl-p2p /app/dist/cl-discv5 \
    /app/dist/cl-sync /app/dist/cl-api /app/dist/cl-node \
    /usr/local/bin/

VOLUME ["/var/lib/ethswarm-chain", "/var/lib/ethswarm-discv5", "/var/lib/ethswarm-p2p", \
    "/var/lib/ethswarm-sync", "/var/lib/ethswarm-verify"]

EXPOSE 5052 9000/tcp 9000/udp

# The probe reads the health route of cl-api, the last service that cl-node
# starts. BusyBox wget accepts a 200 only, thus syncing_status=200 replaces the
# 206 of a node that syncs. The route answers 503 before the first chain status.
HEALTHCHECK --interval=30s --timeout=5s --start-period=300s --retries=3 \
    CMD ["wget", "-q", "-Y", "off", "-T", "3", "-O", "/dev/null", "http://127.0.0.1:5052/eth/v1/node/health?syncing_status=200"]

USER ethswarm

# `launch` also needs `--network <name>`. Give it as the container command.
ENTRYPOINT ["/usr/local/bin/cl-node", "launch", "--foreground"]

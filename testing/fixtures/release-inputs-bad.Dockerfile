# Sample the release-input lint must reject: a tag with no digest, and a cargo
# build with no --locked.
FROM alpine:3.20
RUN cargo build --release

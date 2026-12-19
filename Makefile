.PHONY: build build-release check fmt clippy test test-fast coverage clean \
       docker-rvc docker-signer docker-keygen docker-bn docker-all architecture-doc \
       spec-vectors spec-vectors-verify spec-vectors-regen spec-kat \
       test-fork-transition check-fork-transition

# Build
build:
	cargo build

build-release:
	cargo build --release

# Docker
docker-rvc:
	docker build --target rvc -t rvc:latest .

docker-signer:
	docker build --target rvc-signer -t rvc-signer:latest .

docker-keygen:
	docker build --target rvc-keygen -t rvc-keygen:latest .

docker-bn:
	docker build --target ethswarm-bn -t ethswarm-bn:latest .

docker-all: docker-rvc docker-signer docker-keygen docker-bn

# Check and lint
check:
	cargo check

fmt:
	cargo fmt

fmt-check:
	cargo fmt --check

# The clippy commands of the CI `check` job, in the same order.
# scripts/tests/test_agents_clippy_parity.py keeps this list the same as ci.yml.
clippy:
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
	cargo clippy --locked -p rvc-signer-bin --all-targets --features dvt -- -D warnings
	cargo clippy --locked --workspace --lib --bins -- -D warnings

# Test. `cargo nextest` is the default. Plain `cargo test` still runs the
# same suite; it shares one process per test binary. nextest does not run
# doctests, so the nextest path runs them after the suite.
test:
	@if command -v cargo-nextest >/dev/null 2>&1; then \
		cargo nextest run --workspace --all-features && \
		cargo test --workspace --all-features --doc --locked ; \
	else \
		echo "cargo-nextest not installed; falling back to cargo test --workspace --all-features" ; \
		echo "Install with: cargo install cargo-nextest --locked" ; \
		cargo test --workspace --all-features ; \
	fi

test-verbose:
	cargo test -- --nocapture

# Named Gloas boundary gate (issue 7.5). Whole packages: a bare
# `test(fork_transition)` filter would drop the rvc-bin Gloas-head smoke.
test-fork-transition:
	@count=$$(CARGO_TERM_COLOR=never cargo nextest list --locked -p rvc -E 'test(fork_transition)' | grep -c fork_transition || true); \
	if [ "$$count" -eq 0 ]; then \
		echo "error: cargo nextest list --locked -p rvc -E 'test(fork_transition)' matched 0 tests" >&2; \
		exit 1; \
	fi; \
	echo "fork_transition tests: $$count"; \
	smoke=$$(CARGO_TERM_COLOR=never cargo nextest list --locked -p rvc-bin -E 'test(test_startup_reaches_ready_against_gloas_mock_bn)' | grep -c test_startup_reaches_ready_against_gloas_mock_bn || true); \
	if [ "$$smoke" -eq 0 ]; then \
		echo "error: cargo nextest list --locked -p rvc-bin -E 'test(test_startup_reaches_ready_against_gloas_mock_bn)' matched 0 tests" >&2; \
		exit 1; \
	fi; \
	echo "gloas smoke tests: $$smoke"; \
	cargo nextest run --locked -p rvc -p rvc-bin --final-status-level pass

# CI runs these tests in the test-all-features job. This target fails when a filter matches
# no test. NEXTEST_PACKAGES gives the packages of the run whose build it uses.
NEXTEST_PACKAGES ?= --workspace
check-fork-transition:
	cargo nextest run --locked $(NEXTEST_PACKAGES) --all-features --no-tests fail -E 'package(rvc) & test(fork_transition)'
	cargo nextest run --locked $(NEXTEST_PACKAGES) --all-features --no-tests fail -E 'package(rvc-bin) & test(test_startup_reaches_ready_against_gloas_mock_bn)'

# Fast tests via cargo-nextest (install once: cargo install cargo-nextest --locked).
# Falls back to plain cargo test if nextest is missing.
test-fast:
	@if command -v cargo-nextest >/dev/null 2>&1; then \
		cargo nextest run --workspace ; \
	else \
		echo "cargo-nextest not installed; falling back to cargo test --workspace" ; \
		echo "Install with: cargo install cargo-nextest --locked" ; \
		cargo test --workspace ; \
	fi

# Coverage
coverage:
	cargo llvm-cov --workspace

coverage-html:
	cargo llvm-cov --workspace --html

# Clean
clean:
	cargo clean

# Regenerate ARCHITECTURE.md crate-count + dependency graph from cargo metadata.
# CI enforces doc == generated via crates/tools/architecture-tests.
architecture-doc:
	cargo run -p rvc-architecture-tests --bin generate-architecture-md

# One archive cache for spec-tests and rvc-spec-vectors (testing/vectors.manifest.toml).
# PRESETS defaults to the pull-request set. mainnet is nightly and `make spec-kat`.
spec-vectors:
	dest="$${SPEC_VECTORS_DIR:-target/spec-vectors}"; \
	PRESETS="$${PRESETS:-general minimal}" \
		testing/fetch-vectors.sh testing/vectors.manifest.toml "$$dest"

# Digest-check tracked pyspec artifacts (testing/generated.lock). No Python.
spec-vectors-verify:
	testing/generated-vectors.sh verify

# Re-run the pinned pyspec recipe. Nightly only; PR jobs verify the digest.
spec-vectors-regen:
	testing/generated-vectors.sh regen

# Codegen SPEC_PROGRESSIVE_* / SPEC_GLOAS_* / KAT_GLOAS_* from artifacts + the
# 3.3a fixture tree (no network). --vectors is the fixture tree so P3/4.0
# regeneration stays hermetic; L1 roots come from
# vectors-generated/progressive/roots.yaml (pyspec pre-images), never JSON
# mix_in_length. Gloas signing roots are copied from
# vectors-generated/signing-roots/signing_roots.yaml (D28). Island L3
# signing roots are copied into src/gloas_signing_kat.rs (sibling of --out)
# from vectors-generated/gloas-signing-roots/signing_roots.yaml.
# Island container KATs are written to src/gloas_spec_kat.rs (sibling of --out)
# only when --gloas-vectors is passed. This target passes the shared archive
# directory, so a missing mainnet.tar.gz fails here instead of being skipped.
spec-kat:
	spec_tag=$$(sed -n 's/^SPEC_TAG=//p' testing/generated.lock | head -n 1); \
	root="$${SPEC_VECTORS_DIR:-target/spec-vectors}"; \
	cargo run -p rvc-spec-vectors --bin gen-spec-kat -- \
		--vectors crates/vc/rvc-spec-vectors/tests/fixtures \
		--out crates/vc/rvc-spec-vectors/src/spec_kat.rs \
		--gloas-vectors "$$root/consensus-specs/$$spec_tag"

# All checks (CI)
ci: fmt-check clippy test

# spec-tests

This crate runs the pinned test vectors as one libtest trial per case, then checks that every
vector file was read.

```bash
INCLUDE_OPTIONAL=1 PRESETS="general minimal" testing/fetch-vectors.sh   # sha256-verified into target/spec-vectors
INCLUDE_OPTIONAL=1 PRESETS="comptests" testing/fetch-vectors.sh         # the comptests stem; PRESETS="general minimal" skips it
cargo test -p spec-tests --release --test vectors
SPEC_SETS="ssz-specs minimal" cargo test -p spec-tests --release --test vectors
# A name filter reruns one case. Harness flags such as --test-threads go before the filter.
cargo test -p spec-tests --locked --test vectors -- comptests_gloas_fork_choice_compliance_minimal::shuffling_test::pyspec_tests::shuffling_test_2_120594810_12
```

- **Sets** (`src/suite.rs`): ssz-specs v0.1.0, consensus-spec-tests v1.7.0-beta.4 `general`,
  `minimal`, `mainnet` and `comptests` (Gloas minimal `fork_choice_compliance` runs through
  `fork_choice`, with `FORK_CHOICE_ROUNDTRIP` on each checks step; each Fulu handler directory
  has its own skip; pre-Fulu forks and the Python trees stay skipped),
  cryptography-specs v0.1.0 `tests.zip`, bls12-381-tests v0.1.2. Tags
  come from `testing/vectors.manifest.toml`. `SPEC_SETS` (space or comma separated) picks the
  sets, each then required; unset, ssz-specs and minimal are required and the others run when
  extracted. `SPEC_VECTORS_DIR` overrides `target/spec-vectors`.
- **Runners:** `ssz_generic` (ssz-specs fixtures, sample types transcribed from the fillers),
  `ssz_static` (Fulu and Gloas, types from `consensus-types`; decode, re-encode,
  `hash_tree_root`), `kzg` (cell handlers through `crypto-kzg` with `TrustedSetup::load_pinned`)
  `bls` (every handler through `crypto-bls`, `sign`/`aggregate`/`aggregate_verify` via its
  `test-vectors` feature), `networking` (the custody handlers through `consensus_types::das`,
  and the Gloas gossip handlers of `src/gossip.rs` through `gossip-validation`),
  `sanity` (Gloas `sanity/slots` through `state_transition::per_slot::process_slots`, and
  `sanity/blocks` through `state_transition::state_transition` with the in-process BLS backend,
  post-state `hash_tree_root`; each block also checks that the batch verdict of its signature
  sets is the per-set verdict), `finality` (Gloas `finality` with the blocks runner of
  `sanity`), `random` (Gloas `random` with the blocks runner of `sanity`, batch check on),
  `rewards` (Gloas `rewards`: `get_flag_index_deltas` for the source, target and head flags
  and `get_inactivity_penalty_deltas`, against each `*_deltas.ssz_snappy`), `operations`,
  `epoch_processing`, `fork` (Gloas `fork`: `upgrade_to_gloas` on the Fulu pre-state, then
  the Gloas post-state `hash_tree_root`) and `shuffling` (phase0 `shuffling/core`: the
  whole-list shuffle and the per-index `compute_shuffled_index` must both equal `mapping`).
  The state-transition runners check a `config.yaml` with one helper (`src/config.rs`).
  consensus-spec-tests cases also have their `manifest.yaml` checked against the directory.
- **Handler directories:** `kzg.rs`, `bls.rs` and `gossip.rs` list every handler they run and every
  one they know but do not run. Any other directory under `bls/`, `kzg/` or Gloas `networking/`
  fails the run, skip entry or not.
- **Skips:** `testing/skip.toml` (schema in `testing/skip.toml.example`, rules and groups in
  `testing/README.md`). The run fails on a case that is neither run nor skipped, on an expired
  entry, and on a stale entry of a scanned set.
- **Coverage guard** (`src/coverage.rs`, after Lighthouse's `check_all_files_accessed.py`):
  handlers read vector files only through `coverage::Reads`. After an unfiltered run, any file
  under a scanned root that was not read fails the run and is listed, unless its case is
  skipped or a `file` entry excuses it. The roots are walked again at the end, and a file that
  was not there when the cases were planned fails the run too. Filtered runs (`-- <name>`,
  `--skip`, `--ignored`) turn the guard off.
- **Setup:** every scanned set must hold files, including its runnable subtrees (e.g.
  `tests/minimal/{fulu,gloas}/ssz_static`, `tests/<preset>/phase0/shuffling`,
  cryptography-specs `tests/{bls,kzg}`). Setup and
  skip-list errors exit 101 before any trial runs, whatever the name filter.
- **`deserialization_G1` and KeyValidate:** the suite expects the compressed identity to
  decode; `PublicKey::from_validated_bytes` rejects it as a key (`PublicKeyIsInfinity`, reported
  only after a successful decode), so the runner counts that error as a decode. See `src/bls.rs`.
- **SSZ crates:** pinned through `[patch.crates-io]` in the root `Cargo.toml` to the same
  revisions as Lighthouse `unstable`.

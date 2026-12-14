# gossip-validation test fixtures

Vendored unchanged; only the files that the tests use are copied.

- `consensus-specs/<case>/`: ethereum/consensus-specs release `v1.7.0-beta.4`, asset
  `minimal.tar.gz` (sha256 `26d09aea70c62ed235a120a95082d544ab1c2e6fe36bd35ea1bd5da62f3b7b68`, the
  pin of `testing/vectors.manifest.toml`), archive path
  `tests/minimal/gloas/networking/gossip_data_column_sidecar/pyspec_tests/<case>/`. A case here has
  its `meta.yaml`, the sidecar of its message and the block that the sidecar names.
- The KZG trusted setup is not vendored here. The tests load the copy of crypto-kzg through
  `crypto_kzg::TrustedSetup::load_pinned`.

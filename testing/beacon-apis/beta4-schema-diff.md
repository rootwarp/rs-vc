# Beacon-APIs `01e99a6` Gloas schemas against consensus-specs v1.7.0-beta.4

The OpenAPI banner at `01e99a6` still names `v1.7.0-beta.3`. The consensus target of this
repository is `v1.7.0-beta.4`. This table lists each difference and the decision for it.

| Difference | Decision |
| --- | --- |
| `beacon-node-oapi.yaml` `info.version` still names `v1.7.0-beta.3`. | Validate responses against the vendored `01e99a6` schemas. The banner text does not change a field. |
| Gloas YAML `description` links cite `consensus-specs` `v1.7.0-beta.3`. | Keep the vendored files byte-identical to `01e99a6`. The link target does not change a field. |
| `/eth/v2/beacon/blocks/{block_id}` JSON `data.anyOf` lists Gloas through Phase0 and omits `Fulu.SignedBeaconBlock`, while `version` still enumerates `fulu`. | Serve Fulu blocks as today. The matrix JSON 200 case uses a Mainnet Gloas block, which the `anyOf` accepts. Fulu SSZ 200 stays `application/octet-stream`. |
| Gloas `BeaconBlock` is `allOf` of `Altair.BeaconBlockCommon` and `body`. `consensus-types` lists `slot`, `proposer_index`, `parent_root`, `state_root`, and `body` on `BeaconBlock`. | The field set is the same after composition. Serve the `consensus-types` JSON. |
| Gloas `AggregateAndProof` is `allOf` of `Aggregate` and `selection_proof`. `consensus-types` lists `aggregator_index`, `aggregate`, and `selection_proof`. | The field set is the same after composition. The v1 subset does not serve this object. |
| `consensus-types` has `IndexedPayloadAttestation`, `NewPayloadRequest`, `PartialDataColumnSidecar`, `PartialDataColumnPartsMetadata`, and `PartialDataColumnGroupID`. The `01e99a6` Gloas YAML has no object of those names. | These types are not in the v1 subset responses. No serving change. |
| The `01e99a6` Gloas YAML has API objects that are not `consensus-types` containers (`BlockContents`, builder API entries, light-client objects). | These objects are not beta.4 consensus containers. No serving change. |
| Field-by-field comparison of the shared Gloas containers (`BeaconState`, `BeaconBlockBody`, `Attestation`, `ExecutionPayload`, `ExecutionPayloadBid`, `ExecutionRequests`, `Builder`, payload attestations, and the signed envelopes) finds the same field names in the same order. | No schema change against beta.4. Serve the current JSON and SSZ. |

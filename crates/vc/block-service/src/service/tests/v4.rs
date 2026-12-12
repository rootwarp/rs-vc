//! Issue 6.5: ForkName-threaded V4 production dispatch.

use super::*;
use async_trait::async_trait;
use beacon::{BuilderEntry, BuilderRequestAuth, SignedBuilderRequestAuth};
use eth_types::body_tree_hash_root;
use std::sync::Arc;
use std::time::Duration;

fn gloas_unblinded(slot: Slot) -> MockBeaconClient {
    MockBeaconClient::unblinded(gloas_block(slot)).with_consensus_version("gloas")
}

fn gloas_ssz_client(slot: Slot) -> MockBeaconClient {
    let block = gloas_block(slot);
    let ssz_bytes = build_gloas_beacon_block_ssz(
        block.slot,
        block.proposer_index,
        block.parent_root,
        block.state_root,
        &block.body,
    );
    MockBeaconClient::from_response(ProduceBlockResponse {
        data: serde_json::Value::Null,
        is_blinded: false,
        consensus_version: "gloas".to_string(),
        execution_payload_value: Some("99999".to_string()),
        is_ssz: true,
        ssz_bytes: Some(ssz_bytes),
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    })
}

struct FixedBuilderConfig(BuilderConfig);

#[async_trait]
impl BuilderConfigProvider for FixedBuilderConfig {
    async fn builder_config_for(&self, _pubkey: &[u8; 48], _slot: Slot) -> BuilderConfig {
        self.0.clone()
    }
}

fn sample_signed_builder_config() -> BuilderConfig {
    BuilderConfig {
        min_bid: 7,
        builder_boost_factor: 1,
        builders: vec![BuilderEntry {
            url: "https://relay.example".to_string(),
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth { data: "0xab".to_string(), slot: 2240 },
                signature: format!("0x{}", "aa".repeat(96)),
            },
            builder_pubkeys: vec![],
            max_execution_payment: 0,
            min_bid: 7,
            builder_boost_factor: 1,
        }],
    }
}

#[tokio::test]
async fn test_gloas_epoch_calls_produce_block_v4() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_unblinded(slot));
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "Gloas proposal must succeed: {result:?}");

    assert!(
        beacon.produce_v3_calls.lock().unwrap().is_empty(),
        "Gloas must not call produce_block_v3"
    );
    let v4 = beacon.produce_v4_calls.lock().unwrap();
    assert_eq!(v4.len(), 1, "Gloas-epoch slot must call produce_block_v4");
    assert_eq!(v4[0].slot, slot);
    assert!(v4[0].randao_reveal.starts_with("0x"));
    assert!(v4[0].graffiti.is_some());
    assert_eq!(v4[0].builder_config.builder_boost_factor, 150);
    assert_eq!(v4[0].builder_config.min_bid, 0);
    assert!(v4[0].builder_config.builders.is_empty());
}

/// `propose_block_until` passes its deadline into V4 produce. Each call keeps
/// its own instant. `propose_block` passes `None`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn propose_block_until_forwards_the_deadline_to_produce_v4() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_unblinded(slot).with_produce_error());
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );
    let first = tokio::time::Instant::now() + Duration::from_millis(40);
    let second = tokio::time::Instant::now() + Duration::from_millis(400);
    let fence = beacon::DutyFence::open();
    assert!(service
        .propose_block_until(slot, &pubkey, 42, None, produce_by(first), &fence)
        .await
        .is_err());
    assert!(service
        .propose_block_until(slot, &pubkey, 42, None, produce_by(second), &fence)
        .await
        .is_err());
    assert!(service.propose_block(slot, &pubkey, 42, None).await.is_err());
    let recorded = beacon.recorded_deadline();
    assert!(
        recorded.iter().all(|(kind, _)| *kind == super::mocks::RecordedProduce::V4),
        "V4 produce must not record a V3 call: {recorded:?}"
    );
    assert_eq!(
        recorded.into_iter().map(|(_, deadline)| deadline).collect::<Vec<_>>(),
        vec![Some(first), Some(second), None]
    );
    assert!(beacon.produce_v3_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_fulu_epoch_calls_produce_block_v3() {
    let pubkey = test_pubkey();
    let slot = test_fulu_slot();
    let mut block = test_block(slot);
    block.body = test_body_ssz_for_version("fulu");
    let beacon = Arc::new(MockBeaconClient::unblinded(block).with_consensus_version("fulu"));
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "Fulu proposal must succeed: {result:?}");

    assert!(
        beacon.produce_v4_calls.lock().unwrap().is_empty(),
        "Fulu must not call produce_block_v4"
    );
    let v3 = beacon.produce_v3_calls.lock().unwrap();
    assert_eq!(v3.len(), 1, "Fulu-epoch slot must call produce_block_v3");
    assert_eq!(v3[0].slot, slot);
}

#[tokio::test]
async fn test_fulu_slot_gloas_version_unblinded_json_drops_duty_before_hasher() {
    let pubkey = test_pubkey();
    let slot = test_fulu_slot();
    let beacon =
        Arc::new(MockBeaconClient::unblinded(test_block(slot)).with_consensus_version("gloas"));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("Gloas-versioned unblinded JSON on a Fulu slot must fail closed");
    assert!(
        matches!(
            err,
            BlockServiceError::ConsensusVersionMismatch { ref expected, ref got }
            if expected == "fulu" && got == "gloas"
        ),
        "expected ConsensusVersionMismatch fulu vs gloas, got {err:?}"
    );
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_ssz_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_fulu_slot_gloas_version_unblinded_ssz_drops_duty_before_hasher() {
    let pubkey = test_pubkey();
    let slot = test_fulu_slot();
    let beacon = Arc::new(MockBeaconClient::ssz_with_version(slot, 42, false, "gloas"));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("Gloas-versioned unblinded SSZ on a Fulu slot must fail closed");
    assert!(
        matches!(
            err,
            BlockServiceError::ConsensusVersionMismatch { ref expected, ref got }
            if expected == "fulu" && got == "gloas"
        ),
        "expected ConsensusVersionMismatch fulu vs gloas, got {err:?}"
    );
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_ssz_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_v4_consensus_version_mismatch_drops_duty_before_signer() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = MockBeaconClient::unblinded(test_block(slot)).with_consensus_version("fulu");
    let signer = MockSigner::new();
    let signer_arc = Arc::new(signer);
    let service = BlockService::for_test(
        signer_arc.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("mismatched Eth-Consensus-Version must drop the duty");
    assert!(
        matches!(
            err,
            BlockServiceError::ConsensusVersionMismatch { ref expected, ref got }
            if expected == "gloas" && got == "fulu"
        ),
        "expected ConsensusVersionMismatch gloas vs fulu, got {err:?}"
    );
    assert!(
        signer_arc.header_calls.lock().unwrap().is_empty(),
        "version mismatch must not call sign_block_header"
    );
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "version mismatch must not call sign_block"
    );
}

#[tokio::test]
async fn test_builder_only_circuit_breaker_fails_at_gloas() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_unblinded(slot));
    let cb = Arc::new(CircuitBreakerState::new(1, 0));
    cb.record_miss();
    assert!(cb.is_tripped());

    let service = BlockService::with_circuit_breaker(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
        cb,
        isolated_metrics(),
    );

    let err = service
        .propose_block_with_mode(slot, &pubkey, BlockSelectionMode::BuilderOnly)
        .await
        .expect_err("BuilderOnly + tripped breaker must miss at Gloas");
    assert!(matches!(err, BlockServiceError::BuilderOnly(_)), "expected BuilderOnly, got {err:?}");
    assert!(beacon.produce_v3_calls.lock().unwrap().is_empty());
    assert!(
        beacon.produce_v4_calls.lock().unwrap().is_empty(),
        "tripped BuilderOnly must not produce at Gloas"
    );
}

#[tokio::test]
async fn test_gloas_blinded_flag_drops_the_duty() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let mut beacon = gloas_unblinded(slot);
    beacon.produce_response.as_mut().unwrap().is_blinded = true;
    let beacon = Arc::new(beacon);
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("blinded at Gloas");
    assert!(
        matches!(err, BlockServiceError::BlindedNotSupportedAtGloas { slot: got } if got == slot),
        "{err:?}"
    );
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_blinded_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_blinded_full_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_gloas_electra_body_fails_closed_without_signer() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = MockBeaconClient::unblinded(test_block(slot)).with_consensus_version("gloas");
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("Electra body at Gloas must not Electra-hash");
    assert!(matches!(err, BlockServiceError::Gloas(_)), "expected GloasError, got {err:?}");
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
}

/// The signed header and the returned root of [`gloas_block`] at the Gloas slot.
fn assert_external_bid_kat(header: &signer::BeaconBlockHeaderFields, block_root: Root) {
    assert_eq!(
        hex::encode(header.body_root),
        rvc_spec_vectors::gloas_fixture_kat::KAT_GLOAS_EXTERNAL_BID_BODY_ROOT
    );
    assert_eq!(
        hex::encode(header.object_root()),
        rvc_spec_vectors::gloas_fixture_kat::KAT_GLOAS_EXTERNAL_BID_BLOCK_ROOT
    );
    assert_eq!(
        hex::encode(block_root),
        rvc_spec_vectors::gloas_fixture_kat::KAT_GLOAS_EXTERNAL_BID_BLOCK_ROOT
    );
}

#[tokio::test]
async fn test_gloas_header_uses_island_body_leaf() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    assert!(
        body_tree_hash_root(&gloas_body_ssz()).is_err(),
        "fixture must not be Electra/Deneb-decodable"
    );

    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(gloas_unblinded(slot)),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "Gloas island body must sign: {result:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1);
    assert_external_bid_kat(&headers[0].header, result.unwrap().block_root);
}

#[tokio::test]
async fn test_gloas_ssz_e2e_signs_with_island_body_leaf() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_ssz_client(slot));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "Gloas SSZ proposal must succeed: {result:?}");
    assert_eq!(beacon.publish_ssz_calls.lock().unwrap().len(), 1);
    assert!(beacon.publish_calls.lock().unwrap().is_empty());
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1);
    assert_external_bid_kat(&headers[0].header, result.unwrap().block_root);
}

#[tokio::test]
async fn test_v4_builder_config_reuses_provider_auth_and_mode_boost() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_unblinded(slot));
    let provided = sample_signed_builder_config();
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    )
    .with_builder_config_provider(Arc::new(FixedBuilderConfig(provided.clone())));

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "{result:?}");
    let captured = &beacon.produce_v4_calls.lock().unwrap()[0].builder_config;
    assert_eq!(captured.builder_boost_factor, 150);
    assert_eq!(captured.min_bid, 0);
    assert_eq!(captured.builders.len(), 1);
    let entry = &captured.builders[0];
    let provided_entry = &provided.builders[0];
    assert_eq!(entry.url, provided_entry.url);
    assert_eq!(entry.auth, provided_entry.auth);
    assert_eq!(entry.builder_pubkeys, provided_entry.builder_pubkeys);
    assert_eq!(entry.max_execution_payment, provided_entry.max_execution_payment);
    assert_eq!(entry.builder_boost_factor, 150);
    assert_eq!(entry.min_bid, 0);
}

#[tokio::test]
async fn test_v4_builders_empty_without_provider_even_if_store_has_urls() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let store = test_validator_store(&pubkey);
    store.set_global_builders(vec!["https://relay.example".to_string()]).unwrap();
    let beacon = Arc::new(gloas_unblinded(slot));
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(
        beacon.produce_v4_calls.lock().unwrap()[0].builder_config.builders.is_empty(),
        "must not invent unsigned builder auth"
    );
}

#[test]
fn test_gloas_block_signing_root() {
    use crypto::{compute_domain, compute_signing_root, DOMAIN_BEACON_PROPOSER};

    let ssz = hex::decode(rvc_spec_vectors::gloas_spec_kat::SPEC_GLOAS_BEACON_BLOCK_SSZ).unwrap();
    let (block, _) = beacon::ssz_deser::deserialize_beacon_block_from_ssz(
        &ssz,
        beacon::ssz_deser::SszBlockFormat::BeaconBlock,
    )
    .expect("official BeaconBlock SSZ");
    let (header, block_root) = gloas_header_and_root(&block).expect("valid Gloas body");
    let island_root = eth_types::gloas_block_root(
        &eth_types::HeaderFields {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
        },
        &block.body,
    )
    .expect("valid Gloas body");
    assert_eq!(header.body_root, eth_types::gloas_body_root(&block.body).unwrap());
    assert_eq!(block_root, island_root);
    assert_eq!(header.object_root(), island_root);

    // pyspec argv: --fork-version 0x07000001, zero GVR (gloas_signing_kat provenance).
    let domain = compute_domain(DOMAIN_BEACON_PROPOSER, [0x07, 0x00, 0x00, 0x01], [0u8; 32]);
    let got = compute_signing_root(&block_root, domain);
    assert_eq!(hex::encode(got), rvc_spec_vectors::gloas_fixture_kat::KAT_GLOAS_BLOCK_SIGNING_ROOT);
}

#[tokio::test]
async fn test_gloas_invalid_body_drops_duty_without_signer_or_publish() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let mut block = gloas_block(slot);
    block.body.truncate(block.body.len() / 2);
    let beacon = Arc::new(MockBeaconClient::unblinded(block).with_consensus_version("gloas"));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("InvalidBody must drop the duty");
    assert!(
        matches!(err, BlockServiceError::Gloas(eth_types::GloasError::InvalidBody { .. })),
        "expected GloasError::InvalidBody, got {err:?}"
    );
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_ssz_calls.lock().unwrap().is_empty());
}

#[test]
fn test_gloas_header_helper_uses_island_not_electra_htr() {
    let src = include_str!("../mod.rs");
    let start = src.find("fn gloas_header_and_root").expect("gloas_header_and_root must exist");
    let rest = &src[start + 1..];
    let end = rest.find("\nfn ").expect("helper must be followed by another fn");
    let body = &src[start..start + 1 + end];
    assert!(body.contains("gloas_block_root"), "{body}");
    assert!(body.contains("gloas_body_root"), "{body}");
    assert!(!body.contains("compute_block_root"), "{body}");
    assert!(!body.contains("body_tree_hash_root"), "{body}");
}

#[test]
fn test_gloas_v4_helpers_do_not_read_is_blinded_or_electra_htr() {
    let src = include_str!("../mod.rs");
    for name in ["sign_and_publish_v4", "sign_and_publish_envelope"] {
        let needle = format!("async fn {name}");
        let start = src.find(&needle).unwrap_or_else(|| panic!("{name} must exist"));
        let rest = &src[start..];
        let end = rest.find("\n    async fn ").expect("helper must be followed by another method");
        let body = &rest[..end];
        if name == "sign_and_publish_v4" {
            assert!(
                body.contains("reject_blinded_at_gloas"),
                "{name} must reject a blinded Gloas response"
            );
            assert_eq!(
                body.matches("is_blinded").count(),
                1,
                "{name} must pass the blinded flag only into reject_blinded_at_gloas:\n{body}"
            );
        } else {
            assert!(!body.contains("is_blinded"), "{name} must not read is_blinded:\n{body}");
        }
        assert!(!body.contains("compute_block_root"), "{name} must not call compute_block_root");
        assert!(!body.contains("body_tree_hash_root"), "{name} must not call body_tree_hash_root");
        assert!(!body.contains("header_from_full"), "{name} must not call header_from_full");
        assert!(!body.contains("parse_full_block"), "{name} must not call parse_full_block");
    }
}

/// #731: `BnManager` gets the duty, so it can drop a stale V4 block.
#[tokio::test]
async fn produce_v4_carries_the_parents_of_the_duty() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(gloas_unblinded(slot));
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );
    let parents = ExpectedParents { root: [0x01; 32], parent: Some([0x77; 32]), closed: false };
    service.propose_block(slot, &pubkey, 42, Some(parents)).await.expect("block");

    let duty = beacon.last_duty.lock().unwrap().expect("duty was sent");
    assert_eq!(duty.expected_proposer_index, 42);
    assert_eq!(duty.expected_parent_root, Some([0x01; 32]));
    assert_eq!(duty.alternate_parent_root, Some([0x77; 32]));
    assert_eq!(duty.expected_consensus_version, eth_types::ForkName::Gloas);
    assert_eq!(duty.expected_fee_recipient, None, "a Gloas block has no payload to check");
}

/// A Gloas parent mismatch is dropped before the header signer.
#[tokio::test]
async fn test_gloas_parent_mismatch_drops_duty_before_signer() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let signer = Arc::new(MockSigner::new());
    let beacon = Arc::new(gloas_unblinded(slot));
    let service = BlockService::for_test(
        signer.clone(),
        beacon,
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );
    let err = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: [0xee; 32], parent: None, closed: false }),
        )
        .await
        .expect_err("parent mismatch");
    assert!(matches!(err, BlockServiceError::ParentRootMismatch { .. }), "{err:?}");
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
}

/// A V4 publish parse error after the header is signed is a publication failure.
#[tokio::test]
#[tracing_test::traced_test]
async fn test_v4_post_sign_parse_is_logged_as_publication_failure() {
    let pubkey = test_pubkey();
    let slot = test_gloas_slot();
    let beacon = Arc::new(
        MockBeaconClient::from_response(self_build_json_response(slot)).with_publish_parse_error(),
    );
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon,
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule_with_near_gloas()),
        [0xaa; 32],
    );
    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("publish parse");
    assert_eq!(signer.header_calls.lock().unwrap().len(), 1);
    assert_eq!(err.to_string(), "beacon error: parse error: publish body");
    assert!(matches!(err, BlockServiceError::Beacon(_)));
    assert!(logs_contain("Block publication failed"));
    assert!(!logs_contain("Block response rejected before publication"));
}

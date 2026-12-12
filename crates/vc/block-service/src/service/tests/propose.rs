//! Propose-path and validation tests for block-service.

use super::*;
use eth_types::{BeaconBlock, BlindedBeaconBlock};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn test_compute_block_root_matches_tree_hash() {
    use tree_hash::TreeHash;
    let block = eth_types::external_vector_electra_block();
    let layout = eth_types::BodyForkLayout::Electra;
    let root = compute_block_root_for_layout(&block, layout).expect("valid Electra vector body");
    assert_eq!(root, block.tree_hash_root().0);
    let expected = hex::decode(eth_types::EXTERNAL_ELECTRA_BLOCK_ROOT_HEX).unwrap();
    assert_eq!(
        root.as_slice(),
        expected.as_slice(),
        "compute_block_root_for_layout must match remerkleable EXTERNAL_ELECTRA_BLOCK_ROOT_HEX"
    );
    let header = header_from_full(&block, layout).expect("electra header");
    assert_eq!(header.object_root(), root, "pre-Gloas block root equals the header root");
}

#[test]
fn test_compute_blinded_block_root_matches_tree_hash() {
    use tree_hash::TreeHash;
    let block = test_blinded_block(200);
    let layout = eth_types::BodyForkLayout::Deneb;
    let root = compute_blinded_block_root_for_layout(&block, layout).unwrap();
    let expected = block.tree_hash_root();
    assert_eq!(root, expected.0);
    let header = header_from_blinded(&block, layout).expect("deneb blinded header");
    assert_eq!(header.object_root(), root, "pre-Gloas blinded block root equals the header root");
}

#[test]
fn test_compute_blinded_block_root_matches_external_vector() {
    let block = eth_types::external_vector_electra_blinded_block();
    let layout = eth_types::BodyForkLayout::Electra;
    let root = compute_blinded_block_root_for_layout(&block, layout)
        .expect("valid external vector blinded body");
    let expected = hex::decode(eth_types::EXTERNAL_BLINDED_ELECTRA_BLOCK_ROOT_HEX).unwrap();
    assert_eq!(
        root.as_slice(),
        expected.as_slice(),
        "compute_blinded_block_root_for_layout must match remerkleable external blinded Electra block root"
    );
    let header = header_from_blinded(&block, layout).expect("electra blinded header");
    assert_eq!(header.object_root(), root, "pre-Gloas blinded block root equals the header root");
}

#[test]
fn test_compute_block_root_matches_external_deneb_vector() {
    let block = eth_types::external_vector_deneb_block();
    let layout = eth_types::BodyForkLayout::Deneb;
    let root =
        compute_block_root_for_layout(&block, layout).expect("valid Deneb external vector body");
    let expected = hex::decode(eth_types::EXTERNAL_DENEB_BLOCK_ROOT_HEX).unwrap();
    assert_eq!(
        root.as_slice(),
        expected.as_slice(),
        "compute_block_root_for_layout must match remerkleable external Deneb block root"
    );
    let header = header_from_full(&block, layout).expect("deneb header");
    assert_eq!(header.object_root(), root, "pre-Gloas block root equals the header root");
}

#[test]
fn test_compute_blinded_block_root_matches_external_deneb_vector() {
    let block = eth_types::external_vector_deneb_blinded_block();
    let layout = eth_types::BodyForkLayout::Deneb;
    let root =
        compute_blinded_block_root_for_layout(&block, layout).expect("valid Deneb blinded body");
    let expected = hex::decode(eth_types::EXTERNAL_DENEB_BLOCK_ROOT_HEX).unwrap();
    assert_eq!(
        root.as_slice(),
        expected.as_slice(),
        "compute_blinded_block_root_for_layout must match remerkleable external Deneb block root"
    );
    let header = header_from_blinded(&block, layout).expect("deneb blinded header");
    assert_eq!(header.object_root(), root, "pre-Gloas blinded block root equals the header root");
}

#[test]
fn test_malformed_body_returns_error_not_panic() {
    let block = BeaconBlock {
        slot: 1,
        proposer_index: 0,
        parent_root: [0u8; 32],
        state_root: [0u8; 32],
        body: vec![0xde, 0xad],
    };
    let err = compute_block_root(&block).expect_err("malformed body must error");
    assert!(matches!(err, BlockServiceError::Parse(_)), "expected Parse error, got {err:?}");

    let blinded = BlindedBeaconBlock {
        slot: 1,
        proposer_index: 0,
        parent_root: [0u8; 32],
        state_root: [0u8; 32],
        body: vec![0xbe, 0xef],
    };
    let err = compute_blinded_block_root(&blinded).expect_err("malformed blinded body");
    assert!(matches!(err, BlockServiceError::Parse(_)));
}

#[tokio::test]
async fn test_propose_block_unblinded() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(fork.clone()),
        gvr,
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_ok());
    let proposal = result.unwrap();
    assert_eq!(proposal.slot, slot);
    assert!(!proposal.is_blinded);
    assert_eq!(proposal.consensus_version, "deneb");
    assert_eq!(proposal.value_wei, Some("12345".to_string()));
    assert_ne!(proposal.block_root, [0u8; 32]);

    beacon_arc.assert_last_produce_slot(slot);
    beacon_arc.assert_last_published_block(slot, 42);
    signer_arc.assert_last_sign_block_domain(&fork, &gvr);
    signer_arc.assert_last_sign_block_header(&fork, &gvr);
}

/// `propose_block_until` passes its deadline into V3 produce. Each call keeps
/// its own instant. `propose_block` passes `None`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn propose_block_until_forwards_the_deadline_to_produce_v3() {
    let pubkey = test_pubkey();
    let slot = 100;
    let beacon = Arc::new(MockBeaconClient::unblinded(test_block(slot)).with_produce_error());
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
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
    assert_eq!(
        beacon.recorded_deadline(),
        vec![
            (super::mocks::RecordedProduce::V3, Some(first)),
            (super::mocks::RecordedProduce::V3, Some(second)),
            (super::mocks::RecordedProduce::V3, None),
        ]
    );
}

/// D29: two distinct produce answers exist, but sign + publish is single-flight.
///
/// `produce_queue` is drained by both v3 and v4 so 6.5 cannot drop this pin.
/// Slashing-DB row count is covered by signer `reserve_block` tests; here
/// `MockSigner.block_calls` is the stand-in (one sign = one staged row).
#[tokio::test]
async fn test_two_candidates_one_signature_one_publish() {
    let pubkey = test_pubkey();
    let slot = 100;
    let mut block_a = test_block(slot);
    let mut block_b = test_block(slot);
    block_a.parent_root = [0x0a; 32];
    block_b.parent_root = [0x0b; 32];

    let beacon = Arc::new(MockBeaconClient::unblinded_candidates(vec![block_a, block_b]));
    let signer = Arc::new(MockSigner::new());
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(fork),
        gvr,
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "proposal must succeed on the first candidate: {result:?}");

    let produce_n = beacon.produce_full_calls.lock().unwrap().len();
    let sign_n = signer.block_calls.lock().unwrap().len();
    let header_n = signer.header_calls.lock().unwrap().len();
    let publish_n = beacon.publish_full_calls.lock().unwrap().len();
    assert_eq!(produce_n, 1, "must not re-produce after the first BlockContents");
    assert_eq!(sign_n, 1, "exactly one signature (slashing-DB stand-in: one signed block)");
    assert_eq!(header_n, 1);
    assert_eq!(publish_n, 1, "exactly one block publish");
    beacon.assert_last_published_block(slot, 42);

    let leftover = beacon.produce_queue.lock().unwrap().len();
    assert_eq!(leftover, 1, "second distinct BlockContents must remain unused");
}

/// Issue 2.10: the "Block publication success" info milestone logs the
/// block_root TRUNCATED (0x{first10}...{last8}), never the full 64-hex.
#[tracing_test::traced_test]
#[tokio::test]
// kat_exempt: logging truncation only — asserts publish hex is redacted, not a spec root
async fn test_propose_block_publish_truncates_block_root() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = Arc::new(MockBeaconClient::unblinded(block));
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon,
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(fork),
        gvr,
    );

    let proposal = service.propose_block(slot, &pubkey, 42, None).await.unwrap();

    let full = hex::encode(proposal.block_root);
    let truncated = format!("0x{}...{}", &full[..10], &full[full.len() - 8..]);
    assert!(logs_contain("Block publication success"), "publish milestone must fire");
    assert!(logs_contain(&truncated), "publish line must show the truncated block_root");
    assert!(!logs_contain(&full), "publish line must NOT show the full block root hex");
}

#[tokio::test]
async fn test_propose_block_blinded() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new();
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(fork.clone()),
        gvr,
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_ok());
    let proposal = result.unwrap();
    assert_eq!(proposal.slot, slot);
    assert!(proposal.is_blinded);
    assert_eq!(proposal.consensus_version, "deneb");
    assert!(proposal.value_wei.is_none());
    assert_ne!(proposal.block_root, [0u8; 32]);

    beacon_arc.assert_last_produce_slot(slot);
    beacon_arc.assert_last_published_blinded_block(slot, 42);
    signer_arc.assert_last_sign_block_domain(&fork, &gvr);
    signer_arc.assert_last_sign_block_header(&fork, &gvr);
}

#[tokio::test]
async fn test_propose_block_gloas_slot_deneb_version_mismatch_drops_duty() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new();
    let mut fork = test_fork_schedule();
    fork.gloas_fork_epoch = 0;
    let gvr: Root = [0xaa; 32];

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(fork),
        gvr,
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("Gloas slot with deneb Eth-Consensus-Version must fail closed");
    assert!(
        matches!(
            err,
            BlockServiceError::ConsensusVersionMismatch { ref expected, ref got }
            if expected == "gloas" && got == "deneb"
        ),
        "expected ConsensusVersionMismatch, got {err:?}"
    );
    assert!(
        signer_arc.header_calls.lock().unwrap().is_empty(),
        "Gloas blinded must not call sign_block_header"
    );
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "Gloas blinded must not call sign_block"
    );
    assert!(beacon_arc.publish_blinded_calls.lock().unwrap().is_empty());
    assert!(beacon_arc.publish_blinded_full_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_propose_block_blinded_gloas_version_returns_typed_error_without_signer() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let mut beacon = MockBeaconClient::blinded(block);
    beacon.produce_response.as_mut().unwrap().consensus_version = "gloas".to_string();
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let service = BlockService::for_test(
        signer_arc.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("gloas consensus_version blinded must fail closed");
    assert!(
        matches!(err, BlockServiceError::BlindedNotSupportedAtGloas { slot: s } if s == slot),
        "expected BlindedNotSupportedAtGloas, got {err:?}"
    );
    assert!(signer_arc.header_calls.lock().unwrap().is_empty());
    assert!(signer_arc.block_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_propose_block_signing_failure() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new().with_block_error();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, BlockServiceError::Signer(_)));
}

#[tokio::test]
async fn test_propose_block_randao_failure() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new().with_randao_error();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, BlockServiceError::Signer(_)));
}

#[tokio::test]
async fn test_propose_block_beacon_produce_failure() {
    // test_validator_store wires builder_boost_factor = 150, so the
    // default MaxProfit mode sends boost = 150 > 0 to the BN.  After the
    // H-3 fix, a BN error on a builder attempt is tagged BuilderFailure
    // (not Beacon) so that the coordinator can correctly scope
    // circuit-breaker misses.
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block).with_produce_error();
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    // MaxProfit with boost = 150 → BuilderFailure (not Beacon) — H-3.
    assert!(
        matches!(err, BlockServiceError::BuilderFailure(_)),
        "MaxProfit BN error must be BuilderFailure, got {err:?}"
    );
}

#[tokio::test]
async fn test_propose_block_beacon_publish_failure() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block).with_publish_error();
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, BlockServiceError::Beacon(_)));
}

#[tokio::test]
async fn test_propose_block_uses_validator_preferences() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);

    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        Arc::new(beacon),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    // Verify graffiti + boost via the single capturing mock (full produce capture).
    let last = service.beacon.last_produce_call();
    assert!(last.graffiti.is_some());
    let graffiti_str = last.graffiti.unwrap();
    assert!(graffiti_str.starts_with("0x"));
    // "hello" = 68656c6c6f
    assert!(graffiti_str.contains("68656c6c6f"));
    assert_eq!(last.builder_boost_factor, Some(150));
}

#[tokio::test]
async fn test_propose_block_routes_blinded_to_blinded_endpoint() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new();

    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(signer),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    assert_eq!(beacon_arc.publish_blinded_calls.lock().unwrap().len(), 1);
    assert!(beacon_arc.publish_full_calls.lock().unwrap().is_empty());
    beacon_arc.assert_last_produce_slot(slot);
    beacon_arc.assert_last_published_blinded_block(slot, 42);
}

#[tokio::test]
async fn test_propose_block_routes_unblinded_to_unblinded_endpoint() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(signer),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    assert_eq!(beacon_arc.publish_full_calls.lock().unwrap().len(), 1);
    assert!(beacon_arc.publish_blinded_calls.lock().unwrap().is_empty());
    beacon_arc.assert_last_produce_slot(slot);
    beacon_arc.assert_last_published_block(slot, 42);
}

#[tokio::test]
async fn test_blinded_block_signing_failure_prevents_publish() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new().with_block_error();

    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(signer),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), BlockServiceError::Signer(_)));

    // Verify no publish calls were made
    assert!(beacon_arc.publish_blinded_calls.lock().unwrap().is_empty());
    assert!(beacon_arc.publish_full_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_blinded_block_publish_failure() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block).with_publish_error();
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_err());
    // A blinded publish error is a builder miss, including when the beacon node fails.
    assert!(
        matches!(result.unwrap_err(), BlockServiceError::BuilderFailure(_)),
        "blinded publish failure must be BuilderFailure"
    );
    assert_eq!(
        signer.header_calls.lock().unwrap().len(),
        1,
        "one signature, then the publish fails"
    );
}

#[tokio::test]
async fn test_blinded_and_unblinded_same_slot_have_different_block_roots() {
    let pubkey = test_pubkey();
    let slot = 100;

    // Propose unblinded block
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block.clone());
    let signer = MockSigner::new();
    let signer_arc = Arc::new(signer);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        Arc::new(beacon),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let unblinded_result = service.propose_block(slot, &pubkey, 42, None).await.unwrap();

    // Propose blinded block at same slot
    let blinded_block = test_blinded_block(slot);
    let beacon2 = MockBeaconClient::blinded(blinded_block.clone());
    let signer2 = MockSigner::new();
    let signer2_arc = Arc::new(signer2);
    let store2 = test_validator_store(&pubkey);
    let service2 = BlockService::for_test(
        signer2_arc.clone(),
        Arc::new(beacon2),
        Arc::new(store2),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let blinded_result = service2.propose_block(slot, &pubkey, 42, None).await.unwrap();

    // Block roots must differ (slashing protection uses these to detect double proposals)
    assert_ne!(
        unblinded_result.block_root, blinded_result.block_root,
        "blinded and unblinded blocks at same slot must have different roots for slashing protection"
    );

    // Both signers were called with the respective root
    let unblinded_calls = signer_arc.block_calls.lock().unwrap();
    let blinded_calls = signer2_arc.block_calls.lock().unwrap();
    assert_eq!(unblinded_calls.len(), 1);
    assert_eq!(blinded_calls.len(), 1);
    assert_eq!(unblinded_calls[0].block_root, unblinded_result.block_root);
    assert_eq!(blinded_calls[0].block_root, blinded_result.block_root);
}
#[tokio::test]
async fn test_propose_block_unblinded_slot_mismatch_returns_error() {
    let pubkey = test_pubkey();
    let requested_slot = 100;
    let block = test_block(200); // block has slot 200, we request 100
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(requested_slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, BlockServiceError::SlotMismatch { requested: 100, got: 200 }),
        "expected SlotMismatch, got: {err:?}"
    );
}

#[tokio::test]
async fn test_propose_block_blinded_slot_mismatch_returns_error() {
    let pubkey = test_pubkey();
    let requested_slot = 100;
    let block = test_blinded_block(300); // block has slot 300, we request 100
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(requested_slot, &pubkey, 42, None).await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, BlockServiceError::SlotMismatch { requested: 100, got: 300 }),
        "expected SlotMismatch, got: {err:?}"
    );
}

#[tokio::test]
async fn test_propose_block_calls_randao_with_correct_epoch() {
    let pubkey = test_pubkey();
    let slot = 320; // epoch = 320/32 = 10
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];

    let signer_arc = Arc::new(signer);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        Arc::new(beacon),
        Arc::new(store),
        Arc::new(fork.clone()),
        gvr,
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    let calls = signer_arc.randao_calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0], 10); // epoch = 320/32
    drop(calls);

    signer_arc.assert_last_sign_block_domain(&fork, &gvr);
    signer_arc.assert_last_sign_block_header(&fork, &gvr);
}
// --- Issue 3.2: Slot 0 / Epoch boundary block proposal tests (Finding #23) ---

#[tokio::test]
async fn test_propose_block_at_slot_zero() {
    let pubkey = test_pubkey();
    let slot = 0;
    let block = BeaconBlock {
        slot,
        proposer_index: 1,
        parent_root: [0u8; 32],
        state_root: [0u8; 32],
        body: test_body_ssz(),
    };
    let beacon = MockBeaconClient::unblinded(block);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 1, None).await;

    assert!(result.is_ok(), "slot 0 must not underflow: {:?}", result.err());
    let proposal = result.unwrap();
    assert_eq!(proposal.slot, 0);
    assert!(!proposal.is_blinded);
    assert_ne!(proposal.block_root, [0u8; 32]);

    beacon_arc.assert_last_produce_slot(0);
    beacon_arc.assert_last_published_block(0, 1);
}

#[tokio::test]
async fn test_propose_block_at_epoch_boundary() {
    let pubkey = test_pubkey();
    let slot = SLOTS_PER_EPOCH; // slot 32 = first slot of epoch 1
    let block = BeaconBlock {
        slot,
        proposer_index: 5,
        parent_root: [1u8; 32],
        state_root: [2u8; 32],
        body: test_body_ssz(),
    };
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();
    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 5, None).await;

    assert!(result.is_ok(), "epoch boundary slot must work: {:?}", result.err());
    let proposal = result.unwrap();
    assert_eq!(proposal.slot, SLOTS_PER_EPOCH);

    beacon_arc.assert_last_produce_slot(SLOTS_PER_EPOCH);
    beacon_arc.assert_last_published_block(SLOTS_PER_EPOCH, 5);

    // RANDAO must use epoch 1
    let randao_calls = signer_arc.randao_calls.lock().unwrap();
    assert_eq!(randao_calls.len(), 1);
    assert_eq!(randao_calls[0], 1, "epoch must be slot/SLOTS_PER_EPOCH = 1");
}

#[tokio::test]
async fn test_propose_block_at_slot_zero_ssz() {
    let pubkey = test_pubkey();
    let slot = 0;
    // Deneb is a supported full-block fork. Capella is not; see the pre-Deneb SSZ test.
    let beacon = MockBeaconClient::ssz_with_version(slot, 1, false, "deneb");
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule_for("deneb")),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 1, None).await;

    assert!(result.is_ok(), "SSZ slot 0 must not underflow: {:?}", result.err());
    let proposal = result.unwrap();
    assert_eq!(proposal.slot, 0);
    beacon_arc.assert_last_produce_slot(0);
}
// --- Issue 3.3: BlockAndBlobs JSON parse test (Finding #24) ---

#[test]
fn test_block_and_blobs_json_deserialization() {
    use eth_types::BlockContents;

    let json = serde_json::json!({
        "block": {
            "slot": "1000",
            "proposer_index": "42",
            "parent_root": format!("0x{}", hex::encode([0x11u8; 32])),
            "state_root": format!("0x{}", hex::encode([0x22u8; 32])),
            "body": format!("0x{}", hex::encode([0xab; 8])),
        },
        "kzg_proofs": [
            format!("0x{}", hex::encode([0x11u8; 48])),
            format!("0x{}", hex::encode([0x22u8; 48])),
        ],
        "blobs": [
            format!("0x{}", hex::encode([0xdd; 128])),
            format!("0x{}", hex::encode([0xee; 128])),
        ]
    });

    let contents: BlockContents = serde_json::from_value(json).unwrap();
    match &contents {
        BlockContents::BlockAndBlobs { block, kzg_proofs, blobs } => {
            assert_eq!(block.slot, 1000);
            assert_eq!(block.proposer_index, 42);
            assert_eq!(block.parent_root, [0x11u8; 32]);
            assert_eq!(block.state_root, [0x22u8; 32]);
            assert_eq!(block.body, vec![0xab; 8]);
            assert_eq!(kzg_proofs.len(), 2);
            assert_eq!(kzg_proofs[0], vec![0x11; 48]);
            assert_eq!(kzg_proofs[1], vec![0x22; 48]);
            assert_eq!(blobs.len(), 2);
            assert_eq!(blobs[0], vec![0xdd; 128]);
            assert_eq!(blobs[1], vec![0xee; 128]);
        }
        BlockContents::Block(_) => {
            panic!("expected BlockAndBlobs variant, got Block");
        }
    }
}

#[test]
fn test_block_and_blobs_json_through_produce_response() {
    let json = serde_json::json!({
        "block": {
            "slot": "500",
            "proposer_index": "10",
            "parent_root": format!("0x{}", hex::encode([0xaa; 32])),
            "state_root": format!("0x{}", hex::encode([0xbb; 32])),
            "body": format!("0x{}", hex::encode([0xde, 0xad])),
        },
        "kzg_proofs": [format!("0x{}", hex::encode([0xaa; 48]))],
        "blobs": [format!("0x{}", hex::encode([0xff; 64]))],
    });

    let response = ProduceBlockResponse {
        data: json,
        is_blinded: false,
        consensus_version: "deneb".to_string(),
        execution_payload_value: Some("99999".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    };

    let contents = response.parse_full_block().unwrap();
    let block = contents.block();
    assert_eq!(block.slot, 500);
    assert_eq!(block.proposer_index, 10);
    match &contents {
        eth_types::BlockContents::BlockAndBlobs { kzg_proofs, blobs, .. } => {
            assert_eq!(kzg_proofs.len(), 1);
            assert_eq!(kzg_proofs[0], vec![0xaa; 48]);
            assert_eq!(blobs, &vec![vec![0xff; 64]]);
        }
        _ => panic!("expected BlockAndBlobs"),
    }
}

#[test]
fn test_block_and_blobs_json_empty_sidecars() {
    let json = serde_json::json!({
        "block": {
            "slot": "100",
            "proposer_index": "1",
            "parent_root": format!("0x{}", hex::encode([0u8; 32])),
            "state_root": format!("0x{}", hex::encode([0u8; 32])),
            "body": "0x",
        },
        "kzg_proofs": [],
        "blobs": []
    });

    let contents: eth_types::BlockContents = serde_json::from_value(json).unwrap();
    match &contents {
        eth_types::BlockContents::BlockAndBlobs { kzg_proofs, blobs, .. } => {
            assert!(kzg_proofs.is_empty());
            assert!(blobs.is_empty());
        }
        _ => panic!("expected BlockAndBlobs variant even with empty arrays"),
    }
}
// --- Issue 3.4: Rewrite tautological block root test (Finding #25) ---

#[tokio::test]
async fn test_blinded_and_unblinded_roots_differ_through_production_logic() {
    let pubkey = test_pubkey();
    let slot = 100;

    // Both blocks share the same slot + proposer_index but differ in body.
    // Tree hash includes the body, so the roots differ. The Deneb fixture
    // matches the unblinded mock's header, so the signed root is that hash.
    let unblinded_block = BeaconBlock {
        slot,
        proposer_index: 42,
        parent_root: [1u8; 32],
        state_root: [2u8; 32],
        body: test_body_ssz(),
    };
    let blinded_block = BlindedBeaconBlock {
        slot,
        proposer_index: 42,
        parent_root: [1u8; 32],
        state_root: [2u8; 32],
        body: test_blinded_body_ssz(), // different body → different root
    };

    // Exercise the production root computation functions
    let unblinded_root = compute_block_root(&unblinded_block).unwrap();
    let blinded_root = compute_blinded_block_root(&blinded_block).unwrap();

    // Roots differ because body content differs
    assert_ne!(
        unblinded_root, blinded_root,
        "blocks with different bodies at same slot must have different tree_hash roots"
    );

    // Verify roots are non-trivial (not all zeros)
    assert_ne!(unblinded_root, [0u8; 32]);
    assert_ne!(blinded_root, [0u8; 32]);

    // Verify determinism: same input → same root
    assert_eq!(compute_block_root(&unblinded_block).unwrap(), unblinded_root);
    assert_eq!(compute_blinded_block_root(&blinded_block).unwrap(), blinded_root);

    // Now run through the full pipeline and confirm the signer receives these roots
    let beacon_unblinded = MockBeaconClient::unblinded(unblinded_block);
    let signer = MockSigner::new();
    let signer_arc = Arc::new(signer);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        Arc::new(beacon_unblinded),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service.propose_block(slot, &pubkey, 42, None).await.unwrap();
    assert_eq!(result.block_root, unblinded_root, "pipeline must pass tree_hash root to signer");
    let sign_calls = signer_arc.block_calls.lock().unwrap();
    assert_eq!(sign_calls[0].block_root, unblinded_root);
}

#[test]
fn test_block_root_sensitive_to_every_field() {
    let baseline = BeaconBlock {
        slot: 100,
        proposer_index: 42,
        parent_root: [1u8; 32],
        state_root: [2u8; 32],
        body: test_body_ssz(),
    };
    let baseline_root = compute_block_root(&baseline).unwrap();

    // Changing slot
    let mut changed = baseline.clone();
    changed.slot = 101;
    assert_ne!(
        compute_block_root(&changed).unwrap(),
        baseline_root,
        "root must change when slot changes"
    );

    // Changing proposer_index
    let mut changed = baseline.clone();
    changed.proposer_index = 43;
    assert_ne!(
        compute_block_root(&changed).unwrap(),
        baseline_root,
        "root must change when proposer_index changes"
    );

    // Changing parent_root
    let mut changed = baseline.clone();
    changed.parent_root = [99u8; 32];
    assert_ne!(
        compute_block_root(&changed).unwrap(),
        baseline_root,
        "root must change when parent_root changes"
    );

    // Changing state_root
    let mut changed = baseline.clone();
    changed.state_root = [99u8; 32];
    assert_ne!(
        compute_block_root(&changed).unwrap(),
        baseline_root,
        "root must change when state_root changes"
    );

    // Changing body (distinct Electra body SSZ)
    let mut changed = baseline.clone();
    let mut alt = eth_types::external_vector_electra_body();
    alt.graffiti = [0xcd; 32];
    changed.body = alt.as_ssz_bytes();
    assert_ne!(
        compute_block_root(&changed).unwrap(),
        baseline_root,
        "root must change when body changes"
    );
}
// -----------------------------------------------------------------------
// Integration tests: propose_block H-4 validation wiring
// -----------------------------------------------------------------------

/// BN returns block with wrong proposer_index — signer must NOT be called.
#[tokio::test]
async fn test_propose_block_proposer_index_mismatch_drops_duty() {
    let pubkey = test_pubkey();
    let slot = 100;
    // Block has proposer_index = 42; duty expects 99
    let block = test_block(slot); // proposer_index = 42
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    // Duty says expected_proposer_index = 99, but BN returns 42
    let result = service.propose_block(slot, &pubkey, 99, None).await;

    assert!(result.is_err());
    assert!(
        matches!(
            result.unwrap_err(),
            BlockServiceError::ProposerIndexMismatch { expected: 99, got: 42 }
        ),
        "expected ProposerIndexMismatch"
    );
    // No signer call must have been made
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "signer must not be called when proposer_index validation fails"
    );
    // No publish call either
    assert!(beacon_arc.publish_full_calls.lock().unwrap().is_empty());
}

/// BN returns block with wrong parent_root — signer must NOT be called.
#[tokio::test]
async fn test_propose_block_parent_root_mismatch_drops_duty() {
    let pubkey = test_pubkey();
    let slot = 100;
    // Block has parent_root = [1u8; 32]; we expect [0xee; 32]
    let block = test_block(slot); // parent_root = [1u8; 32]
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let expected_parent: Root = [0xee; 32];
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected_parent, parent: None, closed: false }),
        )
        .await;

    assert!(result.is_err());
    assert!(
        matches!(result.unwrap_err(), BlockServiceError::ParentRootMismatch { .. }),
        "expected ParentRootMismatch"
    );
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "signer must not be called when parent_root validation fails"
    );
    assert!(beacon_arc.publish_full_calls.lock().unwrap().is_empty());
}

/// ARCH-3e / H-4: `propose_block` with `expected_parent_root = Some(root of N-1)`
/// rejects a BN block whose parent is a different ancestor. Signer is never called.
#[tokio::test]
async fn test_propose_block_rejects_a_wrong_ancestor_parent() {
    let pubkey = test_pubkey();
    let slot = 100;
    let previous_slot_parent: Root = [0x11; 32];
    let wrong_ancestor: Root = [0x22; 32];

    let mut block = test_block(slot);
    block.parent_root = wrong_ancestor;
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: previous_slot_parent, parent: None, closed: false }),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(BlockServiceError::ParentRootMismatch { expected, got, .. })
            if expected == previous_slot_parent && got == wrong_ancestor
        ),
        "wrong-ancestor parent must be ParentRootMismatch, got {result:?}"
    );
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "signer must not be called when parent_root is a wrong ancestor"
    );
    assert!(beacon_arc.publish_full_calls.lock().unwrap().is_empty());
}

/// ARCH-3e / H-4: a block whose parent is the previous-slot root is accepted.
/// Anti-regression for treating slot N's own head as the expected parent.
#[tokio::test]
async fn test_propose_block_accepts_the_previous_slot_parent() {
    let pubkey = test_pubkey();
    let slot = 100;
    let previous_slot_parent: Root = [0x11; 32];

    let mut block = test_block(slot);
    block.parent_root = previous_slot_parent;
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: previous_slot_parent, parent: None, closed: false }),
        )
        .await;

    assert!(result.is_ok(), "previous-slot parent must be accepted, got {result:?}");
    assert_eq!(
        signer_arc.block_calls.lock().unwrap().len(),
        1,
        "signer must be called when parent is the previous-slot root"
    );
    beacon_arc.assert_last_published_block(slot, 42);
}

struct ParentProposal {
    result: Result<BlockProposalResult, BlockServiceError>,
    signer_calls: usize,
    publish_calls: usize,
}

async fn propose_with_parent(
    slot: Slot,
    block_parent: Root,
    expected: Option<ExpectedParents>,
) -> ParentProposal {
    let pubkey = test_pubkey();
    let mut block = test_block(slot);
    block.parent_root = block_parent;
    let beacon = Arc::new(MockBeaconClient::unblinded(block));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service.propose_block(slot, &pubkey, 42, expected).await;
    let signer_calls = signer.block_calls.lock().unwrap().len();
    let publish_calls = beacon.publish_full_calls.lock().unwrap().len();
    ParentProposal { result, signer_calls, publish_calls }
}

/// Header at N-1 is {R1, parent R2}. A block on R1 and a block on R2 are both
/// signed and published. A third root is `ParentRootMismatch` and is not signed.
#[tokio::test]
#[tracing_test::traced_test]
async fn test_propose_block_accepts_header_and_reorg_parent() {
    let header: Root = [0x11; 32];
    let reorg: Root = [0x22; 32];
    let third: Root = [0x33; 32];
    let expected = ExpectedParents { root: header, parent: Some(reorg), closed: false };

    for parent in [header, reorg] {
        let proposal = propose_with_parent(100, parent, Some(expected)).await;
        assert!(
            proposal.result.is_ok(),
            "parent {parent:?} must be signed and published, got {:?}",
            proposal.result
        );
        assert_eq!(proposal.signer_calls, 1);
        assert_eq!(proposal.publish_calls, 1);
    }

    let rejected = propose_with_parent(100, third, Some(expected)).await;
    let text = rejected.result.as_ref().expect_err("third ancestor").to_string();
    assert!(
        matches!(
            rejected.result,
            Err(BlockServiceError::ParentRootMismatch { expected, reorg_parent, got, .. })
            if expected == header && reorg_parent == Some(reorg) && got == third
        ),
        "a third ancestor must be ParentRootMismatch, got {:?}",
        rejected.result
    );
    assert!(text.contains(&hex::encode(reorg)), "log and error must name the reorg parent: {text}");
    assert_eq!(rejected.signer_calls, 0, "signer must not run after a parent rejection");
    assert_eq!(rejected.publish_calls, 0, "a rejected block must not be published");
    assert!(logs_contain("BN block response rejected"));
    assert!(logs_contain("parent_root mismatch"));
}

/// N % 32 == 0 does not drop the parent of the N-1 header.
#[tokio::test]
async fn test_propose_block_accepts_reorg_parent_on_epoch_boundary() {
    let slot = 40 * SLOTS_PER_EPOCH;
    assert_eq!(slot % SLOTS_PER_EPOCH, 0);
    let header: Root = [0x11; 32];
    let reorg: Root = [0x22; 32];
    let expected = ExpectedParents { root: header, parent: Some(reorg), closed: false };

    let accepted = propose_with_parent(slot, reorg, Some(expected)).await;
    assert!(
        accepted.result.is_ok(),
        "epoch-boundary reorg parent must be published, got {:?}",
        accepted.result
    );
    assert_eq!(accepted.signer_calls, 1);
    assert_eq!(accepted.publish_calls, 1);

    let rejected = propose_with_parent(slot, [0x33; 32], Some(expected)).await;
    assert!(matches!(rejected.result, Err(BlockServiceError::ParentRootMismatch { .. })));
    assert_eq!(rejected.signer_calls, 0);
    assert_eq!(rejected.publish_calls, 0);
}

/// A header below N-1 accepts only that header's root.
#[tokio::test]
async fn test_propose_block_rejects_header_parent_when_header_is_older() {
    let header: Root = [0x11; 32];
    let header_parent: Root = [0x22; 32];
    let expected = ExpectedParents { root: header, parent: None, closed: false };

    let accepted = propose_with_parent(100, header, Some(expected)).await;
    assert!(accepted.result.is_ok(), "header root must be published, got {:?}", accepted.result);
    assert_eq!(accepted.signer_calls, 1);
    assert_eq!(accepted.publish_calls, 1);

    let rejected = propose_with_parent(100, header_parent, Some(expected)).await;
    assert!(
        matches!(
            rejected.result,
            Err(BlockServiceError::ParentRootMismatch { expected, got, .. })
            if expected == header && got == header_parent
        ),
        "header parent must be rejected, got {:?}",
        rejected.result
    );
    assert_eq!(rejected.signer_calls, 0);
    assert_eq!(rejected.publish_calls, 0);
}

/// Correct proposer_index with None parent_root — proposal proceeds.
#[tokio::test]
async fn test_propose_block_correct_proposer_no_parent_root_succeeds() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot); // proposer_index = 42
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_ok());
    // Signer WAS called
    assert_eq!(
        signer_arc.block_calls.lock().unwrap().len(),
        1,
        "signer must be called for valid proposal"
    );
    beacon_arc.assert_last_published_block(slot, 42);
}

/// Blinded path: wrong proposer_index — signer must NOT be called.
#[tokio::test]
async fn test_propose_block_blinded_proposer_mismatch_drops_duty() {
    let pubkey = test_pubkey();
    let slot = 200;
    // Blinded block has proposer_index = 42
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        signer_arc.clone(),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    // Expect proposer 77, BN returns 42
    let result = service.propose_block(slot, &pubkey, 77, None).await;

    assert!(result.is_err());
    assert!(
        matches!(
            result.unwrap_err(),
            BlockServiceError::ProposerIndexMismatch { expected: 77, got: 42 }
        ),
        "expected ProposerIndexMismatch on blinded path"
    );
    assert!(
        signer_arc.block_calls.lock().unwrap().is_empty(),
        "signer must not be called when blinded proposer_index validation fails"
    );
    assert!(beacon_arc.publish_blinded_calls.lock().unwrap().is_empty());
}

// -----------------------------------------------------------------------
// ISSUE-4.3 (L-3): canonical blob KZG commitment binding — regression tests
// -----------------------------------------------------------------------

/// Electra body SSZ with the given `blob_kzg_commitments` (valid for SEC-6c HTR).
fn electra_body_with_kzg_commitments_for_test(commitments: &[[u8; 48]]) -> Vec<u8> {
    let mut body = eth_types::external_vector_electra_body();
    body.blob_kzg_commitments =
        commitments.to_vec().try_into().expect("fixture length is inside the SSZ bound");
    body.as_ssz_bytes()
}

/// Build a mock `ProduceBlockResponse` for an Electra `BlockAndBlobs` payload.
///
/// One proof and one blob per commitment, so fork cardinality matches. Body is
/// a valid Electra typed container (SEC-6c).
fn block_and_blobs_response(slot: Slot, commitments: &[[u8; 48]]) -> ProduceBlockResponse {
    let body = electra_body_with_kzg_commitments_for_test(commitments);
    let body_hex = format!("0x{}", hex::encode(&body));
    let kzg_proofs: Vec<String> =
        commitments.iter().map(|c| format!("0x{}", hex::encode(c))).collect();
    let blobs: Vec<String> =
        commitments.iter().map(|_| format!("0x{}", "00".repeat(131_072))).collect();
    let data = serde_json::json!({
        "block": {
            "slot": slot.to_string(),
            "proposer_index": "42",
            "parent_root": format!("0x{}", hex::encode([0x11u8; 32])),
            "state_root": format!("0x{}", hex::encode([0x22u8; 32])),
            "body": body_hex,
        },
        "kzg_proofs": kzg_proofs,
        "blobs": blobs,
    });
    ProduceBlockResponse {
        data,
        is_blinded: false,
        consensus_version: "electra".to_string(),
        execution_payload_value: Some("12345".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

/// L-3 (ISSUE-4.3): canonical commitment root must be nonzero for a block
/// with two distinct blob KZG commitments.
#[test]
fn test_l3_kzg_commitment_root_nonzero_for_block_and_blobs() {
    use eth_types::BodyForkLayout;
    let slot = 1000;
    let commitments = [[0xaa; 48], [0xbb; 48]];
    let response = block_and_blobs_response(slot, &commitments);
    let contents = response.parse_full_block().unwrap();
    let root = contents.kzg_commitment_root(BodyForkLayout::Electra).unwrap();
    assert_ne!(root, [0u8; 32], "commitment root must be nonzero for non-empty blobs");
}

/// L-3 (ISSUE-4.3): the canonical commitment root must change when any single
/// byte in any blob KZG commitment in the body is mutated.
#[test]
fn test_l3_kzg_root_changes_on_any_commitment_mutation() {
    use eth_types::BodyForkLayout;
    let slot = 1000;
    let original_commits = [[0xcc; 48], [0xdd; 48]];
    let base_root = {
        let response = block_and_blobs_response(slot, &original_commits);
        response.parse_full_block().unwrap().kzg_commitment_root(BodyForkLayout::Electra).unwrap()
    };

    // Mutate one byte in each commitment and verify the root changes.
    for ci in 0..original_commits.len() {
        let mut mutated = original_commits;
        mutated[ci][0] ^= 0x01;
        let mutated_root = {
            let response = block_and_blobs_response(slot, &mutated);
            response
                .parse_full_block()
                .unwrap()
                .kzg_commitment_root(BodyForkLayout::Electra)
                .unwrap()
        };
        assert_ne!(
            base_root, mutated_root,
            "mutation of commitment[{ci}] must change the canonical root"
        );
    }
}

/// L-3 (ISSUE-4.3): the full propose_block pipeline with a BlockAndBlobs
/// response that has valid kzg_commitments must succeed (the defense-in-depth
/// check is a warning, not a hard error).
#[tokio::test]
async fn test_l3_propose_block_and_blobs_succeeds_with_matching_commitment_count() {
    let pubkey = test_pubkey();
    let slot = 50 * SLOTS_PER_EPOCH;
    let commitments = [[0xee; 48], [0xff; 48]];

    let response = block_and_blobs_response(slot, &commitments);
    let beacon = MockBeaconClient::from_response(response);
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "propose_block with valid BlockAndBlobs must succeed, got: {result:?}");
}

/// L-3 (ISSUE-4.3): a mismatch between commitment count in the body and the
/// number of blobs must only warn (not abort signing). Proof cardinality still
/// has to match, or the new check fails closed first.
#[tokio::test]
async fn commitment_count_mismatch_still_warns_only() {
    let pubkey = test_pubkey();
    let slot = 50 * SLOTS_PER_EPOCH;

    // Body has 2 commitments. One blob and one proof: cardinality passes, the
    // commitment count does not.
    let two_commits = [[0x11; 48], [0x22; 48]];
    let body = electra_body_with_kzg_commitments_for_test(&two_commits);
    let body_hex = format!("0x{}", hex::encode(&body));

    let data = serde_json::json!({
        "block": {
            "slot": slot.to_string(),
            "proposer_index": "42",
            "parent_root": format!("0x{}", hex::encode([0x11u8; 32])),
            "state_root": format!("0x{}", hex::encode([0x22u8; 32])),
            "body": body_hex,
        },
        "kzg_proofs": [format!("0x{}", hex::encode([0x11u8; 48]))],
        "blobs": [format!("0x{}", "00".repeat(131_072))],
    });
    let response = ProduceBlockResponse {
        data,
        is_blinded: false,
        consensus_version: "electra".to_string(),
        execution_payload_value: Some("99".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    };

    let signer = Arc::new(MockSigner::new());
    let beacon = Arc::new(MockBeaconClient::from_response(response));
    let service = BlockService::for_test(
        signer.clone(),
        beacon,
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    // Signing must NOT fail — the count mismatch is a warn, not an error.
    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok(), "commitment count mismatch must not abort signing, got: {result:?}");
    assert_eq!(
        signer.block_calls.lock().unwrap().len(),
        1,
        "warn-only commitment mismatch must still reach the signer"
    );
}

const DENEB_CONTENTS_JSON: &str =
    include_str!("../../../../eth-types/tests/fixtures/beacon_api/deneb_block_contents.json");
const FULU_CONTENTS_JSON: &str =
    include_str!("../../../../eth-types/tests/fixtures/beacon_api/fulu_block_contents.json");

fn fixture_data_with_hex_body(text: &str, consensus_version: &str) -> serde_json::Value {
    let doc: serde_json::Value = serde_json::from_str(text).expect("fixture json");
    let mut data = doc["data"].clone();
    let body = test_body_ssz_for_version(consensus_version);
    data["block"]["body"] = serde_json::Value::String(format!("0x{}", hex::encode(body)));
    data
}

fn quoted_u64(value: &serde_json::Value) -> u64 {
    value.as_str().expect("quoted integer").parse().expect("u64")
}

fn contents_response(data: serde_json::Value, version: &str) -> ProduceBlockResponse {
    ProduceBlockResponse {
        data,
        is_blinded: false,
        consensus_version: version.to_string(),
        execution_payload_value: Some("1".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

struct ContentsHarness {
    service: BlockService<MockSigner, MockBeaconClient>,
    signer: Arc<MockSigner>,
    beacon: Arc<MockBeaconClient>,
}

fn contents_harness(response: ProduceBlockResponse, pubkey: &PublicKey) -> ContentsHarness {
    let version = response.consensus_version.clone();
    let signer = Arc::new(MockSigner::new());
    let beacon = Arc::new(MockBeaconClient::from_response(response));
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(pubkey)),
        Arc::new(test_fork_schedule_for(&version)),
        [0xaa; 32],
    );
    ContentsHarness { service, signer, beacon }
}

fn assert_no_block_sign(harness: &ContentsHarness) {
    assert!(harness.signer.block_calls.lock().unwrap().is_empty(), "signer must not be called");
    assert!(
        harness.signer.header_calls.lock().unwrap().is_empty(),
        "header signer must not be called"
    );
    assert!(harness.beacon.publish_full_calls.lock().unwrap().is_empty(), "must not publish");
}

/// Real Fulu arrays are `128 * blobs` cell proofs. A layout-keyed check would
/// require one proof per blob and reject this.
#[tokio::test]
async fn real_fulu_contents_pass_cardinality_and_reach_the_signer() {
    let data = fixture_data_with_hex_body(FULU_CONTENTS_JSON, "fulu");
    let proofs = data["kzg_proofs"].as_array().unwrap().len();
    let blobs = data["blobs"].as_array().unwrap().len();
    assert_eq!(eth_types::CELLS_PER_EXT_BLOB, 128);
    assert_eq!(proofs, blobs * 128, "fixture must carry 128 proofs per blob");
    assert_ne!(blobs, 0, "fulu blobs must be non-empty");
    let slot = quoted_u64(&data["block"]["slot"]);
    let proposer = quoted_u64(&data["block"]["proposer_index"]);
    let pubkey = test_pubkey();
    let harness = contents_harness(contents_response(data, "fulu"), &pubkey);

    let result = harness.service.propose_block(slot, &pubkey, proposer, None).await;
    assert!(result.is_ok(), "fulu cell proofs must pass cardinality, got {result:?}");
    assert_eq!(harness.signer.block_calls.lock().unwrap().len(), 1, "signer must be called");
}

#[tokio::test]
async fn truncated_fulu_proofs_fail_before_signing() {
    let mut data = fixture_data_with_hex_body(FULU_CONTENTS_JSON, "fulu");
    let blobs = data["blobs"].as_array().unwrap().len();
    data["kzg_proofs"].as_array_mut().unwrap().pop();
    let proofs = data["kzg_proofs"].as_array().unwrap().len();
    let expected = blobs * 128;
    assert_eq!(proofs, expected - 1);
    let slot = quoted_u64(&data["block"]["slot"]);
    let proposer = quoted_u64(&data["block"]["proposer_index"]);
    let pubkey = test_pubkey();
    let harness = contents_harness(contents_response(data, "fulu"), &pubkey);

    let err = harness.service.propose_block(slot, &pubkey, proposer, None).await.unwrap_err();
    let BlockServiceError::Parse(msg) = err else {
        panic!("expected Parse, got {err:?}");
    };
    assert!(msg.contains("fulu"), "{msg}");
    assert!(msg.contains(&format!("expected {expected}")), "{msg}");
    assert!(msg.contains(&format!("got {proofs}")), "{msg}");
    assert!(msg.contains(&format!("{blobs} blobs")), "{msg}");
    assert_no_block_sign(&harness);
}

/// Deneb (and Electra) require one proof per blob. The real fixture satisfies
/// that and reaches the signer; an extra proof does not.
#[tokio::test]
async fn deneb_contents_require_one_proof_per_blob() {
    let data = fixture_data_with_hex_body(DENEB_CONTENTS_JSON, "deneb");
    let blobs = data["blobs"].as_array().unwrap().len();
    let proofs = data["kzg_proofs"].as_array().unwrap().len();
    assert_eq!(proofs, blobs);
    assert_ne!(blobs, 0);
    let slot = quoted_u64(&data["block"]["slot"]);
    let proposer = quoted_u64(&data["block"]["proposer_index"]);
    let pubkey = test_pubkey();
    let harness = contents_harness(contents_response(data.clone(), "deneb"), &pubkey);
    let result = harness.service.propose_block(slot, &pubkey, proposer, None).await;
    assert!(result.is_ok(), "one deneb proof per blob must sign, got {result:?}");
    assert_eq!(harness.signer.block_calls.lock().unwrap().len(), 1);

    let mut extra = data;
    extra["kzg_proofs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::Value::String(format!("0x{}", hex::encode([0xab; 48]))));
    let got = extra["kzg_proofs"].as_array().unwrap().len();
    let pubkey = test_pubkey();
    let harness = contents_harness(contents_response(extra, "deneb"), &pubkey);
    let err = harness.service.propose_block(slot, &pubkey, proposer, None).await.unwrap_err();
    let BlockServiceError::Parse(msg) = err else {
        panic!("expected Parse, got {err:?}");
    };
    assert!(msg.contains("deneb"), "{msg}");
    assert!(msg.contains(&format!("expected {blobs}")), "{msg}");
    assert!(msg.contains(&format!("got {got}")), "{msg}");
    assert!(msg.contains(&format!("{blobs} blobs")), "{msg}");
    assert_no_block_sign(&harness);
}

#[tokio::test]
async fn wrong_proof_cardinality_fails_before_signing() {
    let slot = 50 * SLOTS_PER_EPOCH;
    let body = format!("0x{}", hex::encode(test_body_ssz_for_version("electra")));
    let data = serde_json::json!({
        "block": {
            "slot": slot.to_string(),
            "proposer_index": "42",
            "parent_root": format!("0x{}", hex::encode([0x11u8; 32])),
            "state_root": format!("0x{}", hex::encode([0x22u8; 32])),
            "body": body,
        },
        "kzg_proofs": [format!("0x{}", hex::encode([0xaa; 48]))],
        "blobs": [
            format!("0x{}", hex::encode([0x01; 8])),
            format!("0x{}", hex::encode([0x02; 8])),
        ],
    });
    let pubkey = test_pubkey();
    let harness = contents_harness(contents_response(data, "electra"), &pubkey);
    let err = harness.service.propose_block(slot, &pubkey, 42, None).await.unwrap_err();
    let BlockServiceError::Parse(msg) = err else {
        panic!("expected Parse, got {err:?}");
    };
    assert!(msg.contains("electra"), "{msg}");
    assert!(msg.contains("expected 2"), "{msg}");
    assert!(msg.contains("got 1"), "{msg}");
    assert!(msg.contains("2 blobs"), "{msg}");
    assert_no_block_sign(&harness);
}

// GREEN (CQ-3.2): formerly RED test for ISSUE-CQ-3.2 (C3).
//
// Before CQ-3.2, `propose_block` performed no proposer_index validation,
// silently accepting a block with any proposer_index.  After CQ-3.2 the
// unvalidated entry point is deleted; the surviving `propose_block` requires
// `expected_proposer_index` and rejects mismatches before calling the signer.
#[tokio::test]
async fn test_propose_block_rejects_mismatched_proposer_index() {
    let pubkey = test_pubkey();
    let slot = 100;
    // BN returns proposer_index = 99; duty expects validator 42.
    let mut block = test_block(slot);
    block.proposer_index = 99;
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();
    let service = build_service(signer, beacon, &pubkey);

    // propose_block now validates: expected = 42, got = 99 → Err.
    let result = service.propose_block(slot, &pubkey, 42, None).await;

    assert!(result.is_err(), "expected validation rejection but call succeeded");
    assert!(
        matches!(
            result.unwrap_err(),
            BlockServiceError::ProposerIndexMismatch { expected: 42, got: 99 }
        ),
        "expected ProposerIndexMismatch {{ expected: 42, got: 99 }}"
    );
}

fn ranked_service(
    blocks: Vec<BeaconBlock>,
    signer: MockSigner,
    beacon_extra: impl FnOnce(MockBeaconClient) -> MockBeaconClient,
) -> (BlockService<MockSigner, MockBeaconClient>, Arc<MockSigner>, Arc<MockBeaconClient>, PublicKey)
{
    let pubkey = test_pubkey();
    let beacon = Arc::new(beacon_extra(
        MockBeaconClient::unblinded(test_block(1)).with_ranked_blocks(blocks),
    ));
    let signer = Arc::new(signer);
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    (service, signer, beacon, pubkey)
}

/// A stale-parent candidate is skipped. The next candidate on the expected
/// parent is the only block signed and published.
#[tokio::test]
async fn test_ranked_stale_parent_signs_the_expected_parent() {
    let slot = 100;
    let expected: Root = [0x11; 32];
    let stale: Root = [0x33; 32];
    let mut bad = test_block(slot);
    bad.parent_root = stale;
    let mut good = test_block(slot);
    good.parent_root = expected;
    good.state_root = [0x44; 32];

    let (service, signer, beacon, pubkey) =
        ranked_service(vec![bad, good], MockSigner::new(), |client| client);
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected, parent: Some([0x22; 32]), closed: false }),
        )
        .await;
    assert!(result.is_ok(), "expected-parent candidate must be signed: {result:?}");

    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1, "exactly one sign_block_header");
    assert_eq!(headers[0].header.parent_root, expected);
    drop(headers);
    assert_eq!(signer.block_calls.lock().unwrap().len(), 1);
    let published = beacon.publish_full_calls.lock().unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].slot, slot);
    assert_eq!(published[0].proposer_index, 42);
}

/// Every candidate fails parent or proposer checks. The last validation error
/// is returned and the signer is not called.
#[tokio::test]
async fn test_ranked_all_candidates_rejected_does_not_sign() {
    let slot = 100;
    let expected: Root = [0x11; 32];
    let first_parent: Root = [0x33; 32];
    let last_parent: Root = [0x44; 32];
    let mut first = test_block(slot);
    first.parent_root = first_parent;
    let mut last = test_block(slot);
    last.parent_root = last_parent;
    last.proposer_index = 7;

    let (service, signer, beacon, pubkey) =
        ranked_service(vec![first, last], MockSigner::new(), |client| client);
    let err = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected, parent: Some([0x22; 32]), closed: false }),
        )
        .await
        .expect_err("both candidates must be rejected");
    assert!(
        matches!(err, BlockServiceError::ProposerIndexMismatch { expected: 42, got: 7 }),
        "last candidate's proposer mismatch is the returned error, got {err:?}"
    );
    assert!(signer.header_calls.lock().unwrap().is_empty());
    assert!(signer.block_calls.lock().unwrap().is_empty());
    assert!(beacon.publish_full_calls.lock().unwrap().is_empty());
}

/// Signer refusal on the first passing candidate is final.
#[tokio::test]
async fn test_ranked_signer_refusal_does_not_sign_the_next_candidate() {
    let slot = 100;
    let expected: Root = [0x11; 32];
    let mut first = test_block(slot);
    first.parent_root = expected;
    let mut second = test_block(slot);
    second.parent_root = expected;
    second.state_root = [0x55; 32];

    let (service, signer, beacon, pubkey) =
        ranked_service(vec![first, second], MockSigner::new().with_block_error(), |client| client);
    let err = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected, parent: None, closed: false }),
        )
        .await
        .expect_err("signer refusal must fail the proposal");
    assert!(matches!(err, BlockServiceError::Signer(_)), "got {err:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].header.parent_root, expected);
    assert_eq!(headers[0].header.state_root, [2u8; 32]);
    assert!(beacon.publish_full_calls.lock().unwrap().is_empty());
}

/// Publish failure after the first signature does not sign another candidate.
#[tokio::test]
async fn test_ranked_publish_failure_does_not_sign_the_next_candidate() {
    let slot = 100;
    let expected: Root = [0x11; 32];
    let mut first = test_block(slot);
    first.parent_root = expected;
    first.state_root = [0x61; 32];
    let mut second = test_block(slot);
    second.parent_root = expected;
    second.state_root = [0x62; 32];

    let (service, signer, beacon, pubkey) =
        ranked_service(vec![first, second], MockSigner::new(), |client| {
            client.with_publish_error()
        });
    let err = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected, parent: None, closed: false }),
        )
        .await
        .expect_err("publish failure must fail the proposal");
    assert!(matches!(err, BlockServiceError::Beacon(_)), "got {err:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].header.parent_root, expected);
    assert_eq!(headers[0].header.state_root, [0x61; 32]);
    assert_eq!(beacon.publish_full_calls.lock().unwrap().len(), 1);
}

fn block_with_fee(slot: Slot, parent: Root, state: Root, fee: [u8; 20]) -> BeaconBlock {
    let mut body = eth_types::external_vector_deneb_body();
    body.execution_payload.fee_recipient = fee;
    BeaconBlock {
        slot,
        proposer_index: 42,
        parent_root: parent,
        state_root: state,
        body: body.as_ssz_bytes(),
    }
}

fn json_fee_response(fee: &str, blinded: bool) -> ProduceBlockResponse {
    ProduceBlockResponse {
        data: serde_json::json!({
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "11".repeat(32)),
            "state_root": format!("0x{}", "22".repeat(32)),
            "body": { "execution_payload": { "fee_recipient": fee } },
        }),
        is_blinded: blinded,
        consensus_version: "deneb".to_string(),
        execution_payload_value: Some("1".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

/// A readable mismatch increments once. A match, a blinded block, and an
/// unreadable fee do not.
#[test]
fn signed_fee_penalty_counts_only_a_readable_mismatch() {
    let wrong = "0x2222222222222222222222222222222222222222";
    let matching = "0x0000000000000000000000000000000000000000";
    let metrics = isolated_metrics();
    note_signed_fee_penalty(
        &metrics,
        3,
        &json_fee_response(wrong, false),
        [0u8; 20],
        100,
        42,
        &[0x11; 32],
        "deneb",
    );
    assert_eq!(metrics.fee_recipient_penalty.get(), 1);
    note_signed_fee_penalty(
        &metrics,
        3,
        &json_fee_response(matching, false),
        [0u8; 20],
        100,
        42,
        &[0x11; 32],
        "deneb",
    );
    note_signed_fee_penalty(
        &metrics,
        3,
        &json_fee_response(wrong, true),
        [0u8; 20],
        100,
        42,
        &[0x11; 32],
        "deneb",
    );
    note_signed_fee_penalty(
        &metrics,
        3,
        &json_fee_response("0xzz", false),
        [0u8; 20],
        100,
        42,
        &[0x11; 32],
        "deneb",
    );
    assert_eq!(metrics.fee_recipient_penalty.get(), 1);
}

/// The fee-matching head fails prepare. The wrong-fee candidate is signed,
/// and that signature is the one that warns and counts.
#[tokio::test]
#[tracing_test::traced_test]
async fn test_ranked_skipped_fee_match_signs_the_mismatch() {
    let slot = 100;
    let expected: Root = [0x11; 32];
    let matching = block_with_fee(slot, [0x33; 32], [0x41; 32], [0u8; 20]);
    let wrong = block_with_fee(slot, expected, [0x44; 32], [0x22; 20]);
    let (service, signer, _beacon, pubkey) =
        ranked_service(vec![matching, wrong], MockSigner::new(), |client| client);
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: expected, parent: Some([0x22; 32]), closed: false }),
        )
        .await;
    assert!(result.is_ok(), "the wrong-fee candidate must be signed: {result:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1, "the fee-matching stale parent must not be signed");
    assert_eq!(headers[0].header.parent_root, expected);
    assert_eq!(headers[0].header.state_root, [0x44; 32]);
    drop(headers);
    assert!(logs_contain("signing block with fee-recipient mismatch"));
    assert!(logs_contain("0x2222222222222222222222222222222222222222"));
    assert!(logs_contain("fee_expected=0x0000000000000000000000000000000000000000"));
    assert_eq!(
        service.metrics.fee_recipient_penalty.get(),
        1,
        "signing the mismatch must increment the penalty counter"
    );
}

fn store_with_builder_flag(pubkey: &PublicKey, enabled: bool) -> validator_store::ValidatorStore {
    let store = validator_store::ValidatorStore::new([0u8; 20], 30_000_000);
    let mut config = validator_store::ValidatorConfig::new(pubkey.to_bytes());
    config.builder_boost_factor = Some(150);
    config.builder_proposals = enabled;
    store.add_validator(config).expect("validator");
    store
}

/// Pre-Gloas max-profit with `builder_proposals` off asks for no builder bid.
///
/// The produce call carries boost 0 and `LocalOnly`. A blinded response is
/// rejected before the signer runs.
#[tokio::test]
async fn max_profit_requests_no_builder_bid_when_builder_proposals_is_off() {
    assert_pre_gloas_flag_off_is_local(BlockSelectionMode::MaxProfit).await;
}

/// Builder-always follows the same flag: off means no builder bid.
#[tokio::test]
async fn builder_always_requests_no_builder_bid_when_builder_proposals_is_off() {
    assert_pre_gloas_flag_off_is_local(BlockSelectionMode::BuilderAlways).await;
}

async fn assert_pre_gloas_flag_off_is_local(mode: BlockSelectionMode) {
    let pubkey = test_pubkey();
    let slot = 100;
    let beacon = Arc::new(MockBeaconClient::blinded(test_blinded_block(slot)));
    let signer = Arc::new(MockSigner::new());
    let store = store_with_builder_flag(&pubkey, false);
    store.set_global_block_selection_mode(mode);
    let service = BlockService::for_test(
        Arc::clone(&signer),
        Arc::clone(&beacon),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let err = service
        .propose_block(slot, &pubkey, 42, None)
        .await
        .expect_err("a blinded block is not signed when builder proposals are off");
    assert_eq!(beacon.last_produce_call().builder_boost_factor, Some(0), "{mode}");
    let duty = beacon.last_duty.lock().expect("duty").expect("duty was sent");
    assert_eq!(duty.shape, crate::ShapeConstraint::LocalOnly, "{mode}");
    assert!(signer.header_calls.lock().expect("headers").is_empty(), "{mode}");
    assert!(
        matches!(
            err,
            BlockServiceError::ModeShapeMismatch {
                mode: BlockSelectionMode::ExecutionOnly,
                configured,
                shape: crate::CandidateShape::Blinded,
            } if configured == mode
        ),
        "{mode}: {err:?}"
    );
}

/// Builder-only keeps the builder walk when the flag is off.
///
/// A local block is still a miss. A blinded block is still signed. Boost stays
/// `u64::MAX`.
#[tokio::test]
async fn builder_only_with_the_flag_off_fails_closed_at_the_walk() {
    let pubkey = test_pubkey();
    let slot = 100;
    let local = Arc::new(MockBeaconClient::unblinded(test_block(slot)));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        Arc::clone(&signer),
        Arc::clone(&local),
        Arc::new(store_with_builder_flag(&pubkey, false)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let err = service
        .propose_block_with_mode(slot, &pubkey, BlockSelectionMode::BuilderOnly)
        .await
        .expect_err("builder-only does not sign a local block");
    assert!(matches!(err, BlockServiceError::BuilderOnly(_)), "{err:?}");
    assert_eq!(local.last_produce_call().builder_boost_factor, Some(u64::MAX));
    assert!(signer.header_calls.lock().expect("headers").is_empty());

    let blinded = Arc::new(MockBeaconClient::blinded(test_blinded_block(slot)));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        Arc::clone(&signer),
        Arc::clone(&blinded),
        Arc::new(store_with_builder_flag(&pubkey, false)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service
        .propose_block_with_mode(slot, &pubkey, BlockSelectionMode::BuilderOnly)
        .await
        .expect("builder-only still signs a blinded block");
    assert!(result.is_blinded);
    assert_eq!(blinded.last_produce_call().builder_boost_factor, Some(u64::MAX));
    assert_eq!(signer.header_calls.lock().expect("headers").len(), 1);
}

/// Gloas does not turn the flag off into boost 0. V4 still uses the store boost.
#[tokio::test]
async fn gloas_max_profit_keeps_builder_boost_when_builder_proposals_is_off() {
    let slot = test_gloas_slot();
    let pubkey = test_pubkey();
    let beacon = Arc::new(super::mode::gloas_beacon(slot));
    let signer = Arc::new(MockSigner::new());
    let service = super::mode::gloas(
        Arc::clone(&signer),
        Arc::clone(&beacon),
        &pubkey,
        store_with_builder_flag(&pubkey, false),
        Arc::new(CircuitBreakerState::new(0, 0)),
        None,
    );
    let result = service
        .propose_block_with_mode(slot, &pubkey, BlockSelectionMode::MaxProfit)
        .await
        .expect("Gloas max-profit still signs an external bid");
    assert!(result.builder_path);
    let calls = beacon.produce_v4_calls.lock().expect("v4");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].builder_config.builder_boost_factor, 150);
}

#[tokio::test]
async fn fresh_block_duty_with_no_admitted_node_signs_no_randao() {
    let pubkey = test_pubkey();
    let slot = 64;
    let mut beacon = MockBeaconClient::unblinded(test_block(slot));
    beacon.refuse_admission = true;
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("halted");
    assert!(err.to_string().contains("no admitted beacon node"), "{err}");
    assert!(signer.randao_calls.lock().unwrap().is_empty());
    assert!(signer.header_calls.lock().unwrap().is_empty());
}

/// #767 (RSA P3-5): a fence that the client gives with a generation that moved
/// while it was taken (a proposer revoke between the watch sample and the
/// proposer fence) is a revocation, not "no admitted beacon node". The duty
/// still fails closed before RANDAO.
#[tokio::test]
#[tracing_test::traced_test]
async fn fresh_block_duty_with_a_fence_moved_at_duty_start_is_a_revocation_not_a_halt() {
    use std::sync::atomic::Ordering;
    let pubkey = test_pubkey();
    let slot = 64;
    let beacon = MockBeaconClient::unblinded(test_block(slot));
    beacon.revocation.fetch_add(1, Ordering::Release);
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("revoked");
    assert!(matches!(err, BlockServiceError::Admission(_)), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("admission revoked at duty start"), "{text}");
    assert!(!text.contains("no admitted beacon node"), "{text}");
    assert!(logs_contain("beacon node admission revoked at duty start; block duty dropped"));
    assert!(!logs_contain("duties halted"));
    assert!(signer.randao_calls.lock().unwrap().is_empty(), "no RANDAO after the revoke");
}

#[tokio::test]
async fn block_candidate_captured_before_revocation_is_not_signed() {
    use std::sync::atomic::Ordering;
    let pubkey = test_pubkey();
    let slot = 64;
    let beacon = MockBeaconClient::unblinded(test_block(slot));
    let revocation = Arc::clone(&beacon.revocation);
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        Arc::new(beacon),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    service.set_after_produce(move || {
        revocation.fetch_add(1, Ordering::Release);
    });
    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("revoked");
    assert!(err.to_string().contains("admission revoked"), "{err}");
    assert_eq!(signer.randao_calls.lock().unwrap().len(), 1, "RANDAO at duty start is kept");
    assert!(signer.header_calls.lock().unwrap().is_empty(), "the candidate is not signed");
    assert!(signer.block_calls.lock().unwrap().is_empty());
}

fn service_for(
    _pubkey: &PublicKey,
    signer: MockSigner,
    beacon: MockBeaconClient,
    store: Arc<validator_store::ValidatorStore>,
) -> BlockService<MockSigner, MockBeaconClient> {
    BlockService::for_test(
        Arc::new(signer),
        Arc::new(beacon),
        store,
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    )
}

/// A signer refusal is not a signed mismatch. The counter stays put and the
/// warning is not emitted.
#[tokio::test]
#[tracing_test::traced_test]
async fn signer_refusal_does_not_count_a_fee_penalty() {
    let pubkey = test_pubkey();
    let slot = 100;
    let parent = [0x11u8; 32];
    let block = block_with_fee(slot, parent, [0x44; 32], [0x22; 20]);
    let beacon = MockBeaconClient::unblinded(block);
    let service = service_for(
        &pubkey,
        MockSigner::new().with_block_error(),
        beacon,
        Arc::new(test_validator_store(&pubkey)),
    );
    let err = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: parent, parent: None, closed: false }),
        )
        .await
        .expect_err("the signer refuses");
    assert!(matches!(err, BlockServiceError::Signer(_)), "{err:?}");
    assert!(
        !logs_contain("signing block with fee-recipient mismatch"),
        "a refused signature must not warn"
    );
    assert_eq!(service.metrics.fee_recipient_penalty.get(), 0, "fee penalty count");
}

/// The duty fee is the one captured before produce. A store update after
/// produce does not erase the mismatch.
#[tokio::test]
#[tracing_test::traced_test]
async fn penalty_compares_against_the_duty_fee_recipient() {
    let pubkey = test_pubkey();
    let slot = 100;
    let parent = [0x11u8; 32];
    let block_fee = [0x22u8; 20];
    let block = block_with_fee(slot, parent, [0x44; 32], block_fee);
    let beacon = Arc::new(MockBeaconClient::unblinded(block));
    let signer = Arc::new(MockSigner::new());
    let store = Arc::new(test_validator_store(&pubkey));
    let hook_store = Arc::clone(&store);
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        store,
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    service.set_after_produce(move || {
        hook_store
            .apply_default_update(validator_store::DefaultUpdate {
                fee_recipient: Some(block_fee),
                ..validator_store::DefaultUpdate::default()
            })
            .expect("fee update");
    });
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: parent, parent: None, closed: false }),
        )
        .await;
    assert!(result.is_ok(), "the mismatch is still signed: {result:?}");
    assert_eq!(signer.header_calls.lock().unwrap().len(), 1);
    assert_eq!(beacon.publish_full_calls.lock().unwrap().len(), 1);
    assert!(logs_contain("signing block with fee-recipient mismatch"));
    assert!(logs_contain("fee_expected=0x0000000000000000000000000000000000000000"));
    assert!(logs_contain("fee_got=0x2222222222222222222222222222222222222222"));
    assert!(logs_contain("proposer=42"));
    assert!(logs_contain(&format!("parent=0x{}", hex::encode(parent))));
    assert!(logs_contain("fork=deneb") || logs_contain("fork=\"deneb\""));
    assert!(logs_contain("exec="));
    assert_eq!(service.metrics.fee_recipient_penalty.get(), 1, "fee penalty count");
}

/// The re-org parent and the duty fee are the values `produce_block_v3_ranked_by` sees.
#[tokio::test]
async fn test_propose_block_forwards_reorg_parent_into_produce_duty() {
    let pubkey = test_pubkey();
    let slot = 100;
    let header = [0x11u8; 32];
    let reorg = [0x22u8; 32];
    let mut block = test_block(slot);
    block.parent_root = header;
    let beacon = Arc::new(MockBeaconClient::unblinded(block));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer,
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: header, parent: Some(reorg), closed: false }),
        )
        .await;
    assert!(result.is_ok(), "{result:?}");
    let duty = beacon.last_duty.lock().unwrap().expect("duty was recorded");
    assert_eq!(duty.expected_parent_root, Some(header));
    assert_eq!(duty.alternate_parent_root, Some(reorg));
    assert!(!duty.parent_closed);
    assert_eq!(duty.expected_fee_recipient, Some([0u8; 20]));
}

/// A closed parent set reaches the beacon pool with no accepted parent.
#[tokio::test]
async fn test_propose_block_forwards_a_closed_parent_set_into_produce_duty() {
    let slot = 100;
    let header = [0x11u8; 32];
    let mut block = test_block(slot);
    block.parent_root = header;
    let (service, signer, beacon, pubkey) =
        ranked_service(vec![block], MockSigner::new(), |client| client);
    let closed = ExpectedParents { root: header, parent: Some([0x22; 32]), closed: true };
    let err = service.propose_block(slot, &pubkey, 42, Some(closed)).await.expect_err("closed");
    assert!(matches!(err, BlockServiceError::ParentRootMismatch { closed: true, .. }), "{err:?}");
    let duty = beacon.last_duty.lock().unwrap().expect("duty was recorded");
    assert!(duty.parent_closed);
    assert_eq!(duty.expected_parent_root, None);
    assert_eq!(duty.alternate_parent_root, None);
    assert!(signer.header_calls.lock().unwrap().is_empty());
}

/// SSZ blinded block whose parent is the re-org root is signed.
#[tokio::test]
async fn test_propose_block_ssz_blinded_accepts_reorg_parent() {
    let slot = 100;
    let header = [0x11u8; 32];
    let reorg = [0x22u8; 32];
    let mut block = eth_types::external_vector_deneb_blinded_block();
    block.slot = slot;
    block.proposer_index = 42;
    block.parent_root = reorg;
    let response = ProduceBlockResponse {
        data: serde_json::Value::Null,
        is_blinded: true,
        consensus_version: "deneb".to_string(),
        execution_payload_value: Some("1".to_string()),
        is_ssz: true,
        ssz_bytes: Some(eth_types::encode_blinded_beacon_block_ssz(&block, 0)),
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    };
    let pubkey = test_pubkey();
    let beacon = Arc::new(MockBeaconClient::from_response(response));
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: header, parent: Some(reorg), closed: false }),
        )
        .await;
    assert!(result.is_ok(), "SSZ blinded re-org parent must be signed: {result:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].header.parent_root, reorg);
    drop(headers);
    assert_eq!(beacon.publish_ssz_calls.lock().unwrap().len(), 1);
}

fn ranked_response(block: BeaconBlock, value: &str) -> ProduceBlockResponse {
    ProduceBlockResponse {
        data: json_block_contents(&block),
        is_blinded: false,
        consensus_version: "deneb".to_string(),
        execution_payload_value: Some(value.to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

/// The mock returns both candidates. The walk skips the higher-value body
/// that cannot be prepared and signs the next one.
#[tokio::test]
#[tracing_test::traced_test]
async fn test_higher_value_unpreparable_candidate_is_skipped_by_the_walk() {
    let slot = 100;
    let parent = [0x11u8; 32];
    let broken = ProduceBlockResponse {
        data: serde_json::json!({
            "slot": slot.to_string(),
            "proposer_index": "42",
            "parent_root": format!("0x{}", hex::encode(parent)),
            "state_root": format!("0x{}", "44".repeat(32)),
            "body": { "execution_payload": { "fee_recipient": "0x0000000000000000000000000000000000000000" } },
        }),
        is_blinded: false,
        consensus_version: "deneb".to_string(),
        execution_payload_value: Some("9000".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: false,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    };
    let mut good = test_block(slot);
    good.parent_root = parent;
    good.state_root = [0x44; 32];
    let pubkey = test_pubkey();
    let beacon = Arc::new(
        MockBeaconClient::unblinded(test_block(1))
            .with_ranked_responses(vec![broken, ranked_response(good, "1")]),
    );
    let signer = Arc::new(MockSigner::new());
    let service = BlockService::for_test(
        signer.clone(),
        beacon.clone(),
        Arc::new(test_validator_store(&pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );
    let result = service
        .propose_block(
            slot,
            &pubkey,
            42,
            Some(ExpectedParents { root: parent, parent: None, closed: false }),
        )
        .await;
    assert!(result.is_ok(), "the preparable candidate must be signed: {result:?}");
    let headers = signer.header_calls.lock().unwrap();
    assert_eq!(headers.len(), 1, "the unpreparable head must not be signed");
    assert_eq!(headers[0].header.parent_root, parent);
    assert_eq!(headers[0].header.state_root, [0x44; 32]);
    assert!(logs_contain("BN block response rejected"), "the walk must log the skip");
}

//! Builder-miss accounting: only a beacon-node error on a builder attempt is a miss.
//!
//! Edge cases pinned here:
//! - a VC-side parse error and an admission error after the signature are not misses
//! - the same errors from produce are not misses, with a boost or under builder-only
//! - a publish still in flight at the publish deadline is a miss on the builder path
//!   only; a local publish keeps its own error

use super::mode::{gloas, gloas_beacon, gloas_ssz_win};
use super::*;
use std::sync::Arc;
use std::time::Duration;

fn admission() -> BlockServiceError {
    BlockServiceError::Admission("no admitted beacon node; duties halted".into())
}

fn parse() -> BlockServiceError {
    BlockServiceError::Parse("encode signed block".into())
}

fn beacon() -> BlockServiceError {
    BlockServiceError::Beacon("relay returned 502".into())
}

/// The coordinator records a breaker miss for exactly these variants.
fn is_builder_miss(err: &BlockServiceError) -> bool {
    matches!(err, BlockServiceError::BuilderFailure(_) | BlockServiceError::BuilderOnly(_))
}

/// The store mode is max-profit, so `propose_block_until` takes a builder bid.
fn max_profit_store(pubkey: &PublicKey) -> validator_store::ValidatorStore {
    let store = test_validator_store(pubkey);
    store.set_global_block_selection_mode(BlockSelectionMode::MaxProfit);
    store
}

fn pre_gloas_service(
    client: MockBeaconClient,
    pubkey: &PublicKey,
) -> BlockService<MockSigner, MockBeaconClient> {
    BlockService::for_test(
        Arc::new(MockSigner::new()),
        Arc::new(client),
        Arc::new(max_profit_store(pubkey)),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    )
}

fn gloas_service(
    client: MockBeaconClient,
    pubkey: &PublicKey,
) -> BlockService<MockSigner, MockBeaconClient> {
    gloas(
        Arc::new(MockSigner::new()),
        Arc::new(client),
        pubkey,
        max_profit_store(pubkey),
        Arc::new(CircuitBreakerState::new(0, 0)),
        None,
    )
}

#[tokio::test]
async fn test_blinded_publish_counts_only_a_beacon_node_error_as_a_builder_miss() {
    let slot = 200;
    let pubkey = test_pubkey();
    for (publish_err, miss) in [(admission(), false), (parse(), false), (beacon(), true)] {
        let client = MockBeaconClient::blinded(test_blinded_block(slot))
            .with_publish_failure(publish_err.clone());
        let signer = Arc::new(MockSigner::new());
        let service = BlockService::for_test(
            Arc::clone(&signer),
            Arc::new(client),
            Arc::new(test_validator_store(&pubkey)),
            Arc::new(test_fork_schedule()),
            [0xaa; 32],
        );
        let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("publish fails");
        assert_eq!(signer.header_calls.lock().unwrap().len(), 1, "{publish_err:?}: signed once");
        assert_eq!(is_builder_miss(&err), miss, "{publish_err:?} became {err:?}");
    }
}

#[tokio::test]
async fn test_blinded_publish_admission_error_keeps_its_variant() {
    let slot = 200;
    let pubkey = test_pubkey();
    let client =
        MockBeaconClient::blinded(test_blinded_block(slot)).with_publish_failure(admission());
    let service = build_service(MockSigner::new(), client, &pubkey);
    let err = service.propose_block(slot, &pubkey, 42, None).await.expect_err("publish fails");
    assert!(matches!(err, BlockServiceError::Admission(_)), "{err:?}");
}

#[tokio::test]
async fn test_external_bid_publish_counts_only_a_beacon_node_error_as_a_builder_miss() {
    let slot = test_gloas_slot();
    let pubkey = test_pubkey();
    for (publish_err, miss) in [(admission(), false), (parse(), false), (beacon(), true)] {
        let client = gloas_beacon(slot).with_publish_failure(publish_err.clone());
        let service = gloas_service(client, &pubkey);
        let err = service
            .propose_block_with_mode(slot, &pubkey, BlockSelectionMode::MaxProfit)
            .await
            .expect_err("publish fails");
        assert_eq!(is_builder_miss(&err), miss, "{publish_err:?} became {err:?}");
    }
}

#[tokio::test]
async fn test_produce_error_counts_only_a_beacon_node_error_as_a_builder_miss() {
    let slot = 100;
    let pubkey = test_pubkey();
    let modes = [
        BlockSelectionMode::MaxProfit,
        BlockSelectionMode::BuilderAlways,
        BlockSelectionMode::BuilderOnly,
    ];
    for mode in modes {
        for (produce_err, miss) in [(admission(), false), (parse(), false), (beacon(), true)] {
            let client = MockBeaconClient::unblinded(test_block(slot))
                .with_produce_failure(produce_err.clone());
            let service = build_service(MockSigner::new(), client, &pubkey);
            let err = service
                .propose_block_with_mode(slot, &pubkey, mode)
                .await
                .expect_err("produce fails");
            assert_eq!(is_builder_miss(&err), miss, "{mode} {produce_err:?} became {err:?}");
            if !miss {
                assert_eq!(err.to_string(), produce_err.to_string(), "{mode}: error unchanged");
            }
        }
    }
}

/// Elapsed is the armed duration, or one tick more when the paused instant is
/// not on a millisecond (`deadline_to_tick` rounds up).
fn assert_within_one_tick(actual: Duration, armed: Duration) {
    let tick = Duration::from_millis(1);
    assert!(actual == armed || actual == armed + tick, "elapsed {actual:?}, armed {armed:?}");
}

async fn propose_with_publish_deadline(
    service: &BlockService<MockSigner, MockBeaconClient>,
    pubkey: &PublicKey,
    slot: Slot,
    budget: Duration,
) -> (Result<BlockProposalResult, BlockServiceError>, Duration) {
    let start = tokio::time::Instant::now();
    let deadlines = crate::ProposalDeadlines { produce: None, publish: Some(start + budget) };
    let fence = beacon::DutyFence::open();
    let proposal = service.propose_block_until(slot, pubkey, 42, None, deadlines, &fence);
    let outcome = tokio::time::timeout(budget * 4, proposal).await;
    let result = outcome.unwrap_or_else(|_| panic!("the publish deadline must end the proposal"));
    (result, start.elapsed())
}

#[tokio::test(start_paused = true)]
async fn test_publish_in_flight_at_the_publish_deadline_is_a_builder_miss() {
    let slot = 200;
    let budget = Duration::from_millis(700);
    let pubkey = test_pubkey();
    let pre_gloas =
        |client: MockBeaconClient| pre_gloas_service(client.with_publish_hang(), &pubkey);
    let gloas_slot = test_gloas_slot();
    let gloas_ssz = MockBeaconClient::from_response(gloas_ssz_win(gloas_slot));
    // One case for each publish call site.
    let cases = [
        (
            "blinded json",
            pre_gloas(MockBeaconClient::blinded(test_blinded_block(slot))),
            slot,
            true,
        ),
        ("blinded ssz", pre_gloas(MockBeaconClient::ssz(slot, 42, true)), slot, true),
        ("local json", pre_gloas(MockBeaconClient::unblinded(test_block(slot))), slot, false),
        ("local ssz", pre_gloas(MockBeaconClient::ssz(slot, 42, false)), slot, false),
        (
            "external bid json",
            gloas_service(gloas_beacon(gloas_slot).with_publish_hang(), &pubkey),
            gloas_slot,
            true,
        ),
        (
            "external bid ssz",
            gloas_service(gloas_ssz.with_publish_hang(), &pubkey),
            gloas_slot,
            true,
        ),
    ];
    for (case, service, slot, miss) in cases {
        let (result, elapsed) =
            propose_with_publish_deadline(&service, &pubkey, slot, budget).await;
        let err = result.expect_err("the hung publish fails");
        assert_within_one_tick(elapsed, budget);
        assert_eq!(is_builder_miss(&err), miss, "{case}: {err:?}");
        assert!(err.to_string().contains("publish deadline"), "{case}: {err}");
    }
}

#[tokio::test(start_paused = true)]
async fn test_publish_that_answers_before_the_publish_deadline_succeeds() {
    let slot = 200;
    let pubkey = test_pubkey();
    let service = pre_gloas_service(MockBeaconClient::blinded(test_blinded_block(slot)), &pubkey);
    let budget = Duration::from_millis(700);
    let (result, elapsed) = propose_with_publish_deadline(&service, &pubkey, slot, budget).await;
    let proposal = result.expect("publish before the deadline");
    assert!(proposal.builder_path);
    assert_eq!(elapsed, Duration::ZERO);
}

/// A publish deadline that has passed when the publish starts is not armed.
///
/// The signed block still goes out. Only the caller's outer timeout can stop
/// it, and that records no miss.
#[tokio::test(start_paused = true)]
async fn test_publish_deadline_passed_at_publish_start_is_not_armed() {
    let slot = 200;
    let pubkey = test_pubkey();
    let fence = beacon::DutyFence::open();
    let passed =
        || crate::ProposalDeadlines { produce: None, publish: Some(tokio::time::Instant::now()) };

    let answers = pre_gloas_service(MockBeaconClient::blinded(test_blinded_block(slot)), &pubkey);
    let proposal = answers
        .propose_block_until(slot, &pubkey, 42, None, passed(), &fence)
        .await
        .expect("the publish runs past a passed publish deadline");
    assert!(proposal.builder_path);

    let hangs = pre_gloas_service(
        MockBeaconClient::blinded(test_blinded_block(slot)).with_publish_hang(),
        &pubkey,
    );
    let outer = Duration::from_millis(50);
    let proposal = hangs.propose_block_until(slot, &pubkey, 42, None, passed(), &fence);
    let outcome = tokio::time::timeout(outer, proposal).await;
    assert!(outcome.is_err(), "only the outer timeout ends it: {outcome:?}");
}

async fn admission_stop(
    service: BlockService<MockSigner, MockBeaconClient>,
    pubkey: &PublicKey,
    slot: Slot,
    capture: beacon::DutyFence,
) -> BlockServiceError {
    service
        .propose_block_until(slot, pubkey, 42, None, Default::default(), &capture)
        .await
        .expect_err("admission stops the duty")
}

/// Each admission stop on the VC side returns `Admission`, never a miss.
#[tokio::test]
async fn test_admission_stops_return_the_admission_variant() {
    use std::sync::atomic::Ordering;
    let slot = 200;
    let pubkey = test_pubkey();
    let open = beacon::DutyFence::open();
    let blinded = || MockBeaconClient::blinded(test_blinded_block(slot));

    let revoked = blinded();
    revoked.revocation.fetch_add(1, Ordering::Release);
    let service = pre_gloas_service(revoked, &pubkey);
    let before_randao = admission_stop(service, &pubkey, slot, open.clone()).await;

    let service = pre_gloas_service(blinded(), &pubkey);
    let capture_closed = admission_stop(service, &pubkey, slot, beacon::DutyFence::closed()).await;

    let client = blinded();
    let revocation = Arc::clone(&client.revocation);
    let service = pre_gloas_service(client, &pubkey);
    service.set_after_produce(move || {
        revocation.fetch_add(1, Ordering::Release);
    });
    let after_produce = admission_stop(service, &pubkey, slot, open).await;

    for (case, err) in [
        ("duty fence before RANDAO", before_randao),
        ("capture fence", capture_closed),
        ("discard after produce", after_produce),
    ] {
        assert!(matches!(err, BlockServiceError::Admission(_)), "{case}: {err:?}");
        assert!(!is_builder_miss(&err), "{case}");
    }
}

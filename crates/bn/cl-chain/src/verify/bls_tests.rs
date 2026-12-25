//! Tests of the VerifyBls side of the verify.v1 client: the caps of each request, the verdict
//! of an answer, and the stream of a call without an answer.

use super::*;
use crate::testing::{ClVerify, Stub, StubVerify};
use crate::verify::deposits::DepositVerifier;
use consensus_types::primitives::Root;
use ethswarm_proto::common::Error as WireError;
use ethswarm_proto::verify::{
    bls_result, BlsResult, BlsSet, KeyNamespace, Signer, VerifyBlsResponseBody,
};
use state_transition::{SignatureSet, SignerRef};

/// A set of `signers` validator signers. Each signer carries a key inline if `inline` is true.
fn set(signers: u64, inline: bool) -> BlsSet {
    BlsSet {
        signers: (0..signers)
            .map(|validator_index| Signer {
                validator_index,
                inline_pubkey: if inline { vec![0xa0; 48] } else { Vec::new() },
                namespace: KeyNamespace::Validator as i32,
                builder: None,
            })
            .collect(),
        signing_root: vec![0; 32],
        signature: vec![0; 96],
    }
}

/// The number of sets in each request.
fn sizes(requests: &[Vec<BlsSet>]) -> Vec<usize> {
    requests.iter().map(Vec::len).collect()
}

/// A response with one result of each status.
fn answer(statuses: &[VerifyStatus]) -> VerifyBlsResponseBody {
    VerifyBlsResponseBody {
        request_id: 1,
        results: statuses
            .iter()
            .map(|status| BlsResult {
                result: Some(bls_result::Result::Status(*status as i32)),
                fence: None,
            })
            .collect(),
    }
}

#[test]
fn the_caps_are_the_caps_of_cl_verify() {
    assert_eq!(MAX_BLS_SETS, cl_verify::caps::MAX_BLS_SETS);
    assert_eq!(MAX_BLS_SIGNERS, cl_verify::caps::MAX_SIGNERS_PER_REQUEST);
    assert_eq!(MAX_INLINE_KEYS, cl_verify::caps::MAX_INLINE_KEYS_PER_BATCH);
    assert_eq!(MAX_BLS_MESSAGE_BYTES, cl_verify::caps::MAX_MESSAGE_BYTES);
}

/// verify.v1 inline bound: an inline key of an index that cl-verify holds is a contract violation,
/// and no key goes inline while cl-verify restores its cache.
#[test]
fn a_key_goes_inline_only_past_the_registry_that_was_fed() {
    let inline = |sets: &[BlsSet]| -> Vec<(u64, bool)> {
        let signers = sets.iter().flat_map(|set| &set.signers);
        signers
            .map(|s| (s.validator_index, !s.inline_pubkey.is_empty()))
            .collect()
    };
    let status = |validators_held| FeedStatus {
        validators: 2,
        validators_held,
        builders_held: false,
    };
    let held = for_cache(vec![set(3, true)], status(true)).unwrap();
    assert_eq!(inline(&held), [(0, false), (1, false), (2, true)]);
    // The index alone is safe before the restore ends: at worst it is UNKNOWN_INDEX.
    let waiting = for_cache(vec![set(2, true)], status(false)).unwrap();
    assert_eq!(inline(&waiting), [(0, false), (1, false)]);
    for not_held in [status(false), FeedStatus::default()] {
        assert!(for_cache(vec![set(2, true), set(3, true)], not_held).is_err());
    }
    // A builder key is compared with the cache and not with its length.
    let mut builder = set(1, false);
    builder.signers[0].namespace = KeyNamespace::Builder as i32;
    builder.signers[0].builder = Some(ethswarm_proto::verify::BuilderSigner {
        inline: true,
        pubkey: vec![0xa0; 48],
        ..Default::default()
    });
    let sent = for_cache(vec![builder.clone()], status(true));
    assert_eq!(sent, Ok(vec![builder]));
}

#[test]
fn a_batch_over_256_sets_splits_in_order() {
    let sets: Vec<BlsSet> = (0..600)
        .map(|index| {
            let mut one = set(1, false);
            one.signers[0].validator_index = index;
            one
        })
        .collect();
    let requests = bls_requests(sets.clone()).unwrap();
    assert_eq!(sizes(&requests), vec![256, 256, 88]);
    assert_eq!(
        requests.concat(),
        sets,
        "the split must keep each set in order"
    );
}

#[test]
fn inline_keys_split_at_1024_and_a_lone_set_can_carry_more() {
    let sets = vec![
        set(500, true),
        set(500, true),
        set(500, true),
        set(2_000, true),
        set(1, true),
    ];
    assert_eq!(sizes(&bls_requests(sets).unwrap()), vec![2, 1, 1, 1]);
}

#[test]
fn signers_split_at_131072() {
    let sets = vec![set(100_000, false), set(40_000, false), set(1, false)];
    assert_eq!(sizes(&bls_requests(sets).unwrap()), vec![1, 2]);
}

#[test]
fn a_set_over_the_message_cap_refuses_the_whole_batch() {
    // 80,000 inline keys do not fit in 4 MiB.
    let refused = bls_requests(vec![set(1, true), set(80_000, true)]);
    assert!(refused.is_err(), "no part of the batch must go out");
}

#[test]
fn an_empty_batch_is_no_request() {
    assert!(bls_requests(Vec::new()).is_err());
}

#[test]
fn only_valid_for_each_set_is_valid() {
    use VerifyStatus::{
        DeadlineExceeded, DecodeError, Invalid, Overloaded, UnknownIndex, Unspecified, Valid,
    };
    assert_eq!(bls_outcome(&answer(&[Valid, Valid])), BlsOutcome::Valid);
    assert_eq!(bls_outcome(&answer(&[Valid, Invalid])), BlsOutcome::Invalid);
    assert_eq!(
        bls_outcome(&answer(&[UnknownIndex, DecodeError])),
        BlsOutcome::Invalid,
        "a proof in one set must win over no verdict in another"
    );
    for status in [UnknownIndex, DeadlineExceeded, Overloaded, Unspecified] {
        assert!(
            matches!(
                bls_outcome(&answer(&[Valid, status])),
                BlsOutcome::NoVerdict(_)
            ),
            "{status:?}"
        );
    }
    let mut unknown = answer(&[Valid]);
    unknown.results[0].result = Some(bls_result::Result::Status(99));
    assert!(matches!(bls_outcome(&unknown), BlsOutcome::NoVerdict(_)));
    let mut err = answer(&[Valid]);
    err.results[0].result = Some(bls_result::Result::Err(WireError::default()));
    assert!(matches!(bls_outcome(&err), BlsOutcome::NoVerdict(_)));
    let mut empty = answer(&[Valid]);
    empty.results[0].result = None;
    assert!(matches!(bls_outcome(&empty), BlsOutcome::NoVerdict(_)));
    assert!(matches!(
        bls_outcome(&answer(&[])),
        BlsOutcome::NoVerdict(_)
    ));
}

#[tokio::test]
async fn a_silent_cl_verify_is_no_verdict_and_its_stream_closes() {
    let served = StubVerify::start(Stub::Silent);
    let client = served.bls_client().await;
    let timeout = Duration::from_millis(50);
    let outcome = client
        .verify_sets(vec![set(1, true)], Instant::now() + timeout)
        .await;
    assert_eq!(
        outcome,
        BlsOutcome::NoVerdict("no verdict by the deadline".into())
    );
    assert_eq!(served.streams_opened(), 1);
    // The stream of the late call is gone: the next call opens a new one.
    let outcome = client
        .verify_sets(vec![set(1, true)], Instant::now() + timeout)
        .await;
    assert!(matches!(outcome, BlsOutcome::NoVerdict(_)), "{outcome:?}");
    assert_eq!(
        served.streams_opened(),
        2,
        "a VerifyBls stream without an answer by the deadline must close"
    );
}

/// Polls `call` until its request is in the outstanding table of `link`, then drops it.
async fn drop_after_send<F: Future>(link: &StreamLink<Bls>, call: F)
where
    F::Output: std::fmt::Debug,
{
    let mut call = std::pin::pin!(call);
    let sent = async {
        while link.calls.outstanding() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        outcome = &mut call => panic!("the call must wait for its verdict: {outcome:?}"),
        () = sent => {}
    }
}

#[tokio::test]
async fn a_call_dropped_after_its_send_closes_its_stream_and_frees_its_slot() {
    let served = StubVerify::start(Stub::Silent);
    let client = served.bls_client().await;
    let long = Duration::from_secs(60);
    for dropped in 1..=DEFAULT_MAX_OUTSTANDING + 1 {
        let link = client.streams.live().await.unwrap();
        let call = client.verify_sets(vec![set(1, true)], Instant::now() + long);
        drop_after_send(&link, call).await;
        assert_eq!(
            link.calls.outstanding(),
            0,
            "call {dropped}: a dropped call must not keep its slot"
        );
        assert!(
            link.requests.is_closed(),
            "call {dropped}: a dropped call must close its stream"
        );
    }
    assert_eq!(served.streams_opened(), DEFAULT_MAX_OUTSTANDING + 1);
    let outcome = client
        .verify_sets(
            vec![set(1, true)],
            Instant::now() + Duration::from_millis(50),
        )
        .await;
    assert_eq!(
        outcome,
        BlsOutcome::NoVerdict(LATE.into()),
        "the next call must have room in the window"
    );
}

// Paused time: the stub answers after `wait` of tokio time, and the deadlines use
// tokio::time::Instant, so a slow runner cannot spend the 100 ms left before the
// third request of the first batch and make that request stay unsent.
#[tokio::test(start_paused = true)]
async fn the_requests_of_one_batch_share_its_deadline() {
    // 600 sets go out as three requests (256, 256 and 88 sets), one after the other. The stub
    // answers each one after `wait`.
    let wait = Duration::from_millis(200);
    let served = StubVerify::start(Stub::ValidAfter(wait));
    let client = served.bls_client().await;
    let sets: Vec<BlsSet> = (0..600)
        .map(|index| {
            let mut one = set(1, false);
            one.signers[0].validator_index = index;
            one
        })
        .collect();
    // The third answer comes after the deadline: a request must not get a new deadline.
    let outcome = client
        .verify_sets(sets.clone(), Instant::now() + wait * 5 / 2)
        .await;
    assert_eq!(outcome, BlsOutcome::NoVerdict(LATE.into()));
    // With room for the three answers, the batch is valid.
    let outcome = client.verify_sets(sets, Instant::now() + wait * 6).await;
    assert_eq!(outcome, BlsOutcome::Valid);
    assert_eq!(
        served.bls_requests(),
        6,
        "each batch must go out as three requests"
    );
}

#[tokio::test]
async fn an_expired_deadline_sends_nothing_and_keeps_the_stream() {
    let served = StubVerify::start(Stub::ValidAfter(Duration::from_millis(1)));
    let client = served.bls_client().await;
    let long = Duration::from_secs(10);
    let outcome = client
        .verify_sets(vec![set(1, true)], Instant::now() + long)
        .await;
    assert_eq!(outcome, BlsOutcome::Valid);
    let link = client.streams.live().await.unwrap();
    let now = Instant::now();
    tokio::time::sleep(Duration::from_millis(2)).await;
    for deadline in [Instant::now(), now] {
        let outcome = client.verify_sets(vec![set(1, true)], deadline).await;
        assert_eq!(
            outcome,
            BlsOutcome::NoVerdict(LATE.into()),
            "a call out of time must be no verdict"
        );
    }
    assert!(
        !link.requests.is_closed(),
        "a call out of time must not close a healthy stream"
    );
    let outcome = client
        .verify_sets(vec![set(1, true)], Instant::now() + long)
        .await;
    assert_eq!(outcome, BlsOutcome::Valid, "the stream must still serve");
    assert_eq!(served.streams_opened(), 1);
    assert_eq!(
        served.bls_requests(),
        2,
        "a call out of time must send no request"
    );
}

#[tokio::test]
async fn an_expired_deadline_opens_no_stream() {
    let served = StubVerify::start(Stub::Silent);
    let (clock, opens) = super::tests::counted_clock();
    let mut client = served.bls_client().await;
    client.streams.hello = OurHello::Network {
        network: Arc::new(ipc::testkit::devnet::devnet_hello("cl-chain/test")),
        clock,
    };
    let outcome = client.verify_sets(vec![set(1, true)], Instant::now()).await;
    assert_eq!(outcome, BlsOutcome::NoVerdict(LATE.into()));
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Polls `call` `polls` times, each time finding it still waiting, then drops it.
async fn drop_while_pending<F: Future>(call: F, polls: usize)
where
    F::Output: std::fmt::Debug,
{
    let mut call = std::pin::pin!(call);
    for poll in 0..polls {
        tokio::select! {
            biased;
            outcome = &mut call => panic!("the call finished at poll {poll}: {outcome:?}"),
            () = std::future::ready(()) => {}
        }
    }
}

/// One request is in flight. Other calls wait for the send lock, or stop at the seam after
/// their place in the queue, and go before they take an id. None of them sent a request, so
/// none may close the stream under the request in flight.
#[tokio::test]
async fn a_call_cancelled_before_its_send_keeps_the_stream_of_another_call() {
    let served = StubVerify::start(Stub::ValidAfter(Duration::from_millis(200)));
    let client = served.bls_client().await;
    let long = Duration::from_secs(10);
    let link = client.streams.live().await.unwrap();
    let first = client.verify_sets(vec![set(1, true)], Instant::now() + long);
    let mut first = std::pin::pin!(first);
    let sent = async {
        while link.calls.outstanding() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        outcome = &mut first => panic!("the first call must wait for its verdict: {outcome:?}"),
        () = sent => {}
    }
    // Polled once with a free lock, a call stops at the seam after its place in the queue.
    drop_while_pending(
        client.verify_sets(vec![set(1, true)], Instant::now() + long),
        1,
    )
    .await;
    {
        let _send = link.send.lock().await;
        drop_while_pending(
            client.verify_sets(vec![set(1, true)], Instant::now() + long),
            2,
        )
        .await;
        let outcome = client
            .verify_sets(
                vec![set(1, true)],
                Instant::now() + Duration::from_millis(20),
            )
            .await;
        assert_eq!(
            outcome,
            BlsOutcome::NoVerdict(LATE.into()),
            "a call out of time at the send lock must be no verdict"
        );
    }
    assert!(
        !link.requests.is_closed(),
        "a call that sent nothing must not close the stream"
    );
    assert_eq!(
        first.await,
        BlsOutcome::Valid,
        "the request in flight must get its verdict"
    );
    assert_eq!(link.calls.outstanding(), 0);
    assert_eq!(served.streams_opened(), 1);
    assert_eq!(
        served.bls_requests(),
        1,
        "only the first call sent a request"
    );
}

/// The generators of G1 and G2, compressed: a key and a signature that decode.
const G1: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
                  6c55e83ff97a1aeffb3af00adb22c6bb";
const G2: &str = "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049\
                  334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051\
                  c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";

/// The origin on the wire, as the real cl-verify reads it: it checks a set with a key inline for an
/// import, and ends the stream of a gossip client that sends one. A gossip signer that it has no key of is no
/// verdict, never INVALID.
#[tokio::test]
async fn a_gossip_client_sends_the_gossip_origin() {
    let served = ClVerify::start();
    let deadline = Instant::now() + Duration::from_secs(30);
    let one = |inline| {
        let mut one = set(1, inline);
        one.signature = hex::decode(G2).unwrap();
        if inline {
            one.signers[0].inline_pubkey = hex::decode(G1).unwrap();
        }
        vec![one]
    };
    let import = served.bls_client().await;
    let outcome = import.verify_sets(one(true), deadline).await;
    assert_eq!(outcome, BlsOutcome::Invalid, "the key did not sign");
    let gossip = served.gossip_bls_client().await;
    let unknown = gossip.verify_sets(one(false), deadline).await;
    let inline = gossip.verify_sets(one(true), deadline).await;
    for (outcome, why) in [(unknown, "UnknownIndex"), (inline, "stream ended")] {
        assert!(
            matches!(&outcome, BlsOutcome::NoVerdict(got) if got.contains(why)),
            "{why}: {outcome:?}"
        );
    }
}

/// bls12-381-tests v0.1.2: the key, the message and the signature of
/// `verify_valid_case_195246ee3bd3b6ec`, and the signature of `verify_wrong_pubkey_case_195246ee3bd3b6ec`,
/// which is not of this key.
const KAT_KEY: &str = "b53d21a4cfd562c469cc81514d4ce5a6b577d8403d32a394dc265dd190b47fa9\
                       f829fdd7963afdf972e5e77854051f6f";
const KAT_MESSAGE: [u8; 32] = [0xab; 32];
const KAT_SIGNATURE: &str = "ae82747ddeefe4fd64cf9cedb9b04ae3e8a43420cd255e3c7cd06a8d88b7c7f8\
                             638543719981c5d16fa3527c468c25f0026704a6951bde891360c7e8d12ddee0\
                             559004ccdbe6046b55bae1b257ee97f7cdb955773d7cf29adf3ccbb9975e4eb9";
const KAT_OTHER_SIGNATURE: &str =
    "9674e2228034527f4c083206032b020310face156d4a4685e2fcaec2f6f3665a\
     a635d90347b6ce124eb879266b1e801d185de36a0a289b85e9039662634f2eea\
     1e02e670bc7ab849d006a70b2f93b84597558a05b879c8d445f387a5d5b653df";

/// A deposit set with the key of the valid case.
fn deposit(signature: &str) -> SignatureSet {
    let key = hex::decode(KAT_KEY).unwrap().try_into().unwrap();
    deposit_of(SignerRef::Inline(key), signature)
}

fn deposit_of(signer: SignerRef, signature: &str) -> SignatureSet {
    let signature = hex::decode(signature).unwrap().try_into().unwrap();
    SignatureSet::single(signer, Root::from(KAT_MESSAGE), signature)
}

fn external() -> BlsSet {
    let mut one = set(1, true);
    one.signers[0].namespace = KeyNamespace::External as i32;
    one
}

/// The key of an external signer has no index, so the key feeds say nothing about it. Its
/// `validator_index` of 0 must not read as validator 0, whose key was fed.
#[test]
fn an_external_key_stays_whatever_the_key_feeds_sent() {
    for (validators, validators_held) in [(0, false), (2, false), (2, true)] {
        let status = FeedStatus {
            validators,
            validators_held,
            builders_held: false,
        };
        let sent = for_cache(vec![external()], status);
        assert_eq!(sent, Ok(vec![external()]), "{status:?}");
    }
}

/// cl-verify counts an external key against the inline cap, so the split must too.
#[test]
fn external_keys_split_with_the_inline_keys() {
    let sets = vec![set(1_023, true), external(), external()];
    assert_eq!(sizes(&bls_requests(sets).unwrap()), vec![2, 1]);
}

/// `BlsSet` and `Signer` as a cl-verify from before the external key has them.
mod before {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct BlsSet {
        #[prost(message, repeated, tag = "1")]
        pub signers: Vec<Signer>,
        #[prost(bytes = "vec", tag = "2")]
        pub signing_root: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub signature: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Signer {
        #[prost(uint64, tag = "1")]
        pub validator_index: u64,
        #[prost(bytes = "vec", tag = "2")]
        pub inline_pubkey: Vec<u8>,
        #[prost(int32, tag = "3")]
        pub namespace: i32,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub builder: Option<Vec<u8>>,
    }
}

/// An old cl-verify answers an external set with VERSION_MISMATCH. The fence of that answer has the
/// hash of the set as the old build encodes it: another hash would end the stream, and the other sets of
/// the request would have no verdict either.
#[test]
fn a_cl_verify_from_before_the_external_key_hashes_the_same_set() {
    let ours = external().encode_to_vec();
    let theirs = before::BlsSet::decode(ours.as_slice()).unwrap();
    assert_eq!(theirs.encode_to_vec(), ours);
    assert_eq!(theirs.signers[0].namespace, 3);
}

/// The production [`DepositVerifier`] and the real cl-verify: one verdict for each set, in order, and an
/// invalid one changes no other. cl-verify says INVALID for a bad key, which is the verdict that skips
/// the deposit, and not a refusal.
#[tokio::test]
async fn each_deposit_gets_its_own_verdict_from_cl_verify() {
    let served = ClVerify::start();
    let client = served.bls_client().await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut infinity = [0; 48];
    infinity[0] = 0xc0;
    // Two requests: 256 sets, then 4.
    let mut sets = vec![deposit(KAT_SIGNATURE); 257];
    let mut expected = vec![BlsOutcome::Valid; 257];
    sets[3] = deposit(KAT_OTHER_SIGNATURE);
    expected[3] = BlsOutcome::Invalid;
    for (set, outcome) in [
        (deposit(KAT_OTHER_SIGNATURE), BlsOutcome::Invalid),
        (
            deposit_of(SignerRef::Inline(infinity), KAT_SIGNATURE),
            BlsOutcome::Invalid,
        ),
        (deposit(KAT_SIGNATURE), BlsOutcome::Valid),
    ] {
        sets.push(set);
        expected.push(outcome);
    }
    assert_eq!(client.verify_deposits(sets, deadline).await, expected);
}

/// No answer is no verdict for each set, and a set of a registry signer is not a deposit: nothing goes
/// out for it as an external key.
#[tokio::test]
async fn a_deposit_without_an_answer_has_no_verdict() {
    let silent = StubVerify::start(Stub::Silent);
    let client = silent.bls_client().await;
    let sets = vec![deposit(KAT_SIGNATURE); 2];
    let deadline = Instant::now() + Duration::from_millis(50);
    let late = vec![BlsOutcome::NoVerdict(LATE.into()); 2];
    assert_eq!(client.verify_deposits(sets, deadline).await, late);

    let valid = StubVerify::start(Stub::ValidAfter(Duration::ZERO));
    let client = valid.bls_client().await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let sets = vec![
        deposit(KAT_SIGNATURE),
        deposit_of(SignerRef::Validator(0), KAT_SIGNATURE),
    ];
    let outcomes = client.verify_deposits(sets, deadline).await;
    assert_eq!(outcomes.len(), 2);
    for outcome in outcomes {
        assert!(matches!(outcome, BlsOutcome::NoVerdict(_)), "{outcome:?}");
    }
    assert_eq!(valid.bls_requests(), 0);
}

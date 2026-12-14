//! A signer with a key of no registry (`KEY_NAMESPACE_EXTERNAL`: a deposit, a BLS-to-execution
//! change) over real VerifyBls and key feed streams. The keys and the signatures are cases of
//! bls12-381-tests v0.1.2.

mod common;

use cl_verify::proto::common::ErrorCode;
use cl_verify::proto::verify::{BlsSet, KeyNamespace, Signer, VerifyOrigin, VerifyStatus};
use common::*;

use VerifyOrigin::{Gossip, Import};

const VALID: Result<VerifyStatus, ErrorCode> = Ok(VerifyStatus::Valid);
const INVALID: Result<VerifyStatus, ErrorCode> = Ok(VerifyStatus::Invalid);
const UNKNOWN: Result<VerifyStatus, ErrorCode> = Ok(VerifyStatus::UnknownIndex);
const VIOLATION: Result<VerifyStatus, ErrorCode> = Err(ErrorCode::ContractViolation);

/// The `verify` case `name` as a set of one external signer.
fn case(name: &str) -> BlsSet {
    let f = read_fixture(&format!("bls12-381-tests/verify/{name}.yaml"));
    BlsSet {
        signers: vec![external(hexes(&f, "pubkey").remove(0))],
        signing_root: hexes(&f, "message").remove(0),
        signature: hexes(&f, "signature").remove(0),
    }
}

fn external(key: Vec<u8>) -> Signer {
    Signer {
        validator_index: 0,
        inline_pubkey: key,
        namespace: KeyNamespace::External as i32,
        builder: None,
    }
}

fn valid() -> BlsSet {
    case("verify_valid_case_195246ee3bd3b6ec")
}

/// The valid case with `key` in place of its key.
fn with_key(key: Vec<u8>) -> BlsSet {
    BlsSet {
        signers: vec![external(key)],
        ..valid()
    }
}

/// Keys that fail `KeyValidate`: infinity, off the curve, off the subgroup.
fn bad_keys() -> [Vec<u8>; 3] {
    let infinity =
        read_fixture("bls12-381-tests/verify/verify_infinity_pubkey_and_infinity_signature.yaml");
    // x = 1: x^3 + 4 = 5 has no square root in the field.
    let mut off_curve = vec![0; 48];
    (off_curve[0], off_curve[47]) = (0x80, 1);
    let off_subgroup = read_fixture(
        "../../../../common/crypto-bls/tests/fixtures/bls12-381-tests-v0.1.2/\
         deserialization_G1/deserialization_fails_not_in_G1.yaml",
    );
    [
        hexes(&infinity, "pubkey").remove(0),
        off_curve,
        hexes(&off_subgroup, "pubkey").remove(0),
    ]
}

/// A server whose caches hold validators `0..2` and builders `0..2`.
async fn fed() -> (Harness, FeedStream, BuilderStream) {
    let mut h = start().await;
    let validators = rebuild_over_feed(&mut h, 2, 2).await;
    let builders = feed_builders(&mut h, 2).await;
    (h, validators, builders)
}

/// The first three criteria of #1626. A bad key or signature changes no other set of its request.
#[tokio::test]
async fn an_external_key_gets_a_verdict_on_both_origins() {
    let (mut h, ..) = fed().await;
    let [infinity, off_curve, off_subgroup] = bad_keys();
    let sets = vec![
        valid(),
        with_key(infinity),
        valid_set(1, 1),
        with_key(off_curve),
        with_key(off_subgroup),
        case("verify_wrong_pubkey_case_195246ee3bd3b6ec"),
        valid(),
    ];
    for origin in [Gossip, Import] {
        assert_eq!(
            bls_outcomes(&mut h, sets.clone(), origin).await,
            [VALID, INVALID, VALID, INVALID, INVALID, INVALID, VALID],
            "{origin:?}"
        );
    }
}

/// The fourth criterion of #1626: the caches of the validators and of the builders stay as they were.
#[tokio::test]
async fn an_external_key_never_enters_a_cache() {
    let (mut h, mut validators, mut builders) = fed().await;
    let key = valid().signers.remove(0).inline_pubkey;
    let as_validator = |index| BlsSet {
        signers: vec![cached(index)],
        ..valid()
    };
    for origin in [Gossip, Import] {
        assert_eq!(bls_outcomes(&mut h, vec![valid()], origin).await, [VALID]);
        // Index 0 still has its own key, and the index after the last one has none.
        assert_eq!(
            bls_outcomes(&mut h, vec![as_validator(0), as_validator(2)], origin).await,
            [INVALID, UNKNOWN],
            "{origin:?}"
        );
    }
    assert_eq!(h.cache.read().unwrap().high_water(), 2);
    let cache = h.cache.read().unwrap().clone();
    for index in 0..2 {
        let cl_verify_cache::Lookup::Known(cached) = cache.get(index) else {
            panic!("validator {index} is cached");
        };
        assert_ne!(cached.compress().to_vec(), key);
    }
    // Each feed goes on from its old mark.
    validators.send(feed_body(feed_frame(2, [2]))).await;
    let reply = feed_reply(&mut validators).await;
    assert_eq!((reply.high_water, reply.err), (3, None));
    let frame = builder_frame(2, [2]);
    assert_eq!(builder_apply(&mut builders, frame).await, (3, None));
}

/// A key of another length is no key: a contract violation of its set, whatever else is wrong in it.
#[tokio::test]
async fn an_external_key_of_another_length_is_a_violation_of_its_set() {
    let (mut h, ..) = fed().await;
    let key = valid().signers.remove(0).inline_pubkey;
    let uncompressed = blst::min_pk::PublicKey::from_bytes(&key)
        .unwrap()
        .serialize();
    let mut no_signature = with_key(key[..47].to_vec());
    no_signature.signature = vec![0xff; 96];
    let sets = vec![
        with_key(key[..47].to_vec()),
        with_key([&key[..], &[0]].concat()),
        with_key(uncompressed.to_vec()),
        with_key(vec![]),
        no_signature,
        valid(),
    ];
    for origin in [Gossip, Import] {
        assert_eq!(
            bls_outcomes(&mut h, sets.clone(), origin).await,
            [VIOLATION, VIOLATION, VIOLATION, VIOLATION, VIOLATION, VALID],
            "{origin:?}"
        );
    }
}

/// An external signer names no index and no builder, and it is alone in its set: its key has no
/// proof of possession, so an aggregate with it proves nothing about the other signers.
#[tokio::test]
async fn an_external_signer_that_stands_in_for_another_fails_the_stream() {
    let (mut h, ..) = fed().await;
    let mut with_index = valid();
    with_index.signers[0].validator_index = 1;
    let mut with_builder = valid();
    with_builder.signers[0].builder = builder_signer(1, 1, false).builder;
    let mut beside_a_validator = valid();
    beside_a_validator.signers.push(cached(1));
    let mut two = valid();
    two.signers.push(two.signers[0].clone());
    for (what, bad) in [
        ("an index", with_index),
        ("a builder", with_builder),
        ("beside a validator", beside_a_validator),
        ("two external signers", two),
    ] {
        for origin in [Gossip, Import] {
            let mut stream = bls_open(&mut h).await;
            let mut body = bls_request_from(1, vec![valid_set(1, 1), bad.clone()], origin);
            // A shape rule comes before the deadline.
            body.deadline_unix_ms = 0;
            stream.send(bls_body(body)).await;
            let failed = stream.expect_failure().await.code();
            assert_eq!(failed, ErrorCode::ContractViolation, "{what}, {origin:?}");
        }
    }
}

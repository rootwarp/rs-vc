//! The production arms of `rvc-signer` at run time (#949, RSA N7 and N9).
//!
//! CI runs this crate's tests alone (`cargo nextest run -p rvc-signer-server
//! --features dvt`). That build links `rvc-signer` without `test-utils`, so
//! these tests run the arms that only a release binary otherwise compiles:
//! the missing-scope rule of `capture_admission` and the non-slashable sign
//! call of `SignerService`. A workspace `--all-features` run links the
//! `test-utils` arms; the tests then check those arms with the same
//! assertions. The standalone CI step sets [`EXPECT_PRODUCTION_ARMS_ENV`], so
//! there a build that links `rvc-signer/test-utils` fails and cannot switch
//! arms silently.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crypto::{
    signing_root_for, CompositeSigner, DutyRef, KeyManager, LocalSigner, PublicKey, SecretKey,
    SigningCtx,
};
use eth_types::ForkSchedule;
use signer::{
    missing_admission_scope_refuses, with_beacon_admission, BeaconAdmission, SignerError,
    SignerService, SigningDuty, SigningEnablement, ValidatorSigner,
};
use slashing::SlashingDb;

const GVR: [u8; 32] = [0xaa; 32];

/// `1` in the ci.yml step "Run signer-server DVT enumeration gate".
const EXPECT_PRODUCTION_ARMS_ENV: &str = "RVC_TEST_EXPECT_SIGNER_PRODUCTION_ARMS";

/// When [`EXPECT_PRODUCTION_ARMS_ENV`] is `1`, this build must link
/// `rvc-signer` without `test-utils`.
fn assert_production_arms_when_expected() {
    if std::env::var(EXPECT_PRODUCTION_ARMS_ENV).is_ok_and(|value| value == "1") {
        assert!(
            missing_admission_scope_refuses(),
            "{EXPECT_PRODUCTION_ARMS_ENV}=1, but this build links rvc-signer/test-utils: \
             the production-arm tests would run the test-utils arms"
        );
    }
}

/// The standalone CI run links the production arms of `rvc-signer`.
#[test]
fn the_standalone_ci_run_links_the_production_arms() {
    assert_production_arms_when_expected();
}

struct Enabled;

impl SigningEnablement for Enabled {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        true
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        false
    }
}

fn schedule() -> ForkSchedule {
    ForkSchedule {
        genesis_fork_version: [0, 0, 0, 0],
        altair_fork_epoch: 10,
        altair_fork_version: [1, 0, 0, 0],
        bellatrix_fork_epoch: 20,
        bellatrix_fork_version: [2, 0, 0, 0],
        capella_fork_epoch: 30,
        capella_fork_version: [3, 0, 0, 0],
        deneb_fork_epoch: 40,
        deneb_fork_version: [4, 0, 0, 0],
        electra_fork_epoch: 50,
        electra_fork_version: [5, 0, 0, 0],
        fulu_fork_epoch: 60,
        fulu_fork_version: [6, 0, 0, 0],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [7, 0, 0, 0],
    }
}

fn service() -> (SignerService, PublicKey) {
    let secret_key = SecretKey::generate();
    let pubkey = secret_key.public_key();
    let mut keys = KeyManager::new();
    keys.insert(secret_key);
    let signer = Arc::new(CompositeSigner::new(LocalSigner::new(keys)));
    let db = Arc::new(SlashingDb::open_in_memory().expect("in-memory slashing DB"));
    (
        SignerService::new(signer, db, signer_server::metrics::gate_metrics_for_test())
            .with_enablement(Arc::new(Enabled)),
        pubkey,
    )
}

/// RSA N7: with no admission scope, a sign follows the missing-scope rule of
/// the build. Without `test-utils` the rule refuses, so `capture_admission`
/// must give `BeaconAdmissionRevoked` for a slashable and a non-slashable
/// duty. With `test-utils` and no opt-in, the rule leaves the scope open.
#[tokio::test]
async fn a_sign_with_no_admission_scope_follows_the_missing_scope_rule() {
    assert_production_arms_when_expected();
    let (service, pubkey) = service();
    let schedule = schedule();
    let data = eth_types::AttestationData {
        slot: 1000,
        index: 0,
        beacon_block_root: [0x11; 32],
        source: eth_types::Checkpoint { epoch: 1, root: [0x22; 32] },
        target: eth_types::Checkpoint { epoch: 2, root: [0x33; 32] },
    };
    let results = [
        ("attestation", service.sign_attestation(&data, &pubkey, &schedule, &GVR).await.map(drop)),
        ("randao", service.sign_randao_reveal(5, &pubkey, &schedule, &GVR).await.map(drop)),
    ];
    let refuses = missing_admission_scope_refuses();
    for (duty, result) in results {
        if refuses {
            assert!(
                matches!(result, Err(SignerError::BeaconAdmissionRevoked)),
                "{duty}: a missing scope must refuse in this build, got {result:?}"
            );
        } else {
            assert!(result.is_ok(), "{duty}: a test-utils build leaves the scope open: {result:?}");
        }
    }
}

/// RSA N9: the non-slashable sign call passes the store gate to the core in
/// this build. An open store signs a signature that verifies. A closed store
/// refuses before BLS with `BlockedByDoppelganger`.
#[tokio::test]
async fn a_non_slashable_sign_signs_and_applies_the_store_gate() {
    assert_production_arms_when_expected();
    let schedule = schedule();
    for store_open in [true, false] {
        let (service, pubkey) = service();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let service = service.with_store_gate(Arc::new(move |_pk: &[u8; 48], duty| {
            assert_eq!(duty, SigningDuty::RandaoReveal);
            seen.fetch_add(1, Ordering::SeqCst);
            store_open
        }));
        let result = with_beacon_admission(
            BeaconAdmission::unbound(),
            service.sign_randao_reveal(5, &pubkey, &schedule, &GVR),
        )
        .await;
        if store_open {
            let signature = result.expect("an open store signs");
            let ctx = SigningCtx { fork_schedule: &schedule, genesis_validators_root: GVR };
            let root = signing_root_for(&DutyRef::Randao(5), &ctx);
            signature.verify(&pubkey, &root).expect("the RANDAO signature must verify");
            assert_eq!(calls.load(Ordering::SeqCst), 2, "store read before and after BLS");
        } else {
            assert!(
                matches!(result, Err(SignerError::BlockedByDoppelganger)),
                "a closed store must refuse, got {result:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1, "one store read, before BLS");
        }
    }
}

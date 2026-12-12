//! `SignerService` counts each refused duty one time in
//! `rvc_signer_refusals_total{duty, reason}`.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey};
use doppelganger::SigningEnablement;
use eth_types::{AttestationData, Checkpoint, ForkSchedule, Root};
use metrics::REGISTRY;
use rvc_signer::{with_beacon_admission, BeaconAdmission, SignerService, ValidatorSigner};
use slashing::SlashingDb;
use tokio::sync::Mutex;

const GVR: Root = [0xaa; 32];
const FAMILY: &str = "rvc_signer_refusals_total";

/// The tests of this file read the same global counter, so they run one at a time.
static COUNTERS: Mutex<()> = Mutex::const_new(());

/// `(duty, reason)` → value of each child of [`FAMILY`].
fn refusals() -> BTreeMap<(String, String), f64> {
    REGISTRY
        .gather()
        .iter()
        .filter(|f| f.name() == FAMILY)
        .flat_map(|f| f.get_metric())
        .map(|m| {
            let label = |name: &str| {
                m.get_label()
                    .iter()
                    .find(|l| l.name() == name)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            ((label("duty"), label("reason")), m.get_counter().get_value())
        })
        .collect()
}

/// The children that changed since `before`, with their deltas.
fn added_since(before: &BTreeMap<(String, String), f64>) -> Vec<(String, String, f64)> {
    refusals()
        .into_iter()
        .filter_map(|(key, value)| {
            let delta = value - before.get(&key).copied().unwrap_or(0.0);
            (delta != 0.0).then_some((key.0, key.1, delta))
        })
        .collect()
}

fn one(duty: &str, reason: &str) -> Vec<(String, String, f64)> {
    vec![(duty.to_string(), reason.to_string(), 1.0)]
}

fn service_with_one_key(enablement: Arc<dyn SigningEnablement>) -> (SignerService, PublicKey) {
    let key = SecretKey::generate();
    let pubkey = key.public_key();
    let mut manager = KeyManager::new();
    manager.insert(key);
    let signer = Arc::new(CompositeSigner::new(LocalSigner::new(manager)));
    let db = Arc::new(SlashingDb::open_in_memory().expect("open in-memory DB"));
    (SignerService::for_test(signer, db).with_enablement(enablement), pubkey)
}

fn fork_schedule() -> ForkSchedule {
    ForkSchedule {
        genesis_fork_version: [0, 0, 0, 1],
        altair_fork_epoch: u64::MAX,
        altair_fork_version: [0, 0, 0, 2],
        bellatrix_fork_epoch: u64::MAX,
        bellatrix_fork_version: [0, 0, 0, 3],
        capella_fork_epoch: u64::MAX,
        capella_fork_version: [0, 0, 0, 4],
        deneb_fork_epoch: u64::MAX,
        deneb_fork_version: [0, 0, 0, 5],
        electra_fork_epoch: u64::MAX,
        electra_fork_version: [0, 0, 0, 6],
        fulu_fork_epoch: u64::MAX,
        fulu_fork_version: [0, 0, 0, 7],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [0, 0, 0, 8],
    }
}

fn attestation(beacon_block_root: Root) -> AttestationData {
    AttestationData {
        slot: 64,
        index: 0,
        beacon_block_root,
        source: Checkpoint { epoch: 1, root: [0x11; 32] },
        target: Checkpoint { epoch: 2, root: [0x22; 32] },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_attestation_adds_no_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());

    let before = refusals();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    assert_eq!(added_since(&before), vec![]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_slashing_protection_refuses_adds_one_slashing_protection_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    let before = refusals();
    service
        .sign_attestation(&attestation([0xcc; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must refuse the double vote");

    assert_eq!(added_since(&before), one("attestation", "slashing_protection"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_the_doppelganger_gate_refuses_adds_one_doppelganger_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_denied());

    let before = refusals();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed doppelganger gate must refuse the attestation");

    assert_eq!(added_since(&before), one("attestation", "doppelganger"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_with_a_revoked_admission_adds_one_admission_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let moved = BeaconAdmission::new(0, Arc::new(AtomicU64::new(1)));

    let before = refusals();
    with_beacon_admission(
        moved,
        service.sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR),
    )
    .await
    .expect_err("a moved generation must refuse the attestation");

    assert_eq!(added_since(&before), one("attestation", "admission_revoked"));
}

/// The store gate refuses inside the slashable core, after the entry check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_the_store_gate_refuses_in_the_core_adds_one_doppelganger_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let service = service.with_store_gate(Arc::new(|_, _| false));

    let before = refusals();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed store gate must refuse the attestation");

    assert_eq!(added_since(&before), one("attestation", "doppelganger"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_slashing_protection_refuses_counts_under_block() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_block(&[0xbb; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first block must be signed");

    let before = refusals();
    service
        .sign_block(&[0xcc; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must refuse the double proposal");

    assert_eq!(added_since(&before), one("block", "slashing_protection"));
}

/// The store gate refuses a non-slashable duty after the entry check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_randao_reveal_that_the_store_gate_refuses_counts_under_randao_reveal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let service = service.with_store_gate(Arc::new(|_, _| false));

    let before = refusals();
    service
        .sign_randao_reveal(2, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed store gate must refuse the randao reveal");

    assert_eq!(added_since(&before), one("randao_reveal", "doppelganger"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_randao_reveal_that_the_doppelganger_gate_refuses_counts_under_randao_reveal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_denied());

    let before = refusals();
    service
        .sign_randao_reveal(2, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed doppelganger gate must refuse the randao reveal");

    assert_eq!(added_since(&before), one("randao_reveal", "doppelganger"));
}

/// The per-slot envelope guard refuses a second envelope sign for one slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_envelope_for_one_slot_adds_one_envelope_slot_refusal() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_execution_payload_envelope_root(&[0x33; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first envelope of the slot must be signed");

    let before = refusals();
    service
        .sign_execution_payload_envelope_root(&[0x44; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("the envelope guard must refuse a second envelope for the slot");

    assert_eq!(added_since(&before), one("execution_payload_envelope", "envelope_slot_signed"));
}

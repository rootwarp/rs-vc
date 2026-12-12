//! `SignerService` counts each refused duty one time in
//! `rvc_signer_refusals_total{duty, reason}`.

mod common;

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey};
use doppelganger::SigningEnablement;
use eth_types::{AttestationData, Checkpoint, ForkSchedule, Root};
use rvc_signer::metrics::refusal_reason;
use rvc_signer::{
    with_beacon_admission, BeaconAdmission, SignerService, SigningDuty, ValidatorSigner,
};
use slashing::SlashingDb;

const GVR: Root = [0xaa; 32];

/// `(duty, reason, value)` of each refusal child of `service` that is not 0.
fn refusals(service: &SignerService) -> Vec<(&'static str, &'static str, u64)> {
    let family = &service.metrics().refusals;
    SigningDuty::ALL
        .iter()
        .flat_map(|duty| refusal_reason::ALL.iter().map(move |reason| (duty.as_str(), *reason)))
        .map(|(duty, reason)| (duty, reason, family.with_label_values(&[duty, reason]).get()))
        .filter(|(_, _, value)| *value != 0)
        .collect()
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
    let (service, pubkey) = service_with_one_key(common::always_allowed());

    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    assert_eq!(refusals(&service), []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_slashing_protection_refuses_adds_one_slashing_protection_refusal() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    service
        .sign_attestation(&attestation([0xcc; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must refuse the double vote");

    assert_eq!(refusals(&service), [("attestation", "slashing_protection", 1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_the_doppelganger_gate_refuses_adds_one_doppelganger_refusal() {
    let (service, pubkey) = service_with_one_key(common::always_denied());

    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed doppelganger gate must refuse the attestation");

    assert_eq!(refusals(&service), [("attestation", "doppelganger", 1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_with_a_revoked_admission_adds_one_admission_refusal() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let moved = BeaconAdmission::new(0, Arc::new(AtomicU64::new(1)));

    with_beacon_admission(
        moved,
        service.sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR),
    )
    .await
    .expect_err("a moved generation must refuse the attestation");

    assert_eq!(refusals(&service), [("attestation", "admission_revoked", 1)]);
}

/// The store gate refuses inside the slashable core, after the entry check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attestation_that_the_store_gate_refuses_in_the_core_adds_one_doppelganger_refusal() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let service = service.with_store_gate(Arc::new(|_, _| false));

    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed store gate must refuse the attestation");

    assert_eq!(refusals(&service), [("attestation", "doppelganger", 1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_slashing_protection_refuses_counts_under_block() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_block(&[0xbb; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first block must be signed");

    service
        .sign_block(&[0xcc; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must refuse the double proposal");

    assert_eq!(refusals(&service), [("block", "slashing_protection", 1)]);
}

/// The store gate refuses a non-slashable duty after the entry check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_randao_reveal_that_the_store_gate_refuses_counts_under_randao_reveal() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    let service = service.with_store_gate(Arc::new(|_, _| false));

    service
        .sign_randao_reveal(2, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed store gate must refuse the randao reveal");

    assert_eq!(refusals(&service), [("randao_reveal", "doppelganger", 1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_randao_reveal_that_the_doppelganger_gate_refuses_counts_under_randao_reveal() {
    let (service, pubkey) = service_with_one_key(common::always_denied());

    service
        .sign_randao_reveal(2, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("a closed doppelganger gate must refuse the randao reveal");

    assert_eq!(refusals(&service), [("randao_reveal", "doppelganger", 1)]);
}

/// The per-slot envelope guard refuses a second envelope sign for one slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_envelope_for_one_slot_adds_one_envelope_slot_refusal() {
    let (service, pubkey) = service_with_one_key(common::always_allowed());
    service
        .sign_execution_payload_envelope_root(&[0x33; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first envelope of the slot must be signed");

    service
        .sign_execution_payload_envelope_root(&[0x44; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("the envelope guard must refuse a second envelope for the slot");

    assert_eq!(refusals(&service), [("execution_payload_envelope", "envelope_slot_signed", 1)]);
}

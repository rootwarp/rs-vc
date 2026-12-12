//! The signer counts attestation signs in `rvc_signer_attestation_signs_total`.
//! It does not write `rvc_attestations_total`.

mod common;

use std::sync::Arc;

use common_metrics::Registry;
use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey};
use eth_types::{AttestationData, Checkpoint, ForkSchedule, Root};
use rvc_signer::metrics::attestation_sign_status;
use rvc_signer::{SignerMetrics, SignerService, ValidatorSigner};
use slashing::SlashingDb;

const GVR: Root = [0xaa; 32];

/// `[success, blocked]` of `rvc_signer_attestation_signs_total`.
fn signs(service: &SignerService) -> [u64; 2] {
    [attestation_sign_status::SUCCESS, attestation_sign_status::BLOCKED]
        .map(|status| service.metrics().attestation_signs.with_label_values(&[status]).get())
}

fn signer_with_one_key() -> (SignerService, PublicKey, Registry) {
    let key = SecretKey::generate();
    let pubkey = key.public_key();
    let mut manager = KeyManager::new();
    manager.insert(key);
    let signer = Arc::new(CompositeSigner::new(LocalSigner::new(manager)));
    let db = Arc::new(SlashingDb::open_in_memory().expect("open in-memory DB"));
    let registry = Registry::new();
    let metrics = SignerMetrics::register(&registry).expect("register");
    let service = SignerService::new(signer, db, metrics).with_enablement(common::always_allowed());
    (service, pubkey, registry)
}

/// The beacon node outcomes are not a signer family.
fn assert_no_attestation_outcome(registry: &Registry) {
    let families = registry.gather();
    assert!(families.iter().all(|family| family.name() != "rvc_attestations_total"));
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
async fn a_signed_attestation_adds_one_success_and_no_attestation_outcome() {
    let (service, pubkey, registry) = signer_with_one_key();

    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    assert_eq!(signs(&service), [1, 0]);
    assert_no_attestation_outcome(&registry);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_attestation_adds_one_blocked_and_no_attestation_outcome() {
    let (service, pubkey, registry) = signer_with_one_key();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    service
        .sign_attestation(&attestation([0xcc; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must block the double vote");

    assert_eq!(signs(&service), [1, 1]);
    assert_no_attestation_outcome(&registry);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_or_blocked_block_adds_no_attestation_sign() {
    let (service, pubkey, registry) = signer_with_one_key();

    service
        .sign_block(&[0xbb; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first block must be signed");
    service
        .sign_block(&[0xcc; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must block the double proposal");

    assert_eq!(signs(&service), [0, 0]);
    assert_no_attestation_outcome(&registry);
}

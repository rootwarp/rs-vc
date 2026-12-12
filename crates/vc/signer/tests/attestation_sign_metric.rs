//! The signer counts attestation signs in `rvc_signer_attestation_signs_total`.
//! It does not write `rvc_attestations_total`.

mod common;

use std::sync::Arc;

use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey};
use eth_types::{AttestationData, Checkpoint, ForkSchedule, Root};
use metrics::REGISTRY;
use rvc_signer::{SignerService, ValidatorSigner};
use slashing::SlashingDb;
use tokio::sync::Mutex;

const GVR: Root = [0xaa; 32];

/// The tests of this file read the same global counters, so they run one at a time.
static COUNTERS: Mutex<()> = Mutex::const_new(());

#[derive(Debug, PartialEq)]
struct Counts {
    /// `rvc_attestations_total`, all statuses.
    attestations: f64,
    /// `rvc_signer_attestation_signs_total{status="success"}`.
    signed: f64,
    /// `rvc_signer_attestation_signs_total{status="blocked"}`.
    blocked: f64,
}

impl Counts {
    fn read() -> Self {
        Self {
            attestations: sum("rvc_attestations_total", None),
            signed: sum("rvc_signer_attestation_signs_total", Some("success")),
            blocked: sum("rvc_signer_attestation_signs_total", Some("blocked")),
        }
    }

    fn since(&self, before: &Self) -> Self {
        Self {
            attestations: self.attestations - before.attestations,
            signed: self.signed - before.signed,
            blocked: self.blocked - before.blocked,
        }
    }
}

/// Sum of the children of `family`. `status` selects one child.
fn sum(family: &str, status: Option<&str>) -> f64 {
    REGISTRY
        .gather()
        .iter()
        .filter(|f| f.name() == family)
        .flat_map(|f| f.get_metric())
        .filter(|m| status.is_none_or(|s| m.get_label().iter().any(|l| l.value() == s)))
        .map(|m| m.get_counter().get_value())
        .sum()
}

fn signer_with_one_key() -> (SignerService, PublicKey) {
    let key = SecretKey::generate();
    let pubkey = key.public_key();
    let mut manager = KeyManager::new();
    manager.insert(key);
    let signer = Arc::new(CompositeSigner::new(LocalSigner::new(manager)));
    let db = Arc::new(SlashingDb::open_in_memory().expect("open in-memory DB"));
    (SignerService::for_test(signer, db).with_enablement(common::always_allowed()), pubkey)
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
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = signer_with_one_key();

    let before = Counts::read();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    let added = Counts::read().since(&before);
    assert_eq!(added, Counts { attestations: 0.0, signed: 1.0, blocked: 0.0 });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_attestation_adds_one_blocked_and_no_attestation_outcome() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = signer_with_one_key();
    service
        .sign_attestation(&attestation([0xbb; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first attestation must be signed");

    let before = Counts::read();
    service
        .sign_attestation(&attestation([0xcc; 32]), &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must block the double vote");

    let added = Counts::read().since(&before);
    assert_eq!(added, Counts { attestations: 0.0, signed: 0.0, blocked: 1.0 });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_or_blocked_block_adds_no_attestation_sign() {
    let _guard = COUNTERS.lock().await;
    let (service, pubkey) = signer_with_one_key();

    let before = Counts::read();
    service
        .sign_block(&[0xbb; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect("the first block must be signed");
    service
        .sign_block(&[0xcc; 32], 64, &pubkey, &fork_schedule(), &GVR)
        .await
        .expect_err("slashing protection must block the double proposal");

    let added = Counts::read().since(&before);
    assert_eq!(added, Counts { attestations: 0.0, signed: 0.0, blocked: 0.0 });
}

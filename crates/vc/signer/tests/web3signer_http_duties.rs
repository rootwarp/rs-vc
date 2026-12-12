//! A Web3Signer (HTTP remote) key signs each duty through the typed path.
//!
//! Each test registers a `RemoteSigner` key against a mock Web3Signer and does
//! not swap in a local BLS backend. The mock signs the `signingRoot` of the
//! request body. Each test checks the body against the Web3Signer API shape
//! and checks the signing root against a known-answer vector.
//!
//! KAT sources:
//! - `KAT_DUTY_*`, `KAT_GLOAS_*`: pyspec artifacts in `rvc_spec_vectors`
//!   (`scripts/gen_signing_roots.py`, consensus-specs v1.7.0-beta.2).
//! - `KAT_*` in `crypto::test_utils`: `crates/vc/crypto/tests/signing_root_kat.rs`
//!   and `eth-ssz-specs` (the Electra aggregate and its fixture).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crypto::test_utils::{
    kat_electra_aggregate_and_proof, sentinel_gloas_schedule,
    KAT_ATTESTATION_SIGNING_ROOT_ELECTRA_BOUNDARY, KAT_BUILDER_REGISTRATION_SIGNING_ROOT,
    KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT, KAT_SELECTION_PROOF_SIGNING_ROOT_PHASE0,
    KAT_VOLUNTARY_EXIT_SIGNING_ROOT_EIP7044_DENEB,
};
use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey, Signature};
use eth_types::{
    external_vector_deneb_block, AggregateAndProof, Attestation, AttestationData,
    BuilderRequestAuth, Checkpoint, ContributionAndProof, ForkSchedule, PayloadAttestationData,
    ProposerPreferences, Root, SyncCommitteeContribution, ValidatorRegistrationV1, VoluntaryExit,
    SLOTS_PER_EPOCH,
};
use remote_signer_client::{RemoteSigner, RemoteSignerConfig};
use rvc_signer::{
    always_enabled, BackendKind, BeaconBlockHeaderFields, SignerError, SignerService,
    SigningEnablement, ValidatorSigner,
};
use rvc_spec_vectors::builder_request_auth_kat::{
    KAT_BUILDER_REQUEST_AUTH_DATA_HEX, KAT_BUILDER_REQUEST_AUTH_SLOT,
    KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT,
};
use rvc_spec_vectors::gloas_signing_kat::KAT_GLOAS_ATTESTATION_DATA_SIGNING_ROOT;
use rvc_spec_vectors::spec_kat::{
    KAT_DUTY_AGGREGATE_AND_PROOF_SIGNING_ROOT, KAT_DUTY_BLOCK_SIGNING_ROOT,
    KAT_DUTY_CONTRIBUTION_AND_PROOF_SIGNING_ROOT, KAT_DUTY_RANDAO_REVEAL_SIGNING_ROOT,
    KAT_DUTY_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT, KAT_DUTY_SYNC_SELECTION_SIGNING_ROOT,
    KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT, KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT,
};
use serde_json::{json, Value};
use slashing::SlashingDb;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// `genesis_validators_root` of the `KAT_DUTY_*` artifact (fork `0x04000000`).
const DUTY_GVR: Root = [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];
/// `genesis_validators_root` of `crates/vc/crypto/tests/signing_root_kat.rs`.
const KAT_FILE_GVR: Root = [0xaa; 32];

/// Each fork up to `last` at epoch 0, with the version `[n, 0, 0, 0]`.
fn schedule_from_genesis(deneb: bool, gloas_version: Option<[u8; 4]>) -> ForkSchedule {
    let at = |active: bool| if active { 0 } else { u64::MAX };
    let gloas = gloas_version.is_some();
    ForkSchedule {
        genesis_fork_version: [0, 0, 0, 0],
        altair_fork_epoch: 0,
        altair_fork_version: [1, 0, 0, 0],
        bellatrix_fork_epoch: 0,
        bellatrix_fork_version: [2, 0, 0, 0],
        capella_fork_epoch: 0,
        capella_fork_version: [3, 0, 0, 0],
        deneb_fork_epoch: at(deneb || gloas),
        deneb_fork_version: [4, 0, 0, 0],
        electra_fork_epoch: at(gloas),
        electra_fork_version: [5, 0, 0, 0],
        fulu_fork_epoch: at(gloas),
        fulu_fork_version: [6, 0, 0, 0],
        gloas_fork_epoch: at(gloas),
        gloas_fork_version: gloas_version.unwrap_or([7, 0, 0, 0]),
    }
}

/// Deneb from genesis: the fork of the `KAT_DUTY_*` artifact.
fn deneb_schedule() -> ForkSchedule {
    schedule_from_genesis(true, None)
}

/// Gloas from genesis with the version `0x07000001` of the Gloas artifacts.
fn gloas_schedule() -> ForkSchedule {
    schedule_from_genesis(true, Some([7, 0, 0, 1]))
}

fn root(hex_root: &str) -> Root {
    hex::decode(hex_root.trim_start_matches("0x"))
        .expect("hex root")
        .try_into()
        .expect("32-byte root")
}

/// Signs the `signingRoot` of each request with the key of the mock.
///
/// With `held`, it reports each request after the mock has recorded it and
/// does not answer it within the test.
struct SignWithKey {
    key: SecretKey,
    held: Option<mpsc::UnboundedSender<()>>,
}

impl Respond for SignWithKey {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).expect("JSON body");
        let signing_root = root(body["signingRoot"].as_str().expect("signingRoot"));
        let signature = hex::encode(self.key.sign(&signing_root).to_bytes());
        let response = ResponseTemplate::new(200)
            .set_body_json(json!({ "signature": format!("0x{signature}") }));
        match &self.held {
            Some(recorded) => {
                recorded.send(()).expect("the test waits for the request");
                response.set_delay(Duration::from_secs(3600))
            }
            None => response,
        }
    }
}

/// A `SignerService` whose one key is a Web3Signer key on a mock server.
struct Web3SignerKey {
    server: MockServer,
    service: SignerService,
    pubkey: PublicKey,
    db: Arc<SlashingDb>,
}

impl Web3SignerKey {
    async fn start() -> Self {
        Self::start_with(None, |service| service.with_enablement(always_enabled())).await
    }

    /// `held`: see [`SignWithKey`]. `configure` sets the enablement and any
    /// other option of the service.
    async fn start_with(
        held: Option<mpsc::UnboundedSender<()>>,
        configure: impl FnOnce(SignerService) -> SignerService,
    ) -> Self {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pk = pubkey.to_bytes();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/eth2/sign/0x{}", hex::encode(pk))))
            .respond_with(SignWithKey { key: secret_key, held })
            .mount(&server)
            .await;
        let remote = RemoteSigner::new_for_tests(RemoteSignerConfig::new(server.uri()), vec![pk]);
        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
        composite.add_remote_key(pk, Arc::new(remote));
        let db = Arc::new(SlashingDb::open_in_memory().expect("in-memory slashing db"));
        let service = configure(SignerService::for_test(composite, Arc::clone(&db)));
        Self { server, service, pubkey, db }
    }

    fn pubkey_hex(&self) -> String {
        hex::encode(self.pubkey.to_bytes())
    }

    fn block_rows(&self) -> usize {
        self.db.get_blocks(&self.pubkey_hex()).expect("read blocks").len()
    }

    fn attestation_rows(&self) -> usize {
        self.db.get_attestations(&self.pubkey_hex()).expect("read attestations").len()
    }

    async fn bodies(&self) -> Vec<Value> {
        let requests = self.server.received_requests().await.expect("request recording");
        requests.iter().map(|r| serde_json::from_slice(&r.body).expect("JSON body")).collect()
    }

    /// The one request body. It has the type, the KAT signing root, and the
    /// fork of `fork` (`None`: no `fork_info`). `signature` verifies over the KAT.
    async fn assert_one_request(
        &self,
        signature: &Signature,
        type_name: &str,
        kat: Root,
        fork: Option<([u8; 4], Root)>,
    ) -> Value {
        let bodies = self.bodies().await;
        assert_eq!(bodies.len(), 1, "one request to Web3Signer: {bodies:?}");
        let body = bodies.into_iter().next().expect("one body");
        assert_eq!(body["type"], type_name, "{body}");
        assert_eq!(body["signingRoot"], format!("0x{}", hex::encode(kat)), "{body}");
        match fork {
            Some((version, gvr)) => {
                let fork_info = &body["fork_info"];
                assert_eq!(
                    fork_info["fork"]["current_version"],
                    format!("0x{}", hex::encode(version))
                );
                assert_eq!(fork_info["genesis_validators_root"], format!("0x{}", hex::encode(gvr)));
            }
            None => assert!(body.get("fork_info").is_none(), "no fork_info: {body}"),
        }
        signature.verify(&self.pubkey, &kat).expect("the signature is over the KAT root");
        body
    }
}

#[tokio::test]
async fn web3signer_key_signs_attestation() {
    let key = Web3SignerKey::start().await;
    let data = AttestationData {
        slot: 50 * SLOTS_PER_EPOCH,
        index: 0,
        beacon_block_root: [0x11; 32],
        source: Checkpoint { epoch: 49, root: [0x22; 32] },
        target: Checkpoint { epoch: 50, root: [0x33; 32] },
    };
    let schedule = sentinel_gloas_schedule();
    let sig = key.service.sign_attestation(&data, &key.pubkey, &schedule, &KAT_FILE_GVR).await;
    let body = key
        .assert_one_request(
            &sig.expect("attestation signs"),
            "ATTESTATION",
            KAT_ATTESTATION_SIGNING_ROOT_ELECTRA_BOUNDARY,
            Some(([5, 0, 0, 0], KAT_FILE_GVR)),
        )
        .await;
    assert_eq!(body["attestation"], serde_json::to_value(&data).expect("JSON"));
}

#[tokio::test]
async fn web3signer_key_signs_gloas_attestation() {
    let key = Web3SignerKey::start().await;
    let data = AttestationData {
        slot: 1,
        index: 1,
        beacon_block_root: [0x11; 32],
        source: Checkpoint { epoch: 0, root: [0; 32] },
        target: Checkpoint { epoch: 0, root: [0; 32] },
    };
    let sig = key.service.sign_attestation(&data, &key.pubkey, &gloas_schedule(), &[0; 32]).await;
    key.assert_one_request(
        &sig.expect("Gloas attestation signs"),
        "ATTESTATION",
        root(KAT_GLOAS_ATTESTATION_DATA_SIGNING_ROOT),
        Some(([7, 0, 0, 1], [0; 32])),
    )
    .await;
}

/// A full body, a blinded body, and header leaves only: each is one
/// `BLOCK_V2` request with the same header and the same KAT root.
#[tokio::test]
async fn web3signer_key_signs_block_header_as_block_v2() {
    let block = external_vector_deneb_block();
    let blinded = eth_types::external_vector_deneb_blinded_block();
    for (body_ssz, is_blinded) in
        [(block.body.clone(), false), (blinded.body.clone(), true), (Vec::new(), false)]
    {
        let key = Web3SignerKey::start().await;
        let header = BeaconBlockHeaderFields {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: root(eth_types::EXTERNAL_DENEB_BODY_ROOT_HEX),
            body_ssz,
            is_blinded,
        };
        let schedule = deneb_schedule();
        let sig = key.service.sign_block_header(&header, &key.pubkey, &schedule, &DUTY_GVR).await;
        let body = key
            .assert_one_request(
                &sig.expect("block header signs"),
                "BLOCK_V2",
                root(KAT_DUTY_BLOCK_SIGNING_ROOT),
                Some(([4, 0, 0, 0], DUTY_GVR)),
            )
            .await;
        assert_eq!(
            body["beacon_block"],
            json!({
                "version": "DENEB",
                "block_header": {
                    "slot": block.slot.to_string(),
                    "proposer_index": block.proposer_index.to_string(),
                    "parent_root": format!("0x{}", hex::encode(block.parent_root)),
                    "state_root": format!("0x{}", hex::encode(block.state_root)),
                    "body_root": format!("0x{}", eth_types::EXTERNAL_DENEB_BODY_ROOT_HEX),
                }
            }),
            "blinded={is_blinded}"
        );
    }
}

#[tokio::test]
async fn web3signer_key_signs_randao_reveal() {
    let key = Web3SignerKey::start().await;
    let sig = key.service.sign_randao_reveal(42, &key.pubkey, &deneb_schedule(), &DUTY_GVR).await;
    let body = key
        .assert_one_request(
            &sig.expect("RANDAO signs"),
            "RANDAO_REVEAL",
            root(KAT_DUTY_RANDAO_REVEAL_SIGNING_ROOT),
            Some(([4, 0, 0, 0], DUTY_GVR)),
        )
        .await;
    assert_eq!(body["randao_reveal"], json!({ "epoch": "42" }));
}

#[tokio::test]
async fn web3signer_key_signs_selection_proof_as_aggregation_slot() {
    let key = Web3SignerKey::start().await;
    let schedule = sentinel_gloas_schedule();
    let sig = key.service.sign_selection_proof(100, &key.pubkey, &schedule, &KAT_FILE_GVR).await;
    let body = key
        .assert_one_request(
            &sig.expect("selection proof signs"),
            "AGGREGATION_SLOT",
            KAT_SELECTION_PROOF_SIGNING_ROOT_PHASE0,
            Some(([0, 0, 0, 0], KAT_FILE_GVR)),
        )
        .await;
    assert_eq!(body["aggregation_slot"], json!({ "slot": "100" }));
}

#[tokio::test]
async fn web3signer_key_signs_aggregate_and_proof() {
    let key = Web3SignerKey::start().await;
    let agg = AggregateAndProof {
        aggregator_index: 1,
        aggregate: Attestation {
            aggregation_bits: vec![0x01],
            data: AttestationData {
                slot: 5,
                index: 0,
                beacon_block_root: [0; 32],
                source: Checkpoint { epoch: 1, root: [0; 32] },
                target: Checkpoint { epoch: 2, root: [0; 32] },
            },
            signature: vec![0xab; 96],
        },
        selection_proof: vec![0xcd; 96],
    };
    let sig =
        key.service.sign_aggregate_and_proof(&agg, &key.pubkey, &deneb_schedule(), &DUTY_GVR).await;
    let body = key
        .assert_one_request(
            &sig.expect("aggregate signs"),
            "AGGREGATE_AND_PROOF",
            root(KAT_DUTY_AGGREGATE_AND_PROOF_SIGNING_ROOT),
            Some(([4, 0, 0, 0], DUTY_GVR)),
        )
        .await;
    assert_eq!(body["aggregate_and_proof"], serde_json::to_value(&agg).expect("JSON"));
}

#[tokio::test]
async fn web3signer_key_signs_electra_aggregate_as_aggregate_and_proof_v2() {
    let key = Web3SignerKey::start().await;
    let agg = kat_electra_aggregate_and_proof();
    let schedule = sentinel_gloas_schedule();
    let sig = key
        .service
        .sign_electra_aggregate_and_proof(&agg, &key.pubkey, &schedule, &KAT_FILE_GVR)
        .await;
    let body = key
        .assert_one_request(
            &sig.expect("Electra aggregate signs"),
            "AGGREGATE_AND_PROOF_V2",
            KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT,
            Some(([5, 0, 0, 0], KAT_FILE_GVR)),
        )
        .await;
    let data = serde_json::to_value(&agg).expect("JSON");
    assert_eq!(body["aggregate_and_proof"], json!({ "version": "ELECTRA", "data": data }));
}

#[tokio::test]
async fn web3signer_key_signs_sync_committee_message() {
    let key = Web3SignerKey::start().await;
    let sig = key
        .service
        .sign_sync_committee_message(&[0x22; 32], 5, &key.pubkey, &deneb_schedule(), &DUTY_GVR)
        .await;
    let body = key
        .assert_one_request(
            &sig.expect("sync committee message signs"),
            "SYNC_COMMITTEE_MESSAGE",
            root(KAT_DUTY_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT),
            Some(([4, 0, 0, 0], DUTY_GVR)),
        )
        .await;
    assert_eq!(
        body["sync_committee_message"],
        json!({ "beacon_block_root": format!("0x{}", hex::encode([0x22; 32])), "slot": "5" }),
        "the Remote Signing API schema: no validator_index, no signature"
    );
}

#[tokio::test]
async fn web3signer_key_signs_sync_committee_selection_proof() {
    let key = Web3SignerKey::start().await;
    let sig = key
        .service
        .sign_sync_committee_selection_proof(5, 1, &key.pubkey, &deneb_schedule(), &DUTY_GVR)
        .await;
    let body = key
        .assert_one_request(
            &sig.expect("sync selection proof signs"),
            "SYNC_COMMITTEE_SELECTION_PROOF",
            root(KAT_DUTY_SYNC_SELECTION_SIGNING_ROOT),
            Some(([4, 0, 0, 0], DUTY_GVR)),
        )
        .await;
    assert_eq!(
        body["sync_aggregator_selection_data"],
        json!({ "slot": "5", "subcommittee_index": "1" })
    );
}

#[tokio::test]
async fn web3signer_key_signs_contribution_and_proof() {
    let key = Web3SignerKey::start().await;
    let cap = ContributionAndProof {
        aggregator_index: 1,
        contribution: SyncCommitteeContribution {
            slot: 5,
            beacon_block_root: [0x11; 32],
            subcommittee_index: 0,
            aggregation_bits: vec![0; 16],
            signature: vec![0xab; 96],
        },
        selection_proof: vec![0xcd; 96],
    };
    let sig = key
        .service
        .sign_contribution_and_proof(&cap, &key.pubkey, &deneb_schedule(), &DUTY_GVR)
        .await;
    let body = key
        .assert_one_request(
            &sig.expect("contribution signs"),
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
            root(KAT_DUTY_CONTRIBUTION_AND_PROOF_SIGNING_ROOT),
            Some(([4, 0, 0, 0], DUTY_GVR)),
        )
        .await;
    assert_eq!(body["contribution_and_proof"], serde_json::to_value(&cap).expect("JSON"));
}

#[tokio::test]
async fn web3signer_key_signs_voluntary_exit_at_the_capella_version() {
    let key = Web3SignerKey::start().await;
    let exit = VoluntaryExit { epoch: 45, validator_index: 42 };
    let schedule = sentinel_gloas_schedule();
    let sig = key.service.sign_voluntary_exit(&exit, &key.pubkey, &schedule, &KAT_FILE_GVR).await;
    let body = key
        .assert_one_request(
            &sig.expect("exit signs"),
            "VOLUNTARY_EXIT",
            KAT_VOLUNTARY_EXIT_SIGNING_ROOT_EIP7044_DENEB,
            Some(([3, 0, 0, 0], KAT_FILE_GVR)),
        )
        .await;
    assert_eq!(body["voluntary_exit"], json!({ "epoch": "45", "validator_index": "42" }));
}

#[tokio::test]
async fn web3signer_key_signs_builder_registration_without_fork_info() {
    let key = Web3SignerKey::start().await;
    let registration = ValidatorRegistrationV1 {
        fee_recipient: [0xab; 20],
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000,
        pubkey: [0xcd; 48],
    };
    let sig = key.service.sign_builder_registration(&registration, &key.pubkey, [1, 0, 0, 0]).await;
    let body = key
        .assert_one_request(
            &sig.expect("registration signs"),
            "VALIDATOR_REGISTRATION",
            KAT_BUILDER_REGISTRATION_SIGNING_ROOT,
            None,
        )
        .await;
    assert_eq!(body["validator_registration"], serde_json::to_value(&registration).expect("JSON"));
}

#[tokio::test]
async fn web3signer_key_signs_payload_attestation() {
    let key = Web3SignerKey::start().await;
    let data = PayloadAttestationData {
        beacon_block_root: [0x11; 32],
        slot: 1,
        payload_present: true,
        blob_data_available: false,
    };
    let sig =
        key.service.sign_payload_attestation(&data, &key.pubkey, &gloas_schedule(), &[0; 32]).await;
    let body = key
        .assert_one_request(
            &sig.expect("payload attestation signs"),
            "PAYLOAD_ATTESTATION",
            root(KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT),
            Some(([7, 0, 0, 1], [0; 32])),
        )
        .await;
    let data = serde_json::to_value(&data).expect("JSON");
    assert_eq!(body["payload_attestation"], json!({ "version": "GLOAS", "data": data }));
}

#[tokio::test]
async fn web3signer_key_signs_proposer_preferences() {
    let key = Web3SignerKey::start().await;
    let prefs = ProposerPreferences {
        dependent_root: [0x33; 32],
        proposal_slot: 32,
        validator_index: 3,
        fee_recipient: [0x44; 20],
        target_gas_limit: 36_000_000,
    };
    let sig = key
        .service
        .sign_proposer_preferences(&prefs, &key.pubkey, &gloas_schedule(), &[0; 32])
        .await;
    let body = key
        .assert_one_request(
            &sig.expect("proposer preferences sign"),
            "PROPOSER_PREFERENCES",
            root(KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT),
            Some(([7, 0, 0, 1], [0; 32])),
        )
        .await;
    let data = serde_json::to_value(&prefs).expect("JSON");
    assert_eq!(body["proposer_preferences"], json!({ "version": "GLOAS", "data": data }));
}

#[tokio::test]
async fn web3signer_key_signs_builder_request_auth_without_fork_info() {
    let key = Web3SignerKey::start().await;
    let data = hex::decode(KAT_BUILDER_REQUEST_AUTH_DATA_HEX).expect("hex");
    let auth = BuilderRequestAuth::new(data, KAT_BUILDER_REQUEST_AUTH_SLOT).expect("auth");
    let sig = key.service.sign_builder_request_auth(&auth, &key.pubkey, [0, 0, 0, 0]).await;
    let body = key
        .assert_one_request(
            &sig.expect("builder request auth signs"),
            "BUILDER_REQUEST_AUTH",
            root(KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT),
            None,
        )
        .await;
    let data = serde_json::to_value(&auth).expect("JSON");
    assert_eq!(body["builder_request_auth"], json!({ "version": "GLOAS", "data": data }));
}

/// The Web3Signer wire has no Gloas type for these duties (D19), so the
/// typed remote refuses each one with a typed error and sends no request.
#[tokio::test]
async fn web3signer_key_refuses_gloas_duties_without_a_wire_type() {
    let key = Web3SignerKey::start().await;
    let schedule = gloas_schedule();
    let (gvr, pk) = ([0; 32], &key.pubkey);
    let envelope =
        key.service.sign_execution_payload_envelope_root(&[0x11; 32], 8, pk, &schedule, &gvr).await;
    assert!(
        matches!(
            envelope,
            Err(SignerError::UnsupportedDuty { duty: "execution_payload_envelope" })
        ),
        "{envelope:?}"
    );
    let aggregate =
        key.service.sign_aggregate_and_proof_root(&[0x11; 32], 8, pk, &schedule, &gvr).await;
    assert!(
        matches!(aggregate, Err(SignerError::UnsupportedDuty { duty: "aggregate_and_proof_root" })),
        "{aggregate:?}"
    );
    let header = BeaconBlockHeaderFields {
        slot: 8,
        proposer_index: 1,
        parent_root: [0x22; 32],
        state_root: [0x33; 32],
        body_root: [0x44; 32],
        body_ssz: Vec::new(),
        is_blinded: false,
    };
    let block = key.service.sign_block_header(&header, pk, &schedule, &gvr).await;
    assert!(
        matches!(&block, Err(SignerError::SigningFailed(m)) if m.contains("GLOAS is deferred")),
        "{block:?}"
    );
    assert!(key.bodies().await.is_empty(), "no request for a duty the wire cannot carry");
}

/// A sign backend override cannot sign for a key with a typed remote: the
/// request still goes to Web3Signer.
#[tokio::test]
async fn web3signer_key_ignores_a_local_sign_backend_override() {
    let mut key = Web3SignerKey::start().await;
    let mut local_keys = KeyManager::new();
    local_keys.insert(SecretKey::generate());
    key.service = std::mem::replace(
        &mut key.service,
        SignerService::for_test(
            Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new()))),
            Arc::new(SlashingDb::open_in_memory().expect("db")),
        ),
    )
    .with_sign_backend(Arc::new(LocalSigner::new(local_keys)));
    let sig = key.service.sign_randao_reveal(42, &key.pubkey, &deneb_schedule(), &DUTY_GVR).await;
    key.assert_one_request(
        &sig.expect("RANDAO signs through Web3Signer"),
        "RANDAO_REVEAL",
        root(KAT_DUTY_RANDAO_REVEAL_SIGNING_ROOT),
        Some(([4, 0, 0, 0], DUTY_GVR)),
    )
    .await;
}

// ── Slashing protection and admission for a Web3Signer key ──────────────────

/// The external Deneb block header; `state_root` picks the block.
fn deneb_header(state_root: Root) -> BeaconBlockHeaderFields {
    let block = external_vector_deneb_block();
    BeaconBlockHeaderFields {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root,
        body_root: root(eth_types::EXTERNAL_DENEB_BODY_ROOT_HEX),
        body_ssz: Vec::new(),
        is_blinded: false,
    }
}

fn kat_attestation(beacon_block_root: Root) -> AttestationData {
    AttestationData {
        slot: 50 * SLOTS_PER_EPOCH,
        index: 0,
        beacon_block_root,
        source: Checkpoint { epoch: 49, root: [0x22; 32] },
        target: Checkpoint { epoch: 50, root: [0x33; 32] },
    }
}

/// Signing is enabled; `blocked` is the doppelganger answer after the reserve.
struct Enablement {
    enabled: bool,
    blocked: bool,
}

impl SigningEnablement for Enablement {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        self.enabled
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        self.blocked
    }
}

#[tokio::test]
async fn web3signer_key_double_vote_is_refused_before_a_second_request() {
    let key = Web3SignerKey::start().await;
    let schedule = sentinel_gloas_schedule();
    let first = kat_attestation([0x11; 32]);
    let sig = key.service.sign_attestation(&first, &key.pubkey, &schedule, &KAT_FILE_GVR).await;
    key.assert_one_request(
        &sig.expect("first vote signs"),
        "ATTESTATION",
        KAT_ATTESTATION_SIGNING_ROOT_ELECTRA_BOUNDARY,
        Some(([5, 0, 0, 0], KAT_FILE_GVR)),
    )
    .await;

    let second = kat_attestation([0x99; 32]);
    let err = key
        .service
        .sign_attestation(&second, &key.pubkey, &schedule, &KAT_FILE_GVR)
        .await
        .expect_err("a second vote for the target is slashable");
    assert!(matches!(err, SignerError::SlashingBlocked(_)), "{err:?}");
    assert_eq!(key.bodies().await.len(), 1, "the double vote never reaches Web3Signer");
    assert_eq!(key.attestation_rows(), 1);
}

#[tokio::test]
async fn web3signer_key_double_proposal_is_refused_before_a_second_request() {
    let key = Web3SignerKey::start().await;
    let block = external_vector_deneb_block();
    let schedule = deneb_schedule();
    let sig = key
        .service
        .sign_block_header(&deneb_header(block.state_root), &key.pubkey, &schedule, &DUTY_GVR)
        .await;
    key.assert_one_request(
        &sig.expect("first block signs"),
        "BLOCK_V2",
        root(KAT_DUTY_BLOCK_SIGNING_ROOT),
        Some(([4, 0, 0, 0], DUTY_GVR)),
    )
    .await;

    let err = key
        .service
        .sign_block_header(&deneb_header([0x99; 32]), &key.pubkey, &schedule, &DUTY_GVR)
        .await
        .expect_err("a second block at the slot is slashable");
    assert!(matches!(err, SignerError::SlashingBlocked(_)), "{err:?}");
    assert_eq!(key.bodies().await.len(), 1, "the double proposal never reaches Web3Signer");
    assert_eq!(key.block_rows(), 1);
}

#[tokio::test]
async fn web3signer_key_is_refused_by_the_enablement_gate_before_any_request() {
    let key = Web3SignerKey::start_with(None, |service| {
        service.with_enablement(Arc::new(Enablement { enabled: false, blocked: false }))
    })
    .await;
    let block = external_vector_deneb_block();
    let err = key
        .service
        .sign_block_header(
            &deneb_header(block.state_root),
            &key.pubkey,
            &deneb_schedule(),
            &DUTY_GVR,
        )
        .await
        .expect_err("signing is not enabled");
    assert!(matches!(err, SignerError::BlockedByDoppelganger), "{err:?}");
    assert!(key.bodies().await.is_empty(), "no request to Web3Signer");
    assert_eq!(key.block_rows(), 0, "a refusal before the reserve writes no row");
}

#[tokio::test]
async fn web3signer_key_detected_after_the_reserve_keeps_the_row_and_sends_nothing() {
    let key = Web3SignerKey::start_with(None, |service| {
        service.with_enablement(Arc::new(Enablement { enabled: true, blocked: true }))
    })
    .await;
    let block = external_vector_deneb_block();
    let err = key
        .service
        .sign_block_header(
            &deneb_header(block.state_root),
            &key.pubkey,
            &deneb_schedule(),
            &DUTY_GVR,
        )
        .await
        .expect_err("doppelganger detected");
    assert!(matches!(err, SignerError::BlockedByDoppelganger), "{err:?}");
    assert!(key.bodies().await.is_empty(), "no request to Web3Signer");
    assert_eq!(key.block_rows(), 1, "a refusal after the reserve keeps the row");
}

/// `sign_block` gives only a root. A Web3Signer key needs the header, so it
/// is refused locally: no request, and the reserved row is released.
#[tokio::test]
async fn web3signer_key_refuses_a_raw_block_root_without_a_request() {
    let key = Web3SignerKey::start().await;
    let err = key
        .service
        .sign_block(&[0x01; 32], 64, &key.pubkey, &deneb_schedule(), &DUTY_GVR)
        .await
        .expect_err("no raw-root sign for a Web3Signer key");
    assert!(matches!(&err, SignerError::SigningFailed(m) if m.contains("raw-root")), "{err:?}");
    assert!(key.bodies().await.is_empty(), "no request to Web3Signer");
    assert_eq!(key.block_rows(), 0, "a local refusal releases the reserved row");
}

/// A Web3Signer key is a remote backend: a timeout keeps the reserved row,
/// because the remote may still sign. A second block at the slot is then
/// refused.
///
/// The clock is paused. The sign runs in `spawn_blocking`, which stops the
/// clock from moving by itself, so the timeout fires only when the test
/// advances the clock, after the mock has recorded the request.
#[tokio::test(start_paused = true)]
async fn web3signer_key_timeout_keeps_the_reserved_block_row() {
    const SIGN_TIMEOUT: Duration = Duration::from_secs(1);
    let (held, mut recorded) = mpsc::unbounded_channel();
    let key = Web3SignerKey::start_with(Some(held), |service| {
        service.with_enablement(always_enabled()).with_sign_timeout(SIGN_TIMEOUT)
    })
    .await;
    assert_eq!(key.service.backend_kind(&key.pubkey), BackendKind::Remote);
    let block = external_vector_deneb_block();
    let schedule = deneb_schedule();
    let header = deneb_header(block.state_root);
    let sign = key.service.sign_block_header(&header, &key.pubkey, &schedule, &DUTY_GVR);
    tokio::pin!(sign);
    // A sign that ends before the mock records the request fails the error
    // check below.
    let result = tokio::select! {
        biased;
        result = &mut sign => result,
        _ = recorded.recv() => {
            tokio::time::advance(SIGN_TIMEOUT + Duration::from_millis(1)).await;
            sign.await
        }
    };
    let err = result.expect_err("the mock holds the answer past the sign timeout");
    assert!(matches!(&err, SignerError::SigningFailed(m) if m == "signer timed out"), "{err:?}");
    assert_eq!(key.bodies().await.len(), 1, "the request was sent");
    assert_eq!(key.block_rows(), 1, "a remote timeout retains the row");

    let err = key
        .service
        .sign_block_header(&deneb_header([0x99; 32]), &key.pubkey, &schedule, &DUTY_GVR)
        .await
        .expect_err("the retained row blocks a second block");
    assert!(matches!(err, SignerError::SlashingBlocked(_)), "{err:?}");
    assert_eq!(key.bodies().await.len(), 1);
}

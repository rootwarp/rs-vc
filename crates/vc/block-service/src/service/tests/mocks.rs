//! Shared mocks, fixtures, and capture helpers for block-service tests.

use super::*;
use async_trait::async_trait;
use beacon::WireBody;
use eth_types::{
    BeaconBlock, BlindedBeaconBlock, ForkName, SignedBeaconBlock, SignedBlindedBeaconBlock,
    SignedBlockContentsJson,
};
use signer::{BeaconBlockHeaderFields, SignerError};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use validator_store::ValidatorStore;

// --- Captured call structs ---

#[derive(Debug, Clone)]
pub(crate) struct CapturedProduceCall {
    pub(crate) slot: Slot,
    pub(crate) randao_reveal: String,
    pub(crate) graffiti: Option<String>,
    pub(crate) builder_boost_factor: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedProduceV4Call {
    pub(crate) slot: Slot,
    pub(crate) randao_reveal: String,
    pub(crate) graffiti: Option<String>,
    pub(crate) builder_config: BuilderConfig,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedPublishCall {
    pub(crate) consensus_version: String,
    pub(crate) slot: Slot,
    pub(crate) proposer_index: u64,
    pub(crate) signature_bytes: Vec<u8>,
    pub(crate) builder_url: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedEnvelopePublish {
    pub(crate) signed_envelope: WireBody,
    pub(crate) blobs: WireBody,
    pub(crate) kzg_proofs: WireBody,
    pub(crate) consensus_version: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedSignEnvelopeCall {
    pub(crate) object_root: Root,
    pub(crate) slot: Slot,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedSszPublish {
    pub(crate) bytes: Vec<u8>,
    pub(crate) consensus_version: String,
    pub(crate) is_blinded: bool,
    pub(crate) builder_url: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedContentsPublish {
    pub(crate) contents: SignedBlockContentsJson,
    pub(crate) consensus_version: String,
    pub(crate) builder_url: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedSignBlockCall {
    pub(crate) block_root: Root,
    pub(crate) slot: Slot,
    pub(crate) pubkey: PublicKey,
    pub(crate) fork_schedule: ForkSchedule,
    pub(crate) genesis_validators_root: Root,
}

#[derive(Debug, Clone)]
pub(crate) struct CapturedSignBlockHeaderCall {
    pub(crate) header: BeaconBlockHeaderFields,
    pub(crate) pubkey: PublicKey,
    pub(crate) fork_schedule: ForkSchedule,
    pub(crate) genesis_validators_root: Root,
}

// --- Mock Signer ---

pub(crate) struct MockSigner {
    pub(crate) fail_randao: bool,
    pub(crate) fail_block: bool,
    pub(crate) fail_envelope: bool,
    pub(crate) randao_calls: Mutex<Vec<u64>>,
    pub(crate) block_calls: Mutex<Vec<CapturedSignBlockCall>>,
    pub(crate) header_calls: Mutex<Vec<CapturedSignBlockHeaderCall>>,
    pub(crate) envelope_calls: Mutex<Vec<CapturedSignEnvelopeCall>>,
    pub(crate) call_trace: Arc<Mutex<Vec<&'static str>>>,
    /// Return `false` to refuse the signature before it is produced.
    pub(crate) before_header: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
}

impl MockSigner {
    pub(crate) fn new() -> Self {
        Self {
            fail_randao: false,
            fail_block: false,
            fail_envelope: false,
            randao_calls: Mutex::new(Vec::new()),
            block_calls: Mutex::new(Vec::new()),
            header_calls: Mutex::new(Vec::new()),
            envelope_calls: Mutex::new(Vec::new()),
            call_trace: Arc::new(Mutex::new(Vec::new())),
            before_header: Mutex::new(None),
        }
    }

    pub(crate) fn with_trace(mut self, trace: Arc<Mutex<Vec<&'static str>>>) -> Self {
        self.call_trace = trace;
        self
    }

    pub(crate) fn with_randao_error(mut self) -> Self {
        self.fail_randao = true;
        self
    }

    pub(crate) fn with_block_error(mut self) -> Self {
        self.fail_block = true;
        self
    }

    pub(crate) fn with_envelope_error(mut self) -> Self {
        self.fail_envelope = true;
        self
    }

    fn trace(&self, event: &'static str) {
        self.call_trace.lock().unwrap().push(event);
    }

    pub(crate) fn assert_last_sign_block_domain(
        &self,
        expected_fork: &ForkSchedule,
        expected_gvr: &Root,
    ) {
        let calls = self.block_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no sign_block calls captured");
        let last = calls.last().unwrap();
        assert_eq!(last.fork_schedule, *expected_fork, "sign_block fork_schedule mismatch");
        assert_eq!(
            last.genesis_validators_root, *expected_gvr,
            "sign_block genesis_validators_root mismatch"
        );
    }

    pub(crate) fn assert_last_sign_block_header(
        &self,
        expected_fork: &ForkSchedule,
        expected_gvr: &Root,
    ) {
        let calls = self.header_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no sign_block_header calls captured");
        let last = calls.last().unwrap();
        assert_eq!(last.fork_schedule, *expected_fork, "sign_block_header fork_schedule mismatch");
        assert_eq!(
            last.genesis_validators_root, *expected_gvr,
            "sign_block_header genesis_validators_root mismatch"
        );
    }
}

/// Valid-curve mock BLS signature (bytes not stable across calls).
///
/// Uses a fresh key each call — fine when tests only need a non-empty
/// valid `Signature`. Prefer [`mock_block_sig`] / [`mock_randao_sig`] when
/// assertions compare signature bytes across a test.
pub(crate) fn mock_sig(tag: &[u8]) -> crypto::Signature {
    crypto::SecretKey::generate().sign(tag)
}

/// Fixed signatures so SSZ assertions can compare bytes across a test.
pub(crate) fn mock_block_sig() -> crypto::Signature {
    // Use a real key once; bytes are whatever blst produces (not 0xbb fill).
    thread_local! {
        static SIG: crypto::Signature = crypto::SecretKey::generate().sign(b"mock-block");
    }
    SIG.with(|s| s.clone())
}

pub(crate) fn mock_randao_sig() -> crypto::Signature {
    thread_local! {
        static SIG: crypto::Signature = crypto::SecretKey::generate().sign(b"mock-randao");
    }
    SIG.with(|s| s.clone())
}

#[async_trait]
impl ValidatorSigner for MockSigner {
    async fn sign_attestation(
        &self,
        _data: &eth_types::AttestationData,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"attestation"))
    }

    async fn sign_block(
        &self,
        block_root: &Root,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        self.block_calls.lock().unwrap().push(CapturedSignBlockCall {
            block_root: *block_root,
            slot,
            pubkey: pubkey.clone(),
            fork_schedule: fork_schedule.clone(),
            genesis_validators_root: *genesis_validators_root,
        });
        if self.fail_block {
            Err(SignerError::KeyNotFound("test".to_string()))
        } else {
            Ok(mock_block_sig())
        }
    }

    async fn sign_block_header(
        &self,
        header: &BeaconBlockHeaderFields,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        if let Some(hook) = self.before_header.lock().unwrap().clone() {
            if !hook() {
                return Err(SignerError::KeyNotFound("admission revoked".to_string()));
            }
        }
        self.header_calls.lock().unwrap().push(CapturedSignBlockHeaderCall {
            header: header.clone(),
            pubkey: pubkey.clone(),
            fork_schedule: fork_schedule.clone(),
            genesis_validators_root: *genesis_validators_root,
        });
        self.trace("sign_block");
        let block_root = header.object_root();
        self.sign_block(&block_root, header.slot, pubkey, fork_schedule, genesis_validators_root)
            .await
    }

    async fn sign_randao_reveal(
        &self,
        epoch: u64,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        self.randao_calls.lock().unwrap().push(epoch);
        if self.fail_randao {
            Err(SignerError::KeyNotFound("test".to_string()))
        } else {
            Ok(mock_randao_sig())
        }
    }

    async fn sign_sync_committee_message(
        &self,
        _beacon_block_root: &Root,
        _slot: Slot,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"sync-msg"))
    }

    async fn sign_selection_proof(
        &self,
        _slot: Slot,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"selection"))
    }

    async fn sign_aggregate_and_proof(
        &self,
        _aggregate_and_proof: &eth_types::AggregateAndProof,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"aggregate"))
    }

    async fn sign_electra_aggregate_and_proof(
        &self,
        _aggregate_and_proof: &eth_types::ElectraAggregateAndProof,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"electra-aggregate"))
    }

    async fn sign_voluntary_exit(
        &self,
        _voluntary_exit: &eth_types::VoluntaryExit,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"voluntary-exit"))
    }

    async fn sign_builder_registration(
        &self,
        _registration: &eth_types::ValidatorRegistrationV1,
        _pubkey: &PublicKey,
        _fork_version: [u8; 4],
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"builder-reg"))
    }

    async fn sign_sync_committee_selection_proof(
        &self,
        _slot: Slot,
        _subcommittee_index: u64,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"sync-selection"))
    }

    async fn sign_contribution_and_proof(
        &self,
        _contribution_and_proof: &eth_types::ContributionAndProof,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"contribution"))
    }

    async fn sign_payload_attestation(
        &self,
        _data: &eth_types::PayloadAttestationData,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"payload-attestation"))
    }

    async fn sign_execution_payload_envelope_root(
        &self,
        object_root: &Root,
        slot: Slot,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        self.envelope_calls
            .lock()
            .unwrap()
            .push(CapturedSignEnvelopeCall { object_root: *object_root, slot });
        self.trace("sign_envelope");
        if self.fail_envelope {
            Err(SignerError::KeyNotFound("test".to_string()))
        } else {
            Ok(mock_envelope_sig())
        }
    }

    async fn sign_aggregate_and_proof_root(
        &self,
        _object_root: &Root,
        _slot: Slot,
        _pubkey: &PublicKey,
        _fork_schedule: &ForkSchedule,
        _genesis_validators_root: &Root,
    ) -> Result<crypto::Signature, SignerError> {
        Ok(mock_sig(b"aggregate-and-proof-root"))
    }
}

pub(crate) fn mock_envelope_sig() -> crypto::Signature {
    thread_local! {
        static SIG: crypto::Signature = crypto::SecretKey::generate().sign(b"mock-envelope");
    }
    SIG.with(|s| s.clone())
}

// --- Mock Beacon Client ---

/// Which `_by` produce method recorded a deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordedProduce {
    V3,
    V4,
}

pub(crate) struct MockBeaconClient {
    pub(crate) produce_response: Option<ProduceBlockResponse>,
    /// Extra produce answers, consumed in order before `produce_response`.
    pub(crate) produce_queue: Mutex<Vec<ProduceBlockResponse>>,
    /// When set, `produce_block_v3_ranked` returns this list and does not drain
    /// `produce_queue`. `None` keeps the one-candidate default.
    pub(crate) ranked_candidates: Mutex<Option<Vec<ProduceBlockResponse>>>,
    pub(crate) fail_produce: bool,
    pub(crate) fail_publish: bool,
    pub(crate) fail_publish_parse: bool,
    /// Error every publish returns. It wins over `fail_publish_parse` and
    /// `fail_publish`; `publish_hangs` wins over it.
    pub(crate) publish_error: Option<BlockServiceError>,
    /// Every publish waits forever.
    pub(crate) publish_hangs: bool,
    /// Error every produce returns in place of the `fail_produce` beacon error.
    pub(crate) produce_error: Option<BlockServiceError>,
    pub(crate) envelope_delay: Duration,
    pub(crate) publish_calls: Mutex<Vec<String>>,
    pub(crate) publish_blinded_calls: Mutex<Vec<String>>,
    pub(crate) publish_ssz_calls: Mutex<Vec<CapturedSszPublish>>,
    pub(crate) publish_contents_calls: Mutex<Vec<CapturedContentsPublish>>,
    pub(crate) produce_full_calls: Mutex<Vec<CapturedProduceCall>>,
    pub(crate) produce_v3_calls: Mutex<Vec<CapturedProduceCall>>,
    pub(crate) produce_v4_calls: Mutex<Vec<CapturedProduceV4Call>>,
    /// Every full-block JSON publish: a bare Gloas block, or Deneb+ contents.
    pub(crate) publish_full_calls: Mutex<Vec<CapturedPublishCall>>,
    pub(crate) publish_blinded_full_calls: Mutex<Vec<CapturedPublishCall>>,
    pub(crate) envelope_publish_calls: Mutex<Vec<CapturedEnvelopePublish>>,
    pub(crate) call_trace: Arc<Mutex<Vec<&'static str>>>,
    pub(crate) refuse_admission: bool,
    /// Runs inside `duty_fence`, after the fence is built.
    pub(crate) on_duty_fence: Option<Box<dyn Fn() + Send + Sync>>,
    pub(crate) revocation: Arc<AtomicU64>,
    pub(crate) also_revocation: Option<Arc<AtomicU64>>,
    pub(crate) third_revocation: Option<Arc<AtomicU64>>,
    /// Duty passed to the last `produce_block_v3_ranked` call.
    pub(crate) last_duty: Mutex<Option<crate::ProduceDuty>>,
    /// Deadline of each `produce_block_v3_ranked_by` / `produce_block_v4_by` call,
    /// in call order, tagged with which method recorded it. Stored on this
    /// client, not in a process-global.
    recorded_deadline: Mutex<Vec<(RecordedProduce, Option<tokio::time::Instant>)>>,
}

impl MockBeaconClient {
    fn new_with_response(produce_response: Option<ProduceBlockResponse>) -> Self {
        Self {
            produce_response,
            produce_queue: Mutex::new(Vec::new()),
            ranked_candidates: Mutex::new(None),
            fail_produce: false,
            fail_publish: false,
            fail_publish_parse: false,
            publish_error: None,
            publish_hangs: false,
            produce_error: None,
            envelope_delay: Duration::ZERO,
            publish_calls: Mutex::new(Vec::new()),
            publish_blinded_calls: Mutex::new(Vec::new()),
            publish_ssz_calls: Mutex::new(Vec::new()),
            publish_contents_calls: Mutex::new(Vec::new()),
            produce_full_calls: Mutex::new(Vec::new()),
            produce_v3_calls: Mutex::new(Vec::new()),
            produce_v4_calls: Mutex::new(Vec::new()),
            publish_full_calls: Mutex::new(Vec::new()),
            publish_blinded_full_calls: Mutex::new(Vec::new()),
            envelope_publish_calls: Mutex::new(Vec::new()),
            call_trace: Arc::new(Mutex::new(Vec::new())),
            refuse_admission: false,
            on_duty_fence: None,
            revocation: Arc::new(AtomicU64::new(0)),
            also_revocation: None,
            third_revocation: None,
            last_duty: Mutex::new(None),
            recorded_deadline: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn recorded_deadline(&self) -> Vec<(RecordedProduce, Option<tokio::time::Instant>)> {
        self.recorded_deadline.lock().unwrap().clone()
    }

    pub(crate) fn with_trace(mut self, trace: Arc<Mutex<Vec<&'static str>>>) -> Self {
        self.call_trace = trace;
        self
    }

    fn trace(&self, event: &'static str) {
        self.call_trace.lock().unwrap().push(event);
    }

    pub(crate) fn unblinded(block: BeaconBlock) -> Self {
        let data = json_block_contents(&block);
        Self::new_with_response(Some(ProduceBlockResponse {
            data,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("12345".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }))
    }

    pub(crate) fn blinded(block: BlindedBeaconBlock) -> Self {
        let data = serde_json::to_value(&block).unwrap();
        Self::new_with_response(Some(ProduceBlockResponse {
            data,
            is_blinded: true,
            consensus_version: "deneb".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }))
    }

    /// Create an SSZ mock response.
    ///
    /// - Blinded → raw `BeaconBlock` layout (slot at offset 0).
    /// - Unblinded (deneb) → `BlockContents` layout (3 × 4-byte offsets, then block).
    pub(crate) fn ssz(slot: Slot, proposer_index: u64, is_blinded: bool) -> Self {
        Self::ssz_with_version(slot, proposer_index, is_blinded, "deneb")
    }

    pub(crate) fn ssz_with_version(
        slot: Slot,
        proposer_index: u64,
        is_blinded: bool,
        consensus_version: &str,
    ) -> Self {
        let ssz_bytes = build_ssz_bytes(slot, proposer_index, is_blinded, consensus_version);
        Self::new_with_response(Some(ProduceBlockResponse {
            data: serde_json::Value::Null,
            is_blinded,
            consensus_version: consensus_version.to_string(),
            execution_payload_value: Some("99999".to_string()),
            is_ssz: true,
            ssz_bytes: Some(ssz_bytes),
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        }))
    }

    /// Two (or more) distinct produce answers for the same slot.
    ///
    /// A second `produce_block_*` call would return the next candidate — used to
    /// pin D29 single-flight (one signature / one publish even when two BNs
    /// could answer).
    pub(crate) fn unblinded_candidates(blocks: Vec<BeaconBlock>) -> Self {
        let responses: Vec<ProduceBlockResponse> = blocks
            .into_iter()
            .map(|block| ProduceBlockResponse {
                data: json_block_contents(&block),
                is_blinded: false,
                consensus_version: "deneb".to_string(),
                execution_payload_value: Some("12345".to_string()),
                is_ssz: false,
                ssz_bytes: None,
                payload_included: false,
                builder_url: None,
                consensus_block_value: None,
                candidate_memo: beacon::CandidateMemo::arc(),
            })
            .collect();
        let mut client = Self::new_with_response(None);
        client.produce_queue = Mutex::new(responses);
        client
    }

    /// Ranked produce answers returned together. Does not drain `produce_queue`.
    pub(crate) fn with_ranked_responses(self, responses: Vec<ProduceBlockResponse>) -> Self {
        *self.ranked_candidates.lock().unwrap() = Some(responses);
        self
    }

    /// Ranked produce answers returned together. Does not drain `produce_queue`.
    pub(crate) fn with_ranked_blocks(self, blocks: Vec<BeaconBlock>) -> Self {
        let responses = blocks
            .into_iter()
            .map(|block| ProduceBlockResponse {
                data: json_block_contents(&block),
                is_blinded: false,
                consensus_version: "deneb".to_string(),
                execution_payload_value: Some("12345".to_string()),
                is_ssz: false,
                ssz_bytes: None,
                payload_included: false,
                builder_url: None,
                consensus_block_value: None,
                candidate_memo: beacon::CandidateMemo::arc(),
            })
            .collect();
        *self.ranked_candidates.lock().unwrap() = Some(responses);
        self
    }

    pub(crate) fn with_produce_error(mut self) -> Self {
        self.fail_produce = true;
        self
    }

    pub(crate) fn with_publish_error(mut self) -> Self {
        self.fail_publish = true;
        self
    }

    /// Publish returns a parse error after the header has been signed.
    pub(crate) fn with_publish_parse_error(mut self) -> Self {
        self.fail_publish_parse = true;
        self
    }

    /// Every publish returns `err`.
    pub(crate) fn with_publish_failure(mut self, err: BlockServiceError) -> Self {
        self.publish_error = Some(err);
        self
    }

    /// Every publish waits forever.
    pub(crate) fn with_publish_hang(mut self) -> Self {
        self.publish_hangs = true;
        self
    }

    /// Every produce returns `err`.
    pub(crate) fn with_produce_failure(mut self, err: BlockServiceError) -> Self {
        self.produce_error = Some(err);
        self
    }

    fn produce_failure(&self) -> Option<BlockServiceError> {
        if let Some(err) = &self.produce_error {
            return Some(err.clone());
        }
        self.fail_produce.then(|| BlockServiceError::Beacon("beacon down".to_string()))
    }

    async fn publish_failure(&self) -> Result<(), BlockServiceError> {
        if self.publish_hangs {
            std::future::pending::<()>().await;
        }
        if let Some(err) = &self.publish_error {
            return Err(err.clone());
        }
        if self.fail_publish_parse {
            return Err(BlockServiceError::Parse("publish body".to_string()));
        }
        if self.fail_publish {
            return Err(BlockServiceError::Beacon("publish failed".to_string()));
        }
        Ok(())
    }

    pub(crate) fn from_response(response: ProduceBlockResponse) -> Self {
        Self::new_with_response(Some(response))
    }

    pub(crate) fn with_consensus_version(mut self, version: &str) -> Self {
        let responses = self.produce_response.iter_mut();
        for response in responses.chain(self.produce_queue.get_mut().unwrap()) {
            response.consensus_version = version.to_string();
            // produceBlockV4 returns the block without proofs and blobs.
            if version == "gloas" && response.data.get("block").is_some() {
                response.data = response.data["block"].take();
            }
        }
        self
    }

    pub(crate) fn with_builder_url(mut self, url: &str) -> Self {
        if let Some(ref mut response) = self.produce_response {
            response.builder_url = Some(url.to_string());
        }
        for response in self.produce_queue.get_mut().unwrap().iter_mut() {
            response.builder_url = Some(url.to_string());
        }
        self
    }

    pub(crate) fn with_payload_included(mut self, included: bool) -> Self {
        if let Some(ref mut response) = self.produce_response {
            response.payload_included = included;
        }
        for response in self.produce_queue.get_mut().unwrap().iter_mut() {
            response.payload_included = included;
        }
        self
    }

    pub(crate) fn with_envelope_delay(mut self, delay: Duration) -> Self {
        self.envelope_delay = delay;
        self
    }

    fn take_produce_response(&self) -> Option<ProduceBlockResponse> {
        let mut queue = self.produce_queue.lock().unwrap();
        if !queue.is_empty() {
            return Some(queue.remove(0));
        }
        drop(queue);
        self.produce_response.clone()
    }

    fn next_produce_response(&self) -> ProduceBlockResponse {
        self.take_produce_response().expect("produce response configured")
    }

    pub(crate) fn last_produce_call(&self) -> CapturedProduceCall {
        let calls = self.produce_full_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no produce_block_v3 calls captured");
        calls.last().unwrap().clone()
    }

    pub(crate) fn assert_last_produce_slot(&self, expected_slot: Slot) {
        let calls = self.produce_full_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no produce_block_v3 calls captured");
        let last = calls.last().unwrap();
        assert_eq!(
            last.slot, expected_slot,
            "produce_block_v3 slot mismatch: expected {expected_slot}, got {}",
            last.slot
        );
    }

    pub(crate) fn assert_last_published_block(&self, expected_slot: Slot, expected_proposer: u64) {
        let calls = self.publish_full_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no publish_block calls captured");
        let last = calls.last().unwrap();
        assert_eq!(
            last.slot, expected_slot,
            "published block slot mismatch: expected {expected_slot}, got {}",
            last.slot
        );
        assert_eq!(
            last.proposer_index, expected_proposer,
            "published block proposer_index mismatch: expected {expected_proposer}, got {}",
            last.proposer_index
        );
        assert!(!last.signature_bytes.is_empty(), "published block signature must not be empty");
    }

    pub(crate) fn assert_last_published_blinded_block(
        &self,
        expected_slot: Slot,
        expected_proposer: u64,
    ) {
        let calls = self.publish_blinded_full_calls.lock().unwrap();
        assert!(!calls.is_empty(), "no publish_blinded_block calls captured");
        let last = calls.last().unwrap();
        assert_eq!(
            last.slot, expected_slot,
            "published blinded block slot mismatch: expected {expected_slot}, got {}",
            last.slot
        );
        assert_eq!(
            last.proposer_index, expected_proposer,
            "published blinded block proposer_index mismatch: expected {expected_proposer}, got {}",
            last.proposer_index
        );
        assert!(
            !last.signature_bytes.is_empty(),
            "published blinded block signature must not be empty"
        );
    }
}

#[async_trait]
impl BeaconBlockClient for MockBeaconClient {
    fn duty_fence(&self) -> Result<beacon::DutyFence, BlockServiceError> {
        if self.refuse_admission {
            return Err(BlockServiceError::Admission(
                "no admitted beacon node; duties halted".into(),
            ));
        }
        let mut fence = beacon::DutyFence::at(0, Arc::clone(&self.revocation));
        if let Some(also) = &self.also_revocation {
            fence = fence.and_fence(beacon::DutyFence::at(0, Arc::clone(also)));
        }
        if let Some(third) = &self.third_revocation {
            fence = fence.and_fence(beacon::DutyFence::at(0, Arc::clone(third)));
        }
        if let Some(hook) = &self.on_duty_fence {
            hook();
        }
        Ok(fence)
    }

    async fn produce_block_v3(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        let call = CapturedProduceCall {
            slot,
            randao_reveal: randao_reveal.to_string(),
            graffiti: graffiti.map(|s| s.to_string()),
            builder_boost_factor,
        };
        self.produce_v3_calls.lock().unwrap().push(call.clone());
        self.produce_full_calls.lock().unwrap().push(call);
        if let Some(err) = self.produce_failure() {
            return Err(err);
        }
        Ok(self.next_produce_response())
    }

    async fn produce_block_v3_ranked(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<crate::ProduceDuty>,
    ) -> Result<Vec<RankedBlock>, BlockServiceError> {
        *self.last_duty.lock().unwrap() = duty;
        if let Some(list) = self.ranked_candidates.lock().unwrap().clone() {
            let call = CapturedProduceCall {
                slot,
                randao_reveal: randao_reveal.to_string(),
                graffiti: graffiti.map(|s| s.to_string()),
                builder_boost_factor,
            };
            self.produce_v3_calls.lock().unwrap().push(call.clone());
            self.produce_full_calls.lock().unwrap().push(call);
            if let Some(err) = self.produce_failure() {
                return Err(err);
            }
            return Ok(list
                .into_iter()
                .enumerate()
                .map(|(bn_index, response)| RankedBlock { bn_index, response })
                .collect());
        }
        let response =
            self.produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor).await?;
        Ok(vec![RankedBlock { bn_index: 0, response }])
    }

    async fn produce_block_v3_ranked_by(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<crate::ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BlockServiceError> {
        self.recorded_deadline.lock().unwrap().push((RecordedProduce::V3, deadline));
        self.produce_block_v3_ranked(slot, randao_reveal, graffiti, builder_boost_factor, duty)
            .await
    }

    async fn produce_block_v4(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.produce_v4_calls.lock().unwrap().push(CapturedProduceV4Call {
            slot,
            randao_reveal: randao_reveal.to_string(),
            graffiti: graffiti.map(|s| s.to_string()),
            builder_config: builder_config.clone(),
        });
        self.produce_full_calls.lock().unwrap().push(CapturedProduceCall {
            slot,
            randao_reveal: randao_reveal.to_string(),
            graffiti: graffiti.map(|s| s.to_string()),
            builder_boost_factor: Some(builder_config.builder_boost_factor),
        });
        if let Some(err) = self.produce_failure() {
            return Err(err);
        }
        self.take_produce_response()
            .ok_or_else(|| BlockServiceError::Beacon("produce_block_v4 not configured".to_string()))
    }

    async fn produce_block_v4_by(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
        duty: Option<crate::ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        *self.last_duty.lock().unwrap() = duty;
        self.recorded_deadline.lock().unwrap().push((RecordedProduce::V4, deadline));
        self.produce_block_v4(slot, randao_reveal, graffiti, builder_config).await
    }

    async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.trace("publish_block");
        self.publish_calls.lock().unwrap().push(consensus_version.to_string());
        self.publish_full_calls.lock().unwrap().push(CapturedPublishCall {
            consensus_version: consensus_version.to_string(),
            slot: signed_block.message.slot,
            proposer_index: signed_block.message.proposer_index,
            signature_bytes: signed_block.signature.clone(),
            builder_url: builder_url.map(str::to_string),
        });
        self.publish_failure().await
    }

    async fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BlockServiceError> {
        self.publish_blinded_calls.lock().unwrap().push(consensus_version.to_string());
        self.publish_blinded_full_calls.lock().unwrap().push(CapturedPublishCall {
            consensus_version: consensus_version.to_string(),
            slot: signed_block.message.slot,
            proposer_index: signed_block.message.proposer_index,
            signature_bytes: signed_block.signature.clone(),
            builder_url: None,
        });
        self.publish_failure().await
    }

    async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.trace("publish_block");
        self.publish_ssz_calls.lock().unwrap().push(CapturedSszPublish {
            bytes: ssz_bytes.to_vec(),
            consensus_version: consensus_version.to_string(),
            is_blinded,
            builder_url: builder_url.map(str::to_string),
        });
        self.publish_failure().await
    }

    async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.trace("publish_block_contents");
        let message = &contents.signed_block.message;
        self.publish_full_calls.lock().unwrap().push(CapturedPublishCall {
            consensus_version: consensus_version.to_string(),
            slot: message.slot,
            proposer_index: message.proposer_index,
            signature_bytes: contents.signed_block.signature.clone(),
            builder_url: builder_url.map(str::to_string),
        });
        self.publish_contents_calls.lock().unwrap().push(CapturedContentsPublish {
            contents: contents.clone(),
            consensus_version: consensus_version.to_string(),
            builder_url: builder_url.map(str::to_string),
        });
        self.publish_failure().await
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        _broadcast_validation: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.trace("publish_envelope");
        self.envelope_publish_calls.lock().unwrap().push(CapturedEnvelopePublish {
            signed_envelope: signed_envelope.clone(),
            blobs: blobs.clone(),
            kzg_proofs: kzg_proofs.clone(),
            consensus_version: consensus_version.to_string(),
        });
        if !self.envelope_delay.is_zero() {
            tokio::time::sleep(self.envelope_delay).await;
        }
        self.publish_failure().await
    }

    async fn produce_block_v3_for_duty(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        _duty: crate::ProduceDuty,
    ) -> Result<crate::ProduceBlockResponse, crate::BlockServiceError> {
        self.produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor).await
    }
}
// --- Helpers ---

pub(crate) fn test_fork_schedule() -> ForkSchedule {
    ForkSchedule {
        genesis_fork_version: [0, 0, 0, 0],
        altair_fork_epoch: 10,
        altair_fork_version: [1, 0, 0, 0],
        bellatrix_fork_epoch: 20,
        bellatrix_fork_version: [2, 0, 0, 0],
        capella_fork_epoch: 30,
        capella_fork_version: [3, 0, 0, 0],
        // Proposal mocks advertise "deneb". prepare_v3 requires that header
        // to match the slot fork, so Deneb is active from genesis until Electra.
        deneb_fork_epoch: 0,
        deneb_fork_version: [4, 0, 0, 0],
        electra_fork_epoch: 50,
        electra_fork_version: [5, 0, 0, 0],
        fulu_fork_epoch: 60,
        fulu_fork_version: [6, 0, 0, 0],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [7, 0, 0, 0],
    }
}

/// Test-only Gloas activation after Fulu (epoch 60). Never a real network value.
pub(crate) const TEST_GLOAS_EPOCH: u64 = 70;

/// Schedule on which `version` is the fork at every epoch.
///
/// Later forks are unscheduled. Unknown text keeps [`test_fork_schedule`].
pub(crate) fn test_fork_schedule_for(version: &str) -> ForkSchedule {
    use std::str::FromStr;
    let mut fork = test_fork_schedule();
    let Ok(active) = ForkName::from_str(version) else {
        return fork;
    };
    let unscheduled = u64::MAX;
    if active == ForkName::Phase0 {
        fork.altair_fork_epoch = unscheduled;
        fork.bellatrix_fork_epoch = unscheduled;
        fork.capella_fork_epoch = unscheduled;
        fork.deneb_fork_epoch = unscheduled;
        fork.electra_fork_epoch = unscheduled;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Altair {
        fork.altair_fork_epoch = 0;
        fork.bellatrix_fork_epoch = unscheduled;
        fork.capella_fork_epoch = unscheduled;
        fork.deneb_fork_epoch = unscheduled;
        fork.electra_fork_epoch = unscheduled;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Bellatrix {
        fork.bellatrix_fork_epoch = 0;
        fork.capella_fork_epoch = unscheduled;
        fork.deneb_fork_epoch = unscheduled;
        fork.electra_fork_epoch = unscheduled;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Capella {
        fork.capella_fork_epoch = 0;
        fork.deneb_fork_epoch = unscheduled;
        fork.electra_fork_epoch = unscheduled;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Deneb {
        fork.deneb_fork_epoch = 0;
        fork.electra_fork_epoch = unscheduled;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Electra {
        fork.electra_fork_epoch = 0;
        fork.fulu_fork_epoch = unscheduled;
    } else if active == ForkName::Fulu {
        fork.fulu_fork_epoch = 0;
    }
    fork
}

pub(crate) fn test_fork_schedule_with_near_gloas() -> ForkSchedule {
    let mut fork = test_fork_schedule();
    fork.gloas_fork_epoch = TEST_GLOAS_EPOCH;
    fork
}

pub(crate) fn test_fulu_slot() -> Slot {
    60 * SLOTS_PER_EPOCH
}

pub(crate) fn test_gloas_slot() -> Slot {
    TEST_GLOAS_EPOCH * SLOTS_PER_EPOCH
}

pub(crate) fn gloas_body_ssz() -> Vec<u8> {
    hex::decode(rvc_spec_vectors::gloas_spec_kat::SPEC_GLOAS_BEACON_BLOCK_BODY_SSZ).unwrap()
}

pub(crate) fn gloas_block(slot: Slot) -> BeaconBlock {
    let parent_root = [1u8; 32];
    let spec = gloas_body_ssz();
    let index = eth_types::gloas_bid_builder_index(&spec).expect("spec body");
    BeaconBlock {
        slot,
        proposer_index: 42,
        parent_root,
        state_root: [2u8; 32],
        body: bid_aligned(&spec, index, slot, parent_root),
    }
}

/// Spec body with the bid index, slot, and beacon parent set for a signed header.
fn bid_aligned(
    body: &[u8],
    builder_index: u64,
    slot: Slot,
    parent_block_root: [u8; 32],
) -> Vec<u8> {
    eth_types::body_with_bid_binding(body, builder_index, slot, parent_block_root)
        .expect("spec body accepts a bid binding")
}

/// Spec body with `builder_index == BUILDER_INDEX_SELF_BUILD` and a matching slot and parent.
pub(crate) fn self_build_body(slot: Slot, parent_block_root: [u8; 32]) -> Vec<u8> {
    bid_aligned(&gloas_body_ssz(), eth_types::BUILDER_INDEX_SELF_BUILD, slot, parent_block_root)
}

/// Spec body with external bid index 1 and a matching slot and parent.
pub(crate) fn external_bid_body(slot: Slot, parent_block_root: [u8; 32]) -> Vec<u8> {
    bid_aligned(&gloas_body_ssz(), 1, slot, parent_block_root)
}

pub(crate) fn self_build_block(slot: Slot) -> BeaconBlock {
    let mut block = gloas_block(slot);
    block.body = self_build_body(slot, block.parent_root);
    block
}

pub(crate) fn external_bid_block(slot: Slot) -> BeaconBlock {
    let mut block = gloas_block(slot);
    block.body = external_bid_body(slot, block.parent_root);
    block
}

/// Envelope whose index, block root, and beacon parent match `block`.
pub(crate) fn bound_self_build_envelope(block: &BeaconBlock) -> Vec<u8> {
    let root = eth_types::gloas_block_root(
        &eth_types::HeaderFields {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
        },
        &block.body,
    )
    .expect("self-build block root");
    eth_types::envelope_with_binding(
        &gloas_envelope_ssz(),
        eth_types::BUILDER_INDEX_SELF_BUILD,
        root,
        block.parent_root,
    )
    .expect("spec envelope accepts a binding")
}

pub(crate) fn gloas_envelope_ssz() -> Vec<u8> {
    hex::decode(rvc_spec_vectors::gloas_spec_kat::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SSZ)
        .unwrap()
}

pub(crate) fn build_gloas_beacon_block_ssz(
    slot: Slot,
    proposer_index: u64,
    parent_root: [u8; 32],
    state_root: [u8; 32],
    body: &[u8],
) -> Vec<u8> {
    let body_offset: u32 = 84;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&slot.to_le_bytes());
    bytes.extend_from_slice(&proposer_index.to_le_bytes());
    bytes.extend_from_slice(&parent_root);
    bytes.extend_from_slice(&state_root);
    bytes.extend_from_slice(&body_offset.to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

pub(crate) fn build_gloas_block_contents_ssz(
    block_ssz: &[u8],
    envelope: &[u8],
    kzg_proofs: &[u8],
    blobs: &[u8],
) -> Vec<u8> {
    let block_off: u32 = 16;
    let envelope_off = block_off + block_ssz.len() as u32;
    let kzg_off = envelope_off + envelope.len() as u32;
    let blobs_off = kzg_off + kzg_proofs.len() as u32;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&block_off.to_le_bytes());
    bytes.extend_from_slice(&envelope_off.to_le_bytes());
    bytes.extend_from_slice(&kzg_off.to_le_bytes());
    bytes.extend_from_slice(&blobs_off.to_le_bytes());
    bytes.extend_from_slice(block_ssz);
    bytes.extend_from_slice(envelope);
    bytes.extend_from_slice(kzg_proofs);
    bytes.extend_from_slice(blobs);
    bytes
}

pub(crate) fn self_build_json_response(slot: Slot) -> ProduceBlockResponse {
    let block = self_build_block(slot);
    let envelope = format!("0x{}", hex::encode(bound_self_build_envelope(&block)));
    let proofs = serde_json::json!(["0xaa"]);
    let blobs = serde_json::json!(["0xbb"]);
    ProduceBlockResponse {
        data: serde_json::json!({
            "block": block,
            "execution_payload_envelope": envelope,
            "kzg_proofs": proofs,
            "blobs": blobs,
        }),
        is_blinded: false,
        consensus_version: "gloas".to_string(),
        execution_payload_value: Some("1".to_string()),
        is_ssz: false,
        ssz_bytes: None,
        payload_included: true,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

pub(crate) fn self_build_ssz_response(slot: Slot) -> ProduceBlockResponse {
    let block = self_build_block(slot);
    let block_ssz = build_gloas_beacon_block_ssz(
        block.slot,
        block.proposer_index,
        block.parent_root,
        block.state_root,
        &block.body,
    );
    let envelope = bound_self_build_envelope(&block);
    let kzg = vec![0xaa, 0xab];
    let blobs = vec![0xbb, 0xbc, 0xbd];
    let ssz_bytes = build_gloas_block_contents_ssz(&block_ssz, &envelope, &kzg, &blobs);
    ProduceBlockResponse {
        data: serde_json::Value::Null,
        is_blinded: false,
        consensus_version: "gloas".to_string(),
        execution_payload_value: Some("1".to_string()),
        is_ssz: true,
        ssz_bytes: Some(ssz_bytes),
        payload_included: true,
        builder_url: None,
        consensus_block_value: None,
        candidate_memo: beacon::CandidateMemo::arc(),
    }
}

/// Default full-body fixture. Matches `MockBeaconClient::unblinded`, which
/// advertises Deneb. An Electra body under that header is a parse error.
pub(crate) fn test_body_ssz() -> Vec<u8> {
    eth_types::external_vector_deneb_body().as_ssz_bytes()
}

/// Full body SSZ matching `consensus_version` (typed Deneb vs Electra).
///
/// Required so layout-specific accessors (e.g. blob KZG extract) decode the
/// same schema the BN advertised.
pub(crate) fn test_body_ssz_for_version(consensus_version: &str) -> Vec<u8> {
    match consensus_version {
        "deneb" => eth_types::external_vector_deneb_body().as_ssz_bytes(),
        "electra" | "fulu" => eth_types::external_vector_electra_body().as_ssz_bytes(),
        // No pre-Deneb or Gloas full-body fixture. These headers are built so
        // the layout check can reject a Deneb body, not so the body is Capella.
        "phase0" | "altair" | "bellatrix" | "capella" | "gloas" => {
            eth_types::external_vector_deneb_body().as_ssz_bytes()
        }
        other => panic!("no full-body SSZ fixture for fork {other}"),
    }
}

pub(crate) fn test_blinded_body_ssz() -> Vec<u8> {
    // Deneb, matching the mock's "deneb" consensus version. An Electra body
    // under that header is rejected before signing.
    let mut body = eth_types::external_vector_blinded_deneb_body();
    body.graffiti = [0xbe; 32];
    body.as_ssz_bytes()
}

pub(crate) fn test_blinded_body_ssz_for_version(consensus_version: &str) -> Vec<u8> {
    match consensus_version {
        "electra" | "fulu" => {
            let mut body = eth_types::external_vector_blinded_electra_body();
            body.graffiti = [0xbe; 32];
            body.as_ssz_bytes()
        }
        _ => {
            let mut body = eth_types::external_vector_blinded_deneb_body();
            body.graffiti = [0xbe; 32];
            body.as_ssz_bytes()
        }
    }
}

/// Deneb+ `BlockContents` with no blobs, as `produceBlockV3` returns it.
pub(crate) fn json_block_contents(block: &BeaconBlock) -> serde_json::Value {
    serde_json::json!({ "block": block, "kzg_proofs": [], "blobs": [] })
}

pub(crate) fn test_block(slot: Slot) -> BeaconBlock {
    BeaconBlock {
        slot,
        proposer_index: 42,
        parent_root: [1u8; 32],
        state_root: [2u8; 32],
        body: test_body_ssz(),
    }
}

pub(crate) fn test_blinded_block(slot: Slot) -> BlindedBeaconBlock {
    BlindedBeaconBlock {
        slot,
        proposer_index: 42,
        parent_root: [3u8; 32],
        state_root: [4u8; 32],
        body: test_blinded_body_ssz(),
    }
}

pub(crate) fn test_pubkey() -> PublicKey {
    let secret = crypto::SecretKey::generate();
    secret.public_key()
}

pub(crate) fn test_validator_store(pubkey: &PublicKey) -> ValidatorStore {
    let store = ValidatorStore::new([0u8; 20], 30_000_000);
    let pk_bytes = pubkey.to_bytes();
    let mut config = validator_store::ValidatorConfig::new(pk_bytes);
    config.builder_boost_factor = Some(150);
    config.builder_proposals = true;
    let mut graffiti = [0u8; 32];
    graffiti[..5].copy_from_slice(b"hello");
    config.graffiti = Some(graffiti);
    store.add_validator(config).unwrap();
    store
}

pub(crate) fn build_service(
    signer: MockSigner,
    beacon: MockBeaconClient,
    pubkey: &PublicKey,
) -> BlockService<MockSigner, MockBeaconClient> {
    let store = test_validator_store(pubkey);
    BlockService::for_test(
        Arc::new(signer),
        Arc::new(beacon),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    )
}

pub(crate) fn build_service_with_mode(
    beacon: MockBeaconClient,
    pubkey: &PublicKey,
    circuit_breaker: Arc<CircuitBreakerState>,
) -> BlockService<MockSigner, MockBeaconClient> {
    let store = test_validator_store(pubkey);
    BlockService::with_circuit_breaker(
        Arc::new(MockSigner::new()),
        Arc::new(beacon),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
        circuit_breaker,
        isolated_metrics(),
    )
}

/// Build synthetic SSZ bytes matching the expected wire format.
///
/// Body is a valid typed container for `consensus_version` (Deneb or Electra)
/// so `compute_block_root` and layout-specific KZG extract can decode it.
pub(crate) fn build_ssz_bytes(
    slot: Slot,
    proposer_index: u64,
    is_blinded: bool,
    consensus_version: &str,
) -> Vec<u8> {
    let use_block_contents =
        !is_blinded && matches!(consensus_version, "deneb" | "electra" | "fulu");
    let body = if is_blinded {
        test_blinded_body_ssz_for_version(consensus_version)
    } else {
        test_body_ssz_for_version(consensus_version)
    };
    let body_offset: u32 = 84; // fixed portion size

    let mut block_bytes = Vec::new();
    block_bytes.extend_from_slice(&slot.to_le_bytes()); // 8 bytes
    block_bytes.extend_from_slice(&proposer_index.to_le_bytes()); // 8 bytes
    block_bytes.extend_from_slice(&[0x11; 32]); // parent_root
    block_bytes.extend_from_slice(&[0x22; 32]); // state_root
    block_bytes.extend_from_slice(&body_offset.to_le_bytes()); // 4 bytes
    block_bytes.extend_from_slice(&body); // body bytes

    let mut bytes = Vec::new();
    if use_block_contents {
        // BlockContents: 3 × 4-byte offsets, then BeaconBlock at offset 12
        let bc_block_offset: u32 = 12;
        let kzg_offset: u32 = 12 + block_bytes.len() as u32;
        let blobs_offset: u32 = kzg_offset;
        bytes.extend_from_slice(&bc_block_offset.to_le_bytes());
        bytes.extend_from_slice(&kzg_offset.to_le_bytes());
        bytes.extend_from_slice(&blobs_offset.to_le_bytes());
    }
    bytes.extend_from_slice(&block_bytes);
    bytes
}

// --- CapturedCall infrastructure tests ---

#[tokio::test]
pub(crate) async fn test_produce_call_captures_slot_and_args() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_produce_slot(slot);
    let calls = beacon_arc.produce_full_calls.lock().unwrap();
    assert!(calls[0].randao_reveal.starts_with("0x"));
    assert!(calls[0].graffiti.is_some());
    assert_eq!(calls[0].builder_boost_factor, Some(150));
}

#[tokio::test]
pub(crate) async fn test_publish_call_captures_block_fields() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_block(slot, 42);
    let calls = beacon_arc.publish_full_calls.lock().unwrap();
    assert_eq!(calls[0].consensus_version, "deneb");
    assert_eq!(calls[0].signature_bytes, mock_block_sig().to_bytes().to_vec());
}

#[tokio::test]
async fn capture_mock_records_published_contents() {
    let client = MockBeaconClient::unblinded(test_block(1));
    let signed = SignedBeaconBlock {
        message: eth_types::external_vector_electra_block(),
        signature: vec![0xab; eth_types::SIGNATURE_BYTES_LEN],
    };
    let proofs = vec![vec![0x11; 48]];
    let blobs = vec![vec![0x22; 8]];
    let contents = SignedBlockContentsJson::from_signed_block(
        &signed,
        proofs.clone(),
        blobs.clone(),
        eth_types::BodyForkLayout::Electra,
    )
    .expect("electra body encodes");

    client
        .publish_block_contents(&contents, "electra", Some("https://builder.example/echo"))
        .await
        .unwrap();

    let calls = client.publish_contents_calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "capture mock must record publish_block_contents");
    assert_eq!(calls[0].consensus_version, "electra");
    assert_eq!(calls[0].builder_url.as_deref(), Some("https://builder.example/echo"));
    assert_eq!(calls[0].contents.kzg_proofs, proofs);
    assert_eq!(calls[0].contents.blobs, blobs);
    let body = serde_json::to_value(&calls[0].contents).unwrap();
    assert!(body["signed_block"]["message"]["body"].is_object());
    assert!(body["kzg_proofs"].is_array());
    assert!(body["blobs"].is_array());
}

#[tokio::test]
pub(crate) async fn test_publish_blinded_call_captures_block_fields() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);

    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_blinded_block(slot, 42);
    let calls = beacon_arc.publish_blinded_full_calls.lock().unwrap();
    assert_eq!(calls[0].consensus_version, "deneb");
    assert_eq!(calls[0].signature_bytes, mock_block_sig().to_bytes().to_vec());
}

#[tokio::test]
pub(crate) async fn test_sign_block_captures_fork_schedule_and_genesis_root() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
    let beacon = MockBeaconClient::unblinded(block);
    let signer = MockSigner::new();

    let signer_arc = Arc::new(signer);
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];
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

    signer_arc.assert_last_sign_block_domain(&fork, &gvr);
    signer_arc.assert_last_sign_block_header(&fork, &gvr);
    let calls = signer_arc.block_calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].slot, slot);
    assert_eq!(calls[0].pubkey, pubkey);
    drop(calls);
    let headers = signer_arc.header_calls.lock().unwrap();
    assert_eq!(headers[0].header.slot, slot);
    assert_eq!(headers[0].pubkey, pubkey);
}

#[tokio::test]
pub(crate) async fn test_sign_block_header_matches_sign_block_at_fulu() {
    let signer = MockSigner::new();
    let pk = test_pubkey();
    let fork = test_fork_schedule();
    let gvr: Root = [0xaa; 32];
    let slot = 60 * SLOTS_PER_EPOCH;
    let header = BeaconBlockHeaderFields {
        slot,
        proposer_index: 3,
        parent_root: [0x11; 32],
        state_root: [0x22; 32],
        body_root: [0x33; 32],
        body_ssz: Vec::new(),
        is_blinded: false,
    };
    let block_root = header.object_root();
    let sig_header = signer.sign_block_header(&header, &pk, &fork, &gvr).await.unwrap();
    let sig_block = signer.sign_block(&block_root, slot, &pk, &fork, &gvr).await.unwrap();
    assert_eq!(sig_header.to_bytes(), sig_block.to_bytes());
}

// --- Assertion helper tests ---

#[tokio::test]
pub(crate) async fn test_assert_last_produce_slot_passes_on_correct_slot() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_produce_slot(slot);
}

#[tokio::test]
#[should_panic(expected = "produce_block_v3 slot mismatch")]
pub(crate) async fn test_assert_last_produce_slot_fails_on_wrong_slot() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    // This should panic: production code sent slot=100, we assert slot+1=101
    beacon_arc.assert_last_produce_slot(slot + 1);
}

#[tokio::test]
pub(crate) async fn test_assert_last_published_block_passes_on_correct_fields() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_block(slot, 42);
}

#[tokio::test]
#[should_panic(expected = "published block slot mismatch")]
pub(crate) async fn test_assert_last_published_block_fails_on_wrong_slot() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_block(slot + 1, 42);
}

#[tokio::test]
#[should_panic(expected = "published block proposer_index mismatch")]
pub(crate) async fn test_assert_last_published_block_fails_on_wrong_proposer() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_block(slot, 99);
}

#[tokio::test]
pub(crate) async fn test_assert_last_published_block_checks_signature() {
    let pubkey = test_pubkey();
    let slot = 100;
    let block = test_block(slot);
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

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    // Verify signature is the mock block signature at the wire boundary
    let calls = beacon_arc.publish_full_calls.lock().unwrap();
    assert!(!calls[0].signature_bytes.is_empty(), "signature must be non-empty");
    assert_eq!(calls[0].signature_bytes, mock_block_sig().to_bytes().to_vec());
}

#[tokio::test]
pub(crate) async fn test_assert_last_published_blinded_block_passes() {
    let pubkey = test_pubkey();
    let slot = 200;
    let block = test_blinded_block(slot);
    let beacon = MockBeaconClient::blinded(block);

    let beacon_arc = Arc::new(beacon);
    let store = test_validator_store(&pubkey);
    let service = BlockService::for_test(
        Arc::new(MockSigner::new()),
        beacon_arc.clone(),
        Arc::new(store),
        Arc::new(test_fork_schedule()),
        [0xaa; 32],
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    beacon_arc.assert_last_published_blinded_block(slot, 42);
}

#[tokio::test]
pub(crate) async fn test_assert_last_sign_block_domain_passes_on_correct_values() {
    let pubkey = test_pubkey();
    let slot = 100;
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

    signer_arc.assert_last_sign_block_domain(&fork, &gvr);
}

#[tokio::test]
#[should_panic(expected = "sign_block fork_schedule mismatch")]
pub(crate) async fn test_assert_last_sign_block_domain_fails_on_wrong_fork() {
    let pubkey = test_pubkey();
    let slot = 100;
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
        Arc::new(fork),
        gvr,
    );

    let result = service.propose_block(slot, &pubkey, 42, None).await;
    assert!(result.is_ok());

    let mut wrong_fork = test_fork_schedule();
    wrong_fork.deneb_fork_version = [9, 9, 9, 9];
    signer_arc.assert_last_sign_block_domain(&wrong_fork, &gvr);
}

#[tokio::test]
#[should_panic(expected = "sign_block genesis_validators_root mismatch")]
pub(crate) async fn test_assert_last_sign_block_domain_fails_on_wrong_gvr() {
    let pubkey = test_pubkey();
    let slot = 100;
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

    let wrong_gvr: Root = [0xbb; 32];
    signer_arc.assert_last_sign_block_domain(&fork, &wrong_gvr);
}

/// Deadlines that cap only the produce call.
pub(crate) fn produce_by(at: tokio::time::Instant) -> crate::ProposalDeadlines {
    crate::ProposalDeadlines { produce: Some(at), ..Default::default() }
}

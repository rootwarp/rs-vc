use std::str::FromStr;
use std::sync::Arc;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Mutex;
use std::time::Instant;

use tracing::{debug, error, info, warn, Instrument};

use beacon::{
    block_value, display_value_parse, GloasEnvelope, GloasPrepared, PrepareReject, PreparedKind,
    RankedBlock, ShapeConstraint, WireBody,
};
use crypto::PublicKey;
use eth_types::{ForkName, ForkSchedule, Root, Slot, SLOTS_PER_EPOCH, SLOT_DURATION_MS};
use observability::logging::{TruncatedPubkey, TruncatedRoot};
use signer::{
    BeaconAdmission, BeaconBlockHeaderFields, CircuitBreakerState, SigningDuty, ValidatorSigner,
};
use timing::{due_ms, DeadlineBps, DeadlineSchedule};
use validator_store::ValidatorStore;

use crate::metrics::{proposal_outcome, BlockServiceMetrics};
use crate::traits::{
    BeaconBlockClient, BuilderConfig, BuilderConfigProvider, ProduceBlockResponse, ProduceDuty,
};
use crate::types::{BlockSelectionMode, CandidateShape, ProposalDeadlines};
use crate::validation::{
    check_mode_shape, constraint_for_mode, BlockResponseValidator, ExpectedParents, SelectionModes,
};
use crate::BlockServiceError;

/// Result of a successful block proposal.
#[derive(Debug, Clone)]
pub struct BlockProposalResult {
    pub slot: Slot,
    pub block_root: Root,
    pub is_blinded: bool,
    /// The beacon node accepted a builder-path block.
    ///
    /// Pre-Gloas this is a blinded block. On Gloas it is an external bid.
    /// A local block, including a self-build, is false. The breaker resets
    /// only when this is true.
    pub builder_path: bool,
    pub consensus_version: String,
    pub value_wei: Option<String>,
}

/// Orchestrates the block proposal lifecycle: RANDAO, produce, sign, submit.
pub struct BlockService<S: ValidatorSigner, B: BeaconBlockClient> {
    signer: Arc<S>,
    beacon: Arc<B>,
    validator_store: Arc<ValidatorStore>,
    fork_schedule: Arc<ForkSchedule>,
    genesis_validators_root: Root,
    circuit_breaker: Arc<CircuitBreakerState>,
    builder_config_provider: Option<Arc<dyn BuilderConfigProvider>>,
    deadline_schedule: DeadlineSchedule,
    /// Beacon-node slot length in milliseconds for the Gloas payload deadline.
    ///
    /// [`Self::new`] keeps 12 s. Production passes the resolved duration.
    slot_duration_ms: u64,
    metrics: BlockServiceMetrics,
    #[cfg(test)]
    envelope_deadline_note: Mutex<Option<EnvelopeDeadlineNote>>,
    /// Runs after produce returns and before the fence is checked again.
    /// Integration tests revoke a pool here. Not compiled into production.
    #[cfg(any(test, feature = "test-utils"))]
    after_produce: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Runs at the start of each `discard_revoked_fences` call.
    ///
    /// A test bumps one generation on a chosen call so a later discard can be
    /// removed without the earlier discard hiding that. Not compiled into
    /// production.
    #[cfg(any(test, feature = "test-utils"))]
    before_discard: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct EnvelopeDeadlineNote {
    pub elapsed_ms: u64,
    pub deadline_ms: u64,
    pub overrun_stage: Option<&'static str>,
}

pub(crate) struct PayloadDeadline {
    start: Instant,
    deadline_ms: u64,
    first_overrun_stage: Option<&'static str>,
}

impl PayloadDeadline {
    fn new(
        fork: ForkName,
        schedule: &DeadlineSchedule,
        start: Instant,
        slot_duration_ms: u64,
    ) -> Self {
        Self {
            start,
            deadline_ms: due_ms(schedule.for_fork(fork).payload, slot_duration_ms),
            first_overrun_stage: None,
        }
    }

    fn mark(&mut self, stage: &'static str) {
        self.mark_at(stage, self.start.elapsed().as_millis() as u64);
    }

    pub(crate) fn mark_at(&mut self, stage: &'static str, elapsed_ms: u64) {
        if self.first_overrun_stage.is_none() && elapsed_ms > self.deadline_ms {
            self.first_overrun_stage = Some(stage);
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    #[cfg(test)]
    pub(crate) fn for_test(deadline_ms: u64) -> Self {
        Self { start: Instant::now(), deadline_ms, first_overrun_stage: None }
    }

    #[cfg(test)]
    pub(crate) fn first_overrun_stage(&self) -> Option<&'static str> {
        self.first_overrun_stage
    }
}

impl<S: ValidatorSigner, B: BeaconBlockClient> BlockService<S, B> {
    pub fn new(
        signer: Arc<S>,
        beacon: Arc<B>,
        validator_store: Arc<ValidatorStore>,
        fork_schedule: Arc<ForkSchedule>,
        genesis_validators_root: Root,
        metrics: BlockServiceMetrics,
    ) -> Self {
        Self::with_circuit_breaker(
            signer,
            beacon,
            validator_store,
            fork_schedule,
            genesis_validators_root,
            Arc::new(CircuitBreakerState::new(0, 0)),
            metrics,
        )
    }

    /// [`Self::new`] on a registry of its own, for a test that reads no other registry.
    ///
    /// No scrape reaches that registry, so a library build does not have this
    /// constructor. [`Self::metrics`] gives the handles.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(
        signer: Arc<S>,
        beacon: Arc<B>,
        validator_store: Arc<ValidatorStore>,
        fork_schedule: Arc<ForkSchedule>,
        genesis_validators_root: Root,
    ) -> Self {
        let metrics = BlockServiceMetrics::register(&common_metrics::Registry::new())
            .expect("a new registry holds no family");
        Self::new(signer, beacon, validator_store, fork_schedule, genesis_validators_root, metrics)
    }

    /// The service reports on `metrics` only.
    pub fn with_circuit_breaker(
        signer: Arc<S>,
        beacon: Arc<B>,
        validator_store: Arc<ValidatorStore>,
        fork_schedule: Arc<ForkSchedule>,
        genesis_validators_root: Root,
        circuit_breaker: Arc<CircuitBreakerState>,
        metrics: BlockServiceMetrics,
    ) -> Self {
        Self {
            signer,
            beacon,
            validator_store,
            fork_schedule,
            genesis_validators_root,
            circuit_breaker,
            builder_config_provider: None,
            deadline_schedule: DeadlineSchedule::uniform(DeadlineBps::default()),
            slot_duration_ms: SLOT_DURATION_MS,
            metrics,
            #[cfg(test)]
            envelope_deadline_note: Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            after_produce: Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            before_discard: Mutex::new(None),
        }
    }

    /// The handles this service reports on.
    pub fn metrics(&self) -> &BlockServiceMetrics {
        &self.metrics
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_after_produce(&self, hook: impl Fn() + Send + Sync + 'static) {
        if let Ok(mut slot) = self.after_produce.lock() {
            *slot = Some(Arc::new(hook));
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_before_discard(&self, hook: impl Fn() + Send + Sync + 'static) {
        if let Ok(mut slot) = self.before_discard.lock() {
            *slot = Some(Arc::new(hook));
        }
    }

    fn admission_blocks(duty: SigningDuty, fence: &beacon::DutyFence) -> bool {
        signer::duty_requires_beacon_admission(duty) && !fence.holds()
    }

    async fn under_admission<T>(
        fence: &beacon::DutyFence,
        fut: impl std::future::Future<Output = T>,
    ) -> T {
        match BeaconAdmission::from_generations(fence.generations()) {
            Some(admission) => signer::with_beacon_admission(admission, fut).await,
            None => fut.await,
        }
    }

    fn discard_revoked_fences(
        &self,
        fences: &[&beacon::DutyFence],
    ) -> Result<(), BlockServiceError> {
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(hook) = self.before_discard.lock().ok().and_then(|guard| guard.clone()) {
            hook();
        }
        if fences.iter().any(|fence| Self::admission_blocks(SigningDuty::Block, fence)) {
            warn!("beacon node admission revoked; block candidate discarded");
            Err(BlockServiceError::Admission(
                "beacon node response dropped: admission revoked in flight".into(),
            ))
        } else {
            Ok(())
        }
    }

    /// 6.17 cached signed builder auth. `None` keeps `builders: []` (no dummy unsigned auth).
    pub fn with_builder_config_provider(
        mut self,
        provider: Arc<dyn BuilderConfigProvider>,
    ) -> Self {
        self.builder_config_provider = Some(provider);
        self
    }

    /// Injected deadline schedule. Default is uniform [`DeadlineBps::default`].
    pub fn with_deadline_schedule(mut self, schedule: DeadlineSchedule) -> Self {
        self.deadline_schedule = schedule;
        self
    }

    /// Slot length used by the Gloas payload deadline.
    ///
    /// Production passes the duration resolved from the beacon node.
    pub fn with_slot_duration_ms(mut self, slot_duration_ms: u64) -> Self {
        self.slot_duration_ms = slot_duration_ms;
        self
    }

    /// Slot length in milliseconds stored for `PayloadDeadline`.
    pub fn slot_duration_ms(&self) -> u64 {
        self.slot_duration_ms
    }

    fn payload_deadline(&self, fork: ForkName, start: Instant) -> PayloadDeadline {
        PayloadDeadline::new(fork, &self.deadline_schedule, start, self.slot_duration_ms)
    }

    #[cfg(test)]
    pub(crate) fn last_envelope_deadline_note(&self) -> Option<EnvelopeDeadlineNote> {
        self.envelope_deadline_note.lock().ok().and_then(|g| *g)
    }

    /// V4 produce body for this slot.
    ///
    /// A boost of 0 clears `builders`. A provider entry must not keep a
    /// non-zero boost after execution-only or a tripped breaker. Any other
    /// boost writes that boost and the store `min_bid` onto every entry.
    async fn v4_builder_config(&self, pubkey: &[u8; 48], slot: Slot, boost: u64) -> BuilderConfig {
        let mut config = match &self.builder_config_provider {
            Some(provider) => provider.builder_config_for(pubkey, slot).await,
            None => BuilderConfig {
                min_bid: self.validator_store.min_bid(pubkey),
                builder_boost_factor: boost,
                builders: Vec::new(),
            },
        };
        let min_bid = self.validator_store.min_bid(pubkey);
        config.builder_boost_factor = boost;
        config.min_bid = min_bid;
        if boost == 0 {
            config.builders.clear();
        } else {
            for entry in &mut config.builders {
                entry.builder_boost_factor = boost;
                entry.min_bid = min_bid;
            }
        }
        config
    }

    /// Propose a block for the given duty slot and validator key.
    ///
    /// Validates `proposer_index` against `expected_proposer_index` and, when
    /// `expected_parents` is `Some`, validates `parent_root` against that set
    /// before calling the signer. On validation failure the duty is dropped
    /// with a `warn!` and no signer call is made (H-4).
    pub async fn propose_block(
        &self,
        slot: Slot,
        pubkey: &PublicKey,
        expected_proposer_index: u64,
        expected_parents: Option<ExpectedParents>,
    ) -> Result<BlockProposalResult, BlockServiceError> {
        self.propose_block_until(
            slot,
            pubkey,
            expected_proposer_index,
            expected_parents,
            ProposalDeadlines::default(),
            &beacon::DutyFence::open(),
        )
        .await
    }

    /// [`Self::propose_block`] with per-call produce and publish deadlines.
    ///
    /// [`ProposalDeadlines::produce`] caps only the proposer-pool produce
    /// call. [`ProposalDeadlines::publish`] ends each block publish; on the
    /// builder path its expiry is a [`BlockServiceError::BuilderFailure`].
    #[tracing::instrument(
        name = "block.propose",
        level = "debug",
        skip_all,
        fields(
            slot = slot,
            block.blinded = tracing::field::Empty,
            block.consensus_version = tracing::field::Empty,
            block.value_wei = tracing::field::Empty,
        )
    )]
    pub async fn propose_block_until(
        &self,
        slot: Slot,
        pubkey: &PublicKey,
        expected_proposer_index: u64,
        expected_parents: Option<ExpectedParents>,
        deadlines: ProposalDeadlines,
        capture_fence: &beacon::DutyFence,
    ) -> Result<BlockProposalResult, BlockServiceError> {
        let mode = self.validator_store.effective_block_selection_mode(&pubkey.to_bytes());
        let validator = BlockResponseValidator { expected_proposer_index, expected_parents };
        self.propose_block_impl(slot, pubkey, mode, Some(&validator), deadlines, capture_fence)
            .await
    }

    /// Mode-override entry point for tests. Not part of the public API —
    /// callers must use [`Self::propose_block`], which applies response
    /// validation. Visibility is `pub(crate)` so external crates cannot
    /// bypass validation (F101).
    #[allow(dead_code)] // exercised only from `#[cfg(test)]` modules in this crate
    pub(crate) async fn propose_block_with_mode(
        &self,
        slot: Slot,
        pubkey: &PublicKey,
        mode: BlockSelectionMode,
    ) -> Result<BlockProposalResult, BlockServiceError> {
        self.propose_block_impl(
            slot,
            pubkey,
            mode,
            None,
            ProposalDeadlines::default(),
            &beacon::DutyFence::open(),
        )
        .await
    }

    async fn propose_block_impl(
        &self,
        slot: Slot,
        pubkey: &PublicKey,
        mode: BlockSelectionMode,
        validator: Option<&BlockResponseValidator>,
        deadlines: ProposalDeadlines,
        capture_fence: &beacon::DutyFence,
    ) -> Result<BlockProposalResult, BlockServiceError> {
        let deadline = deadlines.produce;
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let proposal_start = Instant::now();

        info!(slot = slot, pubkey = %TruncatedPubkey::new(&pubkey_hex), %mode, "Block proposal started");

        let epoch = slot / SLOTS_PER_EPOCH;
        let fork = ForkName::from_epoch(epoch, &self.fork_schedule);
        let mut payload_deadline = self.payload_deadline(fork, proposal_start);

        let duty_client = self.beacon.for_duty();
        let beacon: &dyn BeaconBlockClient = match &duty_client {
            Some(client) => client.as_ref(),
            None => self.beacon.as_ref(),
        };
        let fence = beacon.duty_fence()?;
        // No admitted node is the `Err` above. A fence that does not hold here
        // saw a revocation while it was taken.
        if Self::admission_blocks(SigningDuty::RandaoReveal, &fence) {
            warn!(slot, "beacon node admission revoked at duty start; block duty dropped");
            return Err(BlockServiceError::Admission(
                "beacon node admission revoked at duty start; block duty dropped".into(),
            ));
        }
        if Self::admission_blocks(SigningDuty::RandaoReveal, capture_fence) {
            warn!(slot, "beacon node admission revoked; block candidate discarded");
            return Err(BlockServiceError::Admission(
                "beacon node response dropped: admission revoked in flight".into(),
            ));
        }

        // 1. Sign RANDAO reveal
        let randao_start = std::time::Instant::now();
        let randao_sig = Self::under_admission(
                &fence,
                self.signer.sign_randao_reveal(
                    epoch,
                    pubkey,
                    &self.fork_schedule,
                    &self.genesis_validators_root,
                ),
            )
            .instrument(tracing::info_span!("sign.randao"))
            .await
            .map_err(|e| {
                let err = BlockServiceError::Signer(e.to_string());
                error!(slot = slot, pubkey = %TruncatedPubkey::new(&pubkey_hex), error = %err, "RANDAO signing failed");
                err
            })?;
        debug!(
            slot = slot,
            duration_ms = randao_start.elapsed().as_millis() as u64,
            "RANDAO reveal signed"
        );
        // Wire boundary: beacon produce_block_v3 takes hex-encoded RANDAO.
        let randao_hex = format!("0x{}", hex::encode(randao_sig.to_bytes()));

        // 2. Get validator preferences, applying block selection mode
        let pubkey_bytes = pubkey.to_bytes();
        let graffiti = self.validator_store.effective_graffiti(&pubkey_bytes);
        let graffiti_hex = graffiti.map(|g| format!("0x{}", hex::encode(g)));

        // One sample. Boost, the duty shape, and the sign-time mode all use it.
        // A later trip does not change this proposal.
        let breaker_tripped = self.circuit_breaker.is_tripped();
        if breaker_tripped {
            match mode {
                BlockSelectionMode::ExecutionOnly => {}
                BlockSelectionMode::MaxProfit => {
                    warn!(slot = slot, "Builder circuit breaker tripped, using local block only");
                }
                BlockSelectionMode::BuilderAlways => {
                    warn!(
                        slot = slot,
                        "BuilderAlways: circuit breaker tripped, falling back to local"
                    );
                }
                BlockSelectionMode::BuilderOnly => {
                    error!(
                        slot = slot,
                        pubkey = %TruncatedPubkey::new(&pubkey_hex),
                        "BuilderOnly mode: circuit breaker tripped, proposal will be missed"
                    );
                    return Err(BlockServiceError::BuilderOnly(
                        "circuit breaker tripped — proposal missed".to_string(),
                    ));
                }
            }
        }
        let mut effective_mode = selection_effective_mode(mode, breaker_tripped);
        if local_only_because_builder_flag_off(
            fork,
            effective_mode,
            self.validator_store.is_builder_enabled(&pubkey_bytes),
        ) {
            debug!(
                slot = slot,
                mode = %mode,
                "builder_proposals is off; pre-Gloas produce is local-only"
            );
            effective_mode = BlockSelectionMode::ExecutionOnly;
        }
        let modes = SelectionModes { configured: mode, effective: effective_mode };
        let shape = constraint_for_mode(effective_mode);
        let boost = match effective_mode {
            BlockSelectionMode::ExecutionOnly => {
                debug!(slot = slot, "ExecutionOnly: builder_boost_factor=0");
                0
            }
            BlockSelectionMode::MaxProfit => {
                self.validator_store.builder_boost_factor(&pubkey_bytes)
            }
            BlockSelectionMode::BuilderAlways => {
                debug!(slot = slot, "BuilderAlways: builder_boost_factor=u64::MAX");
                u64::MAX
            }
            BlockSelectionMode::BuilderOnly => {
                debug!(slot = slot, "BuilderOnly: builder_boost_factor=u64::MAX");
                u64::MAX
            }
        };

        // Captured once, before produce. The penalty compares against this
        // duty fee, not a later read of the validator store. The Gloas duty
        // has no fee check, so it does not use this value.
        let duty_fee =
            validator.map(|_| self.validator_store.effective_fee_recipient(&pubkey_bytes));

        // 3. Request block from beacon node. Dispatch on the slot fork, never
        // on response headers: Gloas is V4, pre-Gloas stays V3 verbatim.
        let produce_result = if fork >= ForkName::Gloas {
            let builder_config = self.v4_builder_config(&pubkey_bytes, slot, boost).await;
            // The payload is not in a Gloas block, so the duty has no fee check.
            let duty = validator.map(|checks| duty_from_validator(checks, None, fork, shape));
            beacon
                .produce_block_v4_by(
                    slot,
                    &randao_hex,
                    graffiti_hex.as_deref(),
                    &builder_config,
                    duty,
                    deadline,
                )
                .instrument(tracing::info_span!("beacon.produce_block_v4"))
                .await
                .map(Produced::V4)
        } else {
            let duty = validator.zip(duty_fee).map(|(checks, fee_recipient)| {
                duty_from_validator(checks, Some(fee_recipient), fork, shape)
            });
            beacon
                .produce_block_v3_ranked_by(
                    slot,
                    &randao_hex,
                    graffiti_hex.as_deref(),
                    Some(boost),
                    duty,
                    deadline,
                )
                .instrument(tracing::info_span!("beacon.produce_block_v3"))
                .await
                .map(Produced::V3)
        };

        // Handle block-production failure, tagging the error so the coordinator
        // can apply H-3 circuit-breaker scoping.
        let produced = match produce_result {
            Ok(produced) => produced,
            Err(e) if !is_beacon_node_error(&e) => {
                // A VC-side or admission error says nothing about the relay.
                error!(slot = slot, error = %e, "Block production failed");
                return Err(e);
            }
            Err(e) => {
                if mode == BlockSelectionMode::BuilderOnly {
                    // BuilderOnly: never fall back; always fail the proposal.
                    error!(
                        slot = slot,
                        pubkey = %TruncatedPubkey::new(&pubkey_hex),
                        error = %e,
                        "BuilderOnly mode: builder failed, proposal will be missed"
                    );
                    return Err(BlockServiceError::BuilderOnly(format!(
                        "builder block production failed: {e}"
                    )));
                }
                if boost > 0 {
                    // The BN was asked to contact the builder relay (boost > 0).
                    // Tag the error as BuilderFailure so the coordinator records
                    // a miss on the circuit breaker (H-3).
                    error!(
                        slot = slot,
                        boost,
                        error = %e,
                        "Builder block production failed"
                    );
                    return Err(BlockServiceError::BuilderFailure(e.to_string()));
                }
                // boost == 0: pure local-execution path; BN failure is not a
                // builder-relay issue and must not trip the circuit breaker.
                error!(slot = slot, error = %e, "Block production failed");
                return Err(e);
            }
        };

        payload_deadline.mark("produce");
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(hook) = self.after_produce.lock().ok().and_then(|guard| guard.clone()) {
            hook();
        }
        self.discard_revoked_fences(&[&fence, capture_fence])?;

        // Sign and publish. The slot fork picks V4 or the ranked V3 list.
        // V4 rejects a blinded flag before signing; the shape is the bid
        // builder_index. Pre-Gloas signs the first candidate that passes
        // slot, proposer, and expected parents. Once a signature exists
        // that candidate is committed — no second sign and no re-produce.
        let signed = if fork >= ForkName::Gloas {
            let Produced::V4(response) = produced else {
                return Err(BlockServiceError::Parse(
                    "Gloas slot produced a pre-Gloas candidate list".to_string(),
                ));
            };
            record_produced_response(slot, &response, fork);
            self.sign_and_publish_v4(
                beacon,
                &response,
                slot,
                pubkey,
                validator,
                fork,
                modes,
                &mut payload_deadline,
                deadlines.publish,
                &fence,
                capture_fence,
            )
            .await
            .map(|(block_root, is_blinded, builder_path)| SignedProposal {
                block_root,
                is_blinded,
                builder_path,
                consensus_version: response.consensus_version,
                value_wei: response.execution_payload_value,
            })
        } else {
            let Produced::V3(candidates) = produced else {
                return Err(BlockServiceError::Parse(
                    "pre-Gloas slot produced a V4 block".to_string(),
                ));
            };
            self.sign_first_v3_candidate(
                beacon,
                candidates,
                slot,
                pubkey,
                validator,
                fork,
                modes,
                deadlines.publish,
                &fence,
                capture_fence,
                duty_fee,
            )
                .await
        }
        .map_err(|e| {
            if matches!(e, BlockServiceError::EnvelopeAfterPublish(_)) {
                error!(
                    slot = slot,
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    error = %e,
                    "Self-build envelope failed after block publish"
                );
            } else if rejected_before_publish(&e) {
                warn!(
                    slot = slot,
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    error = %e,
                    "Block response rejected before publication"
                );
            } else {
                error!(slot = slot, pubkey = %TruncatedPubkey::new(&pubkey_hex), error = %e, "Block publication failed");
            }
            e
        })?;

        info!(
            slot = slot,
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            block_root = %TruncatedRoot::new(&signed.block_root),
            is_blinded = signed.is_blinded,
            duration_ms = proposal_start.elapsed().as_millis() as u64,
            "Block publication success"
        );

        Ok(BlockProposalResult {
            slot,
            block_root: signed.block_root,
            is_blinded: signed.is_blinded,
            builder_path: signed.builder_path,
            consensus_version: signed.consensus_version,
            value_wei: signed.value_wei,
        })
    }

    /// Gloas V4 sign+publish. Self-build vs external bid is the bid `builder_index`.
    ///
    /// The mode check, the envelope/bid pairing, and the bid and envelope
    /// bindings all run before `sign_block_header`. A blinded flag is rejected
    /// here, same as pre-Gloas.
    #[allow(clippy::too_many_arguments)]
    async fn sign_and_publish_v4(
        &self,
        beacon: &dyn BeaconBlockClient,
        response: &ProduceBlockResponse,
        slot: Slot,
        pubkey: &PublicKey,
        validator: Option<&BlockResponseValidator>,
        fork: ForkName,
        modes: SelectionModes,
        payload_deadline: &mut PayloadDeadline,
        publish_deadline: Option<tokio::time::Instant>,
        fence: &beacon::DutyFence,
        capture_fence: &beacon::DutyFence,
    ) -> Result<(Root, bool, bool), BlockServiceError> {
        cross_check_consensus_version(&response.consensus_version, fork)?;
        reject_blinded_at_gloas(
            response.is_blinded,
            &response.consensus_version,
            slot,
            &self.fork_schedule,
        )?;
        let prepared = self.prepare_v4(response, slot, fork, modes)?;
        let GloasPrepared { block, block_ssz, envelope } = prepared;
        check_response_block(validator, slot, block.slot, block.proposer_index, block.parent_root)?;
        let (header, block_root) = gloas_header_and_root(&block)?;
        let self_build = envelope.is_some();
        self.discard_revoked_fences(&[fence, capture_fence])?;
        let sig = Self::under_admission(
            fence,
            self.signer.sign_block_header(
                &header,
                pubkey,
                &self.fork_schedule,
                &self.genesis_validators_root,
            ),
        )
        .instrument(tracing::info_span!("sign.block"))
        .await
        .map_err(|e| BlockServiceError::Signer(e.to_string()))?;
        payload_deadline.mark("sign_block");
        let builder_path = !self_build;
        let published = async {
            let builder_url =
                if envelope.is_some() { None } else { response.builder_url.as_deref() };
            if let Some(ref block_ssz) = block_ssz {
                let signed_ssz = beacon::ssz_deser::serialize_signed_beacon_block_ssz(
                    block_ssz,
                    &sig.to_bytes(),
                )
                .map_err(|e| BlockServiceError::Parse(e.to_string()))?;
                let publish = beacon
                    .publish_block_ssz(&signed_ssz, fork.as_ref(), false, builder_url)
                    .instrument(tracing::info_span!("beacon.publish_block"));
                publish_until(publish, publish_deadline, builder_path).await?;
            } else {
                let signed = eth_types::SignedBeaconBlock {
                    message: block,
                    signature: sig.to_bytes().to_vec(),
                };
                let publish = beacon
                    .publish_block(&signed, fork.as_ref(), builder_url)
                    .instrument(tracing::info_span!("beacon.publish_block"));
                publish_until(publish, publish_deadline, builder_path).await?;
            }
            payload_deadline.mark("publish_block");
            if let Some(envelope) = envelope {
                if let Err(e) = self
                    .sign_and_publish_envelope(
                        beacon,
                        response,
                        &envelope,
                        slot,
                        pubkey,
                        fork,
                        payload_deadline,
                        fence,
                        capture_fence,
                    )
                    .await
                {
                    return Err(BlockServiceError::EnvelopeAfterPublish(e.to_string()));
                }
            }
            Ok((block_root, false, builder_path))
        }
        .await;
        published.map_err(demote_post_sign)
    }

    /// The bid and envelope checks that `BnManager` also ran to select this block.
    fn prepare_v4(
        &self,
        response: &ProduceBlockResponse,
        slot: Slot,
        fork: ForkName,
        modes: SelectionModes,
    ) -> Result<GloasPrepared, BlockServiceError> {
        let checked =
            beacon::check_preparable(response, fork, constraint_for_mode(modes.effective));
        let prepared = match checked {
            Err(PrepareReject::Shape) => {
                // Builder-only rejects a self-build. Execution-only rejects a builder win.
                let shape = match modes.effective {
                    BlockSelectionMode::BuilderOnly => CandidateShape::SelfBuild,
                    _ => CandidateShape::BuilderWin,
                };
                enforce_mode_shape(&self.metrics, modes, shape)
                    .and(Err(BlockServiceError::Parse("shape constraint".to_string())))
            }
            other => map_prepare_reject(&self.metrics, other, slot, modes, response),
        }
        .map_err(|err| {
            warn!(slot, error = %err, "BN block response rejected");
            err
        })?;
        match &prepared.kind {
            PreparedKind::Gloas(gloas) => Ok(gloas.clone()),
            _ => Err(BlockServiceError::Parse("Gloas slot prepared a pre-Gloas block".to_string())),
        }
    }

    /// Self-build envelope: never before the block publish; same produce body.
    #[allow(clippy::too_many_arguments)]
    async fn sign_and_publish_envelope(
        &self,
        beacon: &dyn BeaconBlockClient,
        response: &ProduceBlockResponse,
        envelope: &GloasEnvelope,
        slot: Slot,
        pubkey: &PublicKey,
        fork: ForkName,
        payload_deadline: &mut PayloadDeadline,
        fence: &beacon::DutyFence,
        capture_fence: &beacon::DutyFence,
    ) -> Result<(), BlockServiceError> {
        if !response.payload_included {
            return Err(BlockServiceError::Parse(
                "envelope publish requires payload_included on the signed produce response"
                    .to_string(),
            ));
        }
        // The header scope ended when that future completed. Re-enter it, and
        // re-check the capture fence taken before produce.
        self.discard_revoked_fences(&[fence, capture_fence])?;
        let sig = Self::under_admission(
            fence,
            self.signer.sign_execution_payload_envelope_root(
                &envelope.root,
                slot,
                pubkey,
                &self.fork_schedule,
                &self.genesis_validators_root,
            ),
        )
        .instrument(tracing::info_span!("sign.envelope"))
        .await
        .map_err(|e| BlockServiceError::Signer(e.to_string()))?;
        payload_deadline.mark("sign_envelope");
        let signed = signed_envelope_wire(&envelope.body, &sig.to_bytes())?;
        let publish = beacon
            .publish_execution_payload_envelope(
                &signed,
                &envelope.blobs,
                &envelope.kzg_proofs,
                fork.as_ref(),
                None,
            )
            .instrument(tracing::info_span!("beacon.publish_execution_payload_envelope"))
            .await;
        payload_deadline.mark("publish_envelope");
        self.note_envelope_deadline(payload_deadline);
        publish
    }

    fn note_envelope_deadline(&self, payload_deadline: &PayloadDeadline) {
        let elapsed_ms = payload_deadline.elapsed_ms();
        let deadline_ms = payload_deadline.deadline_ms;
        let overrun_stage = payload_deadline.first_overrun_stage;
        if let Some(stage) = overrun_stage {
            warn!(
                elapsed_ms,
                deadline_ms, stage, "self-build envelope published after payload due"
            );
            self.metrics.proposals().with_label_values(&[proposal_outcome::ENVELOPE_LATE]).inc();
        }
        #[cfg(test)]
        if let Ok(mut slot) = self.envelope_deadline_note.lock() {
            *slot = Some(EnvelopeDeadlineNote { elapsed_ms, deadline_ms, overrun_stage });
        }
    }

    /// Walk pre-Gloas candidates. A prepare failure is logged once and skipped.
    /// The first candidate that prepares is signed and published. A signer or
    /// publish error returns immediately and does not try the next candidate.
    #[allow(clippy::too_many_arguments)]
    async fn sign_first_v3_candidate(
        &self,
        beacon: &dyn BeaconBlockClient,
        candidates: Vec<RankedBlock>,
        slot: Slot,
        pubkey: &PublicKey,
        validator: Option<&BlockResponseValidator>,
        fork: ForkName,
        modes: SelectionModes,
        publish_deadline: Option<tokio::time::Instant>,
        fence: &beacon::DutyFence,
        capture_fence: &beacon::DutyFence,
        expected_fee: Option<[u8; 20]>,
    ) -> Result<SignedProposal, BlockServiceError> {
        if candidates.is_empty() {
            return Err(BlockServiceError::Beacon(
                "produce_block_v3 returned no candidate".to_string(),
            ));
        }
        let mut last_error = None;
        let mut builder_only_error = None;
        for candidate in candidates {
            let response = &candidate.response;
            match self.prepare_v3(response, slot, validator, fork, modes) {
                Ok(prepared) => {
                    record_produced_response(slot, response, fork);
                    debug!(
                        slot = slot,
                        bn_index = candidate.bn_index,
                        is_blinded = response.is_blinded,
                        "Blinded/unblinded path chosen"
                    );
                    return self
                        .sign_and_publish_prepared(
                            beacon,
                            prepared,
                            slot,
                            pubkey,
                            publish_deadline,
                            fence,
                            capture_fence,
                            candidate.bn_index,
                            response,
                            expected_fee,
                        )
                        .await;
                }
                Err(err) => {
                    warn!(
                        slot,
                        bn_index = candidate.bn_index,
                        execution_payload_value =
                            response.execution_payload_value.as_deref().unwrap_or(""),
                        consensus_block_value =
                            response.consensus_block_value.as_deref().unwrap_or(""),
                        value_wei = block_value(response),
                        error = %err,
                        "BN block response rejected"
                    );
                    if matches!(err, BlockServiceError::BuilderOnly(_)) {
                        builder_only_error.get_or_insert(err);
                    } else {
                        last_error = Some(err);
                    }
                }
            }
        }
        if let Some(err) = builder_only_error {
            return Err(err);
        }
        match last_error {
            Some(err) => Err(err),
            None => {
                Err(BlockServiceError::Beacon("produce_block_v3 returned no candidate".to_string()))
            }
        }
    }
}

/// A signature already exists. Unsigned-rejection variants are relabeled so
/// the log does not say the block was rejected before publication.
fn demote_post_sign(err: BlockServiceError) -> BlockServiceError {
    if matches!(err, BlockServiceError::EnvelopeAfterPublish(_)) {
        return err;
    }
    if rejected_before_publish(&err) {
        BlockServiceError::Beacon(err.to_string())
    } else {
        err
    }
}

/// True when the duty was dropped before a block publish was attempted.
fn rejected_before_publish(err: &BlockServiceError) -> bool {
    matches!(
        err,
        BlockServiceError::ModeShapeMismatch { .. }
            | BlockServiceError::BuilderOnly(_)
            | BlockServiceError::SlotMismatch { .. }
            | BlockServiceError::Parse(_)
            | BlockServiceError::ProposerIndexMismatch { .. }
            | BlockServiceError::ParentRootMismatch { .. }
            | BlockServiceError::BlindedNotSupportedAtGloas { .. }
            | BlockServiceError::ConsensusVersionMismatch { .. }
            | BlockServiceError::UnknownSszConsensusVersion(_)
            | BlockServiceError::Gloas(_)
            | BlockServiceError::Unsupported(_)
    )
}

/// Warn and count a readable fee mismatch after the header signature succeeds.
///
/// A blinded block is skipped. An unreadable fee does not warn. A fee that
/// matches `expected` does not warn. The head of the ranked list is not
/// counted when a later candidate is the one that prepares. `expected` is the
/// fee on the produce duty.
#[allow(clippy::too_many_arguments)]
fn note_signed_fee_penalty(
    metrics: &BlockServiceMetrics,
    bn_index: usize,
    response: &ProduceBlockResponse,
    expected: [u8; 20],
    slot: Slot,
    proposer: u64,
    parent: &[u8; 32],
    fork: &str,
) {
    if response.is_blinded {
        return;
    }
    let Some(got) = execution_fee_address(response) else {
        return;
    };
    if got == expected {
        return;
    }
    warn!(
        slot,
        bn_index,
        proposer,
        parent = %hex_root(parent),
        fork,
        fee_expected = %hex_fee(&expected),
        fee_got = %hex_fee(&got),
        value_parse = %display_value_parse(response),
        "signing block with fee-recipient mismatch"
    );
    metrics.fee_recipient_penalty.inc();
}

fn hex_root(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Execution-payload fee recipient, when the signed block carries one.
///
/// JSON may put the address on `execution_payload.fee_recipient` or encode
/// the body as hex SSZ. SSZ responses decode the body the same way. A blinded
/// block, a Gloas body, and a body that does not decode are `None`.
fn execution_fee_address(response: &ProduceBlockResponse) -> Option<[u8; 20]> {
    if response.is_ssz {
        let bytes = response.ssz_bytes.as_deref()?;
        let format = ssz_block_format(false, &response.consensus_version).ok()?;
        let (block, _) =
            beacon::ssz_deser::deserialize_beacon_block_from_ssz(bytes, format).ok()?;
        return fee_from_body_ssz(&response.consensus_version, &block.body);
    }
    let block = eth_types::block_object(&response.data).ok()?;
    let body = block.get("body")?;
    if let Some(hex_body) = body.as_str() {
        let raw = decode_0x(hex_body)?;
        return fee_from_body_ssz(&response.consensus_version, &raw);
    }
    let text = body.get("execution_payload")?.get("fee_recipient")?.as_str()?;
    decode_fee(text)
}

fn fee_from_body_ssz(consensus_version: &str, body: &[u8]) -> Option<[u8; 20]> {
    let fork = ForkName::from_str(consensus_version).ok()?;
    match fork.body_layout()? {
        eth_types::BodyForkLayout::Deneb => eth_types::decode_beacon_block_body_deneb(body)
            .ok()
            .map(|decoded| decoded.execution_payload.fee_recipient),
        eth_types::BodyForkLayout::Electra => eth_types::decode_beacon_block_body_electra(body)
            .ok()
            .map(|decoded| decoded.execution_payload.fee_recipient),
        eth_types::BodyForkLayout::Gloas => None,
    }
}

fn decode_0x(text: &str) -> Option<Vec<u8>> {
    let hex_str = text.strip_prefix("0x").unwrap_or(text);
    hex::decode(hex_str).ok()
}

fn decode_fee(text: &str) -> Option<[u8; 20]> {
    let bytes = decode_0x(text)?;
    let address: [u8; 20] = bytes.try_into().ok()?;
    Some(address)
}

fn hex_fee(bytes: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(bytes))
}

impl<S: ValidatorSigner, B: BeaconBlockClient> BlockService<S, B> {
    /// Decode and check one pre-Gloas candidate. Does not sign.
    fn prepare_v3(
        &self,
        response: &ProduceBlockResponse,
        slot: Slot,
        validator: Option<&BlockResponseValidator>,
        fork: ForkName,
        modes: SelectionModes,
    ) -> Result<PreparedProposal, BlockServiceError> {
        reject_blinded_at_gloas(
            response.is_blinded,
            &response.consensus_version,
            slot,
            &self.fork_schedule,
        )?;
        reject_gloas_version_pre_gloas(&response.consensus_version, fork)?;
        // Every fork, not only Gloas: the header must name the slot fork
        // before the body is decoded or signed.
        cross_check_consensus_version(&response.consensus_version, fork)?;
        let shape =
            if response.is_blinded { CandidateShape::Blinded } else { CandidateShape::Unblinded };
        enforce_mode_shape(&self.metrics, modes, shape)?;
        // JSON calls `check_preparable(` before the arm builds the header.
        // SSZ slot-checks inside `prepare_ssz` first, then calls it there.
        if !response.is_ssz {
            map_prepare_reject(
                &self.metrics,
                beacon::prepare_check::check_preparable(
                    response,
                    fork,
                    constraint_for_mode(modes.effective),
                ),
                slot,
                modes,
                response,
            )?;
        }
        let (header, block_root, payload) = if response.is_ssz {
            prepare_ssz(&self.metrics, response, slot, validator, fork, modes)?
        } else if response.is_blinded {
            prepare_blinded(&self.metrics, response, slot, validator, fork, modes)?
        } else {
            prepare_full(&self.metrics, response, slot, validator, fork, modes)?
        };
        Ok(PreparedProposal {
            header,
            block_root,
            is_blinded: response.is_blinded,
            consensus_version: response.consensus_version.clone(),
            builder_url: response.builder_url.clone(),
            execution_payload_value: response.execution_payload_value.clone(),
            payload,
        })
    }

    /// Sign one prepared candidate and publish it. Any error is final.
    #[allow(clippy::too_many_arguments)]
    async fn sign_and_publish_prepared(
        &self,
        beacon: &dyn BeaconBlockClient,
        prepared: PreparedProposal,
        slot: Slot,
        pubkey: &PublicKey,
        publish_deadline: Option<tokio::time::Instant>,
        fence: &beacon::DutyFence,
        capture_fence: &beacon::DutyFence,
        bn_index: usize,
        response: &ProduceBlockResponse,
        expected_fee: Option<[u8; 20]>,
    ) -> Result<SignedProposal, BlockServiceError> {
        let sign_start = std::time::Instant::now();
        self.discard_revoked_fences(&[fence, capture_fence])?;
        let sig = Self::under_admission(
            fence,
            self.signer.sign_block_header(
                &prepared.header,
                pubkey,
                &self.fork_schedule,
                &self.genesis_validators_root,
            ),
        )
        .instrument(tracing::info_span!("sign.block"))
        .await
        .map_err(|e| BlockServiceError::Signer(e.to_string()))?;
        if let Some(expected) = expected_fee {
            note_signed_fee_penalty(
                &self.metrics,
                bn_index,
                response,
                expected,
                slot,
                prepared.header.proposer_index,
                &prepared.header.parent_root,
                &prepared.consensus_version,
            );
        }
        debug!(
            slot = slot,
            duration_ms = sign_start.elapsed().as_millis() as u64,
            "Block signing duration"
        );
        let signature = sig.to_bytes();
        let builder_path = prepared.is_blinded;
        let published = async {
            match prepared.payload {
                PreparedPayload::SszWhole(bytes) => {
                    let signed_ssz =
                        beacon::ssz_deser::serialize_signed_beacon_block_ssz(&bytes, &signature)
                            .map_err(|e| BlockServiceError::Parse(e.to_string()))?;
                    let publish = beacon
                        .publish_block_ssz(
                            &signed_ssz,
                            &prepared.consensus_version,
                            prepared.is_blinded,
                            prepared.builder_url.as_deref(),
                        )
                        .instrument(tracing::info_span!("beacon.publish_block"));
                    publish_until(publish, publish_deadline, builder_path).await?;
                }
                PreparedPayload::SszContents { block_ssz, kzg_proofs, blobs } => {
                    let signed_block = beacon::ssz_deser::serialize_signed_beacon_block_ssz(
                        &block_ssz, &signature,
                    )
                    .map_err(|e| BlockServiceError::Parse(e.to_string()))?;
                    let signed_ssz = beacon::ssz_deser::serialize_signed_block_contents_ssz(
                        &signed_block,
                        &kzg_proofs,
                        &blobs,
                    );
                    let publish = beacon
                        .publish_block_ssz(
                            &signed_ssz,
                            &prepared.consensus_version,
                            false,
                            prepared.builder_url.as_deref(),
                        )
                        .instrument(tracing::info_span!("beacon.publish_block"));
                    publish_until(publish, publish_deadline, builder_path).await?;
                    self.metrics
                        .blob_sidecars_published
                        .with_label_values(&[prepared.consensus_version.as_str()])
                        .inc();
                }
                PreparedPayload::JsonContents { block, kzg_proofs, blobs } => {
                    let layout = eth_types::body_fork_layout(&prepared.consensus_version)
                        .ok_or_else(|| {
                            BlockServiceError::Parse(format!(
                                "no JSON body layout for consensus version {}",
                                prepared.consensus_version
                            ))
                        })?;
                    let contents = signed_block_contents_json(
                        block,
                        signature.to_vec(),
                        kzg_proofs,
                        blobs,
                        layout,
                    )?;
                    let publish = beacon
                        .publish_block_contents(
                            &contents,
                            &prepared.consensus_version,
                            prepared.builder_url.as_deref(),
                        )
                        .instrument(tracing::info_span!("beacon.publish_block_contents"));
                    publish_until(publish, publish_deadline, builder_path).await?;
                    self.metrics
                        .blob_sidecars_published
                        .with_label_values(&[prepared.consensus_version.as_str()])
                        .inc();
                }
                PreparedPayload::Blinded(block) => {
                    let signed = eth_types::SignedBlindedBeaconBlock {
                        message: block,
                        signature: signature.to_vec(),
                    };
                    let publish = beacon
                        .publish_blinded_block(&signed, &prepared.consensus_version)
                        .instrument(tracing::info_span!("beacon.publish_block"));
                    publish_until(publish, publish_deadline, builder_path).await?;
                }
            }
            Ok(SignedProposal {
                block_root: prepared.block_root,
                is_blinded: prepared.is_blinded,
                builder_path,
                consensus_version: prepared.consensus_version,
                value_wei: prepared.execution_payload_value,
            })
        }
        .await;
        published.map_err(demote_post_sign)
    }
}

/// One pre-Gloas candidate after decode and duty checks, before the signer.
struct PreparedProposal {
    header: BeaconBlockHeaderFields,
    block_root: Root,
    is_blinded: bool,
    consensus_version: String,
    builder_url: Option<String>,
    execution_payload_value: Option<String>,
    payload: PreparedPayload,
}

enum PreparedPayload {
    /// Blinded SSZ: the whole unsigned block buffer.
    ///
    /// A pre-Deneb full SSZ body is not published through this variant.
    /// `ssz_block_format` selects `BeaconBlock`, then `full_body_layout`
    /// rejects that fork before a header is signed.
    SszWhole(Vec<u8>),
    /// Deneb+ `BlockContents` regions, copied out before the signature.
    SszContents {
        block_ssz: Vec<u8>,
        kzg_proofs: Vec<u8>,
        blobs: Vec<u8>,
    },
    /// Deneb+ `BlockContents`. A bare JSON block has no variant, so it cannot be signed.
    JsonContents {
        block: eth_types::BeaconBlock,
        kzg_proofs: Vec<Vec<u8>>,
        blobs: Vec<Vec<u8>>,
    },
    Blinded(eth_types::BlindedBeaconBlock),
}

/// Gloas returns one block. Pre-Gloas returns the ranked candidate list.
enum Produced {
    V4(ProduceBlockResponse),
    V3(Vec<RankedBlock>),
}

struct SignedProposal {
    block_root: Root,
    is_blinded: bool,
    builder_path: bool,
    consensus_version: String,
    value_wei: Option<String>,
}

fn duty_from_validator(
    checks: &BlockResponseValidator,
    fee_recipient: Option<[u8; 20]>,
    fork: ForkName,
    shape: ShapeConstraint,
) -> ProduceDuty {
    ProduceDuty {
        expected_proposer_index: checks.expected_proposer_index,
        expected_parent_root: checks
            .expected_parents
            .filter(|parents| !parents.closed)
            .map(|parents| parents.root),
        alternate_parent_root: checks
            .expected_parents
            .filter(|parents| !parents.closed)
            .and_then(|parents| parents.parent),
        parent_closed: checks.expected_parents.is_some_and(|parents| parents.closed),
        expected_fee_recipient: fee_recipient,
        expected_consensus_version: fork,
        shape,
    }
}

/// Pre-Gloas, a key that is not builder-enabled does not ask for a builder bid.
///
/// Max-profit and builder-always become execution-only: boost 0 and
/// [`ShapeConstraint::LocalOnly`]. Builder-only stays on the builder walk and
/// fails closed there. Gloas is unchanged: V4 `builders` already follow the store.
fn local_only_because_builder_flag_off(
    fork: ForkName,
    mode: BlockSelectionMode,
    builder_enabled: bool,
) -> bool {
    fork < ForkName::Gloas
        && !builder_enabled
        && matches!(mode, BlockSelectionMode::MaxProfit | BlockSelectionMode::BuilderAlways)
}

/// Max-profit and builder-always behave as execution-only while the breaker is tripped.
///
/// Builder-only is unchanged: the caller misses the slot before this runs.
/// Each mode has its own arm, so a new builder mode must choose here.
fn selection_effective_mode(mode: BlockSelectionMode, breaker_tripped: bool) -> BlockSelectionMode {
    match mode {
        BlockSelectionMode::MaxProfit | BlockSelectionMode::BuilderAlways => {
            if breaker_tripped {
                BlockSelectionMode::ExecutionOnly
            } else {
                mode
            }
        }
        BlockSelectionMode::ExecutionOnly | BlockSelectionMode::BuilderOnly => mode,
    }
}

/// True when a beacon node, or the relay behind it, made the error.
///
/// Only this kind of error on a builder attempt is a builder miss. A VC-side
/// parse or encode error, an admission error, a signer error, and a duty check
/// are not. Under builder-only a false miss can trip the breaker and miss each
/// later proposal of the epoch, so over-counting is not safe. Each variant has
/// its own arm, so a new variant must choose here.
fn is_beacon_node_error(err: &BlockServiceError) -> bool {
    match err {
        BlockServiceError::Beacon(_) => true,
        BlockServiceError::Signer(_)
        | BlockServiceError::Parse(_)
        | BlockServiceError::Admission(_)
        | BlockServiceError::SlotMismatch { .. }
        | BlockServiceError::BuilderOnly(_)
        | BlockServiceError::ModeShapeMismatch { .. }
        | BlockServiceError::BuilderFailure(_)
        | BlockServiceError::ProposerIndexMismatch { .. }
        | BlockServiceError::ParentRootMismatch { .. }
        | BlockServiceError::UnknownSszConsensusVersion(_)
        | BlockServiceError::BlindedNotSupportedAtGloas { .. }
        | BlockServiceError::ConsensusVersionMismatch { .. }
        | BlockServiceError::Gloas(_)
        | BlockServiceError::EnvelopeAfterPublish(_)
        | BlockServiceError::Unsupported(_) => false,
    }
}

/// A beacon-node error on a builder-path publish counts as a builder miss.
///
/// Every other error keeps its variant. See [`is_beacon_node_error`].
fn builder_publish_failure(err: BlockServiceError, builder_path: bool) -> BlockServiceError {
    if builder_path && is_beacon_node_error(&err) {
        BlockServiceError::BuilderFailure(err.to_string())
    } else {
        err
    }
}

/// Run one block publish, and stop it at `deadline`.
///
/// A publish still in flight at `deadline` is a beacon-node error. On the
/// builder path that error, and each other beacon-node error, is a builder miss.
///
/// A deadline that has passed when the publish starts is not armed. The relay
/// got no time, so the signed block still goes out, and only the caller's
/// outer timeout can stop it.
async fn publish_until(
    publish: impl std::future::Future<Output = Result<(), BlockServiceError>>,
    deadline: Option<tokio::time::Instant>,
    builder_path: bool,
) -> Result<(), BlockServiceError> {
    let armed = deadline.filter(|at| tokio::time::Instant::now() < *at);
    let result = match armed {
        Some(at) => tokio::time::timeout_at(at, publish).await.unwrap_or_else(|_| {
            Err(BlockServiceError::Beacon(
                "block publish still in flight at the publish deadline".to_string(),
            ))
        }),
        None => publish.await,
    };
    result.map_err(|err| builder_publish_failure(err, builder_path))
}

fn record_produced_response(slot: Slot, response: &ProduceBlockResponse, slot_fork: ForkName) {
    let span = tracing::Span::current();
    span.record("block.consensus_version", response.consensus_version.as_str());
    if let Some(value) = response.execution_payload_value.as_deref() {
        span.record("block.value_wei", value);
    }
    if slot_fork >= ForkName::Gloas {
        info!(
            slot = slot,
            fork = slot_fork.as_ref(),
            execution_payload_value = response.execution_payload_value.as_deref().unwrap_or("none"),
            "Block production response received"
        );
    } else {
        info!(
            slot = slot,
            is_blinded = response.is_blinded,
            execution_payload_value = response.execution_payload_value.as_deref().unwrap_or("none"),
            "Block production response received"
        );
        span.record("block.blinded", response.is_blinded);
    }
}

fn prepare_ssz(
    metrics: &BlockServiceMetrics,
    response: &ProduceBlockResponse,
    slot: Slot,
    validator: Option<&BlockResponseValidator>,
    fork: ForkName,
    modes: SelectionModes,
) -> Result<(BeaconBlockHeaderFields, Root, PreparedPayload), BlockServiceError> {
    let ssz_bytes = response
        .ssz_bytes
        .as_ref()
        .ok_or_else(|| BlockServiceError::Parse("SSZ response missing ssz_bytes".to_string()))?;
    let format = ssz_block_format(response.is_blinded, &response.consensus_version)?;
    let (got_slot, proposer, parent) = if response.is_blinded {
        let (block, _) =
            beacon::ssz_deser::deserialize_blinded_beacon_block_from_ssz(ssz_bytes, format)
                .map_err(|err| BlockServiceError::Parse(err.to_string()))?;
        (block.slot, block.proposer_index, block.parent_root)
    } else {
        let (block, _) = beacon::ssz_deser::deserialize_beacon_block_from_ssz(ssz_bytes, format)
            .map_err(|err| BlockServiceError::Parse(err.to_string()))?;
        (block.slot, block.proposer_index, block.parent_root)
    };
    validate_response_block(validator, slot, got_slot, proposer, parent)?;
    let prepared = map_prepare_reject(
        metrics,
        beacon::prepare_check::check_preparable(
            response,
            fork,
            constraint_for_mode(modes.effective),
        ),
        slot,
        modes,
        response,
    )?;
    header_from_prepared(response, prepared, slot)
}

fn prepare_full(
    metrics: &BlockServiceMetrics,
    response: &ProduceBlockResponse,
    slot: Slot,
    validator: Option<&BlockResponseValidator>,
    fork: ForkName,
    modes: SelectionModes,
) -> Result<(BeaconBlockHeaderFields, Root, PreparedPayload), BlockServiceError> {
    let prepared = map_prepare_reject(
        metrics,
        beacon::prepare_check::check_preparable(
            response,
            fork,
            constraint_for_mode(modes.effective),
        ),
        slot,
        modes,
        response,
    )?;
    let block = match &prepared.kind {
        beacon::prepare_check::PreparedKind::JsonFull(contents) => contents.block().clone(),
        _ => {
            return Err(BlockServiceError::Parse(
                "prepare kind was not a full JSON block".to_string(),
            ))
        }
    };
    validate_response_block(validator, slot, block.slot, block.proposer_index, block.parent_root)?;
    header_from_prepared(response, prepared, slot)
}

fn prepare_blinded(
    metrics: &BlockServiceMetrics,
    response: &ProduceBlockResponse,
    slot: Slot,
    validator: Option<&BlockResponseValidator>,
    fork: ForkName,
    modes: SelectionModes,
) -> Result<(BeaconBlockHeaderFields, Root, PreparedPayload), BlockServiceError> {
    let prepared = map_prepare_reject(
        metrics,
        beacon::prepare_check::check_preparable(
            response,
            fork,
            constraint_for_mode(modes.effective),
        ),
        slot,
        modes,
        response,
    )?;
    let block = match &prepared.kind {
        beacon::prepare_check::PreparedKind::JsonBlinded(block) => block.clone(),
        _ => {
            return Err(BlockServiceError::Parse(
                "prepare kind was not a blinded JSON block".to_string(),
            ))
        }
    };
    validate_response_block(validator, slot, block.slot, block.proposer_index, block.parent_root)?;
    header_from_prepared(response, prepared, slot)
}

fn map_prepare_reject(
    metrics: &BlockServiceMetrics,
    result: Result<Arc<beacon::prepare_check::Prepared>, beacon::PrepareReject>,
    slot: Slot,
    modes: SelectionModes,
    response: &ProduceBlockResponse,
) -> Result<Arc<beacon::prepare_check::Prepared>, BlockServiceError> {
    result.map_err(|err| match err {
        beacon::PrepareReject::BlindedAtGloas => {
            error!(
                slot = slot,
                consensus_version = %response.consensus_version,
                "Blinded block at Gloas — dropping duty"
            );
            BlockServiceError::BlindedNotSupportedAtGloas { slot }
        }
        beacon::PrepareReject::ConsensusVersion { expected, got } => {
            BlockServiceError::ConsensusVersionMismatch { expected, got }
        }
        beacon::PrepareReject::Shape => {
            let shape = if response.is_blinded {
                CandidateShape::Blinded
            } else {
                CandidateShape::Unblinded
            };
            match enforce_mode_shape(metrics, modes, shape) {
                Err(err) => err,
                Ok(()) => BlockServiceError::Parse(
                    "shape constraint rejected the blinded flag".to_string(),
                ),
            }
        }
        beacon::PrepareReject::UnknownSszVersion(version) => {
            BlockServiceError::UnknownSszConsensusVersion(version)
        }
        beacon::PrepareReject::Parse(message) => BlockServiceError::Parse(message),
        beacon::PrepareReject::Gloas(err) => BlockServiceError::Gloas(err),
    })
}

fn header_from_prepared(
    response: &ProduceBlockResponse,
    prepared: Arc<beacon::prepare_check::Prepared>,
    slot: Slot,
) -> Result<(BeaconBlockHeaderFields, Root, PreparedPayload), BlockServiceError> {
    // The memo keeps its reference, so this is the one copy the signer owns.
    let prepared = Arc::unwrap_or_clone(prepared);
    let block_root = prepared.block_root;
    match prepared.kind {
        beacon::prepare_check::PreparedKind::JsonFull(contents) => {
            let layout = full_body_layout(&response.consensus_version)?;
            let kzg_commitments = contents
                .blob_kzg_commitments(layout)
                .map_err(|err| BlockServiceError::Parse(err.to_string()))?;
            let eth_types::BlockContents::BlockAndBlobs { block, kzg_proofs, blobs } = contents
            else {
                return Err(BlockServiceError::Parse("bare JSON block is not signed".to_string()));
            };
            if kzg_commitments.len() != blobs.len() {
                warn!(
                    slot = slot,
                    kzg_in_body = kzg_commitments.len(),
                    blobs = blobs.len(),
                    "blob KZG commitment count mismatch — body inconsistent with blobs"
                );
            }
            let header = header_from_full(&block, layout)?;
            require_block_root_matches_header(&header, block_root)?;
            Ok((header, block_root, PreparedPayload::JsonContents { block, kzg_proofs, blobs }))
        }
        beacon::prepare_check::PreparedKind::JsonBlinded(block) => {
            let layout = blinded_body_layout(&response.consensus_version)?;
            let header = header_from_blinded(&block, layout)?;
            require_block_root_matches_header(&header, block_root)?;
            Ok((header, block_root, PreparedPayload::Blinded(block)))
        }
        beacon::prepare_check::PreparedKind::SszFull { block, block_ssz, kzg_proofs, blobs } => {
            let layout = full_body_layout(&response.consensus_version)?;
            let kzg_count = block
                .blob_kzg_count(layout)
                .map_err(|err| BlockServiceError::Parse(err.to_string()))?;
            let commitment_root = block
                .kzg_commitment_root(layout)
                .map_err(|err| BlockServiceError::Parse(err.to_string()))?;
            debug!(
                slot = slot,
                kzg_count = kzg_count,
                commitment_root = %TruncatedRoot::new(&commitment_root),
                "SSZ BlockContents: internal KZG commitment binding (ISSUE-4.3)"
            );
            let header = header_from_full(&block, layout)?;
            require_block_root_matches_header(&header, block_root)?;
            Ok((header, block_root, PreparedPayload::SszContents { block_ssz, kzg_proofs, blobs }))
        }
        beacon::prepare_check::PreparedKind::SszBlinded { block, ssz } => {
            let layout = blinded_body_layout(&response.consensus_version)?;
            let header = header_from_blinded(&block, layout)?;
            require_block_root_matches_header(&header, block_root)?;
            Ok((header, block_root, PreparedPayload::SszWhole(ssz)))
        }
        PreparedKind::Gloas(_) => {
            Err(BlockServiceError::Parse("pre-Gloas slot prepared a Gloas block".to_string()))
        }
    }
}

fn validate_response_block(
    validator: Option<&BlockResponseValidator>,
    slot: Slot,
    got_slot: Slot,
    proposer_index: u64,
    parent_root: Root,
) -> Result<(), BlockServiceError> {
    if got_slot != slot {
        return Err(BlockServiceError::SlotMismatch { requested: slot, got: got_slot });
    }
    if let Some(validator) = validator {
        validator.validate(proposer_index, parent_root)?;
    }
    Ok(())
}

/// [`check_mode_shape`], with builder-only rewritten to [`BlockServiceError::BuilderOnly`].
///
/// The coordinator records a builder miss only for `BuilderOnly` and
/// `BuilderFailure`. A shape rejection under builder-only stays on that path
/// and names the shape. Execution-only keeps [`BlockServiceError::ModeShapeMismatch`]
/// so a blinded response does not trip the breaker. The metric and the error
/// name the effective and the configured mode.
fn enforce_mode_shape(
    metrics: &BlockServiceMetrics,
    modes: SelectionModes,
    shape: CandidateShape,
) -> Result<(), BlockServiceError> {
    check_mode_shape(modes, shape).map_err(|err| {
        metrics
            .block_shape_rejections
            .with_label_values(&[
                &modes.effective.to_string(),
                &modes.configured.to_string(),
                &shape.to_string(),
            ])
            .inc();
        if modes.effective == BlockSelectionMode::BuilderOnly {
            BlockServiceError::BuilderOnly(format!(
                "response shape {shape} contradicts builder-only"
            ))
        } else {
            err
        }
    })
}

/// One pre-sign check for every produce arm that logs on its own.
///
/// Slot is compared to the duty first. Proposer index and parent root run only
/// when a validator is present (`propose_block_with_mode` passes `None`). A
/// rejection is logged at WARN and returned; the signer is not called.
/// The pre-Gloas candidate walk uses [`validate_response_block`] and logs once
/// itself, so this function is the V4 path.
fn check_response_block(
    validator: Option<&BlockResponseValidator>,
    slot: Slot,
    got_slot: Slot,
    proposer_index: u64,
    parent_root: Root,
) -> Result<(), BlockServiceError> {
    validate_response_block(validator, slot, got_slot, proposer_index, parent_root).map_err(|err| {
        warn!(slot, error = %err, "BN block response rejected");
        err
    })
}

/// Encode a signed block plus the produce-time arrays. The signed block is not published.
fn signed_block_contents_json(
    block: eth_types::BeaconBlock,
    signature: Vec<u8>,
    kzg_proofs: Vec<Vec<u8>>,
    blobs: Vec<Vec<u8>>,
    layout: eth_types::BodyForkLayout,
) -> Result<eth_types::SignedBlockContentsJson, BlockServiceError> {
    let signed = eth_types::SignedBeaconBlock { message: block, signature };
    eth_types::SignedBlockContentsJson::from_signed_block(&signed, kzg_proofs, blobs, layout)
        .map_err(|err| BlockServiceError::Parse(err.to_string()))
}

fn signed_envelope_wire(
    unsigned: &WireBody,
    signature: &[u8],
) -> Result<WireBody, BlockServiceError> {
    match unsigned {
        WireBody::Ssz(ssz) => {
            let framed = beacon::ssz_deser::serialize_signed_beacon_block_ssz(ssz, signature)
                .map_err(|e| BlockServiceError::Parse(e.to_string()))?;
            Ok(WireBody::Ssz(framed))
        }
        WireBody::Json(message) => Ok(WireBody::Json(serde_json::json!({
            "message": message,
            "signature": format!("0x{}", hex::encode(signature)),
        }))),
    }
}

/// Gloas header leaves + proposal root from the island, never Electra/Deneb HTR.
fn gloas_header_and_root(
    block: &eth_types::BeaconBlock,
) -> Result<(BeaconBlockHeaderFields, Root), BlockServiceError> {
    let body_root = eth_types::gloas_body_root(&block.body)?;
    let header = BeaconBlockHeaderFields {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root,
        body_ssz: block.body.clone(),
        is_blinded: false,
    };
    let block_root = eth_types::gloas_block_root(
        &eth_types::HeaderFields {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
        },
        &block.body,
    )?;
    // The signed header object root and the returned block root must match.
    if header.object_root() != block_root {
        return Err(BlockServiceError::Parse(
            "Gloas island block root diverged from header object_root".to_string(),
        ));
    }
    Ok((header, block_root))
}

fn header_from_full(
    block: &eth_types::BeaconBlock,
    layout: eth_types::BodyForkLayout,
) -> Result<BeaconBlockHeaderFields, BlockServiceError> {
    let body_root = eth_types::body_tree_hash_root_for_layout(&block.body, layout)
        .map(|h| h.0)
        .map_err(|e| BlockServiceError::Parse(format!("invalid block body for body leaf: {e}")))?;
    Ok(BeaconBlockHeaderFields {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root,
        body_ssz: block.body.clone(),
        is_blinded: false,
    })
}

/// Layout named by the header. Pre-Deneb has none; trial decoding is not used.
fn full_body_layout(
    consensus_version: &str,
) -> Result<eth_types::BodyForkLayout, BlockServiceError> {
    eth_types::body_fork_layout(consensus_version).ok_or_else(|| {
        BlockServiceError::Parse(format!(
            "full block body is unsupported for consensus version {consensus_version}"
        ))
    })
}

fn blinded_body_layout(
    consensus_version: &str,
) -> Result<eth_types::BodyForkLayout, BlockServiceError> {
    eth_types::body_fork_layout(consensus_version).ok_or_else(|| {
        BlockServiceError::Parse(format!(
            "JSON blinded block is unsupported for consensus version {consensus_version}"
        ))
    })
}

/// `tree_hash` 0.9 of the header must be the block root that was hashed.
fn require_block_root_matches_header(
    header: &BeaconBlockHeaderFields,
    block_root: Root,
) -> Result<(), BlockServiceError> {
    if header.object_root() != block_root {
        return Err(BlockServiceError::Parse(
            "block root diverged from header object_root".to_string(),
        ));
    }
    Ok(())
}

fn header_from_blinded(
    block: &eth_types::BlindedBeaconBlock,
    layout: eth_types::BodyForkLayout,
) -> Result<BeaconBlockHeaderFields, BlockServiceError> {
    let body_root = eth_types::blinded_body_tree_hash_root_for_layout(&block.body, layout)
        .map(|h| h.0)
        .map_err(|e| {
            BlockServiceError::Parse(format!("invalid blinded block body for body leaf: {e}"))
        })?;
    Ok(BeaconBlockHeaderFields {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root,
        body_ssz: block.body.clone(),
        is_blinded: true,
    })
}

/// Spec `hash_tree_root(BeaconBlock)` with the header's [`eth_types::BodyForkLayout`].
///
/// Tests compare this root to a header. Production signing uses the root from
/// [`beacon::prepare_check::Prepared`] and [`require_block_root_matches_header`].
#[cfg(test)]
fn compute_block_root_for_layout(
    block: &eth_types::BeaconBlock,
    layout: eth_types::BodyForkLayout,
) -> Result<Root, BlockServiceError> {
    block.try_tree_hash_root_for_layout(layout).map(|h| h.0).map_err(|e| {
        BlockServiceError::Parse(format!("invalid block body for tree_hash_root: {e}"))
    })
}

/// Auto-detect body fork. Tests only; production uses [`compute_block_root_for_layout`].
#[cfg(test)]
fn compute_block_root(block: &eth_types::BeaconBlock) -> Result<Root, BlockServiceError> {
    block.try_tree_hash_root().map(|h| h.0).map_err(|e| {
        BlockServiceError::Parse(format!("invalid block body for tree_hash_root: {e}"))
    })
}

/// Spec `hash_tree_root(BlindedBeaconBlock)` via typed Electra/Deneb body leaf (SEC-6c/6d).
///
/// **Production root path** for blinded proposal signing (prefer this over
/// `TreeHash::tree_hash_root`). Malformed body → [`BlockServiceError::Parse`].
#[cfg(test)]
fn compute_blinded_block_root(
    block: &eth_types::BlindedBeaconBlock,
) -> Result<Root, BlockServiceError> {
    block.try_tree_hash_root().map(|h| h.0).map_err(|e| {
        BlockServiceError::Parse(format!("invalid blinded block body for tree_hash_root: {e}"))
    })
}

/// Block root for the layout `consensus_version` names.
///
/// Tests compare this root to a blinded header. Production signing uses the
/// root from [`beacon::prepare_check::Prepared`].
#[cfg(test)]
fn compute_blinded_block_root_for_layout(
    block: &eth_types::BlindedBeaconBlock,
    layout: eth_types::BodyForkLayout,
) -> Result<Root, BlockServiceError> {
    block.try_tree_hash_root_for_layout(layout).map(|h| h.0).map_err(|e| {
        BlockServiceError::Parse(format!("invalid blinded block body for tree_hash_root: {e}"))
    })
}

/// Determines the SSZ wire format based on block type and consensus version.
///
/// - Blinded blocks are always raw `BeaconBlock` SSZ (all known forks).
/// - Unblinded Deneb/Electra/Fulu use `BlockContents` (block + kzg_proofs + blobs).
/// - Unblinded Gloas uses a named `BeaconBlock` arm (bare `SignedBeaconBlock`).
/// - Unknown versions fail closed — they must not inherit a layout.
fn ssz_block_format(
    is_blinded: bool,
    consensus_version: &str,
) -> Result<beacon::ssz_deser::SszBlockFormat, BlockServiceError> {
    use beacon::ssz_deser::SszBlockFormat;
    let fork = ForkName::from_str(consensus_version).map_err(|_| {
        BlockServiceError::UnknownSszConsensusVersion(consensus_version.to_string())
    })?;
    if is_blinded {
        return Ok(SszBlockFormat::BeaconBlock);
    }
    // Named Gloas arm is intentionally separate from pre-Deneb: a new fork
    // must not inherit BeaconBlock via a shared catch-all (issue 6.4).
    #[allow(clippy::match_same_arms)]
    let format = match fork {
        ForkName::Deneb | ForkName::Electra | ForkName::Fulu => SszBlockFormat::BlockContents,
        ForkName::Gloas => SszBlockFormat::BeaconBlock,
        ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix | ForkName::Capella => {
            SszBlockFormat::BeaconBlock
        }
    };
    Ok(format)
}

/// Blinded production is pre-Gloas only. Slot fork or `Eth-Consensus-Version`
/// of Gloas both fail closed so a mis-advertised header cannot sign blinded.
fn reject_blinded_at_gloas(
    is_blinded: bool,
    consensus_version: &str,
    slot: Slot,
    fork_schedule: &ForkSchedule,
) -> Result<(), BlockServiceError> {
    if !is_blinded {
        return Ok(());
    }
    let slot_fork = ForkName::from_epoch(slot / SLOTS_PER_EPOCH, fork_schedule);
    if slot_fork >= ForkName::Gloas || consensus_version == "gloas" {
        error!(slot = slot, consensus_version, "Blinded block at Gloas — dropping duty");
        return Err(BlockServiceError::BlindedNotSupportedAtGloas { slot });
    }
    Ok(())
}

/// Pre-Gloas slots must not Electra/Deneb-hash a Gloas-versioned body.
fn reject_gloas_version_pre_gloas(
    consensus_version: &str,
    slot_fork: ForkName,
) -> Result<(), BlockServiceError> {
    if slot_fork >= ForkName::Gloas {
        return Ok(());
    }
    if let Ok(got) = ForkName::from_str(consensus_version) {
        if got >= ForkName::Gloas {
            return Err(BlockServiceError::ConsensusVersionMismatch {
                expected: slot_fork.as_ref().to_string(),
                got: got.as_ref().to_string(),
            });
        }
    }
    Ok(())
}

/// Header-derived fork is a cross-check only: mismatch drops the duty unsigned.
fn cross_check_consensus_version(got: &str, expected: ForkName) -> Result<(), BlockServiceError> {
    match ForkName::from_str(got) {
        Ok(parsed) if parsed == expected => Ok(()),
        _ => Err(BlockServiceError::ConsensusVersionMismatch {
            expected: expected.as_ref().to_string(),
            got: got.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests;

//! consensus-spec-tests `tests/<preset>/gloas/networking/<handler>/pyspec_tests/<case>/` of the
//! gossip topics of `crates/gossip-validation`, in the format of
//! `tests/formats/networking/gossip_validation.md` at v1.7.0-beta.4:
//!
//! - `gossip_beacon_aggregate_and_proof` (topic `beacon_aggregate_and_proof`):
//!   `validate_beacon_aggregate_and_proof_gossip`.
//! - `gossip_beacon_attestation` (topic `beacon_attestation`): `validate_beacon_attestation_gossip`.
//! - `gossip_beacon_block` (topic `beacon_block`): `validate_beacon_block_gossip`.
//! - `gossip_data_column_sidecar` (topic `data_column_sidecar`):
//!   `validate_data_column_sidecar_gossip`.
//! - `gossip_execution_payload_bid` (topic `execution_payload_bid`):
//!   `validate_execution_payload_bid_gossip`.
//! - `gossip_execution_payload_envelope` (topic `execution_payload`):
//!   `validate_execution_payload_envelope_gossip`.
//! - `gossip_payload_attestation_message` (topic `payload_attestation_message`):
//!   `validate_payload_attestation_message_gossip`.
//! - `gossip_voluntary_exit`, `gossip_proposer_slashing` and `gossip_attester_slashing` (the topics
//!   `voluntary_exit`, `proposer_slashing` and `attester_slashing`): the functions of
//!   `gossip_validation::ops`.
//!
//! These are every topic that v1 validates, plus `execution_payload_bid` (the function only).
//! G8 `proposer_preferences` stays in `testing/skip.toml` until v1.1. An unknown topic fails
//! the run.
//!
//! A case holds `meta.yaml`, `state.ssz_snappy` (the anchor state), the block and message files
//! that `meta.yaml` names, an optional `config.yaml` and `manifest.yaml` (the suite checks it).
//! [`run`]:
//!
//! 1. checks the `config.yaml`, if the case has one, as the fork_choice runner does, and also
//!    `MAXIMUM_GOSSIP_CLOCK_DISPARITY`: a compared value that is missing or differs fails the
//!    case. The check reads only the values it compares, so another key, unknown or not, fails
//!    nothing. Its `GLOAS_FORK_EPOCH` is the fork epoch of the payload attestation checks.
//! 2. builds the store: `get_forkchoice_store` on the anchor state and the first entry of
//!    `blocks`, which is not state-transitioned (with no `blocks`, the anchor block of
//!    `get_store_from_state` of the pyspec helpers). Each later entry ticks the store to its
//!    slot and goes through `on_block` with the state transition of the fork_choice runner and the
//!    blob schedule of the case (`BlockImport`). An entry with `payload` then goes through
//!    `on_execution_payload_envelope`. An entry with `failed` or `pending` is seen with no
//!    post-state: [`GossipStore`] gives its block but no post-state of it. `finalized_checkpoint`
//!    replaces the finalized checkpoint of the store.
//! 3. validates each message in order with one `Seen`. The signature sets of a pending verdict
//!    go to the in-process BLS backend with the keys of the post-state of the block (an
//!    envelope) or of the head state (each other topic), or to no check for
//!    `bls_setting: 2`, and `Seen::resolve` gives the verdict. The KZG proofs of a column go to
//!    `crypto-kzg`, for each `bls_setting`. The category of the verdict must be `expected`:
//!    `valid` is ACCEPT, `ignore` IGNORE, `reject` REJECT. The format makes `reason`
//!    informational, so the runner does not compare it.
//!
//! An aggregate and an attestation read the state of their target, also for the keys of the
//! signatures. If the store gives none, because the target is more than one epoch after its block,
//! the runner keeps `store.checkpoint_states[target]` first, as `on_attestation` does. They also
//! read the `payload_status` of the `blocks` entries.
//!
//! Each input that the runner does not give fails the case: an unknown key of `meta.yaml`, of a
//! `blocks` or `messages` entry or of `finalized_checkpoint`, `payload_status` for a topic that
//! does not read it, a non-empty `seen_partial_data_column_headers`, `column_index` and `group_id`,
//! `subnet_id` for a topic other than `data_column_sidecar` and `beacon_attestation`, and
//! `current_time_ms` for an envelope or a slashing, whose validation takes no time. Thus a case
//! that needs more than the runner does cannot pass.
//!
//! An envelope whose payload withdrawals or execution request lists are longer than the bounds
//! of consensus-types does not decode. Decoded with the unbounded lists of the spec, it has the
//! verdict of `verify_execution_requests_limits` or of the withdrawal limit: REJECT. The format
//! lets a client check the conditions in any order, and the vectors fail only that condition. A
//! block past a limit of `verify_block_body_operation_limits` is the same.
//!
//! # The bid cases
//!
//! Their `messages` have three topics, and the prefix of the file name gives the topic of each. An
//! envelope goes through its validation, which adds its payload to `Seen`. **The proposer
//! preferences are not validated:** no function has that topic. The runner takes them as
//! `seen.proposer_preferences`, and fails if the case does not expect `valid`. So these cases prove
//! nothing about the `proposer_preferences` topic.
//!
//! Before each bid the runner advances the post-state of its parent to the slot of the bid, with
//! `finalized_checkpoint` as its finalized checkpoint: the format puts it also in "any state-based
//! finalized checkpoint view". The keys of the signature are of that state.

use crate::bls_backend::{
    backend_for, blob_schedule, bls_context, bls_setting, capella_fork_version, Bls, StateKeys,
};
use crate::config::ForkEpoch;
use crate::coverage::Reads;
use crate::fixture;
use crate::fork_choice::{
    check_store_config, decode, import_block, object, root, unsigned, Transition,
    MAINNET_SLOT_DURATION_MS, MINIMAL_SLOT_DURATION_MS,
};
use crate::kzg;
use crate::operations::SpecExecutionRequests;
use crate::plan::Case;
use consensus_types::common::{AttestationData, SingleAttestation};
use consensus_types::gloas::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconState, BlockAccessList,
    Checkpoint, DataColumnSidecar, Deposit, Eth1Data, ExecutionRequests, PayloadAttestation,
    PayloadAttestationMessage, ProposerPreferences, ProposerSlashing, SignedAggregateAndProof,
    SignedBLSToExecutionChange, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, SignedVoluntaryExit, SyncAggregate,
    Transaction, Withdrawal,
};
use consensus_types::primitives::{
    BLSSignature, BuilderIndex, Bytes32, Epoch, ExecutionAddress, Hash32, Root, Slot,
    ValidatorIndex, U256,
};
use consensus_types::{EthSpec, Mainnet, Minimal};
use crypto_kzg::{Bytes48, Cell, KzgError};
use fork_choice::{
    get_forkchoice_store, on_block, on_execution_payload_envelope, on_tick,
    store_target_checkpoint_state, StateProvider, Store,
};
use gossip_validation::{
    validate_attester_slashing_gossip, validate_beacon_aggregate_and_proof_gossip,
    validate_beacon_attestation_gossip, validate_beacon_block_gossip,
    validate_data_column_sidecar_gossip, validate_execution_payload_bid_gossip,
    validate_execution_payload_envelope_gossip, validate_payload_attestation_message_gossip,
    validate_proposer_slashing_gossip, validate_voluntary_exit_gossip, verify_block_limits,
    verify_execution_requests_limits, verify_withdrawals_limit, BodyOperationCounts, KzgProofSet,
    PayloadValidationStatus, RejectReason, RequestCounts, Seen, StoreView, Verdict,
    MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS,
};
use ssz::{BitVector, Decode};
use ssz_types::typenum::U0;
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use state_transition::caches::CommitteeCache;
use state_transition::{
    state_root, state_transition, BackendError, BlobSchedule, BlsContext, Preset, StfError,
};
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use tree_hash::TreeHash;
use yaml_rust2::Yaml;

/// The Gloas gossip handler directories that this runner runs.
pub const RUNNABLE: [&str; 10] = [
    "gossip_attester_slashing",
    "gossip_beacon_aggregate_and_proof",
    "gossip_beacon_attestation",
    "gossip_beacon_block",
    "gossip_data_column_sidecar",
    "gossip_execution_payload_bid",
    "gossip_execution_payload_envelope",
    "gossip_payload_attestation_message",
    "gossip_proposer_slashing",
    "gossip_voluntary_exit",
];

/// The Gloas gossip handler directories of v1.7.0-beta.4 that this runner does not run, and
/// that `testing/skip.toml` must skip: `crates/bn/gossip-validation` has no validation of their
/// topics.
pub const NOT_RUN: [&str; 5] = [
    "gossip_bls_to_execution_change",
    "gossip_partial_data_column_sidecar",
    "gossip_proposer_preferences",
    "gossip_sync_committee_contribution_and_proof",
    "gossip_sync_committee_message",
];

/// Whether this runner runs a Gloas gossip handler directory. `Err` for a directory that it
/// does not know: the suite fails setup on it, so a new handler gets a decision.
pub fn handler_runs(handler: &str) -> Result<bool, String> {
    if RUNNABLE.contains(&handler) {
        Ok(true)
    } else if NOT_RUN.contains(&handler) {
        Ok(false)
    } else {
        Err(format!(
            "unknown networking handler directory `{handler}`: classify it in crates/tools/spec-tests/src/gossip.rs"
        ))
    }
}

/// Whether this runner takes `handler` of `fork` and `preset`.
pub fn supported(fork: &str, preset: &str, handler: &str) -> bool {
    fork == "gloas" && matches!(preset, "minimal" | "mainnet") && handler_runs(handler) == Ok(true)
}

/// Runs one case. `Err` describes a failure.
pub fn run(reads: &Reads, case: &Case) -> Result<(), String> {
    let handler = &case.key.handler;
    if handler_runs(handler) != Ok(true) {
        return Err(format!("no gossip runner for handler {handler}"));
    }
    match case.key.preset.as_str() {
        "minimal" => run_case::<Minimal>(reads, case, MINIMAL_SLOT_DURATION_MS),
        "mainnet" => run_case::<Mainnet>(reads, case, MAINNET_SLOT_DURATION_MS),
        other => Err(format!("no gossip runner for preset {other}")),
    }
}

fn run_case<E: Preset>(reads: &Reads, case: &Case, slot_duration_ms: u64) -> Result<(), String> {
    let mut setup = setup::<E>(reads, case, slot_duration_ms)?;
    let mut seen = Seen::default();
    for (i, message) in std::mem::take(&mut setup.messages).iter().enumerate() {
        validate(reads, case, &mut setup, &mut seen, message)
            .map_err(|e| format!("messages[{i}]: {e}"))?;
    }
    Ok(())
}

/// The view of the store of a case for the gossip checks: the fork-choice store of the
/// imported blocks, the blocks that are seen with no post-state, and the finalized checkpoint
/// of `meta.yaml`.
pub struct GossipStore<E: Preset> {
    /// The store of the anchor and of each imported block of `blocks`.
    pub store: Store<E>,
    /// Each block of `blocks` with `failed` or `pending`: seen, with no post-state.
    pub unimported: HashMap<Root, BeaconBlock<E>>,
    /// `finalized_checkpoint` of `meta.yaml`, in place of the finalized checkpoint of the store.
    pub finalized_override: Option<Checkpoint>,
    /// `block_payload_statuses`: the `payload_status` of each entry of `blocks` that has one.
    pub payload_statuses: HashMap<Root, PayloadValidationStatus>,
    /// `execution_requests` of the `payload` of each entry of `blocks` that has one.
    pub requests: HashMap<Root, ExecutionRequests<E>>,
    /// The state of each bid, by its parent block and its slot.
    pub bid_states: HashMap<(Root, Slot), BeaconState<E>>,
}

impl<E: Preset> GossipStore<E> {
    /// `block_payload_statuses.get(root, PAYLOAD_STATUS_NOT_VALIDATED)`.
    fn payload_status(&self, root: Root) -> PayloadValidationStatus {
        let status = self.payload_statuses.get(&root).copied();
        status.unwrap_or(PayloadValidationStatus::NotValidated)
    }
}

impl<E: Preset> StoreView<E> for GossipStore<E> {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        StoreView::block(&self.store, root).or_else(|| self.unimported.get(&root))
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        StoreView::block_state(&self.store, root)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        self.finalized_override
            .as_ref()
            .unwrap_or_else(|| self.store.finalized_checkpoint())
    }

    fn genesis_time_ms(&self) -> u64 {
        self.store.genesis_time_ms()
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        self.store.slot_duration_ms()
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        StoreView::head_state(&self.store)
    }

    fn time_ms(&self) -> u64 {
        self.store.time_ms()
    }

    fn is_payload_verified(&self, root: Root) -> bool {
        StoreView::is_payload_verified(&self.store, root)
    }

    fn target_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        StoreView::target_state(&self.store, target)
    }

    fn committees(&self, state: &BeaconState<E>, epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        self.store.committees(state, epoch)
    }

    fn head(&self) -> Option<fork_choice::ForkChoiceNode> {
        StoreView::head(&self.store)
    }

    fn payload_timeliness_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        StoreView::payload_timeliness_vote(&self.store, root)
    }

    fn payload_data_availability_vote(&self, root: Root) -> Option<&[Option<bool>]> {
        StoreView::payload_data_availability_vote(&self.store, root)
    }

    fn execution_requests(&self, root: Root) -> Option<&ExecutionRequests<E>> {
        self.requests.get(&root)
    }

    fn bid_state(&self, root: Root, slot: Slot) -> Option<&BeaconState<E>> {
        self.bid_states.get(&(root, slot))
    }
}

/// The topic of a runnable handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Topic {
    AggregateAndProof,
    Attestation,
    BeaconBlock,
    DataColumnSidecar,
    ExecutionPayload,
    ExecutionPayloadBid,
    PayloadAttestationMessage,
    VoluntaryExit,
    ProposerSlashing,
    AttesterSlashing,
}

impl Topic {
    fn of(handler: &str) -> Result<Self, String> {
        match handler {
            "gossip_beacon_aggregate_and_proof" => Ok(Self::AggregateAndProof),
            "gossip_beacon_attestation" => Ok(Self::Attestation),
            "gossip_beacon_block" => Ok(Self::BeaconBlock),
            "gossip_data_column_sidecar" => Ok(Self::DataColumnSidecar),
            "gossip_execution_payload_envelope" => Ok(Self::ExecutionPayload),
            "gossip_execution_payload_bid" => Ok(Self::ExecutionPayloadBid),
            "gossip_payload_attestation_message" => Ok(Self::PayloadAttestationMessage),
            "gossip_voluntary_exit" => Ok(Self::VoluntaryExit),
            "gossip_proposer_slashing" => Ok(Self::ProposerSlashing),
            "gossip_attester_slashing" => Ok(Self::AttesterSlashing),
            other => Err(format!("no gossip runner for handler {other}")),
        }
    }

    /// The `topic` of `meta.yaml`.
    fn name(self) -> &'static str {
        match self {
            Self::AggregateAndProof => "beacon_aggregate_and_proof",
            Self::Attestation => "beacon_attestation",
            Self::BeaconBlock => "beacon_block",
            Self::DataColumnSidecar => "data_column_sidecar",
            Self::ExecutionPayload => "execution_payload",
            Self::ExecutionPayloadBid => "execution_payload_bid",
            Self::PayloadAttestationMessage => "payload_attestation_message",
            Self::VoluntaryExit => "voluntary_exit",
            Self::ProposerSlashing => "proposer_slashing",
            Self::AttesterSlashing => "attester_slashing",
        }
    }
}

/// A case after its setup: the store of its `blocks` and `finalized_checkpoint`, and what its
/// messages need.
struct Setup<E: Preset> {
    store: GossipStore<E>,
    topic: Topic,
    bls: Bls,
    /// `GLOAS_FORK_EPOCH` of the `config.yaml`, else `fork.epoch` of the anchor state.
    gloas_fork_epoch: Epoch,
    /// The Fulu and Gloas versions of the preset, with Gloas at [`Self::gloas_fork_epoch`].
    fork_schedule: consensus_types::ForkSchedule,
    /// `get_blob_parameters(epoch).max_blobs_per_block`.
    blob_schedule: Box<dyn BlobSchedule>,
    messages: Vec<Yaml>,
    /// `seen.proposer_preferences`, by `proposal_slot` and `dependent_root`.
    preferences: HashMap<(Slot, Root), ProposerPreferences>,
}

/// The keys of `meta.yaml` that the runner reads. `description` and `bls_setting` are the meta
/// tags of the pyspec.
const META_KEYS: [&str; 7] = [
    "topic",
    "blocks",
    "finalized_checkpoint",
    "seen_partial_data_column_headers",
    "messages",
    "bls_setting",
    "description",
];

fn setup<E: Preset>(reads: &Reads, case: &Case, slot_duration_ms: u64) -> Result<Setup<E>, String> {
    let file = |name: &str| case.file(name).ok_or_else(|| format!("case has no {name}"));
    let meta = fixture::load(reads, file("meta.yaml")?)?;
    only(&meta, &META_KEYS).map_err(|e| format!("meta.yaml: {e}"))?;
    let bls = bls_setting(reads, case)?;
    let topic = Topic::of(&case.key.handler)?;
    let named = fixture::field(&meta, "topic")?;
    if named.as_str() != Some(topic.name()) {
        return Err(format!(
            "meta.yaml: topic {named:?} is not `{}`",
            topic.name()
        ));
    }
    match &meta["seen_partial_data_column_headers"] {
        Yaml::BadValue => {}
        headers if fixture::list(headers).is_ok_and(<[Yaml]>::is_empty) => {}
        _ => return Err("meta.yaml: seen_partial_data_column_headers is not supported".into()),
    }
    let state: BeaconState<E> = decode(reads, file("state.ssz_snappy")?)?;
    let fork_epoch = state.fork.epoch;
    let disparity = [(
        "MAXIMUM_GOSSIP_CLOCK_DISPARITY",
        MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS,
    )];
    let gloas_fork_epoch =
        match check_store_config::<E>(reads, case, fork_epoch, slot_duration_ms, &disparity)? {
            ForkEpoch::Same => fork_epoch,
            ForkEpoch::Differs(epoch) => epoch,
        };
    let slot_duration = NonZeroU64::new(slot_duration_ms).ok_or("SLOT_DURATION_MS is zero")?;
    let blob_schedule = case_blob_schedule(reads, case)?;
    let provider = BlockImport {
        transition: Transition::new(&case.key.preset, bls),
        preset: &case.key.preset,
        bls,
        blob_schedule: &*blob_schedule,
    };
    let mut store = build_store(
        reads,
        case,
        &provider,
        state,
        &meta["blocks"],
        slot_duration,
    )?;
    let reads_status = matches!(topic, Topic::AggregateAndProof | Topic::Attestation);
    if !reads_status && !store.payload_statuses.is_empty() {
        let topic = topic.name();
        return Err(format!(
            "payload_status: the {topic} topic does not read it"
        ));
    }
    store.finalized_override = finalized_checkpoint::<E>(reads, case, &meta)?;
    let messages =
        fixture::list(fixture::field(&meta, "messages")?).map_err(|e| format!("messages: {e}"))?;
    if messages.is_empty() {
        return Err("meta.yaml: messages has no message".into());
    }
    Ok(Setup {
        store,
        topic,
        bls,
        gloas_fork_epoch,
        fork_schedule: spec_fork_schedule(&case.key.preset, gloas_fork_epoch)?,
        blob_schedule,
        messages: messages.to_vec(),
        preferences: HashMap::new(),
    })
}

/// The fork schedule of the spec config of `preset`, with Gloas at `gloas_fork_epoch`.
/// Fulu starts at epoch 0. The versions are those of `configs/{minimal,mainnet}.yaml`.
fn spec_fork_schedule(
    preset: &str,
    gloas_fork_epoch: Epoch,
) -> Result<consensus_types::ForkSchedule, String> {
    use network_config::ScheduledFork;
    let (fulu, gloas) = match preset {
        "minimal" => ([0x06, 0x00, 0x00, 0x01], [0x07, 0x00, 0x00, 0x01]),
        "mainnet" => ([0x06, 0x00, 0x00, 0x00], [0x07, 0x00, 0x00, 0x00]),
        other => return Err(format!("no fork versions for preset {other}")),
    };
    consensus_types::ForkSchedule::new(
        ScheduledFork {
            version: fulu,
            epoch: 0,
        },
        ScheduledFork {
            version: gloas,
            epoch: gloas_fork_epoch,
        },
    )
    .map_err(|e| format!("fork schedule: {e}"))
}

/// `get_blob_parameters(epoch).max_blobs_per_block` (`fulu/beacon-chain.md` L293-300) of the
/// `BLOB_SCHEDULE` and the `MAX_BLOBS_PER_BLOCK_ELECTRA` of the `config.yaml` of `case`. A case
/// with no `BLOB_SCHEDULE` entry has the schedule of its preset.
fn case_blob_schedule(reads: &Reads, case: &Case) -> Result<Box<dyn BlobSchedule>, String> {
    let preset = blob_schedule(&case.key.preset)?;
    let config = match case.file("config.yaml") {
        Some(path) => fixture::load(reads, path)?,
        None => Yaml::BadValue,
    };
    let Some(entries) = config["BLOB_SCHEDULE"].as_vec().filter(|e| !e.is_empty()) else {
        return Ok(Box::new(|epoch| preset.max_blobs_per_block(epoch)));
    };
    let value = |yaml: &Yaml, key: &str| {
        unsigned(&yaml[key]).ok_or_else(|| format!("config.yaml: {key} {:?}", yaml[key]))
    };
    let first = value(&config, "MAX_BLOBS_PER_BLOCK_ELECTRA")?;
    let mut schedule = entries
        .iter()
        .map(|entry| Ok((value(entry, "EPOCH")?, value(entry, "MAX_BLOBS_PER_BLOCK")?)))
        .collect::<Result<Vec<_>, String>>()?;
    schedule.sort_unstable();
    Ok(Box::new(move |epoch| {
        let entry = schedule.iter().rev().find(|(from, _)| *from <= epoch);
        entry.map_or(first, |(_, limit)| *limit)
    }))
}

/// The state transition of the `blocks` entries: [`Transition`] with the blob schedule of the
/// case in place of the one of its preset. A case can have a block with more blobs than the
/// preset allows: `gossip_data_column_sidecar__valid` has 15 in minimal, and its `config.yaml`
/// allows 15 (`BLOB_SCHEDULE`), while `configs/minimal.yaml` allows 9.
struct BlockImport<'a> {
    /// For all that reads no blob limit.
    transition: Transition<'a>,
    preset: &'a str,
    bls: Bls,
    blob_schedule: &'a dyn BlobSchedule,
}

impl<E: Preset> StateProvider<E> for BlockImport<'_> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        signed_block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        // The keys of the state at the slot of the block: an epoch boundary on the way can add
        // some. If the slots fail, `state_transition` fails on them in the same way.
        let mut at_slot = state.clone();
        let advanced = self.process_slots(&mut at_slot, signed_block.message.slot);
        let keys = StateKeys::new(if advanced.is_ok() { &at_slot } else { &*state });
        let preset = bls_context(self.preset, backend_for(self.bls, &keys))
            .map_err(|e| StfError::SignatureBackend(BackendError(e)))?;
        let bls = BlsContext {
            blob_schedule: self.blob_schedule,
            ..preset
        };
        state_transition(state, signed_block, true, &bls)
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        self.transition.process_slots(state, slot)
    }
}

/// `Err` naming the first key of the mapping `map` that is not in `known`.
fn only(map: &Yaml, known: &[&str]) -> Result<(), String> {
    let map = map
        .as_hash()
        .ok_or_else(|| format!("expected a mapping, got {map:?}"))?;
    match map
        .keys()
        .find(|k| !k.as_str().is_some_and(|k| known.contains(&k)))
    {
        Some(k) => Err(format!("unsupported key `{}`", k.as_str().unwrap_or("?"))),
        None => Ok(()),
    }
}

/// The store of `blocks` on the anchor `state` (see the module docs).
fn build_store<E: Preset>(
    reads: &Reads,
    case: &Case,
    provider: &BlockImport<'_>,
    state: BeaconState<E>,
    blocks: &Yaml,
    slot_duration: NonZeroU64,
) -> Result<GossipStore<E>, String> {
    let entries = match blocks {
        Yaml::BadValue => &[][..],
        blocks => fixture::list(blocks).map_err(|e| format!("blocks: {e}"))?,
    };
    let entries = entries
        .iter()
        .enumerate()
        .map(|(i, entry)| BlockEntry::of(entry).map_err(|e| format!("blocks[{i}]: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let anchor = match entries.first() {
        Some(entry) if entry.unimported => {
            return Err("blocks[0]: the anchor block cannot be failed or pending".into())
        }
        Some(entry) => object::<SignedBeaconBlock<E>>(reads, case, entry.block)?.message,
        None => anchor_block(&state)?,
    };
    let store = get_forkchoice_store(state, anchor, slot_duration)
        .map_err(|e| format!("get_forkchoice_store: {e}"))?;
    let mut gossip = GossipStore {
        store,
        unimported: HashMap::new(),
        finalized_override: None,
        payload_statuses: HashMap::new(),
        requests: HashMap::new(),
        bid_states: HashMap::new(),
    };
    for (i, entry) in entries.iter().enumerate() {
        add_block(reads, case, &mut gossip, provider, entry, i > 0)
            .map_err(|e| format!("blocks[{i}]: {e}"))?;
    }
    Ok(gossip)
}

/// One entry of `blocks`.
struct BlockEntry<'y> {
    /// The name of the block file.
    block: &'y Yaml,
    /// `failed` or `pending`: the block is seen, and not imported.
    unimported: bool,
    /// The name of the envelope file of the block.
    payload: Option<&'y Yaml>,
    /// The verdict of the execution layer on the payload.
    payload_status: Option<PayloadValidationStatus>,
}

impl<'y> BlockEntry<'y> {
    fn of(entry: &'y Yaml) -> Result<Self, String> {
        only(
            entry,
            &["block", "failed", "pending", "payload", "payload_status"],
        )?;
        let payload_status = match (&entry["payload_status"], entry["payload_status"].as_str()) {
            (Yaml::BadValue, _) => None,
            (_, Some("VALID")) => Some(PayloadValidationStatus::Valid),
            (_, Some("NOT_VALIDATED")) => Some(PayloadValidationStatus::NotValidated),
            (_, Some("INVALIDATED")) => Some(PayloadValidationStatus::Invalidated),
            (other, _) => return Err(format!("payload_status: unknown status {other:?}")),
        };
        let flag = |key: &str| match &entry[key] {
            Yaml::BadValue => Ok(false),
            value => fixture::boolean(value).map_err(|e| format!("{key}: {e}")),
        };
        let (failed, pending) = (flag("failed")?, flag("pending")?);
        let payload = Some(&entry["payload"]).filter(|p| !p.is_badvalue());
        if (failed || pending) && payload.is_some() {
            return Err("a failed or pending block cannot have a payload".into());
        }
        Ok(Self {
            block: fixture::field(entry, "block")?,
            unimported: failed || pending,
            payload,
            payload_status,
        })
    }
}

/// Adds the block of `entry` to `store`: as seen with no post-state if it is failed or
/// pending, else through `on_tick` and `on_block` if `import` (each entry but the anchor).
/// Then its payload, if it has one.
fn add_block<E: Preset>(
    reads: &Reads,
    case: &Case,
    store: &mut GossipStore<E>,
    provider: &BlockImport<'_>,
    entry: &BlockEntry<'_>,
    import: bool,
) -> Result<(), String> {
    let signed: SignedBeaconBlock<E> = object(reads, case, entry.block)?;
    let root = signed.message.tree_hash_root();
    if let Some(status) = entry.payload_status {
        store.payload_statuses.insert(root, status);
    }
    if entry.unimported {
        store.unimported.insert(root, signed.message);
        return Ok(());
    }
    let fc = &mut store.store;
    if import {
        let slot_time = signed
            .message
            .slot
            .checked_mul(fc.slot_duration_ms().get())
            .and_then(|ms| ms.checked_add(fc.genesis_time_ms()))
            .ok_or("the time of the block slot overflows")?;
        if fc.time_ms() < slot_time {
            on_tick(fc, slot_time).map_err(|e| format!("on_tick: {e}"))?;
        }
        let name = entry.block.as_str().unwrap_or_default();
        on_block(fc, provider, &signed).map_err(|e| format!("on_block refused {name}: {e}"))?;
        // The store has the block now, so this adds only its attestations, slashings and votes.
        import_block(fc, &provider.transition, &signed, name, true, false)?;
    }
    if let Some(payload) = entry.payload {
        let envelope: SignedExecutionPayloadEnvelope<E> = object(reads, case, payload)?;
        if envelope.message.beacon_block_root != root {
            return Err(format!(
                "the payload is for another block than {root}: {}",
                envelope.message.beacon_block_root
            ));
        }
        on_execution_payload_envelope(fc, &provider.transition, &envelope)
            .map_err(|e| format!("on_execution_payload_envelope refused the payload: {e}"))?;
        store
            .requests
            .insert(root, envelope.message.execution_requests);
    }
    Ok(())
}

/// The anchor block of `get_store_from_state` of the pyspec helpers: a default block with the
/// slot and the root of `state`, and its committed bid.
fn anchor_block<E: Preset>(state: &BeaconState<E>) -> Result<BeaconBlock<E>, String> {
    let body = BeaconBlockBody {
        randao_reveal: [0; 96],
        eth1_data: Eth1Data {
            deposit_root: Root::ZERO,
            deposit_count: 0,
            block_hash: Root::ZERO,
        },
        graffiti: Bytes32::ZERO,
        proposer_slashings: Default::default(),
        attester_slashings: Default::default(),
        attestations: Default::default(),
        deposits: Default::default(),
        voluntary_exits: Default::default(),
        sync_aggregate: SyncAggregate {
            sync_committee_bits: BitVector::new(),
            sync_committee_signature: [0; 96],
        },
        bls_to_execution_changes: Default::default(),
        signed_execution_payload_bid: SignedExecutionPayloadBid {
            message: state.latest_execution_payload_bid.clone(),
            signature: [0; 96],
        },
        payload_attestations: Default::default(),
        parent_execution_requests: ExecutionRequests {
            deposits: Default::default(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
        },
    };
    let mut state = state.clone();
    Ok(BeaconBlock {
        slot: state.slot,
        proposer_index: 0,
        parent_root: Root::ZERO,
        state_root: state_root(&mut state).map_err(|e| format!("anchor state root: {e}"))?,
        body,
    })
}

/// `finalized_checkpoint` of `meta`, if it has one: `epoch` and either `root` or the root of
/// the block of the file `block`.
fn finalized_checkpoint<E: Preset>(
    reads: &Reads,
    case: &Case,
    meta: &Yaml,
) -> Result<Option<Checkpoint>, String> {
    let checkpoint = &meta["finalized_checkpoint"];
    if checkpoint.is_badvalue() {
        return Ok(None);
    }
    let parse = || {
        only(checkpoint, &["epoch", "root", "block"])?;
        let epoch = fixture::field(checkpoint, "epoch")?;
        let epoch = unsigned(epoch).ok_or_else(|| format!("epoch {epoch:?} is not an epoch"))?;
        let root = match (&checkpoint["root"], &checkpoint["block"]) {
            (value, Yaml::BadValue) if !value.is_badvalue() => {
                root(value).ok_or_else(|| format!("root {value:?} is not a root"))?
            }
            (Yaml::BadValue, block) if !block.is_badvalue() => {
                let block: SignedBeaconBlock<E> = object(reads, case, block)?;
                block.message.tree_hash_root()
            }
            _ => return Err("needs exactly one of root or block".into()),
        };
        Ok(Checkpoint { epoch, root })
    };
    parse()
        .map(Some)
        .map_err(|e: String| format!("finalized_checkpoint: {e}"))
}

/// The keys of a message of `messages` that the runner reads.
const MESSAGE_KEYS: [&str; 5] = [
    "subnet_id",
    "current_time_ms",
    "message",
    "expected",
    "reason",
];

/// Validates one message of `messages`, and compares the verdict with `expected`.
fn validate<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &mut Setup<E>,
    seen: &mut Seen,
    entry: &Yaml,
) -> Result<(), String> {
    for key in ["column_index", "group_id"] {
        if !entry[key].is_badvalue() {
            return Err(format!(
                "`{key}` is not supported: no runnable topic takes it"
            ));
        }
    }
    only(entry, &MESSAGE_KEYS)?;
    let want = match fixture::field(entry, "expected")?.as_str() {
        Some(want @ ("valid" | "ignore" | "reject")) => want,
        other => return Err(format!("expected: unknown result {other:?}")),
    };
    let number = |key: &str| match &entry[key] {
        Yaml::BadValue => Ok(None),
        value => unsigned(value)
            .map(Some)
            .ok_or_else(|| format!("{key} {value:?}")),
    };
    let (time, subnet) = (number("current_time_ms")?, number("subnet_id")?);
    let takes_subnet = matches!(setup.topic, Topic::DataColumnSidecar | Topic::Attestation);
    if subnet.is_some() && !takes_subnet {
        let topic = setup.topic.name();
        return Err(format!("subnet_id: the {topic} topic takes no subnet"));
    }
    let name = fixture::field(entry, "message")?;
    let file = name.as_str().unwrap_or_default();
    let topic = match setup.topic {
        Topic::ExecutionPayloadBid if file.starts_with("proposer_preferences_") => {
            if want != "valid" || time.is_none() {
                return Err("the proposer preferences need a time and `expected: valid`".into());
            }
            let preferences = object::<SignedProposerPreferences>(reads, case, name)?.message;
            let key = (preferences.proposal_slot, preferences.dependent_root);
            setup.preferences.insert(key, preferences);
            return Ok(());
        }
        Topic::ExecutionPayloadBid if file.starts_with("execution_payload_envelope_") => {
            Topic::ExecutionPayload
        }
        Topic::ExecutionPayloadBid if !file.starts_with("execution_payload_bid_") => {
            return Err(format!("no topic of a bid case has the message {name:?}"));
        }
        topic => topic,
    };
    let store = &setup.store;
    let verdict = match (topic, time) {
        (Topic::AggregateAndProof, Some(time)) => {
            aggregate_verdict(reads, case, setup, seen, name, time)?
        }
        (Topic::Attestation, Some(time)) => {
            let subnet = subnet.ok_or("missing `subnet_id`")?;
            attestation_verdict(reads, case, setup, seen, name, (time, subnet))?
        }
        (Topic::BeaconBlock, Some(time)) => block_verdict(reads, case, setup, seen, name, time)?,
        (Topic::DataColumnSidecar, Some(time)) => {
            let subnet = subnet.ok_or("missing `subnet_id`")?;
            let sidecar: DataColumnSidecar<E> = object(reads, case, name)?;
            match validate_data_column_sidecar_gossip(seen, store, &sidecar, time, subnet) {
                Ok(pending) => {
                    let proofs = kzg_proofs_are_valid(&pending.kzg_set)?;
                    seen.resolve(pending.seen_key, Ok(proofs))
                }
                Err(failure) => failure.into(),
            }
        }
        (Topic::ExecutionPayload, None) => envelope_verdict(reads, case, setup, seen, name)?,
        (Topic::ExecutionPayloadBid, Some(time)) => {
            bid_verdict(reads, case, setup, seen, name, time)?
        }
        (Topic::PayloadAttestationMessage, Some(time)) => {
            let message: PayloadAttestationMessage = object(reads, case, name)?;
            let epoch = setup.gloas_fork_epoch;
            let verdict =
                validate_payload_attestation_message_gossip(seen, store, &message, time, epoch);
            resolve_with_head_keys(setup, seen, verdict)?
        }
        (Topic::VoluntaryExit, Some(time)) => {
            let exit: SignedVoluntaryExit = object(reads, case, name)?;
            let capella = capella_fork_version(&case.key.preset)?;
            let verdict = validate_voluntary_exit_gossip(seen, store, &exit, time, capella);
            resolve_with_head_keys(setup, seen, verdict)?
        }
        (Topic::ProposerSlashing, None) => {
            let slashing: ProposerSlashing = object(reads, case, name)?;
            let verdict =
                validate_proposer_slashing_gossip(seen, store, &slashing, &setup.fork_schedule);
            resolve_with_head_keys(setup, seen, verdict)?
        }
        (Topic::AttesterSlashing, None) => {
            let slashing: AttesterSlashing<E> = object(reads, case, name)?;
            let verdict =
                validate_attester_slashing_gossip(seen, store, &slashing, &setup.fork_schedule);
            resolve_with_head_keys(setup, seen, verdict)?
        }
        (
            topic @ (Topic::ExecutionPayload | Topic::ProposerSlashing | Topic::AttesterSlashing),
            Some(_),
        ) => {
            let topic = topic.name();
            return Err(format!("current_time_ms: the {topic} topic takes no time"));
        }
        (
            Topic::AggregateAndProof
            | Topic::Attestation
            | Topic::BeaconBlock
            | Topic::DataColumnSidecar
            | Topic::ExecutionPayloadBid
            | Topic::PayloadAttestationMessage
            | Topic::VoluntaryExit,
            None,
        ) => return Err("missing `current_time_ms`".into()),
    };
    let got = match verdict {
        Verdict::Accept => "valid",
        Verdict::Ignore(_) => "ignore",
        Verdict::Reject(_) => "reject",
        Verdict::Pending { .. } => "pending",
    };
    if got == want {
        Ok(())
    } else {
        Err(format!("got {verdict:?}, but the vector expects {want}"))
    }
}

/// `verify_cell_kzg_proof_batch` of `set`. A commitment or a proof that is no point of the curve is
/// not valid. Lists that do not match are no verdict on the column: the validation refuses them.
fn kzg_proofs_are_valid<E: Preset>(set: &KzgProofSet<'_, E>) -> Result<bool, String> {
    let points = |points: &[[u8; 48]]| points.iter().map(|p| Bytes48::new(*p)).collect::<Vec<_>>();
    let cells = set
        .cells()
        .iter()
        .map(|cell| cell[..].try_into().map(Cell::new))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cell: {e}"))?;
    let (commitments, proofs) = (points(set.commitments()), points(set.proofs()));
    let setup = kzg::setup()?;
    match setup.verify_cell_kzg_proof_batch(&commitments, set.cell_indices(), &cells, &proofs) {
        Ok(valid) => Ok(valid),
        Err(KzgError::Backend(_)) => Ok(false),
        Err(e) => Err(format!("verify_cell_kzg_proof_batch: {e}")),
    }
}

/// The verdict of the aggregate of the file `name` at `time`, after `Seen::resolve` for a pending
/// verdict.
fn aggregate_verdict<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &mut Setup<E>,
    seen: &mut Seen,
    name: &Yaml,
    time: u64,
) -> Result<Verdict, String> {
    let message: SignedAggregateAndProof<E> = object(reads, case, name)?;
    let data = &message.message.aggregate.data;
    keep_target_state(case, setup, data)?;
    let store = &setup.store;
    let status = |root| store.payload_status(root);
    let verdict = validate_beacon_aggregate_and_proof_gossip(seen, store, &message, time, &status);
    resolve_with_keys_of(setup.bls, seen, verdict, || {
        let state = store.target_state(&data.target);
        state.ok_or("the store has no state of the target")
    })
}

/// The verdict of the attestation of the file `name`, which came at `time` on `subnet`, after
/// `Seen::resolve` for a pending verdict.
fn attestation_verdict<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &mut Setup<E>,
    seen: &mut Seen,
    name: &Yaml,
    (time, subnet): (u64, u64),
) -> Result<Verdict, String> {
    let message: SingleAttestation = object(reads, case, name)?;
    keep_target_state(case, setup, &message.data)?;
    let store = &setup.store;
    let status = |root| store.payload_status(root);
    let verdict = validate_beacon_attestation_gossip(seen, store, &message, time, subnet, &status);
    resolve_with_keys_of(setup.bls, seen, verdict, || {
        let state = store.target_state(&message.data.target);
        state.ok_or("the store has no state of the target")
    })
}

/// Keeps the state of the target of `data` in the store of `setup`, if its block has a post-state
/// that does not serve the target epoch (see the module docs).
fn keep_target_state<E: Preset>(
    case: &Case,
    setup: &mut Setup<E>,
    data: &AttestationData,
) -> Result<(), String> {
    let target = &data.target;
    // Another target epoch is REJECT before anything reads the state.
    if E::epoch_at_slot(data.slot) != target.epoch {
        return Ok(());
    }
    let store = &mut setup.store;
    if store.target_state(target).is_some() || store.block_state(target.root).is_none() {
        return Ok(());
    }
    let provider = Transition::new(&case.key.preset, setup.bls);
    store_target_checkpoint_state(&mut store.store, &provider, target)
        .map_err(|e| format!("store_target_checkpoint_state: {e}"))
}

/// The verdict of the bid of the file `name` at `time`, after `Seen::resolve` for a pending verdict
/// (see the module docs).
fn bid_verdict<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &mut Setup<E>,
    seen: &mut Seen,
    name: &Yaml,
    time: u64,
) -> Result<Verdict, String> {
    let signed: SignedExecutionPayloadBid<E> = object(reads, case, name)?;
    let bid = &signed.message;
    let root = bid.parent_block_root;
    let post = setup.store.block_state(root).cloned();
    if let Some(mut state) = post.filter(|state| state.slot < bid.slot) {
        if let Some(checkpoint) = &setup.store.finalized_override {
            state.finalized_checkpoint = checkpoint.clone();
        }
        let transition = Transition::new(&case.key.preset, setup.bls);
        transition
            .process_slots(&mut state, bid.slot)
            .map_err(|e| format!("process_slots: {e}"))?;
        setup.store.bid_states.insert((root, bid.slot), state);
    }
    let store = &setup.store;
    let verdict = validate_execution_payload_bid_gossip(
        seen,
        store,
        &signed,
        time,
        &*setup.blob_schedule,
        &|slot, root| setup.preferences.get(&(slot, root)).cloned(),
    );
    resolve_with_keys_of(setup.bls, seen, verdict, || {
        store
            .bid_state(root, bid.slot)
            .ok_or("the store has no state of the bid")
    })
}

/// The verdict of the block of the file `name` at `time`, after `Seen::resolve` for a pending
/// verdict.
fn block_verdict<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &Setup<E>,
    seen: &mut Seen,
    name: &Yaml,
    time: u64,
) -> Result<Verdict, String> {
    let signed: SignedBeaconBlock<E> = match object(reads, case, name) {
        Ok(signed) => signed,
        Err(e) => {
            let spec = object(reads, case, name).map_err(|_| e.clone())?;
            return block_past_limits::<E>(spec).map(Verdict::Reject).ok_or(e);
        }
    };
    let (store, blobs) = (&setup.store, &*setup.blob_schedule);
    let verdict = validate_beacon_block_gossip(seen, store, &signed, time, blobs);
    resolve_with_head_keys(setup, seen, verdict)
}

/// `verdict`, after `Seen::resolve` with the keys of the head state for a pending one.
fn resolve_with_head_keys<E: Preset>(
    setup: &Setup<E>,
    seen: &mut Seen,
    verdict: Verdict,
) -> Result<Verdict, String> {
    resolve_with_keys_of(setup.bls, seen, verdict, || {
        let state = setup.store.head_state();
        state.ok_or("the store has no head state")
    })
}

/// `verdict`, after `Seen::resolve` with the keys of `state` for a pending one.
fn resolve_with_keys_of<'s, E: Preset>(
    bls: Bls,
    seen: &mut Seen,
    verdict: Verdict,
    state: impl FnOnce() -> Result<&'s BeaconState<E>, &'static str>,
) -> Result<Verdict, String> {
    let Verdict::Pending { bls_sets, seen_key } = verdict else {
        return Ok(verdict);
    };
    let keys = StateKeys::new(state()?);
    let signatures = backend_for(bls, &keys).verify_signature_sets(&bls_sets);
    Ok(seen.resolve(seen_key, signatures))
}

/// The verdict of the envelope of the file `name`, after `Seen::resolve` for a pending verdict.
fn envelope_verdict<E: Preset>(
    reads: &Reads,
    case: &Case,
    setup: &Setup<E>,
    seen: &mut Seen,
    name: &Yaml,
) -> Result<Verdict, String> {
    let file = format!(
        "{}.ssz_snappy",
        name.as_str().ok_or("expected a file name")?
    );
    let path = case
        .file(&file)
        .ok_or_else(|| format!("case has no {file}"))?;
    let bytes = fixture::ssz_snappy(reads, path)?;
    let signed = match SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&bytes) {
        Ok(signed) => signed,
        Err(e) => {
            return past_limits::<E>(&bytes)
                .map(Verdict::Reject)
                .ok_or_else(|| format!("{}: {e:?}", path.display()))
        }
    };
    let store = &setup.store;
    Ok(
        match validate_execution_payload_envelope_gossip(seen, store, &signed) {
            Verdict::Pending { bls_sets, seen_key } => {
                let state = store
                    .block_state(signed.message.beacon_block_root)
                    .ok_or("the block of a pending envelope has no post-state")?;
                let keys = StateKeys::new(state);
                let signatures = backend_for(setup.bls, &keys).verify_signature_sets(&bls_sets);
                seen.resolve(seen_key, signatures)
            }
            verdict => verdict,
        },
    )
}

/// The REJECT of the envelope `bytes` that the bounded types of consensus-types do not decode:
/// decoded with the unbounded lists of the spec, a request list or the withdrawals of the
/// payload past its limit. `None` if the bytes do not decode so either, or if no limit fails.
fn past_limits<E: Preset>(bytes: &[u8]) -> Option<RejectReason> {
    let spec = SpecSignedEnvelope::<E>::from_ssz_bytes(bytes).ok()?;
    let counts = request_counts(&spec.message.execution_requests);
    verify_execution_requests_limits::<E>(&counts)
        .and_then(|()| verify_withdrawals_limit::<E>(spec.message.payload.withdrawals.len()))
        .err()
}

fn request_counts(requests: &SpecExecutionRequests) -> RequestCounts {
    RequestCounts {
        withdrawals: requests.withdrawals.len(),
        consolidations: requests.consolidations.len(),
        builder_deposits: requests.builder_deposits.len(),
        builder_exits: requests.builder_exits.len(),
    }
}

/// [`past_limits`] of a block: an operation list or a request list past its limit.
fn block_past_limits<E: Preset>(spec: SpecSignedBlock<E>) -> Option<RejectReason> {
    let body = spec.message.body;
    let counts = BodyOperationCounts {
        proposer_slashings: body.proposer_slashings.len(),
        attester_slashings: body.attester_slashings.len(),
        attestations: body.attestations.len(),
        deposits: body.deposits.len(),
        voluntary_exits: body.voluntary_exits.len(),
        bls_to_execution_changes: body.bls_to_execution_changes.len(),
        payload_attestations: body.payload_attestations.len(),
    };
    verify_block_limits::<E>(&counts, &request_counts(&body.parent_execution_requests)).err()
}

/// `SignedBeaconBlock` with the unbounded operation and request lists of the spec
/// (`gloas/beacon-chain.md` L840-860).
#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecSignedBlock<E: EthSpec> {
    message: SpecBlock<E>,
    _signature: BLSSignature,
}

#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecBlock<E: EthSpec> {
    _slot: Slot,
    _proposer_index: ValidatorIndex,
    _parent_root: Root,
    _state_root: Root,
    body: SpecBlockBody<E>,
}

#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecBlockBody<E: EthSpec> {
    _randao_reveal: BLSSignature,
    _eth1_data: Eth1Data,
    _graffiti: Bytes32,
    proposer_slashings: ProgressiveVariableList<ProposerSlashing, U0>,
    attester_slashings: ProgressiveVariableList<AttesterSlashing<E>, U0>,
    attestations: ProgressiveVariableList<Attestation<E>, U0>,
    deposits: ProgressiveVariableList<Deposit, U0>,
    voluntary_exits: ProgressiveVariableList<SignedVoluntaryExit, U0>,
    _sync_aggregate: SyncAggregate<E>,
    bls_to_execution_changes: ProgressiveVariableList<SignedBLSToExecutionChange, U0>,
    _signed_execution_payload_bid: SignedExecutionPayloadBid<E>,
    payload_attestations: ProgressiveVariableList<PayloadAttestation<E>, U0>,
    parent_execution_requests: SpecExecutionRequests,
}

/// `SignedExecutionPayloadEnvelope` with the unbounded lists of the spec: [`SpecPayload`] and
/// the `ExecutionRequests` of [`SpecExecutionRequests`]. Its SSZ encoding is the encoding of
/// the bounded type of consensus-types.
#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecSignedEnvelope<E: EthSpec> {
    message: SpecEnvelope<E>,
    _signature: BLSSignature,
}

/// `ExecutionPayloadEnvelope` (`gloas/beacon-chain.md`) with [`SpecPayload`] and
/// [`SpecExecutionRequests`].
#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecEnvelope<E: EthSpec> {
    payload: SpecPayload<E>,
    execution_requests: SpecExecutionRequests,
    _builder_index: BuilderIndex,
    _beacon_block_root: Root,
    _parent_beacon_block_root: Root,
}

/// The Gloas `ExecutionPayload` with no bound on `withdrawals`: the spec's
/// `ProgressiveList[Withdrawal]`.
#[derive(ssz_derive::Decode)]
#[cfg_attr(test, derive(ssz_derive::Encode))]
struct SpecPayload<E: EthSpec> {
    _parent_hash: Hash32,
    _fee_recipient: ExecutionAddress,
    _state_root: Bytes32,
    _receipts_root: Bytes32,
    _logs_bloom: FixedVector<u8, E::BytesPerLogsBloom>,
    _prev_randao: Bytes32,
    _block_number: u64,
    _gas_limit: u64,
    _gas_used: u64,
    _timestamp: u64,
    _extra_data: VariableList<u8, E::MaxExtraDataBytes>,
    _base_fee_per_gas: U256,
    _block_hash: Hash32,
    _transactions: ProgressiveVariableList<Transaction, U0>,
    withdrawals: ProgressiveVariableList<Withdrawal, U0>,
    _blob_gas_used: u64,
    _excess_blob_gas: u64,
    _block_access_list: BlockAccessList,
    _slot_number: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls_backend::tests::{secret, PUBKEY_1};
    use crate::config::tests::config_yaml;
    use crate::fork_choice::MINIMAL_SLOT_DURATION_MS;
    use crate::plan::{CaseFile, CaseKey};
    use consensus_types::gloas::{
        AggregateAndProof, Attestation, ExecutionPayload, ExecutionPayloadEnvelope,
        PayloadAttestationData, VoluntaryExit, WithdrawalRequest,
    };
    use consensus_types::primitives::BLSPubkey;
    use consensus_types::signing::{
        compute_signing_root, BUILDER_INDEX_SELF_BUILD, DOMAIN_AGGREGATE_AND_PROOF,
        DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO,
        DOMAIN_SELECTION_PROOF,
    };
    use fork_choice::testing::remove_checkpoint_state;
    use fork_choice::{execution_payload_envelope_signature_set, is_payload_verified};
    use gossip_validation::RequestKind;
    use ssz::{BitVector, Encode, ProgressiveBitList};
    use ssz_types::typenum::Unsigned;
    use state_transition::accessors::get_domain;
    use state_transition::caches::get_ptc;
    use state_transition::per_slot::process_slots;
    use state_transition::testing::{
        bid_for_state, block_at_state_slot, bls_context, empty_requests, genesis_state, no_bls,
        signed_block, ContractBackend,
    };
    use state_transition::{state_root, state_transition};
    use std::sync::OnceLock;
    use tempfile::TempDir;
    use tree_hash::TreeHash;

    type E = Minimal;

    const GENESIS_TIME: u64 = 1_606_824_000;
    const BLOCK: &str = "gossip_beacon_block";
    const ENVELOPE: &str = "gossip_execution_payload_envelope";
    const PTC: &str = "gossip_payload_attestation_message";
    const AGGREGATE: &str = "gossip_beacon_aggregate_and_proof";
    const ATTESTATION: &str = "gossip_beacon_attestation";
    const COLUMN: &str = "gossip_data_column_sidecar";
    const BID: &str = "gossip_execution_payload_bid";

    /// The compressed point at infinity of G1: the commitment to the blob of zeros, and the proof of
    /// each of its cells.
    const G1_INFINITY: [u8; 48] = {
        let mut point = [0; 48];
        point[0] = 0xc0;
        point
    };

    /// The signature of `root` with the secret key 1, the key of each validator of the tests.
    fn sign(root: Root) -> BLSSignature {
        crypto_bls::sign(&secret(1), root.as_slice())
            .unwrap()
            .to_bytes()
    }

    /// The time of the start of `slot`, in milliseconds.
    fn time_at(slot: Slot) -> u64 {
        GENESIS_TIME * 1000 + slot * MINIMAL_SLOT_DURATION_MS
    }

    /// The anchor of the cases, a block of slot 1 on it and its post-state.
    struct World {
        state: BeaconState<E>,
        anchor: SignedBeaconBlock<E>,
        block: SignedBeaconBlock<E>,
        post: BeaconState<E>,
    }

    /// A genesis anchor as the pyspec writes it, whose 64 validators and sync committees all
    /// have the key of the secret key 1, and a block of slot 1 with valid signatures whose bid commits to no
    /// execution requests. The latest block hash of the state is not the block hash of the
    /// anchor bid, so the block builds on an EMPTY parent.
    fn world() -> &'static World {
        static WORLD: OnceLock<World> = OnceLock::new();
        WORLD.get_or_init(|| {
            let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
            state.genesis_time = GENESIS_TIME;
            state.latest_block_hash = Root::repeat_byte(0x01);
            let pubkey: BLSPubkey = hex::decode(PUBKEY_1).unwrap().try_into().unwrap();
            for i in 0..64 {
                state.validators.get_mut(i).unwrap().pubkey = pubkey;
            }
            // The sync committees name their members by key.
            for committee in [
                &mut state.current_sync_committee,
                &mut state.next_sync_committee,
            ] {
                committee.pubkeys = FixedVector::from_elem(pubkey);
            }
            state.apply_updates().unwrap();
            let mut anchor = signed_block::<E>(0, 0);
            anchor.message.body.signed_execution_payload_bid.message =
                state.latest_execution_payload_bid.clone();
            state.latest_block_header.body_root = anchor.message.body.tree_hash_root();
            anchor.message.state_root = state_root(&mut state).unwrap();
            let (block, post) = block_on(&state, 1);
            World {
                state,
                anchor,
                block,
                post,
            }
        })
    }

    /// A block of `slot` on the block of `state` with a valid RANDAO reveal and proposer
    /// signature, a self-build bid on the EMPTY parent that commits to no requests, and the
    /// root of its post-state. Gives the block and its post-state.
    fn block_on(state: &BeaconState<E>, slot: Slot) -> (SignedBeaconBlock<E>, BeaconState<E>) {
        block_with_blobs(state, slot, 0)
    }

    /// [`block_on`] with a bid that commits to `blobs` blobs of zeros, for any blob schedule.
    fn block_with_blobs(
        state: &BeaconState<E>,
        slot: Slot,
        blobs: usize,
    ) -> (SignedBeaconBlock<E>, BeaconState<E>) {
        let mut at_slot = state.clone();
        process_slots(&mut at_slot, slot, &no_bls()).unwrap();
        let mut block = block_at_state_slot(&at_slot);
        let mut bid = bid_for_state(&at_slot, BUILDER_INDEX_SELF_BUILD, 0);
        bid.message.execution_requests_root = empty_requests::<E>().tree_hash_root();
        bid.message.blob_kzg_commitments = vec![G1_INFINITY; blobs].try_into().unwrap();
        block.message.body.signed_execution_payload_bid = bid;
        let epoch = E::epoch_at_slot(slot);
        let randao = get_domain(&at_slot, DOMAIN_RANDAO, Some(epoch));
        block.message.body.randao_reveal = sign(compute_signing_root(&epoch, randao));
        let mut post = state.clone();
        let backend = ContractBackend::new([]);
        let bls = BlsContext {
            blob_schedule: &|_| blobs as u64,
            ..bls_context(&backend)
        };
        state_transition(&mut post, &block, false, &bls).unwrap();
        block.message.state_root = state_root(&mut post).unwrap();
        let proposer = get_domain(&at_slot, DOMAIN_BEACON_PROPOSER, Some(epoch));
        block.signature = sign(compute_signing_root(&block.message, proposer));
        (block, post)
    }

    /// The envelope of the block of slot 1 that `on_execution_payload_envelope` accepts, with
    /// `requests` and a valid signature of the proposer (a self-build envelope).
    fn envelope_with(requests: ExecutionRequests<E>) -> SignedExecutionPayloadEnvelope<E> {
        let w = world();
        let bid = &w.block.message.body.signed_execution_payload_bid.message;
        let withdrawals: Vec<_> = w
            .post
            .payload_expected_withdrawals
            .iter()
            .cloned()
            .collect();
        let unsigned = SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: w.post.latest_block_hash,
                    fee_recipient: bid.fee_recipient,
                    state_root: Root::repeat_byte(0x02),
                    receipts_root: Root::repeat_byte(0x03),
                    logs_bloom: Default::default(),
                    prev_randao: bid.prev_randao,
                    block_number: 1,
                    gas_limit: bid.gas_limit,
                    gas_used: 0,
                    timestamp: time_at(1) / 1000,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::from(7),
                    block_hash: bid.block_hash,
                    transactions: Default::default(),
                    withdrawals: withdrawals.try_into().unwrap(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: Default::default(),
                    slot_number: 1,
                },
                execution_requests: requests,
                builder_index: bid.builder_index,
                beacon_block_root: w.block.message.tree_hash_root(),
                parent_beacon_block_root: w.block.message.parent_root,
            },
            signature: [0; 96],
        };
        resign(unsigned)
    }

    fn envelope() -> SignedExecutionPayloadEnvelope<E> {
        envelope_with(empty_requests())
    }

    /// `signed` with the valid signature of its message.
    fn resign(mut signed: SignedExecutionPayloadEnvelope<E>) -> SignedExecutionPayloadEnvelope<E> {
        let set = execution_payload_envelope_signature_set(&world().post, &signed).unwrap();
        signed.signature = sign(set.signing_root());
        signed
    }

    /// A payload attestation message of `slot` for `root` from `validator`, signed with the
    /// PTC domain of the post-state of slot 1 if `signed`, else with the zero signature.
    fn ptc_message(
        slot: Slot,
        root: Root,
        validator: ValidatorIndex,
        signed: bool,
    ) -> PayloadAttestationMessage {
        let data = PayloadAttestationData {
            beacon_block_root: root,
            slot,
            payload_present: true,
            blob_data_available: true,
        };
        let domain = get_domain(
            &world().post,
            DOMAIN_PTC_ATTESTER,
            Some(E::epoch_at_slot(slot)),
        );
        let signature = if signed {
            sign(compute_signing_root(&data, domain))
        } else {
            [0; 96]
        };
        PayloadAttestationMessage {
            validator_index: validator,
            data,
            signature,
        }
    }

    /// Two members of the PTC of `slot` on the post-state of slot 1, and a validator outside it.
    fn ptc_of(slot: Slot) -> ([ValidatorIndex; 2], ValidatorIndex) {
        let ptc = get_ptc(&world().post, slot).unwrap();
        let first = ptc[0];
        let second = *ptc.iter().find(|&&v| v != first).unwrap();
        let outsider = (0..64).find(|v| !ptc.contains(v)).unwrap();
        ([first, second], outsider)
    }

    fn block_root() -> Root {
        world().block.message.tree_hash_root()
    }

    fn snappy(bytes: &[u8]) -> Vec<u8> {
        snap::raw::Encoder::new().compress_vec(bytes).unwrap()
    }

    /// One case in its own directory: the anchor state and the files of the anchor block and
    /// the block of slot 1. The directory lives as long as the case.
    struct CaseDir {
        dir: TempDir,
        files: Vec<CaseFile>,
    }

    impl CaseDir {
        fn new() -> Self {
            let w = world();
            let mut case = Self {
                dir: tempfile::tempdir().unwrap(),
                files: Vec::new(),
            };
            case.put("state.ssz_snappy", &snappy(&w.state.as_ssz_bytes()));
            case.object("block", &w.anchor);
            case.object("block", &w.block);
            case
        }

        fn put(&mut self, name: &str, bytes: &[u8]) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            self.files.retain(|f| f.name != name);
            self.files.push(CaseFile {
                path,
                name: name.into(),
            });
        }

        /// Puts `value` as `<prefix>_0x<root>.ssz_snappy`, and gives the name without
        /// `.ssz_snappy`, as `meta.yaml` names it.
        fn object<T: Encode + TreeHash>(&mut self, prefix: &str, value: &T) -> String {
            self.bytes(prefix, value.tree_hash_root(), &value.as_ssz_bytes())
        }

        /// Puts `bytes` as `<prefix>_0x<root>.ssz_snappy`, and gives its name.
        fn bytes(&mut self, prefix: &str, root: Root, bytes: &[u8]) -> String {
            let name = format!("{prefix}_0x{}", hex::encode(root));
            self.put(&format!("{name}.ssz_snappy"), &snappy(bytes));
            name
        }

        /// A `config.yaml` of the minimal config with `GLOAS_FORK_EPOCH: gloas` and each
        /// value of `replace`.
        fn config(&mut self, gloas: &str, replace: &[(&str, &str)]) {
            let mut text = config_yaml::<E>("minimal", &[("GLOAS_FORK_EPOCH", Some(gloas))]);
            let disparity = MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS.to_string();
            let mut extra: Vec<(String, String)> = fork_choice::config_values()
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            extra.push(("SLOT_DURATION_MS".into(), "6000".into()));
            extra.push(("MAXIMUM_GOSSIP_CLOCK_DISPARITY".into(), disparity));
            for (name, value) in extra {
                let value = replace
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map_or(value, |(_, v)| (*v).to_owned());
                text += &format!("{name}: {value}\n");
            }
            self.put("config.yaml", text.as_bytes());
        }

        /// [`Self::config`] with `GLOAS_FORK_EPOCH: 0` and the `BLOB_SCHEDULE` `schedule`.
        fn blob_config(&mut self, schedule: &str) {
            self.config("0", &[]);
            let path = self.dir.path().join("config.yaml");
            let mut text = std::fs::read_to_string(path).unwrap();
            text += &format!("MAX_BLOBS_PER_BLOCK_ELECTRA: 9\nBLOB_SCHEDULE: {schedule}\n");
            self.put("config.yaml", text.as_bytes());
        }

        fn case(&self, preset: &str, handler: &str) -> Case {
            Case {
                key: CaseKey {
                    source: "consensus-specs".into(),
                    fork: "gloas".into(),
                    preset: preset.into(),
                    runner: "networking".into(),
                    handler: handler.into(),
                    case: "pyspec_tests/case_0".into(),
                },
                files: self.files.clone(),
            }
        }

        /// Writes `meta` and runs the case as `handler` of the minimal preset.
        fn run(&mut self, handler: &str, meta: &str) -> Result<(), String> {
            self.put("meta.yaml", meta.as_bytes());
            run(&Reads::default(), &self.case("minimal", handler))
        }
    }

    fn name_of(block: &SignedBeaconBlock<E>) -> String {
        format!("block_0x{}", hex::encode(block.tree_hash_root()))
    }

    /// `blocks` with the anchor and the block of slot 1, whose entry gets `extra`.
    fn blocks(extra: &str) -> String {
        let w = world();
        format!(
            "blocks:\n- {{block: {}}}\n- {{block: {}{extra}}}\n",
            name_of(&w.anchor),
            name_of(&w.block)
        )
    }

    /// The `meta.yaml` of an envelope case with `head` (the topic and `blocks`) and the
    /// messages `(name, expected)`.
    fn envelope_meta(head: &str, messages: &[(&str, &str)]) -> String {
        let mut meta = format!("topic: execution_payload\n{head}messages:\n");
        for (name, expected) in messages {
            meta += &format!("- {{message: {name}, expected: {expected}}}\n");
        }
        meta
    }

    /// The `meta.yaml` of a payload attestation case with `head` and the messages
    /// `(name, expected, current_time_ms)`.
    fn ptc_meta(head: &str, messages: &[(&str, &str, u64)]) -> String {
        let mut meta = format!("topic: payload_attestation_message\n{head}messages:\n");
        for (name, expected, time) in messages {
            meta +=
                &format!("- {{current_time_ms: {time}, message: {name}, expected: {expected}}}\n");
        }
        meta
    }

    /// The `meta.yaml` of a block case on the anchor with the messages `(name, expected)`, each
    /// in slot 1.
    fn block_meta(messages: &[(&str, &str)]) -> String {
        let anchor = name_of(&world().anchor);
        let time = time_at(1) + 100;
        let mut meta = format!("topic: beacon_block\nblocks:\n- {{block: {anchor}}}\nmessages:\n");
        for (name, expected) in messages {
            meta +=
                &format!("- {{current_time_ms: {time}, message: {name}, expected: {expected}}}\n");
        }
        meta
    }

    #[test]
    fn a_valid_block_accepts_and_its_copy_ignores_and_a_bad_signature_rejects() {
        let mut case = CaseDir::new();
        let mut bad = world().block.clone();
        bad.signature = world().anchor.signature;
        let bad = case.object("block", &bad);
        let good = name_of(&world().block);
        let meta = block_meta(&[(&bad, "reject"), (&good, "valid"), (&good, "ignore")]);
        assert_eq!(case.run(BLOCK, &meta), Ok(()));
        let meta = meta.replace(&format!("current_time_ms: {}, ", time_at(1) + 100), "");
        let err = case.run(BLOCK, &meta).unwrap_err();
        assert!(err.contains("current_time_ms"), "{err}");
    }

    /// An exit needs its time, and a slashing takes none.
    #[test]
    fn an_operation_case_has_a_time_only_for_an_exit() {
        let mut case = CaseDir::new();
        let exit = SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch: 0,
                validator_index: 64,
            },
            signature: [0; 96],
        };
        let slashing = ProposerSlashing::from_ssz_bytes(&[0; 416]).unwrap();
        let exit = case.object("voluntary_exit", &exit);
        let slashing = case.object("proposer_slashing", &slashing);
        let time = format!(", current_time_ms: {}", time_at(1));
        for (topic, name, good, bad) in [
            ("voluntary_exit", exit, &*time, ""),
            ("proposer_slashing", slashing, "", &*time),
        ] {
            let mut run = |extra: &str| {
                let message = format!("- {{message: {name}, expected: reject{extra}}}");
                let meta = format!("topic: {topic}\n{}messages:\n{message}\n", blocks(""));
                case.run(&format!("gossip_{topic}"), &meta)
            };
            assert_eq!(run(good), Ok(()), "{topic}");
            let err = run(bad).unwrap_err();
            assert!(err.contains("current_time_ms"), "{topic}: {err}");
        }
    }

    /// The `BLOB_SCHEDULE` of the case replaces the one of the preset, whose limit is 9.
    #[test]
    fn a_block_case_takes_the_blob_schedule_of_its_config() {
        let mut block = world().block.clone();
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![[0xc0; 48]; 10].try_into().unwrap();
        let domain = get_domain(&world().state, DOMAIN_BEACON_PROPOSER, Some(0));
        block.signature = sign(compute_signing_root(&block.message, domain));
        let mut case = CaseDir::new();
        let name = case.object("block", &block);
        for (schedule, expected) in [
            ("[]", "reject"),
            ("[{EPOCH: 1, MAX_BLOBS_PER_BLOCK: 10}]", "reject"),
            ("[{EPOCH: 0, MAX_BLOBS_PER_BLOCK: 10}]", "valid"),
        ] {
            case.blob_config(schedule);
            let meta = block_meta(&[(&name, expected)]);
            assert_eq!(case.run(BLOCK, &meta), Ok(()), "{schedule}");
        }
    }

    /// A column case on a block of slot 1 with 10 blobs of zeros, one more than the 9 of the preset,
    /// whose `config.yaml` allows 10, and the sidecar of column 1 of that block.
    fn column_case() -> (CaseDir, String, DataColumnSidecar<E>) {
        let w = world();
        let (block, _) = block_with_blobs(&w.state, 1, 10);
        let mut case = CaseDir::new();
        let name = case.object("block", &block);
        case.blob_config("[{EPOCH: 0, MAX_BLOBS_PER_BLOCK: 10}]");
        let sidecar = DataColumnSidecar {
            index: 1,
            column: vec![Default::default(); 10].try_into().unwrap(),
            kzg_proofs: vec![G1_INFINITY; 10].try_into().unwrap(),
            slot: 1,
            beacon_block_root: block.message.tree_hash_root(),
        };
        let blocks = format!(
            "topic: data_column_sidecar\nblocks:\n- {{block: {}}}\n- {{block: {name}}}\n",
            name_of(&w.anchor)
        );
        (case, blocks, sidecar)
    }

    /// The `meta.yaml` of a column case with `head` and the messages `(name, expected)`, each on
    /// `subnet` in slot 1.
    fn column_meta(head: &str, subnet: &str, messages: &[(&str, &str)]) -> String {
        let time = time_at(1) + 100;
        let mut meta = format!("{head}messages:\n");
        for (name, expected) in messages {
            meta += &format!(
                "- {{{subnet}current_time_ms: {time}, message: {name}, expected: {expected}}}\n"
            );
        }
        meta
    }

    /// The import of a `blocks` entry has the blob limit of the `config.yaml` of the case, not the 9
    /// of the preset.
    #[test]
    fn a_blocks_entry_takes_the_blob_schedule_of_its_config() {
        let (mut case, head, sidecar) = column_case();
        let name = case.object("data_column_sidecar", &sidecar);
        let meta = column_meta(&head, "subnet_id: 1, ", &[(&name, "valid")]);
        assert_eq!(case.run(COLUMN, &meta), Ok(()));
        for schedule in [
            "[]",
            "[{EPOCH: 0, MAX_BLOBS_PER_BLOCK: 9}]",
            "[{EPOCH: 1, MAX_BLOBS_PER_BLOCK: 10}]",
        ] {
            case.blob_config(schedule);
            let err = case.run(COLUMN, &meta).unwrap_err();
            assert!(
                err.contains("blocks[1]") && err.contains("on_block"),
                "{schedule}: {err}"
            );
        }
        case.files.retain(|f| f.name != "config.yaml");
        let err = case.run(COLUMN, &meta).unwrap_err();
        assert!(err.contains("blocks[1]"), "no config: {err}");
    }

    /// `crypto-kzg` gives the verdict of the proofs: a wrong proof and bytes that are no point are
    /// both REJECT, and neither marks the column as seen.
    #[test]
    fn a_column_rejects_on_its_proofs_and_its_copy_ignores() {
        let (mut case, head, sidecar) = column_case();
        let with_last_proof = |proof| {
            let mut sidecar = sidecar.clone();
            *sidecar.kzg_proofs.last_mut().unwrap() = proof;
            sidecar
        };
        let generator: BLSPubkey = hex::decode(PUBKEY_1).unwrap().try_into().unwrap();
        let wrong = case.object("data_column_sidecar", &with_last_proof(generator));
        let no_point = case.object("data_column_sidecar", &with_last_proof([0xff; 48]));
        let good = case.object("data_column_sidecar", &sidecar);
        let messages = [
            (&*wrong, "reject"),
            (&*no_point, "reject"),
            (&*good, "valid"),
            (&*good, "ignore"),
        ];
        let meta = column_meta(&head, "subnet_id: 1, ", &messages);
        case.put("meta.yaml", meta.as_bytes());
        let reads = Reads::default();
        let case_files = case.case("minimal", COLUMN);
        assert_eq!(run(&reads, &case_files), Ok(()));
        // The block of slot 1 without blobs is in each `CaseDir`, and no message names it.
        let unused = format!("{}.ssz_snappy", name_of(&world().block));
        for file in case.files.iter().filter(|f| f.name != unused) {
            assert!(reads.contains(&file.path), "{}", file.name);
        }
        // With BLS off, the proofs are still checked.
        let meta = format!("bls_setting: 2\n{meta}");
        assert_eq!(case.run(COLUMN, &meta), Ok(()));
    }

    #[test]
    fn a_column_needs_its_subnet_and_its_time() {
        let (mut case, head, sidecar) = column_case();
        let name = case.object("data_column_sidecar", &sidecar);
        let meta = column_meta(&head, "subnet_id: 2, ", &[(&name, "reject")]);
        assert_eq!(case.run(COLUMN, &meta), Ok(()));
        let no_time = meta.replace(&format!("current_time_ms: {}, ", time_at(1) + 100), "");
        for (meta, needle) in [
            (meta.replace("subnet_id: 2, ", ""), "missing `subnet_id`"),
            (meta.replace("subnet_id: 2", "subnet_id: x"), "subnet_id"),
            (no_time, "missing `current_time_ms`"),
        ] {
            let err = case.run(COLUMN, &meta).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    /// The types bound the deposits at 16, so a block with 17 does not decode.
    #[test]
    fn a_block_past_a_type_bound_rejects_on_the_spec_limit() {
        let mut spec = SpecSignedBlock::<E>::from_ssz_bytes(&world().block.as_ssz_bytes()).unwrap();
        let deposit = Deposit::from_ssz_bytes(&[0; 33 * 32 + 184]).unwrap();
        spec.message.body.deposits = vec![deposit; 17].try_into().unwrap();
        let bytes = spec.as_ssz_bytes();
        assert!(SignedBeaconBlock::<E>::from_ssz_bytes(&bytes).is_err());
        let mut case = CaseDir::new();
        let name = case.bytes("block", Root::repeat_byte(0x97), &bytes);
        assert_eq!(case.run(BLOCK, &block_meta(&[(&name, "reject")])), Ok(()));
    }

    /// A bid case on the payload of the block of slot 1: the names of its preferences, its envelope
    /// and its bid for slot 2. The registry has no builder, so the bid is REJECT, by a check after
    /// each one that reads the preferences, the payload, the head or the parent.
    fn bid_case() -> (CaseDir, [String; 3]) {
        let mut at_slot = world().post.clone();
        process_slots(&mut at_slot, 2, &no_bls()).unwrap();
        let mut bid = bid_for_state(&at_slot, 0, 1);
        bid.message.parent_block_hash = at_slot.latest_execution_payload_bid.block_hash;
        bid.message.block_hash = Root::repeat_byte(0xcc);
        let preferences = SignedProposerPreferences {
            message: ProposerPreferences {
                dependent_root: world().anchor.message.tree_hash_root(),
                proposal_slot: 2,
                validator_index: 0,
                fee_recipient: bid.message.fee_recipient,
                target_gas_limit: bid.message.gas_limit,
            },
            signature: [0; 96],
        };
        let mut case = CaseDir::new();
        let names = [
            case.object("proposer_preferences", &preferences),
            case.object("execution_payload_envelope", &envelope()),
            case.object("execution_payload_bid", &bid),
        ];
        (case, names)
    }

    #[test]
    fn a_bid_case_takes_its_preferences_and_the_payload_of_its_envelope() {
        let (mut case, [preferences, envelope, bid]) = bid_case();
        let head = format!(
            "topic: execution_payload_bid\n{}messages:\n",
            blocks(&format!(", payload: {envelope}"))
        );
        let time = format!("current_time_ms: {}, ", time_at(1) + 100);
        let preferences = format!("- {{{time}message: {preferences}, expected: valid}}\n");
        let payload = format!("- {{message: {envelope}, expected: valid}}\n");
        let bid = |want| format!("- {{{time}message: {bid}, expected: {want}}}\n");
        let meta = format!("{head}{preferences}{payload}{}", bid("reject"));
        assert_eq!(case.run(BID, &meta), Ok(()));
        for (messages, needle) in [
            (
                preferences.clone() + &payload + &bid("valid"),
                "BuilderOutOfRange",
            ),
            (payload.clone() + &bid("valid"), "NoProposerPreferences"),
            (preferences.clone() + &bid("valid"), "UnknownParentPayload"),
            (preferences.replace("valid", "ignore"), "`expected: valid`"),
            (preferences.replace(&time, ""), "need a time"),
            (
                bid("reject").replace(&time, ""),
                "missing `current_time_ms`",
            ),
            (
                preferences.replace("proposer_", "other_"),
                "no topic of a bid case",
            ),
        ] {
            let err = case.run(BID, &format!("{head}{messages}")).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    /// The [6.20a] runner takes every topic that v1 validates, including
    /// `beacon_attestation`, `data_column_sidecar` and the ops topics. G8
    /// `proposer_preferences` stays out of `RUNNABLE`.
    #[test]
    fn the_v1_runner_takes_attestation_column_and_ops_topics() {
        const V1: [&str; 10] = [
            "gossip_attester_slashing",
            "gossip_beacon_aggregate_and_proof",
            "gossip_beacon_attestation",
            "gossip_beacon_block",
            "gossip_data_column_sidecar",
            "gossip_execution_payload_bid",
            "gossip_execution_payload_envelope",
            "gossip_payload_attestation_message",
            "gossip_proposer_slashing",
            "gossip_voluntary_exit",
        ];
        assert_eq!(RUNNABLE, V1, "RUNNABLE is the v1 validated topic table");
        for handler in [
            "gossip_beacon_attestation",
            "gossip_data_column_sidecar",
            "gossip_voluntary_exit",
            "gossip_proposer_slashing",
            "gossip_attester_slashing",
        ] {
            assert_eq!(
                handler_runs(handler),
                Ok(true),
                "{handler} is a v1 validated topic and must run"
            );
        }
        assert_eq!(
            handler_runs("gossip_proposer_preferences"),
            Ok(false),
            "G8 proposer_preferences stays skipped until v1.1"
        );
    }

    #[test]
    fn handler_selection_classifies_each_gloas_gossip_handler() {
        for handler in RUNNABLE {
            assert_eq!(handler_runs(handler), Ok(true), "{handler}");
            assert!(supported("gloas", "minimal", handler), "{handler}");
            assert!(supported("gloas", "mainnet", handler), "{handler}");
            assert!(!supported("fulu", "minimal", handler), "{handler}");
            assert!(!supported("gloas", "general", handler), "{handler}");
        }
        for handler in NOT_RUN {
            assert_eq!(handler_runs(handler), Ok(false), "{handler}");
            assert!(!supported("gloas", "minimal", handler), "{handler}");
        }
        let err = handler_runs("gossip_new_topic").unwrap_err();
        assert!(
            err.contains("gossip_new_topic") && err.contains("gossip.rs"),
            "{err}"
        );
        let err = run(
            &Reads::default(),
            &CaseDir::new().case("minimal", "gossip_sync_committee_message"),
        )
        .unwrap_err();
        assert!(err.contains("gossip_sync_committee_message"), "{err}");
        let err = run(&Reads::default(), &CaseDir::new().case("general", ENVELOPE)).unwrap_err();
        assert!(err.contains("general"), "{err}");
    }

    #[test]
    fn a_valid_envelope_accepts_and_its_copy_ignores() {
        let mut case = CaseDir::new();
        let name = case.object("execution_payload_envelope", &envelope());
        let meta = envelope_meta(&blocks(""), &[(&name, "valid"), (&name, "ignore")]);
        case.put("meta.yaml", meta.as_bytes());
        let reads = Reads::default();
        assert_eq!(run(&reads, &case.case("minimal", ENVELOPE)), Ok(()));
        // Each file of the case is read, for the coverage guard.
        for file in &case.files {
            assert!(reads.contains(&file.path), "{}", file.name);
        }
        // The first copy is valid, so the second is not.
        let meta = envelope_meta(&blocks(""), &[(&name, "valid"), (&name, "valid")]);
        let err = case.run(ENVELOPE, &meta).unwrap_err();
        assert!(
            err.contains("messages[1]") && err.contains("Ignore"),
            "{err}"
        );
    }

    #[test]
    fn a_verdict_must_be_in_the_category_that_the_vector_expects() {
        let mut case = CaseDir::new();
        let name = case.object("execution_payload_envelope", &envelope());
        for expected in ["reject", "ignore"] {
            let err = case
                .run(ENVELOPE, &envelope_meta(&blocks(""), &[(&name, expected)]))
                .unwrap_err();
            assert!(err.contains(expected) && err.contains("Accept"), "{err}");
        }
        let err = case
            .run(ENVELOPE, &envelope_meta(&blocks(""), &[(&name, "accept")]))
            .unwrap_err();
        assert!(err.contains("expected"), "{err}");
    }

    #[test]
    fn an_envelope_of_an_unseen_block_ignores() {
        let mut unseen = envelope();
        unseen.message.beacon_block_root = Root::repeat_byte(0xab);
        let mut case = CaseDir::new();
        let name = case.object("execution_payload_envelope", &unseen);
        let meta = envelope_meta(&blocks(""), &[(&name, "ignore")]);
        assert_eq!(case.run(ENVELOPE, &meta), Ok(()));
    }

    #[test]
    fn a_message_of_a_failed_or_pending_block_rejects() {
        let ([member, _], _) = ptc_of(1);
        let message = ptc_message(1, block_root(), member, true);
        for flag in [", failed: true", ", pending: true"] {
            let mut case = CaseDir::new();
            let name = case.object("execution_payload_envelope", &envelope());
            let meta = envelope_meta(&blocks(flag), &[(&name, "reject")]);
            assert_eq!(case.run(ENVELOPE, &meta), Ok(()), "{flag}");
            // The vector cannot expect such an envelope to be valid.
            let meta = envelope_meta(&blocks(flag), &[(&name, "valid")]);
            assert!(case.run(ENVELOPE, &meta).is_err(), "{flag}");

            case.config("0", &[]);
            let name = case.object("payload_attestation_message", &message);
            let meta = ptc_meta(&blocks(flag), &[(&name, "reject", time_at(1) + 100)]);
            assert_eq!(case.run(PTC, &meta), Ok(()), "{flag}");
        }
    }

    #[test]
    fn the_finalized_checkpoint_of_meta_replaces_the_one_of_the_store() {
        let w = world();
        let mut case = CaseDir::new();
        let name = case.object("execution_payload_envelope", &envelope());
        let root = format!("'0x{}'", hex::encode(block_root()));
        // Epoch 2 starts after slot 1: the envelope is before the finalized slot.
        for checkpoint in [
            format!("{{epoch: 2, root: {root}}}"),
            format!("{{epoch: 2, block: {}}}", name_of(&w.block)),
        ] {
            let head = format!("{}finalized_checkpoint: {checkpoint}\n", blocks(""));
            assert_eq!(
                case.run(ENVELOPE, &envelope_meta(&head, &[(&name, "ignore")])),
                Ok(()),
                "{checkpoint}"
            );
        }
        // Epoch 0 keeps the envelope valid.
        let head = format!(
            "{}finalized_checkpoint: {{epoch: 0, root: {root}}}\n",
            blocks("")
        );
        assert_eq!(
            case.run(ENVELOPE, &envelope_meta(&head, &[(&name, "valid")])),
            Ok(())
        );
        // The store view gives the checkpoint of `meta.yaml`.
        let reads = Reads::default();
        let setup = setup::<E>(&reads, &case.case("minimal", ENVELOPE), 6000).unwrap();
        assert_eq!(
            StoreView::finalized_checkpoint(&setup.store),
            &Checkpoint {
                epoch: 0,
                root: block_root()
            }
        );
        for (checkpoint, needle) in [
            ("{epoch: 2}".to_owned(), "root or block"),
            (
                format!("{{epoch: 2, root: {root}, block: {}}}", name_of(&w.block)),
                "root or block",
            ),
            (format!("{{epoch: x, root: {root}}}"), "epoch"),
            ("{epoch: 2, root: '0x12'}".to_owned(), "root"),
            (format!("{{epoch: 2, root: {root}, slot: 3}}"), "slot"),
            (
                "{epoch: 2, block: block_missing}".to_owned(),
                "block_missing",
            ),
        ] {
            let head = format!("{}finalized_checkpoint: {checkpoint}\n", blocks(""));
            let err = case
                .run(ENVELOPE, &envelope_meta(&head, &[(&name, "ignore")]))
                .unwrap_err();
            assert!(err.contains(needle), "{checkpoint}: {err}");
        }
    }

    #[test]
    fn envelopes_that_do_not_match_the_block_reject_before_the_signature() {
        let base = envelope();
        let mut slot = base.clone();
        slot.message.payload.slot_number = 2;
        let mut builder = base.clone();
        builder.message.builder_index = BUILDER_INDEX_SELF_BUILD - 1;
        let mut hash = base.clone();
        hash.message.payload.block_hash = Root::repeat_byte(0xcd);
        let mut requests = empty_requests::<E>();
        requests.withdrawals = vec![WithdrawalRequest {
            source_address: Default::default(),
            validator_pubkey: [0; 48],
            amount: 0,
        }]
        .try_into()
        .unwrap();
        let requests = envelope_with(requests);
        let mut case = CaseDir::new();
        let names: Vec<String> = [slot, builder, hash, requests]
            .iter()
            .map(|e| case.object("execution_payload_envelope", e))
            .collect();
        let messages: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "reject")).collect();
        assert_eq!(
            case.run(ENVELOPE, &envelope_meta(&blocks(""), &messages)),
            Ok(())
        );
    }

    /// The bytes of `signed` with `requests` withdrawal requests and `withdrawals` payload
    /// withdrawals, which the bounded types of consensus-types may not decode.
    fn oversized(
        signed: &SignedExecutionPayloadEnvelope<E>,
        requests: usize,
        withdrawals: usize,
    ) -> Vec<u8> {
        let mut spec = SpecSignedEnvelope::<E>::from_ssz_bytes(&signed.as_ssz_bytes()).unwrap();
        let request = WithdrawalRequest {
            source_address: Default::default(),
            validator_pubkey: [0; 48],
            amount: 0,
        };
        spec.message.execution_requests.withdrawals = vec![request; requests].try_into().unwrap();
        let withdrawal = Withdrawal {
            index: 0,
            validator_index: 0,
            address: Default::default(),
            amount: 0,
        };
        spec.message.payload.withdrawals = vec![withdrawal; withdrawals].try_into().unwrap();
        spec.as_ssz_bytes()
    }

    #[test]
    fn oversized_requests_and_withdrawals_reject_on_the_spec_limits() {
        let max_requests = <E as EthSpec>::MaxWithdrawalRequestsPerPayload::to_usize();
        let max_withdrawals = <E as EthSpec>::MaxWithdrawalsPerPayload::to_usize();
        let signed = envelope();
        // At the bounds the bytes decode, and no limit fails.
        let at_bounds = oversized(&signed, max_requests, max_withdrawals);
        assert!(SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&at_bounds).is_ok());
        assert_eq!(past_limits::<E>(&at_bounds), None);
        // One more request or withdrawal does not decode, and fails its limit.
        let too_many_requests = oversized(&signed, max_requests + 1, 0);
        let too_many_withdrawals = oversized(&signed, 0, max_withdrawals + 1);
        for bytes in [&too_many_requests, &too_many_withdrawals] {
            assert!(SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(bytes).is_err());
        }
        assert_eq!(
            past_limits::<E>(&too_many_requests),
            Some(RejectReason::TooManyRequests {
                kind: RequestKind::Withdrawal,
                count: max_requests + 1,
                limit: max_requests,
            })
        );
        assert_eq!(
            past_limits::<E>(&too_many_withdrawals),
            Some(RejectReason::TooManyWithdrawals {
                count: max_withdrawals + 1,
                limit: max_withdrawals,
            })
        );
        assert_eq!(past_limits::<E>(&[1, 2, 3]), None);

        let mut case = CaseDir::new();
        let root = Root::repeat_byte(0x99);
        let names = [
            case.bytes("execution_payload_envelope", root, &too_many_requests),
            case.bytes(
                "execution_payload_envelope",
                Root::repeat_byte(0x98),
                &too_many_withdrawals,
            ),
        ];
        for name in &names {
            let meta = envelope_meta(&blocks(""), &[(name, "reject")]);
            assert_eq!(case.run(ENVELOPE, &meta), Ok(()), "{name}");
            let meta = envelope_meta(&blocks(""), &[(name, "valid")]);
            let err = case.run(ENVELOPE, &meta).unwrap_err();
            assert!(err.contains("Reject"), "{err}");
        }
        // Bytes that are no envelope at all fail the case.
        let name = case.bytes(
            "execution_payload_envelope",
            Root::repeat_byte(0x97),
            &[1, 2, 3],
        );
        let err = case
            .run(ENVELOPE, &envelope_meta(&blocks(""), &[(&name, "reject")]))
            .unwrap_err();
        assert!(err.contains(&name), "{err}");
    }

    #[test]
    fn an_invalid_signature_rejects_and_a_later_valid_copy_accepts() {
        let valid = envelope();
        let mut invalid = valid.clone();
        invalid.signature = [0; 96];
        let mut wrong_key = valid.clone();
        wrong_key.signature = sign(Root::repeat_byte(0x42));
        let mut case = CaseDir::new();
        let invalid = case.object("execution_payload_envelope", &invalid);
        let wrong_key = case.object("execution_payload_envelope", &wrong_key);
        let valid = case.object("execution_payload_envelope", &valid);
        let meta = envelope_meta(
            &blocks(""),
            &[
                (&invalid, "reject"),
                (&wrong_key, "reject"),
                (&valid, "valid"),
            ],
        );
        assert_eq!(case.run(ENVELOPE, &meta), Ok(()));
    }

    #[test]
    fn bls_setting_2_turns_the_signature_check_off() {
        let mut unsigned = envelope();
        unsigned.signature = [0; 96];
        let mut case = CaseDir::new();
        let name = case.object("execution_payload_envelope", &unsigned);
        let meta = envelope_meta(&blocks(""), &[(&name, "valid")]);
        assert!(case.run(ENVELOPE, &meta).is_err());
        // The block of slot 1 has valid signatures, and BLS off accepts them too.
        let meta = format!("bls_setting: 2\n{meta}");
        assert_eq!(case.run(ENVELOPE, &meta), Ok(()));
    }

    #[test]
    fn a_valid_payload_attestation_message_accepts_and_its_copy_ignores() {
        let ([member, _], _) = ptc_of(1);
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let name = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), member, true),
        );
        let meta = ptc_meta(
            &blocks(""),
            &[
                (&name, "valid", time_at(1) + 100),
                (&name, "ignore", time_at(1) + 200),
            ],
        );
        case.put("meta.yaml", meta.as_bytes());
        let reads = Reads::default();
        assert_eq!(run(&reads, &case.case("minimal", PTC)), Ok(()));
        for file in &case.files {
            assert!(reads.contains(&file.path), "{}", file.name);
        }
        // An invalid signature rejects, and leaves Seen for a valid copy.
        let invalid = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), member, false),
        );
        let meta = ptc_meta(
            &blocks(""),
            &[
                (&invalid, "reject", time_at(1) + 100),
                (&name, "valid", time_at(1) + 100),
            ],
        );
        assert_eq!(case.run(PTC, &meta), Ok(()));
    }

    /// The keys of an aggregate come from the state of its target, as its committees do. The store
    /// of this test has no head state.
    #[test]
    fn an_aggregate_takes_the_keys_of_its_target() {
        let w = world();
        let target = w.anchor.message.tree_hash_root();
        let committee = CommitteeCache::new(&w.post, 0).unwrap();
        let aggregator_index = committee.committee(1, 0).unwrap()[0];
        let signed = |object_root: &dyn Fn(_) -> Root, domain_type| {
            sign(object_root(get_domain(&w.post, domain_type, Some(0))))
        };
        let data = AttestationData {
            slot: 1,
            index: 0,
            beacon_block_root: block_root(),
            source: w.post.current_justified_checkpoint.clone(),
            target: Checkpoint {
                epoch: 0,
                root: target,
            },
        };
        let mut aggregation_bits =
            ProgressiveBitList::with_capacity(committee.committee(1, 0).unwrap().len());
        aggregation_bits.set(0, true).unwrap();
        let mut committee_bits = BitVector::new();
        committee_bits.set(0, true).unwrap();
        let message = AggregateAndProof::<E> {
            aggregator_index,
            selection_proof: signed(&|d| compute_signing_root(&1u64, d), DOMAIN_SELECTION_PROOF),
            aggregate: Attestation {
                signature: signed(&|d| compute_signing_root(&data, d), DOMAIN_BEACON_ATTESTER),
                aggregation_bits,
                data,
                committee_bits,
            },
        };
        let signature = signed(
            &|d| compute_signing_root(&message, d),
            DOMAIN_AGGREGATE_AND_PROOF,
        );
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let name = case.object("aggregate", &SignedAggregateAndProof { message, signature });
        let meta = format!(
            "topic: beacon_aggregate_and_proof\n{}messages:\n- {{message: {name}}}\n",
            blocks("")
        );
        case.put("meta.yaml", meta.as_bytes());
        let (reads, case) = (Reads::default(), case.case("minimal", AGGREGATE));
        let mut setup = setup::<E>(&reads, &case, MINIMAL_SLOT_DURATION_MS).unwrap();
        let justified = setup.store.store.justified_checkpoint().clone();
        remove_checkpoint_state(&mut setup.store.store, &justified);
        assert!(setup.store.head_state().is_none());
        let mut seen = Seen::default();
        let name = Yaml::String(name);
        let verdict = aggregate_verdict(&reads, &case, &mut setup, &mut seen, &name, time_at(1));
        assert_eq!(verdict, Ok(Verdict::Accept));
    }

    /// A signed attestation with the keys of its target. The runner gives the subnet of the message to
    /// the validation, and a message without one fails the case.
    #[test]
    fn an_attestation_needs_its_subnet() {
        let w = world();
        let committees = CommitteeCache::new(&w.post, 0).unwrap();
        let data = AttestationData {
            slot: 1,
            index: 0,
            beacon_block_root: block_root(),
            source: w.post.current_justified_checkpoint.clone(),
            target: Checkpoint {
                epoch: 0,
                root: w.anchor.message.tree_hash_root(),
            },
        };
        let domain = get_domain(&w.post, DOMAIN_BEACON_ATTESTER, Some(0));
        let attestation = SingleAttestation {
            committee_index: 1,
            attester_index: committees.committee(1, 1).unwrap()[0],
            signature: sign(compute_signing_root(&data, domain)),
            data,
        };
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let name = case.object("single_attestation", &attestation);
        let mut judge = |subnet: &str, want: &str| {
            let meta = format!(
                "topic: beacon_attestation\n{}messages:\n- {{{subnet}current_time_ms: {}, \
                 message: {name}, expected: {want}}}\n",
                blocks(""),
                time_at(1)
            );
            case.run(ATTESTATION, &meta)
        };
        // 2 committees in each slot: committee 1 of slot 1 is the fourth of the epoch.
        assert_eq!(judge("subnet_id: 3, ", "valid"), Ok(()));
        assert_eq!(judge("subnet_id: 2, ", "reject"), Ok(()));
        let err = judge("", "valid").unwrap_err();
        assert!(err.contains("missing `subnet_id`"), "{err}");
    }

    #[test]
    fn the_clock_disparity_bounds_the_current_slot_on_both_ends() {
        let ([early, late], _) = ptc_of(1);
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let early = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), early, true),
        );
        let late = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), late, true),
        );
        let disparity = MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS;
        let (lower, upper) = (time_at(1) - disparity, time_at(2) + disparity);
        let meta = ptc_meta(
            &blocks(""),
            &[
                (&early, "ignore", lower - 1),
                (&early, "valid", lower),
                (&late, "ignore", upper + 1),
                (&late, "ignore", time_at(1) + 1_000_000),
                (&late, "valid", upper),
            ],
        );
        assert_eq!(case.run(PTC, &meta), Ok(()));
    }

    #[test]
    fn a_validator_outside_the_ptc_or_the_registry_rejects() {
        let (_, outsider) = ptc_of(1);
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let outside = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), outsider, true),
        );
        let unknown = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), 64, false),
        );
        let meta = ptc_meta(
            &blocks(""),
            &[
                (&outside, "reject", time_at(1) + 100),
                (&unknown, "reject", time_at(1) + 100),
            ],
        );
        assert_eq!(case.run(PTC, &meta), Ok(()));
    }

    #[test]
    fn a_block_that_is_unseen_or_not_at_the_slot_of_the_message_ignores() {
        let ([member, _], _) = ptc_of(2);
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let not_at_slot = case.object(
            "payload_attestation_message",
            &ptc_message(2, block_root(), member, true),
        );
        let unseen = case.object(
            "payload_attestation_message",
            &ptc_message(2, Root::repeat_byte(0xee), member, true),
        );
        let meta = ptc_meta(
            &blocks(""),
            &[
                (&not_at_slot, "ignore", time_at(2) + 100),
                (&unseen, "ignore", time_at(2) + 100),
            ],
        );
        assert_eq!(case.run(PTC, &meta), Ok(()));
    }

    #[test]
    fn a_config_value_that_differs_fails_and_a_later_gloas_fork_epoch_is_used() {
        let ([member, _], _) = ptc_of(1);
        let mut case = CaseDir::new();
        let name = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), member, true),
        );
        let meta = ptc_meta(&blocks(""), &[(&name, "valid", time_at(1) + 100)]);
        for (name, value) in [
            ("SLOT_DURATION_MS", "12000"),
            ("MAXIMUM_GOSSIP_CLOCK_DISPARITY", "400"),
            ("PROPOSER_SCORE_BOOST", "41"),
        ] {
            case.config("0", &[(name, value)]);
            let err = case.run(PTC, &meta).unwrap_err();
            assert!(err.contains(name), "{err}");
        }
        // GLOAS_FORK_EPOCH 1 is after the fork epoch of the state: the message of slot 1
        // is before the Gloas fork of the config.
        case.config("1", &[]);
        assert!(case.run(PTC, &meta).is_err());
        let meta = ptc_meta(&blocks(""), &[(&name, "reject", time_at(1) + 100)]);
        assert_eq!(case.run(PTC, &meta), Ok(()));
        // The same message is valid with GLOAS_FORK_EPOCH 0.
        case.config("0", &[]);
        let meta = ptc_meta(&blocks(""), &[(&name, "valid", time_at(1) + 100)]);
        assert_eq!(case.run(PTC, &meta), Ok(()));
    }

    #[test]
    fn a_mainnet_case_takes_the_mainnet_config() {
        let mut state = genesis_state::<Mainnet>(&[32_000_000_000; 64]);
        state.genesis_time = GENESIS_TIME;
        let mut case = CaseDir::new();
        case.put("state.ssz_snappy", &snappy(&state.as_ssz_bytes()));
        // The minimal config of the case is not the mainnet config.
        case.config("0", &[]);
        case.put(
            "meta.yaml",
            ptc_meta("", &[("payload_attestation_message_0x00", "valid", 0)]).as_bytes(),
        );
        let err = run(&Reads::default(), &case.case("mainnet", PTC)).unwrap_err();
        assert!(err.contains("PRESET_BASE"), "{err}");
        let config = case
            .files
            .iter()
            .position(|f| f.name == "config.yaml")
            .unwrap();
        case.files.remove(config);
        // Without a config, the case goes on to its messages.
        let err = run(&Reads::default(), &case.case("mainnet", PTC)).unwrap_err();
        assert!(err.contains("payload_attestation_message_0x00"), "{err}");
    }

    #[test]
    fn a_blocks_entry_with_a_payload_imports_the_envelope() {
        let w = world();
        let mut case = CaseDir::new();
        let payload = case.object("execution_payload_envelope", &envelope());
        let meta = envelope_meta(
            &blocks(&format!(", payload: {payload}")),
            &[(&payload, "valid")],
        );
        assert_eq!(case.run(ENVELOPE, &meta), Ok(()));
        let reads = Reads::default();
        let with = setup::<E>(&reads, &case.case("minimal", ENVELOPE), 6000).unwrap();
        assert!(is_payload_verified(&with.store.store, block_root()));
        // Without the payload, the payload of the block is not verified.
        case.put(
            "meta.yaml",
            envelope_meta(&blocks(""), &[(&payload, "valid")]).as_bytes(),
        );
        let without = setup::<E>(&reads, &case.case("minimal", ENVELOPE), 6000).unwrap();
        assert!(!is_payload_verified(&without.store.store, block_root()));
        assert_eq!(without.store.time_ms(), time_at(1));
        assert_eq!(without.messages.len(), 1);

        // A payload that fork choice refuses, or that is for another block, fails the case.
        let mut wrong_slot = envelope();
        wrong_slot.message.payload.slot_number = 2;
        let wrong_slot = case.object("execution_payload_envelope", &resign(wrong_slot));
        let mut other_block = envelope();
        other_block.message.beacon_block_root = w.anchor.message.tree_hash_root();
        let other_block = case.object("execution_payload_envelope", &resign(other_block));
        for (bad, needle) in [
            (&wrong_slot, "on_execution_payload_envelope"),
            (&other_block, "another block"),
        ] {
            let meta = envelope_meta(
                &blocks(&format!(", payload: {bad}")),
                &[(&payload, "valid")],
            );
            let err = case.run(ENVELOPE, &meta).unwrap_err();
            assert!(err.contains("blocks[1]") && err.contains(needle), "{err}");
        }
    }

    #[test]
    fn a_case_with_no_blocks_takes_the_anchor_block_of_the_pyspec() {
        let w = world();
        let mut state = w.state.clone();
        // `get_store_from_state` of the pyspec helpers: a default block with the slot, the
        // state root and the bid of the state.
        let mut want = signed_block::<E>(0, 0).message;
        want.body.sync_aggregate.sync_committee_signature = [0; 96];
        want.body.signed_execution_payload_bid = SignedExecutionPayloadBid {
            message: state.latest_execution_payload_bid.clone(),
            signature: [0; 96],
        };
        want.state_root = state_root(&mut state).unwrap();
        assert_eq!(anchor_block(&w.state), Ok(want.clone()));
        let mut later = w.state.clone();
        later.slot = 3;
        let anchor = anchor_block(&later).unwrap();
        assert_eq!(
            (anchor.slot, anchor.state_root),
            (3, state_root(&mut later).unwrap())
        );

        // A message for that anchor of slot 0 is valid.
        let member = get_ptc(&w.state, 0).unwrap()[0];
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let name = case.object(
            "payload_attestation_message",
            &ptc_message(0, want.tree_hash_root(), member, true),
        );
        for head in ["", "blocks: []\n"] {
            let meta = ptc_meta(head, &[(&name, "valid", time_at(0) + 100)]);
            case.put("meta.yaml", meta.as_bytes());
            let reads = Reads::default();
            assert_eq!(run(&reads, &case.case("minimal", PTC)), Ok(()), "{head}");
        }
    }

    #[test]
    fn an_unsupported_input_fails_the_case() {
        let w = world();
        let ([member, _], _) = ptc_of(1);
        let mut case = CaseDir::new();
        case.config("0", &[]);
        let envelope = case.object("execution_payload_envelope", &envelope());
        let message = case.object(
            "payload_attestation_message",
            &ptc_message(1, block_root(), member, true),
        );
        let valid = envelope_meta(&blocks(""), &[(&envelope, "valid")]);
        assert_eq!(case.run(ENVELOPE, &valid), Ok(()));
        let anchor = name_of(&w.anchor);
        let one = |extra: &str| format!("- {{message: {envelope}, expected: valid{extra}}}\n");
        let head = format!("topic: execution_payload\n{}", blocks(""));
        for (meta, needle) in [
            (format!("{valid}foo: 1\n"), "`foo`"),
            (valid.replace("execution_payload\n", "beacon_block\n"), "topic"),
            (valid.replace("topic: execution_payload\n", ""), "topic"),
            (
                envelope_meta(&blocks(", payload_status: VALID"), &[(&envelope, "valid")]),
                "payload_status: the execution_payload topic does not read it",
            ),
            (
                envelope_meta(&blocks(", payload_status: SYNCING"), &[(&envelope, "valid")]),
                "payload_status: unknown status",
            ),
            (envelope_meta(&blocks(", bar: 1"), &[(&envelope, "valid")]), "`bar`"),
            (envelope_meta(&blocks(", failed: 1"), &[(&envelope, "valid")]), "failed"),
            (
                envelope_meta(
                    &blocks(&format!(", pending: true, payload: {envelope}")),
                    &[(&envelope, "valid")],
                ),
                "payload",
            ),
            (
                valid.replace(
                    &format!("{{block: {anchor}}}"),
                    &format!("{{block: {anchor}, failed: true}}"),
                ),
                "anchor",
            ),
            (
                format!("topic: execution_payload\nblocks: 3\nmessages:\n{}", one("")),
                "blocks",
            ),
            (
                format!("{valid}seen_partial_data_column_headers: [{{block_root: '0x00', header: x}}]\n"),
                "seen_partial_data_column_headers",
            ),
            (format!("{head}messages:\n{}", one(", subnet_id: 0")), "subnet_id"),
            (format!("{head}messages:\n{}", one(", column_index: 0")), "column_index"),
            (format!("{head}messages:\n{}", one(", group_id: x")), "group_id"),
            (format!("{head}messages:\n{}", one(", baz: 1")), "`baz`"),
            (
                format!("{head}messages:\n{}", one(", current_time_ms: 1")),
                "current_time_ms",
            ),
            (format!("{head}messages: []\n"), "no message"),
            (head.clone(), "messages"),
            (
                format!("{head}messages:\n- {{message: missing, expected: valid}}\n"),
                "missing",
            ),
        ] {
            let err = case.run(ENVELOPE, &meta).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}\n{meta}");
        }
        // An empty list of partial headers loads nothing, and passes.
        let meta = format!("{valid}seen_partial_data_column_headers: []\n");
        assert_eq!(case.run(ENVELOPE, &meta), Ok(()));
        // A payload attestation message needs its time.
        let meta = format!(
            "topic: payload_attestation_message\n{}messages:\n- {{message: {message}, expected: valid}}\n",
            blocks("")
        );
        let err = case.run(PTC, &meta).unwrap_err();
        assert!(err.contains("current_time_ms"), "{err}");
        let meta = ptc_meta(&blocks(""), &[(&message, "valid", time_at(1) + 100)])
            .replace("current_time_ms: ", "current_time_ms: -");
        let err = case.run(PTC, &meta).unwrap_err();
        assert!(err.contains("current_time_ms"), "{err}");
    }
}

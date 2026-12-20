//! The validation of gossip messages, by topic.
//!
//! `beacon_block`, `beacon_aggregate_and_proof`, `beacon_attestation_{subnet_id}`,
//! `payload_attestation_message`, `voluntary_exit`, `proposer_slashing`, `attester_slashing`,
//! `execution_payload` and `data_column_sidecar_{subnet_id}` have a validation. Each other topic is
//! IGNORE, and its payload is not decoded. A validation goes like this:
//!
//! 1. The payload is decoded by the fork of the slot of its envelope, for which the contract layer
//!    checked the fork digest. The slot in a block must be that slot: a block of another slot is
//!    IGNORE and is never decoded. The slot of the votes of an aggregate, of an attestation and of a
//!    payload attestation must be that slot too, else it is IGNORE. An operation has no block slot.
//!    The slots and epochs in it are content, and can be of an earlier fork, so they never select
//!    the schema.
//! 2. The chain core runs each check that needs no BLS, on its own thread: the function of the
//!    topic in [`gossip_validation`].
//! 3. The signatures go to cl-verify. The core does not wait for them, so a slow cl-verify holds no
//!    import. A gossip signer carries its index only, never a key (`VERIFY_ORIGIN_GOSSIP`): give
//!    [`Dispatch::new`] a client of that origin
//!    ([`BlsClient::for_gossip`](crate::verify::client::BlsClient::for_gossip)).
//! 4. After a VALID verdict only, the core adds the key of the message to `Seen`, and the message
//!    is ACCEPT.
//!
//! A block is imported after it is accepted, and its verdict does not wait for that
//! ([`super::imports`]). An execution payload envelope is handed to envelope import after it is
//! accepted: the core parks it until its data is available, or queues the import when the data
//! already is. ACCEPT does not wait for the data or the EL. A core without a data availability check
//! accepts no envelope: each one is IGNORE. No other message goes to a pool.
//!
//! A data column has KZG proofs in place of signatures. After its ACCEPT, and also after an IGNORE because its
//! block is not known or a service was late, it goes to the column fetch ([`Dispatch::with_columns`],
//! `gossip/columns.rs`). A message that has no time left before its validation starts is IGNORE and goes
//! nowhere, a column too.
//!
//! A block whose parent is not known is IGNORE, and goes to the parent fetch
//! ([`Dispatch::with_parent_fetch`]). So does a block with a VALID signature on the payload of a parent
//! that is not verified yet.
//! A block, an attester slashing, an aggregate, an attestation, a payload attestation and that envelope have
//! an effect ([`crate::core::actor`]).
//!
//! # The deadline
//!
//! cl-p2p gives a batch 500 ms, and then takes each message as IGNORE. A message here has
//! [`VALIDATE_TIMEOUT`] from the time that cl-p2p received it (`received_unix_ms`), also if it
//! waited in the stream before cl-chain read it. A message past its deadline is IGNORE. One
//! deadline holds for each step, the core's included: a late verdict of cl-verify does not reach
//! the core, and a core that is late does not change `Seen`.
//!
//! A message on a block whose post-state the core does not have is IGNORE. A block or an envelope is also
//! IGNORE while the core still has [`MAX_BLOCK_CHECKS_PER_PEER`](crate::core::MAX_BLOCK_CHECKS_PER_PEER)
//! of them from its peer to check. An overload, a core that stopped, and cl-verify without a verdict are
//! IGNORE. REJECT is only for bytes that are not the object, an INVALID signature and any other
//! [`RejectReason`].

use super::columns::Columns;
use super::decoded::decoded_bytes;
use super::imports::Imports;
use super::server::{Judge, Judged};
use crate::core::actor::verdict_by;
use crate::core::{
    CoreSender, Effect, GossipAnswer, Operation, PeerKey, Place, Source, SubmitError,
};
use crate::da::fetch::ColumnFetch;
use crate::fetch::ParentHandle;
use crate::verify::client::{BlsOutcome, BlsVerifier, KzgVerifier};
use consensus_types::caps::ObjectKind;
use consensus_types::codec::{decode, DecodeError, Object};
use consensus_types::das::ATTESTATION_SUBNET_COUNT;
use consensus_types::forked::{
    fork_at_slot, AttesterSlashing, SignedAggregateAndProof, SignedBeaconBlock,
};
use consensus_types::gloas::{self, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::{Root, Slot};
use consensus_types::ForkName;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict as Wire};
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer};
use gossip_validation::{IgnoreReason, RejectReason, Verdict};
use ipc::hello::system_ms;
use network_config::ForkSchedule;
use state_transition::{Preset, SignatureSet, SignerRef};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tree_hash::TreeHash;

/// The time a message has for its verdict, from its receipt by cl-p2p \[est\]: the 500 ms of
/// cl-p2p, less the way there and back and [`COMMIT_GRACE`].
pub const VALIDATE_TIMEOUT: Duration = Duration::from_millis(450);

/// How long after the deadline the core's last answer may come \[est\]. The core adds a key only
/// before the deadline. So the answer of a key that it added gets here, and no message is in `Seen`
/// with the verdict IGNORE.
pub const COMMIT_GRACE: Duration = Duration::from_millis(25);

/// The deadline of cl-p2p for a batch (`chain.v1` `GossipService.Validate`).
const P2P_DEADLINE_MS: u128 = 500;
const _: () = assert!(VALIDATE_TIMEOUT.as_millis() + COMMIT_GRACE.as_millis() < P2P_DEADLINE_MS);

/// The rule in the reasons of `topic`, its payload type and its object, if it has a validation.
fn rule(topic: i32) -> Option<(&'static str, PayloadType, ObjectKind)> {
    Some(match pb::Topic::try_from(topic).ok()? {
        pb::Topic::BeaconBlock => (
            "gloas/beacon_block",
            PayloadType::SignedBeaconBlock,
            ObjectKind::SignedBeaconBlock,
        ),
        pb::Topic::BeaconAggregateAndProof => (
            "gloas/beacon_aggregate_and_proof",
            PayloadType::SignedAggregateAndProof,
            ObjectKind::SignedAggregateAndProof,
        ),
        pb::Topic::BeaconAttestation => (
            "gloas/beacon_attestation",
            PayloadType::SingleAttestation,
            ObjectKind::SingleAttestation,
        ),
        pb::Topic::PayloadAttestationMessage => (
            "gloas/payload_attestation_message",
            PayloadType::PayloadAttestationMessage,
            ObjectKind::PayloadAttestationMessage,
        ),
        pb::Topic::VoluntaryExit => (
            "gloas/voluntary_exit",
            PayloadType::SignedVoluntaryExit,
            ObjectKind::SignedVoluntaryExit,
        ),
        pb::Topic::ProposerSlashing => (
            "gloas/proposer_slashing",
            PayloadType::ProposerSlashing,
            ObjectKind::ProposerSlashing,
        ),
        pb::Topic::AttesterSlashing => (
            "gloas/attester_slashing",
            PayloadType::AttesterSlashing,
            ObjectKind::AttesterSlashing,
        ),
        pb::Topic::ExecutionPayload => (
            "gloas/execution_payload",
            PayloadType::SignedExecutionPayloadEnvelope,
            ObjectKind::SignedExecutionPayloadEnvelope,
        ),
        pb::Topic::DataColumnSidecar => (
            "gloas/data_column_sidecar",
            PayloadType::DataColumnSidecar,
            ObjectKind::DataColumnSidecar,
        ),
        _ => return None,
    })
}

/// Whether the messages of `topic` have a validation here. Those of each other topic are IGNORE, so
/// the topic list of cl-p2p (`gossip-topics.toml`) names these topics only.
#[must_use]
pub fn has_validation(topic: pb::Topic) -> bool {
    rule(topic as i32).is_some()
}

/// Why a message is not ACCEPT.
pub(super) enum Refusal {
    /// No verdict and no proof.
    Ignore(String),
    /// A proven spec violation.
    Reject(String),
}

pub(super) fn ignore(why: impl ToString) -> Refusal {
    Refusal::Ignore(why.to_string())
}

/// Validates gossip messages on a chain core, with the signature checks of `V`.
pub struct Dispatch<E: Preset, V> {
    pub(super) core: CoreSender<E>,
    verifier: Arc<V>,
    pub(super) schedule: ForkSchedule,
    timeout: Duration,
    imports: Imports,
    /// `None` until [`Self::with_parent_fetch`].
    parents: Option<ParentHandle>,
    /// `None` until [`Self::with_columns`].
    pub(super) columns: Option<Columns>,
}

impl<E: Preset, V> Clone for Dispatch<E, V> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            verifier: Arc::clone(&self.verifier),
            schedule: self.schedule,
            timeout: self.timeout,
            imports: self.imports.clone(),
            parents: self.parents.clone(),
            columns: self.columns.clone(),
        }
    }
}

impl<E: Preset, V: BlsVerifier + 'static> Dispatch<E, V> {
    /// Messages of the network of `schedule` go to `core`, and their signatures to `verifier`, a
    /// client of `VERIFY_ORIGIN_GOSSIP`. Each message has [`VALIDATE_TIMEOUT`].
    pub fn new(core: CoreSender<E>, verifier: Arc<V>, schedule: ForkSchedule) -> Self {
        Self {
            core,
            verifier,
            schedule,
            timeout: VALIDATE_TIMEOUT,
            imports: Imports::new(),
            parents: None,
            columns: None,
        }
    }

    /// The same dispatch, which tells `parents` of each block whose parent is not known, or which needs
    /// the payload of its parent and that is not verified. The block is IGNORE, and gossip does not bring it
    /// again: the fetch gets it, and imports it after its ancestors and that payload.
    #[must_use]
    pub fn with_parent_fetch(mut self, parents: ParentHandle) -> Self {
        self.parents = Some(parents);
        self
    }

    /// The same dispatch with a validation for the data columns. `kzg` checks their proofs, and `fetch`
    /// stores them.
    #[must_use]
    pub fn with_columns<K: KzgVerifier + 'static>(
        mut self,
        kzg: Arc<K>,
        fetch: ColumnFetch,
    ) -> Self {
        self.columns = Some(Columns::new(kzg, fetch));
        self
    }

    /// The same dispatch, which waits for no import once `stop` turns true or its sender is dropped.
    pub(super) fn stopping(mut self, stop: watch::Receiver<bool>) -> Self {
        self.imports = self.imports.stopping(stop);
        self
    }

    /// The same dispatch where each message has `timeout`, in place of [`VALIDATE_TIMEOUT`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The verdict of one message, with [`Self::with_timeout`] from now. A test seam. The
    /// service path judges a batch.
    #[cfg(feature = "test-hooks")]
    pub async fn verdict(&self, message: pb::GossipMessage) -> (Wire, String) {
        self.validate(&message, Instant::now() + self.timeout).await
    }
}

impl<E: Preset, V: BlsVerifier + 'static> Judge for Dispatch<E, V> {
    /// Each message has a task of its own, so one that waits does not make the others late. The
    /// tasks stop if the caller drops the call.
    async fn judge(
        &self,
        messages: Vec<pb::GossipMessage>,
        dropped: BTreeSet<usize>,
    ) -> Vec<Judged> {
        let mut judged = vec![(Wire::Ignore, "the validation failed".to_owned()); messages.len()];
        let mut tasks = JoinSet::new();
        let (now, now_ms) = (Instant::now(), system_ms());
        for (i, message) in messages.into_iter().enumerate() {
            if dropped.contains(&i) {
                "the envelope was dropped undecoded (payload type or digest)"
                    .clone_into(&mut judged[i].1);
                continue;
            }
            // A time after ours gives no more than the whole timeout.
            let waited = now_ms.saturating_sub(u128::from(message.received_unix_ms));
            let waited = Duration::from_millis(u64::try_from(waited).unwrap_or(u64::MAX));
            let deadline = now + self.timeout.saturating_sub(waited);
            let dispatch = self.clone();
            tasks.spawn(async move { (i, dispatch.validate(&message, deadline).await) });
        }
        while let Some(done) = tasks.join_next().await {
            match done {
                Ok((i, verdict)) => judged[i] = verdict,
                Err(error) => tracing::error!(%error, "a gossip validation failed: IGNORE"),
            }
        }
        judged
    }
}

impl<E: Preset, V: BlsVerifier + 'static> Dispatch<E, V> {
    /// The verdict of `message` by its topic, IGNORE past `deadline`.
    async fn validate(&self, message: &pb::GossipMessage, deadline: Instant) -> Judged {
        let Some((rule, payload_type, kind)) = rule(message.topic) else {
            let why = format!("gossip: IGNORE no validation for topic {}", message.topic);
            return (Wire::Ignore, why);
        };
        let envelope = match &message.payload {
            Some(envelope) if envelope.payload_type == payload_type as i32 => envelope,
            _ => {
                let why = format!("{rule}: IGNORE no payload of the topic");
                return (Wire::Ignore, why);
            }
        };
        match self.object(kind, envelope, message, deadline).await {
            Ok(()) => (Wire::Accept, format!("{rule}: ACCEPT")),
            Err(Refusal::Ignore(why)) => (Wire::Ignore, format!("{rule}: IGNORE {why}")),
            Err(Refusal::Reject(why)) => (Wire::Reject, format!("{rule}: REJECT {why}")),
        }
    }

    /// The validation of `envelope`, a `kind` in `message` (see the module docs). `Ok` is ACCEPT: its
    /// key is in `Seen`.
    async fn object(
        &self,
        kind: ObjectKind,
        envelope: &Envelope,
        message: &pb::GossipMessage,
        deadline: Instant,
    ) -> Result<(), Refusal> {
        if Instant::now() >= deadline {
            return Err(ignore("the deadline passed before the validation"));
        }
        if kind == ObjectKind::DataColumnSidecar {
            return self.data_column(envelope, message, deadline).await;
        }
        // Before the decode, and until the verdict: the place of the peer, and room for the decoded
        // form.
        let place = match decoded_bytes(kind, &envelope.ssz).map_err(ignore)? {
            Some(bytes) => {
                let place = self.core.gossip_place(peer(message), bytes, deadline);
                Some(place.await.map_err(ignore)?)
            }
            None => None,
        };
        let (mut block, mut kept) = (None, None);
        let checked = match (kind, &place) {
            (ObjectKind::SignedExecutionPayloadEnvelope, Some(place)) => {
                return self.execution_payload(envelope, place, deadline).await;
            }
            (ObjectKind::SignedBeaconBlock, Some(place)) => {
                let decoded = Arc::new(self.decode_block(envelope)?);
                block = Some(Arc::clone(&decoded));
                let place = Arc::clone(place);
                self.core.check_gossip_block(decoded, place, deadline)
            }
            _ => {
                let subnet_id = message.subnet_id;
                let operation = decode_operation(kind, envelope, subnet_id, &self.schedule)?;
                kept = Some(operation.clone());
                let checked = self
                    .core
                    .check_gossip_operation(operation, place.clone(), deadline);
                checked.await
            }
        };
        let (sets, seen_key) = match core_answer(checked, deadline).await? {
            Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
            verdict => {
                if matches!(verdict, Verdict::Ignore(IgnoreReason::UnknownParent(_))) {
                    self.ask_for(block.as_deref(), message, ParentHandle::want_block);
                }
                return settled(verdict);
            }
        };
        let wire_sets = sets.iter().map(gossip_set).collect::<Result<_, _>>()?;
        match verdict_by(&*self.verifier, wire_sets, deadline).await {
            BlsOutcome::Valid => {}
            BlsOutcome::Invalid => {
                return settled(Verdict::Reject(RejectReason::InvalidSignature));
            }
            BlsOutcome::NoVerdict(why) => return Err(Refusal::Ignore(why)),
        }
        let effect = match &block {
            Some(block) => Some(self.import_of(Arc::clone(block), message)?),
            None => kept.and_then(|operation| operation.effect(sets)),
        };
        let added = self.core.commit_seen(seen_key, effect, deadline).await;
        let verdict = core_answer(added, deadline + COMMIT_GRACE).await?;
        if matches!(
            verdict,
            Verdict::Ignore(IgnoreReason::ParentPayloadNotVerified(_))
        ) {
            let want = ParentHandle::want_after_payload;
            self.ask_for(block.as_deref(), message, want);
        }
        settled(verdict)
    }

    /// Tells the parent fetch with `want` of `block`, which came in `message` and cannot be imported yet.
    fn ask_for(
        &self,
        block: Option<&gloas::SignedBeaconBlock<E>>,
        message: &pb::GossipMessage,
        want: fn(&ParentHandle, Root, Slot, PeerKey),
    ) {
        if let (Some(block), Some(parents)) = (block, &self.parents) {
            let root = block.message.tree_hash_root();
            want(parents, root, block.message.slot, peer(message));
        }
    }

    /// The import of `block`, which came in `message`. It starts with the commit to `Seen`.
    fn import_of(
        &self,
        block: Arc<gloas::SignedBeaconBlock<E>>,
        message: &pb::GossipMessage,
    ) -> Result<Effect<E>, Refusal> {
        let import = self
            .imports
            .reserve(&self.core, block, Source::Peer(peer(message)));
        import.map_err(ignore)
    }

    /// The Gloas block of `envelope`, decoded by the fork of its slot.
    fn decode_block(&self, envelope: &Envelope) -> Result<gloas::SignedBeaconBlock<E>, Refusal> {
        let slot = SignedBeaconBlock::<E>::peek_slot(&envelope.ssz)?;
        if slot != envelope.slot {
            return Err(ignore(format!(
                "the slot {slot} of the block is not the slot of its envelope, {}",
                envelope.slot
            )));
        }
        match SignedBeaconBlock::from_ssz_bytes_by_slot(&envelope.ssz, &self.schedule)? {
            SignedBeaconBlock::Gloas(block) => Ok(block),
            SignedBeaconBlock::Fulu(_) => Err(ignore("no validation for a Fulu block")),
        }
    }

    /// `execution_payload`: decode by the envelope slot, check without BLS, verify the wire
    /// sets the core built, then park or queue the import. `Seen` changes only if that keeps it.
    /// The checks and the admit share the decoded envelope and its `place`.
    async fn execution_payload(
        &self,
        envelope: &Envelope,
        place: &Arc<Place>,
        deadline: Instant,
    ) -> Result<(), Refusal> {
        let signed = Arc::new(decode_payload_envelope::<E>(envelope, &self.schedule)?);
        let wire = Arc::new(Mutex::new(Vec::new()));
        let checked = self.core.check_gossip_envelope(
            Arc::clone(&signed),
            Arc::clone(&wire),
            Arc::clone(place),
            deadline,
        );
        let seen_key = match core_answer(checked, deadline).await? {
            Verdict::Pending { seen_key, .. } => seen_key,
            verdict => return settled(verdict),
        };
        let sets = wire.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if sets.is_empty() {
            return Err(ignore("the envelope has no signature set"));
        }
        match verdict_by(&*self.verifier, sets, deadline).await {
            BlsOutcome::Valid => {}
            BlsOutcome::Invalid => return settled(Verdict::Reject(RejectReason::InvalidSignature)),
            BlsOutcome::NoVerdict(why) => return Err(Refusal::Ignore(why)),
        }
        let place = Arc::clone(place);
        let added = self
            .core
            .admit_gossip_envelope(seen_key, signed, place, deadline);
        settled(core_answer(added, deadline + COMMIT_GRACE).await?)
    }
}

/// The peer that cl-p2p got `message` from.
fn peer(message: &pb::GossipMessage) -> PeerKey {
    PeerKey::new(peer_id(message))
}

/// The ID of that peer, empty if `message` names none.
pub(super) fn peer_id(message: &pb::GossipMessage) -> &str {
    let peer = message.propagation_source.as_ref();
    peer.map_or("", |peer| &peer.id)
}

/// The Gloas envelope of `envelope`, decoded by the fork of its slot. A payload slot that is
/// not that slot is IGNORE, and the block is not decoded from the mismatched slot.
fn decode_payload_envelope<E: Preset>(
    envelope: &Envelope,
    schedule: &ForkSchedule,
) -> Result<SignedExecutionPayloadEnvelope<E>, Refusal> {
    let fork = fork_at_slot::<E>(schedule, envelope.slot)?;
    let signed = match decode::<E>(
        ObjectKind::SignedExecutionPayloadEnvelope,
        fork,
        &envelope.ssz,
    )? {
        Object::SignedExecutionPayloadEnvelope(signed) => signed,
        _ => return Err(ignore("the payload is not an execution payload envelope")),
    };
    let slot = signed.message.payload.slot_number;
    if slot != envelope.slot {
        return Err(ignore(format!(
            "the slot {slot} of the payload is not the slot of its envelope, {}",
            envelope.slot
        )));
    }
    Ok(signed)
}

/// The [`Operation`] of `envelope`, decoded by the fork of the slot of the envelope (see the module
/// docs). Only an attestation has a `subnet_id`.
fn decode_operation<E: Preset>(
    kind: ObjectKind,
    envelope: &Envelope,
    subnet_id: u32,
    schedule: &ForkSchedule,
) -> Result<Operation<E>, Refusal> {
    let fork = fork_at_slot::<E>(schedule, envelope.slot)?;
    let of_envelope = |slot| {
        if slot == envelope.slot {
            return Ok(());
        }
        Err(ignore(format!(
            "the slot {slot} of the votes is not the slot of its envelope, {}",
            envelope.slot
        )))
    };
    match decode::<E>(kind, fork, &envelope.ssz)? {
        Object::SignedVoluntaryExit(exit) => Ok(Operation::VoluntaryExit(exit)),
        Object::ProposerSlashing(slashing) => Ok(Operation::ProposerSlashing(Box::new(slashing))),
        Object::AttesterSlashing(AttesterSlashing::Gloas(slashing)) => {
            Ok(Operation::AttesterSlashing(Arc::new(slashing)))
        }
        Object::SignedAggregateAndProof(SignedAggregateAndProof::Gloas(signed)) => {
            of_envelope(signed.message.aggregate.data.slot)?;
            Ok(Operation::Aggregate(Arc::new(signed)))
        }
        // The object of Fulu has the same shape and other rules.
        Object::SingleAttestation(attestation) if fork == ForkName::Gloas => {
            of_envelope(attestation.data.slot)?;
            let subnet_id = u64::from(subnet_id);
            if subnet_id >= ATTESTATION_SUBNET_COUNT {
                return Err(ignore(format!("no attestation subnet {subnet_id}")));
            }
            Ok(Operation::Attestation {
                attestation: Box::new(attestation),
                subnet_id,
            })
        }
        Object::PayloadAttestationMessage(message) => {
            of_envelope(message.data.slot)?;
            Ok(Operation::PayloadAttestation(Box::new(message)))
        }
        _ => Err(ignore(format!("no validation for a {kind:?} of {fork}"))),
    }
}

/// REJECT only for bytes that are not the object. A slot without a shape is no proof.
impl From<DecodeError> for Refusal {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::TooLarge { .. } | DecodeError::Ssz(_) => Self::Reject(e.to_string()),
            DecodeError::NotInFork { .. }
            | DecodeError::NeedsNetworkCaps { .. }
            | DecodeError::PreFulu { .. } => ignore(e),
        }
    }
}

/// The verdict of the core on an item that it took, by `deadline`. Each failure is IGNORE.
pub(super) async fn core_answer(
    answer: Result<oneshot::Receiver<GossipAnswer>, SubmitError>,
    deadline: Instant,
) -> Result<Verdict, Refusal> {
    match tokio::time::timeout_at(deadline, answer.map_err(ignore)?).await {
        Ok(Ok(verdict)) => verdict.map_err(ignore),
        Ok(Err(_)) => Err(ignore("the chain core stopped")),
        Err(_) => Err(ignore("no answer of the chain core by the deadline")),
    }
}

/// `Ok` only for ACCEPT.
pub(super) fn settled(verdict: Verdict) -> Result<(), Refusal> {
    match verdict {
        Verdict::Accept => Ok(()),
        Verdict::Ignore(why) => Err(Refusal::Ignore(format!("{why:?}"))),
        Verdict::Reject(why) => Err(Refusal::Reject(format!("{why:?}"))),
        Verdict::Pending { .. } => Err(ignore("the signature is not checked")),
    }
}

/// `set` for verify.v1, each signer a validator index without its key.
fn gossip_set(set: &SignatureSet) -> Result<BlsSet, Refusal> {
    let signer = |signer: &SignerRef| match *signer {
        SignerRef::Validator(validator_index) => Ok(Signer {
            validator_index,
            namespace: KeyNamespace::Validator as i32,
            ..Default::default()
        }),
        _ => Err(ignore("a gossip signer is not a validator index")),
    };
    Ok(BlsSet {
        signers: set.signers().iter().map(signer).collect::<Result<_, _>>()?,
        signing_root: set.signing_root().to_vec(),
        signature: set.signature().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{queue, ChainCore, SlotStart};
    use crate::import::store::ImportStore;
    use crate::persist::envelopes::envelope_of;
    use crate::testing::{gloas_block, gloas_block_on, Spec};
    use consensus_types::common::{AttestationData, Checkpoint, SingleAttestation};
    use consensus_types::gloas::IndexedAttestation;
    use consensus_types::primitives::ValidatorIndex;
    use consensus_types::{fulu, Mainnet, Minimal};
    use ethswarm_proto::common::PeerId;
    use gossip_validation::Seen;
    use network_config::{ChainConfig, Network};
    use ssz::Encode;
    use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
    use testkit::anchor::load_anchor;
    use tokio::runtime::Handle;

    /// A cl-verify that no test here calls.
    struct NoCall;

    impl BlsVerifier for NoCall {
        async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
            panic!("no VerifyBls call")
        }
    }

    /// The core on the genesis anchor of the pinned export.
    fn core() -> ChainCore<Minimal> {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        AnchorFiles::genesis(&pinned.export)
            .unwrap()
            .write(dir.path())
            .unwrap();
        let (state, block) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        ChainCore::from_anchor(state, block, pinned.config.clone())
            .unwrap()
            .with_import_store(ImportStore::memory_only())
    }

    /// Validator 5 votes twice for target epoch 0.
    fn double_vote() -> gloas::AttesterSlashing<Minimal> {
        let checkpoint = || Checkpoint {
            epoch: 0,
            root: Root::ZERO,
        };
        let vote = |n: u8| IndexedAttestation {
            attesting_indices: vec![5 as ValidatorIndex].try_into().unwrap(),
            data: AttestationData {
                slot: 1,
                index: 0,
                beacon_block_root: Root::repeat_byte(n),
                source: checkpoint(),
                target: checkpoint(),
            },
            signature: [n; 96],
        };
        gloas::AttesterSlashing {
            attestation_1: vote(1),
            attestation_2: vote(2),
        }
    }

    /// The answer of the core to the commit of [`double_vote`] with a deadline in `time`, and the
    /// core after it. `verified` is false for a commit without the sets that cl-verify checked.
    async fn commit(time: Duration, verified: bool) -> (GossipAnswer, ChainCore<Minimal>) {
        let (sender, items) = queue::<Minimal>(4);
        let runtime = Handle::current();
        let writer = core().spawn(items, Arc::new(NoCall), runtime).unwrap();
        let slashing = Arc::new(double_vote());
        let check = Operation::AttesterSlashing(Arc::clone(&slashing));
        let checked = sender
            .check_gossip_operation(check, None, Instant::now() + MINUTE)
            .await;
        let (mut sets, seen_key) = match checked.unwrap().await.unwrap() {
            Ok(Verdict::Pending { bls_sets, seen_key }) => (bls_sets, seen_key),
            other => panic!("not pending: {other:?}"),
        };
        if !verified {
            sets.clear();
        }
        let effect = Operation::AttesterSlashing(slashing).effect(sets);
        let added = sender
            .commit_seen(seen_key, effect, Instant::now() + time)
            .await;
        // The caller waits, so only the deadline can stop the commit.
        let answer = added.unwrap().await.unwrap();
        drop(sender);
        let core = tokio::task::spawn_blocking(move || writer.join().unwrap());
        (answer, core.await.unwrap())
    }

    const MINUTE: Duration = Duration::from_secs(60);

    /// A commit that the core takes at its deadline has no verdict, and neither `Seen` nor fork
    /// choice changes. The same commit in time is ACCEPT.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_commit_changes_nothing() {
        let (answer, core) = commit(Duration::ZERO, true).await;
        assert_eq!(answer, Err("the chain core was busy until the deadline"));
        assert_eq!(core.seen(), &Seen::default());
        assert!(core.fork_choice().equivocating_indices().is_empty());

        let (answer, core) = commit(MINUTE, true).await;
        assert_eq!(answer, Ok(Verdict::Accept));
        assert!(core.seen().has_attester_slashing(5));
        assert_eq!(core.fork_choice().equivocating_indices(), &[5].into());
    }

    /// The core has the block of the anchor and not its post-state: no proof against a block on it, or
    /// against its envelope. With the state, the same messages are Pending or a proof.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_on_a_block_without_a_state_is_ignored() {
        for has_state in [true, false] {
            let core = core();
            let root = core.head().block_root;
            let anchor = core.fork_choice().block(root).unwrap();
            let mut signed = envelope_of(anchor, root, 0);
            let now = u128::from(core.state(&root).unwrap().genesis_time) * 1_000 + 9 * 6_000;
            let mut core = core.with_clock(Arc::new(move || now));
            if !has_state {
                core = core.without_states();
            }
            let (sender, items) = queue::<Minimal>(4);
            let writer = core.spawn(items, Arc::new(NoCall), Handle::current());
            let deadline = Instant::now() + MINUTE;
            let block = Arc::new(gloas_block_on(9, &[], *root).0);
            let place = sender.gossip_place(PeerKey::new(""), 1, deadline).await;
            let place = place.unwrap();
            let block = sender.check_gossip_block(block, Arc::clone(&place), deadline);
            signed.message.payload.slot_number = 9;
            let signed = Arc::new(signed);
            let envelope = sender.check_gossip_envelope(signed, Arc::default(), place, deadline);
            let block = block.unwrap().await.unwrap();
            let envelope = envelope.unwrap().await.unwrap();
            if has_state {
                assert!(matches!(block, Ok(Verdict::Pending { .. })), "{block:?}");
                assert!(matches!(envelope, Ok(Verdict::Reject(_))), "{envelope:?}");
            } else {
                for answer in [block, envelope] {
                    assert!(answer.unwrap_err().contains("no state"));
                }
            }
            drop(sender);
            let end = tokio::task::spawn_blocking(move || writer.unwrap().join().unwrap());
            end.await.unwrap();
        }
    }

    /// Fork choice takes no set that cl-verify did not check. The verdict stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_set_without_a_verdict_does_not_reach_fork_choice() {
        let (answer, core) = commit(MINUTE, false).await;
        assert_eq!(answer, Ok(Verdict::Accept));
        assert!(core.fork_choice().equivocating_indices().is_empty());
    }

    /// The core thread runs no shuffle, and waits for none: with the one blocking thread of the
    /// runtime held, it answers each aggregate, IGNORE. After that thread is free, the committees of
    /// the next epoch of its head are there before the first message asks for them.
    #[test]
    fn the_core_thread_does_not_wait_for_a_shuffle() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        runtime.spawn_blocking(move || held.recv());
        let core = core();
        let root = core.head().block_root;
        let now = u128::from(core.state(&root).unwrap().genesis_time) * 1_000 + 9 * 6_000;
        let core = core.with_clock(Arc::new(move || now));
        let (sender, items) = queue::<Minimal>(4);
        let handle = runtime.handle().clone();
        let writer = core.spawn(items, Arc::new(NoCall), handle).unwrap();
        let check = |slot: u64, aggregator_index: u64| {
            let mut committee_bits = ssz::BitVector::new();
            committee_bits.set(0, true).unwrap();
            let checkpoint = || Checkpoint {
                epoch: slot / 8,
                root,
            };
            let message = gloas::AggregateAndProof {
                aggregator_index,
                aggregate: gloas::Attestation {
                    aggregation_bits: ssz::ProgressiveBitList::with_capacity(1),
                    data: AttestationData {
                        slot,
                        index: 0,
                        beacon_block_root: root,
                        source: checkpoint(),
                        target: checkpoint(),
                    },
                    signature: [1; 96],
                    committee_bits,
                },
                selection_proof: [2; 96],
            };
            let signed = gloas::SignedAggregateAndProof {
                message,
                signature: [3; 96],
            };
            let check = Operation::Aggregate(Arc::new(signed));
            let answer = sender.check_gossip_operation(check, None, Instant::now() + MINUTE);
            let answer = runtime.block_on(answer);
            answer.unwrap().blocking_recv().unwrap().unwrap()
        };
        let no_committees = |verdict: &Verdict| {
            matches!(verdict, Verdict::Ignore(IgnoreReason::NoTargetState { .. }))
        };
        for index in 0..100 {
            assert!(no_committees(&check(1, index)));
        }
        release.send(()).unwrap();
        // The blocking thread takes its tasks in order, so this one is after each shuffle.
        runtime.block_on(runtime.spawn_blocking(|| ())).unwrap();
        // The one bit of the aggregate is not the length of a committee.
        let judged = check(8, 5);
        let wrong_length = RejectReason::AggregationBitsLength {
            bits: 1,
            committee: 4,
        };
        assert_eq!(judged, Verdict::Reject(wrong_length));
        drop(sender);
        writer.join().unwrap();
    }

    /// The slot of the envelope selects the schema. A slashing of Fulu has no validation: IGNORE.
    #[test]
    fn an_operation_is_decoded_by_the_fork_of_its_envelope() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let schedule = config.fork_schedule();
        let gloas_slot = schedule
            .fork_epoch(consensus_types::ForkName::Gloas)
            .unwrap()
            * 32;
        let decoded = |slot, ssz: Vec<u8>| {
            let envelope = Envelope {
                slot,
                ssz,
                ..Default::default()
            };
            decode_operation::<Mainnet>(ObjectKind::AttesterSlashing, &envelope, 0, schedule)
        };
        // Empty index lists: the schemas of the two forks have the same bytes.
        let vote = || fulu::IndexedAttestation::<Mainnet> {
            attesting_indices: Vec::new().try_into().unwrap(),
            data: double_vote().attestation_1.data,
            signature: [1; 96],
        };
        let ssz = fulu::AttesterSlashing {
            attestation_1: vote(),
            attestation_2: vote(),
        };
        let ssz = ssz.as_ssz_bytes();
        let gloas = decoded(gloas_slot, ssz.clone());
        assert!(matches!(gloas, Ok(Operation::AttesterSlashing(_))));
        for slot in [gloas_slot - 1, 0] {
            assert!(
                matches!(decoded(slot, ssz.clone()), Err(Refusal::Ignore(_))),
                "{slot}"
            );
        }
    }

    /// A single attestation of Fulu has the same bytes and other rules, so it has no validation:
    /// IGNORE.
    #[test]
    fn a_single_attestation_is_decoded_by_the_fork_of_its_envelope() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let schedule = config.fork_schedule();
        let gloas_slot = schedule.fork_epoch(ForkName::Gloas).unwrap() * 32;
        let decoded = |slot| {
            let mut data = double_vote().attestation_1.data;
            data.slot = slot;
            let vote = SingleAttestation {
                committee_index: 0,
                attester_index: 5,
                data,
                signature: [1; 96],
            };
            let envelope = Envelope {
                slot,
                ssz: vote.as_ssz_bytes(),
                ..Default::default()
            };
            let kind = ObjectKind::SingleAttestation;
            decode_operation::<Mainnet>(kind, &envelope, 63, schedule)
        };
        let taken = decoded(gloas_slot);
        assert!(matches!(
            taken,
            Ok(Operation::Attestation { subnet_id: 63, .. })
        ));
        assert!(matches!(decoded(gloas_slot - 1), Err(Refusal::Ignore(_))));
    }

    /// Gloas adds the payload attestation messages: one of an earlier slot has no shape. IGNORE.
    #[test]
    fn a_ptc_message_is_decoded_by_the_fork_of_its_envelope() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let schedule = config.fork_schedule();
        let gloas = schedule.fork_epoch(consensus_types::ForkName::Gloas);
        let gloas_slot = gloas.unwrap() * 32;
        let decoded = |slot, envelope_slot| {
            let message = gloas::PayloadAttestationMessage {
                validator_index: 5,
                data: gloas::PayloadAttestationData {
                    beacon_block_root: Root::ZERO,
                    slot,
                    payload_present: true,
                    blob_data_available: true,
                },
                signature: [1; 96],
            };
            let envelope = Envelope {
                slot: envelope_slot,
                ssz: message.as_ssz_bytes(),
                ..Default::default()
            };
            let kind = ObjectKind::PayloadAttestationMessage;
            decode_operation::<Mainnet>(kind, &envelope, 0, schedule)
        };
        let taken = decoded(gloas_slot, gloas_slot);
        assert!(matches!(taken, Ok(Operation::PayloadAttestation(_))));
        for (slot, envelope_slot) in [
            (gloas_slot - 1, gloas_slot - 1),
            (gloas_slot - 1, gloas_slot),
            (gloas_slot, gloas_slot - 1),
        ] {
            let refused = decoded(slot, envelope_slot);
            assert!(
                matches!(refused, Err(Refusal::Ignore(_))),
                "{slot} {envelope_slot}"
            );
        }
    }

    /// The core gets the import of a block from the peer of its message.
    #[tokio::test]
    async fn an_import_comes_from_the_peer_of_its_message() {
        let (core, mut items) = queue::<Spec>(1);
        let config = ChainConfig::load(Network::Mainnet).unwrap();
        let dispatch = Dispatch::new(core, Arc::new(NoCall), *config.fork_schedule());
        let id = "16Uiu2HAm".to_owned();
        let message = pb::GossipMessage {
            propagation_source: Some(PeerId { id }),
            ..Default::default()
        };
        let block = Arc::new(gloas_block(9, &[]).0);
        let Ok(Effect::Import(block)) = dispatch.import_of(block, &message) else {
            panic!("the effect of a block is its import");
        };
        let start = SlotStart::new(0, Arc::new(|| 0));
        assert!(block.start.send(start).is_ok());
        let peer = Source::Peer(PeerKey::new("16Uiu2HAm"));
        assert_eq!(items.import_source().await, peer);
    }

    #[test]
    fn the_key_of_a_message_is_its_peer() {
        let mut message = pb::GossipMessage::default();
        assert_eq!(peer(&message), PeerKey::new(""));
        let id = "16Uiu2HAm".to_owned();
        message.propagation_source = Some(PeerId { id });
        assert_eq!(peer(&message), PeerKey::new("16Uiu2HAm"));
        assert_ne!(peer(&message), PeerKey::new(""));
    }
}

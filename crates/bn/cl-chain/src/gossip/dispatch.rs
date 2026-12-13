//! The validation of gossip messages, by topic.
//!
//! Only `beacon_block` has a validation. Each other topic is IGNORE, and its payload is not
//! decoded. The validation of a block goes like this:
//!
//! 1. The slot in the block is the slot of its envelope. The contract layer checked the fork
//!    digest for the slot of the envelope only, so a block of another slot is IGNORE and is
//!    never decoded. Then the block is decoded by the fork of its slot.
//! 2. The chain core runs each check that needs no BLS, on its own thread
//!    ([`gossip_validation::validate_beacon_block_gossip`]).
//! 3. The signature goes to cl-verify. The core does not wait for it, so a slow cl-verify holds no
//!    import. A gossip signer carries its index only, never a key (`VERIFY_ORIGIN_GOSSIP`): give
//!    [`Dispatch::new`] a client of that origin
//!    ([`BlsClient::gossip`](crate::verify::client::BlsClient::gossip)).
//! 4. After a VALID verdict only, the core adds the key of the block to `Seen`, and the block is
//!    ACCEPT.
//!
//! The block is not imported: ACCEPT is the gossip verdict alone.
//!
//! # The deadline
//!
//! cl-p2p gives a batch 500 ms, and then takes each message as IGNORE. A message here has
//! [`VALIDATE_TIMEOUT`] from the time that cl-p2p received it (`received_unix_ms`), also if it
//! waited in the stream before cl-chain read it. A message past its deadline is IGNORE. One
//! deadline holds for each step, the core's included: a late verdict of cl-verify does not reach
//! the core, and a core that is late does not change `Seen`.
//!
//! An overload, a core that stopped, and cl-verify without a verdict are IGNORE. REJECT is only
//! for bytes that are no block, an INVALID signature and a [`RejectReason`].

use super::server::{Judge, Judged};
use crate::core::actor::verdict_by;
use crate::core::{CoreSender, GossipAnswer, SubmitError};
use crate::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::codec::DecodeError;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::gloas;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict as Wire};
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer};
use gossip_validation::{RejectReason, Verdict};
use ipc::hello::system_ms;
use network_config::ForkSchedule;
use state_transition::{Preset, SignatureSet, SignerRef};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;

/// The time a message has for its verdict, from its receipt by cl-p2p \[est\]: the 500 ms of
/// cl-p2p, less the way there and back and [`COMMIT_GRACE`].
pub const VALIDATE_TIMEOUT: Duration = Duration::from_millis(450);

/// How long after the deadline the core's last answer may come \[est\]. The core adds a key only
/// before the deadline. So the answer of a key that it added gets here, and no block is in `Seen`
/// with the verdict IGNORE.
pub const COMMIT_GRACE: Duration = Duration::from_millis(25);

/// The deadline of cl-p2p for a batch (`chain.v1` `GossipService.Validate`).
const P2P_DEADLINE_MS: u128 = 500;
const _: () = assert!(VALIDATE_TIMEOUT.as_millis() + COMMIT_GRACE.as_millis() < P2P_DEADLINE_MS);

/// The rule of the reasons of a block.
const BEACON_BLOCK: &str = "gloas/beacon_block";

/// Why a message is not ACCEPT.
enum Refusal {
    /// No verdict and no proof.
    Ignore(String),
    /// A proven spec violation.
    Reject(String),
}

fn ignore(why: impl ToString) -> Refusal {
    Refusal::Ignore(why.to_string())
}

/// Validates gossip messages on a chain core, with the signature checks of `V`.
pub struct Dispatch<E: Preset, V> {
    core: CoreSender<E>,
    verifier: Arc<V>,
    schedule: ForkSchedule,
    timeout: Duration,
}

impl<E: Preset, V> Clone for Dispatch<E, V> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            verifier: Arc::clone(&self.verifier),
            schedule: self.schedule,
            timeout: self.timeout,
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
        }
    }

    /// The same dispatch where each message has `timeout`, in place of [`VALIDATE_TIMEOUT`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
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
        let envelope = match &message.payload {
            _ if message.topic != pb::Topic::BeaconBlock as i32 => {
                let why = format!("gossip: IGNORE no validation for topic {}", message.topic);
                return (Wire::Ignore, why);
            }
            Some(envelope) if envelope.payload_type == PayloadType::SignedBeaconBlock as i32 => {
                envelope
            }
            _ => return (Wire::Ignore, format!("{BEACON_BLOCK}: IGNORE no block")),
        };
        match self.beacon_block(envelope, deadline).await {
            Ok(()) => (Wire::Accept, format!("{BEACON_BLOCK}: ACCEPT")),
            Err(Refusal::Ignore(why)) => (Wire::Ignore, format!("{BEACON_BLOCK}: IGNORE {why}")),
            Err(Refusal::Reject(why)) => (Wire::Reject, format!("{BEACON_BLOCK}: REJECT {why}")),
        }
    }

    /// The `beacon_block` topic (see the module docs). `Ok` is ACCEPT: the block is in `Seen`.
    async fn beacon_block(&self, envelope: &Envelope, deadline: Instant) -> Result<(), Refusal> {
        if Instant::now() >= deadline {
            return Err(ignore("the deadline passed before the validation"));
        }
        let block = self.decode_block(envelope)?;
        let checked = self.core.check_gossip_block(block, deadline);
        let (sets, seen_key) = match core_answer(checked, deadline).await? {
            Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
            verdict => return settled(verdict),
        };
        let sets = sets.iter().map(gossip_set).collect::<Result<_, _>>()?;
        match verdict_by(&*self.verifier, sets, deadline).await {
            BlsOutcome::Valid => {}
            BlsOutcome::Invalid => {
                return settled(Verdict::Reject(RejectReason::InvalidSignature));
            }
            BlsOutcome::NoVerdict(why) => return Err(Refusal::Ignore(why)),
        }
        let added = self.core.commit_seen(seen_key, deadline);
        settled(core_answer(added, deadline + COMMIT_GRACE).await?)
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
async fn core_answer(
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
fn settled(verdict: Verdict) -> Result<(), Refusal> {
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

//! The deposit verdicts of an import, fetched before its state transition (ADR-011).
//!
//! The transition asks for the verdict of a deposit signature in two places: at an epoch
//! boundary, for a pending deposit of a new key, and in the parent payload, for a builder
//! deposit of a new key. [`prefetch`] lists each set that it can ask for. The chain core sends
//! them to a [`DepositVerifier`] after the proposer signature and before the first
//! `process_slot`, keeps the verdicts in [`DepositVerdicts`], and does other work while it has no
//! answer. The transition only reads that cache: it never waits for cl-verify on a deposit.
//!
//! - A key that fails `KeyValidate` (the identity, off the curve, off the subgroup) or a
//!   signature that does not decode is `false`, as `bls.Verify` says. cl-verify says the same, but
//!   cl-chain finds it itself and sends no request: anyone can make such a deposit, and its verdict
//!   must not wait for cl-verify. This is point decoding, not a signature check.
//! - An INVALID verdict is `false` too. The spec then skips the deposit: the block stays valid.
//! - No verdict (a timeout, an overload, an unavailable cl-verify) is missing, and is not kept.
//!   A transition that needs it is IGNORE. The next import asks again.
//!
//! A verdict is a fact about one signature, so the cache needs no chain context. The key is the
//! signing root, which commits to the deposit message and its key, with the signature: a VALID
//! verdict must not answer for another signature on the same message.
//!
//! The production [`DepositVerifier`] is the [`BlsClient`] of the import. A deposit key has no registry
//! index, so it goes to cl-verify as an external signer (`proto/ethswarm/verify/v1/verify.proto`). A
//! cl-verify that does not know that signer gives no verdict.

use crate::verify::client::{external_signer, BlsClient, BlsOutcome, MAX_BLS_SETS};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{BLSSignature, Root, Version};
use crypto_bls::{PublicKey, Signature};
use ethswarm_proto::verify::BlsSet;
use state_transition::accessors::is_builder_withdrawal_credential;
use state_transition::per_block::builder::builder_deposit_signature_set;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::{BackendError, Preset, SignatureSet, SignerRef};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::runtime::Handle;
use tokio::time::Instant;

/// The most deposit verdicts that the chain core keeps \[est\], about 1 MiB. One import needs
/// at most 64 for the parent payload and 16 for each epoch boundary. Past it, the oldest goes,
/// but no verdict that the running import needs.
pub const MAX_DEPOSIT_VERDICTS: usize = 8_192;

/// The verdicts of one [`DepositVerifier::verify_deposits`] call.
pub type DepositVerdictsFuture<'a> = Pin<Box<dyn Future<Output = Vec<BlsOutcome>> + Send + 'a>>;

/// Checks deposit signatures. Each set has one inline key, which passed `KeyValidate`.
pub trait DepositVerifier: Send + Sync {
    /// One verdict for each of `sets`, in order, by `deadline`. At most [`MAX_BLS_SETS`] sets, which
    /// is what one VerifyBls request takes.
    /// An answer of another length is no verdict for any of them.
    fn verify_deposits(
        &self,
        sets: Vec<SignatureSet>,
        deadline: Instant,
    ) -> DepositVerdictsFuture<'_>;
}

impl DepositVerifier for BlsClient {
    fn verify_deposits(
        &self,
        sets: Vec<SignatureSet>,
        deadline: Instant,
    ) -> DepositVerdictsFuture<'_> {
        Box::pin(async move {
            match sets.iter().map(deposit_set).collect() {
                Some(wire) => self.verify_each(wire, deadline).await,
                None => vec![BlsOutcome::NoVerdict("a set is not of a deposit".into()); sets.len()],
            }
        })
    }
}

/// The verify.v1 set of a deposit. `None` if its signer is not one key of its own.
fn deposit_set(set: &SignatureSet) -> Option<BlsSet> {
    let [SignerRef::Inline(key)] = set.signers() else {
        return None;
    };
    Some(BlsSet {
        signers: vec![external_signer(key)],
        signing_root: set.signing_root().to_vec(),
        signature: set.signature().to_vec(),
    })
}

/// Each deposit signature set that the import of `block` can ask a verdict for, from `state`, the
/// state where its slot loop starts. It can list more than the transition asks for: the pending
/// deposits have no finality filter, and each 0xb0 request is in it whatever `state` says of its
/// key, as an earlier request of the same payload can change the registry.
///
/// The caller bounds the slots from `state` to `block`: each epoch boundary adds up to 16 sets.
pub fn prefetch<E: Preset>(
    state: &BeaconState<E>,
    block: &SignedBeaconBlock<E>,
    genesis_fork_version: Version,
) -> Vec<SignatureSet> {
    let mut sets = pending_deposit_signature_sets(state, block.message.slot, genesis_fork_version);
    let requests = &block
        .message
        .body
        .parent_execution_requests
        .builder_deposits;
    sets.extend(
        requests
            .iter()
            .filter(|request| is_builder_withdrawal_credential(&request.withdrawal_credentials))
            .map(|request| builder_deposit_signature_set(request, genesis_fork_version)),
    );
    sets
}

/// Deposit sets, each with the answer to it.
pub(crate) type Judged = Vec<(SignatureSet, BlsOutcome)>;

/// What a verdict is about: the signing root and the signature.
type Key = (Root, BLSSignature);

fn key(set: &SignatureSet) -> Key {
    (set.signing_root(), *set.signature())
}

/// The deposit verdicts of the chain core (see the module docs).
pub struct DepositVerdicts {
    verdicts: HashMap<Key, bool>,
    /// The keys of `verdicts`, the oldest first.
    order: VecDeque<Key>,
    max: usize,
    /// The most verdicts until the next fetch: `max`, or the number of sets of the last one.
    room: usize,
    verifier: Option<Arc<dyn DepositVerifier>>,
}

impl DepositVerdicts {
    /// Room for `max` verdicts (at least 1), and no verifier.
    pub(crate) fn new(max: usize) -> Self {
        let max = max.max(1);
        Self {
            verdicts: HashMap::new(),
            order: VecDeque::new(),
            max,
            room: max,
            verifier: None,
        }
    }

    pub(crate) fn set_verifier(&mut self, verifier: Arc<dyn DepositVerifier>) {
        self.verifier = Some(verifier);
    }

    /// The verdict of `set`. `Err` if it is missing.
    pub(crate) fn verdict(&self, set: &SignatureSet) -> Result<bool, BackendError> {
        self.verdicts
            .get(&key(set))
            .copied()
            .ok_or_else(|| BackendError("no verdict of cl-verify for a deposit".into()))
    }

    /// Gets the verdict of each of `sets` that is missing, by `deadline`, on `runtime`. The calling
    /// thread waits for them ([`Self::ask`]).
    pub(crate) fn fetch(&mut self, sets: Vec<SignatureSet>, runtime: &Handle, deadline: Instant) {
        if let Some(call) = self.ask(sets, deadline) {
            let judged = runtime.block_on(runtime.spawn(call));
            self.keep_judged(judged.unwrap_or_default());
        }
    }

    /// The call for the verdict of each of `sets` that is missing, by `deadline`: at most
    /// [`MAX_BLS_SETS`] sets in each request. `None` if there is nothing to ask. Its answers go to
    /// [`Self::keep_judged`].
    ///
    /// Each verdict of `sets` is there until the next call of this, also if there are more of them
    /// than the bound: the import of this call needs them all.
    pub(crate) fn ask(
        &mut self,
        sets: Vec<SignatureSet>,
        deadline: Instant,
    ) -> Option<Pin<Box<dyn Future<Output = Judged> + Send>>> {
        // The needed ones go last in the order, so that the older ones go first.
        let mut listed: HashSet<Key> = sets.iter().map(key).collect();
        self.room = self.max.max(listed.len());
        let (needed, mut order): (VecDeque<_>, VecDeque<_>) =
            self.order.drain(..).partition(|key| listed.contains(key));
        order.extend(needed);
        self.order = order;
        let mut ask = Vec::new();
        for set in sets {
            let key = key(&set);
            if self.verdicts.contains_key(&key) || !listed.remove(&key) {
                continue;
            }
            if decodes(&set) {
                ask.push(set);
            } else {
                self.keep(key, false);
            }
        }
        let verifier = self.verifier.clone().filter(|_| !ask.is_empty())?;
        Some(Box::pin(async move {
            let mut judged = Vec::with_capacity(ask.len());
            for batch in ask.chunks(MAX_BLS_SETS) {
                let answers = call(&*verifier, batch.to_vec(), deadline).await;
                if answers.len() != batch.len() {
                    tracing::warn!(sets = batch.len(), "no deposit verdicts from cl-verify");
                    continue;
                }
                judged.extend(batch.iter().cloned().zip(answers));
            }
            judged
        }))
    }

    /// Keeps each verdict of `judged`. A set without one stays missing.
    pub(crate) fn keep_judged(&mut self, judged: Judged) {
        // Another call can have made the room smaller since.
        self.room = self.room.max(judged.len());
        for (set, answer) in judged {
            match answer {
                BlsOutcome::Valid => self.keep(key(&set), true),
                BlsOutcome::Invalid => self.keep(key(&set), false),
                BlsOutcome::NoVerdict(why) => tracing::warn!(%why, "no deposit verdict"),
            }
        }
    }

    /// The sets of `sets` that have a verdict, with it.
    pub(crate) fn known(&self, sets: Vec<SignatureSet>) -> Vec<(SignatureSet, bool)> {
        sets.into_iter()
            .filter_map(|set| self.verdict(&set).ok().map(|valid| (set, valid)))
            .collect()
    }

    /// Keeps the verdict `valid` gives for each of `sets`, also for a key that does not decode.
    #[cfg(test)]
    pub(crate) fn judge_for_test(
        &mut self,
        sets: Vec<SignatureSet>,
        valid: impl Fn(&SignatureSet) -> bool,
    ) {
        for set in sets {
            self.keep(key(&set), valid(&set));
        }
    }

    /// Keeps a verdict, and at most `self.room` of them.
    fn keep(&mut self, key: Key, valid: bool) {
        while self.order.len() >= self.room {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.verdicts.remove(&oldest);
        }
        self.order.push_back(key);
        self.verdicts.insert(key, valid);
    }
}

/// `true` if each key of `set` passes `KeyValidate` and its signature decodes.
fn decodes(set: &SignatureSet) -> bool {
    set.signers().iter().all(|signer| match signer {
        SignerRef::Inline(key) => PublicKey::from_validated_bytes(key).is_ok(),
        SignerRef::Validator(_) | SignerRef::Builder { .. } => false,
    }) && Signature::from_validated_bytes(set.signature()).is_ok()
}

/// The answers of `verifier` to `sets` by `deadline`, or none.
async fn call(
    verifier: &dyn DepositVerifier,
    sets: Vec<SignatureSet>,
    deadline: Instant,
) -> Vec<BlsOutcome> {
    if Instant::now() >= deadline {
        return Vec::new();
    }
    tokio::time::timeout_at(deadline, verifier.verify_deposits(sets, deadline))
        .await
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::runtime::Runtime;

    /// A signature that decodes: the identity. The fake gives its verdict.
    const IDENTITY: BLSSignature = crypto_bls::G2_POINT_AT_INFINITY;

    /// The G1 generator.
    fn generator() -> [u8; 48] {
        let hex = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
                   6c55e83ff97a1aeffb3af00adb22c6bb";
        hex::decode(hex).unwrap().try_into().unwrap()
    }

    fn set(n: u64, signature: BLSSignature) -> SignatureSet {
        let mut root = Root::ZERO;
        root[..8].copy_from_slice(&n.to_be_bytes());
        SignatureSet::single(SignerRef::Inline(generator()), root, signature)
    }

    /// Answers `answer` to each set, with `short` answers fewer. Keeps the size of each call.
    struct Fake {
        answer: BlsOutcome,
        short: usize,
        calls: Mutex<Vec<usize>>,
    }

    impl DepositVerifier for Fake {
        fn verify_deposits(
            &self,
            sets: Vec<SignatureSet>,
            _: Instant,
        ) -> DepositVerdictsFuture<'_> {
            self.calls.lock().unwrap().push(sets.len());
            let answers = vec![self.answer.clone(); sets.len() - self.short];
            Box::pin(async move { answers })
        }
    }

    fn fake(answer: BlsOutcome, short: usize) -> Arc<Fake> {
        Arc::new(Fake {
            answer,
            short,
            calls: Mutex::default(),
        })
    }

    fn fetch(verdicts: &mut DepositVerdicts, fake: &Arc<Fake>, sets: Vec<SignatureSet>) {
        let runtime = Runtime::new().unwrap();
        verdicts.set_verifier(Arc::clone(fake) as Arc<dyn DepositVerifier>);
        let deadline = Instant::now() + Duration::from_secs(60);
        verdicts.fetch(sets, runtime.handle(), deadline);
    }

    #[test]
    fn a_call_has_at_most_256_sets_and_each_set_goes_once() {
        let mut sets: Vec<_> = (0..513).map(|n| set(n, IDENTITY)).collect();
        sets.push(set(0, IDENTITY));
        let fake = fake(BlsOutcome::Valid, 0);
        let mut verdicts = DepositVerdicts::new(MAX_DEPOSIT_VERDICTS);
        fetch(&mut verdicts, &fake, sets.clone());
        assert_eq!(*fake.calls.lock().unwrap(), [256, 256, 1]);
        assert!(sets.iter().all(|set| verdicts.verdict(set) == Ok(true)));
        fetch(&mut verdicts, &fake, sets);
        assert_eq!(fake.calls.lock().unwrap().len(), 3, "each verdict is kept");
    }

    #[test]
    fn a_valid_verdict_holds_for_its_signature_only() {
        let mut verdicts = DepositVerdicts::new(MAX_DEPOSIT_VERDICTS);
        let fake = fake(BlsOutcome::Valid, 0);
        fetch(&mut verdicts, &fake, vec![set(1, IDENTITY)]);
        assert_eq!(verdicts.verdict(&set(1, IDENTITY)), Ok(true));
        assert!(verdicts.verdict(&set(1, [0x22; 96])).is_err());
    }

    #[test]
    fn no_verdict_or_a_short_answer_stays_missing() {
        for fake in [
            fake(BlsOutcome::NoVerdict("overload".into()), 0),
            fake(BlsOutcome::Valid, 1),
        ] {
            let mut verdicts = DepositVerdicts::new(MAX_DEPOSIT_VERDICTS);
            let sets = vec![set(1, IDENTITY), set(2, IDENTITY)];
            fetch(&mut verdicts, &fake, sets.clone());
            assert!(sets.iter().all(|set| verdicts.verdict(set).is_err()));
            fetch(&mut verdicts, &fake, sets);
            assert_eq!(*fake.calls.lock().unwrap(), [2, 2], "asked again");
        }
    }

    #[test]
    fn the_verdicts_are_bounded_and_the_oldest_goes_first() {
        let mut verdicts = DepositVerdicts::new(2);
        let fake = fake(BlsOutcome::Invalid, 0);
        let sets: Vec<_> = (0..3).map(|n| set(n, IDENTITY)).collect();
        for set in &sets {
            fetch(&mut verdicts, &fake, vec![set.clone()]);
        }
        assert!(verdicts.verdict(&sets[0]).is_err());
        assert_eq!(verdicts.verdict(&sets[1]), Ok(false));
        assert_eq!(verdicts.verdict(&sets[2]), Ok(false));
        assert_eq!(verdicts.verdicts.len(), 2);
    }

    /// A fetch must not push out a verdict that the same import needs: one that it just got, or
    /// one that was there before it. The next fetch is back at the bound.
    #[test]
    fn a_fetch_keeps_each_verdict_that_it_needs() {
        let fake = fake(BlsOutcome::Valid, 0);
        let mut verdicts = DepositVerdicts::new(2);
        fetch(
            &mut verdicts,
            &fake,
            vec![set(0, IDENTITY), set(9, IDENTITY)],
        );
        let needed: Vec<_> = (0..4).map(|n| set(n, IDENTITY)).collect();
        fetch(&mut verdicts, &fake, needed.clone());
        for set in &needed {
            assert!(verdicts.verdict(set).is_ok(), "{:?}", set.signing_root());
        }
        assert!(verdicts.verdict(&set(9, IDENTITY)).is_err(), "the oldest");

        fetch(&mut verdicts, &fake, vec![set(5, IDENTITY)]);
        assert!(verdicts.verdict(&set(5, IDENTITY)).is_ok());
        assert_eq!((verdicts.verdicts.len(), verdicts.order.len()), (2, 2));
    }
}

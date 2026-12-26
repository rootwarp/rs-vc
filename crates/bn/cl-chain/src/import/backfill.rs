//! The import of the blocks below the anchor: the `backfill` batches of `ImportBatch`.
//!
//! [`Backfill::import_backfill`] takes one batch, in slot order:
//!
//! 1. **The roots.** It computes the root of each block, from the last one down, and stops at the first
//!    one that is not the `parent_root` of the block above it, or not at a lower slot. The last one is
//!    the parent of the lowest stored block, or a block that is stored ([`Walk`]). A stored block has no new
//!    signature check, so a batch can come again. A batch that does not link has no signature set and no
//!    call to cl-verify.
//! 2. **The signatures.** One set for each new block: its proposer, by validator index and with no key, in
//!    the proposer domain of the fork of its slot
//!    ([`consensus_types::signing::proposer_domain_at`]). The anchor state's `fork` is
//!    never used. A validator that signed a block below the finalized
//!    anchor is in the registry that cl-verify has. The root does not commit to the signature, so a block
//!    with a good root still needs this. At most [`MAX_BLS_SETS`] sets go in one call, and each call must
//!    be VALID. There is no state transition.
//! 3. **The payload envelopes.** A Gloas envelope of the batch must name a Gloas block of the batch,
//!    match that block and its bid, and have a valid signature. A Fulu block has no envelope. A missing
//!    envelope is legal. An envelope that does not match is refused, and nothing of the batch is stored.
//!    A self-build envelope is checked with the proposer key. A builder envelope is checked for the
//!    block and bid binding: the post-state that names the builder key is not available below the
//!    anchor.
//! 4. **The store.** Only now something is written. The chain core is the one writer of the store, so it
//!    writes the blocks and the envelopes, in its queue of the lowest priority.
//!
//! Steps 1 and 2 run off the core thread. One batch runs at a time. Step 1 cannot stop while it runs: it
//! keeps the turn and the place of its stream until it ends, also when the caller is gone.
//!
//! # How long the core is busy
//!
//! Step 3 is in parts of at most [`MAX_PART_BLOCKS`] blocks and [`MAX_PART_BYTES`], the newest blocks first.
//! Each part is one transaction with its blocks, their rows in the finalized slot index and the new
//! `oldest_slot`. The core takes the next part only when no other queue has an item. So an import waits
//! for one part at most: the write and the one durable commit of [`MAX_PART_BYTES`], or of one block if
//! that is larger (10 MiB).
//!
//! # What is left after an error
//!
//! An error of step 1 or 2 leaves nothing of the batch. An error of step 3 can leave the parts before it.
//! They are the newest blocks, they are checked, and `oldest_slot` says how far they go. So the chain has
//! no gap, and the same batch goes on from there. A crash leaves the same.
//!
//! The non-finality disk budget does not bind these blocks, because they are finalized. The floor of the
//! free space does: below it, and with a full map of the store, a part is refused and the batch has no
//! verdict. The caller sends it again later. The core counts the parts together, so it looks at the free
//! space again after 16 MiB of them at most ([`FloorWatcher::before_part`]).
//!
//! [`FloorWatcher::before_part`]: crate::persist::budget::FloorWatcher::before_part
//!
//! # The end of the window
//!
//! The window is the block serve window of [`network_config::window`], from slot 1 at the earliest: nobody
//! signed the genesis block.
//! `backfill_complete` is set with the part that brings `oldest_slot` to that slot or below it. Only a
//! stored block proves what is above it. So slots at the end of the window that a peer calls empty do not set
//! it. The window moves up with the clock: a batch with no blocks looks again.
//!
//! A block of a fork before Fulu has no type here. A window that goes below Fulu does not get complete.

use crate::core::CoreSender;
use crate::network::NetworkParams;
use crate::verify::client::{BlsOutcome, BlsVerifier, UnixClock, MAX_BLS_SETS};
use consensus_types::codec::DecodeError;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::{Root, Slot};
use consensus_types::signing::{
    compute_domain, compute_signing_root, proposer_domain_at, BUILDER_INDEX_SELF_BUILD,
    DOMAIN_BEACON_BUILDER,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer};
use network_config::{digest::current_epoch, window::block_serve_window};
use ssz::Decode;
use state_transition::Preset;
use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use store_schema::backfill::{self, HashedBlock, Link, Walk};
use store_schema::env::WriterEnv;
use tokio::sync::{oneshot, Mutex};
use tokio::time::Instant;
use tree_hash::TreeHash;

/// The most blocks of one transaction \[est\].
pub const MAX_PART_BLOCKS: usize = 32;

/// The most SSZ bytes of one transaction \[est\]. One block can be larger: it is then alone.
pub const MAX_PART_BYTES: usize = 4 * 1024 * 1024;

/// Why a batch is not stored.
#[derive(Debug, thiserror::Error)]
pub enum BackfillError {
    /// The chain has no anchor.
    #[error("the chain has no anchor yet")]
    NoAnchor,
    /// A block does not decode.
    #[error("block {at} of the batch: {why}")]
    Decode {
        /// Its index in the batch.
        at: u32,
        /// Why.
        why: DecodeError,
    },
    /// The genesis block has no signature to check.
    #[error("block {at} of the batch is the genesis block, which nobody signed")]
    Genesis {
        /// Its index in the batch.
        at: u32,
    },
    /// The last block of the batch is not stored, and it is not the parent of the lowest stored block.
    #[error("block {root} at slot {slot} is not the parent of the lowest stored block")]
    NotNext {
        /// Its index in the batch.
        at: u32,
        /// Its root.
        root: Root,
        /// Its slot.
        slot: Slot,
    },
    /// A block is not the parent of the one after it in the batch, or not at a lower slot.
    #[error("block {root} at slot {slot} is not the parent of the next block of the batch")]
    NotLinked {
        /// Its index in the batch.
        at: u32,
        /// Its root.
        root: Root,
        /// Its slot.
        slot: Slot,
    },
    /// A proposer signature of the batch is INVALID.
    #[error("a proposer signature of the batch is not valid")]
    BadSignature,
    /// cl-verify gave no verdict.
    #[error("no verdict on the proposer signatures: {0}")]
    NoVerdict(String),
    /// An envelope does not decode.
    #[error("envelope {at} of the batch: {why}")]
    EnvelopeDecode {
        /// Its index in the batch.
        at: u32,
        /// Why.
        why: DecodeError,
    },
    /// An envelope does not match its block or bid, or names a Fulu block.
    #[error("envelope {at} of the batch: {why}")]
    BadEnvelope {
        /// Its index in the batch.
        at: u32,
        /// Why.
        why: String,
    },
    /// An envelope signature of the batch is INVALID.
    #[error("an envelope signature of the batch is not valid")]
    BadEnvelopeSignature,
    /// The blocks are good, but not all of them are stored.
    #[error("the store: {0}")]
    Store(String),
}

impl From<store_schema::Error> for BackfillError {
    fn from(e: store_schema::Error) -> Self {
        Self::Store(e.to_string())
    }
}

/// One part of a batch for the core: blocks that are checked, newest first.
pub(crate) struct BackfillItem {
    pub(crate) blocks: Vec<HashedBlock>,
    /// Verified payload envelopes of Gloas blocks of the batch.
    pub(crate) envelopes: Vec<Vec<u8>>,
    /// The first slot of the serve window.
    pub(crate) window_start: Slot,
    /// `Err` says why nothing of the part is stored.
    pub(crate) reply: oneshot::Sender<Result<(), String>>,
}

impl BackfillItem {
    /// The SSZ bytes of its blocks and envelopes.
    pub(crate) fn bytes(&self) -> u64 {
        let blocks: u64 = self
            .blocks
            .iter()
            .map(|block| block.ssz().len() as u64)
            .sum();
        let envelopes: u64 = self.envelopes.iter().map(|ssz| ssz.len() as u64).sum();
        blocks.saturating_add(envelopes)
    }
}

type Verdict = Pin<Box<dyn Future<Output = BlsOutcome> + Send>>;

/// The import of `backfill` batches (see the module docs).
pub struct Backfill<E: Preset> {
    core: CoreSender<E>,
    /// Read only: the core writes.
    env: Arc<WriterEnv>,
    params: Arc<NetworkParams>,
    verify: Box<dyn Fn(Vec<BlsSet>) -> Verdict + Send + Sync>,
    clock: UnixClock,
    /// One batch at a time.
    turn: Arc<Mutex<()>>,
}

impl<E: Preset> fmt::Debug for Backfill<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Backfill").finish_non_exhaustive()
    }
}

impl<E: Preset> Backfill<E> {
    /// An import into `core`, whose store is `env`, on the network of `params` at the time of `clock`.
    /// `verifier` has `timeout` for each call. Give it a `verifier` of its own, so that a late verdict
    /// closes no stream of a block import.
    pub fn new<V: BlsVerifier + 'static>(
        core: CoreSender<E>,
        env: Arc<WriterEnv>,
        params: NetworkParams,
        verifier: Arc<V>,
        timeout: Duration,
        clock: UnixClock,
    ) -> Self {
        let verify = move |sets: Vec<BlsSet>| -> Verdict {
            let verifier = Arc::clone(&verifier);
            Box::pin(async move { verifier.verify_sets(sets, Instant::now() + timeout).await })
        };
        Self {
            core,
            env,
            params: Arc::new(params),
            verify: Box::new(verify),
            clock,
            turn: Arc::default(),
        }
    }

    /// Checks `batch`, the SSZ of signed blocks in slot order, and stores them below the lowest stored
    /// block (see the module docs).
    ///
    /// # Errors
    ///
    /// Nothing of the batch is stored, but for [`BackfillError::Store`].
    pub async fn import_backfill(&self, batch: Vec<Vec<u8>>) -> Result<(), BackfillError> {
        self.import_holding(batch, Vec::new(), ()).await
    }

    /// [`Self::import_backfill`] with the payload envelopes of the Gloas blocks of `batch`.
    ///
    /// # Errors
    ///
    /// Nothing of the batch is stored, but for [`BackfillError::Store`].
    pub async fn import_with_envelopes(
        &self,
        batch: Vec<Vec<u8>>,
        envelopes: Vec<Vec<u8>>,
    ) -> Result<(), BackfillError> {
        self.import_holding(batch, envelopes, ()).await
    }

    /// [`Self::import_backfill`] that keeps `hold` until it returns. If it is dropped while the roots
    /// are checked, that check keeps the batch, the turn and `hold` until it ends.
    pub(crate) async fn import_holding(
        &self,
        batch: Vec<Vec<u8>>,
        envelopes: Vec<Vec<u8>>,
        hold: impl Send + 'static,
    ) -> Result<(), BackfillError> {
        let turn = Arc::clone(&self.turn).lock_owned().await;
        let (env, params) = (Arc::clone(&self.env), Arc::clone(&self.params));
        let named = batch.clone();
        let check = move || {
            let blocks = linked::<E>(&env, &params, batch)?;
            let envelopes = bind_envelopes::<E>(&params, &named, envelopes)?;
            Ok::<_, BackfillError>((hold, blocks, envelopes, turn))
        };
        let (_hold, blocks, envelopes, _turn) = tokio::task::spawn_blocking(check)
            .await
            .map_err(|e| BackfillError::Store(format!("the check of the roots: {e}")))??;
        let sets = blocks
            .iter()
            .map(|block| proposer_set::<E>(&self.params, block))
            .collect::<Result<Vec<_>, _>>()?;
        for sets in sets.chunks(MAX_BLS_SETS) {
            match (self.verify)(sets.to_vec()).await {
                BlsOutcome::Valid => {}
                BlsOutcome::Invalid => return Err(BackfillError::BadSignature),
                BlsOutcome::NoVerdict(why) => return Err(BackfillError::NoVerdict(why)),
            }
        }
        let envelope_sets = envelopes
            .iter()
            .filter_map(|envelope| envelope_set::<E>(&self.params, envelope).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        for sets in envelope_sets.chunks(MAX_BLS_SETS) {
            match (self.verify)(sets.to_vec()).await {
                BlsOutcome::Valid => {}
                BlsOutcome::Invalid => return Err(BackfillError::BadEnvelopeSignature),
                BlsOutcome::NoVerdict(why) => return Err(BackfillError::NoVerdict(why)),
            }
        }
        let stored_envelopes: Vec<Vec<u8>> = envelopes.into_iter().map(|item| item.ssz).collect();
        let window_start = window_start(&self.params, (self.clock)());
        for blocks in parts(blocks) {
            let envelopes = stored_envelopes.clone();
            let part = |reply| BackfillItem {
                blocks,
                envelopes,
                window_start,
                reply,
            };
            let stored = self.core.store_backfill(part).await;
            stored.map_err(BackfillError::Store)?;
        }
        Ok(())
    }

    /// How far down the stored blocks go. `None` without an anchor.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    pub fn progress(&self) -> Result<Option<pb::BackfillProgress>, store_schema::Error> {
        let txn = self.env.begin_ro_txn()?;
        let Some(lowest) = backfill::lowest(&txn)? else {
            return Ok(None);
        };
        Ok(Some(pb::BackfillProgress {
            oldest_slot: lowest.slot,
            oldest_parent_root: lowest.parent.to_vec(),
            // Nothing is below genesis, also while the store has no row that says so.
            window_complete: lowest.slot == 0 || backfill::complete_from(&txn)?.is_some(),
        }))
    }
}

/// The first slot of the block serve window at `now_ms` (Unix milliseconds), slot 1 at the earliest. It
/// is slot 1 before genesis too, and for a config without the values of the window.
fn window_start(params: &NetworkParams, now_ms: u128) -> Slot {
    let (genesis, slots) = (params.genesis.genesis_time, params.slots_per_epoch);
    current_epoch(genesis, params.config.slot_duration_ms(), slots, now_ms)
        .ok()
        .and_then(|epoch| block_serve_window(&params.config, epoch).ok())
        .map_or(1, |start| start.saturating_mul(slots).max(1))
}

/// The blocks of `batch` that are not stored, newest first. Each one is the parent of the one before
/// it, and the first one is the parent of the lowest block of `env`.
fn linked<E: Preset>(
    env: &WriterEnv,
    params: &NetworkParams,
    batch: Vec<Vec<u8>>,
) -> Result<Vec<HashedBlock>, BackfillError> {
    let txn = env.begin_ro_txn()?;
    let mut walk = Walk::new(backfill::lowest(&txn)?.ok_or(BackfillError::NoAnchor)?);
    let schedule = params.config.fork_schedule();
    let mut blocks: Vec<HashedBlock> = Vec::new();
    let mut is_last = true;
    for (at, ssz) in batch.into_iter().enumerate().rev() {
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let block = HashedBlock::decode::<E>(ssz, schedule)
            .map_err(|why| BackfillError::Decode { at, why })?;
        let (root, slot) = (Root::from(block.root()), block.slot());
        match walk.step(&txn, &block)? {
            Link::Stored => {}
            Link::Next if slot == 0 => return Err(BackfillError::Genesis { at }),
            Link::Next => blocks.push(block),
            Link::Unlinked if is_last => return Err(BackfillError::NotNext { at, root, slot }),
            Link::Unlinked => return Err(BackfillError::NotLinked { at, root, slot }),
        }
        is_last = false;
    }
    Ok(blocks)
}

/// Checks each envelope against a block of `batch`. A missing envelope is legal.
fn bind_envelopes<E: Preset>(
    params: &NetworkParams,
    batch: &[Vec<u8>],
    envelopes: Vec<Vec<u8>>,
) -> Result<Vec<BoundEnvelopeOf<E>>, BackfillError> {
    let schedule = params.config.fork_schedule();
    let mut blocks = Vec::with_capacity(batch.len());
    for ssz in batch {
        let block =
            SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule).map_err(|why| {
                BackfillError::BadEnvelope {
                    at: 0,
                    why: format!("a block of the batch: {why}"),
                }
            })?;
        blocks.push(block);
    }
    let mut seen = HashSet::new();
    let mut bound = Vec::with_capacity(envelopes.len());
    for (at, ssz) in envelopes.into_iter().enumerate() {
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let signed = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&ssz).map_err(|why| {
            BackfillError::EnvelopeDecode {
                at,
                why: DecodeError::Ssz(why),
            }
        })?;
        let root = signed.message.beacon_block_root;
        if !seen.insert(root) {
            return Err(BackfillError::BadEnvelope {
                at,
                why: "two envelopes name the same block".into(),
            });
        }
        let Some(block) = blocks.iter().find(|block| block.message_root() == root) else {
            return Err(BackfillError::BadEnvelope {
                at,
                why: "the envelope names a block that is not in the batch".into(),
            });
        };
        let SignedBeaconBlock::Gloas(block) = block else {
            return Err(BackfillError::BadEnvelope {
                at,
                why: "an envelope names a Fulu block".into(),
            });
        };
        bind_one(block, &signed).map_err(|why| BackfillError::BadEnvelope { at, why })?;
        bound.push(BoundEnvelopeOf {
            ssz,
            slot: block.message.slot,
            proposer_index: block.message.proposer_index,
            signed,
        });
    }
    Ok(bound)
}

/// One envelope that matches a Gloas block of the batch.
struct BoundEnvelopeOf<E: Preset> {
    ssz: Vec<u8>,
    slot: Slot,
    proposer_index: u64,
    signed: SignedExecutionPayloadEnvelope<E>,
}

/// The binding of `verify_execution_payload_envelope` that needs no post-state.
fn bind_one<E: Preset>(
    block: &consensus_types::gloas::SignedBeaconBlock<E>,
    envelope: &SignedExecutionPayloadEnvelope<E>,
) -> Result<(), String> {
    let bid = &block.message.body.signed_execution_payload_bid.message;
    let message = &envelope.message;
    let payload = &message.payload;
    let holds = |ok: bool, why: &str| {
        if ok {
            Ok(())
        } else {
            Err(why.to_owned())
        }
    };
    holds(
        message.beacon_block_root == block.message.tree_hash_root(),
        "the envelope names another block root",
    )?;
    holds(
        message.parent_beacon_block_root == block.message.parent_root,
        "the envelope names another parent root",
    )?;
    holds(
        payload.slot_number == block.message.slot,
        "the envelope slot is not the slot of its block",
    )?;
    holds(
        message.builder_index == bid.builder_index,
        "the envelope builder index is not the builder index of the bid",
    )?;
    holds(
        payload.prev_randao == bid.prev_randao,
        "the envelope prev_randao is not the prev_randao of the bid",
    )?;
    holds(
        payload.gas_limit == bid.gas_limit,
        "the envelope gas_limit is not the gas_limit of the bid",
    )?;
    holds(
        payload.block_hash == bid.block_hash,
        "the envelope block_hash is not the block_hash of the bid",
    )?;
    holds(
        payload.parent_hash == bid.parent_block_hash,
        "the envelope parent_hash is not the parent_block_hash of the bid",
    )?;
    holds(
        message.execution_requests.tree_hash_root() == bid.execution_requests_root,
        "the envelope execution requests are not the requests of the bid",
    )?;
    Ok(())
}

/// The signature set of a self-build envelope. A builder envelope has no set here.
fn envelope_set<E: Preset>(
    params: &NetworkParams,
    envelope: &BoundEnvelopeOf<E>,
) -> Result<Option<BlsSet>, BackfillError> {
    if envelope.signed.message.builder_index != BUILDER_INDEX_SELF_BUILD {
        return Ok(None);
    }
    let epoch = E::epoch_at_slot(envelope.slot);
    let genesis = Root::from(params.genesis.genesis_validators_root);
    let schedule = params.config.fork_schedule();
    let fork = schedule
        .fork_at(epoch)
        .ok_or_else(|| BackfillError::NoVerdict(format!("no fork at epoch {epoch}")))?;
    let domain = compute_domain(DOMAIN_BEACON_BUILDER, schedule.fork_version(fork), genesis);
    Ok(Some(BlsSet {
        signers: vec![Signer {
            validator_index: envelope.proposer_index,
            inline_pubkey: Vec::new(),
            namespace: KeyNamespace::Validator as i32,
            builder: None,
        }],
        signing_root: compute_signing_root(&envelope.signed.message, domain).to_vec(),
        signature: envelope.signed.signature.to_vec(),
    }))
}

/// The signature set of the proposer of `block`, by index.
fn proposer_set<E: Preset>(
    params: &NetworkParams,
    block: &HashedBlock,
) -> Result<BlsSet, BackfillError> {
    let epoch = E::epoch_at_slot(block.slot());
    let genesis = Root::from(params.genesis.genesis_validators_root);
    let domain = proposer_domain_at(epoch, params.config.fork_schedule(), genesis)
        .ok_or_else(|| BackfillError::NoVerdict(format!("no fork at epoch {epoch}")))?;
    Ok(BlsSet {
        signers: vec![Signer {
            validator_index: block.proposer_index(),
            inline_pubkey: Vec::new(),
            namespace: KeyNamespace::Validator as i32,
            builder: None,
        }],
        // The root of a root is the root.
        signing_root: compute_signing_root(&Root::from(block.root()), domain).to_vec(),
        signature: block.signature().to_vec(),
    })
}

/// `blocks` in the parts that the core stores. At least one: with no blocks, the core still looks at
/// the window.
fn parts(blocks: Vec<HashedBlock>) -> Vec<Vec<HashedBlock>> {
    let mut parts = vec![Vec::new()];
    let mut bytes = 0;
    for block in blocks {
        let len = block.ssz().len();
        let part = parts.last().map_or(0, Vec::len);
        if part == MAX_PART_BLOCKS || (part > 0 && bytes + len > MAX_PART_BYTES) {
            parts.push(Vec::new());
            bytes = 0;
        }
        bytes += len;
        if let Some(part) = parts.last_mut() {
            part.push(block);
        }
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;
    use network_config::{Genesis, Network};
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use tokio::task::spawn_blocking;

    /// No test here gets to a signature.
    struct NoVerifier;

    impl BlsVerifier for NoVerifier {
        async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
            BlsOutcome::NoVerdict("no verifier".into())
        }
    }

    /// A caller that goes away does not free its place or the turn while the check of its batch is left.
    #[test]
    fn a_check_keeps_the_place_and_the_turn_of_its_caller() {
        let dir = tempfile::tempdir().unwrap();
        let options = WriterOptions {
            max_size: MIN_MAX_SIZE,
        };
        let env = Arc::new(open_writer(&dir.path().join("env"), options).unwrap());
        let (core, _items) = crate::core::queue::<Minimal>(1);
        let params = NetworkParams {
            config: network_config::ChainConfig::load(Network::Sepolia).unwrap(),
            genesis: Genesis {
                genesis_time: 0,
                genesis_validators_root: [0; 32],
            },
            slots_per_epoch: 8,
        };
        let wait = Duration::from_secs(60);
        let clock: UnixClock = Arc::new(|| 0);
        let backfill = Backfill::new(core, env, params, Arc::new(NoVerifier), wait, clock);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            // The one blocking thread is busy, so the check cannot start.
            let (go, held) = std::sync::mpsc::channel::<()>();
            let busy = spawn_blocking(move || held.recv());
            let place = Arc::new(());
            let held = Arc::downgrade(&place);
            {
                let import = backfill.import_holding(Vec::new(), Vec::new(), place);
                tokio::select! {
                    biased;
                    done = import => panic!("the check did not run: {done:?}"),
                    () = std::future::ready(()) => {}
                }
            }
            assert!(held.upgrade().is_some());
            assert!(backfill.turn.try_lock().is_err());
            go.send(()).unwrap();
            busy.await.unwrap().unwrap();
            let turn = tokio::time::timeout(wait, backfill.turn.lock()).await;
            drop(turn.expect("the check ends"));
            assert!(held.upgrade().is_none());
            let alone = backfill.import_backfill(Vec::new()).await;
            assert!(matches!(alone, Err(BackfillError::NoAnchor)), "{alone:?}");
        });
    }
}

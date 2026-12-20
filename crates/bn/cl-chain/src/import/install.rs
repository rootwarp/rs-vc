//! The install of an anchor: what [`crate::import::bootstrap`] gives it becomes the trust root of the
//! chain. [`Installer`] does this, in this order:
//!
//! 1. **The block.** Its fork must be Gloas, by the slot in its SSZ. Its root is computed here.
//! 2. **The chain has an anchor already.** The same block is a success that changes nothing, so
//!    cl-sync can ask again after a lost answer. Another one is refused: the operator removes the
//!    datadir to change the anchor. So is one that is older than what MDBX has finalized.
//! 3. **The state.** It must be of this network (genesis, and each field of `fork`) and at the slot of
//!    the block. An older state is refused, and so is one that was advanced through empty slots (see
//!    below).
//! 4. **The payload envelope**, if there is one. It must be of the block and at its slot. It is kept with the anchor.
//!    The install does not apply it: fork choice starts with no verified payload, as
//!    `get_forkchoice_store` says. The core that starts checks and imports it, also after a restart
//!    ([`ChainCore::with_anchor_envelope`]). With none, the core asks for it by root.
//! 5. **The core** ([`ChainCore::from_anchor`]), which computes the root of the state again. It must be
//!    `block.state_root`.
//! 6. **The checkpoint** (`check_checkpoint`), on a copy of the state that is then dropped.
//! 7. **The deposit verdicts** of the pending deposits, for [`MAX_PREFETCH_EPOCHS`] epochs and in
//!    [`PREFETCH_TIMEOUT`]. A missing verdict does not stop the install: the import that needs it asks
//!    again.
//! 8. **The write** (`write`), and then the core starts with its import store and the caller's
//!    `[chain.disk_budget]` account ([`arm_core`] loads it from the env), and the key feeds of the
//!    anchor ([`KeyFeeds`]).
//!    cl-verify can be away: the install does not wait for them.
//!
//! Before step 8 nothing is written.
//!
//! # A crash
//!
//! The write has two parts: the base in the durable file set, and then the block and the stamp in MDBX.
//! The rename of `CURRENT` in the first part is the one commit point. An anchor is installed only where
//! there is none, so the old anchor is always "no anchor":
//!
//! | The process dies | After the restart |
//! |---|---|
//! | before the rename of `CURRENT` | no anchor, and MDBX knows of none. The next bootstrap can be any anchor, also an older one |
//! | after it | the new anchor. [`Installer::new`] writes the part in MDBX if it is missing. The same bootstrap is a success, and another anchor is refused |
//!
//! An error after the rename, also one of the fsync that follows it, is the second case. Only a restart
//! completes it ([`Installer::with_on_dead`]), and the restart does that fsync again before MDBX.
//!
//! MDBX is second because a stamp never goes back: with the stamp of an anchor that was not installed,
//! each older anchor would be refused for ever. If only the second part fails and the process lives, the
//! same rules hold without a restart.
//!
//! # An empty boundary slot
//!
//! The checkpoint of epoch `E` is the last block at or before the first slot of `E`. If that slot is
//! empty, the block is older, and the state of the checkpoint is its post-state advanced through the
//! empty slots. The anchor is the post-state in both cases: `get_forkchoice_store` asserts
//! `anchor_block.state_root == hash_tree_root(anchor_state)`, and an advanced state has another root.
//! One state and one block do not prove an advanced state either: its `latest_block_header` names the
//! block, and nothing else of it is proven. So cl-sync sends the post-state, and cl-chain advances a
//! copy of it.
//!
//! That copy goes to the slot after the boundary, as `get_block_root` needs, and must name the anchor
//! as the checkpoint block of `E` (`is_within_weak_subjectivity_period` in
//! `phase0/weak-subjectivity.md`). cl-sync checks the age of the anchor, as it has the epoch of the
//! operator and the clock.
//!
//! The walk has at most `SLOTS_PER_EPOCH` slots. With an empty boundary it has one epoch transition,
//! which needs the verdicts of at most [`MAX_PENDING_DEPOSITS_PER_EPOCH`] pending deposits. Without
//! one of them the anchor is not judged, and it can come again.

use crate::core::{AnchorError, ChainCore, Progress};
use crate::import::block::process_empty_slots;
use crate::import::bootstrap::{BootstrapError, InstallAnchor};
use crate::import::store::{ImportStore, StoreError};
use crate::persist::budget::{Budget, FloorWatcher};
use crate::persist::durable::{self, BaseFiles, BaseKind, Checkpoint, FileSet, Loaded};
use crate::persist::fc_restore::RestoreStats;
use crate::verify::client::BlsOutcome;
#[cfg(feature = "test-hooks")]
use crate::verify::client::UnixClock;
use crate::verify::deposits::{DepositVerdicts, DepositVerifier, MAX_DEPOSIT_VERDICTS};
use crate::verify::key_feeds::KeyFeeds;
use consensus_types::forked;
use consensus_types::gloas::{BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::{Epoch, Root, Slot};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint as WireCheckpoint, Envelope};
use fork_choice::Store;
use network_config::{ChainConfig, ForkName, ForkSchedule, Genesis};
use ssz::Decode;
use state_transition::accessors::get_block_root;
use state_transition::caches::TransitionCaches;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::preset::{GENESIS_EPOCH, MAX_PENDING_DEPOSITS_PER_EPOCH};
use state_transition::{Preset, StfError};
use std::cmp::Ordering;
use std::fmt::Display;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use store_schema::backfill;
use store_schema::blocks;
use store_schema::env::WriterEnv;
use store_schema::stamp::{self, Stamp};
use store_schema::txn::{self, Update};
use tokio::runtime::Handle;
use tokio::time::Instant;
use tree_hash::TreeHash;

/// The epochs after the anchor whose pending deposits get their verdict before the install returns:
/// [`MAX_PENDING_DEPOSITS_PER_EPOCH`] for each one, and as many as the core keeps. A queue can be
/// longer (`PENDING_DEPOSITS_LIMIT` is 2^27). Each import asks for the rest when it needs them.
pub const MAX_PREFETCH_EPOCHS: u64 = MAX_DEPOSIT_VERDICTS as u64 / MAX_PENDING_DEPOSITS_PER_EPOCH;

/// The time for all deposit verdicts of one install \[est\], and before it the same time for those of
/// the check of an empty boundary: at most 32 calls to cl-verify, of
/// [`MAX_BLS_SETS`](crate::verify::client::MAX_BLS_SETS) sets each. A debug build of cl-verify took
/// 7 to 12 s for them on a busy laptop.
pub const PREFETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the SSZ of a state has its slot: after `genesis_time` and `genesis_validators_root`.
const STATE_SLOT_OFFSET: usize = 8 + 32;

/// What an [`Installer`] works with.
pub struct Parts {
    /// The config of the network.
    pub config: ChainConfig,
    /// The genesis of the network.
    pub genesis: Genesis,
    /// The MDBX env of cl-chain.
    pub env: Arc<WriterEnv>,
    /// Gives the deposit verdicts, also to the core that starts.
    pub deposits: Arc<dyn DepositVerifier>,
    /// The key feeds to cl-verify. They start with the registries of the anchor, once the core runs.
    pub feeds: KeyFeeds,
    /// Runs the calls to cl-verify.
    pub runtime: Handle,
    /// The shared account of [`Self::env`]. The caller builds it with [`Budget::new`] from the
    /// `[chain.disk_budget]` caps ([`crate::persist::budget::DiskBudget::caps`]) and may register
    /// this same [`Arc`] with [`crate::persist::budget::BudgetMetrics`]. [`arm_core`] loads the
    /// counters from the env and charges epoch snapshots to this account.
    pub disk_budget: Arc<Budget>,
}

/// The core an install starts: each import is kept in `store`, and an import that opens an epoch
/// writes that epoch's snapshot, charged to `budget`.
///
/// `budget` is the caller's account of `env`, one [`Arc`] shared with whoever registers metrics.
/// This loads its counters from a read transaction of `env` before the core runs, so a restart
/// mirrors the rows MDBX already holds.
///
/// # Errors
///
/// The counters could not be read.
pub fn arm_core<E: Preset>(
    core: ChainCore<E>,
    store: ImportStore,
    env: &WriterEnv,
    budget: Arc<Budget>,
) -> Result<ChainCore<E>, StoreError> {
    budget.load(&env.begin_ro_txn()?)?;
    let mut core = core.with_import_store(store).with_disk_budget(budget);
    core.restore_fork_choice()?;
    Ok(core)
}

/// Starts the core of an anchor: adds what else it needs, and spawns it.
type Start<E> = Box<dyn FnOnce(ChainCore<E>) -> std::io::Result<()> + Send>;

/// Where a test stops an install, next to the steps of the file set
/// ([`Step`](crate::persist::durable::Step)).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The whole anchor came, and nothing of it is checked.
    Downloaded,
    /// Each check passed, and nothing is written.
    Verified,
    /// The base is in the file set, and MDBX has nothing.
    Swapped,
    /// Both are written, and the core does not run.
    Stamped,
}

/// `true` stops the install at this stage.
#[cfg(feature = "test-hooks")]
type StopAt = Box<dyn Fn(Stage) -> bool + Send + Sync>;

/// What the chain has.
enum Chain<E: Preset> {
    /// No anchor.
    Empty {
        files: FileSet,
        start: Start<E>,
        /// The anchor that `CURRENT` names, if its part in MDBX failed. No other one is taken.
        written: Option<Root>,
    },
    /// This anchor.
    Anchored(Root),
    /// An anchor on disk with no core. Only a restart helps.
    NotStarted,
}

/// Installs the anchor of a chain that has none (see the module docs).
pub struct Installer<E: Preset> {
    parts: Parts,
    prefetch_timeout: Duration,
    chain: Mutex<Chain<E>>,
    /// `None` until [`Self::with_floor`].
    floor: Option<Arc<FloorWatcher>>,
    /// `None` until [`Self::with_on_dead`].
    on_dead: Option<Box<dyn Fn() + Send + Sync>>,
    #[cfg(feature = "test-hooks")]
    stop_at: Option<StopAt>,
    /// Wall clock for the startup tick. The store does not move backward, so a caller that
    /// replaces [`ChainCore::with_clock`] after [`arm_core`] cannot undo a tick to the system
    /// clock. Production leaves this unset and ticks to the system clock.
    #[cfg(feature = "test-hooks")]
    clock: Option<UnixClock>,
}

impl<E: Preset> Installer<E> {
    /// An installer on the datadir of `files`, which `loaded` describes. `start` gets the core of
    /// the anchor, with its import store, its disk-budget account and its deposit verifier. If the
    /// datadir has an anchor, `start` is not called: [`Self::resume`] builds that core. A crash can
    /// leave an anchor with no part in MDBX, which this call writes.
    ///
    /// # Errors
    ///
    /// The missing part in MDBX cannot be written.
    pub fn new(
        parts: Parts,
        files: FileSet,
        loaded: &Loaded,
        start: impl FnOnce(ChainCore<E>) -> std::io::Result<()> + Send + 'static,
    ) -> Result<Self, StoreError> {
        let chain = match &loaded.base {
            Some(base) => {
                if base.kind == BaseKind::Anchor {
                    let schedule = parts.config.fork_schedule();
                    repair_stamp::<E>(&parts.env, schedule, base.root.into(), &base.block)?;
                }
                Chain::Anchored(Root::from(base.anchor.root))
            }
            None => Chain::Empty {
                files,
                start: Box::new(start),
                written: None,
            },
        };
        Ok(Self::with_chain(parts, chain))
    }

    /// The installer of a chain that has an anchor, after a restart. It builds the core of the restart
    /// base in `loaded`, gets its fork choice back from the disk ([`arm_core`]), gives it to `start`
    /// as an install does, and starts the key feeds with the registries of the finalized state.
    /// `progress` runs at each step of the replay.
    ///
    /// # Errors
    ///
    /// `loaded` has no base, or one of another network, or a block that is not the one of its root, the
    /// part in MDBX cannot be written, fork
    /// choice does not restore, or the core does not start.
    pub fn resume(
        parts: Parts,
        files: FileSet,
        loaded: Loaded,
        progress: Progress,
        start: impl FnOnce(ChainCore<E>) -> std::io::Result<()>,
    ) -> Result<(Self, RestoreStats), StoreError> {
        Self::resume_with(parts, files, loaded, progress, |core| core, start)
    }

    /// [`Self::resume`] whose restore ticks to `clock` and not to the system clock.
    #[cfg(feature = "test-hooks")]
    pub fn resume_at(
        parts: Parts,
        files: FileSet,
        loaded: Loaded,
        progress: Progress,
        clock: UnixClock,
        start: impl FnOnce(ChainCore<E>) -> std::io::Result<()>,
    ) -> Result<(Self, RestoreStats), StoreError> {
        let at = |core: ChainCore<E>| core.with_clock(clock);
        Self::resume_with(parts, files, loaded, progress, at, start)
    }

    /// [`Self::resume`] with `before` applied to the core before its restore.
    fn resume_with(
        parts: Parts,
        files: FileSet,
        loaded: Loaded,
        progress: Progress,
        before: impl FnOnce(ChainCore<E>) -> ChainCore<E>,
        start: impl FnOnce(ChainCore<E>) -> std::io::Result<()>,
    ) -> Result<(Self, RestoreStats), StoreError> {
        let failed = |why: String| StoreError::Restore(why);
        let base = loaded.base.ok_or_else(|| failed("no anchor".into()))?;
        let schedule = *parts.config.fork_schedule();
        let block = SignedBeaconBlock::<E>::from_ssz_bytes(&base.block)
            .map_err(|e| failed(format!("the block of the base: {e:?}")))?;
        let state = BeaconState::<E>::from_ssz_bytes(&base.state)
            .map_err(|e| failed(format!("the state of the base: {e:?}")))?;
        let got = block.message.tree_hash_root();
        if got.0 != base.root {
            let named = Root::from(base.root);
            return Err(failed(format!("the block of the base {named} is {got}")));
        }
        check_network(&parts.config, &parts.genesis, &state)
            .map_err(|e| failed(format!("the anchor: {e}")))?;
        if base.kind == BaseKind::Anchor {
            repair_stamp::<E>(&parts.env, &schedule, base.root.into(), &base.block)?;
        }
        let anchor = Root::from(base.anchor.root);
        drop((base.block, base.state));
        let core = ChainCore::from_anchor(state.clone(), block, parts.config.clone())
            .map_err(|e| failed(e.to_string()))?
            .with_deposit_verifier(Arc::clone(&parts.deposits))
            .with_key_feeds(parts.feeds.clone())
            .with_restore_progress(progress);
        let store = ImportStore::new(Arc::clone(&parts.env), files, schedule)?;
        let core = before(core);
        let core = arm_core(core, store, &parts.env, Arc::clone(&parts.disk_budget))?;
        let core = with_payload(core, base.envelope.as_deref());
        let (head, stats) = (core.head(), core.restore_stats());
        let (finalized, epoch) = finalized_state(core.fork_choice(), state);
        start(core).map_err(|e| failed(format!("the core did not start: {e}")))?;
        tracing::info!(
            %anchor,
            head = %head.block_root,
            slot = head.slot,
            finalized_epoch = epoch,
            "the chain is restored"
        );
        parts.feeds.start(&parts.runtime, finalized, epoch);
        Ok((Self::with_chain(parts, Chain::Anchored(anchor)), stats))
    }

    fn with_chain(parts: Parts, chain: Chain<E>) -> Self {
        Self {
            parts,
            prefetch_timeout: PREFETCH_TIMEOUT,
            chain: Mutex::new(chain),
            floor: None,
            on_dead: None,
            #[cfg(feature = "test-hooks")]
            stop_at: None,
            #[cfg(feature = "test-hooks")]
            clock: None,
        }
    }

    /// The same installer that writes no anchor while `floor` has no room for it.
    #[must_use]
    pub fn with_floor(mut self, floor: Arc<FloorWatcher>) -> Self {
        self.floor = Some(floor);
        self
    }

    /// The same installer that calls `on_dead` after an install that leaves a chain with no core, and
    /// that only a restart completes: it failed after `CURRENT` names the anchor, or it panicked.
    #[must_use]
    pub fn with_on_dead(mut self, on_dead: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_dead = Some(Box::new(on_dead));
        self
    }

    /// Only a restart gets a core for this chain (see [`Self::with_on_dead`]).
    fn is_dead(&self) -> bool {
        // After a panic each later install is refused.
        let panicked = self.chain.is_poisoned();
        let chain = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
        match &*chain {
            Chain::Anchored(_) => false,
            Chain::Empty { written, .. } => panicked || written.is_some(),
            Chain::NotStarted => true,
        }
    }

    /// The same installer, whose startup tick uses `clock` instead of the system clock.
    ///
    /// [`arm_core`] ticks before [`Self::install`] returns the core. The store time does not
    /// move backward, so the clock the node will run with has to be this one.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_clock(mut self, clock: UnixClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The same installer that stops, as if it failed there, at each stage where `stop_at` is `true`.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_stop_at(mut self, stop_at: impl Fn(Stage) -> bool + Send + Sync + 'static) -> Self {
        self.stop_at = Some(Box::new(stop_at));
        self
    }

    #[cfg(feature = "test-hooks")]
    fn at(&self, stage: Stage) -> Result<(), StoreError> {
        match &self.stop_at {
            Some(stop) if stop(stage) => Err(StoreError::Stopped),
            _ => Ok(()),
        }
    }

    /// The same installer with `timeout` in place of [`PREFETCH_TIMEOUT`].
    #[must_use]
    pub fn with_prefetch_timeout(mut self, timeout: Duration) -> Self {
        self.prefetch_timeout = timeout;
        self
    }

    /// The block of the anchor. Its fork is checked before it decodes, as another fork has another
    /// shape.
    fn block(&self, wire: &Envelope) -> Result<SignedBeaconBlock<E>, BootstrapError> {
        let what = "block";
        let slot = forked::SignedBeaconBlock::<E>::peek_slot(&wire.ssz)
            .map_err(|e| ssz_error(what, &e))?;
        self.only_gloas(slot)?;
        same_slot(what, slot, wire)?;
        SignedBeaconBlock::from_ssz_bytes(&wire.ssz).map_err(|e| ssz_error(what, &e))
    }

    /// `Ok` if the network has Gloas at `slot`.
    fn only_gloas(&self, slot: Slot) -> Result<(), BootstrapError> {
        let schedule = self.parts.config.fork_schedule();
        match schedule.fork_at(E::epoch_at_slot(slot)) {
            Some(ForkName::Gloas) => Ok(()),
            fork => {
                let fork = fork.map_or_else(|| "no fork".to_owned(), |fork| fork.to_string());
                Err(BootstrapError::Fork { slot, fork })
            }
        }
    }

    /// The state of the anchor. Its slot is read and checked before the rest decodes, as a state is
    /// large and another fork has another shape.
    fn state(&self, wire: &Envelope, block: Slot) -> Result<BeaconState<E>, BootstrapError> {
        let what = "state";
        let slot = wire
            .ssz
            .get(STATE_SLOT_OFFSET..)
            .and_then(|rest| rest.first_chunk())
            .map(|slot| Slot::from_le_bytes(*slot))
            .ok_or_else(|| ssz_error(what, &"it ends before its slot"))?;
        self.only_gloas(slot)?;
        match slot.cmp(&block) {
            Ordering::Equal => {}
            Ordering::Greater => return Err(BootstrapError::AdvancedState { state: slot, block }),
            Ordering::Less => return Err(BootstrapError::EarlierState { state: slot, block }),
        }
        same_slot(what, slot, wire)?;
        let state = BeaconState::<E>::from_ssz_bytes(&wire.ssz).map_err(|e| ssz_error(what, &e))?;
        check_network(&self.parts.config, &self.parts.genesis, &state)?;
        Ok(state)
    }

    /// The core on the anchor of root `root`, with the deposit verdicts that came in time.
    fn core(
        &self,
        state: BeaconState<E>,
        block: SignedBeaconBlock<E>,
        root: Root,
    ) -> Result<ChainCore<E>, BootstrapError> {
        let parts = &self.parts;
        let slot = state
            .slot
            .saturating_add(MAX_PREFETCH_EPOCHS * E::slots_per_epoch());
        let version = parts.config.genesis_fork_version();
        let sets = pending_deposit_signature_sets(&state, slot, version);
        let mut core = ChainCore::from_anchor(state, block, parts.config.clone())
            .map_err(|e| match e {
                AnchorError::State(StfError::StateRootMismatch { block, computed }) => {
                    BootstrapError::RootMismatch { block, computed }
                }
                e => unavailable(&e),
            })?
            .with_deposit_verifier(Arc::clone(&parts.deposits))
            .with_key_feeds(parts.feeds.clone());
        let state = core
            .state(&root)
            .ok_or_else(|| unavailable(&"the core has no state of the anchor"))?;
        self.check_checkpoint(state, root)?;
        core.prefetch_deposits(sets, &parts.runtime, Instant::now() + self.prefetch_timeout);
        Ok(core)
    }

    /// `state`, the post-state of the block `root`, leads to that block at the boundary slot of its
    /// checkpoint (see the module docs). It runs on a copy of `state`.
    fn check_checkpoint(&self, state: &BeaconState<E>, root: Root) -> Result<(), BootstrapError> {
        let parts = &self.parts;
        let epoch = checkpoint_epoch::<E>(state.slot);
        // Fork choice has the time of this slot in milliseconds, so the sum is far from 2^64.
        let after = E::start_slot_at_epoch(epoch) + 1;
        let version = parts.config.genesis_fork_version();
        let mut deposits = DepositVerdicts::new(MAX_DEPOSIT_VERDICTS);
        deposits.set_verifier(Arc::clone(&parts.deposits));
        deposits.fetch(
            pending_deposit_signature_sets(state, after, version),
            &parts.runtime,
            Instant::now() + self.prefetch_timeout,
        );
        let no_block = |_| BlsOutcome::NoVerdict("an empty slot has no other signature".into());
        let mut copy = state.clone();
        let caches = &mut TransitionCaches::default();
        process_empty_slots(
            &mut copy,
            after,
            state,
            &parts.config,
            &no_block,
            &deposits,
            caches,
        )
        .map_err(|e| unavailable(&format!("the checkpoint of epoch {epoch}: {e}")))?;
        let got = get_block_root(&copy, epoch).map_err(|e| unavailable(&e))?;
        if got == root {
            return Ok(());
        }
        let anchor = root;
        Err(BootstrapError::OtherCheckpoint { epoch, got, anchor })
    }

    /// The anchor at `slot` is not older than what MDBX has finalized. There is something only if
    /// another mode of cl-chain used the env, or if the file set was lost: an install that stopped
    /// leaves nothing there. The stamp could not go back, and that must not come out after `CURRENT`.
    fn check_stamp(&self, slot: Slot) -> Result<(), BootstrapError> {
        let env = &self.parts.env;
        let stamp = env.begin_ro_txn().and_then(|txn| stamp::read(&txn));
        match stamp.map_err(|e| unavailable(&e))? {
            Some(Stamp { finalized_slot, .. }) if finalized_slot > slot => {
                let stored = finalized_slot;
                Err(BootstrapError::OlderThanStore { slot, stored })
            }
            _ => Ok(()),
        }
    }

    /// Writes the anchor, in the order of the module docs. `written` gets its root once `CURRENT`
    /// names it.
    fn write(
        &self,
        files: &mut FileSet,
        written: &mut Option<Root>,
        anchor: Checkpoint,
        bytes: &BaseFiles<'_>,
    ) -> Result<(), StoreError> {
        let (parts, root) = (&self.parts, Root::from(anchor.root));
        match files.install_anchor(anchor, bytes) {
            // The second one is of an earlier call that failed after the rename.
            Ok(()) | Err(durable::Error::BaseIsCurrent { .. }) => *written = Some(root),
            Err(e) => {
                // It can fail after the rename too.
                if files.may_name(anchor.root) {
                    *written = Some(root);
                }
                return Err(e.into());
            }
        }
        #[cfg(feature = "test-hooks")]
        self.at(Stage::Swapped)?;
        stamp_anchor::<E>(&parts.env, parts.config.fork_schedule(), root, bytes.block)?;
        #[cfg(feature = "test-hooks")]
        self.at(Stage::Stamped)?;
        Ok(())
    }
}

/// Writes the part of the anchor `root` in MDBX if a crash left it out. A stamp that finalizes the
/// anchor or a later block came after that part, so it stays, also if its head moved on.
fn repair_stamp<E: Preset>(
    env: &WriterEnv,
    schedule: &ForkSchedule,
    root: Root,
    block: &[u8],
) -> Result<(), StoreError> {
    let decoded = SignedBeaconBlock::<E>::from_ssz_bytes(block);
    let before = |finalized| decoded.is_ok_and(|b| b.message.slot < finalized);
    match stamp::read(&env.begin_ro_txn()?)? {
        Some(s) if s.finalized_root == root.0 || before(s.finalized_slot) => Ok(()),
        _ => stamp_anchor::<E>(env, schedule, root, block),
    }
}

/// Writes the part of the anchor `root` in MDBX, which is its block and the stamp that names it as the
/// head and the finalized block. It changes nothing if both are there.
fn stamp_anchor<E: Preset>(
    env: &WriterEnv,
    schedule: &ForkSchedule,
    root: Root,
    block: &[u8],
) -> Result<(), StoreError> {
    let old = stamp::read(&env.begin_ro_txn()?)?;
    let txn = txn::begin(env)?;
    let (slot, stored) = blocks::put::<E>(&txn, schedule, block)?;
    if stored != root.0 {
        return Err(StoreError::OtherRoot {
            stored: stored.into(),
            imported: root,
        });
    }
    let stamp = Stamp {
        head_seq: match old {
            Some(old) if old.head_root != stored => old.head_seq.saturating_add(1),
            Some(old) => old.head_seq,
            None => 1,
        },
        head_root: stored,
        head_slot: slot,
        finalized_root: stored,
        finalized_slot: slot,
    };
    if old != Some(stamp) {
        backfill::start(&txn, slot)?;
        txn::commit(txn, Update::New(stamp))?;
    }
    Ok(())
}

impl<E: Preset> InstallAnchor for Installer<E> {
    fn install(&self, anchor: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError> {
        let installed = catch_unwind(AssertUnwindSafe(|| self.try_install(anchor)));
        if let (Some(on_dead), true) = (&self.on_dead, self.is_dead()) {
            on_dead();
        }
        installed.unwrap_or_else(|panic| resume_unwind(panic))
    }

    fn may_have_anchor(&self) -> bool {
        // An install that runs has the lock, and one that panicked poisoned it.
        let chain = self.chain.try_lock();
        !matches!(chain.as_deref(), Ok(Chain::Empty { written: None, .. }))
    }
}

impl<E: Preset> Installer<E> {
    fn try_install(&self, anchor: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError> {
        let mut chain = self
            .chain
            .lock()
            .map_err(|_| unavailable(&"an install panicked: restart cl-chain"))?;
        #[cfg(feature = "test-hooks")]
        self.at(Stage::Downloaded).map_err(|e| unavailable(&e))?;
        let (Some(block_wire), Some(state_wire)) = (&anchor.block, &anchor.state) else {
            return Err(unavailable(&"the anchor has no block or no state"));
        };
        let block = self.block(block_wire)?;
        let root = block.message.tree_hash_root();
        let status = status_of(&block, root);
        let (files, written) = match &mut *chain {
            Chain::Anchored(installed)
            | Chain::Empty {
                written: Some(installed),
                ..
            } if *installed != root => {
                let installed = *installed;
                return Err(BootstrapError::OtherAnchor {
                    installed,
                    got: root,
                });
            }
            Chain::Anchored(_) => return Ok(status),
            Chain::Empty { files, written, .. } => (files, written),
            Chain::NotStarted => return Err(unavailable(&"no core runs: restart cl-chain")),
        };
        if let Some(floor) = &self.floor {
            let bytes = (block_wire.ssz.len() + state_wire.ssz.len()) as u64;
            floor.before_write(bytes).map_err(|e| unavailable(&e))?;
        }
        self.check_stamp(block.message.slot)?;
        let state = self.state(state_wire, block.message.slot)?;
        if let Some(wire) = &anchor.payload_envelope {
            check_payload::<E>(wire, root, block.message.slot)?;
        }
        let slot = block.message.slot;
        // The one of the operator. Fork choice starts with the epoch of the state, as
        // `get_forkchoice_store` says: one less if the boundary slot is empty.
        let checkpoint = Checkpoint {
            root: root.0,
            epoch: checkpoint_epoch::<E>(slot),
        };
        // The finalized state of a new chain is the one of its anchor.
        let finalized = state.clone();
        let core = self.core(state, block, root)?;
        let bytes = BaseFiles {
            block: &block_wire.ssz,
            state: &state_wire.ssz,
            envelope: anchor.payload_envelope.as_ref().map(|e| e.ssz.as_slice()),
        };
        #[cfg(feature = "test-hooks")]
        self.at(Stage::Verified).map_err(|e| unavailable(&e))?;
        self.write(files, written, checkpoint, &bytes)
            .map_err(|e| unavailable(&e))?;
        // The anchor is on disk. Until the core starts, only a restart helps.
        let Chain::Empty { files, start, .. } = std::mem::replace(&mut *chain, Chain::NotStarted)
        else {
            unreachable!("the chain had no anchor");
        };
        let schedule = *self.parts.config.fork_schedule();
        let store = ImportStore::new(Arc::clone(&self.parts.env), files, schedule)
            .map_err(|e| unavailable(&e))?;
        #[cfg(feature = "test-hooks")]
        let core = match &self.clock {
            Some(clock) => core.with_clock(Arc::clone(clock)),
            None => core,
        };
        let armed = arm_core(
            core,
            store,
            &self.parts.env,
            Arc::clone(&self.parts.disk_budget),
        )
        .map_err(|e| unavailable(&e))?;
        let payload = anchor.payload_envelope.as_ref();
        let armed = with_payload(armed, payload.map(|e| e.ssz.as_slice()));
        start(armed).map_err(|e| unavailable(&format!("the core did not start: {e}")))?;
        *chain = Chain::Anchored(root);
        self.parts
            .feeds
            .start(&self.parts.runtime, finalized, E::epoch_at_slot(slot));
        tracing::info!(%root, slot = status.anchor_slot, "the anchor is installed");
        Ok(status)
    }
}

/// `state` is of the network of `config` and `genesis`: an install and a restart check the same. The
/// core takes its clock from `genesis_time` and its signature domains from `fork`.
fn check_network<E: Preset>(
    config: &ChainConfig,
    genesis: &Genesis,
    state: &BeaconState<E>,
) -> Result<(), BootstrapError> {
    let (schedule, fork) = (config.fork_schedule(), &state.fork);
    let root = state.genesis_validators_root;
    let (fulu, gloas) = (
        schedule.fork_version(ForkName::Fulu),
        schedule.fork_version(ForkName::Gloas),
    );
    let epoch = schedule.fork_epoch(ForkName::Gloas);
    // Nothing reads the previous version of a fork at genesis: some networks name Fulu there, and
    // others Gloas.
    let previous = fork.previous_version == fulu
        || (epoch == Some(GENESIS_EPOCH) && fork.previous_version == gloas);
    for (field, same, got) in [
        (
            "genesis_validators_root",
            root.0 == genesis.genesis_validators_root,
            root.to_string(),
        ),
        (
            "genesis_time",
            state.genesis_time == genesis.genesis_time,
            state.genesis_time.to_string(),
        ),
        (
            "fork.previous_version",
            previous,
            format!("{:?}", fork.previous_version),
        ),
        (
            "fork.current_version",
            fork.current_version == gloas,
            format!("{:?}", fork.current_version),
        ),
        (
            "fork.epoch",
            Some(fork.epoch) == epoch,
            fork.epoch.to_string(),
        ),
    ] {
        if !same {
            return Err(BootstrapError::OtherNetwork { field, got });
        }
    }
    Ok(())
}

/// The epoch whose checkpoint block is a block at `slot`: the first one that starts there or later.
/// cl-sync looks for the checkpoint block of an epoch less than one epoch back
/// (`checkpoint::fetch`), so a block is the checkpoint block of no other epoch.
fn checkpoint_epoch<E: Preset>(slot: Slot) -> Epoch {
    slot.div_ceil(E::slots_per_epoch())
}

/// The state of the finalized checkpoint of `store`, and its epoch. `base`, the state of the restart
/// base, if the store has no state there: a long time without finality can leave it out.
fn finalized_state<E: Preset>(store: &Store<E>, base: BeaconState<E>) -> (BeaconState<E>, Epoch) {
    let finalized = store.finalized_checkpoint();
    match store.block_state(finalized.root) {
        Some(state) => (state.clone(), finalized.epoch),
        None => {
            tracing::warn!(root = %finalized.root, "no finalized state: the feeds have the base");
            let epoch = E::epoch_at_slot(base.slot);
            (base, epoch)
        }
    }
}

/// The payload envelope is of the block `root` and at its `slot`, so it is of Gloas too. The rest of
/// its content is not checked.
fn check_payload<E: Preset>(wire: &Envelope, root: Root, slot: Slot) -> Result<(), BootstrapError> {
    if wire.slot != slot {
        let (got, block) = (wire.slot, slot);
        return Err(BootstrapError::OtherPayloadSlot { got, block });
    }
    let what = "payload envelope";
    let envelope = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&wire.ssz)
        .map_err(|e| ssz_error(what, &e))?;
    let got = envelope.message.beacon_block_root;
    if got != root {
        return Err(BootstrapError::OtherPayload { got, anchor: root });
    }
    same_slot(what, envelope.message.payload.slot_number, wire)
}

/// `core` with the payload envelope `ssz` of its anchor, if there is one. [`check_payload`] decoded it
/// before it went to the disk. If it does not decode now, the core asks for another one.
fn with_payload<E: Preset>(core: ChainCore<E>, ssz: Option<&[u8]>) -> ChainCore<E> {
    let Some(ssz) = ssz else {
        return core;
    };
    match SignedExecutionPayloadEnvelope::from_ssz_bytes(ssz) {
        Ok(envelope) => core.with_anchor_envelope(envelope),
        Err(error) => {
            tracing::error!(
                ?error,
                "the kept payload envelope of the anchor does not decode"
            );
            core
        }
    }
}

/// The status of a chain that has only the anchor `block`: it is the head and it is finalized. It is
/// optimistic, as the EL knows nothing of its payload yet.
fn status_of<E: Preset>(block: &SignedBeaconBlock<E>, root: Root) -> pb::SyncStatus {
    let slot = block.message.slot;
    pb::SyncStatus {
        head_slot: slot,
        head_root: root.0.to_vec(),
        finalized: Some(WireCheckpoint {
            epoch: E::epoch_at_slot(slot),
            root: root.0.to_vec(),
        }),
        anchor_slot: slot,
        optimistic: true,
        el_offline: false,
    }
}

/// The fork digest of `wire` was checked for its slot, so the SSZ must have the same slot.
fn same_slot(what: &'static str, ssz: Slot, wire: &Envelope) -> Result<(), BootstrapError> {
    if ssz == wire.slot {
        return Ok(());
    }
    Err(BootstrapError::OtherSlot {
        what,
        ssz,
        envelope: wire.slot,
    })
}

fn ssz_error(what: &'static str, why: &impl std::fmt::Debug) -> BootstrapError {
    BootstrapError::Ssz {
        what,
        why: format!("{why:?}"),
    }
}

fn unavailable(why: &impl Display) -> BootstrapError {
    BootstrapError::Unavailable(why.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::verdict_frame::{drive_and, restart, root_at, Drive};
    use consensus_types::gloas::Checkpoint;
    use consensus_types::{EthSpec, Minimal};

    /// After a restart the feeds start at the state of the finalized checkpoint. The state of the
    /// base is the fallback.
    #[test]
    fn the_feeds_restart_at_the_finalized_state() {
        let chain = drive_and(
            Drive {
                slots: &[8, 16, 24, 25, 26],
                skip_last: false,
                optimistic: false,
                chain: true,
                finalize: Some((16, 8)),
            },
            |_, _, _| {},
        );
        let core = restart(&chain);
        let store = core.fork_choice();
        let base = store.block_state(root_at(&chain.live, 24)).unwrap();
        let (state, epoch) = finalized_state(store, base.clone());
        assert_eq!((state.slot, epoch), (8, 1));

        let unknown = Checkpoint {
            epoch: 9,
            root: Root::repeat_byte(9),
        };
        let mut without = store.clone();
        fork_choice::testing::set_finalized_checkpoint(&mut without, unknown);
        let (state, epoch) = finalized_state(&without, base.clone());
        assert_eq!((state.slot, epoch), (24, 3));
    }

    /// The walk of the check is never longer than one epoch.
    #[test]
    fn the_checkpoint_is_less_than_one_epoch_after_its_block() {
        for (slot, epoch) in [(0, 0), (1, 1), (8, 1), (9, 2), (15, 2), (16, 2), (17, 3)] {
            assert_eq!(checkpoint_epoch::<Minimal>(slot), epoch, "slot {slot}");
            let walk = Minimal::start_slot_at_epoch(epoch) + 1 - slot;
            assert!((1..=8).contains(&walk), "slot {slot}: {walk} slots");
        }
    }
}

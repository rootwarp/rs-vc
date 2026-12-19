//! The install of an anchor whose checkpoint has an empty boundary slot (the first slot of its
//! epoch), and of one whose boundary slot has a block.
//!
//! The pinned minimal export has a block at each slot up to 16, the start of epoch 2. A replay gives
//! each block its post-state, and compares the root with the one that the block names. The block at
//! slot 15 is the checkpoint block of epoch 2 on a chain with no block at slot 16. No devnet run gave
//! that chain: the empty slot comes from `process_slots`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::publish::Publisher;
use cl_chain::core::{ChainCore, Outcome};
use cl_chain::events::ChainEvents;
use cl_chain::import::block::PermitAll;
use cl_chain::import::bootstrap::{BootstrapError, InstallAnchor};
use cl_chain::import::install::{Installer, Parts};
use cl_chain::import::store::ImportStore;
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::FileSet;
use cl_chain::probe::service::ProbeNetwork;
use cl_chain::probe::ServedColumns;
use cl_chain::reqresp::{ChainStatus, ViewStatus};
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::common::PendingDeposit;
use consensus_types::primitives::{Bytes32, Root};
use consensus_types::Minimal;
use el::{advanced, empty_child, sealed, Block, State};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Checkpoint, Envelope, ErrorCode, PayloadType};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Genesis};
use ssz::{Decode, Encode};
use state_transition::{state_root, SignatureSet};
use std::sync::{Arc, Mutex};
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp;
use support::{clock_at, import_one, Answer};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Endpoint;
use tree_hash::TreeHash;

/// The first slot of epoch 2.
const BOUNDARY: u64 = 16;

/// The block of an anchor and its state.
#[derive(Clone)]
struct Anchor {
    block: Block,
    state: State,
    config: ChainConfig,
}

impl Anchor {
    /// The block of the export at `slot`, with its post-state.
    fn at(slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap().state_ssz;
        let mut state = State::from_ssz_bytes(&genesis).unwrap();
        for entry in pinned.export.manifest().blocks.iter().skip(1) {
            let bytes = pinned.export.block_ssz(entry).unwrap();
            let block = Block::from_ssz_bytes(&bytes).unwrap();
            let named = block.message.state_root;
            let (block, post) = sealed(&state, block, &pinned.config);
            assert_eq!(block.message.state_root, named, "slot {}", entry.slot);
            if entry.slot == slot {
                return Self {
                    block,
                    state: post,
                    config: pinned.config,
                };
            }
            state = post;
        }
        panic!("the export has no block at slot {slot}");
    }

    /// The anchor of epoch 2 if slot 16 has no block.
    fn empty_boundary() -> Self {
        Self::at(BOUNDARY - 1)
    }

    /// The anchor of epoch 2 on the chain of the export.
    fn non_empty_boundary() -> Self {
        Self::at(BOUNDARY)
    }

    /// The same anchor with `edit` on its state. The block commits to the new state.
    fn recommitted(mut self, edit: impl FnOnce(&mut State)) -> Self {
        edit(&mut self.state);
        self.block.message.state_root = state_root(&mut self.state).unwrap();
        self
    }

    /// The same anchor with `edit` on its state, and the block as it is.
    fn with_state(mut self, edit: impl FnOnce(&mut State)) -> Self {
        edit(&mut self.state);
        self
    }

    /// The same block with its state after the empty slots up to `slot`.
    fn advanced_to(mut self, slot: u64) -> Self {
        self.state = advanced(&self.state, slot, &self.config);
        self
    }

    fn root(&self) -> Root {
        self.block.message.tree_hash_root()
    }

    fn request(&self) -> pb::BootstrapRequest {
        let wire = |slot, payload_type: PayloadType, ssz| {
            Some(Envelope {
                slot,
                payload_type: payload_type as i32,
                ssz,
                ..Default::default()
            })
        };
        pb::BootstrapRequest {
            state: wire(
                self.state.slot,
                PayloadType::BeaconState,
                self.state.as_ssz_bytes(),
            ),
            block: wire(
                self.block.message.slot,
                PayloadType::SignedBeaconBlock,
                self.block.as_ssz_bytes(),
            ),
            payload_envelope: None,
        }
    }
}

/// A fake cl-verify for deposits that gives `answer` to each set.
struct Deposits {
    answer: Mutex<BlsOutcome>,
}

impl DepositVerifier for Deposits {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        let answers = vec![self.answer.lock().unwrap().clone(); sets.len()];
        Box::pin(async move { answers })
    }
}

/// A datadir, and the cores that start on it.
struct Node {
    dir: tempfile::TempDir,
    env: Arc<WriterEnv>,
    deposits: Arc<Deposits>,
    cores: Arc<Mutex<Vec<ChainCore<Minimal>>>>,
}

impl Node {
    fn new(answer: BlsOutcome) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let max_size = MIN_MAX_SIZE;
        let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
        Self {
            dir,
            env: Arc::new(env),
            deposits: Arc::new(Deposits {
                answer: Mutex::new(answer),
            }),
            cores: Arc::default(),
        }
    }

    fn valid() -> Self {
        Self::new(BlsOutcome::Valid)
    }

    /// An installer on the files as they are, as after a start of cl-chain.
    fn installer(&self, config: &ChainConfig) -> Arc<Installer<Minimal>> {
        self.installer_with(config, None)
    }

    /// [`Self::installer`] whose startup tick uses `clock`.
    fn installer_with(
        &self,
        config: &ChainConfig,
        clock: Option<cl_chain::verify::client::UnixClock>,
    ) -> Arc<Installer<Minimal>> {
        let (files, loaded) = FileSet::open(self.dir.path()).unwrap();
        let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
        let parts = Parts {
            config: config.clone(),
            genesis: Genesis {
                genesis_time: 1_700_000_000,
                genesis_validators_root: [0x42; 32],
            },
            env: Arc::clone(&self.env),
            deposits: Arc::clone(&self.deposits) as Arc<dyn DepositVerifier>,
            feeds: KeyFeeds::new(
                VerifyServiceClient::new(nowhere),
                v1_link(),
                watch::channel(false).1,
            ),
            runtime: Handle::current(),
            disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
        };
        let cores = Arc::clone(&self.cores);
        let installer = Installer::new(parts, files, &loaded, move |core| {
            cores.lock().unwrap().push(core);
            Ok(())
        })
        .unwrap();
        let installer = match clock {
            Some(clock) => installer.with_clock(clock),
            None => installer,
        };
        Arc::new(installer)
    }

    /// Nothing of an anchor is on disk, and no core started.
    fn assert_empty(&self, what: &str) {
        let stamp = stamp::read(&self.env.begin_ro_txn().unwrap()).unwrap();
        assert_eq!(stamp, None, "{what}");
        let (_, loaded) = FileSet::open(self.dir.path()).unwrap();
        assert_eq!(loaded.base, None, "{what}");
        assert!(self.cores.lock().unwrap().is_empty(), "{what}");
    }
}

/// The install on a blocking thread, as the server runs it.
async fn install(
    installer: &Arc<Installer<Minimal>>,
    anchor: &Anchor,
) -> Result<pb::SyncStatus, BootstrapError> {
    let (installer, request) = (Arc::clone(installer), anchor.request());
    tokio::task::spawn_blocking(move || installer.install(request))
        .await
        .unwrap()
}

/// A column store that claims each slot.
struct NoColumns;

impl ServedColumns for NoColumns {
    fn status_floor(&self) -> Result<u64, String> {
        Ok(0)
    }
}

/// Imports a block at slot 17 on `core`, a core on `anchor`: its first block.
async fn imports_the_next_block(core: ChainCore<Minimal>, anchor: &Anchor) {
    let slot = BOUNDARY + 1;
    let (child, _) = empty_child(&anchor.config, &anchor.block, &anchor.state, slot, 7);
    let root = child.message.tree_hash_root();
    let genesis_ms = u128::from(anchor.state.genesis_time) * 1000;
    let slot_ms = u128::from(anchor.config.slot_duration_ms());
    let core = core
        .with_clock(clock_at(genesis_ms + u128::from(slot) * slot_ms))
        .with_payload_gate(PermitAll);
    let (outcome, core, _) = import_one(core, child, Answer::Valid).await;
    assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
    assert_eq!(core.head().block_root, root);
}

/// Installs `anchor`, imports a block on it, and does the same again after a restart.
async fn starts(anchor: Anchor) {
    let node = Node::valid();
    // The startup tick uses this clock. Setting it after `arm_core` cannot move the store back.
    let genesis_ms = u128::from(anchor.state.genesis_time) * 1000;
    let slot_ms = u128::from(anchor.config.slot_duration_ms());
    let at_child = clock_at(genesis_ms + u128::from(BOUNDARY + 1) * slot_ms);
    let status = install(
        &node.installer_with(&anchor.config, Some(at_child)),
        &anchor,
    )
    .await
    .unwrap();
    let (slot, root) = (anchor.block.message.slot, anchor.root());
    assert_eq!((status.anchor_slot, status.head_slot), (slot, slot));
    assert_eq!(status.head_root, root.0);
    let core = node.cores.lock().unwrap().pop().unwrap();
    // `get_forkchoice_store` takes the epoch of the state.
    let finalized = core.fork_choice().finalized_checkpoint().clone();
    assert_eq!((finalized.epoch, finalized.root), (slot / 8, root));
    assert_eq!(status.finalized.unwrap().epoch, finalized.epoch);
    let (publisher, views) = Publisher::new(ChainEvents::new(8));
    let core = core.with_publisher(publisher).unwrap();
    imports_the_next_block(core, &anchor).await;
    // The peers of the node finalized this block for epoch 2 in both cases.
    let genesis = Genesis {
        genesis_time: anchor.state.genesis_time,
        genesis_validators_root: [0x42; 32],
    };
    let net = ProbeNetwork::new("test", anchor.config.clone(), genesis).unwrap();
    let at_child = move || genesis_ms + u128::from(BOUNDARY + 1) * slot_ms;
    let told = ViewStatus::new(&net, views, Arc::new(at_child), Arc::new(NoColumns));
    let told = told.status().await.unwrap();
    assert_eq!(told.head_slot, BOUNDARY + 1);
    let want = Checkpoint {
        epoch: 2,
        root: root.0.to_vec(),
    };
    assert_eq!(told.finalized, Some(want));

    let again = install(&node.installer(&anchor.config), &anchor).await;
    assert_eq!(again.unwrap().anchor_slot, slot, "after a restart");
    let base = FileSet::open(node.dir.path()).unwrap().1.base.unwrap();
    // The checkpoint of the operator is of epoch 2 in both cases.
    assert_eq!((base.anchor.epoch, base.anchor.root), (2, root.0));
    let state = State::from_ssz_bytes(&base.state).unwrap();
    let block = Block::from_ssz_bytes(&base.block).unwrap();
    let core = ChainCore::from_anchor(state, block, anchor.config.clone())
        .unwrap()
        .with_import_store(ImportStore::memory_only());
    imports_the_next_block(core, &anchor).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_boundary_starts() {
    starts(Anchor::empty_boundary()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn non_empty_boundary_starts() {
    starts(Anchor::non_empty_boundary()).await;
}

/// Nothing but the post-state of the block is installed, and only if it leads to the block at the
/// boundary.
#[tokio::test(flavor = "multi_thread")]
async fn unexplained_root_mismatch_refused() {
    let empty = Anchor::empty_boundary();
    let richer = |state: &mut State| *state.balances.get_mut(0).unwrap() += 1;
    let other_header = |state: &mut State| {
        state.latest_block_header.body_root = Root::repeat_byte(7);
    };
    let not_post_block = "it must be the post-state of the block";
    let not_the_root = "block.state_root is";
    let cases = [
        // One state and one block do not prove this one, also if it is right.
        (
            "advanced",
            empty.clone().advanced_to(BOUNDARY),
            not_post_block,
        ),
        (
            "advanced, with another balance",
            empty.clone().advanced_to(BOUNDARY).with_state(richer),
            not_post_block,
        ),
        (
            "advanced, with the slot of the block",
            empty
                .clone()
                .advanced_to(BOUNDARY)
                .with_state(|state| state.slot = BOUNDARY - 1),
            not_the_root,
        ),
        (
            "the post-state with another balance",
            empty.clone().with_state(richer),
            not_the_root,
        ),
        // The block commits to these states, and after the empty slots they name another block.
        (
            "the state of another block, empty boundary",
            empty.recommitted(other_header),
            "the checkpoint block of epoch 2",
        ),
        (
            "the state of another block, non-empty boundary",
            Anchor::non_empty_boundary().recommitted(other_header),
            "the checkpoint block of epoch 2",
        ),
    ];
    let mut installed = Vec::new();
    for (what, anchor, why) in cases {
        let node = Node::valid();
        let Err(err) = install(&node.installer(&anchor.config), &anchor).await else {
            installed.push(what);
            continue;
        };
        assert_eq!(err.code(), ErrorCode::Invalid, "{what}: {err}");
        assert!(err.to_string().contains(why), "{what}: {err}");
        node.assert_empty(what);
    }
    assert!(installed.is_empty(), "installed: {installed:?}");
}

/// The checks run on a copy: the disk and the core have the state of the provider.
#[tokio::test(flavor = "multi_thread")]
async fn installed_state_not_advanced() {
    for anchor in [Anchor::empty_boundary(), Anchor::non_empty_boundary()] {
        let slot = anchor.block.message.slot;
        let node = Node::valid();
        install(&node.installer(&anchor.config), &anchor)
            .await
            .unwrap();
        let base = FileSet::open(node.dir.path()).unwrap().1.base.unwrap();
        assert!(base.state == anchor.state.as_ssz_bytes(), "slot {slot}");
        let mut stored = State::from_ssz_bytes(&base.state).unwrap();
        let stored = state_root(&mut stored).unwrap();
        assert_eq!(stored, anchor.block.message.state_root);
        for later in [slot + 1, BOUNDARY + 1] {
            let mut copy = anchor.clone().advanced_to(later).state;
            assert_ne!(stored, state_root(&mut copy).unwrap(), "slot {later}");
        }
        let cores = node.cores.lock().unwrap();
        let held = cores[0].state(&anchor.root()).unwrap();
        assert!(*held == anchor.state, "slot {slot}: the state of the core");
    }
}

/// The epoch transition before an empty boundary asks for the verdict of a pending deposit. Without
/// it the anchor is not judged, and it can come again.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_deposit_verdict_is_no_refusal() {
    let key = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
               6c55e83ff97a1aeffb3af00adb22c6bb";
    let signature = support::export_block(1).signature;
    let deposit = |state: &mut State| {
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials[0] = 0x01;
        let deposit = PendingDeposit {
            pubkey: hex::decode(key).unwrap().try_into().unwrap(),
            withdrawal_credentials,
            amount: 1,
            signature,
            slot: 0,
        };
        state.pending_deposits.push(deposit).unwrap();
    };
    let withheld = || BlsOutcome::NoVerdict("withheld".into());

    let anchor = Anchor::empty_boundary().recommitted(deposit);
    let node = Node::new(withheld());
    let installer = node.installer(&anchor.config);
    let err = install(&installer, &anchor).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceUnavailable, "{err}");
    node.assert_empty("no verdict");
    *node.deposits.answer.lock().unwrap() = BlsOutcome::Valid;
    install(&installer, &anchor).await.unwrap();

    // With a block at the boundary there is no epoch transition, so nothing is asked for.
    let anchor = Anchor::non_empty_boundary().recommitted(deposit);
    let node = Node::new(withheld());
    install(&node.installer(&anchor.config), &anchor)
        .await
        .unwrap();
}

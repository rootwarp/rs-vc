//! The anchor of each mode: the pinned export run up to the boundary, then the mode's change.

use super::{Anchor, Mode, ANCHOR_EPOCH, CLOCK, SECONDS_PER_EPOCH};
use crate::anchor::fixtures::{pinned_export, AnchorFiles};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{BLSPubkey, Epoch, Root, Slot};
use consensus_types::{EthSpec, Minimal};
use network_config::ChainConfig;
use ssz::Decode;
use state_transition::per_slot::process_slots;
use state_transition::{
    state_root, state_transition, AggregationError, BackendError, BlobSchedule, BlsContext,
    PubkeyAggregator, SignatureBackend, SignatureSet,
};
use std::sync::OnceLock;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Minimal>;
type State = BeaconState<Minimal>;

/// The weak-subjectivity period of the devnet state: `gloas/weak-subjectivity.md` gives
/// `MIN_VALIDATOR_WITHDRAWABILITY_DELAY + 10 * t // (200 * delta)`, and the second term is 0 for
/// its 2,048 ETH (`t`) and its 192 ETH of weighted churn (`delta`).
const WS_PERIOD: Epoch = 256;

/// What a provider serves about its anchor.
pub(super) struct Provided {
    pub anchor: Anchor,
    pub block: Block,
    /// The state by the block's `state_root`.
    pub state: State,
    /// The checkpoint state and its root, if the boundary slot is empty. Else it is `state`.
    pub boundary: Option<(Root, State)>,
}

/// The devnet's last two blocks, each with its post-state. The last one is at the boundary slot.
struct Devnet {
    before: (Block, State),
    at: (Block, State),
    config: ChainConfig,
}

/// The first slot of [`ANCHOR_EPOCH`].
pub(super) fn boundary_slot() -> Slot {
    Minimal::start_slot_at_epoch(ANCHOR_EPOCH)
}

pub(super) fn provide(mode: Mode) -> Result<Provided, String> {
    static DEVNET: OnceLock<Result<Devnet, String>> = OnceLock::new();
    let devnet = DEVNET.get_or_init(Devnet::run).as_ref()?;
    let empty = mode == Mode::EmptyBoundary;
    let (mut block, mut state) = if empty { &devnet.before } else { &devnet.at }.clone();
    match mode {
        Mode::MismatchBlockRoot => {
            block.message.body.graffiti = Root::repeat_byte(0x26);
            state.latest_block_header.body_root = block.message.body.tree_hash_root();
        }
        Mode::Stale { epochs_past } => {
            state.genesis_time = stale_genesis(epochs_past).ok_or("epochs_past is too large")?;
        }
        Mode::WrongNetwork => state.genesis_validators_root = Root::repeat_byte(0x99),
        Mode::WrongForkDigest => state.fork.current_version = [0x07, 0, 0, 0x99],
        _ => {}
    }
    // The header in the state has a zero `state_root`, so the block can commit to the state now.
    block.message.state_root = root(&mut state)?;
    let anchor = Anchor {
        epoch: ANCHOR_EPOCH,
        slot: block.message.slot,
        block_root: block.message.tree_hash_root(),
        state_root: block.message.state_root,
    };
    let boundary = empty
        .then(|| {
            let mut advanced = state.clone();
            with_bls(&devnet.config, |bls| {
                process_slots(&mut advanced, boundary_slot(), bls).map_err(|e| e.to_string())
            })?;
            Ok::<_, String>((root(&mut advanced)?, advanced))
        })
        .transpose()?;
    if mode == Mode::MismatchStateRoot {
        let balance = state.balances.get_mut(0).ok_or("no validator 0")?;
        *balance += 1;
        root(&mut state)?;
    }
    Ok(Provided {
        anchor,
        block,
        state,
        boundary,
    })
}

/// The genesis time that puts [`CLOCK`] `epochs_past` epochs after the last one of the period.
/// `None` if it is before 1970.
pub(super) fn stale_genesis(epochs_past: u64) -> Option<u64> {
    let epochs = (ANCHOR_EPOCH + WS_PERIOD).checked_add(epochs_past)?;
    CLOCK.checked_sub(epochs.checked_mul(SECONDS_PER_EPOCH)?)
}

impl Devnet {
    /// Runs each block of the export from its genesis state. The transition checks no signature and
    /// no `state_root`, so this compares each root: the two states are the ones the blocks commit to.
    fn run() -> Result<Self, String> {
        let pinned = pinned_export()?;
        let genesis = AnchorFiles::genesis(&pinned.export)?.state_ssz;
        let mut state = State::from_ssz_bytes(&genesis).map_err(|e| format!("{e:?}"))?;
        let mut last = None;
        let mut before = None;
        for entry in pinned.export.manifest().blocks.iter().skip(1) {
            let bytes = pinned.export.block_ssz(entry).map_err(|e| e.to_string())?;
            let block = Block::from_ssz_bytes(&bytes).map_err(|e| format!("{e:?}"))?;
            with_bls(&pinned.config, |bls| {
                state_transition(&mut state, &block, false, bls)
                    .map_err(|e| format!("slot {}: {e}", entry.slot))
            })?;
            let (got, want) = (root(&mut state)?, block.message.state_root);
            if got != want {
                return Err(format!(
                    "slot {}: state root {got:#x}, not {want:#x}",
                    entry.slot
                ));
            }
            before = last.replace((block, state.clone()));
        }
        let (Some(before), Some(at)) = (before, last) else {
            return Err("the export has fewer than two blocks".into());
        };
        let slots = (before.0.message.slot, at.0.message.slot);
        if slots != (boundary_slot() - 1, boundary_slot()) {
            return Err(format!("the export ends with blocks at {slots:?}"));
        }
        Ok(Self {
            before,
            at,
            config: pinned.config,
        })
    }
}

fn root(state: &mut State) -> Result<Root, String> {
    state_root(state).map_err(|e| e.to_string())
}

/// Runs `f` with a BLS context that gives no verdict and no aggregate: the devnet has no deposit
/// and ends before its first sync committee change, so the transition asks for neither. It would
/// fail, never accept.
fn with_bls<T>(
    config: &ChainConfig,
    f: impl FnOnce(&BlsContext<'_>) -> Result<T, String>,
) -> Result<T, String> {
    f(&BlsContext {
        backend: &NoBls,
        aggregator: &NoBls,
        genesis_fork_version: config.genesis_fork_version(),
        capella_fork_version: config.capella_fork_version().map_err(|e| e.to_string())?,
        blob_schedule: &Blobs(config),
    })
}

struct NoBls;

impl SignatureBackend for NoBls {
    fn verify_signature_sets(&self, _: &[SignatureSet]) -> Result<bool, BackendError> {
        Err(BackendError("the checkpoint fixture has no BLS".into()))
    }
}

impl PubkeyAggregator for NoBls {
    fn aggregate_pubkeys(&self, _: &[BLSPubkey]) -> Result<BLSPubkey, AggregationError> {
        Err(AggregationError("the checkpoint fixture has no BLS".into()))
    }
}

struct Blobs<'a>(&'a ChainConfig);

impl BlobSchedule for Blobs<'_> {
    fn max_blobs_per_block(&self, epoch: Epoch) -> u64 {
        self.0.get_blob_parameters(epoch).max_blobs_per_block
    }
}

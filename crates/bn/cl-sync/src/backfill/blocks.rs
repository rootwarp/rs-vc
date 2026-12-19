//! Block backfill: the blocks below the anchor, newest first, down to the start of the serve window.
//!
//! [`Backfill::run`] asks one peer at a time for one batch and gives the blocks on once they link by
//! parent root to the anchor. The batches, the checks of an answer, and the reports of a peer are those of
//! range sync ([`crate::range`]).
//!
//! # The low-priority lane
//!
//! At most one request is open, and none goes out before the receiver took the last blocks. None goes out
//! while [`Load::range_sync`] is set, or while the head is more than [`MAX_HEAD_LAG`] slots behind the
//! clock. When range sync begins, the open request is dropped too: cl-p2p has at most 2 open requests of
//! one protocol, and one of ours would hold back range sync. A head that falls behind lets it end.
//!
//! # The window
//!
//! It begins at `current_epoch - compute_min_epochs_for_block_requests()`, from the config and the clock,
//! and it moves while backfill runs. Slot 0 is never asked for: nobody signed the genesis block.
//!
//! # Progress
//!
//! Nothing is written to disk here. [`Linked::lowest`] is where the next run can begin. Until the caller
//! stores it, a restart begins at the anchor again. No binary calls this yet.

use super::walk::{Step, Walk};
use crate::range::batch::Batch;
use crate::range::budget::{Blocks, Budget};
use crate::range::download::{judge, report, request, Answer, Clock, DownloadError, Verdict};
use crate::range::p2p::P2p;
use crate::range::peers::{PeerId, PeerView};
use crate::range::validate::RangeFault;
use consensus_types::primitives::{Root, Slot};
use consensus_types::EthSpec;
use network_config::window::block_serve_window;
use network_config::{ChainConfig, ConfigError};
use std::future::Future;
use std::pin::Pin;
use tokio::sync::{mpsc, watch};
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::{Stream, StreamExt};
use tonic::codegen::{Body, Bytes, StdError};

/// Backfill waits while the head is more than this many slots behind the clock.
pub const MAX_HEAD_LAG: u64 = 2;

/// A clock that also has the slot of now.
pub trait SlotClock: Clock {
    /// The current slot of the chain.
    fn slot(&self) -> Slot;
}

/// What goes before backfill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    /// Range sync runs.
    pub range_sync: bool,
    /// The slot of the head of cl-chain.
    pub head_slot: Slot,
}

impl Load {
    fn has_room(&self, now: Slot) -> bool {
        !self.range_sync && now.saturating_sub(self.head_slot) <= MAX_HEAD_LAG
    }
}

/// The lowest block that links to the anchor. At the beginning it is the anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lowest {
    /// Its slot.
    pub slot: Slot,
    /// Its `parent_root`: the root of the next block down.
    pub parent_root: Root,
}

/// Blocks that link by parent root to the anchor. cl-chain checks that again.
#[derive(Debug)]
pub struct Linked {
    /// At least one, in slot order. They count in the byte budget of backfill until this is dropped.
    pub blocks: Blocks,
    /// The first one of them.
    pub lowest: Lowest,
    /// The peer that sent them.
    pub peer: PeerId,
}

/// Where a backfill ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filled {
    /// The lowest block that links to the anchor.
    pub lowest: Lowest,
    /// The first slot of the window. The slots from here to `lowest` are empty by the answer of a peer, and
    /// no block below proves it. Another peer was asked too, if there was one.
    pub stop: Slot,
}

/// Why a backfill ended before the start of the window.
#[derive(Debug, thiserror::Error)]
pub enum BackfillError {
    /// It cannot go on with cl-p2p, or with its receiver.
    #[error(transparent)]
    Download(#[from] DownloadError),
    /// No [`Load`] can come any more, so it could wait for ever.
    #[error("the updates of the head and of range sync ended")]
    LoadEnded,
    /// The config has no serve window.
    #[error("the serve window: {0}")]
    Window(#[from] ConfigError),
}

/// The first slot to backfill when the clock is at slot `now`.
///
/// # Errors
///
/// `config` has no serve window.
pub fn stop_slot<E: EthSpec>(config: &ChainConfig, now: Slot) -> Result<Slot, ConfigError> {
    let epoch = block_serve_window(config, now / E::slots_per_epoch())?;
    Ok(epoch.saturating_mul(E::slots_per_epoch()).max(1))
}

/// What a block backfill works with (see the module docs).
#[derive(Debug)]
pub struct Backfill<'a, T, C> {
    /// The cl-p2p that it asks.
    pub p2p: &'a P2p<T>,
    /// Its only source of time.
    pub clock: &'a C,
    /// The config of the network, which has the window.
    pub config: &'a ChainConfig,
}

impl<T, C> Backfill<'_, T, C>
where
    C: SlotClock + Sync,
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Fills from `from` down to the start of the window, and sends what links to `blocks`, the newest
    /// blocks first.
    ///
    /// It ends when `load` or `views` closes, also while blocks wait for the receiver. But if nothing is
    /// left above the stop slot, the last blocks go to the receiver first.
    ///
    /// # Errors
    ///
    /// See [`BackfillError`].
    pub async fn run<E: EthSpec>(
        &self,
        from: Lowest,
        mut load: watch::Receiver<Load>,
        mut views: impl Stream<Item = PeerView> + Unpin,
        blocks: &mpsc::Sender<Linked>,
    ) -> Result<Filled, BackfillError> {
        let mut walk = Walk::new(from, E::slots_per_epoch());
        let budget = Budget::backfill();
        let mut call: Option<Call<'_>> = None;
        let mut outbound: Option<Linked> = None;
        let mut parked = false;
        // An input closed. It ends the run, but for the last blocks.
        let mut closed: Option<BackfillError> = None;
        loop {
            let mut missing = None;
            // Nothing is left above the stop slot, and the last blocks wait for the receiver.
            let mut last = false;
            if call.is_none() {
                let now = self.clock.slot();
                let stop = stop_slot::<E>(self.config, now)?;
                match walk.plan(stop) {
                    None if outbound.is_none() => {
                        return Ok(Filled {
                            lowest: walk.lowest(),
                            stop,
                        });
                    }
                    None => last = true,
                    Some(_) if outbound.is_some() || closed.is_some() => {}
                    Some(batch) if load.borrow_and_update().has_room(now) => {
                        match budget.reserve(batch, true) {
                            Ok(share) => {
                                let slot = batch.start_slot();
                                call = walk
                                    .ask()
                                    .map(|(peer, batch)| self.call(peer, batch, share));
                                if call.is_none() && !parked {
                                    tracing::info!(
                                        slot,
                                        "backfill: no peer can serve the next blocks"
                                    );
                                }
                                parked = call.is_none();
                            }
                            Err(bytes) => missing = Some(bytes),
                        }
                    }
                    Some(_) => {}
                }
            }
            if let (Some(error), false) = (closed.take(), last) {
                return Err(error);
            }
            // The load is first: a request that range sync forbids by now does not go out.
            tokio::select! {
                biased;
                changed = load.changed(), if !last => {
                    if changed.is_err() {
                        closed = Some(BackfillError::LoadEnded);
                    } else if load.borrow_and_update().range_sync && call.take().is_some() {
                        walk.give_back();
                    }
                }
                (asked, answer) = next_answer(&mut call), if call.is_some() => {
                    outbound = self.on_answer::<E>(&mut walk, asked, answer).await?;
                }
                view = views.next(), if !last => match view {
                    Some(view) => {
                        if !walk.set_peers(view) {
                            call = None;
                        }
                    }
                    None => closed = Some(DownloadError::StatusEnded.into()),
                },
                () = budget.free(missing.unwrap_or_default()), if missing.is_some() => {}
                place = blocks.reserve(), if outbound.is_some() => {
                    let place = place.map_err(|_| DownloadError::ReceiverGone)?;
                    if let Some(linked) = outbound.take() {
                        place.send(linked);
                    }
                }
            }
        }
    }

    fn call(&self, peer: PeerId, batch: Batch, share: Blocks) -> Call<'_> {
        let asked = Asked {
            peer: peer.clone(),
            start: batch.start_slot(),
            count: batch.count(),
        };
        let answer = Box::pin(request(self.p2p, self.clock, peer, batch, share));
        Call { asked, answer }
    }

    /// The blocks of the answer, if they link. Each fault is one report.
    async fn on_answer<E: EthSpec>(
        &self,
        walk: &mut Walk,
        Asked { peer, start, count }: Asked,
        answer: Answer,
    ) -> Result<Option<Linked>, DownloadError> {
        let fault = match judge::<E>(self.p2p.link(), start, count, answer)? {
            Verdict::Good(blocks, checked) => match walk.answered(&checked) {
                Step::Linked { liars } => {
                    for liar in &liars {
                        tracing::warn!(peer = %liar, start, "backfill: a peer left out a block");
                        report(self.p2p, liar, RangeFault::WrongParent).await?;
                    }
                    return Ok(Some(Linked {
                        blocks,
                        lowest: walk.lowest(),
                        peer,
                    }));
                }
                Step::Open => {
                    if !checked.is_empty() {
                        tracing::info!(%peer, start, "backfill: an answer does not link");
                    }
                    return Ok(None);
                }
                Step::WrongParent => RangeFault::WrongParent,
            },
            Verdict::TooLarge => {
                tracing::info!(start, "backfill: an answer is too large, the batch is cut");
                walk.cut();
                return Ok(None);
            }
            Verdict::Fault(fault) => {
                walk.fail();
                fault
            }
            Verdict::Failed(why) => {
                tracing::warn!(%peer, start, %why, "backfill: a request failed");
                walk.fail();
                return Ok(None);
            }
        };
        tracing::warn!(%peer, start, %fault, "backfill: a batch was refused");
        report(self.p2p, &peer, fault).await?;
        Ok(None)
    }
}

/// What was asked, and of whom.
struct Asked {
    peer: PeerId,
    start: Slot,
    count: u64,
}

/// The open request.
struct Call<'a> {
    asked: Asked,
    answer: Pin<Box<dyn Future<Output = Answer> + Send + 'a>>,
}

/// The answer to `call`, which is gone then. With no call it never comes.
async fn next_answer(call: &mut Option<Call<'_>>) -> (Asked, Answer) {
    let Some(open) = call else {
        return std::future::pending().await;
    };
    let answer = open.answer.as_mut().await;
    match call.take() {
        Some(done) => (done.asked, answer),
        None => std::future::pending().await,
    }
}

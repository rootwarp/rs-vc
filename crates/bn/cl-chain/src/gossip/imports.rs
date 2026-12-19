//! The import of the blocks that gossip accepts.
//!
//! A block is imported after its ACCEPT, and its verdict does not wait for the import:
//!
//! 1. After the VALID signature, and before the commit of the block to `Seen`, the block takes one of
//!    the [`MAX_GOSSIP_IMPORTS`] places here and a place in the import queue of the core. Without
//!    both it is IGNORE and `Seen` does not change, so a later copy can be ACCEPT.
//! 2. The turn of the core that adds the block to `Seen` starts the import. So no block is in `Seen`
//!    without an import, also if cl-p2p closes its stream before it has the verdict.
//! 3. A task of its own queues the import, waits for its end and logs it. A block that came before its
//!    slot is queued at the start of that slot.
//!
//! The stop of the service ends each task, and with it the import that it waits for.
//!
//! A later gossip copy of the block is IGNORE, whatever the import did. So a block whose import ended
//! without a verdict on it comes back only from cl-sync or as the parent of another block.

use super::server::stopped;
use crate::core::{AcceptedBlock, CoreSender, Effect, Outcome, SlotStart, Source};
use consensus_types::gloas::SignedBeaconBlock;
use state_transition::Preset;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::{oneshot, watch, Semaphore};

/// The most blocks of gossip that wait for the end of their import \[est\]: half of the import queue
/// of node mode, so cl-sync always finds a place there. Each one has a signature of the proposer of
/// its slot.
pub const MAX_GOSSIP_IMPORTS: usize = 32;

/// The places of the blocks that gossip accepts.
#[derive(Clone)]
pub(super) struct Imports {
    places: Arc<Semaphore>,
    /// `None` without a service to stop.
    stop: Option<watch::Receiver<bool>>,
}

impl Imports {
    pub(super) fn new() -> Self {
        Self {
            places: Arc::new(Semaphore::new(MAX_GOSSIP_IMPORTS)),
            stop: None,
        }
    }

    /// The same places, whose tasks end when `stop` turns true or its sender is dropped.
    pub(super) fn stopping(mut self, stop: watch::Receiver<bool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Takes the places of `block` from `source`. The [`Effect`] starts its import on `core`, and gives
    /// the places back if it is dropped first. `Err` says why there is no place.
    pub(super) fn reserve<E: Preset>(
        &self,
        core: &CoreSender<E>,
        block: Arc<SignedBeaconBlock<E>>,
        source: Source,
    ) -> Result<Effect<E>, String> {
        let place = Arc::clone(&self.places).try_acquire_owned();
        let place = place
            .map_err(|_| format!("{MAX_GOSSIP_IMPORTS} blocks of gossip wait for their import"))?;
        let (slot, proposer) = (block.message.slot, block.message.proposer_index);
        let reserved = core.reserve_import(block, source);
        let (import, answer) = reserved.map_err(|e| e.to_string())?;
        let (start, started) = oneshot::channel::<SlotStart>();
        let mut stop = self.stop.clone();
        ipc::spawn_in_span(async move {
            let _place = place;
            // Else there was no ACCEPT, or the core finds the end of this task and logs it.
            let Some(Ok(start)) = before_stop(&mut stop, started).await else {
                return;
            };
            let imported = async {
                start.wait().await;
                import.send();
                answer.await.ok()
            };
            let served = before_stop(&mut stop, imported).await.flatten();
            match served.map(|served| served.outcome) {
                None => tracing::info!(
                    slot,
                    proposer,
                    "the stop came before the end of the import of an accepted block of gossip"
                ),
                Some(Outcome::Committed { .. } | Outcome::AlreadyImported { .. }) => {
                    tracing::debug!(slot, proposer, "a block of gossip is imported");
                }
                Some(outcome) => {
                    tracing::warn!(
                        slot,
                        proposer,
                        ?outcome,
                        "a block of gossip is not imported"
                    );
                }
            }
        });
        Ok(Effect::Import(AcceptedBlock { slot, start }))
    }
}

/// The output of `work`, or `None` if `stop` comes first. Work that is ready wins.
async fn before_stop<T>(
    stop: &mut Option<watch::Receiver<bool>>,
    work: impl Future<Output = T>,
) -> Option<T> {
    let Some(stop) = stop else {
        return Some(work.await);
    };
    tokio::select! {
        biased;
        done = work => Some(done),
        () = stopped(stop) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::queue;
    use crate::testing::{gloas_block, Spec};
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(10);

    fn reserve(imports: &Imports, core: &CoreSender<Spec>) -> Result<Effect<Spec>, String> {
        let block = Arc::new(gloas_block(9, &[]).0);
        imports.reserve(core, block, Source::Sync)
    }

    /// Waits until each place is back.
    async fn all_back(imports: &Imports) {
        let all = u32::try_from(MAX_GOSSIP_IMPORTS).unwrap();
        let places = tokio::time::timeout(WAIT, imports.places.acquire_many(all)).await;
        drop(places.expect("a task kept its place").unwrap());
    }

    /// The blocks of gossip leave room in the queue for cl-sync. A block without an ACCEPT gives its
    /// places back.
    #[tokio::test]
    async fn the_blocks_of_gossip_are_bounded() {
        let (core, _items) = queue::<Spec>(MAX_GOSSIP_IMPORTS + 1);
        let imports = Imports::new();
        let held: Vec<_> = (0..MAX_GOSSIP_IMPORTS)
            .map(|_| reserve(&imports, &core).unwrap())
            .collect();
        let why = reserve(&imports, &core).err().expect("no place is left");
        assert!(why.contains("wait for their import"), "{why}");
        core.import(gloas_block(9, &[]).0).expect("cl-sync's place");
        drop(held);
        all_back(&imports).await;
        reserve(&imports, &core).unwrap();
    }

    /// A stop ends the tasks, also one whose import waits for its slot or for its end: each holds a
    /// sender of the core or a place.
    #[tokio::test]
    async fn a_stop_ends_each_wait() {
        let (core, _items) = queue::<Spec>(MAX_GOSSIP_IMPORTS);
        let (stop, stopped) = watch::channel(false);
        let imports = Imports::new().stopping(stopped);
        let mut waits = Vec::new();
        for start_ms in [u128::MAX, 0] {
            let Ok(Effect::Import(block)) = reserve(&imports, &core) else {
                panic!("the effect of a block is its import");
            };
            let start = SlotStart::new(start_ms, Arc::new(|| 0));
            assert!(block.start.send(start).is_ok());
            waits.push(reserve(&imports, &core).unwrap());
        }
        stop.send_replace(true);
        all_back(&imports).await;
    }
}

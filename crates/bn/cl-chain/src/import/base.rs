//! The thread that writes a restart base while the chain core goes on ([`crate::persist::durable`] has
//! the rules of the base).

use crate::persist::durable::{self, BaseWrite};
use crate::persist::state_file::write_state;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Root, Slot};
use consensus_types::EthSpec;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use store_schema::blocks;
use store_schema::env::WriterEnv;

/// The write of one base. A drop ends it: before `CURRENT` names the new base it stops at the next
/// piece of the state, and after that it runs to its end.
pub(super) struct BaseWriter {
    /// The root and the slot of the new base.
    block: (Root, Slot),
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<durable::Result<()>>>,
}

impl BaseWriter {
    /// Starts `write` for `block`, which is stored in `env` and has the post-state `state`. The state
    /// shares its trees with the one that fork choice keeps, so it is no copy.
    pub(super) fn start<E: EthSpec>(
        write: BaseWrite,
        env: Arc<WriterEnv>,
        block: (Root, Slot),
        state: BeaconState<E>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("chain-base".into())
            .spawn(move || {
                write.run(
                    &|out| copy_block(&env, block.0, out),
                    &|out| write_state(&state, &stopped, out),
                    None,
                )
            })?;
        Ok(Self {
            block,
            stop,
            thread: Some(thread),
        })
    }

    pub(super) fn is_done(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Waits for the end of the write, and gives the block that is the base now.
    pub(super) fn finish(mut self) -> durable::Result<(Root, Slot)> {
        if let Some(thread) = self.thread.take() {
            match thread.join() {
                Ok(wrote) => wrote?,
                Err(_) => return Err(io::Error::other("the thread of the write panicked").into()),
            }
        }
        Ok(self.block)
    }
}

impl Drop for BaseWriter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The stored SSZ of block `root`, from the map of `env` to `out`.
fn copy_block(env: &WriterEnv, root: Root, out: &mut dyn Write) -> io::Result<()> {
    let failed = |error: store_schema::Error| io::Error::other(error.to_string());
    let txn = env.begin_ro_txn().map_err(failed)?;
    let stored = blocks::stored(&txn, &root.0).map_err(failed)?;
    let stored = stored.ok_or_else(|| io::Error::other(format!("block {root} is not stored")))?;
    out.write_all(&stored.ssz)
}

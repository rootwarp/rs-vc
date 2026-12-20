//! Our Status, from the wall clock and the reference CL's beacon API. It is sampled once before the
//! first dial and then every refresh interval, and kept in the [`SharedStatus`] that the probe
//! swarm answers and sends from.
//!
//! - The fork digest is the one of the wall-clock epoch on the devnet's config, also while the API
//!   is down.
//! - The finalized checkpoint is the API's. Our head is its block: the probe imports nothing past
//!   finality. `earliest_available_slot` is the slot of that head.
//! - A failed sample keeps the last good one, and an older sample is ignored, so our Status never
//!   goes back. With no good sample at the start there is no Status of ours, and the probe dials
//!   nobody.

use super::api::{Checkpoint, Header, ProbeApi};
use super::devnet::Devnet;
use cl_p2p::rpc::inbound::{SharedStatus, StatusSource};
use p2p_wire::rpc::messages::StatusV2;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::AbortHandle;

/// Unix milliseconds now.
pub type Clock = Arc<dyn Fn() -> u128 + Send + Sync>;

/// How often our Status is sampled again by default \[est\].
pub const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(12);

/// How long one sample of the API may take \[est\].
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(2);

/// The finalized checkpoint and the header of its block.
#[derive(Clone, Copy)]
struct Sample {
    finalized: Checkpoint,
    head: Header,
}

/// What our Status is built from.
struct Sampler {
    devnet: Devnet,
    api: ProbeApi,
    clock: Clock,
    last_good: Option<Sample>,
}

impl Sampler {
    async fn read(&self) -> Result<Sample, String> {
        let read = async {
            let finalized = self.api.finalized().await.map_err(|e| e.to_string())?;
            let head = self.api.header(finalized.root).await;
            let head = head.map_err(|e| e.to_string())?;
            if head.root != finalized.root {
                return Err("the header is of another block than the finalized one".to_owned());
            }
            Ok(Sample { finalized, head })
        };
        let late = |_| format!("no answer within {SAMPLE_TIMEOUT:?}");
        tokio::time::timeout(SAMPLE_TIMEOUT, read)
            .await
            .map_err(late)?
    }

    /// Our Status now, from a new sample or from the last good one.
    async fn status(&mut self) -> Result<StatusV2, String> {
        match self.read().await {
            Ok(new) => {
                let is_older = self.last_good.is_some_and(|kept| {
                    new.finalized.epoch < kept.finalized.epoch || new.head.slot < kept.head.slot
                });
                if !is_older {
                    self.last_good = Some(new);
                }
            }
            Err(e) if self.last_good.is_none() => return Err(e),
            Err(e) => tracing::debug!(error = %e, "our Status: no new reference sample"),
        }
        let Sample { finalized, head } = self.last_good.ok_or("no reference sample")?;
        let fork_digest = self.devnet.fork_digest((self.clock)());
        Ok(StatusV2 {
            fork_digest: fork_digest.map_err(|e| e.to_string())?,
            finalized_root: finalized.root.into(),
            finalized_epoch: finalized.epoch,
            head_root: head.root.into(),
            head_slot: head.slot,
            earliest_available_slot: head.slot,
        })
    }
}

/// Our Status, kept current by a task that ends when this is dropped.
pub struct OurStatus {
    shared: Arc<SharedStatus>,
    task: AbortHandle,
}

impl OurStatus {
    /// Samples our Status once, then every `every`.
    ///
    /// # Errors
    ///
    /// The first sample failed: no Status of ours.
    pub async fn start(
        devnet: &Devnet,
        api: ProbeApi,
        clock: Clock,
        every: Duration,
    ) -> Result<(Self, StatusV2), String> {
        let mut sampler = Sampler {
            devnet: devnet.clone(),
            api,
            clock,
            last_good: None,
        };
        let first = sampler
            .status()
            .await
            .map_err(|e| format!("no Status of ours: {e}"))?;
        let shared = Arc::new(SharedStatus::new(Some(first.clone())));
        let keep = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                match sampler.status().await {
                    Ok(status) => keep.set(status),
                    Err(e) => tracing::warn!(error = %e, "our Status: keeping the last good one"),
                }
            }
        })
        .abort_handle();
        Ok((Self { shared, task }, first))
    }

    /// The source the probe swarm reads our Status from.
    #[must_use]
    pub fn source(&self) -> Arc<dyn StatusSource> {
        Arc::clone(&self.shared) as Arc<dyn StatusSource>
    }

    /// Our Status now.
    #[must_use]
    pub fn current(&self) -> Option<StatusV2> {
        self.shared.status()
    }
}

impl Drop for OurStatus {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{devnet, FixtureChain};
    use consensus_types::primitives::Root;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Our Status is the finalized block of the API with the digest of the wall clock. An API that is
    /// down, and an older answer, change only the digest.
    #[tokio::test]
    async fn our_status_keeps_the_last_good_sample_and_follows_the_clock() {
        let chain = FixtureChain::default();
        let server = chain.serve().await;
        let devnet = devnet();
        let epoch_ms = devnet.config().slot_duration_ms() * devnet.slots_per_epoch();
        let genesis_ms = devnet.genesis().genesis_time * 1000;
        let now = Arc::new(AtomicU64::new(genesis_ms));
        let read = Arc::clone(&now);
        let mut sampler = Sampler {
            devnet: devnet.clone(),
            api: ProbeApi::new(server.url(""), Duration::from_secs(5)),
            clock: Arc::new(move || u128::from(read.load(Ordering::SeqCst))),
            last_good: None,
        };
        assert!(sampler.status().await.is_err(), "no sample yet");

        let (root, old) = (Root::repeat_byte(0xab), Root::repeat_byte(0xcd));
        chain.finalize(3, root, 24);
        let first = sampler.status().await.unwrap();
        let want = StatusV2 {
            fork_digest: devnet.digest_at(0).unwrap(),
            finalized_root: root,
            finalized_epoch: 3,
            head_root: root,
            head_slot: 24,
            earliest_available_slot: 24,
        };
        assert_eq!(first, want);

        // The digest changes at epochs 1 and 2.
        chain.with(|s| s.down = true);
        now.store(genesis_ms + epoch_ms, Ordering::SeqCst);
        let at_1 = StatusV2 {
            fork_digest: devnet.digest_at(1).unwrap(),
            ..want.clone()
        };
        assert_ne!(at_1, want);
        assert_eq!(sampler.status().await.unwrap(), at_1);

        chain.with(|s| s.down = false);
        chain.finalize(2, old, 16);
        assert_eq!(sampler.status().await.unwrap(), at_1);

        now.store(0, Ordering::SeqCst);
        assert!(sampler.status().await.is_err(), "before genesis");
    }
}

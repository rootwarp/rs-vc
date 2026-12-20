//! The metrics of the gossip queues of the core, and of the time of a block import.

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

/// The metrics of gossip queue depth, deadline drops, and import latency. A clone counts in the
/// same ones, so node mode registers them before it has a core.
#[derive(Clone, Debug)]
pub struct GossipMetrics {
    /// Items in the gossip queues of the core.
    depth: Gauge<u64, AtomicU64>,
    /// Deadline drops, by topic.
    drops: Family<[(&'static str, &'static str); 1], Counter>,
    /// Time of one block import, from the queue to the answer.
    import: Histogram,
}

impl Default for GossipMetrics {
    fn default() -> Self {
        Self {
            depth: Gauge::default(),
            drops: Family::default(),
            // 1 ms to 8 s.
            import: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
        }
    }
}

impl GossipMetrics {
    /// Registers `chain_gossip_queue_depth`, `chain_gossip_deadline_drops_total{topic}` and
    /// `chain_block_import_seconds` in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        metrics.register_in(registry);
        metrics
    }

    /// Registers these metrics in `registry`.
    pub fn register_in(&self, registry: &mut Registry) {
        registry.register(
            "chain_gossip_queue_depth",
            "Gossip items in the queues of the chain core",
            self.depth.clone(),
        );
        registry.register(
            "chain_gossip_deadline_drops",
            "Gossip items IGNOREd because they waited 500 ms, or because their deadline passed, by topic",
            self.drops.clone(),
        );
        registry.register(
            "chain_block_import_seconds",
            "Time of one block import, from the queue of the chain core to its answer",
            self.import.clone(),
        );
    }

    /// One more item is in a gossip queue.
    pub(crate) fn queued(&self) {
        self.depth.inc();
    }

    /// One item left a gossip queue.
    pub(crate) fn dequeued(&self) {
        self.depth.dec();
    }

    /// An item of `topic` is IGNORE because it is late.
    pub(crate) fn dropped(&self, topic: &'static str) {
        self.drops.get_or_create(&[("topic", topic)]).inc();
    }

    /// One block import took `elapsed`.
    pub(crate) fn imported(&self, elapsed: Duration) {
        self.import.observe(elapsed.as_secs_f64());
    }

    /// The queue depth, for a test.
    #[cfg(test)]
    pub(crate) fn depth(&self) -> u64 {
        self.depth.get()
    }

    /// The drops of `topic`, for a test.
    #[cfg(test)]
    pub(crate) fn drops(&self, topic: &'static str) -> u64 {
        self.drops.get_or_create(&[("topic", topic)]).get()
    }
}

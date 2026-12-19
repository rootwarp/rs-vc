//! The metrics of the envelopes that wait, and of the payload of the anchor.

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::sync::atomic::AtomicU64;

/// The metrics of a core for data availability. A clone counts in the same ones, so node mode registers
/// them before it has a core.
#[derive(Clone, Debug, Default)]
pub struct DaMetrics {
    /// How many envelopes wait.
    pub(super) parked: Gauge<u64, AtomicU64>,
    /// The alerts of `core/anchor.rs`.
    pub(super) anchor_alerts: Counter,
}

impl DaMetrics {
    /// Registers `da_envelopes_parked` and `da_anchor_payload_alerts_total` in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "da_envelopes_parked",
            "Execution payload envelopes parked until the data of the block, the end of a \
             newPayload call, the next slot start or their turn",
            metrics.parked.clone(),
        );
        registry.register(
            "da_anchor_payload_alerts",
            "Alerts that no block on the payload of the anchor is imported: its envelope was \
             refused, its payload is INVALID, or its data does not come",
            metrics.anchor_alerts.clone(),
        );
        metrics
    }
}

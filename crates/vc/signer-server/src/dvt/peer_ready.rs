//! `rvc_dvt_peer_ready{peer}` — 0 after lazy connect, 1 after the first successful RPC.
//!
//! `peer` is the configured address. Each [`crate::metrics::SignerMetrics`]
//! registers the family on its own registry (`:9101`), not the registry of
//! the validator client.

use common_metrics::{IntGaugeVec, MetricsError, Opts, Registry};

/// Registers the family on `registry` and returns its handle.
pub(crate) fn register(registry: &Registry) -> Result<IntGaugeVec, MetricsError> {
    let peer_ready = IntGaugeVec::new(
        Opts::new(
            "rvc_dvt_peer_ready",
            "DVT peer readiness (1 after the first successful RPC to the configured address, else 0)",
        ),
        &["peer"],
    )?;
    registry.register(peer_ready.clone())?;
    Ok(peer_ready)
}

pub(crate) fn record_configured(peer_ready: &IntGaugeVec, peer: &str) {
    peer_ready.with_label_values(&[peer]).set(0);
}

pub(crate) fn record_ready(peer_ready: &IntGaugeVec, peer: &str) {
    peer_ready.with_label_values(&[peer]).set(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_exposes_the_pinned_name_help_and_label() {
        let registry = Registry::new();
        let peer_ready = register(&registry).expect("register");
        record_configured(&peer_ready, "peer1:5000");
        record_ready(&peer_ready, "peer2:5000");

        assert_eq!(
            registry.encode().expect("encode"),
            "# HELP rvc_dvt_peer_ready DVT peer readiness (1 after the first successful RPC \
             to the configured address, else 0).\n\
             # TYPE rvc_dvt_peer_ready gauge\n\
             rvc_dvt_peer_ready{peer=\"peer1:5000\"} 0\n\
             rvc_dvt_peer_ready{peer=\"peer2:5000\"} 1\n\
             # EOF\n"
        );
    }
}

//! Metrics and health server of the validator client, and shared label vocabularies.
//!
//! Each owner crate declares its families in a struct of handles and registers
//! them on the [`Registry`] of the caller. The process owns that registry and
//! gives it to [`serve_metrics_on`].

pub mod definitions;
pub mod server;

pub use server::{serve_metrics_on, HealthSource, HealthStatus};

pub use common_metrics::{
    strip_counter_total_suffix, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec,
    IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Metric, MetricType, Opts, Registry,
    OPENMETRICS_CONTENT_TYPE,
};

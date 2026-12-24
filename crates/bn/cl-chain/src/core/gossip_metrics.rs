//! The metrics of the gossip queues of the core, and of the time of a block import.
//!
//! `chain_block_import_seconds` is a histogram with exponential buckets of factor 2, so a
//! 10% change of import p99 can stay inside one bucket. Each import also keeps its raw
//! duration in nanoseconds as `chain_block_import_duration_nanoseconds{n}`. A later scrape
//! of `/metrics` can sort those samples and take nearest-rank p99. The log keeps the newest
//! 65,536 durations. `chain_block_import_samples_dropped_total` counts the durations that
//! left the log.

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How many raw import durations the log keeps. One import per 12 s fills this in about
/// nine days. Older samples leave first.
const MAX_IMPORT_SAMPLES: usize = 65_536;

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
    /// Raw import durations, newest last. The mutex holds only this log.
    samples: Arc<Mutex<ImportSampleLog>>,
}

/// Raw durations of block import, and how many left the log.
#[derive(Debug, Default)]
struct ImportSampleLog {
    /// Observation index of the next sample.
    next: u64,
    /// Kept samples as `(n, nanoseconds)`, oldest first.
    values: VecDeque<(u64, u64)>,
    /// Samples that left the log because it was full.
    dropped: u64,
}

impl Default for GossipMetrics {
    fn default() -> Self {
        Self {
            depth: Gauge::default(),
            drops: Family::default(),
            // 1 ms to 8 s.
            import: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
            samples: Arc::new(Mutex::new(ImportSampleLog::default())),
        }
    }
}

impl GossipMetrics {
    /// Registers `chain_gossip_queue_depth`, `chain_gossip_deadline_drops_total{topic}`,
    /// `chain_block_import_seconds` and the raw import durations in `registry`.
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
        registry.register_collector(Box::new(ImportDurations {
            samples: Arc::clone(&self.samples),
        }));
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
        self.record(elapsed);
    }

    /// Keep the raw duration of one import.
    fn record(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let mut log = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        if log.values.len() == MAX_IMPORT_SAMPLES {
            log.values.pop_front();
            log.dropped = log.dropped.saturating_add(1);
        }
        let n = log.next;
        log.next = log.next.saturating_add(1);
        log.values.push_back((n, nanos));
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

/// Raw import durations, read at each scrape.
#[derive(Debug)]
struct ImportDurations {
    samples: Arc<Mutex<ImportSampleLog>>,
}

impl Collector for ImportDurations {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        let (values, dropped) = {
            let log = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            (log.values.iter().copied().collect::<Vec<_>>(), log.dropped)
        };
        ConstGauge::new(values.len() as u64).encode(encoder.encode_descriptor(
            "chain_block_import_samples",
            "Raw block-import durations kept for a p99 measurement",
            None,
            MetricType::Gauge,
        )?)?;
        ConstCounter::new(dropped).encode(encoder.encode_descriptor(
            "chain_block_import_samples_dropped",
            "Raw block-import durations that left the log because it was full",
            None,
            MetricType::Counter,
        )?)?;
        let mut metric = encoder.encode_descriptor(
            "chain_block_import_duration_nanoseconds",
            "Duration of one block import, in nanoseconds, from the queue of the chain core to its answer",
            None,
            MetricType::Gauge,
        )?;
        for (n, nanos) in values {
            let label = n.to_string();
            ConstGauge::new(nanos).encode(metric.encode_family(&[("n", label.as_str())])?)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus_client::encoding::text::encode;
    use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};

    /// Raw durations of each import, in observation order, from a `/metrics` body.
    fn raw_import_durations_ns(text: &str) -> Vec<u64> {
        let mut samples: Vec<(u64, u64)> = text
            .lines()
            .filter(|line| line.starts_with("chain_block_import_duration_nanoseconds{"))
            .map(|line| {
                let n = line
                    .split("n=\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .and_then(|n| n.parse().ok())
                    .expect("each sample has an n label");
                let nanos = line
                    .rsplit_once(' ')
                    .and_then(|(_, value)| value.parse().ok())
                    .expect("each sample has a nanosecond value");
                (n, nanos)
            })
            .collect();
        samples.sort_unstable_by_key(|(n, _)| *n);
        samples.into_iter().map(|(_, nanos)| nanos).collect()
    }

    /// Nearest-rank p99 of `samples`. Empty input has no p99.
    fn p99_ns(samples: &[u64]) -> u64 {
        assert!(!samples.is_empty(), "p99 needs at least one sample");
        let mut ordered = samples.to_vec();
        ordered.sort_unstable();
        let rank = ((ordered.len() as f64) * 0.99).ceil() as usize;
        ordered[rank.saturating_sub(1).min(ordered.len() - 1)]
    }

    /// The `le` of the histogram bucket that holds the nearest-rank p99, from a `/metrics` body.
    fn histogram_p99_le(text: &str) -> f64 {
        let mut buckets: Vec<(f64, f64)> = Vec::new();
        let mut count = 0.0;
        for line in text.lines() {
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("chain_block_import_seconds_bucket") {
                let le = rest
                    .split("le=\"")
                    .nth(1)
                    .and_then(|value| value.split('"').next())
                    .expect("a bucket has le");
                if le == "+Inf" {
                    continue;
                }
                let seen = rest
                    .rsplit_once(' ')
                    .and_then(|(_, value)| value.parse().ok())
                    .expect("a bucket has a count");
                buckets.push((le.parse().expect("le is a number"), seen));
            } else if let Some(rest) = line.strip_prefix("chain_block_import_seconds_count ") {
                count = rest.parse().expect("count is a number");
            }
        }
        assert!(
            count > 0.0 && !buckets.is_empty(),
            "histogram is empty:\n{text}"
        );
        buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        let want = count * 0.99;
        for (bound, seen) in buckets {
            if seen >= want {
                return bound;
            }
        }
        panic!("no bucket holds p99:\n{text}");
    }

    fn encode_metrics(metrics: &GossipMetrics) -> String {
        let mut registry = Registry::default();
        metrics.register_in(&mut registry);
        let mut text = String::new();
        encode(&mut text, &registry).expect("metrics encode");
        text
    }

    fn metric_u64(text: &str, name: &str) -> u64 {
        text.lines()
            .find_map(|line| {
                let rest = line.strip_prefix(name)?;
                let value = rest.strip_prefix(' ').or_else(|| {
                    rest.strip_prefix('{')
                        .and_then(|labeled| labeled.rsplit_once(' ').map(|(_, value)| value))
                })?;
                value.parse().ok()
            })
            .unwrap_or_else(|| panic!("{name} is missing:\n{text}"))
    }

    /// Each import keeps its raw duration, so a later scrape can compute p99.
    #[test]
    fn import_keeps_raw_duration_nanoseconds() {
        let metrics = GossipMetrics::default();
        metrics.imported(Duration::from_millis(50));
        metrics.imported(Duration::from_millis(55));
        let text = encode_metrics(&metrics);
        assert_eq!(
            raw_import_durations_ns(&text),
            vec![50_000_000, 55_000_000],
            "metrics must keep each raw import duration:\n{text}"
        );
        assert_eq!(metric_u64(&text, "chain_block_import_samples"), 2);
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples_dropped_total"),
            0
        );
    }

    /// A 10% p99 rise is visible in the raw samples. The current histogram buckets hide it.
    #[test]
    fn raw_samples_resolve_a_ten_percent_p99_rise() {
        let baseline = GossipMetrics::default();
        let risen = GossipMetrics::default();
        for _ in 0..100 {
            baseline.imported(Duration::from_millis(50));
            risen.imported(Duration::from_millis(55));
        }
        let baseline_text = encode_metrics(&baseline);
        let risen_text = encode_metrics(&risen);

        let baseline_p99 = p99_ns(&raw_import_durations_ns(&baseline_text));
        let risen_p99 = p99_ns(&raw_import_durations_ns(&risen_text));
        assert_eq!(baseline_p99, 50_000_000);
        assert_eq!(risen_p99, 55_000_000);
        assert!(
            risen_p99 * 100 >= baseline_p99 * 110,
            "raw p99 must show the 10% rise: baseline {baseline_p99} ns, risen {risen_p99} ns"
        );

        assert_eq!(
            histogram_p99_le(&baseline_text),
            histogram_p99_le(&risen_text),
            "exponential buckets of factor 2 put 50 ms and 55 ms in the same bucket"
        );
        assert_eq!(histogram_p99_le(&baseline_text), 0.064);
    }

    /// The histogram of the current buckets cannot tell 50 ms from 55 ms.
    #[test]
    fn exponential_buckets_hide_a_ten_percent_change() {
        let histogram = Histogram::new(exponential_buckets(0.001, 2.0, 14));
        histogram.observe(0.050);
        let mut registry = Registry::default();
        registry.register("chain_block_import_seconds", "import", histogram.clone());
        let mut fifty = String::new();
        encode(&mut fifty, &registry).unwrap();

        let histogram = Histogram::new(exponential_buckets(0.001, 2.0, 14));
        histogram.observe(0.055);
        let mut registry = Registry::default();
        registry.register("chain_block_import_seconds", "import", histogram);
        let mut fifty_five = String::new();
        encode(&mut fifty_five, &registry).unwrap();

        let buckets = |text: &str| {
            text.lines()
                .filter(|line| line.starts_with("chain_block_import_seconds_bucket"))
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            buckets(&fifty),
            buckets(&fifty_five),
            "50 ms and 55 ms must land in the same buckets:\n{fifty}\n{fifty_five}"
        );
    }

    /// A clone records in the same log, so the sender and the core share the samples.
    #[test]
    fn clone_shares_raw_import_durations() {
        let metrics = GossipMetrics::default();
        let clone = metrics.clone();
        metrics.imported(Duration::from_millis(50));
        clone.imported(Duration::from_millis(55));
        let text = encode_metrics(&metrics);
        assert_eq!(
            raw_import_durations_ns(&text),
            vec![50_000_000, 55_000_000],
            "a clone must keep the same raw durations:\n{text}"
        );
    }

    /// When the log is full, the oldest duration leaves and the drop counter rises.
    #[test]
    fn full_sample_log_drops_the_oldest_duration() {
        let metrics = GossipMetrics::default();
        for i in 0..=MAX_IMPORT_SAMPLES {
            metrics.imported(Duration::from_nanos(i as u64));
        }
        let text = encode_metrics(&metrics);
        let samples = raw_import_durations_ns(&text);
        assert_eq!(samples.len(), MAX_IMPORT_SAMPLES);
        assert_eq!(samples[0], 1, "the first kept sample is the second import");
        assert_eq!(
            samples[MAX_IMPORT_SAMPLES - 1],
            MAX_IMPORT_SAMPLES as u64,
            "the last kept sample is the newest import"
        );
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples"),
            MAX_IMPORT_SAMPLES as u64
        );
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples_dropped_total"),
            1
        );
        assert!(
            text.contains("chain_block_import_duration_nanoseconds{n=\"1\"} 1"),
            "the observation index of a kept sample stays with it:\n{text}"
        );
    }
}

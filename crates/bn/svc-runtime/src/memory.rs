//! The memory of the service's cgroup on `/metrics`, with the alert levels of cl-chain.
//!
//! [`crate::run_server`] starts one watcher for each service. Every [`INTERVAL`] it reads
//! `memory.current` and `memory.events` of the cgroup v2 directory that `/proc/self/cgroup`
//! names, and sets these metrics:
//!
//! | Metric | Value |
//! |---|---|
//! | `ethswarm_memory_watch_up` | 1 if the last read of the two files was good. 0 if not, and 0 if the watcher is off |
//! | `ethswarm_memory_current_bytes` | `memory.current`. The kernel counts the page cache in it |
//! | `ethswarm_memory_events_total{event="…"}` | `high`, `max`, `oom` and `oom_kill` of `memory.events`, since the cgroup was made |
//! | `ethswarm_memory_alert{level="…"}` | `warn` and `page`: 1 while `memory.current` is at or above the level ([`Levels::of`]) |
//!
//! Only `ethswarm_memory_watch_up` is there when the watcher is off, and
//! `ethswarm_memory_alert` is there only for a service that has levels.
//!
//! The watcher does not stop or slow the service. It has its own task, and it reads the files on
//! the blocking pool. Without cgroup v2 it is off and logs one line. A file that is missing or
//! has a bad value gives one log line, the metrics keep their last values, and the watcher tries
//! again at the next interval.
//!
//! In a cgroup with more than one process (`cl-node launch`, the container image), the values
//! are the sum of all its processes. The levels are for cl-chain alone, so they are off there.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::{Registry, Unit};
use tokio::time::MissedTickBehavior;

/// The time between two reads of the cgroup files.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// Where systemd and the container runtimes mount cgroup v2.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

const CURRENT: &str = "memory.current";
const EVENTS: &str = "memory.events";

/// The exported keys of `memory.events`.
const EVENT_KEYS: [&str; 4] = ["high", "max", "oom", "oom_kill"];

const GIB: u64 = 1 << 30;

/// The alert levels of a service, in bytes of `memory.current`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Levels {
    pub warn: u64,
    pub page: u64,
}

impl Levels {
    /// The levels of `service`. Only cl-chain has them: 1.5 GiB and 1.8 GiB, below its
    /// `MemoryHigh=2G`.
    #[must_use]
    pub fn of(service: &str) -> Option<Self> {
        (service == "cl-chain").then_some(Self {
            warn: 3 * GIB / 2,
            page: 9 * GIB / 5,
        })
    }

    fn alert(self, bytes: u64) -> Alert {
        if bytes >= self.page {
            Alert::Page
        } else if bytes >= self.warn {
            Alert::Warn
        } else {
            Alert::None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Alert {
    None,
    Warn,
    Page,
}

/// The cgroup v2 directory of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cgroup {
    dir: PathBuf,
    /// Whether the cgroup has other processes too.
    shared: bool,
}

/// Why there is no cgroup to watch.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NoCgroup {
    #[error("cannot read /proc/self/cgroup: {0}")]
    Proc(#[source] io::Error),
    #[error("/proc/self/cgroup names no cgroup v2")]
    NotV2,
    #[error("cannot read {}: {source}", path.display())]
    Controller {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl Cgroup {
    /// The cgroup of this process.
    pub(crate) fn own() -> Result<Self, NoCgroup> {
        let text = std::fs::read_to_string("/proc/self/cgroup").map_err(NoCgroup::Proc)?;
        Self::find(&text, Path::new(CGROUP_ROOT))
    }

    /// The cgroup that `text` (a `/proc/<pid>/cgroup`) names, below the mount `root`.
    pub(crate) fn find(text: &str, root: &Path) -> Result<Self, NoCgroup> {
        let path = text
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .ok_or(NoCgroup::NotV2)?;
        let dir = root.join(path);
        let current = dir.join(CURRENT);
        if let Err(source) = std::fs::read_to_string(&current) {
            return Err(NoCgroup::Controller {
                path: current,
                source,
            });
        }
        // If the file cannot be read, the levels stay on: a false alert is better than none.
        let shared = std::fs::read_to_string(dir.join("cgroup.procs"))
            .is_ok_and(|pids| pids.lines().count() > 1);
        Ok(Self { dir, shared })
    }
}

/// Why a memory file gave no value.
#[derive(Debug, thiserror::Error)]
enum ReadError {
    #[error("{file}: {source}")]
    Io {
        file: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{file}: not the format of cgroup v2")]
    Value { file: &'static str },
}

type Label = [(&'static str, &'static str); 1];

/// Reads one cgroup into the metrics.
pub(crate) struct Watcher {
    cgroup: Cgroup,
    levels: Option<Levels>,
    up: Gauge,
    current: Gauge<u64, AtomicU64>,
    events: [Counter; EVENT_KEYS.len()],
    /// `warn`, then `page`.
    alerts: [Gauge; 2],
    alert: Alert,
    failing: bool,
}

impl Watcher {
    /// Registers the metrics of `service` in `registry`. `None`, with one log line, if there is
    /// no cgroup to watch.
    pub(crate) fn register(
        registry: &mut Registry,
        service: &str,
        cgroup: Result<Cgroup, NoCgroup>,
    ) -> Option<Self> {
        let up = Gauge::default();
        registry.register(
            "memory_watch_up",
            "1 if the last read of the memory files of the cgroup was good",
            up.clone(),
        );
        let cgroup = match cgroup {
            Ok(cgroup) => cgroup,
            Err(reason) => {
                tracing::info!(%reason, "the cgroup memory watcher is off");
                return None;
            }
        };
        let current = Gauge::default();
        registry.register_with_unit(
            "memory_current",
            "memory.current of the cgroup, page cache included",
            Unit::Bytes,
            current.clone(),
        );
        let events = Family::<Label, Counter>::default();
        registry.register(
            "memory_events",
            "memory.events of the cgroup",
            events.clone(),
        );
        let mut levels = Levels::of(service);
        if cgroup.shared && levels.take().is_some() {
            tracing::info!(
                cgroup = %cgroup.dir.display(),
                "the memory alert levels are off: other processes are in the cgroup"
            );
        }
        let alerts = Family::<Label, Gauge>::default();
        if levels.is_some() {
            registry.register(
                "memory_alert",
                "1 while memory.current is at or above the level",
                alerts.clone(),
            );
        }
        Some(Self {
            cgroup,
            levels,
            up,
            current,
            events: EVENT_KEYS.map(|key| events.get_or_create_owned(&[("event", key)])),
            alerts: ["warn", "page"].map(|level| alerts.get_or_create_owned(&[("level", level)])),
            alert: Alert::None,
            failing: false,
        })
    }

    /// Reads the cgroup now, and then every [`INTERVAL`]. Never ends.
    pub(crate) async fn watch(mut self) {
        let mut ticks = tokio::time::interval(INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            self.sample().await;
        }
    }

    async fn sample(&mut self) {
        let current = self.read(CURRENT, parse_bytes).await;
        let events = self.read(EVENTS, parse_events).await;
        if let Ok(bytes) = current {
            self.current.set(bytes);
            self.check(bytes);
        }
        if let Ok(counts) = events {
            for (counter, count) in self.events.iter().zip(counts) {
                // The kernel keeps the count, so this is a copy and not an increment.
                counter.inner().store(count, Ordering::Relaxed);
            }
        }
        let error = current.err().or(events.err());
        self.up.set(error.is_none().into());
        if let Some(error) = error.as_ref().filter(|_| !self.failing) {
            tracing::warn!(
                %error,
                cgroup = %self.cgroup.dir.display(),
                "cannot read the memory of the cgroup; the metrics keep their last values"
            );
        }
        self.failing = error.is_some();
    }

    async fn read<T>(
        &self,
        file: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, ReadError> {
        let text = tokio::fs::read_to_string(self.cgroup.dir.join(file))
            .await
            .map_err(|source| ReadError::Io { file, source })?;
        parse(&text).ok_or(ReadError::Value { file })
    }

    /// Sets the alerts for `bytes`, and logs a change.
    fn check(&mut self, bytes: u64) {
        let Some(levels) = self.levels else { return };
        let alert = levels.alert(bytes);
        for (gauge, level) in self.alerts.iter().zip([Alert::Warn, Alert::Page]) {
            gauge.set((alert >= level).into());
        }
        if alert == std::mem::replace(&mut self.alert, alert) {
            return;
        }
        let Levels { warn, page } = levels;
        match alert {
            Alert::Page => tracing::error!(bytes, page, "memory is at or above the page level"),
            Alert::Warn => {
                tracing::warn!(
                    bytes,
                    warn,
                    page,
                    "memory is between the warn and page levels"
                );
            }
            Alert::None => tracing::info!(bytes, warn, "memory is below the warn level again"),
        }
    }
}

/// The value of `memory.current`.
fn parse_bytes(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// The values of [`EVENT_KEYS`] in `memory.events`, which has one `key value` on each line.
fn parse_events(text: &str) -> Option<[u64; EVENT_KEYS.len()]> {
    let mut counts = [0; EVENT_KEYS.len()];
    for (count, key) in counts.iter_mut().zip(EVENT_KEYS) {
        *count = text
            .lines()
            .filter_map(|line| line.split_once(' '))
            .find(|(name, _)| *name == key)
            .and_then(|(_, value)| value.trim().parse().ok())?;
    }
    Some(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::json_subscriber;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::filter::LevelFilter;

    const WARN: u64 = 1_610_612_736;
    const PAGE: u64 = 1_932_735_283;

    /// The log lines of this thread.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, line: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(line)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            let log = Self::default();
            let writer = log.clone();
            let subscriber = json_subscriber(LevelFilter::INFO, move || writer.clone());
            (log, tracing::subscriber::set_default(subscriber))
        }

        /// The lines since the last call.
        fn take(&self) -> Vec<String> {
            let bytes = std::mem::take(&mut *self.0.lock().unwrap());
            let text = String::from_utf8(bytes).unwrap();
            text.lines().map(str::to_owned).collect()
        }
    }

    /// A fake cgroup v2 mount, with the files of one service.
    struct Fake(tempfile::TempDir);

    impl Fake {
        const SELF: &'static str = "0::/system.slice/ethswarm-chain.service\n";

        fn new() -> Self {
            let fake = Self(tempfile::tempdir().unwrap());
            std::fs::create_dir_all(fake.dir()).unwrap();
            fake.write(CURRENT, "1048576\n");
            fake.write(EVENTS, &events(0, 0, 0, 0));
            fake.write("cgroup.procs", "4242\n");
            fake
        }

        fn dir(&self) -> PathBuf {
            self.0.path().join("system.slice/ethswarm-chain.service")
        }

        fn write(&self, file: &str, text: &str) {
            std::fs::write(self.dir().join(file), text).unwrap();
        }

        fn remove(&self, file: &str) {
            std::fs::remove_file(self.dir().join(file)).unwrap();
        }

        fn current(&self, bytes: u64) {
            self.write(CURRENT, &format!("{bytes}\n"));
        }

        fn find(&self) -> Result<Cgroup, NoCgroup> {
            Cgroup::find(Self::SELF, self.0.path())
        }

        fn watch(&self, service: &str) -> (Registry, Watcher) {
            let mut registry = Registry::with_prefix("ethswarm");
            let watcher = Watcher::register(&mut registry, service, self.find());
            (registry, watcher.expect("a cgroup to watch"))
        }
    }

    /// `memory.events` as the kernel writes it.
    fn events(high: u64, max: u64, oom: u64, oom_kill: u64) -> String {
        format!("low 9\nhigh {high}\nmax {max}\noom {oom}\noom_kill {oom_kill}\noom_group_kill 8\n")
    }

    fn scrape(registry: &Registry) -> String {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, registry).unwrap();
        text
    }

    #[track_caller]
    fn assert_shows(registry: &Registry, lines: &[&str]) {
        let text = scrape(registry);
        for line in lines {
            assert!(text.lines().any(|l| l == *line), "no {line:?} in:\n{text}");
        }
    }

    #[tokio::test]
    async fn alerts() {
        let (log, _guard) = Log::capture();
        let fake = Fake::new();
        let (registry, mut watcher) = fake.watch("cl-chain");
        for (bytes, warn, page, line) in [
            (WARN - 1, 0, 0, None),
            (WARN, 1, 0, Some("WARN")),
            (PAGE - 1, 1, 0, None),
            (PAGE, 1, 1, Some("ERROR")),
            (PAGE + 1, 1, 1, None),
            (WARN, 1, 0, Some("WARN")),
            (WARN - 1, 0, 0, Some("INFO")),
        ] {
            fake.current(bytes);
            watcher.sample().await;
            assert_shows(
                &registry,
                &[
                    &format!("ethswarm_memory_current_bytes {bytes}"),
                    &format!("ethswarm_memory_alert{{level=\"warn\"}} {warn}"),
                    &format!("ethswarm_memory_alert{{level=\"page\"}} {page}"),
                ],
            );
            let lines = log.take();
            assert_eq!(
                lines.len(),
                usize::from(line.is_some()),
                "{bytes}: {lines:?}"
            );
            if let Some(level) = line {
                assert!(
                    lines[0].contains(&format!("\"level\":\"{level}\"")),
                    "{bytes}: {lines:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn every_service_exports_the_events_and_only_cl_chain_has_levels() {
        for service in ["cl-p2p", "cl-store", "cl-api", "cl-engine", "cl-discv5"] {
            let fake = Fake::new();
            let (registry, mut watcher) = fake.watch(service);
            fake.current(PAGE);
            fake.write(EVENTS, &events(1, 2, 3, 4));
            watcher.sample().await;
            assert_shows(
                &registry,
                &[
                    "ethswarm_memory_watch_up 1",
                    "ethswarm_memory_current_bytes 1932735283",
                    "ethswarm_memory_events_total{event=\"high\"} 1",
                    "ethswarm_memory_events_total{event=\"max\"} 2",
                    "ethswarm_memory_events_total{event=\"oom\"} 3",
                    "ethswarm_memory_events_total{event=\"oom_kill\"} 4",
                ],
            );
            assert!(!scrape(&registry).contains("memory_alert"), "{service}");
        }
    }

    #[tokio::test]
    async fn a_failed_read_logs_one_line_and_keeps_the_values() {
        for (file, bad) in [
            (CURRENT, None),
            (CURRENT, Some("")),
            (CURRENT, Some("max\n")),
            (CURRENT, Some("-1\n")),
            (CURRENT, Some("18446744073709551616\n")),
            (EVENTS, None),
            (EVENTS, Some("")),
            (EVENTS, Some("high 1\nmax 1\noom 1\n")),
            (EVENTS, Some("high x\nmax 1\noom 1\noom_kill 1\n")),
        ] {
            let (log, _guard) = Log::capture();
            let fake = Fake::new();
            fake.write(EVENTS, &events(1, 2, 3, 4));
            let (registry, mut watcher) = fake.watch("cl-chain");
            watcher.sample().await;
            assert_eq!(log.take(), [""; 0], "{file} {bad:?}");
            match bad {
                Some(text) => fake.write(file, text),
                None => fake.remove(file),
            }
            for _ in 0..3 {
                watcher.sample().await;
            }
            let lines = log.take();
            assert_eq!(lines.len(), 1, "{file} {bad:?}: {lines:?}");
            assert!(lines[0].contains(file), "{lines:?}");
            assert_shows(
                &registry,
                &[
                    "ethswarm_memory_watch_up 0",
                    "ethswarm_memory_current_bytes 1048576",
                    "ethswarm_memory_events_total{event=\"oom_kill\"} 4",
                ],
            );
            // Good again, and then the next failure has a line of its own.
            fake.current(7);
            fake.write(EVENTS, &events(1, 2, 3, 5));
            watcher.sample().await;
            assert_shows(
                &registry,
                &[
                    "ethswarm_memory_watch_up 1",
                    "ethswarm_memory_current_bytes 7",
                    "ethswarm_memory_events_total{event=\"oom_kill\"} 5",
                ],
            );
            assert_eq!(log.take(), [""; 0], "{file} {bad:?}");
            fake.remove(file);
            watcher.sample().await;
            assert_eq!(log.take().len(), 1, "{file} {bad:?}");
        }
    }

    #[tokio::test]
    async fn one_bad_file_does_not_hide_the_other() {
        let fake = Fake::new();
        let (registry, mut watcher) = fake.watch("cl-chain");
        fake.remove(EVENTS);
        fake.current(PAGE);
        watcher.sample().await;
        assert_shows(&registry, &["ethswarm_memory_alert{level=\"page\"} 1"]);
        fake.remove(CURRENT);
        fake.write(EVENTS, &events(0, 0, 0, 6));
        watcher.sample().await;
        let oom_kill = "ethswarm_memory_events_total{event=\"oom_kill\"} 6";
        assert_shows(&registry, &[oom_kill]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_files_are_read_at_once_and_every_five_seconds() {
        let fake = Fake::new();
        let (registry, watcher) = fake.watch("cl-chain");
        let _task = tokio::spawn(watcher.watch());
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_shows(&registry, &["ethswarm_memory_current_bytes 1048576"]);
        fake.current(2);
        tokio::time::sleep(Duration::from_millis(4_998)).await;
        assert_shows(&registry, &["ethswarm_memory_current_bytes 1048576"]);
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_shows(&registry, &["ethswarm_memory_current_bytes 2"]);
        fake.current(3);
        tokio::time::sleep(INTERVAL).await;
        assert_shows(&registry, &["ethswarm_memory_current_bytes 3"]);
    }

    #[test]
    fn the_cgroup_is_the_v2_line_below_the_mount() {
        let fake = Fake::new();
        let want = Cgroup {
            dir: fake.dir(),
            shared: false,
        };
        assert_eq!(fake.find().unwrap(), want);
        // A container with a cgroup namespace sees its own cgroup as the mount.
        let own = Cgroup::find("0::/\n", &fake.dir()).unwrap();
        assert_eq!(own.dir.join(CURRENT), fake.dir().join(CURRENT));
    }

    #[test]
    fn no_cgroup_v2_turns_the_watcher_off_with_one_line() {
        let empty = tempfile::tempdir().unwrap();
        let v1 = "12:memory:/system.slice/x\n1:name=systemd:/system.slice/x\n";
        // v1 only, an empty file, the root cgroup of a host (it has no memory.current), and a
        // hybrid host (the memory controller is on v1).
        let hybrid = format!("{v1}0::/system.slice/x\n");
        for text in [v1, "", "0::/\n", &hybrid] {
            let (log, _guard) = Log::capture();
            let mut registry = Registry::with_prefix("ethswarm");
            let found = Cgroup::find(text, empty.path());
            assert!(found.is_err(), "{text:?}");
            assert!(Watcher::register(&mut registry, "cl-chain", found).is_none());
            assert_eq!(log.take().len(), 1, "{text:?}");
            let shown = scrape(&registry);
            assert!(shown.contains("ethswarm_memory_watch_up 0\n"), "{shown}");
            assert!(!shown.contains("ethswarm_memory_current"), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_shared_cgroup_has_no_levels() {
        let fake = Fake::new();
        fake.write("cgroup.procs", "4242\n4243\n");
        fake.current(PAGE);
        let (registry, mut watcher) = fake.watch("cl-chain");
        watcher.sample().await;
        assert_shows(&registry, &["ethswarm_memory_current_bytes 1932735283"]);
        assert!(!scrape(&registry).contains("memory_alert"));
        // Not known: a false alert is better than none.
        fake.remove("cgroup.procs");
        assert!(!fake.find().unwrap().shared);
    }
}

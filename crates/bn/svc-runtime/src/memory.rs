//! The memory of the service's cgroup on `/metrics`, with the alert levels of cl-chain.
//!
//! [`crate::run_server`] starts one watcher for each service, and [`serve`] starts one for a
//! service with its own bootstrap (cl-verify). Every [`INTERVAL`] it reads `memory.current`,
//! `memory.events` and `memory.stat` of the cgroup v2 directory that `/proc/self/cgroup` names,
//! and sets these metrics:
//!
//! | Metric | Value |
//! |---|---|
//! | `ethswarm_memory_watch_up` | 1 if the last read of the three files was good. 0 if not, and 0 if the watcher is off |
//! | `ethswarm_memory_last_read_timestamp_seconds` | the Unix time of the last good read of the three files, 0 before the first |
//! | `ethswarm_memory_current_bytes` | `memory.current`. The kernel counts the page cache in it |
//! | `ethswarm_memory_anon_bytes` | `anon` of `memory.stat`: the heap and the stacks |
//! | `ethswarm_memory_file_bytes` | `file` of `memory.stat`: the page cache, with the MDBX map |
//! | `ethswarm_memory_events_total{event="…"}` | `high`, `max`, `oom` and `oom_kill` of `memory.events`, since the cgroup was made |
//! | `ethswarm_memory_alert{level="…"}` | `warn` and `page`: 1 while `memory.current` is at or above the level ([`Levels::of`]) |
//! | `ethswarm_memory_alert_off` | 1 if the levels of this service are off, else 0 |
//!
//! Only `ethswarm_memory_watch_up` and `ethswarm_memory_alert_off` are there when the watcher is
//! off. `ethswarm_memory_alert_off` is there only for a service that has levels, and
//! `ethswarm_memory_alert` only while they are on.
//!
//! The watcher does not stop or slow the service. It has its own task, and it reads the files on
//! the blocking pool. Without cgroup v2 it is off and logs one line. A file that is missing, has
//! a bad value or does not answer within [`READ_TIMEOUT`] gives one log line, its metrics keep
//! their last values, and the watcher tries again at the next interval. A read that did not
//! answer keeps its thread, so the next one of that file starts only after it ends.
//!
//! In a cgroup with more than one process (`cl-node launch`, the container image), the values
//! are the sum of all its processes. The levels are for cl-chain alone, so they are off there.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::{Registry, Unit};
use tokio::net::TcpListener;
use tokio::task::{spawn_blocking, JoinHandle, JoinSet};
use tokio::time::{timeout, MissedTickBehavior};

use crate::telemetry::{self, MetricsLimits};

/// The time between two reads of the cgroup files.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// How long one read of a cgroup file may take. All files are read at the same time.
pub const READ_TIMEOUT: Duration = Duration::from_secs(2);
const _: () = assert!(READ_TIMEOUT.as_millis() < INTERVAL.as_millis());

/// Where systemd and the container runtimes mount cgroup v2.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

const CURRENT: &str = "memory.current";
const EVENTS: &str = "memory.events";
const STAT: &str = "memory.stat";

/// The exported keys of `memory.events`.
const EVENT_KEYS: [&str; 4] = ["high", "max", "oom", "oom_kill"];

/// The exported keys of `memory.stat`.
const STAT_KEYS: [&str; 2] = ["anon", "file"];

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
    #[error("the cgroup files gave no answer within {0:?}")]
    Stalled(Duration),
}

impl Cgroup {
    /// The cgroup of this process.
    pub(crate) async fn own() -> Result<Self, NoCgroup> {
        Self::locate("/proc/self/cgroup".into(), CGROUP_ROOT.into(), READ_TIMEOUT).await
    }

    /// [`Self::find`] with the text of the file `proc`, within `limit`.
    async fn locate(proc: PathBuf, root: PathBuf, limit: Duration) -> Result<Self, NoCgroup> {
        let find = spawn_blocking(move || {
            let text = std::fs::read_to_string(proc).map_err(NoCgroup::Proc)?;
            Self::find(&text, &root)
        });
        match timeout(limit, find).await {
            Ok(found) => found.unwrap_or_else(|e| Err(NoCgroup::Proc(e.into()))),
            Err(_) => Err(NoCgroup::Stalled(limit)),
        }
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
    #[error("{file}: no answer within {limit:?}")]
    Stalled { file: &'static str, limit: Duration },
}

/// One file of the cgroup.
struct File {
    name: &'static str,
    path: PathBuf,
    /// The read that did not answer in time. While it is there, no other read starts: each one
    /// would hold one more thread of the blocking pool, which the service needs.
    pending: Option<JoinHandle<io::Result<String>>>,
}

impl File {
    fn new(dir: &Path, name: &'static str) -> Self {
        Self {
            name,
            path: dir.join(name),
            pending: None,
        }
    }

    /// The value that `parse` finds in the file, if the read ends within `limit`.
    async fn read<T>(
        &mut self,
        limit: Duration,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, ReadError> {
        let file = self.name;
        let read = self.pending.get_or_insert_with(|| {
            let path = self.path.clone();
            spawn_blocking(move || std::fs::read_to_string(path))
        });
        let ended = timeout(limit, read)
            .await
            .map_err(|_| ReadError::Stalled { file, limit })?;
        self.pending = None;
        let text = ended
            .unwrap_or_else(|e| Err(e.into()))
            .map_err(|source| ReadError::Io { file, source })?;
        parse(&text).ok_or(ReadError::Value { file })
    }
}

type Label = [(&'static str, &'static str); 1];
type Bytes = Gauge<u64, AtomicU64>;

/// Reads one cgroup into the metrics.
pub(crate) struct Watcher {
    dir: PathBuf,
    current_file: File,
    events_file: File,
    stat_file: File,
    /// [`READ_TIMEOUT`], except in tests.
    read_timeout: Duration,
    levels: Option<Levels>,
    up: Gauge,
    last_read: Gauge<u64, AtomicU64>,
    current: Bytes,
    events: [Counter; EVENT_KEYS.len()],
    /// In the order of [`STAT_KEYS`].
    stat: [Bytes; STAT_KEYS.len()],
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
        let mut levels = Levels::of(service);
        let alert_off = Gauge::<i64>::default();
        if levels.is_some() {
            registry.register(
                "memory_alert_off",
                "1 if the memory alert levels of this service are off",
                alert_off.clone(),
            );
            alert_off.set(1);
        }
        let cgroup = match cgroup {
            Ok(cgroup) => cgroup,
            Err(reason) => {
                tracing::info!(%reason, "the cgroup memory watcher is off");
                return None;
            }
        };
        let last_read = Gauge::default();
        registry.register_with_unit(
            "memory_last_read_timestamp",
            "Unix time of the last good read of the memory files of the cgroup",
            Unit::Seconds,
            last_read.clone(),
        );
        let mut bytes = |name: &str, help: &str| {
            let gauge = Bytes::default();
            registry.register_with_unit(name, help, Unit::Bytes, gauge.clone());
            gauge
        };
        let current = bytes(
            "memory_current",
            "memory.current of the cgroup, page cache included",
        );
        let stat = [
            bytes("memory_anon", "anon of memory.stat of the cgroup"),
            bytes(
                "memory_file",
                "file of memory.stat of the cgroup: its page cache",
            ),
        ];
        let events = Family::<Label, Counter>::default();
        registry.register(
            "memory_events",
            "memory.events of the cgroup",
            events.clone(),
        );
        if cgroup.shared && levels.take().is_some() {
            tracing::info!(
                cgroup = %cgroup.dir.display(),
                "the memory alert levels are off: other processes are in the cgroup"
            );
        }
        let alerts = Family::<Label, Gauge>::default();
        if levels.is_some() {
            alert_off.set(0);
            registry.register(
                "memory_alert",
                "1 while memory.current is at or above the level",
                alerts.clone(),
            );
        }
        Some(Self {
            current_file: File::new(&cgroup.dir, CURRENT),
            events_file: File::new(&cgroup.dir, EVENTS),
            stat_file: File::new(&cgroup.dir, STAT),
            dir: cgroup.dir,
            read_timeout: READ_TIMEOUT,
            levels,
            up,
            last_read,
            current,
            stat,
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
        let limit = self.read_timeout;
        let (current, events, stat) = tokio::join!(
            self.current_file.read(limit, parse_bytes),
            self.events_file
                .read(limit, |text| parse_keys(text, EVENT_KEYS)),
            self.stat_file
                .read(limit, |text| parse_keys(text, STAT_KEYS)),
        );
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
        if let Ok(sizes) = stat {
            for (gauge, bytes) in self.stat.iter().zip(sizes) {
                gauge.set(bytes);
            }
        }
        let error = current.err().or(events.err()).or(stat.err());
        self.up.set(error.is_none().into());
        if error.is_none() {
            self.last_read.set(unix_seconds());
        }
        if let Some(error) = error.as_ref().filter(|_| !self.failing) {
            tracing::warn!(
                %error,
                cgroup = %self.dir.display(),
                "cannot read the memory of the cgroup; the metrics keep their last values"
            );
        }
        self.failing = error.is_some();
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

/// The values of `keys` in a file that has one `key value` on each line.
fn parse_keys<const N: usize>(text: &str, keys: [&str; N]) -> Option<[u64; N]> {
    let mut values = [0; N];
    for (found, key) in values.iter_mut().zip(keys) {
        *found = text
            .lines()
            .filter_map(|line| line.split_once(' '))
            .find(|(name, _)| *name == key)
            .and_then(|(_, value)| value.trim().parse().ok())?;
    }
    Some(values)
}

fn unix_seconds() -> u64 {
    SystemTime::UNIX_EPOCH
        .elapsed()
        .map_or(0, |since| since.as_secs())
}

/// `/metrics` of a service with its own bootstrap. The drop ends it.
#[derive(Debug)]
#[must_use = "the drop stops /metrics"]
pub struct MetricsServer {
    addr: SocketAddr,
    _tasks: JoinSet<()>,
}

impl MetricsServer {
    /// Where `/metrics` is served.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// Serves the memory metrics of `service` at `/metrics` on `127.0.0.1:port` (0: the OS picks a
/// port), for a service that does not run in [`crate::run_server`].
///
/// `extra` is served after the memory registry, without its prefix. cl-verify puts the pubkey
/// feed lag gauges there.
///
/// # Errors
///
/// The port cannot be bound. A cgroup that cannot be read is no error: the watcher is then off.
pub async fn serve(
    service: &str,
    port: u16,
    extra: impl IntoIterator<Item = Arc<Registry>>,
) -> io::Result<MetricsServer> {
    // First, so that a port in use fails at once, also while the cgroup gives no answer.
    let listener = telemetry::bind_metrics(port).await?;
    serve_in(Cgroup::own().await, service, listener, extra)
}

/// [`serve`] in `cgroup`, on `listener`.
fn serve_in(
    cgroup: Result<Cgroup, NoCgroup>,
    service: &str,
    listener: TcpListener,
    extra: impl IntoIterator<Item = Arc<Registry>>,
) -> io::Result<MetricsServer> {
    let mut registry = Registry::with_prefix("ethswarm");
    let watcher = Watcher::register(&mut registry, service, cgroup);
    let addr = listener.local_addr()?;
    let mut registries = vec![Arc::new(registry)];
    registries.extend(extra);
    let mut tasks = JoinSet::new();
    tasks.spawn(telemetry::serve_metrics(
        listener,
        Arc::from(registries),
        MetricsLimits::default(),
        std::future::pending(),
    ));
    if let Some(watcher) = watcher {
        tasks.spawn(watcher.watch());
    }
    Ok(MetricsServer {
        addr,
        _tasks: tasks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::json_subscriber;
    use rustix::fs::{Mode, OFlags};
    use std::io::Write;
    use std::sync::Mutex;
    use std::time::Instant;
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
            fake.write(STAT, "anon 4096\nfile 8192\nkernel 5\nfile_mapped 6\n");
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

        /// Makes the reads of `file` wait.
        fn stall(&self, file: &str) -> Stalled {
            self.remove(file);
            Stalled::at(self.dir().join(file))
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

    /// A file that gives no answer: a FIFO with no writer, so a read waits in its open. The drop
    /// ends that read, because the runtime of a failed test waits for it.
    struct Stalled(Option<PathBuf>);

    impl Stalled {
        fn at(path: PathBuf) -> Self {
            let made = std::process::Command::new("mkfifo").arg(&path).status();
            assert!(made.unwrap().success());
            Self(Some(path))
        }

        /// Opens the FIFO for a write. An error if no read waits.
        fn writer(fifo: &Path) -> io::Result<std::fs::File> {
            let flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
            Ok(rustix::fs::open(fifo, flags, Mode::empty())?.into())
        }

        /// Gives `text` to the read that waits. A later read gets `next`.
        fn answer(mut self, text: &str, next: &str) {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut writer = loop {
                match Self::writer(self.0.as_deref().unwrap()) {
                    Ok(writer) => break writer,
                    Err(e) => assert!(Instant::now() < deadline, "no read waits: {e}"),
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            // No read waits from here on, and the path is a plain file soon: nothing for the drop.
            let path = self.0.take().unwrap();
            let file = path.with_extension("next");
            std::fs::write(&file, next).unwrap();
            std::fs::rename(&file, &path).unwrap();
            writer.write_all(text.as_bytes()).unwrap();
        }
    }

    impl Drop for Stalled {
        fn drop(&mut self) {
            if let Some(fifo) = &self.0 {
                let _ = Self::writer(fifo);
            }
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

    /// `service` runs with no watcher in `found`: one log line, and only the metrics that say so.
    #[track_caller]
    fn assert_off(service: &str, found: Result<Cgroup, NoCgroup>) {
        let (log, _guard) = Log::capture();
        let mut registry = Registry::with_prefix("ethswarm");
        assert!(Watcher::register(&mut registry, service, found).is_none());
        assert_eq!(log.take().len(), 1, "{service}");
        let text = scrape(&registry);
        let shown: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        let mut want = vec!["ethswarm_memory_watch_up 0"];
        if service == "cl-chain" {
            want.push("ethswarm_memory_alert_off 1");
        }
        assert_eq!(shown, want, "{service}");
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
                    "ethswarm_memory_alert_off 0",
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
        for service in [
            "cl-p2p",
            "cl-store",
            "cl-api",
            "cl-engine",
            "cl-discv5",
            "cl-sync",
            "cl-verify",
        ] {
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
                    "ethswarm_memory_anon_bytes 4096",
                    "ethswarm_memory_file_bytes 8192",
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
            (STAT, None),
            (STAT, Some("")),
            (STAT, Some("anon 1\nfile_mapped 6\n")),
            (STAT, Some("anon 1\nfile -1\n")),
        ] {
            let (log, _guard) = Log::capture();
            let fake = Fake::new();
            fake.write(EVENTS, &events(1, 2, 3, 4));
            let (registry, mut watcher) = fake.watch("cl-chain");
            watcher.sample().await;
            assert_eq!(log.take(), [""; 0], "{file} {bad:?}");
            watcher.last_read.set(5);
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
                    "ethswarm_memory_last_read_timestamp_seconds 5",
                    "ethswarm_memory_current_bytes 1048576",
                    "ethswarm_memory_anon_bytes 4096",
                    "ethswarm_memory_events_total{event=\"oom_kill\"} 4",
                ],
            );
            // Good again, and then the next failure has a line of its own.
            fake.current(7);
            fake.write(EVENTS, &events(1, 2, 3, 5));
            fake.write(STAT, "anon 9\nfile 10\n");
            let before = unix_seconds();
            watcher.sample().await;
            let read = watcher.last_read.get();
            assert!((before..=unix_seconds()).contains(&read), "{read}");
            assert_shows(
                &registry,
                &[
                    "ethswarm_memory_watch_up 1",
                    "ethswarm_memory_current_bytes 7",
                    "ethswarm_memory_anon_bytes 9",
                    "ethswarm_memory_file_bytes 10",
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

    /// The real clock: a paused one does not advance by itself while a `spawn_blocking` task runs
    /// (tokio's `inhibit_auto_advance`), so the limit of a stalled read would never pass. The same
    /// rule keeps that limit from passing in the paused test below.
    #[tokio::test]
    async fn a_stalled_read_shows_and_no_other_read_of_the_file_starts() {
        const LONG: Duration = Duration::from_secs(30);
        for file in [CURRENT, EVENTS, STAT] {
            let (log, _guard) = Log::capture();
            let fake = Fake::new();
            let (registry, mut watcher) = fake.watch("cl-chain");
            watcher.read_timeout = LONG;
            watcher.sample().await;
            assert_shows(&registry, &["ethswarm_memory_watch_up 1"]);
            watcher.last_read.set(5);
            let stalled = fake.stall(file);
            watcher.read_timeout = Duration::from_millis(50);
            for _ in 0..3 {
                watcher.sample().await;
            }
            assert_shows(
                &registry,
                &[
                    "ethswarm_memory_watch_up 0",
                    "ethswarm_memory_last_read_timestamp_seconds 5",
                    "ethswarm_memory_current_bytes 1048576",
                ],
            );
            let lines = log.take();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains("no answer within"), "{lines:?}");

            // The other two files are read all the same.
            let (others, shown) = if file == EVENTS {
                (CURRENT, "ethswarm_memory_current_bytes 2")
            } else {
                (EVENTS, "ethswarm_memory_events_total{event=\"oom_kill\"} 2")
            };
            let text = |n: u64| match file {
                CURRENT => format!("{n}\n"),
                EVENTS => events(0, 0, 0, n),
                _ => format!("anon {n}\nfile 0\n"),
            };
            match others {
                CURRENT => fake.current(2),
                _ => fake.write(EVENTS, &events(0, 0, 0, 2)),
            }
            let deadline = Instant::now() + LONG;
            while !scrape(&registry).lines().any(|line| line == shown) {
                assert!(Instant::now() < deadline, "{file} holds back {others}");
                watcher.sample().await;
            }

            // The read that waited gives the next value, and only then a new read starts.
            stalled.answer(&text(7), &text(8));
            watcher.read_timeout = LONG;
            for n in [7, 8] {
                watcher.sample().await;
                let value = match file {
                    CURRENT => format!("ethswarm_memory_current_bytes {n}"),
                    EVENTS => format!("ethswarm_memory_events_total{{event=\"oom_kill\"}} {n}"),
                    _ => format!("ethswarm_memory_anon_bytes {n}"),
                };
                assert_shows(&registry, &["ethswarm_memory_watch_up 1", &value]);
            }
            assert!(watcher.last_read.get() > 5);
        }
    }

    #[tokio::test]
    async fn a_cgroup_that_does_not_answer_turns_the_watcher_off() {
        let fake = Fake::new();
        let proc = fake.0.path().join("proc");
        std::fs::write(&proc, Fake::SELF).unwrap();
        let locate = |limit| Cgroup::locate(proc.clone(), fake.0.path().into(), limit);
        let found = locate(Duration::from_secs(30)).await.unwrap();
        assert_eq!(found.dir, fake.dir());
        let stalled = fake.stall(CURRENT);
        let found = locate(Duration::from_millis(50)).await;
        assert!(matches!(found, Err(NoCgroup::Stalled(_))), "{found:?}");
        stalled.answer("1\n", "1\n");
        assert_off("cl-chain", found);
        let limit = Duration::from_millis(50);
        assert_off("cl-verify", Err(NoCgroup::Stalled(limit)));
    }

    #[tokio::test]
    async fn a_service_with_its_own_bootstrap_serves_the_metrics_until_the_drop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let fake = Fake::new();
        fake.write(EVENTS, &events(0, 0, 0, 3));
        let listener = telemetry::bind_metrics(0).await.unwrap();
        let server = serve_in(fake.find(), "cl-verify", listener, []).unwrap();
        let addr = server.addr();
        assert!(addr.ip().is_loopback());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
            stream.write_all(request).await.unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).await.unwrap();
            if text.contains("ethswarm_memory_watch_up 1\n") {
                let killed = "ethswarm_memory_events_total{event=\"oom_kill\"} 3\n";
                assert!(text.contains(killed), "{text}");
                break;
            }
            assert!(Instant::now() < deadline, "{text}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let taken = serve("cl-verify", addr.port(), []).await;
        assert_eq!(taken.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(server);
        while tokio::net::TcpStream::connect(addr).await.is_ok() {
            assert!(Instant::now() < deadline, "/metrics outlives its owner");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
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
            for service in ["cl-chain", "cl-verify"] {
                assert_off(service, Cgroup::find(text, empty.path()));
            }
        }
    }

    #[tokio::test]
    async fn a_shared_cgroup_has_no_levels() {
        let fake = Fake::new();
        fake.write("cgroup.procs", "4242\n4243\n");
        fake.current(PAGE);
        let (registry, mut watcher) = fake.watch("cl-chain");
        watcher.sample().await;
        assert_shows(
            &registry,
            &[
                "ethswarm_memory_current_bytes 1932735283",
                "ethswarm_memory_alert_off 1",
            ],
        );
        assert!(!scrape(&registry).contains("memory_alert{"));
        // Not known: a false alert is better than none.
        fake.remove("cgroup.procs");
        assert!(!fake.find().unwrap().shared);
    }
}

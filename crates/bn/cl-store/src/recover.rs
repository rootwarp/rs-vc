//! Crash-recovery reopen: an env as cl-store holds it, reopened read-only when it cannot be read.
//! cl-store holds two, each on its own backoff: the store env ([`Reader`]) and the column env
//! ([`crate::Columns`]).
//!
//! [`Recovering`] holds the open reader ([`Handle`]), if there is one. A read takes it
//! ([`Recovering::reader`]) under a lock held only to copy or swap that handle, never across an
//! open or a read, so no read waits on a reopen, on another read, or on the follower (which
//! only sets a flag, [`Recovering::hint`]).
//!
//! - **Down.** The env is down when it did not open (missing, a layout this build does not
//!   read, any MDBX error, `MDBX_WANNA_RECOVERY` included), or once a read transaction of the
//!   open env failed with `MDBX_WANNA_RECOVERY` or `MDBX_PANIC` (that handle is of no further
//!   use). While it is down every read is [`ReadError::Unavailable`], and the caller IGNOREs.
//!   The reason is logged here; no MDBX text reaches a caller, whose error carries only
//!   `ReadError`'s fixed message.
//! - **Reopen.** The first read after the backoff's delay ([`REOPEN_BASE`] doubling to
//!   [`REOPEN_CAP`], jittered: [`Backoff`]) tries one read-only open ([`Reader::open`]) on its
//!   own (blocking) thread. Reads that come meanwhile do not wait for it: they are
//!   `Unavailable`. Every attempt is counted ([`Recovering::reopen_attempts`], the
//!   [`Handle::ATTEMPTS`] counter). An open resets the backoff. A hint (the follower's: a
//!   subscription to cl-chain opened, so cl-chain is up, maybe after a restart) makes the next
//!   read try at once.
//! - **Replaced.** An env removed or replaced on disk (an operator starts cl-chain anew) stays
//!   readable through its open handle. So a read compares the device and inode of the data file
//!   at the path with those it opened, once in [`REPLACED_CHECK`] and after each hint, and takes
//!   the handle out when they differ.
//! - **Half-written.** An env with no schema version row does not open: cl-chain has created it
//!   and not committed to it yet.
//! - **Never recovery, never write.** cl-store opens the env with `MDBX_RDONLY` only, so it
//!   never recovers it: an env that wants recovery stays down until cl-chain, its one writer,
//!   has opened it. MDBX refuses a second open of one env in one process, so a reopen while a
//!   read still holds the old handle fails, and is tried again on the backoff. A
//!   `GetBlocksByHead` stream, which holds its reader between frames, lets go of it as soon as
//!   it is found broken ([`crate::server`]), whether or not its client reads.

use std::{
    fmt::Display,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, PoisonError, RwLock, RwLockWriteGuard,
    },
    time::{Duration, Instant},
};

use prometheus_client::{metrics::counter::Counter, registry::Registry};
use store_schema::{env::begin_reader_txn, keys::SCHEMA_VERSION_KEY, tables::META};

use crate::{
    backoff::Backoff,
    reader::{system_clock, Clock, ReadError, Reader},
};

/// The first reopen delay.
pub const REOPEN_BASE: Duration = Duration::from_millis(250);

/// The longest reopen delay: [`REOPEN_BASE`] doubled five times.
pub const REOPEN_CAP: Duration = Duration::from_secs(8);

/// How often a read looks whether the env it has open is still the one at the path.
pub const REPLACED_CHECK: Duration = Duration::from_secs(1);

/// A read-only reader of one env, as [`Recovering`] holds it.
pub trait Handle: Sized + Send + Sync + 'static {
    /// The env's name in the log.
    const ENV: &'static str;
    /// The name of its counter of opens.
    const ATTEMPTS: &'static str;
    /// Why it did not open.
    type Error: Display;

    /// Opens the env at `path` read-only (`MDBX_RDONLY`), never creating it.
    ///
    /// # Errors
    ///
    /// The env does not open, or has a layout this build does not read.
    fn open_env(path: &Path) -> Result<Self, Self::Error>;

    /// Whether this handle is of no further use, so that the env must be opened again.
    fn is_broken(&self) -> bool;

    /// Makes this handle broken: another env is at its path, or none.
    fn retire(&self);
}

/// Refuses an env with no schema version row. The writer commits that row with every table, so
/// without it cl-chain has created the env and not written it yet.
pub(crate) fn laid_out(txn: &store_schema::env::RoTxn<'_>) -> store_schema::Result<()> {
    let version = match txn.open_table(Some(META)) {
        Ok(meta) => txn.get::<Vec<u8>>(&meta, SCHEMA_VERSION_KEY)?,
        Err(libmdbx::Error::NotFound) => None,
        Err(err) => return Err(err.into()),
    };
    let none = store_schema::Error::NeedsUpgrade { found: 0 };
    version.map(drop).ok_or(none)
}

/// The device and inode of the data file of the env at `path`.
pub(crate) fn identity(path: &Path) -> std::io::Result<(u64, u64)> {
    let data = std::fs::metadata(path.join("mdbx.dat"))?;
    Ok((data.dev(), data.ino()))
}

impl Handle for Reader {
    const ENV: &'static str = "store env";
    const ATTEMPTS: &'static str = "store_reopen_attempts";
    type Error = store_schema::Error;

    fn open_env(path: &Path) -> store_schema::Result<Self> {
        let env = Self::open(path)?;
        laid_out(&begin_reader_txn(env.env())?)?;
        Ok(env)
    }

    fn is_broken(&self) -> bool {
        Self::is_broken(self)
    }

    fn retire(&self) {
        self.mark_broken();
    }
}

/// How [`Recovering`] opens the env: [`Handle::open_env`] of its path, or a test's.
pub type Opener<H = Reader> = Box<dyn Fn() -> Result<H, <H as Handle>::Error> + Send + Sync>;

/// An env as cl-store holds it (see the module docs): the store env, unless `H` says otherwise.
pub struct Recovering<H: Handle = Reader> {
    /// `None`: a reader this process opened already, never reopened.
    open: Option<Opener<H>>,
    /// Where the env is, unless a test opens it.
    path: Option<PathBuf>,
    clock: Clock,
    state: RwLock<State<H>>,
    attempts: Counter,
    hinted: AtomicBool,
}

struct State<H> {
    live: Option<Arc<H>>,
    /// The [`identity`] of the path just before `live` was opened.
    identity: Option<(u64, u64)>,
    /// When a read next looks whether that is still the env at the path.
    check_at: Instant,
    backoff: Backoff,
    /// When the next reopen is due; `None`: at once.
    at: Option<Instant>,
    /// A reopen is under way on some read's thread.
    opening: bool,
}

impl<H: Handle> Recovering<H> {
    /// The env at `path`, opened read-only by the first read.
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self::at(path.into(), system_clock())
    }

    /// [`Self::open`], its backoff timed on `clock`.
    pub(crate) fn at(path: PathBuf, clock: Clock) -> Self {
        let at = path.clone();
        let mut env = Self::with_opener(Box::new(move || H::open_env(&at)), clock);
        env.path = Some(path);
        env
    }

    /// The env `open` opens, its backoff timed on `clock` (tests inject both).
    #[must_use]
    pub fn with_opener(open: Opener<H>, clock: Clock) -> Self {
        Self::new(Some(open), None, clock)
    }

    /// A reader this process opened already, never reopened.
    #[must_use]
    pub fn fixed(reader: Arc<H>) -> Self {
        Self::new(None, Some(reader), system_clock())
    }

    fn new(open: Option<Opener<H>>, live: Option<Arc<H>>, clock: Clock) -> Self {
        Self {
            open,
            path: None,
            state: RwLock::new(State {
                live,
                identity: None,
                check_at: clock(),
                backoff: Backoff::new(REOPEN_BASE, REOPEN_CAP),
                at: None,
                opening: false,
            }),
            clock,
            attempts: Counter::default(),
            hinted: AtomicBool::new(false),
        }
    }

    /// Whether the env at the path is not the open one any more. Looks if a look is due or
    /// hinted, and leaves the hint for the reopen if the env is another one.
    fn replaced(&self, now: Instant) -> bool {
        let (opened, hinted) = {
            let mut state = self.write();
            let hinted = self.hinted.swap(false, Ordering::SeqCst);
            if !hinted && now < state.check_at {
                return false;
            }
            state.check_at = now + REPLACED_CHECK;
            (state.identity, hinted)
        };
        let Some(path) = &self.path else { return false };
        let replaced = match identity(path) {
            Ok(found) => opened != Some(found),
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        };
        if replaced && hinted {
            self.hint();
        }
        replaced
    }

    fn write(&self) -> RwLockWriteGuard<'_, State<H>> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The open reader, and when a read next looks whether it was replaced.
    fn live(&self) -> (Option<Arc<H>>, Instant) {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        (state.live.clone(), state.check_at)
    }

    /// The open reader; while the env is down, a reopen if one is due.
    ///
    /// # Errors
    ///
    /// [`ReadError::Unavailable`] while the env is down.
    pub fn reader(&self) -> Result<Arc<H>, ReadError> {
        let (live, check_at) = self.live();
        let Some(open) = &self.open else {
            return live.ok_or(ReadError::Unavailable);
        };
        let now = (self.clock)();
        if let Some(reader) = live.filter(|reader| !reader.is_broken()) {
            let look = now >= check_at || self.hinted.load(Ordering::SeqCst);
            if !look || !self.replaced(now) {
                return Ok(reader);
            }
            reader.retire();
        }
        // A broken reader taken out is dropped (its env closed, if this held it last) after the
        // lock is released (`state` is declared later, so it drops first) and before a reopen:
        // MDBX refuses a second open of one env in one process.
        let mut broken = None;
        {
            let mut state = self.write();
            if let Some(reader) = state.live.take() {
                if !reader.is_broken() {
                    // Another read reopened it meanwhile.
                    state.live = Some(Arc::clone(&reader));
                    return Ok(reader);
                }
                broken = Some(reader);
                tracing::warn!(
                    env = H::ENV,
                    "the env was replaced or removed, or a read txn of it failed: \
                     reads answer UNAVAILABLE until it reopens read-only"
                );
            }
            if state.opening {
                return Err(ReadError::Unavailable);
            }
            if !self.hinted.swap(false, Ordering::SeqCst) {
                if broken.is_some() {
                    state.at = Some(now + state.backoff.next_delay());
                }
                if state.at.is_some_and(|at| now < at) {
                    return Err(ReadError::Unavailable);
                }
            }
            state.opening = true;
        }
        drop(broken);
        self.reopen(open)
    }

    /// One reopen attempt, with `opening` set.
    fn reopen(&self, open: &Opener<H>) -> Result<Arc<H>, ReadError> {
        self.attempts.inc();
        // Before the open: if the env is replaced in between, the next look finds that.
        let identity = self.path.as_deref().and_then(|path| identity(path).ok());
        let opened = open();
        let mut state = self.write();
        state.opening = false;
        match opened {
            Ok(reader) => {
                let reader = Arc::new(reader);
                state.live = Some(Arc::clone(&reader));
                state.identity = identity;
                state.check_at = (self.clock)() + REPLACED_CHECK;
                state.at = None;
                state.backoff.reset();
                tracing::info!(
                    env = H::ENV,
                    attempts = self.attempts.get(),
                    "the env is open (read-only)"
                );
                Ok(reader)
            }
            Err(err) => {
                let delay = state.backoff.next_delay();
                state.at = Some((self.clock)() + delay);
                tracing::warn!(
                    env = H::ENV,
                    error = %err,
                    attempts = self.attempts.get(),
                    retry_in = ?delay,
                    "the env did not open read-only: reads answer UNAVAILABLE"
                );
                Err(ReadError::Unavailable)
            }
        }
    }

    /// `f` on the open reader, on the caller's thread (a blocking one: it may reopen the env).
    ///
    /// # Errors
    ///
    /// `f`'s, or [`ReadError::Unavailable`] while the env is down.
    pub fn read<T>(&self, f: impl FnOnce(&H) -> Result<T, ReadError>) -> Result<T, ReadError> {
        f(&*self.reader()?)
    }

    /// cl-chain is up, maybe after a restart: the next read looks at once whether the env was
    /// replaced, and if it was, or the env is down, tries a reopen at once. Never blocks.
    pub fn hint(&self) {
        self.hinted.store(true, Ordering::SeqCst);
    }

    /// Reopen attempts so far (the first open included).
    #[must_use]
    pub fn reopen_attempts(&self) -> u64 {
        self.attempts.get()
    }

    /// Whether the env is open and not found broken.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.live().0.is_some_and(|reader| !reader.is_broken())
    }

    /// Registers [`Handle::ATTEMPTS`] (a counter: `_total`).
    pub fn register(&self, registry: &mut Registry) {
        registry.register(
            H::ATTEMPTS,
            format!(
                "Read-only opens of the {} tried, the first included",
                H::ENV
            ),
            self.attempts.clone(),
        );
    }

    /// When the next reopen is due, if the env is down.
    #[cfg(test)]
    pub(crate) fn next_attempt(&self) -> Option<Instant> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.live.is_none().then_some(state.at).flatten()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        reader::{BlockRef, Stamped},
        server::StoreServer,
        stamp::StoreReader,
        testkit::{block, deadline, stamp, Store},
    };
    use ethswarm_proto::common::ErrorCode;
    use ipc::testkit::{fixture, Mode, Server};
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Barrier, Mutex, PoisonError,
    };

    /// A clock the test moves by hand.
    #[derive(Clone)]
    pub(crate) struct Manual(Arc<Mutex<Instant>>);

    impl Manual {
        pub(crate) fn new() -> Self {
            Self(Arc::new(Mutex::new(Instant::now())))
        }

        pub(crate) fn now(&self) -> Instant {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(crate) fn advance(&self, by: Duration) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) += by;
        }

        pub(crate) fn clock(&self) -> Clock {
            let now = self.clone();
            Arc::new(move || now.now())
        }
    }

    /// The delay until the next reopen attempt.
    pub(crate) fn wait<H: Handle>(store: &Recovering<H>, clock: &Manual) -> Duration {
        let at = store.next_attempt().expect("the env is down, a reopen due");
        at.saturating_duration_since(clock.now())
    }

    /// An env that wants recovery until cl-chain has opened it: every open fails with
    /// `MDBX_WANNA_RECOVERY` while `ready` is false, then opens the store's env.
    fn wants_recovery(store: Arc<Store>, ready: Arc<AtomicBool>, opens: Arc<AtomicU64>) -> Opener {
        Box::new(move || {
            opens.fetch_add(1, Ordering::SeqCst);
            if ready.load(Ordering::SeqCst) {
                Ok(store.reader())
            } else {
                Err(store_schema::Error::Mdbx(libmdbx::Error::WannaRecovery))
            }
        })
    }

    fn head(store: &Recovering) -> Result<Stamped<crate::reader::Block>, ReadError> {
        store.read(|r| r.block(BlockRef::Head, &deadline()))
    }

    /// An env that wants recovery (`MDBX_WANNA_RECOVERY` on open) is `Unavailable` with a fixed
    /// message, never the MDBX text. It is reopened read-only on a bounded backoff timed on the
    /// injected clock: no attempt before the delay is up, one once it is, the delays growing
    /// until [`REOPEN_CAP`] and then staying in `[cap/2, cap]`, every attempt counted. A hint
    /// (cl-chain is back) makes the next read try at once. Once the env opens it serves; a
    /// reader whose read transaction then fails with `MDBX_WANNA_RECOVERY` is taken out, and the
    /// env reopened after the first delay again.
    #[test]
    fn reopen_bounded_backoff() {
        let store = Arc::new(Store::new());
        let (ssz, root) = block(9, [0; 32], 1);
        store.import(&[&ssz], stamp(1, (9, root), (9, root)));
        let (ready, opens) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        let clock = Manual::new();
        let opener = wants_recovery(Arc::clone(&store), Arc::clone(&ready), Arc::clone(&opens));
        let env = Recovering::with_opener(opener, clock.clock());

        let err = head(&env).unwrap_err();
        assert_eq!(err, ReadError::Unavailable);
        let text = err.to_string().to_lowercase();
        for mdbx in ["recovery", "mdbx", "wanna"] {
            assert!(!text.contains(mdbx), "{text}");
        }
        assert_eq!(
            (env.reopen_attempts(), opens.load(Ordering::SeqCst)),
            (1, 1)
        );
        assert!(!env.is_open());
        for _ in 0..10 {
            assert_eq!(head(&env), Err(ReadError::Unavailable));
        }
        assert_eq!(
            env.reopen_attempts(),
            1,
            "no attempt before the delay is up"
        );

        let mut delays = Vec::new();
        for n in 1..=10u64 {
            let delay = wait(&env, &clock);
            delays.push(delay);
            clock.advance(delay.saturating_sub(Duration::from_nanos(1)));
            assert_eq!(head(&env), Err(ReadError::Unavailable));
            assert_eq!(env.reopen_attempts(), n, "attempt {n}: early");
            clock.advance(Duration::from_nanos(1));
            assert_eq!(head(&env), Err(ReadError::Unavailable));
            assert_eq!(env.reopen_attempts(), n + 1, "attempt {n}: due");
        }
        check_delays(&delays, REOPEN_BASE, REOPEN_CAP);
        assert!(
            delays[6..].iter().all(|d| *d >= REOPEN_CAP / 2),
            "{delays:?}"
        );

        env.hint();
        assert_eq!(head(&env), Err(ReadError::Unavailable));
        assert_eq!(env.reopen_attempts(), 12, "a hint tries at once");

        ready.store(true, Ordering::SeqCst);
        clock.advance(wait(&env, &clock));
        let served = head(&env).expect("serves once the env opens");
        assert_eq!((served.value.root, served.stamp.head_seq), (root, 1));
        assert_eq!(env.reopen_attempts(), 13);
        assert!(env.is_open() && env.next_attempt().is_none());
        assert_eq!(opens.load(Ordering::SeqCst), 13);

        // A read txn that fails with MDBX_WANNA_RECOVERY: the reader is taken out.
        env.reader().unwrap().poison();
        assert_eq!(head(&env), Err(ReadError::Unavailable));
        assert!(!env.is_open());
        let again = wait(&env, &clock);
        assert!(
            (REOPEN_BASE / 2..=REOPEN_BASE).contains(&again),
            "the backoff starts over after a success: {again:?}"
        );
        assert_eq!(env.reopen_attempts(), 13);
        clock.advance(again);
        assert_eq!(head(&env).map(|r| r.value.root), Ok(root));
        assert_eq!(env.reopen_attempts(), 14);
    }

    /// A hint that comes while an open is under way is for the next read: a read that meets the
    /// open leaves the hint, and so does the end of that open, good or bad.
    #[test]
    fn a_hint_during_an_open_is_kept() {
        for ready in [false, true] {
            let opens = Arc::new(AtomicU64::new(0));
            let open = wants_recovery(
                Arc::new(Store::new()),
                Arc::new(AtomicBool::new(ready)),
                Arc::clone(&opens),
            );
            let gate = Arc::new(Barrier::new(2));
            let (held, first) = (Arc::clone(&gate), Arc::clone(&opens));
            let opener: Opener = Box::new(move || {
                if first.load(Ordering::SeqCst) == 0 {
                    held.wait();
                    held.wait();
                }
                open()
            });
            let env = Recovering::with_opener(opener, Manual::new().clock());
            let (stale, met) = std::thread::scope(|scope| {
                let stale = scope.spawn(|| env.reader().is_ok());
                gate.wait();
                env.hint();
                let met = env.reader().is_ok();
                gate.wait();
                (stale.join().unwrap(), met)
            });
            assert_eq!((stale, met), (ready, false));
            assert!(env.hinted.load(Ordering::SeqCst), "ready: {ready}");
            assert_eq!(env.reader().is_ok(), ready);
            let want = if ready { 1 } else { 2 };
            assert_eq!(env.reopen_attempts(), want, "ready: {ready}");
        }
    }

    /// The open that a hint brings forward, when it fails, is followed by the first delay of the
    /// backoff.
    #[test]
    fn a_failed_hinted_open_starts_the_backoff_at_its_base() {
        let ready = Arc::new(AtomicBool::new(true));
        let opener = wants_recovery(
            Arc::new(Store::new()),
            Arc::clone(&ready),
            Arc::new(AtomicU64::new(0)),
        );
        let clock = Manual::new();
        let env = Recovering::with_opener(opener, clock.clock());
        env.reader().unwrap().poison();
        ready.store(false, Ordering::SeqCst);
        env.hint();
        assert!(env.reader().is_err());
        assert_eq!(env.reopen_attempts(), 2, "at once");
        let delay = wait(&env, &clock);
        assert!(
            (REOPEN_BASE / 2..=REOPEN_BASE).contains(&delay),
            "{delay:?}"
        );
    }

    /// A store env that cl-chain has created but not committed to yet (or crashed before it did)
    /// is `Unavailable`, never `Internal`, and is served once cl-chain has written it.
    #[test]
    fn a_half_written_store_env_is_unavailable_until_it_is_written() {
        let _serial = crate::testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        store_schema::env::test_unwritten(dir.path()).unwrap();
        let clock = Manual::new();
        let env = Recovering::<Reader>::at(dir.path().into(), clock.clock());
        assert_eq!(head(&env), Err(ReadError::Unavailable));
        let (ssz, root) = block(9, [0; 32], 1);
        let writer = store_schema::env::test_writer(dir.path()).unwrap();
        crate::testkit::import(&writer, &[&ssz], stamp(1, (9, root), (9, root)));
        drop(writer);
        clock.advance(wait(&env, &clock));
        assert_eq!(head(&env).map(|r| r.value.root), Ok(root));
    }

    /// Delays of a bounded backoff from `base` to `cap`: the `n`th at most `base * 2^n` (never
    /// above `cap`) and at least half that. They grow, each at least the one before, until
    /// they reach the cap; then they stay in `[cap/2, cap]`.
    pub(crate) fn check_delays(delays: &[Duration], base: Duration, cap: Duration) {
        let ceiling = |n: usize| base.checked_mul(1 << n.min(30)).map_or(cap, |c| c.min(cap));
        for (n, delay) in delays.iter().enumerate() {
            let top = ceiling(n);
            assert!(
                (top / 2..=top).contains(delay),
                "delay {n} {delay:?} outside {:?}..={top:?}: {delays:?}",
                top / 2
            );
            if n > 0 && ceiling(n - 1) < cap {
                assert!(delays[n - 1] <= *delay, "delay {n} shrinks: {delays:?}");
            }
        }
        assert_eq!(
            ceiling(delays.len() - 1),
            cap,
            "the delays never reach the cap: {delays:?}"
        );
    }

    /// While the env is down every RPC that reads fails UNAVAILABLE with
    /// `ERROR_CODE_RESOURCE_UNAVAILABLE` (the caller IGNOREs) and a fixed message: no MDBX
    /// text reaches a caller.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_down_env_is_unavailable() {
        let store = Arc::new(Store::new());
        let opener = wants_recovery(
            store,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        let env = Arc::new(Recovering::with_opener(opener, Manual::new().clock()));
        let server = StoreServer::recovering(fixture::v1_link(), env);
        let conn = Mode::InProcess.connect(Server::new(server.routes())).await;
        let raw = ethswarm_proto::store::store_service_client::StoreServiceClient::new(
            conn.transport.clone(),
        )
        .get_chain_head(ethswarm_proto::store::GetChainHeadRequest {})
        .await
        .unwrap_err();
        assert_eq!(raw.code(), tonic::Code::Unavailable, "{raw:?}");
        let text = raw.message().to_lowercase();
        assert!(
            !text.contains("mdbx") && !text.contains("recovery"),
            "{text}"
        );
        let mut client = StoreReader::new(conn.transport.clone(), fixture::v1_link());
        let err = client.get_chain_head().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceUnavailable, "{err}");
    }
}

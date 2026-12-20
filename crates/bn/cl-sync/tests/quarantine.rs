//! The quarantine of the anchor fetch: its limits in bytes, time and disk space, its mode, and what a
//! killed run leaves in it.

use cl_sync::bootstrap::{hand_over, HandOverError};
use cl_sync::checkpoint::config::Config;
use cl_sync::checkpoint::fetch::{
    discard, Anchor, AnchorError, ANCHOR_FILE, BLOCK_FILE, QUARANTINE_DIR, STATE_FILE,
};
use cl_sync::checkpoint::http::Client;
use cl_sync::checkpoint::outdir::Dir;
use ipc::testkit::fixture::v1_link;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use testkit::checkpoint_server::{Mode, CLOCK};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::transport::Endpoint;

mod support;

const CHILD_OUT: &str = "CL_SYNC_QUARANTINE_CHILD_OUT";
/// What the child says once a part of the state is in its quarantine.
const PARTIAL_LINE: &str = "CL_SYNC_QUARANTINE_CHILD_HAS_A_PARTIAL_STATE";
/// A state that does not end in the time of a test.
const ENDLESS: [Mode; 3] = [Mode::Match, Mode::Match, Mode::Slow { bytes_per_s: 1 }];

async fn fetch(limits: &str, modes: [Mode; 3], out: &Path) -> Result<Anchor, AnchorError> {
    support::fetch_with(limits, modes, support::GENESIS, CLOCK, out).await
}

/// The entries of `dir`, sorted; none without a `dir`.
fn entries(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten();
    let mut paths: Vec<_> = entries.map(|e| e.unwrap().path()).collect();
    paths.sort();
    paths
}

/// `out` has no anchor for cl-chain.
async fn assert_installs_nothing(out: &Path, what: &str) {
    for file in [ANCHOR_FILE, BLOCK_FILE, STATE_FILE] {
        assert!(!out.join(file).exists(), "{what}: {file}");
    }
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let got = hand_over(nowhere, &v1_link(), out).await;
    assert!(
        matches!(got, Err(HandOverError::NoAnchor { .. })),
        "{what}: {got:?}"
    );
}

/// A run with `limits` and the state of `state` ends with `error`, and leaves nothing.
async fn assert_aborts(limits: &str, state: Mode, error: &str) {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let got = fetch(limits, [Mode::Match, Mode::Match, state], &out).await;
    let err = got.unwrap_err();
    assert_eq!(err.name(), error, "{limits} {state:?}: {err}");
    assert!(entries(&out.join(QUARANTINE_DIR)).is_empty(), "{limits}");
    assert_installs_nothing(&out, limits).await;
}

/// A body over the limit, with a `Content-Length` and with none. Without one, its first bytes are in
/// the file when the limit comes.
#[tokio::test]
async fn byte_budget() {
    assert_aborts("max_body_bytes = 1000", Mode::Match, "body_too_large").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(STATE_FILE);
    let written = file.clone();
    let server = async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                    Transfer-Encoding: chunked\r\n\r\n";
        stream.write_all(head.as_bytes()).await.unwrap();
        let chunk = [b"400\r\n".as_slice(), &[0; 0x400], b"\r\n"].concat();
        stream.write_all(&chunk).await.unwrap();
        // The rest comes once the first bytes are on disk.
        while fs::metadata(&written).map_or(0, |m| m.len()) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        while stream.write_all(&chunk).await.is_ok() {}
    };
    let config = Config::from_provider_urls(&format!("{url},http://[::1]:1"), true).unwrap();
    let limit = Duration::from_secs(60);
    let client = Client::new(limit, limit, 1).unwrap();
    let out = Dir::open_out(dir.path()).unwrap();
    let download = client.download_ssz(&config.a, "/state", "gloas", &out, STATE_FILE, 10_000);
    let (got, ()) = tokio::join!(download, server);
    let err = got.unwrap_err();
    assert_eq!(err.name(), "body_too_large", "{err}");
    assert!(!file.exists());
}

/// A provider that sends too slowly, and one that stops in the middle. The limit is real time: the
/// body needs hours, so a busy machine changes nothing.
#[tokio::test]
async fn time_budget() {
    let slow = Mode::Slow { bytes_per_s: 1 };
    assert_aborts("body_timeout_secs = 1", slow, "timeout").await;
    assert_aborts("", Mode::DropMidStream, "transport").await;
}

/// No disk has that much free. `checkpoint::http` tests a disk that fills up during the download.
#[tokio::test]
async fn disk_floor() {
    let limits = format!("min_free_disk_bytes = {}", i64::MAX);
    assert_aborts(&limits, Mode::Match, "disk_floor").await;
}

/// The partial state in the quarantine of a run, once it has bytes.
async fn partial_state(out: &Path) -> PathBuf {
    loop {
        for run in entries(&out.join(QUARANTINE_DIR)) {
            let state = run.join(STATE_FILE);
            if fs::metadata(&state).is_ok_and(|m| m.len() > 0) {
                return state;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// No other user can read the quarantine of a run, also if the directory was there with another mode.
#[tokio::test]
async fn quarantine_mode_0700() {
    for earlier in [None, Some(0o755)] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let quarantine = out.join(QUARANTINE_DIR);
        if let Some(mode) = earlier {
            fs::create_dir_all(&quarantine).unwrap();
            fs::set_permissions(&quarantine, fs::Permissions::from_mode(mode)).unwrap();
        }
        // It lives until the modes are read: a dropped run removes its directory.
        let mut fetching = std::pin::pin!(fetch("", ENDLESS, &out));
        let state = tokio::select! {
            got = &mut fetching => panic!("the fetch ended: {got:?}"),
            state = partial_state(&out) => state,
        };
        let run = state.parent().unwrap();
        for (path, want) in [(quarantine.as_path(), 0o700), (run, 0o700), (&state, 0o600)] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, want, "{earlier:?}: {} {mode:o}", path.display());
        }
    }
}

/// cl-sync drops a run on a SIGTERM.
#[tokio::test]
async fn a_dropped_run_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    tokio::select! {
        got = fetch("", ENDLESS, &out) => panic!("the fetch ended: {got:?}"),
        _ = partial_state(&out) => {}
    }
    assert!(entries(&out.join(QUARANTINE_DIR)).is_empty());
    assert_installs_nothing(&out, "dropped").await;
}

/// Runs only in a child of [`killed`]. A normal run passes straight through.
#[tokio::test]
async fn child_entry() {
    let Ok(out) = std::env::var(CHILD_OUT) else {
        return;
    };
    let out = Path::new(&out);
    let mut run = std::pin::pin!(fetch("", ENDLESS, out));
    tokio::select! {
        got = &mut run => panic!("the fetch ended: {got:?}"),
        _ = partial_state(out) => {}
    }
    println!("\n{PARTIAL_LINE}");
    std::io::stdout().flush().unwrap();
    // The run goes on, with its lock, until the SIGKILL.
    panic!("the fetch ended: {:?}", run.await);
}

/// Kills a fetch into `out` with a part of the state in its quarantine, and returns that directory.
fn killed(out: &Path) -> PathBuf {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_OUT, out)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The end of the pipe comes if the child ends, so this never waits for a child that is gone.
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let partial = stdout.lines().any(|line| line.unwrap() == PARTIAL_LINE);
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(partial, "the child has no partial state: {status}");
    assert_eq!(status.signal(), Some(9), "{status}");
    let [run] = &entries(&out.join(QUARANTINE_DIR))[..] else {
        panic!("one run in the quarantine");
    };
    assert_eq!(entries(run), [run.join(BLOCK_FILE), run.join(STATE_FILE)]);
    run.clone()
}

/// What a killed run leaves is no anchor, and the next run removes it and nothing else.
#[tokio::test]
async fn the_next_run_removes_what_a_killed_one_left() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let left = killed(&out);
    assert_installs_nothing(&out, "killed").await;

    let quarantine = out.join(QUARANTINE_DIR);
    let elsewhere = dir.path().join("elsewhere");
    let named = |c: &str| quarantine.join(c.repeat(32));
    for path in [&elsewhere, &named("a"), &quarantine.join("older")] {
        fs::create_dir(path).unwrap();
        fs::write(path.join(BLOCK_FILE), b"keep").unwrap();
    }
    // Not of a run: another file in it, a symlink, a file, and another name.
    fs::write(named("a").join("notes"), b"keep").unwrap();
    symlink(&elsewhere, named("b")).unwrap();
    fs::write(named("c"), b"keep").unwrap();
    let others = [named("a"), named("b"), named("c"), quarantine.join("older")];

    let anchor = fetch("", [Mode::Match; 3], &out).await.unwrap();
    assert_eq!(anchor.slot, 16);
    assert!(!left.exists());
    assert_eq!(entries(&quarantine), others);
    for path in [&elsewhere, &named("a"), &quarantine.join("older")] {
        assert_eq!(fs::read(path.join(BLOCK_FILE)).unwrap(), b"keep");
    }
    assert_eq!(entries(&named("a")).len(), 2);
}

/// With an anchor in cl-chain no other run comes, so `discard` removes what a killed one left too.
#[tokio::test]
async fn discard_removes_what_a_killed_run_left() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let left = killed(&out);
    let older = out.join(QUARANTINE_DIR).join("older");
    fs::create_dir(&older).unwrap();
    let temp = |name: &str| out.join(format!(".{ANCHOR_FILE}.{name}.tmp"));
    let (cut, notes, directory) = (temp(&"a".repeat(32)), temp("notes"), temp(&"b".repeat(32)));
    for file in [&cut, &notes] {
        fs::write(file, b"{").unwrap();
    }
    fs::create_dir(&directory).unwrap();
    discard(&out).unwrap();
    assert!(!left.exists() && !cut.exists());
    assert_eq!(entries(&out.join(QUARANTINE_DIR)), [older]);
    assert!(notes.exists() && directory.exists());
    // The temp file goes without a quarantine too.
    fs::remove_dir_all(out.join(QUARANTINE_DIR)).unwrap();
    fs::write(&cut, b"{").unwrap();
    discard(&out).unwrap();
    assert!(!cut.exists());
}

/// A directory with the name of a run stays as it is if `plant` puts something in it that no run makes,
/// and the fetch goes on.
async fn assert_stays(plant: impl FnOnce(&Path)) {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let run = out.join(QUARANTINE_DIR).join("a".repeat(32));
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join(STATE_FILE), b"keep").unwrap();
    plant(&run);
    let before = entries(&run);
    assert_eq!(before.len(), 2);
    fetch("", [Mode::Match; 3], &out).await.unwrap();
    assert_eq!(entries(&run), before);
    assert_eq!(fs::read(run.join(STATE_FILE)).unwrap(), b"keep");
}

#[tokio::test]
async fn a_leftover_with_a_symlink_stays() {
    assert_stays(|run| symlink("elsewhere", run.join(BLOCK_FILE)).unwrap()).await;
}

#[tokio::test]
async fn a_leftover_with_a_directory_stays() {
    assert_stays(|run| fs::create_dir(run.join(BLOCK_FILE)).unwrap()).await;
}

/// Only on Linux: APFS refuses such a name.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_leftover_with_a_name_that_is_not_utf8_stays() {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(b"notes\xff");
    assert_stays(|run| fs::write(run.join(name), b"keep").unwrap()).await;
}

/// A run that dies between the links of its publish leaves a `block.ssz` with no `anchor.json`. The next
/// run removes it, as it is one file with the one in the quarantine. It removes no other `block.ssz`,
/// and nothing of a whole anchor.
#[tokio::test]
async fn only_an_unfinished_publish_is_undone() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let (block, quarantine) = (out.join(BLOCK_FILE), out.join(QUARANTINE_DIR));
    let left = killed(&out);

    fs::copy(left.join(BLOCK_FILE), &block).unwrap();
    let err = fetch("", [Mode::Match; 3], &out).await.unwrap_err();
    assert_eq!(err.name(), "output_exists", "{err}");
    assert!(block.exists(), "a block.ssz of no run");
    assert!(entries(&quarantine).is_empty());
    fs::remove_file(&block).unwrap();

    let left = killed(&out);
    fs::hard_link(left.join(BLOCK_FILE), &block).unwrap();
    assert!(fetch("", [Mode::Match; 3], &out).await.is_ok());

    // Killed after `anchor.json`: the anchor is whole.
    let run = quarantine.join("d".repeat(32));
    fs::create_dir(&run).unwrap();
    fs::hard_link(&block, run.join(BLOCK_FILE)).unwrap();
    let err = fetch("", [Mode::Match; 3], &out).await.unwrap_err();
    assert_eq!(err.name(), "output_exists", "{err}");
    assert!(entries(&quarantine).is_empty());
    for file in [ANCHOR_FILE, BLOCK_FILE, STATE_FILE] {
        assert!(out.join(file).exists(), "{file}");
    }
}

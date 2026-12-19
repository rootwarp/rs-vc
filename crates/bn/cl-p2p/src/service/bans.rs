//! The bans of [`crate::peers::bans`] outside the swarm: [`load`] at the start, [`keep_saved`] on
//! disk and [`keep_told`] to cl-discv5 (`ethswarm.discv5.v1.SetBannedNodes`).
//!
//! The owner loop holds the list and never waits for a disk. A call that caused a ban succeeds even
//! if the write fails, because the peer is cut off and banned in this process.

use crate::peers::bans::{Ban, BanFile, Bans};
use crate::rpc::by_root::peer_node_id;
use crate::service::network::Fault;
use crate::service::peers::Discv5Peer;
use crate::service::record::{self, Client};
use crate::service::ServeError;
use ethswarm_proto::discv5 as pb;
use futures::future::BoxFuture;
use futures::FutureExt as _;
use libp2p::PeerId;
use std::collections::HashSet;
use std::io;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tonic::{Code, Status};

/// How long after a failed write the next one starts \[est\].
pub const SAVE_AGAIN: Duration = Duration::from_secs(5);

/// The calls that wait for the disk at most \[est\]. One more is answered before its write; its
/// ban is in the next one all the same.
pub const MAX_UNSAVED: usize = 16;

/// The bans in `file` that did not end, none of them of a peer in `statics`, written back so that
/// the file drops the others too. A file that is not a ban list is logged at ERROR and is as no
/// bans, because it must not stop each start. The first such file stays as `bans.json.bad`.
///
/// # Errors
///
/// [`ServeError::Software`]: the file cannot be read, and is as it was, or cannot be written.
pub fn load(file: &BanFile, statics: HashSet<PeerId>) -> Result<Bans, ServeError> {
    let shown = file.path().display();
    let failed = |e: io::Error| ServeError::Software(format!("{shown}: {e}"));
    let stored = match file.load() {
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let kept = file.0.set_aside().map_err(failed)?;
            tracing::error!(error = %e, file = %shown, kept,
                "not a ban list, so no bans: kept as .bad, or dropped if there is one from before");
            Vec::new()
        }
        stored => stored.map_err(failed)?,
    };
    let bans = Bans::new(stored, statics);
    let active = bans.active();
    file.save(&active).map_err(failed)?;
    tracing::info!(bans = active.len(), file = %shown, "bans loaded");
    Ok(bans)
}

/// Writes each new value of `bans` to `file`, and answers each fault once a write that has its ban
/// was tried. A write that fails is tried again each [`SAVE_AGAIN`]. Ends when the sender of `bans`
/// goes, after a last write.
pub async fn keep_saved(
    file: BanFile,
    mut bans: watch::Receiver<Vec<Ban>>,
    mut faults: mpsc::Receiver<Fault>,
) {
    // Unknown, not the first value read here: a ban can come before this task first runs.
    let mut saved = None;
    let mut failed = false;
    loop {
        let mut waiting = Vec::new();
        let mut last = false;
        tokio::select! {
            changed = bans.changed() => last = changed.is_err(),
            Some(fault) = faults.recv() => waiting.push(fault),
            () = tokio::time::sleep(SAVE_AGAIN), if failed => {}
        }
        // The faults before the list: the owner gives the list first, so it has their bans.
        while let Ok(fault) = faults.try_recv() {
            waiting.push(fault);
        }
        let wanted = bans.borrow_and_update().clone();
        failed = false;
        if saved.as_ref() != Some(&wanted) {
            match save(&file, wanted.clone()).await {
                Ok(()) => saved = Some(wanted),
                Err(e) => {
                    failed = true;
                    tracing::error!(error = %e, file = %file.path().display(),
                        "the bans are not on disk: a restart would forget them; trying again");
                }
            }
        }
        waiting.into_iter().for_each(Fault::settle);
        if last {
            return;
        }
    }
}

async fn save(file: &BanFile, bans: Vec<Ban>) -> io::Result<()> {
    let file = file.clone();
    tokio::task::spawn_blocking(move || file.save(&bans))
        .await
        .map_err(io::Error::other)?
}

/// Tells the cl-discv5 at `discv5` the bans at each change and then each `every`
/// ([`record::TELL_EVERY`] in production), until `stop` turns true or either sender goes.
pub async fn keep_told(
    discv5: Discv5Peer,
    every: Duration,
    bans: watch::Receiver<Vec<Ban>>,
    stop: watch::Receiver<bool>,
) {
    let call = |mut client: Client, bans: Vec<Ban>| -> BoxFuture<'static, Result<(), Status>> {
        let nodes = banned_nodes(&bans, Instant::now());
        let request = pb::SetBannedNodesRequest { nodes };
        async move {
            client
                .set_banned_nodes(request)
                .await
                .map(drop)
                .map_err(not_granted)
        }
        .boxed()
    };
    let live = |bans: &Vec<Ban>| !banned_nodes(bans, Instant::now()).is_empty();
    record::keep_told(discv5, every, "bans", bans, stop, live, call).await;
}

/// `e`, with what to do if cl-discv5 does not take the call from us: an older config or build.
fn not_granted(e: Status) -> Status {
    if !matches!(e.code(), Code::PermissionDenied | Code::Unimplemented) {
        return e;
    }
    let fix = "our bans do not reach cl-discv5, give SetBannedNodes to cl-p2p in its [methods]";
    Status::new(e.code(), format!("{fix}: {}", e.message()))
}

/// The nodes of `bans` that are still banned at `now`. A peer without a secp256k1 key has no
/// node ID, and discv5 cannot know it.
fn banned_nodes(bans: &[Ban], now: Instant) -> Vec<pb::BannedNode> {
    bans.iter()
        .filter_map(|ban| {
            Some(pb::BannedNode {
                node_id: peer_node_id(&ban.peer)?.to_vec(),
                remaining_ms: ban.remaining(now)?.as_millis().max(1) as u64,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::bans::{BANS_FILE, BAN_DURATION};
    use crate::service::network::INVALID_KZG;
    use crate::testkit::FakeDiscovery;
    use libp2p::identity::Keypair;
    use std::path::Path;

    const WAIT: Duration = Duration::from_secs(60);
    const EVERY: Duration = Duration::from_millis(50);

    fn peer() -> PeerId {
        Keypair::generate_secp256k1().public().to_peer_id()
    }

    fn ban(peer: PeerId) -> Ban {
        Ban {
            peer,
            ip: None,
            until: Instant::now() + BAN_DURATION,
            reason: INVALID_KZG.into(),
        }
    }

    /// The peers of the bans in `file`.
    fn on_disk(file: &BanFile) -> Vec<PeerId> {
        peers(&file.load().unwrap())
    }

    fn peers(bans: &[Ban]) -> Vec<PeerId> {
        bans.iter().map(|ban| ban.peer).collect()
    }

    /// The start keeps the bans that did not end, in the file too, and no ban of a static peer. A
    /// bad file is no bans, and a copy stays; a directory that is not there is exit 70.
    #[test]
    fn the_start_loads_the_active_bans_and_proves_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = BanFile::new(dir.path());
        let (active, fixed) = (ban(peer()), ban(peer()));
        let ended = Ban {
            until: Instant::now(),
            ..ban(peer())
        };
        file.save(&[active.clone(), ended, fixed.clone()]).unwrap();
        let bans = load(&file, HashSet::from([fixed.peer])).unwrap();
        assert_eq!(peers(&bans.active()), [active.peer]);
        assert_eq!(on_disk(&file), [active.peer]);

        std::fs::write(file.path(), "{").unwrap();
        assert_eq!(load(&file, HashSet::new()).unwrap().active(), []);
        assert_eq!(on_disk(&file), []);
        let bad = dir.path().join("bans.json.bad");
        assert_eq!(std::fs::read_to_string(&bad).unwrap(), "{");
        std::fs::write(file.path(), "[").unwrap();
        assert_eq!(load(&file, HashSet::new()).unwrap().active(), []);
        assert_eq!(std::fs::read_to_string(&bad).unwrap(), "{", "the first one");

        // A directory there cannot be read, also not by root: nothing is moved or written.
        std::fs::remove_file(&bad).unwrap();
        std::fs::remove_file(file.path()).unwrap();
        std::fs::create_dir(file.path()).unwrap();
        let err = load(&file, HashSet::new())
            .err()
            .expect("not read, no start");
        assert_eq!(err.exit_code(), 70);
        assert!(file.path().is_dir() && !bad.exists());

        let absent = BanFile::new(&dir.path().join("absent"));
        let err = load(&absent, HashSet::new()).err().unwrap();
        assert_eq!(err.exit_code(), 70);
        assert!(err.to_string().contains(BANS_FILE), "{err}");
    }

    /// A call is answered once its ban is on disk.
    #[tokio::test]
    async fn a_fault_is_answered_after_its_ban_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let file = BanFile::new(dir.path());
        let (bans, bans_rx) = watch::channel(Vec::new());
        let (faults, faults_rx) = mpsc::channel(MAX_UNSAVED);
        let keeping = tokio::spawn(keep_saved(file.clone(), bans_rx, faults_rx));
        let mut all = Vec::new();
        for _ in 0..3 {
            all.push(ban(peer()));
            bans.send_replace(all.clone());
            let (fault, reply) = Fault::for_test(peer());
            faults.send(fault).await.unwrap();
            tokio::time::timeout(WAIT, reply)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(on_disk(&file), peers(&all));
        }
        // The last list is written when the owner goes, with nobody waiting for it.
        all.push(ban(peer()));
        bans.send_replace(all.clone());
        drop((bans, faults));
        tokio::time::timeout(WAIT, keeping).await.unwrap().unwrap();
        assert_eq!(on_disk(&file), peers(&all));
    }

    /// A write that fails still answers the call, and is tried again until the list is on disk.
    /// In real time, because the write is a real fsync: [`SAVE_AGAIN`] long.
    #[tokio::test]
    async fn a_failed_write_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let state: &Path = &dir.path().join("state");
        let file = BanFile::new(state);
        let (bans, bans_rx) = watch::channel(Vec::new());
        let (faults, faults_rx) = mpsc::channel(MAX_UNSAVED);
        tokio::spawn(keep_saved(file.clone(), bans_rx, faults_rx));
        let wanted = vec![ban(peer())];
        bans.send_replace(wanted.clone());
        let (fault, reply) = Fault::for_test(peer());
        faults.send(fault).await.unwrap();
        reply.await.unwrap().unwrap();
        std::fs::create_dir(state).unwrap();
        tokio::time::timeout(WAIT, async {
            while on_disk(&file) != peers(&wanted) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("written after the directory came");
    }

    fn discv5_in(dir: &Path) -> Discv5Peer {
        Discv5Peer {
            socket: dir.join("discv5.sock"),
            uid: ipc::uds::Ownership::current().uid,
            mode: p2p_wire::ip::NetworkMode::Local,
            groups: 4,
        }
    }

    /// A ban that does not reach cl-discv5 is in the log at once and then each hour, until it ends.
    /// Without a ban there is one warning.
    #[tokio::test(start_paused = true)]
    async fn bans_that_do_not_arrive_are_logged_each_hour() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let writer = std::sync::Mutex::new(std::fs::File::create(&log).unwrap());
        let logged = tracing_subscriber::fmt().with_writer(writer).finish();
        let _logged = tracing::subscriber::set_default(logged);
        let warnings = || {
            std::fs::read_to_string(&log)
                .unwrap()
                .matches("WARN")
                .count()
        };
        let (bans, bans_rx) = watch::channel(Vec::new());
        let (_stop, stopped) = watch::channel(false);
        let discv5 = discv5_in(dir.path());
        tokio::spawn(keep_told(discv5, record::TELL_EVERY, bans_rx, stopped));
        tokio::time::sleep(BAN_DURATION * 2).await;
        assert_eq!(warnings(), 1);
        let mut long = ban(peer());
        long.until += BAN_DURATION * 3 / 2;
        bans.send_replace(vec![long]);
        tokio::time::sleep(BAN_DURATION * 4).await;
        assert_eq!(warnings(), 1 + 3);
    }

    /// The log tells the operator what to do about a cl-discv5 that does not take the call.
    #[test]
    fn a_missing_grant_is_named() {
        let text = |code| not_granted(Status::new(code, "x")).message().to_owned();
        for code in [Code::PermissionDenied, Code::Unimplemented] {
            assert!(text(code).starts_with("our bans do not reach cl-discv5"));
        }
        assert_eq!(text(Code::Unavailable), "x");
    }

    /// cl-discv5 gets the active bans as node IDs with the time left: at the start, at a change,
    /// and again after it started again, without a change. A ban that ended and a peer with no node
    /// ID are left out. The old connection can take a call after the stop of its server, so the
    /// interval is short: the next call replaces a lost one.
    #[tokio::test(flavor = "multi_thread")]
    async fn cl_discv5_is_told_the_active_bans_again() {
        let dir = tempfile::tempdir().unwrap();
        let discv5 = discv5_in(dir.path());
        let hello = ipc::testkit::devnet::devnet_hello("test");
        let link = ipc::Link::network(std::sync::Arc::new(hello), 1).unwrap();
        let (one, two) = (ban(peer()), ban(peer()));
        let ended = Ban {
            until: Instant::now(),
            ..ban(peer())
        };
        let no_node_id = ban(Keypair::generate_ed25519().public().to_peer_id());
        let (bans, bans_rx) = watch::channel(vec![ended, no_node_id, one.clone()]);
        let (stop, stopped) = watch::channel(false);
        let first = FakeDiscovery::new(link.clone(), Vec::new());
        let serving = first.serve(&discv5.socket);
        let telling = tokio::spawn(keep_told(discv5.clone(), EVERY, bans_rx, stopped));
        let nodes = first.wait_for_bans(&[one.peer]).await;
        let left = Duration::from_millis(nodes[0].remaining_ms);
        assert!(left <= BAN_DURATION && left > BAN_DURATION - Duration::from_secs(60));
        bans.send_replace(vec![one.clone(), two.clone()]);
        first.wait_for_bans(&[one.peer, two.peer]).await;
        serving.abort();
        let _ = serving.await;
        std::fs::remove_file(&discv5.socket).unwrap();

        let second = FakeDiscovery::new(link, Vec::new());
        let serving = second.serve(&discv5.socket);
        second.wait_for_bans(&[one.peer, two.peer]).await;
        bans.send_replace(vec![two.clone()]);
        second.wait_for_bans(&[two.peer]).await;
        stop.send_replace(true);
        tokio::time::timeout(WAIT, telling).await.unwrap().unwrap();
        serving.abort();
    }
}

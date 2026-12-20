//! A small file that a crash cannot tear: [`AtomicFile`].
//!
//! A write goes to a temporary file beside the target, which is fsync'd and then renamed onto
//! the target, and the directory is fsync'd. A crash at any point leaves the old content or the
//! new one, never a mix.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// One file of a directory that only this process writes.
#[derive(Debug, Clone)]
pub struct AtomicFile {
    path: PathBuf,
    tmp: PathBuf,
}

impl AtomicFile {
    /// The file `name` in `dir`.
    #[must_use]
    pub fn new(dir: &Path, name: &str) -> Self {
        Self {
            path: dir.join(name),
            tmp: dir.join(format!("{name}.tmp")),
        }
    }

    /// Where the file is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The content, or `None` if the file was never written.
    ///
    /// # Errors
    ///
    /// The file is there and cannot be read, or is longer than `max` bytes.
    pub fn read(&self, max: u64) -> io::Result<Option<Vec<u8>>> {
        let file = match File::open(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?,
        };
        let mut bytes = Vec::new();
        file.take(max + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            let why = format!("more than {max} bytes");
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        Ok(Some(bytes))
    }

    /// Renames the file to `<name>.bad` if there is none: the first one stays. Whether it did.
    pub(crate) fn set_aside(&self) -> io::Result<bool> {
        let mut bad = self.path.clone().into_os_string();
        bad.push(".bad");
        let first = !Path::new(&bad).try_exists()?;
        if first {
            fs::rename(&self.path, &bad)?;
        }
        Ok(first)
    }

    /// Replaces the content with `bytes`, durably.
    ///
    /// # Errors
    ///
    /// A step failed. The content is the old one, or `bytes` if only the last fsync failed.
    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut file = File::create(&self.tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&self.tmp, &self.path)?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()
    }
}

/// The peer DB in the state directory: peers and the bans of [`crate::peers::bans`].
pub const PEER_DB_FILE: &str = "peers.json";

/// How often the peer DB is written while the process runs \[est\].
pub const PEER_DB_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// The most peers the DB keeps \[est\].
pub const MAX_PEERS: usize = 1024;

/// The longest [`PEER_DB_FILE`] read.
const MAX_PEER_DB_BYTES: u64 = 4 << 20;

/// One known peer.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRecord {
    /// Its libp2p ID.
    pub peer: libp2p::PeerId,
    /// The addresses we last saw it at.
    pub addrs: Vec<libp2p::Multiaddr>,
    /// When we last saw it, Unix milliseconds.
    pub last_seen_unix_ms: u64,
    /// Its gossipsub score at the last snapshot.
    pub score: f64,
}

/// The peers and bans of one snapshot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerSnapshot {
    /// Known peers.
    pub peers: Vec<PeerRecord>,
    /// Bans that did not end, as [`crate::peers::bans::BanFile`] holds them.
    pub bans: Vec<crate::peers::bans::Ban>,
}

/// The peer DB on disk: [`PEER_DB_FILE`], replaced as a whole.
#[derive(Debug, Clone)]
pub struct PeerDb(AtomicFile);

impl PeerDb {
    /// The file in `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self(AtomicFile::new(state_dir, PEER_DB_FILE))
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }

    /// The snapshot written last; empty if there is no file.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or is not a peer DB within its limits.
    pub fn load(&self) -> io::Result<PeerSnapshot> {
        let bytes = self.0.read(MAX_PEER_DB_BYTES)?;
        bytes.map_or(Ok(PeerSnapshot::default()), |bytes| decode(&bytes))
    }

    /// Replaces the snapshot on disk.
    ///
    /// # Errors
    ///
    /// The file could not be written; the one before is still there.
    pub fn save(&self, snapshot: &PeerSnapshot) -> io::Result<()> {
        self.0.write(&encode(snapshot)?)
    }
}

const VERSION: u32 = 1;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    peers: Vec<StoredPeer>,
    bans: Vec<StoredBan>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPeer {
    peer_id: String,
    addrs: Vec<String>,
    last_seen_unix_ms: u64,
    score: f64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBan {
    peer_id: String,
    ip: Option<std::net::IpAddr>,
    until_unix_ms: u64,
    reason: String,
}

fn unix_ms() -> u64 {
    u64::try_from(ipc::hello::system_ms()).unwrap_or(u64::MAX)
}

fn encode(snapshot: &PeerSnapshot) -> io::Result<Vec<u8>> {
    let now = tokio::time::Instant::now();
    let wall = unix_ms();
    let peers = snapshot
        .peers
        .iter()
        .take(MAX_PEERS)
        .map(|peer| StoredPeer {
            peer_id: peer.peer.to_base58(),
            addrs: peer.addrs.iter().map(ToString::to_string).collect(),
            last_seen_unix_ms: peer.last_seen_unix_ms,
            score: peer.score,
        })
        .collect();
    let bans = snapshot
        .bans
        .iter()
        .filter_map(|ban| {
            let left = u64::try_from(ban.remaining(now)?.as_millis()).unwrap_or(u64::MAX);
            Some(StoredBan {
                peer_id: ban.peer.to_base58(),
                ip: ban.ip,
                until_unix_ms: wall.saturating_add(left),
                reason: ban.reason.clone(),
            })
        })
        .collect();
    Ok(serde_json::to_vec(&Stored {
        version: VERSION,
        peers,
        bans,
    })?)
}

fn decode(bytes: &[u8]) -> io::Result<PeerSnapshot> {
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    let stored: Stored =
        serde_json::from_slice(bytes).map_err(|e| invalid(format!("not a peer DB: {e}")))?;
    if stored.version != VERSION || stored.peers.len() > MAX_PEERS {
        return Err(invalid(format!(
            "version {}, {} peers",
            stored.version,
            stored.peers.len()
        )));
    }
    let mut peers = Vec::new();
    for peer in stored.peers {
        let id = peer
            .peer_id
            .parse()
            .map_err(|e| invalid(format!("a peer ID: {e}")))?;
        let addrs = peer
            .addrs
            .iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid(format!("a multiaddr: {e}")))?;
        peers.push(PeerRecord {
            peer: id,
            addrs,
            last_seen_unix_ms: peer.last_seen_unix_ms,
            score: peer.score,
        });
    }
    let wall = unix_ms();
    let now = tokio::time::Instant::now();
    let mut bans = Vec::new();
    for ban in stored.bans {
        let peer = ban
            .peer_id
            .parse()
            .map_err(|e| invalid(format!("a peer ID: {e}")))?;
        if ban.reason.len() > crate::peers::bans::MAX_REASON_BYTES {
            return Err(invalid(format!("the reason for {peer} is too long")));
        }
        let left = std::time::Duration::from_millis(ban.until_unix_ms.saturating_sub(wall));
        bans.push(crate::peers::bans::Ban {
            peer,
            ip: ban.ip,
            until: now + left.min(crate::peers::bans::BAN_DURATION),
            reason: ban.reason,
        });
    }
    bans.retain(|ban| ban.remaining(now).is_some());
    Ok(PeerSnapshot { peers, bans })
}

/// The peers to dial first: recent, then high score, at most `slots`.
#[must_use]
pub fn best_peers(peers: &[PeerRecord], slots: usize) -> Vec<PeerRecord> {
    let mut ranked = peers.to_vec();
    ranked.sort_by(|a, b| {
        b.last_seen_unix_ms
            .cmp(&a.last_seen_unix_ms)
            .then_with(|| b.score.total_cmp(&a.score))
    });
    ranked.truncate(slots);
    ranked
}

/// Whether every subscribed topic has at least [`crate::gossip::config::MESH_N_LOW`] mesh peers.
#[must_use]
pub fn mesh_ready(mesh_counts: impl IntoIterator<Item = usize>) -> bool {
    mesh_counts
        .into_iter()
        .all(|n| n >= crate::gossip::config::MESH_N_LOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::bans::{Ban, BAN_DURATION};
    use libp2p::PeerId;
    use tokio::time::Instant;

    fn peer(score: f64, seen: u64) -> PeerRecord {
        PeerRecord {
            peer: PeerId::random(),
            addrs: vec!["/ip4/127.0.0.1/tcp/9000".parse().unwrap()],
            last_seen_unix_ms: seen,
            score,
        }
    }

    fn ban() -> Ban {
        Ban {
            peer: PeerId::random(),
            ip: Some("203.0.113.7".parse().unwrap()),
            until: Instant::now() + BAN_DURATION,
            reason: "graylisted".into(),
        }
    }

    /// A crash during a write leaves the previous peer DB. A leftover temporary file is not
    /// read. The next write succeeds over it.
    #[test]
    fn peer_db_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let db = PeerDb::new(dir.path());
        assert!(
            db.load().unwrap().peers.is_empty(),
            "A missing peer DB must load as empty."
        );
        let old = PeerSnapshot {
            peers: vec![peer(1.0, 10)],
            bans: vec![ban()],
        };
        let new = PeerSnapshot {
            peers: vec![peer(2.0, 20), peer(3.0, 30)],
            bans: vec![ban(), ban()],
        };
        db.save(&old).unwrap();
        let loaded = db.load().unwrap();
        assert_eq!(loaded.peers.len(), 1, "The first save must store one peer.");
        assert_eq!(loaded.bans.len(), 1, "The first save must store one ban.");

        let inode = dir.path().join("inode");
        let tmp = dir.path().join("peers.json.tmp");
        std::fs::hard_link(db.path(), &inode).unwrap();
        let before = std::fs::read(&inode).unwrap();

        std::fs::create_dir(&tmp).unwrap();
        assert!(
            db.save(&new).is_err(),
            "A save must fail when the temporary file cannot be created."
        );
        assert_eq!(
            db.load().unwrap().peers.len(),
            1,
            "A failed save must leave the previous peer DB."
        );
        std::fs::remove_dir(&tmp).unwrap();
        std::fs::write(&tmp, b"{").unwrap();
        assert_eq!(
            db.load().unwrap().peers.len(),
            1,
            "A leftover temporary file must not replace the peer DB."
        );

        db.save(&new).unwrap();
        let loaded = db.load().unwrap();
        assert_eq!(
            loaded.peers.len(),
            2,
            "The second save must store two peers."
        );
        assert_eq!(loaded.bans.len(), 2, "The second save must store two bans.");
        assert_eq!(
            std::fs::read(&inode).unwrap(),
            before,
            "The previous inode must keep the old content."
        );
        assert!(
            !tmp.exists(),
            "A successful save must remove the temporary file."
        );
    }

    /// Recent peers come before older ones. A higher score breaks a tie. The list stops at
    /// the outbound slot count.
    #[test]
    fn best_peers_are_recent_then_high_score() {
        let old = peer(100.0, 1);
        let recent_low = peer(1.0, 50);
        let recent_high = peer(9.0, 50);
        let ranked = best_peers(&[old.clone(), recent_low.clone(), recent_high.clone()], 2);
        assert_eq!(
            ranked.iter().map(|p| p.peer).collect::<Vec<_>>(),
            vec![recent_high.peer, recent_low.peer],
            "The dial list must take the two most recent peers, higher score first."
        );
    }

    /// The mesh is ready only when every topic has at least D_lo peers.
    #[test]
    fn mesh_ready_needs_d_lo_on_every_topic() {
        assert!(
            mesh_ready([6, 8, 6]),
            "Each topic with at least 6 mesh peers must count as ready."
        );
        assert!(
            !mesh_ready([6, 5]),
            "A topic with 5 mesh peers must keep the mesh not ready."
        );
        assert!(
            mesh_ready(std::iter::empty()),
            "No subscribed topic is ready."
        );
    }
}

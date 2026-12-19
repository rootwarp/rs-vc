//! The peers cl-p2p banned: [`Bans`], which refuses their connections, and [`BanFile`], which
//! keeps them across a restart.
//!
//! - **Who is banned**: a connected peer that cl-chain or cl-sync cut off, with the fatal
//!   `ReportPeer` or with `DisconnectPeer` `INVALID_KZG`, and a peer whose score is graylisted
//!   ([`crate::peers::manager::GraylistWatch`]), for [`BAN_DURATION`]. A static peer is the
//!   operator's choice and is never banned.
//! - **What a ban does**: [`Bans`] is a [`NetworkBehaviour`] that denies each dial to the peer
//!   and each connection from it. The peer ID of an inbound connection is known only after the
//!   handshake, so that is when the connection is refused. A ban does not close the connection
//!   the peer has: the Goodbye does. The address is recorded for the operator and is not
//!   refused, because peers can share one.
//! - **The clock** is the monotonic one, so a step of the wall clock changes no ban here. Only
//!   the file has wall-clock times, because a ban outlives the process: a ban read from it lasts
//!   at most [`BAN_DURATION`] from now. A step forward can thus end a ban early at a restart.
//! - **The bound**: at most [`MAX_BANS`] peers. One more takes the place of the ban that ends
//!   first in the IPv4 /24 or IPv6 /48 that holds the most bans. So the peer IDs of one subnet
//!   push out only each other. A peer that is alone in its subnet stays banned until each of
//!   [`MAX_BANS`] other subnets has a ban.

use crate::persist::AtomicFile;
use crate::rpc::answer_bucket::AnswerPrefixes;
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

/// How long a ban lasts \[est\]: as long as discv5's own bans.
pub const BAN_DURATION: Duration = Duration::from_secs(3600);

/// The bans held at most \[est\]. The contract of `SetBannedNodes` has the same limit.
pub const MAX_BANS: usize = 1024;

/// The longest reason of a ban, as `ReportPeer.reason`.
pub const MAX_REASON_BYTES: usize = 256;

/// The longest [`BANS_FILE`] read: [`MAX_BANS`] bans with the longest reasons, escaped, fit.
const MAX_FILE_BYTES: u64 = 2 << 20;

/// The file of the bans in cl-p2p's state directory.
pub const BANS_FILE: &str = "bans.json";

/// The format of [`BANS_FILE`].
const VERSION: u32 = 1;

/// One banned peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    /// Its libp2p ID.
    pub peer: PeerId,
    /// The address it was connected from.
    pub ip: Option<IpAddr>,
    /// When the ban ends.
    pub until: Instant,
    /// Why: `invalid_kzg`, `graylisted`, or the reason of the report.
    pub reason: String,
}

impl Ban {
    /// How long the ban still lasts at `now`; `None` once it ended.
    #[must_use]
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        let left = self.until.saturating_duration_since(now);
        (!left.is_zero()).then_some(left)
    }
}

/// A connection that [`Bans`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the peer is banned")]
pub struct PeerBanned;

/// The wall clock of this host in Unix milliseconds, for [`BanFile`] only.
fn unix_ms() -> u64 {
    u64::try_from(ipc::hello::system_ms()).unwrap_or(u64::MAX)
}

/// The banned peers, and the refusal of their connections (see the module docs).
#[derive(Default)]
pub struct Bans {
    bans: HashMap<PeerId, Ban>,
    /// The static peers.
    exempt: HashSet<PeerId>,
}

impl Bans {
    /// `bans`, without those that ended and those of the `exempt` peers, which are never banned.
    #[must_use]
    pub fn new(bans: Vec<Ban>, exempt: HashSet<PeerId>) -> Self {
        let mut held = Self {
            exempt,
            ..Self::default()
        };
        for ban in bans {
            held.insert(ban);
        }
        held
    }

    /// Bans `peer` for [`BAN_DURATION`] from now. False for an exempt peer, which is not banned.
    pub fn ban(&mut self, peer: PeerId, ip: Option<IpAddr>, reason: String) -> bool {
        let until = Instant::now() + BAN_DURATION;
        self.insert(Ban {
            peer,
            ip,
            until,
            reason,
        })
    }

    /// Holds `ban`, and drops the bans that ended, this one too if it did.
    fn insert(&mut self, ban: Ban) -> bool {
        let (peer, now) = (ban.peer, Instant::now());
        if self.is_exempt(&peer) {
            return false;
        }
        self.bans.insert(peer, ban);
        self.bans.retain(|_, held| held.remaining(now).is_some());
        if self.bans.len() > MAX_BANS {
            if let Some(out) = self.makes_room(&peer) {
                self.bans.remove(&out);
            }
        }
        true
    }

    /// The peer whose ban makes room for that of `new` (see the module docs), never `new` itself.
    fn makes_room(&self, new: &PeerId) -> Option<PeerId> {
        let subnet = |ban: &Ban| ban.ip.map(|ip| AnswerPrefixes::default().bucket(ip));
        let mut held: HashMap<_, usize> = HashMap::new();
        for ban in self.bans.values() {
            *held.entry(subnet(ban)).or_default() += 1;
        }
        let others = self.bans.values().filter(|ban| ban.peer != *new);
        others
            .min_by_key(|ban| (Reverse(held[&subnet(ban)]), ban.until, ban.peer))
            .map(|ban| ban.peer)
    }

    /// Whether `peer` is a static peer, which is never banned.
    #[must_use]
    pub fn is_exempt(&self, peer: &PeerId) -> bool {
        self.exempt.contains(peer)
    }

    /// Whether `peer` is banned now.
    #[must_use]
    pub fn is_banned(&self, peer: &PeerId) -> bool {
        let now = Instant::now();
        let ban = self.bans.get(peer);
        ban.is_some_and(|ban| ban.remaining(now).is_some())
    }

    /// The bans that did not end, the first to end first.
    #[must_use]
    pub fn active(&self) -> Vec<Ban> {
        let now = Instant::now();
        let mut active: Vec<Ban> = self.bans.values().cloned().collect();
        active.retain(|ban| ban.remaining(now).is_some());
        active.sort_by_key(|ban| (ban.until, ban.peer));
        active
    }

    fn check(&self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if self.is_banned(peer) {
            tracing::debug!(%peer, "a connection of a banned peer is refused");
            return Err(ConnectionDenied::new(PeerBanned));
        }
        Ok(())
    }
}

impl NetworkBehaviour for Bans {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(&peer)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if let Some(peer) = peer {
            self.check(&peer)?;
        }
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(&peer)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

/// [`BANS_FILE`] as written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    bans: Vec<StoredBan>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBan {
    peer_id: String,
    ip: Option<IpAddr>,
    until_unix_ms: u64,
    reason: String,
}

/// The bans on disk: [`BANS_FILE`] in cl-p2p's state directory, replaced as a whole.
#[derive(Debug, Clone)]
pub struct BanFile(pub(crate) AtomicFile);

impl BanFile {
    /// The file in `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self(AtomicFile::new(state_dir, BANS_FILE))
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }

    /// The bans written last that did not end; none if there is no file.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or is not a list of bans within its limits
    /// ([`io::ErrorKind::InvalidData`]).
    pub fn load(&self) -> io::Result<Vec<Ban>> {
        let bytes = self.0.read(MAX_FILE_BYTES)?;
        bytes.map_or(Ok(Vec::new()), |bytes| decode(&bytes, unix_ms()))
    }

    /// Replaces the bans on disk with `bans`.
    ///
    /// # Errors
    ///
    /// The file could not be written; the one before is still there.
    pub fn save(&self, bans: &[Ban]) -> io::Result<()> {
        self.0.write(&encode(bans, unix_ms())?)
    }
}

/// The content of the file for those of `bans` that did not end, when the wall clock is at `wall_ms`.
fn encode(bans: &[Ban], wall_ms: u64) -> io::Result<Vec<u8>> {
    let now = Instant::now();
    let ban = |ban: &Ban| {
        let left = ban.remaining(now)?.as_millis() as u64;
        Some(StoredBan {
            peer_id: ban.peer.to_base58(),
            ip: ban.ip,
            until_unix_ms: wall_ms.saturating_add(left),
            reason: ban.reason.clone(),
        })
    };
    let stored = Stored {
        version: VERSION,
        bans: bans.iter().filter_map(ban).collect(),
    };
    Ok(serde_json::to_vec(&stored)?)
}

/// The bans of `bytes` that did not end when the wall clock is at `wall_ms`.
fn decode(bytes: &[u8], wall_ms: u64) -> io::Result<Vec<Ban>> {
    let now = Instant::now();
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    let stored: Stored =
        serde_json::from_slice(bytes).map_err(|e| invalid(format!("not a ban list: {e}")))?;
    if stored.version != VERSION || stored.bans.len() > MAX_BANS {
        let (version, bans) = (stored.version, stored.bans.len());
        return Err(invalid(format!("version {version}, {bans} bans")));
    }
    let mut bans = Vec::new();
    for ban in stored.bans {
        let peer = ban.peer_id.parse();
        let peer = peer.map_err(|e| invalid(format!("a peer ID: {e}")))?;
        if ban.reason.len() > MAX_REASON_BYTES {
            return Err(invalid(format!("the reason for {peer} is too long")));
        }
        let left = Duration::from_millis(ban.until_unix_ms.saturating_sub(wall_ms));
        bans.push(Ban {
            peer,
            ip: ban.ip,
            until: now + left.min(BAN_DURATION),
            reason: ban.reason,
        });
    }
    bans.retain(|ban| ban.remaining(now).is_some());
    Ok(bans)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;
    const DAY_MS: u64 = 86_400_000;
    const MS: Duration = Duration::from_millis(1);

    fn ban(left: Duration) -> Ban {
        Ban {
            peer: PeerId::random(),
            ip: Some("203.0.113.7".parse().unwrap()),
            until: Instant::now() + left,
            reason: "wrong_parent".into(),
        }
    }

    fn peers(bans: &[Ban]) -> Vec<PeerId> {
        bans.iter().map(|ban| ban.peer).collect()
    }

    /// A save that fails, or a crash in one, leaves the previous list intact: no write goes to
    /// the list in place (its inode keeps the old content), and a temporary file that a crash
    /// left is not read. The next save works over it.
    #[test]
    fn atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = BanFile::new(dir.path());
        assert_eq!(file.load().unwrap(), [], "no file yet");
        let old = [ban(BAN_DURATION)];
        let new = [ban(BAN_DURATION / 2), ban(BAN_DURATION)];
        let on_disk = || peers(&file.load().unwrap());
        file.save(&old).unwrap();
        let (inode, tmp) = (dir.path().join("inode"), dir.path().join("bans.json.tmp"));
        std::fs::hard_link(file.path(), &inode).unwrap();
        let before = std::fs::read(&inode).unwrap();

        std::fs::create_dir(&tmp).unwrap();
        assert!(file.save(&new).is_err(), "no temporary file, no save");
        assert_eq!(on_disk(), peers(&old));
        std::fs::remove_dir(&tmp).unwrap();
        std::fs::write(&tmp, &encode(&new, NOW).unwrap()[..40]).unwrap();
        assert_eq!(on_disk(), peers(&old));

        file.save(&new).unwrap();
        assert_eq!(on_disk(), peers(&new));
        assert_eq!(std::fs::read(&inode).unwrap(), before, "written in place");
        assert!(!tmp.exists());
    }

    /// The longest list that we write is read again. A file past a limit, or with something that
    /// we do not write, is refused.
    #[test]
    fn a_file_that_is_not_a_ban_list_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = BanFile::new(dir.path());
        let longest = || Ban {
            ip: Some("2001:db8:1111:2222:3333:4444:5555:6666".parse().unwrap()),
            reason: "\u{1}".repeat(MAX_REASON_BYTES),
            ..ban(BAN_DURATION)
        };
        let mut many: Vec<Ban> = (0..MAX_BANS).map(|_| longest()).collect();
        file.save(&many).unwrap();
        assert_eq!(file.load().unwrap().len(), MAX_BANS);
        many.push(longest());
        let mut long = ban(BAN_DURATION);
        long.reason = "a".repeat(MAX_REASON_BYTES + 1);
        let text = |bans: &[Ban]| String::from_utf8(encode(bans, unix_ms()).unwrap()).unwrap();
        let padded = text(&[]) + &" ".repeat(MAX_FILE_BYTES as usize);
        let one = text(&[ban(BAN_DURATION)]);
        for (what, text) in [
            ("cut", one[..40].into()),
            ("version", one.replace(":1,\"bans\"", ":2,\"bans\"")),
            ("peer ID", one.replace("\"peer_id\":\"", "\"peer_id\":\"0")),
            ("field", one.replace("\"bans\"", "\"x\":1,\"bans\"")),
            ("field of a ban", one.replace("\"ip\"", "\"x\":1,\"ip\"")),
            ("reason", text(&[long])),
            ("bans", text(&many)),
            ("size", padded),
        ] {
            std::fs::write(file.path(), text).unwrap();
            let kind = file.load().map_err(|e| e.kind()).map(|bans| bans.len());
            assert_eq!(kind, Err(io::ErrorKind::InvalidData), "{what}");
        }
    }

    /// The bans that ended are dropped when the list is loaded: at their end, not before it. A
    /// ban of a static peer is dropped too. A loaded ban then ends on time.
    #[tokio::test(start_paused = true)]
    async fn expired_dropped() {
        let [ending, running, last, fixed] = [MS, MS * 2, BAN_DURATION, BAN_DURATION].map(ban);
        let all = [&ending, &running, &last, &fixed].map(Ban::clone);
        let bytes = encode(&all, NOW).unwrap();
        let left = decode(&bytes, NOW + 1).unwrap();
        assert_eq!(left.len(), 3, "dropped, not only hidden");
        let mut bans = Bans::new(left, HashSet::from([fixed.peer]));
        assert_eq!(peers(&bans.active()), [running.peer, last.peer]);
        assert!(!bans.ban(fixed.peer, None, String::new()) && !bans.is_banned(&fixed.peer));
        tokio::time::advance(MS).await;
        assert_eq!(peers(&bans.active()), [last.peer]);
        assert!(!bans.is_banned(&running.peer));
        let late = decode(&encode(&all, u64::MAX).unwrap(), NOW).unwrap();
        let written = [running.peer, last.peer, fixed.peer];
        assert_eq!(peers(&late), written, "only `ending` ended");
        bans.ban(ending.peer, None, String::new());
        assert_eq!(bans.bans.len(), 2, "dropped at the next ban");
        tokio::time::advance(BAN_DURATION - MS * 3).await;
        assert!(bans.is_banned(&last.peer));
        tokio::time::advance(MS).await;
        assert!(!bans.is_banned(&last.peer));
    }

    /// The wall clock stepped back by a day since a full list was written: no ban gets longer than
    /// a new one, and a new ban holds, also when all of them end with it.
    #[tokio::test(start_paused = true)]
    async fn a_clock_step_lengthens_no_ban_and_drops_no_new_one() {
        let mut full: Vec<Ban> = (0..=MAX_BANS).map(|_| ban(BAN_DURATION)).collect();
        full.sort_by_key(|ban| ban.peer);
        let new = full.remove(0);
        let bytes = encode(&full, NOW).unwrap();
        let mut bans = Bans::new(decode(&bytes, NOW - DAY_MS).unwrap(), HashSet::new());
        assert!(bans.ban(new.peer, new.ip, new.reason));
        assert!(bans.is_banned(&new.peer), "the new ban pushed itself out");
        let active = bans.active();
        assert_eq!(active.len(), MAX_BANS);
        let until = Instant::now() + BAN_DURATION;
        assert!(active.iter().all(|ban| ban.until == until));
    }

    /// A banned peer is refused both ways, another one is not, and the ban ends on time.
    #[tokio::test(start_paused = true)]
    async fn a_banned_peer_is_refused_both_ways_until_the_ban_ends() {
        let mut bans = Bans::default();
        let (banned, other) = (PeerId::random(), PeerId::random());
        assert!(bans.ban(banned, None, "invalid_kzg".into()));
        let addr: Multiaddr = "/ip4/203.0.113.7/tcp/9000".parse().unwrap();
        let id = ConnectionId::new_unchecked(1);
        let mut refused = |peer: PeerId| {
            let dialer = Endpoint::Dialer;
            let tries = [
                bans.handle_established_inbound_connection(id, peer, &addr, &addr)
                    .map(drop),
                bans.handle_pending_outbound_connection(id, Some(peer), &[], dialer)
                    .map(drop),
                bans.handle_established_outbound_connection(id, peer, &addr, dialer, PortUse::New)
                    .map(drop),
            ];
            tries.map(|tried| match tried {
                Ok(()) => false,
                Err(denied) => denied.downcast::<PeerBanned>().is_ok(),
            })
        };
        assert_eq!(refused(banned), [true; 3]);
        assert_eq!(refused(other), [false; 3]);
        tokio::time::advance(BAN_DURATION - MS).await;
        assert_eq!(refused(banned), [true; 3]);
        tokio::time::advance(MS).await;
        assert_eq!(refused(banned), [false; 3]);
    }

    /// A full list: more bans of one /24 or /48 push out the first to end of that subnet, and not
    /// the ban of another subnet, the first to end of all. It goes when each ban is alone in its
    /// subnet, which takes [`MAX_BANS`] other subnets.
    #[tokio::test(start_paused = true)]
    async fn a_full_list_drops_a_ban_of_the_most_crowded_subnet() {
        let one_v4 = |n: usize| format!("203.0.113.{}", n % 256);
        let one_v6 = |n: usize| format!("2001:db8:1:{n:x}::1");
        let many = |n: usize| format!("10.{}.{}.1", n / 256, n % 256);
        let cases: [(&dyn Fn(usize) -> String, bool); 3] =
            [(&one_v4, true), (&one_v6, true), (&many, false)];
        for (ip, stays) in cases {
            let mut bans = Bans::default();
            let mut add = async |ip: String| {
                tokio::time::advance(MS).await;
                let peer = PeerId::random();
                assert!(bans.ban(peer, Some(ip.parse().unwrap()), String::new()));
                (peer, bans.active())
            };
            let (real, _) = add("198.51.100.1".into()).await;
            let (first, _) = add(ip(0)).await;
            for n in 1..MAX_BANS - 1 {
                let (_, active) = add(ip(n)).await;
                assert_eq!(active.len(), n + 2);
            }
            let (last, active) = add(ip(MAX_BANS - 1)).await;
            assert_eq!(active.len(), MAX_BANS);
            let held = [real, first, last].map(|p| active.iter().any(|ban| ban.peer == p));
            assert_eq!(held, [stays, !stays, true], "{}", ip(0));
        }
    }
}

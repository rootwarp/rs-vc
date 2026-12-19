//! The cap on the peers of one autonomous system (AS): [`AsnTable`], which gives the AS number of
//! an address from a pinned file, and [`AsnCaps`], which refuses the connections over the cap.
//!
//! - **The table**: a prefix-to-AS snapshot in the RouteViews pfx2as format. Each line is
//!   `<prefix> <length> <origin>`, of IPv4 or IPv6, in any order. An origin of more than one AS
//!   (`701_702`, or a set `701,702`) counts as its first. AS 0 is no AS. [`AsnTable::load`] refuses
//!   a file whose sha256 is not the configured one, and parses the bytes that it hashes, line by
//!   line. There is no lookup over the network.
//! - **Its memory**: at most [`TABLE_BYTES`], and [`LOAD_BYTES`] while it is read. That is at the
//!   start, before the swarm holds anything.
//! - **The bucket** ([`AsnTable::bucket`]): the AS of the longest prefix that holds the address. An
//!   address without one counts in its own IPv4 /24 or IPv6 /48 ([`AnswerPrefixes`], the blocks of
//!   the dial slots, the bans and the column answers).
//! - **The limits** ([`AsnLimits`]): 25 % of the connection slots and 25 % of our dial slots
//!   \[est\]. They are a share of the slots and not of the peers connected now, because the first
//!   peer is always 100 % of those.
//! - **The check**: an inbound connection when it is established, and a dial before it starts. A
//!   dial counts until it fails (the swarm tells each failure as a `DialFailure`, a dial that another
//!   behaviour denies too), so the dials that run at the same time cannot pass the limit
//!   together. It counts in the bucket of each of its addresses, because libp2p can try them all.
//! - The static peers are the operator's choice: they are neither refused nor counted.

use crate::rpc::answer_bucket::{remote_ip, AnswerBucket, AnswerPrefixes};
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::{Context, Poll};

/// The share of the slots that the peers of one AS hold at most, in percent \[est\].
pub const MAX_ASN_SHARE_PCT: usize = 25;

/// The longest table file read \[est\]: about twice the IPv4 and IPv6 routes of today.
pub const MAX_TABLE_BYTES: u64 = 64 << 20;

/// The longest line read.
const MAX_LINE_BYTES: u64 = 4096;

/// The most IPv4 prefixes of a file \[est\]: about 1.05 million routes today.
pub const MAX_V4_PREFIXES: usize = 1_830_000;

/// The most IPv6 prefixes of a file \[est\]: about 250,000 routes today.
pub const MAX_V6_PREFIXES: usize = 550_000;

/// The most ranges that one prefix makes: one from its start, and one after its end.
const RANGES_PER_PREFIX: usize = 2;

/// The most IPv4 ranges of a table: what [`MAX_V4_PREFIXES`] can make.
pub const MAX_V4_RANGES: usize = RANGES_PER_PREFIX * MAX_V4_PREFIXES;

/// The most IPv6 ranges of a table: what [`MAX_V6_PREFIXES`] can make.
pub const MAX_V6_RANGES: usize = RANGES_PER_PREFIX * MAX_V6_PREFIXES;

/// The most bytes of the IPv4 ranges: the start and the AS of each.
const V4_BYTES: usize = MAX_V4_RANGES * (size_of::<u32>() + AS_BYTES);

/// The most bytes of the IPv6 ranges.
const V6_BYTES: usize = MAX_V6_RANGES * (size_of::<u128>() + AS_BYTES);

/// The most bytes of a table, a row of the table at
/// [`MAX_COLUMN_BYTES`](crate::rpc::by_root::MAX_COLUMN_BYTES). The limits of the prefixes are
/// rounded down from the largest ones that keep the sum there at 1,000 MiB.
pub const TABLE_BYTES: usize = V4_BYTES + V6_BYTES;

/// The most bytes that [`AsnTable::load`] holds, the largest of its three steps:
///
/// - the read: the prefixes of both families. A vector that grows has a capacity of a power of two,
///   and its old half while it is copied.
/// - the IPv4 ranges, from the prefixes of both families. The ranges do not grow.
/// - the IPv6 ranges, next to the IPv4 ranges and the IPv6 prefixes.
pub const LOAD_BYTES: usize = {
    let v4 = MAX_V4_PREFIXES.next_power_of_two() * size_of::<Prefix<u32>>();
    let v6 = MAX_V6_PREFIXES.next_power_of_two() * size_of::<Prefix<u128>>();
    let read = v4 + v6 + if v4 > v6 { v4 / 2 } else { v6 / 2 };
    let ranges = V4_BYTES + v6 + if v4 > V6_BYTES { v4 } else { V6_BYTES };
    if read > ranges {
        read
    } else {
        ranges
    }
};

/// The bytes of an AS number.
const AS_BYTES: usize = size_of::<u32>();

/// The AS number of an address without an AS: no AS can have it (RFC 7607).
const NO_AS: u32 = 0;

/// Why a table file was refused.
#[derive(Debug, thiserror::Error)]
pub enum AsnTableError {
    /// The file cannot be read, is a symlink, or is not text.
    #[error("cannot read the file: {0}")]
    Read(#[from] io::Error),
    /// The path names a directory, a FIFO or a device.
    #[error("not a regular file")]
    NotRegular,
    /// The file is longer than [`MAX_TABLE_BYTES`].
    #[error("the file is longer than {MAX_TABLE_BYTES} bytes")]
    TooLarge,
    /// The file is not the pinned one. The sha256 that it has is not told: the text goes to the log.
    #[error("the sha256 of the file is not the configured one")]
    Digest,
    /// A line is not a prefix, its length and its origin.
    #[error("line {0}: want <prefix> <length> <origin>")]
    Line(usize),
    /// The file has no line.
    #[error("the file has no prefix")]
    Empty,
    /// The file has more prefixes or ranges of one family than the limit.
    #[error("more than {0} prefixes or ranges of one address family")]
    TooMany(usize),
}

/// A table file, and the sha256 that pins it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTable {
    /// The file.
    pub path: PathBuf,
    /// Its sha256.
    pub sha256: [u8; 32],
}

/// A prefix of one family.
struct Prefix<A> {
    first: A,
    asn: u32,
    len: u8,
}

/// The prefixes of a file.
#[derive(Default)]
struct Prefixes {
    v4: Vec<Prefix<u32>>,
    v6: Vec<Prefix<u128>>,
}

/// The lowest `bits` bits.
fn host_mask(bits: u32) -> u128 {
    u128::MAX.checked_shr(128 - bits).unwrap_or(0)
}

impl Prefixes {
    fn read(reader: &mut impl BufRead) -> Result<Self, AsnTableError> {
        let (mut read, mut line) = (Self::default(), String::new());
        for n in 1.. {
            line.clear();
            let bytes = reader.by_ref().take(MAX_LINE_BYTES).read_line(&mut line)?;
            if bytes == 0 {
                break;
            }
            let cut = bytes as u64 == MAX_LINE_BYTES && !line.ends_with('\n');
            if cut || read.add(&line).is_none() {
                return Err(AsnTableError::Line(n));
            }
            for (held, most) in [
                (read.v4.len(), MAX_V4_PREFIXES),
                (read.v6.len(), MAX_V6_PREFIXES),
            ] {
                if held > most {
                    return Err(AsnTableError::TooMany(most));
                }
            }
        }
        if read.v4.is_empty() && read.v6.is_empty() {
            return Err(AsnTableError::Empty);
        }
        Ok(read)
    }

    /// Adds the prefix of `line`. `None`, and nothing is added, if it has another form. Each AS of
    /// the origin must be a number.
    fn add(&mut self, line: &str) -> Option<()> {
        let mut fields = line.split_ascii_whitespace();
        let ip: IpAddr = fields.next()?.parse().ok()?;
        let len: u8 = fields.next()?.parse().ok()?;
        let origins = fields.next()?.split(['_', ',']);
        let mut origins = origins.map(|origin| origin.parse::<u32>().ok());
        let asn = origins.next()??;
        if origins.any(|origin| origin.is_none()) || fields.next().is_some() {
            return None;
        }
        match ip {
            IpAddr::V4(ip) => {
                let host = host_mask(u32::BITS.checked_sub(len.into())?);
                let first = u32::try_from(u128::from(u32::from(ip)) & !host).ok()?;
                self.v4.push(Prefix { first, asn, len });
            }
            IpAddr::V6(ip) => {
                let host = host_mask(u128::BITS.checked_sub(len.into())?);
                let first = u128::from(ip) & !host;
                self.v6.push(Prefix { first, asn, len });
            }
        }
        Some(())
    }
}

/// The addresses of one family in ranges, sorted: each from its start to the start of the next,
/// with the AS of the longest prefix there, or [`NO_AS`].
#[derive(Clone, PartialEq, Eq)]
struct Ranges<A> {
    starts: Vec<A>,
    asns: Vec<u32>,
}

impl<A: Ord + Copy + Into<u128> + TryFrom<u128>> Ranges<A> {
    /// The ranges of `prefixes` of addresses of `width` bits, at most `most`. Of two equal prefixes
    /// the one with the lower AS number counts.
    fn new(mut prefixes: Vec<Prefix<A>>, width: u32, most: usize) -> Result<Self, AsnTableError> {
        // A prefix comes after each prefix that holds it. Both calls work in place.
        prefixes.sort_unstable_by_key(|p| (p.first, p.len, p.asn));
        prefixes.dedup_by_key(|p| (p.first, p.len));
        let capacity = most.min(RANGES_PER_PREFIX * prefixes.len());
        let mut ranges = Self {
            starts: Vec::with_capacity(capacity),
            asns: Vec::with_capacity(capacity),
        };
        // The last address and the AS of the prefixes that hold the current one, the longest last.
        let mut open: Vec<(u128, u32)> = Vec::new();
        for prefix in prefixes {
            let first: u128 = prefix.first.into();
            let last = first | host_mask(width - u32::from(prefix.len));
            ranges.close(&mut open, Some(first), most)?;
            ranges.start(first, prefix.asn, most)?;
            open.push((last, prefix.asn));
        }
        ranges.close(&mut open, None, most)?;
        ranges.starts.shrink_to_fit();
        ranges.asns.shrink_to_fit();
        Ok(ranges)
    }

    /// Ends the `open` prefixes that end before `next`, or all. After each one the prefix around it
    /// goes on.
    fn close(
        &mut self,
        open: &mut Vec<(u128, u32)>,
        next: Option<u128>,
        most: usize,
    ) -> Result<(), AsnTableError> {
        while let Some(&(last, _)) = open.last() {
            if next.is_some_and(|next| next <= last) {
                break;
            }
            open.pop();
            if let Some(after) = last.checked_add(1) {
                let around = open.last().map_or(NO_AS, |&(_, asn)| asn);
                self.start(after, around, most)?;
            }
        }
        Ok(())
    }

    /// From `at` on the AS is `asn`. Past the last address of the family there is nothing. A range
    /// past `most` is refused.
    fn start(&mut self, at: u128, asn: u32, most: usize) -> Result<(), AsnTableError> {
        let Ok(at) = A::try_from(at) else {
            return Ok(());
        };
        if self.starts.last() == Some(&at) {
            self.starts.pop();
            self.asns.pop();
        }
        if self.asns.last().copied().unwrap_or(NO_AS) != asn {
            if self.starts.len() >= most {
                return Err(AsnTableError::TooMany(most));
            }
            self.starts.push(at);
            self.asns.push(asn);
        }
        Ok(())
    }

    fn asn(&self, ip: A) -> Option<u32> {
        let after = self.starts.partition_point(|&start| start <= ip);
        let asn = self.asns[after.checked_sub(1)?];
        (asn != NO_AS).then_some(asn)
    }
}

/// The AS number of each routed prefix (see the module docs).
#[derive(Clone, PartialEq, Eq)]
pub struct AsnTable {
    v4: Ranges<u32>,
    v6: Ranges<u128>,
}

impl std::fmt::Debug for AsnTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsnTable")
            .field("v4_ranges", &self.v4.starts.len())
            .field("v6_ranges", &self.v6.starts.len())
            .finish()
    }
}

/// A reader that hashes what is read through it.
struct Hashed<R> {
    inner: R,
    sha256: Sha256,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bytes = self.inner.read(buf)?;
        self.sha256.update(&buf[..bytes]);
        Ok(bytes)
    }
}

/// Opens the regular file at `path`, as the key file of m2a-session is opened: a path that names a
/// symlink is refused, and a FIFO is refused and does not block the start. A file that is too large
/// is refused before it is read.
fn open(path: &Path) -> Result<File, AsnTableError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(io::Error::from)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(AsnTableError::NotRegular);
    }
    if meta.len() > MAX_TABLE_BYTES {
        return Err(AsnTableError::TooLarge);
    }
    Ok(file)
}

/// What the peers of one AS are counted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AsnBucket {
    /// An AS number.
    Asn(u32),
    /// The subnet of an address without an AS.
    Subnet(AnswerBucket),
}

impl AsnTable {
    /// The table in the file at `path`, whose sha256 must be `expected_sha256`. It blocks for the
    /// time of the read.
    ///
    /// # Errors
    ///
    /// [`AsnTableError`]. A file with another sha256 gives [`AsnTableError::Digest`], whatever its
    /// lines are.
    pub fn load(path: &Path, expected_sha256: &[u8; 32]) -> Result<Self, AsnTableError> {
        let mut reader = BufReader::new(Hashed {
            inner: open(path)?.take(MAX_TABLE_BYTES + 1),
            sha256: Sha256::new(),
        });
        let prefixes = Prefixes::read(&mut reader);
        // The lines after a bad one are hashed too.
        io::copy(&mut reader, &mut io::sink())?;
        let Hashed { inner, sha256 } = reader.into_inner();
        // The file can grow after the look at its length.
        if inner.limit() == 0 {
            return Err(AsnTableError::TooLarge);
        }
        let actual: [u8; 32] = sha256.finalize().into();
        if actual != *expected_sha256 {
            return Err(AsnTableError::Digest);
        }
        Self::new(prefixes?)
    }

    fn new(Prefixes { v4, v6 }: Prefixes) -> Result<Self, AsnTableError> {
        Ok(Self {
            v4: Ranges::new(v4, u32::BITS, MAX_V4_RANGES)?,
            v6: Ranges::new(v6, u128::BITS, MAX_V6_RANGES)?,
        })
    }

    /// The AS of the longest prefix that holds `ip`. An IPv4-mapped IPv6 address is its IPv4
    /// address.
    #[must_use]
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.v4.asn(u32::from(ip)),
            IpAddr::V6(ip) => self.v6.asn(u128::from(ip)),
        }
    }

    /// What a peer at `ip` is counted in.
    #[must_use]
    pub fn bucket(&self, ip: IpAddr) -> AsnBucket {
        match self.asn(ip) {
            Some(asn) => AsnBucket::Asn(asn),
            None => AsnBucket::Subnet(AnswerPrefixes::default().bucket(ip)),
        }
    }
}

/// The most peers of one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsnLimits {
    /// Connected either way or dialled.
    pub total: usize,
    /// Connected through a dial of ours or dialled.
    pub outbound: usize,
}

impl AsnLimits {
    /// [`MAX_ASN_SHARE_PCT`] of `total` connection slots and of `outbound` dial slots, 1 at least:
    /// a limit of 0 would refuse every peer.
    #[must_use]
    pub fn share_of(total: usize, outbound: usize) -> Self {
        let share = |slots: usize| (slots * MAX_ASN_SHARE_PCT / 100).max(1);
        Self {
            total: share(total),
            outbound: share(outbound),
        }
    }
}

/// A connection that [`AsnCaps`] refused, with the limit that it would pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AsnCapExceeded {
    /// [`AsnLimits::total`].
    #[error("at most {0} peers of one AS are allowed")]
    Total(usize),
    /// [`AsnLimits::outbound`].
    #[error("at most {0} outbound peers of one AS are allowed")]
    Outbound(usize),
}

/// A connection or a dial that counts.
#[derive(Debug)]
struct Held {
    buckets: Vec<AsnBucket>,
    outbound: bool,
}

#[derive(Debug)]
struct Cap {
    table: Arc<AsnTable>,
    limits: AsnLimits,
    /// The static peers.
    exempt: HashSet<PeerId>,
    held: HashMap<ConnectionId, Held>,
}

impl Cap {
    /// The buckets of `addrs`, each once. An address that starts with no IP has none.
    fn buckets(&self, addrs: &[Multiaddr]) -> Vec<AsnBucket> {
        let mut buckets = Vec::new();
        for ip in addrs.iter().filter_map(remote_ip) {
            let bucket = self.table.bucket(ip);
            if !buckets.contains(&bucket) {
                buckets.push(bucket);
            }
        }
        buckets
    }

    /// Whether each of `buckets` has room for one more peer, next to the connections and the dials
    /// that count and to the `planned` dials.
    fn check(
        &self,
        buckets: &[AsnBucket],
        outbound: bool,
        planned: &[AsnBucket],
    ) -> Result<(), AsnCapExceeded> {
        for bucket in buckets {
            let planned = planned.iter().filter(|b| *b == bucket).count();
            let (mut total, mut dials) = (planned, planned);
            for held in self.held.values().filter(|h| h.buckets.contains(bucket)) {
                total += 1;
                dials += usize::from(held.outbound);
            }
            if total >= self.limits.total {
                return Err(AsnCapExceeded::Total(self.limits.total));
            }
            if outbound && dials >= self.limits.outbound {
                return Err(AsnCapExceeded::Outbound(self.limits.outbound));
            }
        }
        Ok(())
    }
}

/// Refuses the connections that put one AS over its limits (see the module docs). The default has no
/// table and refuses nothing.
#[derive(Debug, Default)]
pub struct AsnCaps(Option<Cap>);

impl AsnCaps {
    /// The cap of `limits` with the AS numbers of `table`, for every peer that is not `exempt`.
    /// It counts the connections from now on.
    #[must_use]
    pub fn new(table: Arc<AsnTable>, limits: AsnLimits, exempt: HashSet<PeerId>) -> Self {
        Self(Some(Cap {
            table,
            limits,
            exempt,
            held: HashMap::new(),
        }))
    }

    /// The limits; `None` when the cap is off.
    #[must_use]
    pub fn limits(&self) -> Option<AsnLimits> {
        self.0.as_ref().map(|cap| cap.limits)
    }

    /// What a peer at `addrs` is counted in; nothing when the cap is off.
    #[must_use]
    pub fn buckets(&self, addrs: &[Multiaddr]) -> Vec<AsnBucket> {
        self.0
            .as_ref()
            .map_or_else(Vec::new, |cap| cap.buckets(addrs))
    }

    /// The room for the next dials.
    #[must_use]
    pub fn room(&self) -> DialRoom<'_> {
        DialRoom {
            cap: self.0.as_ref(),
            planned: Vec::new(),
        }
    }
}

/// The room that [`AsnCaps`] has for a batch of dials that did not start yet.
#[derive(Debug)]
pub struct DialRoom<'a> {
    cap: Option<&'a Cap>,
    planned: Vec<AsnBucket>,
}

impl DialRoom<'_> {
    /// Takes the room for one dial to `addrs`. False, and nothing is taken, if there is none.
    pub fn take(&mut self, addrs: &[Multiaddr]) -> bool {
        let Some(cap) = self.cap else {
            return true;
        };
        let buckets = cap.buckets(addrs);
        let fits = cap.check(&buckets, true, &self.planned).is_ok();
        if fits {
            self.planned.extend(buckets);
        }
        fits
    }
}

/// `refused` as the swarm takes it.
fn denied(refused: AsnCapExceeded) -> ConnectionDenied {
    tracing::debug!(%refused, "a connection over the cap of its AS is refused");
    ConnectionDenied::new(refused)
}

impl NetworkBehaviour for AsnCaps {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if let Some(cap) = self.0.as_ref().filter(|cap| !cap.exempt.contains(&peer)) {
            let buckets = cap.buckets(std::slice::from_ref(remote));
            cap.check(&buckets, false, &[]).map_err(denied)?;
        }
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: Option<PeerId>,
        addrs: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let Some(cap) = &mut self.0 else {
            return Ok(Vec::new());
        };
        if !peer.is_some_and(|peer| cap.exempt.contains(&peer)) {
            let buckets = cap.buckets(addrs);
            cap.check(&buckets, true, &[]).map_err(denied)?;
            let held = Held {
                buckets,
                outbound: true,
            };
            cap.held.insert(connection, held);
        }
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        let Some(cap) = &mut self.0 else {
            return;
        };
        match event {
            FromSwarm::ConnectionEstablished(c) => {
                // The dial ends here: from now on only the address that connected counts.
                cap.held.remove(&c.connection_id);
                if !cap.exempt.contains(&c.peer_id) {
                    let remote = c.endpoint.get_remote_address();
                    let held = Held {
                        buckets: cap.buckets(std::slice::from_ref(remote)),
                        outbound: c.endpoint.is_dialer(),
                    };
                    cap.held.insert(c.connection_id, held);
                }
            }
            FromSwarm::ConnectionClosed(c) => {
                cap.held.remove(&c.connection_id);
            }
            FromSwarm::DialFailure(f) => {
                cap.held.remove(&f.connection_id);
            }
            _ => {}
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::core::ConnectedPoint;
    use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished, DialFailure};
    use libp2p::swarm::DialError;
    use proptest::prelude::*;
    use std::cmp::Reverse;

    /// Three AS: 64500 and 64501 with IPv4 and IPv6, and 64502 inside a prefix of 64500.
    const THREE: &str = "198.51.0.0\t16\t64500\n\
                         203.0.113.0\t24\t64501_64510\n\
                         198.51.100.0\t24\t64502\n\
                         2001:db8::\t32\t64500\n\
                         2001:db8:1::\t48\t64501,64511\n";

    fn parse(mut text: &[u8]) -> Result<AsnTable, AsnTableError> {
        AsnTable::new(Prefixes::read(&mut text)?)
    }

    fn table() -> Arc<AsnTable> {
        Arc::new(parse(THREE.as_bytes()).unwrap())
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn addr(ip: IpAddr) -> Multiaddr {
        Multiaddr::from(ip).with(libp2p::multiaddr::Protocol::Tcp(9000))
    }

    #[test]
    fn the_longest_prefix_gives_the_asn() {
        let table = table();
        for (text, want) in [
            ("198.50.255.255", None),
            ("198.51.0.0", Some(64500)),
            ("198.51.99.255", Some(64500)),
            ("198.51.100.0", Some(64502)),
            ("198.51.100.255", Some(64502)),
            ("198.51.101.0", Some(64500)),
            ("198.51.255.255", Some(64500)),
            ("198.52.0.0", None),
            // The first of several origins.
            ("203.0.113.9", Some(64501)),
            ("::ffff:203.0.113.9", Some(64501)),
            ("2001:db8::1", Some(64500)),
            ("2001:db8:1:ffff::1", Some(64501)),
            ("2001:db8:2::", Some(64500)),
            ("2001:db9::", None),
            ("::", None),
        ] {
            assert_eq!(table.asn(ip(text)), want, "{text}");
        }
        // Up to the last address of a family, and the whole family.
        let edges = "255.255.255.0 24 1\n0.0.0.0 0 2\nffff:: 16 3\n::1 128 4\n10.0.0.0 8 0";
        let table = parse(edges.as_bytes()).unwrap();
        for (text, want) in [
            ("255.255.255.255", Some(1)),
            ("255.255.254.255", Some(2)),
            ("0.0.0.0", Some(2)),
            // AS 0 is no AS.
            ("10.0.0.1", None),
            ("11.0.0.0", Some(2)),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Some(3)),
            ("::1", Some(4)),
            ("::2", None),
        ] {
            assert_eq!(table.asn(ip(text)), want, "{text}");
        }
    }

    proptest! {
        /// The ranges give the same AS as a search through all prefixes, nested and equal ones
        /// too. Of two equal prefixes the one with the lower AS number counts.
        #[test]
        fn the_ranges_agree_with_a_search(
            prefixes in prop::collection::vec((any::<u8>(), 0u32..=8, 1u32..5), 1..24)
        ) {
            let lines: Vec<String> =
                prefixes.iter().map(|(net, len, asn)| format!("{net}.0.0.0 {len} {asn}")).collect();
            let table = parse(lines.join("\n").as_bytes()).unwrap();
            for probe in 0..=u8::MAX {
                let holds = |net: u8, len: u32| {
                    u32::from(net ^ probe) >> (8 - len) == 0
                };
                let want = prefixes
                    .iter()
                    .filter(|(net, len, _)| holds(*net, *len))
                    .max_by_key(|(_, len, asn)| (*len, Reverse(*asn)))
                    .map(|(_, _, asn)| *asn);
                prop_assert_eq!(table.asn(IpAddr::from([probe, 1, 2, 3])), want);
            }
            prop_assert!(table.v4.starts.len() <= RANGES_PER_PREFIX * prefixes.len());
        }
    }

    /// An address without an AS counts in its own /24 or /48, as in the other limits per subnet.
    #[test]
    fn an_address_without_an_asn_counts_in_its_subnet() {
        let table = table();
        let bucket = |text: &str| table.bucket(ip(text));
        assert_eq!(bucket("198.51.100.7"), AsnBucket::Asn(64502));
        assert_eq!(bucket("192.0.2.1"), bucket("192.0.2.254"));
        assert_ne!(bucket("192.0.2.1"), bucket("192.0.3.1"));
        assert_eq!(bucket("2001:4860:1::1"), bucket("2001:4860:1:ffff::1"));
        assert_ne!(bucket("2001:4860:1::1"), bucket("2001:4860:2::1"));
        assert!(matches!(bucket("192.0.2.1"), AsnBucket::Subnet(_)));
    }

    fn file(text: &[u8]) -> (tempfile::NamedTempFile, [u8; 32]) {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        (file, Sha256::digest(text).into())
    }

    /// The start reads the table through [`AsnTable::load`]: another file than the pinned one is
    /// refused, also when it is a good table, and before a bad line of it is told. The text does not
    /// give the sha256 that the file has.
    #[test]
    fn snapshot_sha_mismatch_refused() {
        let (pinned, sha256) = file(THREE.as_bytes());
        assert_eq!(AsnTable::load(pinned.path(), &sha256).unwrap(), *table());
        for other in [THREE.replace("64502", "64500"), format!("x\n{THREE}")] {
            let (other, other_sha256) = file(other.as_bytes());
            let err = AsnTable::load(other.path(), &sha256).unwrap_err();
            assert!(matches!(err, AsnTableError::Digest), "{err}");
            let told = data_encoding::HEXLOWER.encode(&other_sha256);
            assert!(!format!("{err} {err:?}").contains(&told), "{err}");
        }
    }

    /// Only a regular file is read. A symlink is not followed, and a FIFO without a writer does not
    /// stop the start.
    #[test]
    fn only_a_regular_file_is_read() {
        let (pinned, sha256) = file(THREE.as_bytes());
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(pinned.path(), &link).unwrap();
        let err = AsnTable::load(&link, &sha256).unwrap_err();
        assert!(matches!(err, AsnTableError::Read(_)), "{err}");
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        for path in [fifo.as_path(), dir.path()] {
            let err = AsnTable::load(path, &sha256).unwrap_err();
            assert!(matches!(err, AsnTableError::NotRegular), "{err}");
        }
    }

    #[test]
    fn a_file_that_is_no_table_is_refused() {
        let load = |text: &[u8]| {
            let (file, sha256) = file(text);
            AsnTable::load(file.path(), &sha256).unwrap_err()
        };
        assert!(matches!(load(b""), AsnTableError::Empty));
        assert!(matches!(load(b"\xff"), AsnTableError::Read(_)));
        for bad in [
            "192.0.2.0 24",
            "192.0.2.0 24 x",
            "192.0.2.0 33 1",
            "2001:db8:: 129 1",
            "192.0.2 24 1",
            "192.0.2.0 24 1 2",
            "",
            "192.0.2.0 24 64500_garbage",
            "192.0.2.0 24 64500,",
            "192.0.2.0 24 64500,64501_",
            "192.0.2.0 24 _64500",
            &format!("192.0.2.0 24 1{}", "_1".repeat(2100)),
        ] {
            let err = load(format!("198.51.100.0 24 1\n{bad}\n").as_bytes());
            assert!(matches!(err, AsnTableError::Line(2)), "{bad}: {err}");
        }
        let missing = AsnTable::load(Path::new("/no/such/table"), &[0; 32]);
        assert!(matches!(missing, Err(AsnTableError::Read(_))));
    }

    /// Three prefixes make six ranges, apart or nested: the limit of the ranges is not the one of the
    /// prefixes. One range over it is refused, also when the end of the last prefix makes it.
    #[test]
    fn the_ranges_are_bounded() {
        for text in [
            "192.0.2.0 24 1\n198.51.100.0 24 1\n203.0.113.0 24 1\n",
            "10.0.0.0 8 1\n10.1.0.0 16 2\n10.1.1.0 24 3\n",
        ] {
            let ranges = |most| {
                let prefixes = Prefixes::read(&mut text.as_bytes()).unwrap();
                assert_eq!(prefixes.v4.len(), 3);
                Ranges::new(prefixes.v4, u32::BITS, most).map(|ranges| ranges.starts.len())
            };
            assert_eq!(ranges(6).unwrap(), 6, "{text}");
            for most in 0..6 {
                let refused = ranges(most);
                assert!(
                    matches!(refused, Err(AsnTableError::TooMany(n)) if n == most),
                    "{text}{most}: {refused:?}"
                );
            }
        }
        // What the largest file can make.
        assert_eq!(MAX_V4_RANGES, 2 * MAX_V4_PREFIXES);
        assert_eq!(MAX_V6_RANGES, 2 * MAX_V6_PREFIXES);
    }

    /// A file over the limit is refused, whatever its sha256 is.
    #[test]
    fn a_file_over_the_limit_is_refused() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(MAX_TABLE_BYTES + 1).unwrap();
        let err = AsnTable::load(file.path(), &[0; 32]).unwrap_err();
        assert!(matches!(err, AsnTableError::TooLarge), "{err}");
        // Before the read.
        assert!(matches!(open(file.path()), Err(AsnTableError::TooLarge)));
        file.as_file().set_len(MAX_TABLE_BYTES).unwrap();
        assert!(open(file.path()).is_ok());
    }

    fn caps(total: usize, outbound: usize, exempt: &[PeerId]) -> AsnCaps {
        let limits = AsnLimits { total, outbound };
        AsnCaps::new(table(), limits, exempt.iter().copied().collect())
    }

    fn id(n: usize) -> ConnectionId {
        ConnectionId::new_unchecked(n)
    }

    /// Starts the dial `n` to `addrs`.
    fn dial(
        caps: &mut AsnCaps,
        n: usize,
        peer: PeerId,
        addrs: &[Multiaddr],
    ) -> Result<(), AsnCapExceeded> {
        caps.handle_pending_outbound_connection(id(n), Some(peer), addrs, Endpoint::Dialer)
            .map(|added| assert!(added.is_empty()))
            .map_err(|denied| denied.downcast().expect("denied by AsnCaps"))
    }

    fn established(caps: &mut AsnCaps, n: usize, peer: PeerId, endpoint: &ConnectedPoint) {
        caps.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: id(n),
            endpoint,
            failed_addresses: &[],
            other_established: 0,
        }));
    }

    /// The dial `n` connects to `address`.
    fn connects(caps: &mut AsnCaps, n: usize, peer: PeerId, address: &Multiaddr) {
        let endpoint = ConnectedPoint::Dialer {
            address: address.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        established(caps, n, peer, &endpoint);
    }

    /// The inbound connection `n` from `remote`.
    fn inbound(
        caps: &mut AsnCaps,
        n: usize,
        peer: PeerId,
        remote: &Multiaddr,
    ) -> Result<(), AsnCapExceeded> {
        let local_addr = addr(ip("192.0.2.1"));
        caps.handle_established_inbound_connection(id(n), peer, &local_addr, remote)
            .map(drop)
            .map_err(|denied| denied.downcast().expect("denied by AsnCaps"))?;
        let send_back_addr = remote.clone();
        let endpoint = ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
        };
        established(caps, n, peer, &endpoint);
        Ok(())
    }

    fn close(caps: &mut AsnCaps, n: usize, remote: &Multiaddr) {
        let endpoint = ConnectedPoint::Listener {
            local_addr: addr(ip("192.0.2.1")),
            send_back_addr: remote.clone(),
        };
        caps.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
            peer_id: PeerId::random(),
            connection_id: id(n),
            endpoint: &endpoint,
            cause: None,
            remaining_established: 0,
        }));
    }

    fn dial_fails(caps: &mut AsnCaps, n: usize) {
        caps.on_swarm_event(FromSwarm::DialFailure(DialFailure {
            peer_id: None,
            error: &DialError::Aborted,
            connection_id: id(n),
        }));
    }

    /// 25 % of the 160 connections and of the 32 dials: a peer at the limit is let in, and one more
    /// is refused, whatever its subnet. The other AS have their own room.
    #[test]
    fn cap_total_and_outbound() {
        let limits = AsnLimits::share_of(160, 32);
        assert_eq!((limits.total, limits.outbound), (40, 8));
        let mut caps = AsnCaps::new(table(), limits, HashSet::new());
        assert_eq!(caps.limits(), Some(limits));
        // 64500, each from a /24 of its own.
        let one = |n: usize| addr(IpAddr::from([198, 51, u8::try_from(n).unwrap(), 1]));
        for n in 1..=8 {
            let peer = PeerId::random();
            dial(&mut caps, n, peer, &[one(n)]).unwrap();
            connects(&mut caps, n, peer, &one(n));
        }
        let over = dial(&mut caps, 9, PeerId::random(), &[one(9)]);
        assert_eq!(over, Err(AsnCapExceeded::Outbound(8)));
        for n in 9..=40 {
            inbound(&mut caps, n, PeerId::random(), &one(n)).unwrap();
        }
        let over = inbound(&mut caps, 41, PeerId::random(), &one(41));
        assert_eq!(over, Err(AsnCapExceeded::Total(40)));
        let same_as = addr(ip("2001:db8::1"));
        let over = inbound(&mut caps, 41, PeerId::random(), &same_as);
        assert_eq!(over, Err(AsnCapExceeded::Total(40)));

        let others = ["203.0.113.1", "198.51.100.1", "192.0.2.9"];
        for (n, other) in others.into_iter().enumerate() {
            let other = [addr(ip(other))];
            inbound(&mut caps, 50 + n, PeerId::random(), &other[0]).unwrap();
            dial(&mut caps, 60 + n, PeerId::random(), &other).unwrap();
        }
        // A connection that closes gives its place back.
        close(&mut caps, 40, &one(40));
        inbound(&mut caps, 41, PeerId::random(), &one(41)).unwrap();
        assert!(inbound(&mut caps, 42, PeerId::random(), &one(42)).is_err());
    }

    /// A limit of 0 would refuse every peer of a small `target_peers`.
    #[test]
    fn a_limit_is_one_at_least() {
        for (slots, want) in [(1, 1), (4, 1), (7, 1), (8, 2), (32, 8)] {
            let limits = AsnLimits::share_of(160, slots);
            assert_eq!(limits.outbound, want, "{slots}");
        }
    }

    /// Dials that run at the same time count before they connect, in the AS of each address. One
    /// that connects counts at its address only, and one that fails does not count.
    #[test]
    fn a_dial_counts_until_it_fails() {
        let mut caps = caps(2, 1, &[]);
        let (one, two) = (addr(ip("198.51.7.1")), addr(ip("203.0.113.1")));
        let peer = PeerId::random();
        dial(&mut caps, 1, peer, &[one.clone(), two.clone()]).unwrap();
        for address in [&one, &two] {
            let over = dial(
                &mut caps,
                2,
                PeerId::random(),
                std::slice::from_ref(address),
            );
            assert_eq!(over, Err(AsnCapExceeded::Outbound(1)));
        }
        connects(&mut caps, 1, peer, &one);
        dial(&mut caps, 3, PeerId::random(), std::slice::from_ref(&two)).unwrap();
        assert!(dial(&mut caps, 4, PeerId::random(), std::slice::from_ref(&one)).is_err());
        dial_fails(&mut caps, 3);
        dial(&mut caps, 5, PeerId::random(), std::slice::from_ref(&two)).unwrap();
        // A dial counts in the total too.
        inbound(&mut caps, 6, PeerId::random(), &two).unwrap();
        let over = inbound(&mut caps, 7, PeerId::random(), &two);
        assert_eq!(over, Err(AsnCapExceeded::Total(2)));
        // Nothing stays behind.
        for n in [1, 6] {
            close(&mut caps, n, &one);
        }
        dial_fails(&mut caps, 5);
        assert!(caps.0.unwrap().held.is_empty());
    }

    #[test]
    fn static_peers_are_neither_refused_nor_counted() {
        let fixed = PeerId::random();
        let mut caps = caps(1, 1, &[fixed]);
        let one = addr(ip("198.51.7.1"));
        dial(&mut caps, 1, fixed, std::slice::from_ref(&one)).unwrap();
        connects(&mut caps, 1, fixed, &one);
        dial(&mut caps, 2, PeerId::random(), std::slice::from_ref(&one)).unwrap();
        dial(&mut caps, 3, fixed, std::slice::from_ref(&one)).unwrap();
        inbound(&mut caps, 4, fixed, &one).unwrap();
        assert!(inbound(&mut caps, 5, PeerId::random(), &one).is_err());
    }

    #[test]
    fn the_cap_is_off_without_a_table() {
        let mut caps = AsnCaps::default();
        assert_eq!(caps.limits(), None);
        let one = addr(ip("198.51.7.1"));
        for n in 0..200 {
            assert!(caps.room().take(std::slice::from_ref(&one)));
            dial(&mut caps, n, PeerId::random(), std::slice::from_ref(&one)).unwrap();
            inbound(&mut caps, 200 + n, PeerId::random(), &one).unwrap();
        }
        let waker = futures::task::noop_waker();
        assert!(caps.poll(&mut Context::from_waker(&waker)).is_pending());
    }

    /// The room for a batch holds the dials that count and those of the batch. A dial without room
    /// takes none.
    #[test]
    fn the_room_counts_the_batch() {
        let mut caps = caps(10, 2, &[]);
        let (one, two) = (addr(ip("198.51.7.1")), addr(ip("203.0.113.1")));
        dial(&mut caps, 1, PeerId::random(), std::slice::from_ref(&one)).unwrap();
        let mut room = caps.room();
        assert!(room.take(std::slice::from_ref(&one)));
        assert!(!room.take(&[one.clone(), two.clone()]));
        assert!(room.take(std::slice::from_ref(&two)));
        assert!(room.take(std::slice::from_ref(&two)));
        assert!(!room.take(std::slice::from_ref(&two)));
        assert!(caps.room().take(&[one]), "a batch that did not start");
    }

    /// [`AsnCaps`], and the limits of libp2p after it.
    mod before_limits {
        // The pinned libp2p `NetworkBehaviour` derive emits `unreachable_code`.
        #![allow(unreachable_code)]
        use super::*;

        #[derive(NetworkBehaviour)]
        #[behaviour(to_swarm = "Infallible")]
        pub(super) struct BeforeLimits {
            pub(super) asn: AsnCaps,
            pub(super) limits: libp2p::connection_limits::Behaviour,
        }
    }

    /// The swarm tells [`AsnCaps`] of a dial that a later behaviour denies, and of one without an
    /// address, so neither keeps its place.
    #[tokio::test]
    async fn a_dial_that_does_not_start_gives_its_place_back() {
        use before_limits::BeforeLimits;
        use libp2p::connection_limits::{Behaviour, ConnectionLimits, Exceeded};
        use libp2p::swarm::dial_opts::DialOpts;
        use libp2p::{noise, tcp, yamux, SwarmBuilder};
        let no_dials = ConnectionLimits::default().with_max_pending_outgoing(Some(0));
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| BeforeLimits {
                asn: caps(1, 1, &[]),
                limits: Behaviour::new(no_dials),
            })
            .unwrap()
            .build();
        let to =
            |addrs: Vec<Multiaddr>| DialOpts::peer_id(PeerId::random()).addresses(addrs).build();
        let one = vec![addr(ip("198.51.7.1"))];
        // The AS has one place: the second dial comes to the limits only if the first gave it back.
        for _ in 0..2 {
            let refused = swarm.dial(to(one.clone()));
            let Err(DialError::Denied { cause }) = refused else {
                panic!("{refused:?}");
            };
            cause.downcast::<Exceeded>().expect("denied by the limits");
        }
        swarm.behaviour_mut().limits = Behaviour::new(ConnectionLimits::default());
        let refused = swarm.dial(to(Vec::new()));
        assert!(
            matches!(refused, Err(DialError::NoAddresses)),
            "{refused:?}"
        );
        let held = |asn: &AsnCaps| asn.0.as_ref().unwrap().held.len();
        assert_eq!(held(&swarm.behaviour().asn), 0);
        // Nothing is polled, so this dial does not leave the host.
        swarm.dial(to(one)).unwrap();
        assert_eq!(held(&swarm.behaviour().asn), 1);
    }

    /// On the swarm of the service: the second peer of an AS with one place is refused when it
    /// connects to us.
    #[tokio::test]
    async fn the_swarm_refuses_an_inbound_peer_over_the_cap() {
        use crate::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
        use futures::StreamExt as _;
        use libp2p::swarm::{ListenError, SwarmEvent};
        use prometheus_client::registry::Registry;
        let swarm = |listen: Vec<Multiaddr>| {
            let mut registry = Registry::default();
            let transport = TransportMetrics::register(&mut registry);
            let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
            cfg.listen_addrs = listen;
            let (req_resp, _) =
                crate::testkit::control(&mut registry, crate::testkit::control_config(None));
            let key = libp2p::identity::Keypair::generate_secp256k1();
            build_swarm(key, &cfg, req_resp).unwrap()
        };
        let mut ours = swarm(vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
        let loopback = Arc::new(parse(b"127.0.0.0 8 64500").unwrap());
        let limits = AsnLimits::share_of(4, 4);
        ours.behaviour_mut().asn = AsnCaps::new(loopback, limits, HashSet::new());
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = ours.select_next_some().await {
                break address;
            }
        };
        let outcomes = async {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let mut peer = swarm(Vec::new());
                peer.dial(address.clone()).unwrap();
                tokio::spawn(async move {
                    loop {
                        peer.select_next_some().await;
                    }
                });
                seen.push(loop {
                    match ours.select_next_some().await {
                        SwarmEvent::ConnectionEstablished { .. } => break None,
                        SwarmEvent::IncomingConnectionError {
                            error: ListenError::Denied { cause },
                            ..
                        } => break cause.downcast::<AsnCapExceeded>().ok(),
                        _ => {}
                    }
                });
            }
            seen
        };
        let seen = tokio::time::timeout(std::time::Duration::from_secs(20), outcomes).await;
        assert_eq!(seen.unwrap(), [None, Some(AsnCapExceeded::Total(1))]);
    }
}

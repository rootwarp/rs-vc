//! `FindPeers`: a lookup for the peers that serve what a request wants (consensus-specs
//! v1.7.0-beta.4).
//!
//! - [`SubnetQuery::parse`]: the request, checked and normalised into masks: attestation
//!   subnets below `ATTESTATION_SUBNET_COUNT` (64), sync-committee subnets below
//!   `SYNC_COMMITTEE_SUBNET_COUNT` (4) and custody columns below `NUMBER_OF_COLUMNS` (128), at
//!   least one of them; `target` at least 1, capped at [`MAX_TARGET`]; `fork_digest` empty
//!   (ours) or ours. Order and repeats do not matter, but a list has at most as many entries as
//!   there are indexes (64, 4, 128).
//! - [`SubnetQuery::coverage`]: how many wanted subnets and columns a record serves: its
//!   `attnets` and `syncnets` bits (`phase0/p2p-interface.md`, `altair/p2p-interface.md`) and
//!   its custody columns, `get_custody_groups` of its node ID and `cgc` (`fulu/das-core.md`). A
//!   peer matches when it serves any one ([`SubnetQuery::matches`], the lookup's predicate, which
//!   [`crate::service::Discovery::find_peers_matching`] ANDs with the IP rules and our exact
//!   `eth2` fork digest); the peers found are ranked by coverage, most first, ties in node ID
//!   order.
//! - [`Wanted`]: a query as a lookup gets it, with the custody masks that its server remembers.
//!   The predicate, the check of the results and the ranking judge the same record, and
//!   `get_custody_groups` hashes at least once for each group. So the mask of a node ID and `cgc`
//!   is computed once and kept, at most [`MAX_CUSTODY_MASKS`] of them: one more empties the
//!   memory first.
//! - The finder (crate-internal, one per server): at most [`MAX_PENDING_REQUESTS`] requests at
//!   once, one more is `RESOURCE_EXHAUSTED`, and at most [`MAX_CONCURRENT_LOOKUPS`] lookups at
//!   once. A request waits for a slot until its deadline, at most [`MAX_REQUEST_TIME`] after it
//!   came; once it holds one, its lookup runs in a task of its own that holds the slot until the
//!   lookup ends, whatever becomes of the request (discv5 cannot cancel a lookup it started; it
//!   ends at its query timeout). So the deadline bounds the request, not its lookup, and a request
//!   cancelled while it waits leaves the queue without starting one. Each lookup asks for
//!   [`MAX_TARGET`] peers whatever the request's `target`, and its ranked peers are cached by
//!   query for the rest of the slot ([`SlotClock`]) at our fork digest: a hit runs no lookup. A
//!   new slot or fork digest empties the cache; it holds at most [`MAX_CACHE_ENTRIES`] queries and
//!   drops the oldest first (a hit does not refresh one). A failed lookup, one that ends in a
//!   later slot, or one whose request is gone (its peers are dropped) is not cached.

use crate::enr::{Enr, EnrFields, NodeId};
use crate::service::ServiceError;
use consensus_types::das::{
    self, CUSTODY_REQUIREMENT, NUMBER_OF_COLUMNS, NUMBER_OF_CUSTODY_GROUPS,
};
use consensus_types::primitives::U256;
use ethswarm_proto::discv5 as pb;
use p2p_wire::enr::SYNC_COMMITTEE_SUBNET_COUNT;
use p2p_wire::gossip::topic::ATTESTATION_SUBNET_COUNT;
use p2p_wire::rpc::messages::ForkDigest;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tonic::{Code, Status};

/// The most peers one request gets: a larger `target` is capped to it (Lighthouse's subnet
/// queries use 16).
pub const MAX_TARGET: usize = 16;
/// The most `FindPeers` lookups that run at once; the periodic lookups are not counted.
pub const MAX_CONCURRENT_LOOKUPS: usize = 2;
/// The most `FindPeers` requests that wait or run at once \[est\].
pub const MAX_PENDING_REQUESTS: usize = 16;
/// The longest that a `FindPeers` request waits for its peers, whatever its `grpc-timeout`:
/// discv5's own `query_timeout`, after which a lookup ends.
pub const MAX_REQUEST_TIME: Duration = Duration::from_secs(60);
/// The most queries whose peers the cache holds within a slot.
pub const MAX_CACHE_ENTRIES: usize = 64;
/// The most custody masks that a server remembers \[est\].
pub const MAX_CUSTODY_MASKS: usize = 1024;

/// The wall-clock slot now.
pub type SlotClock = Arc<dyn Fn() -> u64 + Send + Sync>;

// The masks of [`SubnetQuery`] hold every subnet and column.
const _: () = assert!(ATTESTATION_SUBNET_COUNT <= u64::BITS as u64);
const _: () = assert!(SYNC_COMMITTEE_SUBNET_COUNT <= u8::BITS as u64);
const _: () = assert!(NUMBER_OF_COLUMNS <= u128::BITS as u64);

/// Why a `FindPeers` request was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    /// An attestation subnet not below `ATTESTATION_SUBNET_COUNT`.
    #[error("attnet {0} is not below {ATTESTATION_SUBNET_COUNT}")]
    Attnet(u32),
    /// A sync-committee subnet not below `SYNC_COMMITTEE_SUBNET_COUNT`.
    #[error("syncnet {0} is not below {SYNC_COMMITTEE_SUBNET_COUNT}")]
    Syncnet(u32),
    /// A column not below `NUMBER_OF_COLUMNS`.
    #[error("custody column {0} is not below {NUMBER_OF_COLUMNS}")]
    Column(u64),
    /// A list with more entries than there are indexes.
    #[error("{len} {field}, at most {max}")]
    TooMany {
        /// The request's field.
        field: &'static str,
        /// Its entries.
        len: usize,
        /// The entries it can have.
        max: u64,
    },
    /// No subnet and no column.
    #[error("the request wants no subnet and no column")]
    NothingWanted,
    /// `target` 0.
    #[error("target 0")]
    ZeroTarget,
    /// A `fork_digest` that is neither empty nor 4 bytes.
    #[error("fork_digest of {0} bytes, want 4 or none")]
    DigestLen(usize),
    /// A `fork_digest` that is not our current one.
    #[error("fork_digest is not our current fork digest")]
    OtherFork,
    /// [`MAX_PENDING_REQUESTS`] requests wait or run already.
    #[error("{MAX_PENDING_REQUESTS} requests wait or run already")]
    Busy,
    /// The request's deadline passed before a lookup could run and end (the lookup runs on).
    #[error("the deadline passed before the lookup ended")]
    Deadline,
    /// The lookup failed.
    #[error(transparent)]
    Lookup(#[from] ServiceError),
}

/// `INVALID_ARGUMENT` for a malformed request, `FAILED_PRECONDITION` for another fork digest,
/// `RESOURCE_EXHAUSTED` for one request too many, `DEADLINE_EXCEEDED` and `UNAVAILABLE` for a
/// lookup that did not end or failed.
impl From<QueryError> for Status {
    fn from(e: QueryError) -> Self {
        let code = match e {
            QueryError::OtherFork => Code::FailedPrecondition,
            QueryError::Busy => Code::ResourceExhausted,
            QueryError::Deadline => Code::DeadlineExceeded,
            QueryError::Lookup(_) => Code::Unavailable,
            _ => Code::InvalidArgument,
        };
        Status::new(code, e.to_string())
    }
}

/// What a `FindPeers` request wants, as masks: bit `i` of each is subnet or column `i`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubnetQuery {
    attnets: u64,
    syncnets: u8,
    columns: u128,
}

impl SubnetQuery {
    /// The query of `request` and how many peers it wants (at most [`MAX_TARGET`]); `ours` is
    /// our fork digest now. An empty `fork_digest` means ours.
    ///
    /// # Errors
    ///
    /// A list too long, an index out of range, nothing wanted, `target` 0 or a `fork_digest` of
    /// another length than 4 is malformed; another 4-byte digest is [`QueryError::OtherFork`].
    pub fn parse(
        request: &pb::FindPeersRequest,
        ours: ForkDigest,
    ) -> Result<(Self, usize), QueryError> {
        for (field, len, max) in [
            ("attnets", request.attnets.len(), ATTESTATION_SUBNET_COUNT),
            (
                "syncnets",
                request.syncnets.len(),
                SYNC_COMMITTEE_SUBNET_COUNT,
            ),
            (
                "custody_columns",
                request.custody_columns.len(),
                NUMBER_OF_COLUMNS,
            ),
        ] {
            if len as u64 > max {
                return Err(QueryError::TooMany { field, len, max });
            }
        }
        let mut query = Self::default();
        for &subnet in &request.attnets {
            if u64::from(subnet) >= ATTESTATION_SUBNET_COUNT {
                return Err(QueryError::Attnet(subnet));
            }
            query.attnets |= 1 << subnet;
        }
        for &subnet in &request.syncnets {
            if u64::from(subnet) >= SYNC_COMMITTEE_SUBNET_COUNT {
                return Err(QueryError::Syncnet(subnet));
            }
            query.syncnets |= 1 << subnet;
        }
        for &column in &request.custody_columns {
            if column >= NUMBER_OF_COLUMNS {
                return Err(QueryError::Column(column));
            }
            query.columns |= 1 << column;
        }
        if query == Self::default() {
            return Err(QueryError::NothingWanted);
        }
        if request.target == 0 {
            return Err(QueryError::ZeroTarget);
        }
        match request.fork_digest.len() {
            0 => {}
            4 if request.fork_digest == ours => {}
            4 => return Err(QueryError::OtherFork),
            n => return Err(QueryError::DigestLen(n)),
        }
        let target = usize::try_from(request.target).map_or(MAX_TARGET, |t| t.min(MAX_TARGET));
        Ok((query, target))
    }

    /// How many of the wanted subnets and columns `enr` serves; 0 for a record whose fields do
    /// not decode ([`EnrFields::read`]: one malformed field refuses the record). Its custody
    /// follows its `cgc`: without one, the `CUSTODY_REQUIREMENT` (4) every node keeps
    /// (`fulu/das-core.md`: a larger custody extends it); empty (0) or below 4, as advertised;
    /// above `NUMBER_OF_CUSTODY_GROUPS`, nothing at all matches.
    #[must_use]
    pub fn coverage(&self, enr: &Enr) -> u32 {
        self.coverage_by(enr, custody)
    }

    /// [`Self::coverage`], with the custody mask of a record and its `cgc` from `custody`.
    fn coverage_by(&self, enr: &Enr, custody: impl FnOnce(&Enr, u64) -> u128) -> u32 {
        let Ok(fields) = EnrFields::read(enr) else {
            return 0;
        };
        let cgc = fields.cgc.unwrap_or(CUSTODY_REQUIREMENT);
        if cgc > NUMBER_OF_CUSTODY_GROUPS {
            return 0;
        }
        let columns = if self.columns == 0 {
            0
        } else {
            self.columns & custody(enr, cgc)
        };
        (self.attnets & fields.attnets).count_ones()
            + (self.syncnets & fields.syncnets).count_ones()
            + columns.count_ones()
    }

    /// Whether `enr` serves at least one wanted subnet or column.
    #[must_use]
    pub fn matches(&self, enr: &Enr) -> bool {
        self.coverage(enr) > 0
    }
}

/// A query as a lookup gets it, with the custody masks that its server remembers (see the module
/// docs).
#[derive(Debug, Clone)]
pub struct Wanted {
    query: SubnetQuery,
    custody: Arc<CustodyMasks>,
}

impl Wanted {
    /// [`SubnetQuery::matches`].
    #[must_use]
    pub fn matches(&self, enr: &Enr) -> bool {
        self.coverage(enr) > 0
    }

    /// [`SubnetQuery::coverage`].
    fn coverage(&self, enr: &Enr) -> u32 {
        self.query
            .coverage_by(enr, |enr, cgc| self.custody.of(enr, cgc))
    }

    /// The records of `found` that match, most coverage first, ties in node ID order (a stable,
    /// total order: a node ID is unique).
    fn rank(&self, found: Vec<Enr>) -> Vec<Enr> {
        let mut ranked: Vec<_> = found
            .into_iter()
            .map(|enr| (self.coverage(&enr), enr))
            .filter(|(coverage, _)| *coverage > 0)
            .collect();
        ranked.sort_by_key(|(coverage, enr)| (std::cmp::Reverse(*coverage), enr.node_id().raw()));
        ranked.into_iter().map(|(_, enr)| enr).collect()
    }
}

/// The custody masks of up to [`MAX_CUSTODY_MASKS`] node IDs at a `cgc`.
#[derive(Debug, Default)]
struct CustodyMasks(Mutex<HashMap<(NodeId, u64), u128>>);

impl CustodyMasks {
    /// [`custody`], computed unless it is remembered. The lock is free while it computes.
    fn of(&self, enr: &Enr, cgc: u64) -> u128 {
        let key = (enr.node_id(), cgc);
        let known = self.masks().get(&key).copied();
        known.unwrap_or_else(|| {
            let mask = custody(enr, cgc);
            let mut masks = self.masks();
            if masks.len() >= MAX_CUSTODY_MASKS {
                masks.clear();
            }
            masks.insert(key, mask);
            mask
        })
    }

    fn masks(&self) -> MutexGuard<'_, HashMap<(NodeId, u64), u128>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The requests and the lookups of `FindPeers`: at most [`MAX_PENDING_REQUESTS`] and
/// [`MAX_CONCURRENT_LOOKUPS`] at once, the results cached for the rest of the slot (see the
/// module docs).
pub(crate) struct Finder {
    pending: Arc<Semaphore>,
    permits: Arc<Semaphore>,
    custody: Arc<CustodyMasks>,
    cache: Mutex<Cache>,
    slots: SlotClock,
}

/// The peers found for up to [`MAX_CACHE_ENTRIES`] queries, all at one slot and fork digest.
#[derive(Default)]
struct Cache {
    at: (u64, ForkDigest),
    /// Oldest first.
    entries: VecDeque<(SubnetQuery, Arc<[Enr]>)>,
}

impl Cache {
    /// The entries, emptied first unless they are of `at`.
    fn at(&mut self, at: (u64, ForkDigest)) -> &mut VecDeque<(SubnetQuery, Arc<[Enr]>)> {
        if self.at != at {
            self.entries.clear();
            self.at = at;
        }
        &mut self.entries
    }
}

impl Finder {
    /// No lookup running and nothing cached; `slots` reads the slot now.
    #[must_use]
    pub(crate) fn new(slots: SlotClock) -> Self {
        Self {
            pending: Arc::new(Semaphore::new(MAX_PENDING_REQUESTS)),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
            custody: Arc::default(),
            cache: Mutex::new(Cache::default()),
            slots,
        }
    }

    /// A place for one more request, held until it is dropped.
    ///
    /// # Errors
    ///
    /// [`QueryError::Busy`] if [`MAX_PENDING_REQUESTS`] are held.
    pub(crate) fn admit(&self) -> Result<OwnedSemaphorePermit, QueryError> {
        Arc::clone(&self.pending)
            .try_acquire_owned()
            .map_err(|_| QueryError::Busy)
    }

    /// The peers for `query` while our fork digest is `ours`: those cached at this slot and
    /// digest, else those `lookup` finds once a permit is free, then cached. `deadline` bounds
    /// the wait for the permit and the lookup together; the lookup itself, once started, runs
    /// to its end in a task that holds the permit, even if this future is dropped first. None
    /// starts once `deadline` is over.
    ///
    /// # Errors
    ///
    /// [`QueryError::Deadline`] once `deadline` passes, [`QueryError::Lookup`] if the lookup
    /// fails (or its task panics); neither is cached.
    pub(crate) async fn find<F, Fut>(
        &self,
        query: SubnetQuery,
        ours: ForkDigest,
        deadline: Instant,
        lookup: F,
    ) -> Result<Arc<[Enr]>, QueryError>
    where
        F: FnOnce(Wanted) -> Fut,
        Fut: Future<Output = Result<Vec<Enr>, ServiceError>> + Send + 'static,
    {
        let at = ((self.slots)(), ours);
        let hit = (self.cache().at(at).iter())
            .find(|(q, _)| *q == query)
            .map(|(_, found)| Arc::clone(found));
        if let Some(found) = hit {
            return Ok(found);
        }
        let wanted = Wanted {
            query,
            custody: Arc::clone(&self.custody),
        };
        let over = || Instant::now() >= deadline;
        let run = async {
            // `timeout_at` polls this before it looks at the clock.
            if over() {
                return Err(QueryError::Deadline);
            }
            // The wait is ours: dropped while it waits, a request starts no lookup. `acquire`
            // fails only once the semaphore is closed, and this one never is.
            let permit = Arc::clone(&self.permits).acquire_owned().await.ok();
            // The deadline can end in the wait, and nothing can cancel a lookup.
            if over() {
                return Err(QueryError::Deadline);
            }
            let lookup = lookup(wanted.clone());
            // The task, not this future, holds the permit until the lookup ends: dropping this
            // future (the deadline, the client gone) detaches the task and frees no slot.
            let found = ipc::spawn_in_span(async move {
                let _permit = permit;
                lookup.await
            })
            .await
            .map_err(|e| ServiceError::Query(e.to_string()))?;
            Ok(found?)
        };
        let found = tokio::time::timeout_at(deadline, run)
            .await
            .map_err(|_| QueryError::Deadline)??;
        let found: Arc<[Enr]> = wanted.rank(found).into();
        // Cached only at the slot it was looked up in.
        if (self.slots)() == at.0 {
            let mut cache = self.cache();
            let entries = cache.at(at);
            entries.retain(|(q, _)| *q != query);
            if entries.len() == MAX_CACHE_ENTRIES {
                entries.pop_front();
            }
            entries.push_back((query, Arc::clone(&found)));
        }
        Ok(found)
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The custody columns of `enr`'s node at `cgc`, as a mask.
fn custody(enr: &Enr, cgc: u64) -> u128 {
    let node = U256::from_be_bytes(enr.node_id().raw());
    das::custody_columns(node, cgc).map_or(0, |columns| {
        columns.iter().fold(0, |mask, &column| mask | 1 << column)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enr::{build_local_enr, CombinedKey, LocalAddr};
    use ipc::testkit::devnet::{devnet_config, DEVNET_GENESIS};
    use p2p_wire::enr::ForkFields;
    use std::future::poll_fn;
    use std::net::Ipv4Addr;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::task::Poll;
    use tonic::Code;

    const OURS: ForkDigest = [1, 2, 3, 4];

    fn request(
        attnets: &[u32],
        syncnets: &[u32],
        columns: &[u64],
        target: u32,
    ) -> pb::FindPeersRequest {
        pb::FindPeersRequest {
            attnets: attnets.to_vec(),
            syncnets: syncnets.to_vec(),
            custody_columns: columns.to_vec(),
            target,
            fork_digest: Vec::new(),
            hello: None,
        }
    }

    /// A record with `cgc` 4.
    fn record() -> Enr {
        let root = &DEVNET_GENESIS.genesis_validators_root;
        let fork = ForkFields::from_schedule(&devnet_config(), root, 3).unwrap();
        let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
        build_local_enr(&CombinedKey::generate_secp256k1(), &fork, 4, &addr).unwrap()
    }

    fn code(request: &pb::FindPeersRequest) -> Code {
        tonic::Status::from(SubnetQuery::parse(request, OURS).unwrap_err()).code()
    }

    /// Every index below its count, something wanted, a target; the sets are normalised (order
    /// and repeats do not matter) and the target is capped at [`MAX_TARGET`].
    #[test]
    fn requests_are_validated_and_normalised() {
        let parse = |r: &pb::FindPeersRequest| SubnetQuery::parse(r, OURS).unwrap();
        let (query, target) = parse(&request(&[63, 0], &[3], &[127, 0], 1));
        assert_eq!(target, 1);
        assert_eq!(
            parse(&request(&[0, 63, 0], &[3, 3], &[0, 127, 0], 1)).0,
            query
        );
        assert_ne!(parse(&request(&[0], &[3], &[127, 0], 1)).0, query);
        assert_eq!(parse(&request(&[1], &[], &[], 16)).1, 16);
        assert_eq!(parse(&request(&[1], &[], &[], 17)).1, MAX_TARGET);
        assert_eq!(parse(&request(&[1], &[], &[], u32::MAX)).1, MAX_TARGET);
        assert_eq!(parse(&request(&[], &[0], &[], 2)).1, 2);
        assert_eq!(parse(&request(&[], &[], &[5], 2)).1, 2);

        for bad in [
            request(&[64], &[], &[], 1),
            request(&[0, u32::MAX], &[], &[], 1),
            request(&[], &[4], &[], 1),
            request(&[], &[], &[128], 1),
            request(&[], &[], &[u64::MAX], 1),
            request(&[], &[], &[], 1),
            request(&[1], &[], &[], 0),
        ] {
            assert_eq!(code(&bad), Code::InvalidArgument, "{bad:?}");
        }
    }

    /// A list holds at most as many entries as there are indexes, repeats counted.
    #[test]
    fn a_list_longer_than_its_indexes_is_refused() {
        let full = request(&[1; 64], &[1; 4], &[1; 128], 1);
        let (query, _) = SubnetQuery::parse(&full, OURS).unwrap();
        assert_eq!(
            query,
            SubnetQuery::parse(&request(&[1], &[1], &[1], 1), OURS)
                .unwrap()
                .0
        );
        for (long, field, max) in [
            (request(&[1; 65], &[], &[], 1), "attnets", 64),
            (request(&[], &[1; 5], &[], 1), "syncnets", 4),
            (request(&[], &[], &[1; 129], 1), "custody_columns", 128),
        ] {
            let len = max as usize + 1;
            assert_eq!(
                SubnetQuery::parse(&long, OURS),
                Err(QueryError::TooMany { field, len, max })
            );
            assert_eq!(code(&long), Code::InvalidArgument, "{field}");
        }
    }

    /// The custody mask of a record is computed once: what a lookup checks records with, and the
    /// ranking after it, read the mask that the finder remembers.
    #[tokio::test(start_paused = true)]
    async fn the_custody_of_a_record_is_computed_once() {
        let finder = Finder::new(Arc::new(|| 1));
        let enr = record();
        let mine = custody(&enr, 4);
        let find = async |column: u32| {
            let columns = request(&[], &[], &[u64::from(column)], 1);
            let (query, _) = SubnetQuery::parse(&columns, OURS).unwrap();
            let deadline = Instant::now() + MAX_REQUEST_TIME;
            let enr = enr.clone();
            let lookup = |wanted: Wanted| async move {
                assert!(wanted.matches(&enr), "the lookup's check");
                Ok(vec![enr])
            };
            finder.find(query, OURS, deadline, lookup).await.unwrap()
        };
        assert_eq!(find(mine.trailing_zeros()).await.len(), 1);
        let key = (enr.node_id(), 4);
        assert_eq!(*finder.custody.masks(), HashMap::from([(key, mine)]));

        // Only the memory has this column: a mask computed again does not.
        let outside = mine.trailing_ones();
        finder.custody.masks().insert(key, 1 << outside);
        assert_eq!(find(outside).await.len(), 1, "the ranking");
    }

    /// The memory holds at most [`MAX_CUSTODY_MASKS`] masks: one more empties it first.
    #[test]
    fn the_remembered_custody_is_bounded() {
        let masks = CustodyMasks::default();
        let fill = |n: usize| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_le_bytes());
            masks.masks().insert((NodeId::new(&id), 4), 0);
        };
        (1..MAX_CUSTODY_MASKS).for_each(fill);
        let (last, next) = (record(), record());
        assert_eq!(masks.of(&last, 4), custody(&last, 4));
        assert_eq!(masks.masks().len(), MAX_CUSTODY_MASKS);
        assert_eq!(masks.of(&next, 4), custody(&next, 4));
        assert_eq!(masks.masks().len(), 1);
    }

    /// A lookup that panics fails its request and gives its slot back: more of them than there
    /// are slots still leave each slot free.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_panics_gives_its_slot_back() {
        async fn panics(_: Wanted) -> Result<Vec<Enr>, ServiceError> {
            panic!("a lookup that panics")
        }
        let finder = Finder::new(Arc::new(|| 1));
        let (query, _) = SubnetQuery::parse(&request(&[1], &[], &[], 1), OURS).unwrap();
        for _ in 0..=MAX_CONCURRENT_LOOKUPS {
            let deadline = Instant::now() + MAX_REQUEST_TIME;
            let found = finder.find(query, OURS, deadline, panics).await;
            assert!(matches!(found, Err(QueryError::Lookup(_))), "{found:?}");
        }
        assert_eq!(finder.permits.available_permits(), MAX_CONCURRENT_LOOKUPS);
    }

    /// A request whose deadline ends while it waits for a slot starts no lookup, also if it gets
    /// the slot before its timer runs, and gives the slot back. Just before the deadline it does.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_that_ends_in_the_wait_starts_no_lookup() {
        let ms = Duration::from_millis;
        let (query, _) = SubnetQuery::parse(&request(&[1], &[], &[], 1), OURS).unwrap();
        for (waited, started, error) in [
            (ms(1999), 1, None),
            (ms(2000), 0, Some(QueryError::Deadline)),
            (ms(2001), 0, Some(QueryError::Deadline)),
        ] {
            let finder = Finder::new(Arc::new(|| 1));
            let slots = MAX_CONCURRENT_LOOKUPS as u32;
            let held = finder.permits.try_acquire_many(slots).unwrap();
            let lookups = AtomicUsize::new(0);
            let lookup = |_: Wanted| {
                lookups.fetch_add(1, SeqCst);
                async { Ok(Vec::new()) }
            };
            let deadline = Instant::now() + ms(2000);
            let mut find = pin!(finder.find(query, OURS, deadline, lookup));
            let waits = poll_fn(|cx| Poll::Ready(find.as_mut().poll(cx).is_pending())).await;
            assert!(waits, "no slot is free");
            tokio::time::advance(waited).await;
            drop(held);
            assert_eq!(find.await.err(), error, "{waited:?}");
            assert_eq!(lookups.load(SeqCst), started, "{waited:?}");
            assert_eq!(finder.permits.available_permits(), MAX_CONCURRENT_LOOKUPS);
        }
    }

    /// `fork_digest`: empty is ours, our 4 bytes are ours, any other 4 bytes are another fork
    /// (`FAILED_PRECONDITION`), any other length is malformed (`INVALID_ARGUMENT`).
    #[test]
    fn the_fork_digest_must_be_ours() {
        let with = |digest: &[u8]| pb::FindPeersRequest {
            fork_digest: digest.to_vec(),
            ..request(&[1], &[], &[], 1)
        };
        assert!(SubnetQuery::parse(&with(&[]), OURS).is_ok());
        assert!(SubnetQuery::parse(&with(&OURS), OURS).is_ok());
        assert_eq!(code(&with(&[1, 2, 3, 5])), Code::FailedPrecondition);
        assert_eq!(code(&with(&[1, 2, 3])), Code::InvalidArgument);
        assert_eq!(code(&with(&[1, 2, 3, 4, 0])), Code::InvalidArgument);
    }
}

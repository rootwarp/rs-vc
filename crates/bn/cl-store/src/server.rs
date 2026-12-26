//! `ethswarm.store.v1` `StoreService` over a [`Reader`].
//!
//! - Every read runs on `spawn_blocking` under the call's [`Deadline`], the earlier of
//!   [`DEFAULT_TIMEOUT`] and the caller's `grpc-timeout`, on the env a [`Recovering`] holds: while the env is down (it wants recovery, or did not
//!   open) every read is `UNAVAILABLE`, and it is reopened read-only on a backoff
//!   ([`crate::recover`]).
//! - A failed read fails the call with a fixed message and the `common.v1.Error` in the status
//!   details: `UNAVAILABLE` (`ERROR_CODE_RESOURCE_UNAVAILABLE`: nothing stamped to serve, or
//!   the env cannot be read now), `NOT_FOUND`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`
//!   (`ERROR_CODE_OVERLOADED`: validator JSON over 16 MiB, an env that is busy or has no free
//!   reader slot, no place for a block read ([`MAX_BLOCK_READS`]) or an envelope read, or
//!   [`MAX_HEAD_STREAMS`] walks open); a malformed request, a slot range past the last slot
//!   included, is `INVALID_ARGUMENT` (`ERROR_CODE_INVALID`); anything else is `INTERNAL`.
//! - A caller's `grpc-timeout` bounds its whole call: a stream starts no read past it, and a
//!   `GetBlocksByHead`, `GetValidators` or `GetStateSsz` stream does not wait for its client past it.
//!   One that does not parse is none, as in tonic.
//! - `GetBlock` (a root, a slot, `head` or `finalized`) and `GetChainHead` answer from one read
//!   transaction and its stamp. A slot below the floor of the finalized slot index (what cl-chain
//!   has not indexed yet) is `UNAVAILABLE` (`ERROR_CODE_RESOURCE_UNAVAILABLE`).
//! - `GetBlocksByRange` serves finalized blocks only, at most [`MAX_BLOCKS`], from that index at
//!   any depth; a range that starts below its floor is `OUT_OF_RANGE`
//!   (`ERROR_CODE_RESOURCE_UNAVAILABLE`), unread, so that a client can tell it from a store that
//!   cannot be read (`UNAVAILABLE`). `GetEnvelopesByRange` does the same. One transaction
//!   reads the stamp and the index rows before the stream opens. Each block is then read when the
//!   client has room for it, in a transaction of its own under a call timeout of its own: a stalled
//!   client holds the one block on its way, no transaction and no reader. A read that fails ends
//!   the stream with its status. Envelope `root`s are block roots.
//! - `GetBlocksByRoot` looks its roots up in one transaction before its stream opens, at most
//!   [`MAX_BLOCKS`]: a body per requested root it holds, its block if the stamp finalizes it
//!   ([`AtRoot`]). Each block is read as in a range.
//! - `GetBlocksByHead` is a [`ParentWalk`]: `count` capped at [`MAX_BLOCKS`], stamped by its
//!   first read (before the stream opens), then one block per read as the client reads, at
//!   most one body ahead. cl-p2p reads it at its peer's pace for BeaconBlocksByHead (#230), so
//!   the stream lives [`HEAD_WALK_TIMEOUT`] while each step's read transaction is checked
//!   against the call timeout from the step's start (the first step's from the call's); its
//!   `finalized` is a lookup in the finalized slot index, `false` until a block of the walk is on the
//!   finalized chain at or above the index's floor (not proven). A `count` of 0 still reads the
//!   stamp. Each frame waits for the client until the
//!   stream's end at most, so a stalled client holds nothing past it, and at most
//!   [`MAX_HEAD_STREAMS`] streams are open at once: a call past them is `RESOURCE_EXHAUSTED`, unread.
//!   It waits only while the walk's reader is sound: once a read finds it broken (the env
//!   wants recovery), the stream takes no further step, drops the walk and its reader at once
//!   (so the env can reopen: MDBX refuses a second open in one process while one lives), and
//!   ends with `UNAVAILABLE` if the client has room for it, without waiting.
//! - `GetChainHead` carries the stamp's head and its finalized block's slot (`finalized_slot`,
//!   where cl-p2p splits a BeaconBlocksByRange answer between cl-store and cl-chain); the stamp
//!   holds no checkpoint epoch, justified checkpoint or head state root, so those
//!   fields stay empty. `earliest_available_slot` here is blocks, not columns: the floor of the
//!   finalized slot index ([`Reader::block_floor`]), below which `GetBlocksByRange` is
//!   `OUT_OF_RANGE`. cl-p2p refuses a range by it. The column floor is in cl-chain's `GetStatus`.
//! - `GetDataColumnsByRange` is served when [`StoreServer::with_columns`] attached the column
//!   env (`UNAVAILABLE` while that env is down, as for the store env): sidecars at or below that
//!   env's finalized watermark, each body stamped with the chain env's head. One answer holds at
//!   most 8 MiB and 756 sidecars, cut before a later block that would pass that budget (the
//!   first block is read whole), and those frames are built before the first is sent. A start below the custody claim, or a finalized range with nothing
//!   stored, is `UNAVAILABLE`. At most [`MAX_COLUMN_READS`] of these answers are open at once; a
//!   call past them is `UNAVAILABLE`, unread. A client that does not read its answer loses it
//!   ([`ipc::answer::bounded`]).
//!   An index outside the recorded custody columns is `UNAVAILABLE` too.
//!   Without that env the call stays `UNIMPLEMENTED`. cl-p2p asks here first for a peer's range,
//!   then asks cl-chain from the slot after the last block served here. cl-chain serves the whole
//!   range when nothing is served here.
//! - `GetState` answers `root`, `fork`, `finality_checkpoints` and `validators` from a stored
//!   epoch snapshot, decoded as the fork of that state's slot. A slot, a name or a root with
//!   no row is `NOT_FOUND`. An empty path (full SSZ) is `UNIMPLEMENTED`: a beacon state does
//!   not fit one unary envelope. `params_json` over 64 KiB is `INVALID_ARGUMENT`
//!   (`ERROR_CODE_CONTRACT_VIOLATION`). At most [`MAX_STATE_READS`] of these reads run at
//!   once; a call past them is `UNAVAILABLE`, unread. `GetValidators` is the unfiltered list:
//!   one JSON chunk at a time. The open and the decode use the call deadline. Emitting uses
//!   [`VALIDATOR_STREAM_TIMEOUT`], and a chunk the reader does not take within
//!   [`VALIDATOR_CHUNK_SEND_TIMEOUT`] drops the permit and the decoded state. Either
//!   wait ends the gRPC stream with `DEADLINE_EXCEEDED`, not a clean close. A failure
//!   before the first chunk fails the call. A failure after a chunk is an error body.
//!   An empty list is one empty chunk, so the body still carries `ReadMeta`.
//!   `GetStateSsz` streams the stored SSZ of one snapshot, a chunk of at most
//!   `MAX_PAYLOAD_SIZE` at a time, from one read transaction. A chunk that the client does not take
//!   within [`STATE_CHUNK_SEND_TIMEOUT`] ends it `DEADLINE_EXCEEDED`, and frees the state.
//! - `GetEnvelopesByRange` and `GetEnvelopesByRoot` serve the payload envelopes of finalized blocks
//!   (`crate::envelopes`), at most [`MAX_BLOCKS`] slots or roots and 8 MiB (but at least one
//!   envelope). Their last body says where the next call goes on. A range ends before a block whose
//!   payload is on the chain and whose envelope is not stored. At most [`MAX_ENVELOPE_READS`] of
//!   these answers are open at once, and one caller has at most [`MAX_CALLER_ENVELOPE_ANSWERS`]
//!   that it did not read yet; a call past either limit is `RESOURCE_EXHAUSTED`, unread.
//! - `GetPayloadEnvelope`, `GetDataColumns` and `include_envelopes` run the contract checks
//!   and answer `UNIMPLEMENTED`.
//! - The method ACL is [`store_acl`]. [`crate::service::serve`] is the one way to serve a
//!   [`StoreServer`] outside the tests, and it puts the ACL in front.

use std::{
    collections::BTreeSet,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use consensus_types::ForkName;
use ethswarm_proto::common::{Envelope, ErrorCode, Hello, PayloadType};
use ethswarm_proto::store as pb;
use ipc::{
    acl::{AclError, AclTables, MethodAcl},
    answer::{bounded, AnswerPlace, AnswerPlaces, MAX_UNSENT_ANSWERS},
    deadline::grpc_timeout,
    error::wire_error,
    frame::OutFrame,
    hello::stream_hello,
    peercred::peer_uid,
    stub::{self, StubStream},
    Link,
};
use pb::{
    block_id::Id,
    store_service_server::{StoreService, StoreServiceServer},
};
use prost::Message;
use svc_runtime::Services;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt as _};
#[cfg(any(test, feature = "test-hooks"))]
use tonic::service::Routes;
use tonic::{metadata::MetadataMap, Code, Request, Response, Status};

use crate::{
    columns::Columns,
    envelopes::StoredEnvelope,
    ranges::{AtRoot, FinalizedColumn, FinalizedRow, MAX_COLUMN_SIDECARS},
    reader::{
        system_clock, Block, BlockRef, Clock, Deadline, ParentWalk, ReadError, Reader, Root, Stamp,
        Stamped,
    },
    recover::Recovering,
};

/// The callers of every `StoreService` method.
const CALLERS: [&str; 3] = ["cl-api", "cl-sync", "cl-p2p"];

/// Every `StoreService` method: cl-store's config gives each of them to its three callers
/// ([`store_acl`]).
pub const METHODS: [&str; 13] = [
    "/ethswarm.store.v1.StoreService/GetBlock",
    "/ethswarm.store.v1.StoreService/GetState",
    "/ethswarm.store.v1.StoreService/GetValidators",
    "/ethswarm.store.v1.StoreService/GetStateSsz",
    "/ethswarm.store.v1.StoreService/GetDataColumns",
    "/ethswarm.store.v1.StoreService/GetPayloadEnvelope",
    "/ethswarm.store.v1.StoreService/GetBlocksByRange",
    "/ethswarm.store.v1.StoreService/GetDataColumnsByRange",
    "/ethswarm.store.v1.StoreService/GetChainHead",
    "/ethswarm.store.v1.StoreService/GetBlocksByHead",
    "/ethswarm.store.v1.StoreService/GetBlocksByRoot",
    "/ethswarm.store.v1.StoreService/GetEnvelopesByRange",
    "/ethswarm.store.v1.StoreService/GetEnvelopesByRoot",
];

/// `MAX_REQUEST_BLOCKS_DENEB`: the most blocks one range or parent walk serves, and the most
/// roots one by-root call names.
pub const MAX_BLOCKS: u64 = 128;

/// The UIDs of cl-store's callers: cl-api, cl-sync and cl-p2p.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Callers {
    pub api: u32,
    pub sync: u32,
    pub p2p: u32,
}

/// cl-store's method ACL: every method to cl-api, cl-sync and cl-p2p, nobody else.
///
/// # Errors
///
/// The ACL does not load.
pub fn store_acl(callers: Callers) -> Result<MethodAcl, AclError> {
    let uids = [callers.api, callers.sync, callers.p2p];
    let tables = AclTables {
        callers: CALLERS
            .iter()
            .zip(uids)
            .map(|(name, uid)| ((*name).to_owned(), uid))
            .collect(),
        methods: METHODS
            .iter()
            .map(|method| ((*method).to_owned(), CALLERS.map(str::to_owned).to_vec()))
            .collect(),
    };
    MethodAcl::from_tables("cl-store", &tables)
}

/// How long one call's reads may take, unless [`StoreServer::with_timeout`] says otherwise or the
/// caller's `grpc-timeout` is sooner.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a `GetBlocksByHead` stream may run \[est\]: 10 s, past the 9.5 s cl-p2p's
/// BeaconBlocksByHead answer runs while it reads a block per peer token (#230). A step that
/// would start later fails `DEADLINE_EXCEEDED`, and a frame the client has not taken by then
/// ends the stream after the frames queued; each step's read transaction is still checked
/// against the call timeout from the step's start (the first step's from the call's start), so
/// no transaction pins MVCC pages much longer than a unary call's.
pub const HEAD_WALK_TIMEOUT: Duration = Duration::from_secs(10);

/// `GetBlocksByHead` streams open at once \[est\]: 32, twice cl-p2p's block lookups. Each holds
/// its walk and at most two blocks (one queued, one in hand) until it ends, by
/// [`HEAD_WALK_TIMEOUT`] at the latest, or at once once its reader is found broken; a call past
/// them is `RESOURCE_EXHAUSTED` (`ERROR_CODE_OVERLOADED`) before any read.
pub const MAX_HEAD_STREAMS: usize = 32;

/// Block reads at once \[est\]: 32, twice cl-p2p's block lookups
/// (`cl_p2p::rpc::limits::DEFAULT_MAX_BLOCK_LOOKUPS`), so those alone never fill them. A `GetBlock`, the
/// first read of a `GetBlocksByRange` or `GetBlocksByRoot`, and each block of those two streams is one
/// read, and copies one block at most. A call past them is `RESOURCE_EXHAUSTED`
/// (`ERROR_CODE_OVERLOADED`) before any read. An open stream waits for a place instead, for the call
/// timeout at most: it has none while its client does not read, so slow clients take no place of the
/// others.
pub const MAX_BLOCK_READS: usize = 32;

/// Column range answers at once: 8, the same bound cl-chain uses. Each holds at most one
/// answer's budget, and its place until its last frame is on its way, by
/// [`ipc::answer::ANSWER_TIMEOUT`] at the latest. At most [`MAX_UNSENT_ANSWERS`] stay in memory until
/// their clients have them: any caller can have all of these, as in cl-chain. A call past either
/// limit is `UNAVAILABLE` before any read: cl-p2p then asks cl-chain.
pub const MAX_COLUMN_READS: usize = 8;

/// Envelope answers at once: 4. Each holds its place until its last frame is on its way, by
/// [`ipc::answer::ANSWER_TIMEOUT`] at the latest. An answer has at most 10 MiB, the size of the
/// largest envelope, and stays in memory until the client has it. At most [`MAX_UNSENT_ANSWERS`]
/// do: 160 MiB in all. A call past them is `RESOURCE_EXHAUSTED` before any read: an overload, which
/// cl-p2p does not answer as a missing envelope.
pub const MAX_ENVELOPE_READS: usize = 4;

/// The [`MAX_UNSENT_ANSWERS`] places in equal shares for the three callers of the method ACL: 5
/// envelope answers for each caller UID. So the answers that a caller does not read take no unsent
/// place of another one. The share does not cover the [`MAX_ENVELOPE_READS`] open places: it is more
/// than that, so one caller can have all of them, and the calls of the others are refused meanwhile.
///
/// Services with one UID (`allow_shared_uid_without_caller_separation`) have one share together. In
/// the image all services have one UID, so this share is the whole pool there: 5 answers, not 16.
/// cl-p2p makes 2 envelope calls at once (`cl_p2p::rpc::envelopes_range::MAX_ENVELOPE_CALLS`).
pub const MAX_CALLER_ENVELOPE_ANSWERS: usize = MAX_UNSENT_ANSWERS / CALLERS.len();
const _: () = assert!(MAX_CALLER_ENVELOPE_ANSWERS > MAX_ENVELOPE_READS);

/// State reads at once. A Hoodi `BeaconState` is about 234 MB. cl-store's `MemoryMax` is 512M.
/// Two of those copies fit (468 MB). Three do not (702 MB). A call past the two is
/// `UNAVAILABLE` before any read.
pub const MAX_STATE_READS: usize = 2;

/// How long one unread `GetStateSsz` chunk may wait \[est\]: 30 s, the write timeout of cl-api
/// (`DEFAULT_WRITE_TIMEOUT_MS`), which sends the 10 MiB chunks on at the pace of its HTTP client. The
/// stream holds the state and one of [`MAX_STATE_READS`]. A client that takes no chunk for this long
/// loses the rest, and the stream ends `DEADLINE_EXCEEDED`.
pub const STATE_CHUNK_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one unread validator chunk may wait.
///
/// The decoded Hoodi state is about 234 MB and this stream holds one of [`MAX_STATE_READS`].
/// A reader that does not take the next frame within this time is stalled: the forwarder
/// marks the stream aborted and returns, the blocking task sees the closed channel, and
/// the permit and the state drop. The response then ends `DEADLINE_EXCEEDED`.
pub const VALIDATOR_CHUNK_SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// How long `GetValidators` may emit after the snapshot is decoded.
///
/// Hoodi has 1,664,885 validators in chunks of 32 rows, so that list is 52,028 chunks,
/// about 774 MB of beacon-API JSON. The open and the decode stay on [`DEFAULT_TIMEOUT`].
/// A millisecond a chunk finishes that JSON in under a minute; three minutes also covers
/// a reader taking the body. A generator past this drops the state and ends the stream
/// `DEADLINE_EXCEEDED`.
pub const VALIDATOR_STREAM_TIMEOUT: Duration = Duration::from_secs(180);

/// The `StoreService`, as [`crate::service::serve`] serves it: behind the method ACL.
///
/// It does not implement the generated `StoreService` trait, so another crate cannot put it on a
/// socket without the ACL:
///
/// ```compile_fail,E0277
/// use ethswarm_proto::store::store_service_server::StoreService;
/// fn servable<T: StoreService>() {}
/// servable::<cl_store::StoreServer>();
/// ```
///
/// The same names without that bound compile:
///
/// ```
/// use ethswarm_proto::store::store_service_server::StoreService;
/// fn servable<T: StoreService>() {}
/// fn named<T>() {}
/// named::<cl_store::StoreServer>();
/// ```
#[derive(Clone)]
pub struct StoreServer {
    link: Link,
    store: Arc<Recovering>,
    timeout: Duration,
    clock: Clock,
    /// How long a `GetBlocksByHead` stream lives ([`HEAD_WALK_TIMEOUT`]).
    walk: Duration,
    /// The open `GetBlocksByHead` streams' places ([`MAX_HEAD_STREAMS`]).
    head_streams: Arc<Semaphore>,
    /// Block reads in flight ([`MAX_BLOCK_READS`]).
    block_reads: Arc<Semaphore>,
    /// The places of the column answers ([`MAX_COLUMN_READS`]).
    column_reads: AnswerPlaces,
    /// The places of the envelope answers ([`MAX_ENVELOPE_READS`], [`MAX_CALLER_ENVELOPE_ANSWERS`]).
    envelope_reads: AnswerPlaces,
    /// State reads in flight ([`MAX_STATE_READS`]).
    state_reads: Arc<Semaphore>,
    /// The column env, read-only. `None`: `GetDataColumnsByRange` stays unimplemented.
    columns: Option<Arc<Recovering<Columns>>>,
    /// Fail `GetValidators` after this many chunks. `Some(0)` fails before any chunk.
    #[cfg(any(test, feature = "test-hooks"))]
    validator_stop: Option<usize>,
}

impl StoreServer {
    /// The `StoreService` over `reader`, an env this process opened already and never reopens.
    #[must_use]
    pub fn new(link: Link, reader: Arc<Reader>) -> Self {
        Self::recovering(link, Arc::new(Recovering::fixed(reader)))
    }

    /// The `StoreService` over the env `store` holds, reopened when it fails.
    #[must_use]
    pub fn recovering(link: Link, store: Arc<Recovering>) -> Self {
        Self {
            link,
            store,
            timeout: DEFAULT_TIMEOUT,
            clock: system_clock(),
            walk: HEAD_WALK_TIMEOUT,
            head_streams: Arc::new(Semaphore::new(MAX_HEAD_STREAMS)),
            block_reads: Arc::new(Semaphore::new(MAX_BLOCK_READS)),
            column_reads: AnswerPlaces::new(MAX_COLUMN_READS, MAX_UNSENT_ANSWERS),
            envelope_reads: AnswerPlaces::new(MAX_ENVELOPE_READS, MAX_CALLER_ENVELOPE_ANSWERS),
            state_reads: Arc::new(Semaphore::new(MAX_STATE_READS)),
            columns: None,
            #[cfg(any(test, feature = "test-hooks"))]
            validator_stop: None,
        }
    }

    /// Serves `GetDataColumnsByRange` from `columns`, the column writer's env opened read-only,
    /// and reopened when it fails.
    ///
    /// The chain env's column tables stay empty. Production rows live in this env.
    #[must_use]
    pub fn with_columns(mut self, columns: Arc<Recovering<Columns>>) -> Self {
        self.columns = Some(columns);
        self
    }

    /// The same server with another per-call deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(test)]
    fn with_walk_timeout(mut self, walk: Duration) -> Self {
        self.walk = walk;
        self
    }

    #[cfg(test)]
    fn with_head_streams(mut self, streams: usize) -> Self {
        self.head_streams = Arc::new(Semaphore::new(streams));
        self
    }

    #[cfg(test)]
    fn with_block_reads(mut self, reads: usize) -> Self {
        self.block_reads = Arc::new(Semaphore::new(reads));
        self
    }

    #[cfg(test)]
    fn with_column_reads(mut self, reads: usize) -> Self {
        self.column_reads = AnswerPlaces::new(reads, MAX_UNSENT_ANSWERS);
        self
    }

    #[cfg(test)]
    fn with_state_reads(mut self, reads: usize) -> Self {
        self.state_reads = Arc::new(Semaphore::new(reads));
        self
    }

    /// The validator stream fails after `chunks` chunks. `0` fails before the snapshot is read.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn with_validator_stop(mut self, chunks: usize) -> Self {
        self.validator_stop = Some(chunks);
        self
    }

    /// The service for svc-runtime, which puts the config's method ACL in front. Only
    /// [`crate::service::serve`] serves it.
    pub(crate) fn into_services(self) -> Services {
        Services::new().add_service(StoreServiceServer::new(Rpc(self)))
    }

    /// Every `ethswarm.store.v1` service with no ACL in front, for the tests that serve cl-store
    /// themselves. Only with the `test-hooks` feature, which only dev-dependencies enable.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn routes(self) -> Routes {
        Routes::new(StoreServiceServer::new(Rpc(self)))
    }

    /// The wait of the caller of a call that comes in now with `metadata`.
    fn caller(&self, metadata: &MetadataMap) -> CallerWait {
        let clock = Arc::clone(&self.clock);
        let Some(wait) = grpc_timeout(metadata) else {
            return CallerWait {
                reads: Deadline::never(clock),
                sends: None,
            };
        };
        CallerWait {
            reads: Deadline::after(clock, wait),
            sends: tokio::time::Instant::now().checked_add(wait),
        }
    }

    /// The deadline of a read for `caller` that starts now: the earlier of the call timeout and the
    /// caller's own.
    fn deadline(&self, caller: &CallerWait) -> Deadline {
        caller.reads.within(self.timeout)
    }

    /// `read` on `spawn_blocking`, under the deadline of a read for `caller` that starts now.
    async fn blocking<T: Send + 'static>(
        &self,
        caller: &CallerWait,
        read: impl FnOnce(&Reader, &Deadline) -> Result<T, ReadError> + Send + 'static,
    ) -> Result<T, Status> {
        self.blocking_by(self.deadline(caller), read).await
    }

    /// `read` on `spawn_blocking`, under `deadline`.
    async fn blocking_by<T: Send + 'static>(
        &self,
        deadline: Deadline,
        read: impl FnOnce(&Reader, &Deadline) -> Result<T, ReadError> + Send + 'static,
    ) -> Result<T, Status> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.read(|reader| read(reader, &deadline)))
            .await
            .map_err(|_| status(ReadError::Internal))?
            .map_err(status)
    }

    /// [`Self::blocking`] in one of the [`MAX_BLOCK_READS`] places, or refused without one. The place
    /// is held until the read ends, even if the caller is gone.
    async fn block_read<T: Send + 'static>(
        &self,
        caller: &CallerWait,
        read: impl FnOnce(&Reader, &Deadline) -> Result<T, ReadError> + Send + 'static,
    ) -> Result<T, Status> {
        let place = Arc::clone(&self.block_reads)
            .try_acquire_owned()
            .map_err(|_| status(ReadError::Overloaded))?;
        self.blocking(caller, move |reader, deadline| {
            let _place = place;
            read(reader, deadline)
        })
        .await
    }

    /// The block of `row` for an open stream, which waits for one of the [`MAX_BLOCK_READS`] places.
    /// The wait counts as time of the read.
    async fn stream_block(&self, caller: &CallerWait, row: FinalizedRow) -> Result<Block, Status> {
        let deadline = self.deadline(caller);
        let place = Arc::clone(&self.block_reads).acquire_owned();
        let place: OwnedSemaphorePermit =
            tokio::time::timeout_at(caller.send_by(self.timeout), place)
                .await
                .map_err(|_| status(ReadError::DeadlineExceeded))?
                .map_err(|_| status(ReadError::Internal))?;
        self.blocking_by(deadline, move |reader, deadline| {
            let _place = place;
            reader.finalized_block(row, deadline)
        })
        .await
    }

    /// `column` as an envelope at `seq`, with its slot's fork digest. The SSZ stays opaque:
    /// the store checks the digest and does not decode a data-column sidecar.
    fn column_envelope(&self, column: FinalizedColumn, seq: u64) -> Result<Envelope, Status> {
        let digest = self
            .link
            .fork_digest_at_slot(column.slot)
            .ok_or_else(|| status(ReadError::Internal))?;
        Ok(Envelope {
            fork_digest: digest.to_vec(),
            slot: column.slot,
            root: column.block_root.to_vec(),
            ssz: column.ssz,
            payload_type: PayloadType::DataColumnSidecar as i32,
            trace_id: Vec::new(),
            seq,
        })
    }

    /// `stored` as an envelope at `seq`, with its slot's fork digest.
    fn payload_envelope(&self, stored: StoredEnvelope, seq: u64) -> Result<Envelope, Status> {
        let digest = self
            .link
            .fork_digest_at_slot(stored.slot)
            .ok_or_else(|| status(ReadError::Internal))?;
        Ok(Envelope {
            fork_digest: digest.to_vec(),
            slot: stored.slot,
            root: stored.root.to_vec(),
            ssz: stored.ssz,
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            trace_id: Vec::new(),
            seq,
        })
    }

    /// A place for one envelope answer to the UID `caller`.
    fn envelope_place(&self, caller: Option<u32>) -> Result<AnswerPlace, Status> {
        let place = self.envelope_reads.try_take(caller);
        place.ok_or_else(|| status(ReadError::Overloaded))
    }

    /// `block` as an envelope at `seq` (0 in a unary response), with its slot's fork digest.
    fn envelope(&self, block: Block, seq: u64) -> Result<Envelope, Status> {
        let digest = self
            .link
            .fork_digest_at_slot(block.slot)
            .ok_or_else(|| status(ReadError::Internal))?;
        Ok(Envelope {
            fork_digest: digest.to_vec(),
            slot: block.slot,
            root: block.root.to_vec(),
            ssz: block.ssz,
            payload_type: PayloadType::SignedBeaconBlock as i32,
            trace_id: Vec::new(),
            seq,
        })
    }

    /// The hello a stream opens with (a fresh server generation).
    fn hello(&self) -> Result<Hello, Status> {
        stream_hello(&self.link.local())
            .map(|(_, hello)| hello)
            .map_err(|e| e.to_status())
    }

    /// Streams `walk` after `hello`, `next` its first read, until the walk or the client is
    /// done, the stream's end (`until`), or the walk's reader is found broken: then (`true`)
    /// it returns at once, with the walk and its reader dropped.
    async fn serve_walk(
        &self,
        tx: &mpsc::Sender<Result<pb::GetBlocksByHeadResponse, Status>>,
        hello: Hello,
        mut walk: ParentWalk,
        mut next: Option<Stamped<Block>>,
        until: tokio::time::Instant,
    ) -> bool {
        let hello = Ok(pb::GetBlocksByHeadResponse::hello(hello));
        match send_while_sound(tx, hello, until, walk.reader()).await {
            Sent::Went => {}
            Sent::Dropped => return false,
            Sent::Broken => return true,
        }
        let mut seq = 0;
        while let Some(read) = next {
            seq += 1;
            let body = self.head_body(read, seq);
            let failed = body.is_err();
            let body = body.map(pb::GetBlocksByHeadResponse::body);
            match send_while_sound(tx, body, until, walk.reader()).await {
                Sent::Went if !failed => {}
                Sent::Went | Sent::Dropped => return false,
                Sent::Broken => return true,
            }
            if walk.reader().is_broken() {
                return true;
            }
            match step(walk).await {
                Ok((rest, after)) => (walk, next) = (rest, after),
                Err(status) => {
                    // The walk went with the failed step.
                    send_by(tx, Err(status), until).await;
                    return false;
                }
            }
        }
        false
    }

    fn head_body(
        &self,
        read: Stamped<Block>,
        seq: u64,
    ) -> Result<pb::GetBlocksByHeadResponseBody, Status> {
        let meta = read_meta(&read.stamp, read.value.finalized);
        Ok(pb::GetBlocksByHeadResponseBody {
            block: Some(self.envelope(read.value, seq)?),
            meta: Some(meta),
            error: None,
        })
    }
}

/// How long the caller of one call waits for it: its `grpc-timeout`, from when the call came in. For
/// ever without one.
#[derive(Clone)]
struct CallerWait {
    /// On the server's clock, for the reads.
    reads: Deadline,
    /// On tokio's clock, for the frames.
    sends: Option<tokio::time::Instant>,
}

impl CallerWait {
    /// `limit` from now, or the end of the wait if that is sooner.
    fn send_by(&self, limit: Duration) -> tokio::time::Instant {
        let by = tokio::time::Instant::now() + limit;
        self.sends.map_or(by, |end| end.min(by))
    }
}

enum ValidatorNote {
    Head(crate::state::ValidatorHead),
    Chunk(Vec<u8>),
    Failed(ReadError),
}

/// Opens the snapshot by `opened_by`, then emits chunks while `caller` waits, for
/// [`VALIDATOR_STREAM_TIMEOUT`] at most. The permit stays with the caller until this returns.
fn drive_validators(
    store: Arc<Recovering>,
    ask: crate::state::Ask,
    opened_by: Deadline,
    caller: &CallerWait,
    stop_after: Option<usize>,
    tx: mpsc::Sender<ValidatorNote>,
) {
    if stop_after == Some(0) {
        let _ = tx.blocking_send(ValidatorNote::Failed(ReadError::Overloaded));
        return;
    }
    let opened = match store.read(|reader| crate::state::open_validators(reader, &ask, &opened_by))
    {
        Ok(opened) => opened,
        Err(err) => {
            let _ = tx.blocking_send(ValidatorNote::Failed(err));
            return;
        }
    };
    if tx
        .blocking_send(ValidatorNote::Head(opened.head()))
        .is_err()
    {
        return;
    }
    // The 2 s call deadline covered the open. The list has its own bound.
    let streaming = caller.reads.within(VALIDATOR_STREAM_TIMEOUT);
    if let Err(err) = opened.write(&streaming, stop_after, |chunk| {
        tx.blocking_send(ValidatorNote::Chunk(chunk))
            .map_err(|_| ReadError::Unavailable)
    }) {
        let _ = tx.blocking_send(ValidatorNote::Failed(err));
    }
}

async fn forward_validators(
    tx: mpsc::Sender<Result<pb::GetValidatorsResponse, Status>>,
    mut notes: mpsc::Receiver<ValidatorNote>,
    link: Link,
    hello: Hello,
    head: crate::state::ValidatorHead,
    stream_end: tokio::time::Instant,
    aborted: Arc<AtomicBool>,
) {
    // Set before `tx` drops. A clean end of `notes` leaves the flag clear, so the
    // caller still sees a finished list. A timeout must not look like that end.
    let abort = || aborted.store(true, Ordering::Release);
    if !send_chunk(&tx, Ok(pb::GetValidatorsResponse::hello(hello)), stream_end).await {
        abort();
        return;
    }
    let mut seq = 0u64;
    while let Some(note) = notes.recv().await {
        if tokio::time::Instant::now() >= stream_end {
            abort();
            return;
        }
        let (frame, stop) = match note {
            ValidatorNote::Chunk(bytes) => match validator_envelope(&link, &head, seq + 1, bytes) {
                Ok(chunk) => {
                    seq += 1;
                    (
                        Ok(pb::GetValidatorsResponse::body(
                            pb::GetValidatorsResponseBody {
                                chunk: Some(chunk),
                                meta: Some(read_meta(&head.stamp, head.finalized)),
                                error: None,
                            },
                        )),
                        false,
                    )
                }
                Err(err) => (Err(err), true),
            },
            ValidatorNote::Failed(err) => (
                Ok(pb::GetValidatorsResponse::body(validator_error(&head, err))),
                true,
            ),
            ValidatorNote::Head(_) => (Err(status(ReadError::Internal)), true),
        };
        // A send that times out sets the flag and drops `notes` on return, so the
        // blocking task releases the decoded state and the state-read permit. The
        // response stream then ends `DEADLINE_EXCEEDED` once the queued frame is taken.
        if !send_chunk(&tx, frame, stream_end).await {
            abort();
            return;
        }
        if stop {
            return;
        }
    }
}

/// The frames of a forwarder task. When the forwarder aborted, the end is `DEADLINE_EXCEEDED`
/// rather than a clean close: a cut list or state must not look finished.
struct ForwardedStream<T> {
    inner: ReceiverStream<Result<T, Status>>,
    aborted: Arc<AtomicBool>,
    reported: bool,
}

impl<T> Stream for ForwardedStream<T> {
    type Item = Result<T, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.reported {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(None) if this.aborted.load(Ordering::Acquire) => {
                this.reported = true;
                Poll::Ready(Some(Err(status(ReadError::DeadlineExceeded))))
            }
            other => other,
        }
    }
}

/// One frame, or give up. The chunk wait and the stream bound both end the forwarder.
async fn send_chunk<T>(tx: &mpsc::Sender<T>, frame: T, stream_end: tokio::time::Instant) -> bool {
    let chunk_end = tokio::time::Instant::now() + VALIDATOR_CHUNK_SEND_TIMEOUT;
    send_by(tx, frame, chunk_end.min(stream_end)).await
}

fn state_envelope(
    link: &Link,
    slot: u64,
    root: Root,
    seq: u64,
    ssz: Vec<u8>,
) -> Result<Envelope, Status> {
    if ssz.len() > crate::stamp::MAX_SSZ_BYTES {
        return Err(status(ReadError::Internal));
    }
    let digest = link
        .fork_digest_at_slot(slot)
        .ok_or_else(|| status(ReadError::Internal))?;
    Ok(Envelope {
        fork_digest: digest.to_vec(),
        slot,
        root: root.to_vec(),
        ssz,
        payload_type: PayloadType::BeaconState as i32,
        trace_id: Vec::new(),
        seq,
    })
}

fn validator_envelope(
    link: &Link,
    head: &crate::state::ValidatorHead,
    seq: u64,
    ssz: Vec<u8>,
) -> Result<Envelope, Status> {
    if ssz.len() > crate::state::VALIDATOR_CHUNK_MAX {
        return Err(status(ReadError::Internal));
    }
    let digest = link
        .fork_digest_at_slot(head.slot)
        .ok_or_else(|| status(ReadError::Internal))?;
    Ok(Envelope {
        fork_digest: digest.to_vec(),
        slot: head.slot,
        root: head.root.to_vec(),
        ssz,
        payload_type: PayloadType::Json as i32,
        trace_id: Vec::new(),
        seq,
    })
}

fn validator_error(
    head: &crate::state::ValidatorHead,
    err: ReadError,
) -> pb::GetValidatorsResponseBody {
    let code = match err {
        ReadError::Unavailable | ReadError::BelowFloor => ErrorCode::ResourceUnavailable,
        ReadError::NotFound => ErrorCode::NotFound,
        ReadError::DeadlineExceeded => ErrorCode::DeadlineExceeded,
        ReadError::Overloaded => ErrorCode::Overloaded,
        ReadError::Internal => ErrorCode::Invalid,
    };
    pb::GetValidatorsResponseBody {
        chunk: None,
        meta: Some(read_meta(&head.stamp, head.finalized)),
        error: Some(wire_error(code, err.to_string())),
    }
}

/// The status a failed read fails its call with.
fn status(err: ReadError) -> Status {
    let (code, error) = match err {
        ReadError::Unavailable => (Code::Unavailable, ErrorCode::ResourceUnavailable),
        ReadError::BelowFloor => (Code::OutOfRange, ErrorCode::ResourceUnavailable),
        ReadError::NotFound => (Code::NotFound, ErrorCode::NotFound),
        ReadError::DeadlineExceeded => (Code::DeadlineExceeded, ErrorCode::DeadlineExceeded),
        ReadError::Overloaded => (Code::ResourceExhausted, ErrorCode::Overloaded),
        ReadError::Internal => return Status::internal(err.to_string()),
    };
    failed(code, error, &err.to_string())
}

/// `code`, with `error` and `detail` as the `common.v1.Error` in the details.
fn failed(code: Code, error: ErrorCode, detail: &str) -> Status {
    let details = wire_error(error, detail).encode_to_vec();
    Status::with_details(code, detail, details.into())
}

fn invalid(detail: &str) -> Status {
    failed(Code::InvalidArgument, ErrorCode::Invalid, detail)
}

/// Each index below `NUMBER_OF_COLUMNS`, named once, and `count * len(columns)` at most
/// [`MAX_COLUMN_SIDECARS`].
fn check_column_request(columns: &[u64], count: u64) -> Result<(), Status> {
    if columns
        .iter()
        .any(|index| *index >= cl_chain_columns::NUMBER_OF_COLUMNS)
    {
        return Err(invalid("a column index is below 128"));
    }
    let unique: BTreeSet<u64> = columns.iter().copied().collect();
    if unique.len() != columns.len() {
        return Err(invalid("a column index is named once"));
    }
    if count.saturating_mul(columns.len() as u64) > MAX_COLUMN_SIDECARS {
        return Err(invalid("count times columns is at most 16384"));
    }
    Ok(())
}

/// The end of the slot range, `start + count`, fits in 64 bits.
fn check_slots(start: u64, count: u64) -> Result<(), Status> {
    match start.checked_add(count) {
        Some(_) => Ok(()),
        None => Err(invalid("start_slot plus count is past the last slot")),
    }
}

fn root_of(bytes: &[u8]) -> Result<Root, Status> {
    bytes
        .try_into()
        .map_err(|_| invalid("a block root is 32 bytes"))
}

fn state_view(path: &str) -> Result<crate::state::View, Status> {
    match path {
        "root" => Ok(crate::state::View::Root),
        "fork" => Ok(crate::state::View::Fork),
        "finality_checkpoints" => Ok(crate::state::View::Finality),
        "validators" => Ok(crate::state::View::Validators),
        _ => Err(invalid(
            "state path: root, fork, finality_checkpoints or validators",
        )),
    }
}

fn state_id(req: &pb::GetStateRequest) -> Result<crate::state::StateRef, Status> {
    state_ref(req.id.as_ref(), req.by_block_root)
}

fn state_ref(
    id: Option<&pb::BlockId>,
    by_block_root: bool,
) -> Result<crate::state::StateRef, Status> {
    let id = id.and_then(|id| id.id.as_ref()).ok_or_else(|| {
        invalid("state id: head, finalized, justified, genesis, a slot or a root")
    })?;
    Ok(match id {
        Id::Named(name) if name == "head" => crate::state::StateRef::Head,
        Id::Named(name) if name == "finalized" => crate::state::StateRef::Finalized,
        Id::Named(name) if name == "justified" => crate::state::StateRef::Justified,
        Id::Named(name) if name == "genesis" => crate::state::StateRef::Genesis,
        Id::Slot(slot) => crate::state::StateRef::Slot(*slot),
        Id::Root(bytes) => {
            let root = root_of(bytes)?;
            if by_block_root {
                crate::state::StateRef::BlockRoot(root)
            } else {
                crate::state::StateRef::StateRoot(root)
            }
        }
        Id::Named(_) => {
            return Err(invalid(
                "state id: head, finalized, justified, genesis, a slot or a root",
            ));
        }
    })
}

fn state_filter(bytes: &[u8]) -> Result<crate::state::Filter, Status> {
    if bytes.is_empty() {
        return Ok(crate::state::Filter {
            ids: Vec::new(),
            statuses: Vec::new(),
        });
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("params_json is not json"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| invalid("params_json is an object"))?;
    let mut ids = Vec::new();
    if let Some(raw) = obj.get("ids") {
        let list = raw
            .as_array()
            .ok_or_else(|| invalid("validator ids are strings"))?;
        for item in list {
            let text = item
                .as_str()
                .ok_or_else(|| invalid("validator ids are strings"))?;
            ids.push(val_id(text)?);
        }
    }
    let mut statuses = Vec::new();
    if let Some(raw) = obj.get("statuses") {
        let list = raw
            .as_array()
            .ok_or_else(|| invalid("validator statuses are strings"))?;
        for item in list {
            let text = item
                .as_str()
                .ok_or_else(|| invalid("validator statuses are strings"))?;
            if !known_status(text) {
                return Err(invalid("unknown validator status"));
            }
            statuses.push(text.to_owned());
        }
    }
    Ok(crate::state::Filter { ids, statuses })
}

fn val_id(text: &str) -> Result<crate::state::ValId, Status> {
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        let index = text
            .parse()
            .map_err(|_| invalid("validator index does not fit"))?;
        return Ok(crate::state::ValId::Index(index));
    }
    let Some(digits) = text.strip_prefix("0x") else {
        return Err(invalid("validator id is an index or a pubkey"));
    };
    if digits.len() != 96 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("validator id is an index or a pubkey"));
    }
    let mut pubkey = [0u8; 48];
    for (i, byte) in pubkey.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16)
            .map_err(|_| invalid("validator id is an index or a pubkey"))?;
    }
    Ok(crate::state::ValId::Pubkey(pubkey))
}

fn known_status(text: &str) -> bool {
    matches!(
        text,
        "pending_initialized"
            | "pending_queued"
            | "active_ongoing"
            | "active_exiting"
            | "active_slashed"
            | "exited_unslashed"
            | "exited_slashed"
            | "withdrawal_possible"
            | "withdrawal_done"
            | "pending"
            | "active"
            | "exited"
            | "withdrawal"
    )
}

fn read_meta(stamp: &Stamp, finalized: bool) -> pb::ReadMeta {
    pb::ReadMeta {
        as_of_seq: stamp.head_seq,
        as_of_root: stamp.head_root.to_vec(),
        as_of_slot: stamp.head_slot,
        execution_optimistic: false,
        finalized,
    }
}

/// Sends `frame` unless `until` passes first: whether it went.
async fn send_by<T>(tx: &mpsc::Sender<T>, frame: T, until: tokio::time::Instant) -> bool {
    matches!(
        tokio::time::timeout_at(until, tx.send(frame)).await,
        Ok(Ok(()))
    )
}

/// How a frame of a `GetBlocksByHead` stream fared.
enum Sent {
    /// It went.
    Went,
    /// The client is gone, or the stream's end came first.
    Dropped,
    /// The walk's reader was found broken first: the frame did not go.
    Broken,
}

/// [`send_by`], unless `reader` is found broken first (checked before the frame is offered).
async fn send_while_sound<T>(
    tx: &mpsc::Sender<T>,
    frame: T,
    until: tokio::time::Instant,
    reader: &Reader,
) -> Sent {
    tokio::select! {
        biased;
        () = reader.broken() => Sent::Broken,
        went = send_by(tx, frame, until) => if went { Sent::Went } else { Sent::Dropped },
    }
}

/// The walk's next block, read on `spawn_blocking`.
async fn step(mut walk: ParentWalk) -> Result<(ParentWalk, Option<Stamped<Block>>), Status> {
    let (walk, next) = tokio::task::spawn_blocking(move || {
        let next = walk.next();
        (walk, next)
    })
    .await
    .map_err(|_| status(ReadError::Internal))?;
    Ok((walk, next.transpose().map_err(status)?))
}

/// The RPCs of a [`StoreServer`]. Private, so that no other crate can serve them past the ACL.
#[derive(Clone)]
struct Rpc(StoreServer);

impl std::ops::Deref for Rpc {
    type Target = StoreServer;

    fn deref(&self) -> &StoreServer {
        &self.0
    }
}

#[tonic::async_trait]
impl StoreService for Rpc {
    type GetDataColumnsStream = StubStream<pb::GetDataColumnsResponse>;
    type GetBlocksByRangeStream = StubStream<pb::GetBlocksByRangeResponse>;
    type GetDataColumnsByRangeStream = StubStream<pb::GetDataColumnsByRangeResponse>;
    type GetBlocksByHeadStream = StubStream<pb::GetBlocksByHeadResponse>;
    type GetBlocksByRootStream = StubStream<pb::GetBlocksByRootResponse>;
    type GetEnvelopesByRangeStream = StubStream<pb::GetEnvelopesByRangeResponse>;
    type GetEnvelopesByRootStream = StubStream<pb::GetEnvelopesByRootResponse>;
    type GetValidatorsStream = StubStream<pb::GetValidatorsResponse>;
    type GetStateSszStream = StubStream<pb::GetStateSszResponse>;

    async fn get_block(
        &self,
        request: Request<pb::GetBlockRequest>,
    ) -> Result<Response<pb::GetBlockResponse>, Status> {
        let caller = self.caller(request.metadata());
        let at = match request.into_inner().id.and_then(|id| id.id) {
            Some(Id::Root(root)) => BlockRef::Root(root_of(&root)?),
            Some(Id::Slot(slot)) => BlockRef::Slot(slot),
            Some(Id::Named(name)) if name == "head" => BlockRef::Head,
            Some(Id::Named(name)) if name == "finalized" => BlockRef::Finalized,
            _ => return Err(invalid("block id: a root, a slot, head or finalized")),
        };
        let read = self.block_read(&caller, move |r, d| r.block(at, d)).await?;
        let meta = read_meta(&read.stamp, read.value.finalized);
        Ok(Response::new(pb::GetBlockResponse {
            block: Some(self.envelope(read.value, 0)?),
            meta: Some(meta),
            error: None,
        }))
    }

    async fn get_state(
        &self,
        request: Request<pb::GetStateRequest>,
    ) -> Result<Response<pb::GetStateResponse>, Status> {
        let caller = self.caller(request.metadata());
        let req = request.into_inner();
        if req.params_json.len() > 65_536 {
            return Err(failed(
                Code::InvalidArgument,
                ErrorCode::ContractViolation,
                "params_json is at most 65536 bytes",
            ));
        }
        if req.path.is_empty() {
            // Before any read. The stub suffix is how the contract suite tells a handler's
            // UNIMPLEMENTED from tonic's answer to an unrouted call.
            return Err(stub::not_implemented(
                "full beacon state SSZ (not a unary response)",
            ));
        }
        let view = state_view(&req.path)?;
        let id = state_id(&req)?;
        let filter = state_filter(&req.params_json)?;
        // Held until the read ends. Past the cap the call reads nothing.
        let permit = Arc::clone(&self.state_reads)
            .try_acquire_owned()
            .map_err(|_| status(ReadError::Unavailable))?;
        let spe = self.link.slots_per_epoch().max(1);
        let ask = crate::state::Ask {
            id,
            view,
            filter,
            spe,
            schedule: *self.link.schedule(),
        };
        let read = self
            .blocking(&caller, move |r, d| {
                let _permit = permit;
                crate::state::read(r, &ask, d)
            })
            .await?;
        Ok(Response::new(pb::GetStateResponse {
            state: None,
            json: read.value.json,
            meta: Some(read_meta(&read.stamp, read.value.finalized)),
            error: None,
        }))
    }

    async fn get_validators(
        &self,
        request: Request<pb::GetValidatorsRequest>,
    ) -> Result<Response<Self::GetValidatorsStream>, Status> {
        let caller = self.caller(request.metadata());
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|err| err.to_status())?;
        if req.params_json.len() > 65_536 {
            return Err(failed(
                Code::InvalidArgument,
                ErrorCode::ContractViolation,
                "params_json is at most 65536 bytes",
            ));
        }
        if !req.params_json.is_empty() {
            return Err(invalid("filters use GetState"));
        }
        let id = state_ref(req.id.as_ref(), req.by_block_root)?;
        let permit = Arc::clone(&self.state_reads)
            .try_acquire_owned()
            .map_err(|_| status(ReadError::Unavailable))?;
        let ask = crate::state::Ask {
            id,
            view: crate::state::View::Validators,
            filter: crate::state::Filter {
                ids: Vec::new(),
                statuses: Vec::new(),
            },
            spe: self.link.slots_per_epoch().max(1),
            schedule: *self.link.schedule(),
        };
        #[cfg(any(test, feature = "test-hooks"))]
        let stop_after = self.validator_stop;
        #[cfg(not(any(test, feature = "test-hooks")))]
        let stop_after = None;
        let (notes_tx, mut notes_rx) = mpsc::channel(1);
        let store = Arc::clone(&self.store);
        let (opened_by, emits) = (self.deadline(&caller), caller.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            drive_validators(store, ask, opened_by, &emits, stop_after, notes_tx);
        });
        let head = match notes_rx.recv().await {
            Some(ValidatorNote::Head(head)) => head,
            Some(ValidatorNote::Failed(err)) => return Err(status(err)),
            Some(ValidatorNote::Chunk(_)) | None => return Err(status(ReadError::Internal)),
        };
        let hello = self.hello()?;
        let (tx, rx) = mpsc::channel(1);
        let link = self.link.clone();
        let aborted = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&aborted);
        let stream_end = caller.send_by(VALIDATOR_STREAM_TIMEOUT);
        ipc::spawn_in_span(async move {
            forward_validators(tx, notes_rx, link, hello, head, stream_end, flag).await;
        });
        Ok(Response::new(Box::pin(ForwardedStream {
            inner: ReceiverStream::new(rx),
            aborted,
            reported: false,
        })))
    }

    async fn get_state_ssz(
        &self,
        request: Request<pb::GetStateSszRequest>,
    ) -> Result<Response<Self::GetStateSszStream>, Status> {
        let caller = self.caller(request.metadata());
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|err| err.to_status())?;
        let id = state_ref(req.id.as_ref(), req.by_block_root)?;
        let permit = Arc::clone(&self.state_reads)
            .try_acquire_owned()
            .map_err(|_| status(ReadError::Unavailable))?;
        // Shared with the read, so a caller gone while it runs does not free the place early.
        let permit = Arc::new(permit);
        let held = Arc::clone(&permit);
        let ask = crate::state::Ask {
            id,
            view: crate::state::View::Root,
            filter: crate::state::Filter {
                ids: Vec::new(),
                statuses: Vec::new(),
            },
            spe: self.link.slots_per_epoch().max(1),
            schedule: *self.link.schedule(),
        };
        let read = self
            .blocking(&caller, move |r, d| {
                let _held = held;
                crate::state::read_ssz(r, &ask, d)
            })
            .await?;
        let hello = pb::GetStateSszResponse::hello(self.hello()?);
        let meta = read_meta(&read.stamp, read.value.finalized);
        let slot = read.value.slot;
        let root = read.value.root;
        let ssz = read.value.ssz;
        let ssz_len = u64::try_from(ssz.len()).map_err(|_| status(ReadError::Internal))?;
        let parts = ssz.len().div_ceil(crate::stamp::MAX_SSZ_BYTES).max(1);
        let link = self.link.clone();
        let bodies = (0..parts).map(move |index| {
            let seq = u64::try_from(index)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| status(ReadError::Internal))?;
            let start = index.saturating_mul(crate::stamp::MAX_SSZ_BYTES);
            let end = start
                .saturating_add(crate::stamp::MAX_SSZ_BYTES)
                .min(ssz.len());
            let part = ssz
                .get(start..end)
                .ok_or_else(|| status(ReadError::Internal))?
                .to_vec();
            let chunk = state_envelope(&link, slot, root, seq, part)?;
            Ok(pb::GetStateSszResponse::body(pb::GetStateSszResponseBody {
                chunk: Some(chunk),
                meta: Some(meta.clone()),
                error: None,
                ssz_len,
            }))
        });
        let (tx, rx) = mpsc::channel(1);
        let aborted = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&aborted);
        ipc::spawn_in_span(async move {
            // Held with the state until the last chunk is on its way or the client is stalled.
            let _permit = permit;
            for frame in std::iter::once(Ok(hello)).chain(bodies) {
                if !send_by(&tx, frame, caller.send_by(STATE_CHUNK_SEND_TIMEOUT)).await {
                    // Before `tx` drops: the stream reads it at the end of its frames.
                    flag.store(true, Ordering::Release);
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ForwardedStream {
            inner: ReceiverStream::new(rx),
            aborted,
            reported: false,
        })))
    }

    async fn get_data_columns(
        &self,
        request: Request<pb::GetDataColumnsRequest>,
    ) -> Result<Response<Self::GetDataColumnsStream>, Status> {
        stub::server_stream(&self.link, "get_data_columns", request.get_ref())
    }

    async fn get_payload_envelope(
        &self,
        _: Request<pb::GetPayloadEnvelopeRequest>,
    ) -> Result<Response<pb::GetPayloadEnvelopeResponse>, Status> {
        stub::unary(&self.link, "get_payload_envelope", &[])
    }

    async fn get_blocks_by_range(
        &self,
        request: Request<pb::GetBlocksByRangeRequest>,
    ) -> Result<Response<Self::GetBlocksByRangeStream>, Status> {
        let caller = self.caller(request.metadata());
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        if req.count > MAX_BLOCKS {
            return Err(invalid("count is at most 128"));
        }
        check_slots(req.start_slot, req.count)?;
        if req.include_envelopes {
            return Err(Status::unimplemented(
                "payload envelopes are in GetEnvelopesByRange",
            ));
        }
        let (start, count) = (req.start_slot, req.count);
        let read = self
            .block_read(&caller, move |r, d| r.finalized_rows(start, count, d))
            .await?;
        let hello = pb::GetBlocksByRangeResponse::hello(self.hello()?);
        let (server, meta) = (self.clone(), read_meta(&read.stamp, true));
        // Each block is read when the client takes it. tonic ends the stream at the first error.
        let bodies = tokio_stream::iter((1..).zip(read.value)).then(move |(seq, row)| {
            let (server, caller, meta) = (server.clone(), caller.clone(), meta.clone());
            async move {
                let block = server.stream_block(&caller, row).await?;
                let body = pb::GetBlocksByRangeResponseBody {
                    item: Some(server.envelope(block, seq)?),
                    meta: Some(meta),
                    error: None,
                };
                Ok::<_, Status>(pb::GetBlocksByRangeResponse::body(body))
            }
        });
        let hello = tokio_stream::once(Ok(hello));
        Ok(Response::new(Box::pin(hello.chain(bodies))))
    }

    async fn get_data_columns_by_range(
        &self,
        request: Request<pb::GetDataColumnsByRangeRequest>,
    ) -> Result<Response<Self::GetDataColumnsByRangeStream>, Status> {
        let Some(columns) = self.columns.clone() else {
            return stub::server_stream(&self.link, "get_data_columns_by_range", request.get_ref());
        };
        let caller = self.caller(request.metadata());
        let uid = peer_uid(request.extensions());
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        check_column_request(&req.columns, req.count)?;
        check_slots(req.start_slot, req.count)?;
        // Past the cap the call reads nothing. The frames below are that one answer, cut before a
        // later block that would pass its budget.
        let place = self
            .column_reads
            .try_take(uid)
            .ok_or_else(|| status(ReadError::Unavailable))?;
        let held = place.clone();
        let (start, count, indices) = (req.start_slot, req.count, req.columns);
        let store = Arc::clone(&self.store);
        let deadline = self.deadline(&caller);
        let (stamp, served) = tokio::task::spawn_blocking(move || {
            // Held until the read ends, even if the caller is gone.
            let _held = held;
            let stamp = store.read(|reader| reader.head(&deadline))?;
            // A bound, not the order of the reads: either env can be the one behind.
            let upto = stamp.finalized_slot;
            let served = columns.read(|env| env.range(start, count, &indices, upto, &deadline))?;
            Ok::<_, ReadError>((stamp, served))
        })
        .await
        .map_err(|_| status(ReadError::Internal))?
        .map_err(status)?;
        let meta = read_meta(&stamp, true);
        let mut frames = vec![Ok(pb::GetDataColumnsByRangeResponse::hello(self.hello()?))];
        for (seq, column) in (1..).zip(served) {
            let body = pb::GetDataColumnsByRangeResponseBody {
                column: Some(self.column_envelope(column, seq)?),
                meta: Some(meta.clone()),
                error: None,
            };
            frames.push(Ok(pb::GetDataColumnsByRangeResponse::body(body)));
        }
        Ok(Response::new(bounded(frames, Some(place))))
    }

    async fn get_chain_head(
        &self,
        request: Request<pb::GetChainHeadRequest>,
    ) -> Result<Response<pb::GetChainHeadResponse>, Status> {
        let caller = self.caller(request.metadata());
        let read = self.blocking(&caller, |r, d| r.block_floor(d)).await?;
        let Stamped { stamp, value } = read;
        Ok(Response::new(pb::GetChainHeadResponse {
            head_slot: stamp.head_slot,
            head_root: stamp.head_root.to_vec(),
            meta: Some(read_meta(&stamp, stamp.head_slot <= stamp.finalized_slot)),
            finalized_slot: stamp.finalized_slot,
            earliest_available_slot: value,
            ..Default::default()
        }))
    }

    async fn get_blocks_by_head(
        &self,
        request: Request<pb::GetBlocksByHeadRequest>,
    ) -> Result<Response<Self::GetBlocksByHeadStream>, Status> {
        // The call's start: its first read's deadline, queue time in the blocking hops included.
        let caller = self.caller(request.metadata());
        let first = self.deadline(&caller);
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let root = root_of(&req.root)?;
        let count = req.count.min(MAX_BLOCKS);
        // Held by the stream's task to its end; past the cap the call reads nothing.
        let place = Arc::clone(&self.head_streams)
            .try_acquire_owned()
            .map_err(|_| status(ReadError::Overloaded))?;
        let (store, timeout, lives) = (Arc::clone(&self.store), self.timeout, self.walk);
        let lives = lives.max(timeout);
        let (until, deadline) = (caller.send_by(lives), caller.reads.within(lives));
        let walk = tokio::task::spawn_blocking(move || {
            store.reader().map(|reader| {
                ParentWalk::new(reader, root, count, deadline)
                    .with_step_timeout(timeout)
                    .with_first_deadline(first)
            })
        })
        .await
        .map_err(|_| status(ReadError::Internal))?
        .map_err(status)?;
        // The stamped first read, before the stream opens: with no stamp the call fails.
        let (walk, next) = step(walk).await?;
        let hello = self.hello()?;
        let (tx, rx) = mpsc::channel(1);
        let server = self.clone();
        ipc::spawn_in_span(async move {
            let _place = place;
            // Each frame waits for the client until the stream's end at most, and only while
            // the reader is sound: a stalled client gets the frames queued, then the end, and
            // holds nothing past it, nor the reader past its break.
            if server.serve_walk(&tx, hello, walk, next, until).await {
                // The walk and its reader are gone already; the end goes only if there is room.
                let _ = tx.try_send(Err(status(ReadError::Unavailable)));
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn get_blocks_by_root(
        &self,
        request: Request<pb::GetBlocksByRootRequest>,
    ) -> Result<Response<Self::GetBlocksByRootStream>, Status> {
        let caller = self.caller(request.metadata());
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        if req.roots.len() as u64 > MAX_BLOCKS {
            return Err(invalid("at most 128 roots"));
        }
        let roots = req
            .roots
            .iter()
            .map(|root| root_of(root))
            .collect::<Result<Vec<_>, _>>()?;
        let read = {
            let roots = roots.clone();
            self.block_read(&caller, move |r, d| r.blocks_by_root(&roots, d))
                .await?
        };
        let hello = pb::GetBlocksByRootResponse::hello(self.hello()?);
        let mut seq = 0;
        let held = roots
            .into_iter()
            .zip(read.value)
            .filter_map(move |(root, at)| {
                let row = match at {
                    AtRoot::Finalized(row) => {
                        seq += 1;
                        Some((row, seq))
                    }
                    AtRoot::Unfinalized => None,
                    AtRoot::Missing => return None,
                };
                Some((root, row))
            });
        let (server, stamp) = (self.clone(), read.stamp);
        // Each block is read when the client takes it, as in a range.
        let bodies = tokio_stream::iter(held).then(move |(root, row)| {
            let (server, caller) = (server.clone(), caller.clone());
            async move {
                let mut body = pb::GetBlocksByRootResponseBody {
                    meta: Some(read_meta(&stamp, row.is_some())),
                    ..Default::default()
                };
                match row {
                    Some((row, seq)) => {
                        let block = server.stream_block(&caller, row).await?;
                        body.block = Some(server.envelope(block, seq)?);
                    }
                    None => body.unfinalized_root = root.to_vec(),
                }
                Ok::<_, Status>(pb::GetBlocksByRootResponse::body(body))
            }
        });
        let hello = tokio_stream::once(Ok(hello));
        Ok(Response::new(Box::pin(hello.chain(bodies))))
    }

    async fn get_envelopes_by_range(
        &self,
        request: Request<pb::GetEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::GetEnvelopesByRangeStream>, Status> {
        let (uid, caller) = (
            peer_uid(request.extensions()),
            self.caller(request.metadata()),
        );
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        if req.count > MAX_BLOCKS {
            return Err(invalid("count is at most 128"));
        }
        check_slots(req.start_slot, req.count)?;
        let place = self.envelope_place(uid)?;
        let gloas_from = self
            .link
            .schedule()
            .fork_epoch(ForkName::Gloas)
            .map_or(u64::MAX, |e| e.saturating_mul(self.link.slots_per_epoch()));
        let (start, count, held) = (req.start_slot, req.count, place.clone());
        let read = self
            .blocking(&caller, move |r, d| {
                // Held until the read ends, even if the caller is gone.
                let _held = held;
                r.finalized_envelopes(start, count, gloas_from, d)
            })
            .await?;
        let meta = Some(read_meta(&read.stamp, true));
        let mut frames = vec![Ok(pb::GetEnvelopesByRangeResponse::hello(self.hello()?))];
        for (seq, stored) in (1..).zip(read.value.served) {
            let body = pb::GetEnvelopesByRangeResponseBody {
                envelope: Some(self.payload_envelope(stored, seq)?),
                meta: meta.clone(),
                ..Default::default()
            };
            frames.push(Ok(pb::GetEnvelopesByRangeResponse::body(body)));
        }
        let last = pb::GetEnvelopesByRangeResponseBody {
            meta,
            next_slot: Some(read.value.next),
            ..Default::default()
        };
        frames.push(Ok(pb::GetEnvelopesByRangeResponse::body(last)));
        Ok(Response::new(bounded(frames, Some(place))))
    }

    async fn get_envelopes_by_root(
        &self,
        request: Request<pb::GetEnvelopesByRootRequest>,
    ) -> Result<Response<Self::GetEnvelopesByRootStream>, Status> {
        let (uid, caller) = (
            peer_uid(request.extensions()),
            self.caller(request.metadata()),
        );
        let req = request.into_inner();
        self.link
            .accept_hello_field(req.hello.as_ref())
            .map_err(|e| e.to_status())?;
        if req.roots.len() as u64 > MAX_BLOCKS {
            return Err(invalid("at most 128 roots"));
        }
        let roots = req
            .roots
            .iter()
            .map(|root| root_of(root))
            .collect::<Result<Vec<_>, _>>()?;
        let place = self.envelope_place(uid)?;
        let held = place.clone();
        let read = self
            .blocking(&caller, move |r, d| {
                let _held = held;
                r.envelopes_by_root(&roots, d)
            })
            .await?;
        let meta = Some(read_meta(&read.stamp, true));
        let mut frames = vec![Ok(pb::GetEnvelopesByRootResponse::hello(self.hello()?))];
        for (seq, stored) in (1..).zip(read.value.served) {
            let body = pb::GetEnvelopesByRootResponseBody {
                envelope: Some(self.payload_envelope(stored, seq)?),
                meta: meta.clone(),
                ..Default::default()
            };
            frames.push(Ok(pb::GetEnvelopesByRootResponse::body(body)));
        }
        let last = pb::GetEnvelopesByRootResponseBody {
            meta,
            next_index: u32::try_from(read.value.next).ok(),
            ..Default::default()
        };
        frames.push(Ok(pb::GetEnvelopesByRootResponse::body(last)));
        Ok(Response::new(bounded(frames, Some(place))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        reader::{Root, Stamp},
        stamp::StoreReader,
        testkit::{block, gloas_chain, stamp, Store},
    };
    use ethswarm_proto::common::{ErrorCode, PayloadType};
    use ipc::{
        answer::FRAME_TIMEOUT,
        frame::{Frame, InFrame},
        testkit::{fixture, own_cred, probe::call_unary_empty, surface::surface, Mode, Server},
    };
    use pb::{store_service_client::StoreServiceClient, ReadMeta};
    use std::{
        any::Any,
        collections::BTreeSet,
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
        time::Instant,
    };
    use store_schema::{keys::FINALIZED_INDEX_FROM_KEY, tables::META, txn::seed_unstamped};
    use tokio::net::unix::UCred;
    use tonic::{transport::server::UdsConnectInfo, Code};

    /// One stored block of a test chain.
    #[derive(Clone)]
    struct Stored {
        slot: u64,
        root: Root,
        ssz: Vec<u8>,
    }

    /// The first Fulu slot of the fixture link's schedule (Sepolia, mainnet preset): every
    /// test block is at or after it, so its fork digest is Fulu's.
    fn fulu_start() -> u64 {
        fixture::sepolia_schedule()
            .fork_epoch(ForkName::Fulu)
            .unwrap()
            * fixture::SLOTS_PER_EPOCH
    }

    /// `n` blocks, each on the one before, from the Fulu start, one per slot but the 6th slot
    /// skipped.
    fn chain(n: u64) -> Vec<Stored> {
        let mut blocks: Vec<Stored> = Vec::new();
        for i in 0..n {
            let slot = fulu_start() + i + u64::from(i >= 5);
            let parent = blocks.last().map_or([0; 32], |b| b.root);
            let (ssz, root) = block(slot, parent, i);
            blocks.push(Stored { slot, root, ssz });
        }
        blocks
    }

    /// The stamp with `head` and `finalized` blocks.
    fn stamp_of(seq: u64, head: &Stored, finalized: &Stored) -> Stamp {
        stamp(
            seq,
            (head.slot, head.root),
            (finalized.slot, finalized.root),
        )
    }

    /// The `ReadMeta` of `stamp`, for a block `finalized` or not.
    fn meta(stamp: &Stamp, finalized: bool) -> Option<ReadMeta> {
        Some(ReadMeta {
            as_of_seq: stamp.head_seq,
            as_of_root: stamp.head_root.to_vec(),
            as_of_slot: stamp.head_slot,
            execution_optimistic: false,
            finalized,
        })
    }

    fn server(store: &Store) -> StoreServer {
        StoreServer::new(fixture::v1_link(), Arc::new(store.reader()))
    }

    /// Full SSZ is not a unary response. An oversized filter and an unknown path fail before
    /// any read.
    #[tokio::test]
    async fn a_full_state_is_not_a_unary_response() {
        let store = Store::new();
        let err = Rpc(server(&store))
            .get_state(Request::new(pb::GetStateRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unimplemented);
        assert_eq!(
            err.message(),
            format!(
                "full beacon state SSZ (not a unary response){}",
                ipc::stub::NOT_IMPLEMENTED_SUFFIX
            )
        );
        let err = Rpc(server(&store))
            .get_state(Request::new(pb::GetStateRequest {
                path: "root".into(),
                params_json: vec![0; 65_537],
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        assert_eq!(err.message(), "params_json is at most 65536 bytes");
        let err = Rpc(server(&store))
            .get_state(Request::new(pb::GetStateRequest {
                path: "committees".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        let err = Rpc(server(&store))
            .get_state(Request::new(pb::GetStateRequest {
                id: Some(pb::BlockId {
                    id: Some(Id::Root(vec![1, 2, 3])),
                }),
                path: "root".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        assert_eq!(err.message(), "a block root is 32 bytes");
    }

    /// `open_validators` returns after the hello. The bodies are pulled one at a time.
    #[tokio::test]
    async fn open_validators_returns_after_hello() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = crate::fixture::Chain::open_with(dir.path(), false, 40);
        let link = crate::fixture::minimal_link();
        let server = StoreServer::new(link.clone(), std::sync::Arc::new(chain.reader()));
        let conn = Mode::InProcess.connect(Server::new(server.routes())).await;
        let mut reader = StoreReader::new(conn.transport.clone(), link);
        let mut opened = reader
            .open_validators(pb::GetValidatorsRequest {
                id: Some(pb::BlockId {
                    id: Some(pb::block_id::Id::Slot(8)),
                }),
                ..Default::default()
            })
            .await
            .expect("open");
        let first = opened.body().await.expect("first").expect("a chunk");
        assert!(first.dropped.is_empty());
        let first_bytes = first.body.chunk.expect("envelope");
        assert_eq!(first_bytes.seq, 1);
        assert_ne!(first_bytes.ssz.first(), Some(&b','));
        let second = opened.body().await.expect("second").expect("a chunk");
        let second_bytes = second.body.chunk.expect("envelope");
        assert_eq!(second_bytes.seq, 2);
        assert_eq!(second_bytes.ssz.first(), Some(&b','));
    }

    /// The contract-checking client of `server`, in process.
    async fn client(server: StoreServer) -> StoreReader<ipc::testkit::Transport> {
        let conn = Mode::InProcess.connect(Server::new(server.routes())).await;
        StoreReader::new(conn.transport.clone(), fixture::v1_link())
    }

    fn by_head(root: &[u8], count: u64) -> pb::GetBlocksByHeadRequest {
        pb::GetBlocksByHeadRequest {
            root: root.to_vec(),
            count,
            hello: None,
        }
    }

    /// `(slot, root, ssz, meta)` of each body.
    fn walked(bodies: &[pb::GetBlocksByHeadResponseBody]) -> Vec<(u64, Vec<u8>, Vec<u8>)> {
        bodies
            .iter()
            .map(|b| {
                let block = b.block.as_ref().expect("a block per body");
                assert_eq!(block.payload_type, PayloadType::SignedBeaconBlock as i32);
                (block.slot, block.root.clone(), block.ssz.clone())
            })
            .collect()
    }

    fn want(blocks: &[&Stored]) -> Vec<(u64, Vec<u8>, Vec<u8>)> {
        blocks
            .iter()
            .map(|b| (b.slot, b.root.to_vec(), b.ssz.clone()))
            .collect()
    }

    /// `GetBlocksByRoot` (the store half of BeaconBlocksByRoot): one stamped body per root
    /// held, in request order: a finalized block as an envelope (`seq` from 1, its slot's
    /// digest), a root above the finalized slot by `unfinalized_root` alone; no body for an
    /// unknown root. More than 128 roots, or a root that is not 32 bytes, is INVALID_ARGUMENT;
    /// no hello is a contract violation; with no stamp the call is UNAVAILABLE.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_root_stream() {
        let store = Store::new();
        let blocks = chain(10);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        let stamped = stamp_of(2, &blocks[9], &blocks[6]);
        store.import(&all, stamped);
        let mut reader = client(server(&store)).await;
        let by_root = |roots: Vec<Vec<u8>>| pb::GetBlocksByRootRequest { roots, hello: None };
        let roots = vec![
            blocks[8].root.to_vec(),
            blocks[2].root.to_vec(),
            vec![0xee; 32],
            blocks[6].root.to_vec(),
        ];
        let bodies = reader.get_blocks_by_root(by_root(roots)).await.unwrap();
        assert_eq!(bodies.len(), 3);
        assert_eq!(
            (bodies[0].block.as_ref(), &bodies[0].unfinalized_root),
            (None, &blocks[8].root.to_vec())
        );
        assert_eq!(bodies[0].meta, meta(&stamped, false));
        for (body, (b, seq)) in bodies[1..].iter().zip([(&blocks[2], 1), (&blocks[6], 2)]) {
            let envelope = body.block.as_ref().expect("a finalized block");
            assert_eq!(
                (envelope.slot, &envelope.root, &envelope.ssz, envelope.seq),
                (b.slot, &b.root.to_vec(), &b.ssz, seq)
            );
            assert!(body.unfinalized_root.is_empty());
            assert_eq!(body.meta, meta(&stamped, true));
        }

        let over = by_root(vec![vec![1; 32]; 129]);
        let err = reader.get_blocks_by_root(over).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Invalid);
        let short = by_root(vec![vec![1; 31]]);
        let err = reader.get_blocks_by_root(short).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Invalid);
        let no_hello = Rpc(server(&store))
            .get_blocks_by_root(Request::new(by_root(vec![blocks[2].root.to_vec()])))
            .await
            .err()
            .expect("refused");
        assert_eq!(
            ipc::error::error_from_status(&no_hello).code,
            ErrorCode::ContractViolation as i32
        );
        let empty = Store::new();
        let mut unstamped = client(server(&empty)).await;
        let err = unstamped
            .get_blocks_by_root(by_root(vec![blocks[2].root.to_vec()]))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceUnavailable);
    }

    /// `GetBlocksByRange` reads a block only when the client takes it, in a transaction of its own:
    /// each one looks at the clock three times (its start, and twice in the transaction), and none
    /// does before its frame is polled.
    #[tokio::test]
    async fn a_range_reads_each_block_as_the_client_takes_it() {
        let store = Store::new();
        let blocks = chain(8);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        let stamped = stamp_of(1, &blocks[7], &blocks[3]);
        store.import(&all, stamped);
        let looks = Arc::new(AtomicUsize::new(0));
        let clock: Clock = {
            let (looks, t0) = (Arc::clone(&looks), Instant::now());
            Arc::new(move || {
                looks.fetch_add(1, Ordering::SeqCst);
                t0
            })
        };
        let mut stream = Rpc(server(&store).with_clock(clock))
            .get_blocks_by_range(Request::new(range_of(&blocks[0], 128)))
            .await
            .unwrap()
            .into_inner();
        let hello = stream.next().await.unwrap().unwrap();
        assert!(matches!(
            hello.frame,
            Some(pb::get_blocks_by_range_response::Frame::Hello(_))
        ));
        assert_eq!(looks.load(Ordering::SeqCst), 3, "the rows alone");
        for (block, seq) in blocks[..4].iter().zip(1..) {
            let frame = stream.next().await.unwrap().unwrap().frame;
            let Some(pb::get_blocks_by_range_response::Frame::Body(body)) = frame else {
                panic!("not a body");
            };
            let item = body.item.expect("a block per body");
            assert_eq!(
                (item.slot, &item.root, &item.ssz, item.seq),
                (block.slot, &block.root.to_vec(), &block.ssz, seq)
            );
            assert_eq!(body.meta, meta(&stamped, true));
            let seq = usize::try_from(seq).unwrap();
            assert_eq!(looks.load(Ordering::SeqCst), 3 + 3 * seq, "block {seq}");
        }
        assert!(stream.next().await.is_none());
    }

    /// A block read that passes its own deadline ends a `GetBlocksByRange` stream with that status,
    /// after the blocks before it: the clock jumps inside the read of the second block.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_range_ends_at_a_block_read_that_fails() {
        let store = Store::new();
        let blocks = chain(4);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[3], &blocks[3]));
        // Three looks for the rows, three for the first block, one as the second read starts.
        let late = server(&store).with_clock(late_after(7));
        let conn = Mode::InProcess.connect(Server::new(late.routes())).await;
        let mut stream = StoreServiceClient::new(conn.transport.clone())
            .get_blocks_by_range(range_of(&blocks[0], 4))
            .await
            .unwrap()
            .into_inner();
        let mut slots = Vec::new();
        let end = loop {
            match stream.next().await {
                Some(Ok(frame)) => {
                    if let Some(pb::get_blocks_by_range_response::Frame::Body(body)) = frame.frame {
                        slots.push(body.item.unwrap().slot);
                    }
                }
                other => break other.map(|end| end.unwrap_err().code()),
            }
        };
        assert_eq!(slots, [blocks[0].slot]);
        assert_eq!(end, Some(Code::DeadlineExceeded));
        assert!(stream.next().await.is_none(), "nothing after the failure");
    }

    fn range_of(from: &Stored, count: u64) -> pb::GetBlocksByRangeRequest {
        pb::GetBlocksByRangeRequest {
            start_slot: from.slot,
            count,
            include_envelopes: false,
            hello: Some(fixture::v1_link().local()),
        }
    }

    /// The envelope calls over the wire: one stamped body for each envelope with its slot's digest,
    /// then the last body with where the next call starts. Over 128 slots or roots, or a root that
    /// is not 32 bytes, is INVALID_ARGUMENT. With no stamp the call is UNAVAILABLE.
    #[tokio::test(flavor = "multi_thread")]
    async fn envelope_streams() {
        let store = Store::new();
        let gloas = fixture::sepolia_schedule()
            .fork_epoch(ForkName::Gloas)
            .unwrap()
            * fixture::SLOTS_PER_EPOCH;
        let (blocks, rows) = gloas_chain(
            &store,
            gloas,
            &[(0, true), (1, false), (3, true), (4, true)],
        );
        let mut reader = client(server(&store)).await;
        let by_range = |count| pb::GetEnvelopesByRangeRequest {
            start_slot: gloas,
            count,
            hello: None,
        };
        let bodies = reader.get_envelopes_by_range(by_range(128)).await.unwrap();
        let stamped = stamp(1, blocks[3], blocks[3]);
        assert!(bodies.iter().all(|b| b.meta == meta(&stamped, true)));
        assert_eq!(bodies.len(), 3);
        for (body, (i, seq)) in bodies.iter().zip([(0, 1), (2, 2)]) {
            let envelope = body.envelope.as_ref().expect("an envelope");
            assert_eq!(
                (
                    envelope.slot,
                    &envelope.root[..],
                    &envelope.ssz,
                    envelope.seq
                ),
                (blocks[i].0, &blocks[i].1[..], &rows[i], seq)
            );
            assert_eq!(
                envelope.payload_type,
                PayloadType::SignedExecutionPayloadEnvelope as i32
            );
            assert_eq!(body.next_slot, None);
        }
        assert_eq!(
            (&bodies[2].envelope, bodies[2].next_slot),
            (&None, Some(gloas + 4))
        );

        let by_root = |roots: Vec<Vec<u8>>| pb::GetEnvelopesByRootRequest { roots, hello: None };
        let roots = vec![blocks[2].1.to_vec(), vec![0xee; 32], blocks[0].1.to_vec()];
        let bodies = reader.get_envelopes_by_root(by_root(roots)).await.unwrap();
        let got: Vec<_> = bodies
            .iter()
            .map(|b| (b.envelope.as_ref().map(|e| e.slot), b.next_index))
            .collect();
        assert_eq!(
            got,
            [
                (Some(gloas + 3), None),
                (Some(gloas), None),
                (None, Some(3))
            ]
        );

        let err = reader.get_envelopes_by_range(by_range(129)).await;
        assert_eq!(err.unwrap_err().code(), ErrorCode::Invalid);
        for roots in [vec![vec![1; 32]; 129], vec![vec![1; 31]]] {
            let err = reader.get_envelopes_by_root(by_root(roots)).await;
            assert_eq!(err.unwrap_err().code(), ErrorCode::Invalid);
        }
        let empty = Store::new();
        let mut unstamped = client(server(&empty)).await;
        let err = unstamped.get_envelopes_by_range(by_range(1)).await;
        assert_eq!(err.unwrap_err().code(), ErrorCode::ResourceUnavailable);
    }

    /// An answer holds its place until the client drops the stream. A call past the cap is
    /// RESOURCE_EXHAUSTED.
    #[tokio::test]
    async fn an_open_envelope_answer_holds_its_place() {
        let store = Store::new();
        let blocks = chain(2);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[1], &blocks[1]));
        let rpc = Rpc(server(&store));
        let ask = || async {
            let (_, hello) = stream_hello(&rpc.link.local()).unwrap();
            let request = pb::GetEnvelopesByRootRequest {
                roots: Vec::new(),
                hello: Some(hello),
            };
            rpc.get_envelopes_by_root(Request::new(request)).await
        };
        let mut open = Vec::new();
        for _ in 0..MAX_ENVELOPE_READS {
            open.push(ask().await.expect("a place").into_inner());
        }
        let refused = ask().await.err().expect("no place");
        assert_eq!(refused.code(), Code::ResourceExhausted);
        open.pop();
        tokio::time::timeout(Duration::from_secs(1), async {
            while ask().await.is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the place of the closed answer");
    }

    /// One of the two envelope calls from `caller`, and its answer read to the end. The answer holds
    /// its unsent place until it is dropped.
    async fn envelope_call(
        rpc: &Rpc,
        by_range: bool,
        caller: Option<UCred>,
    ) -> Result<Box<dyn Any>, Status> {
        fn from<T>(message: T, peer_cred: Option<UCred>) -> Request<T> {
            let mut request = Request::new(message);
            request.extensions_mut().insert(UdsConnectInfo {
                peer_addr: None,
                peer_cred,
            });
            request
        }
        async fn whole<T: 'static>(
            answer: Response<StubStream<T>>,
        ) -> Result<Box<dyn Any>, Status> {
            use tokio_stream::StreamExt as _;

            let mut answer = answer.into_inner();
            while let Some(frame) = answer.next().await {
                frame?;
            }
            Ok(Box::new(answer))
        }
        let (_, hello) = stream_hello(&rpc.link.local()).unwrap();
        let hello = Some(hello);
        if by_range {
            let request = pb::GetEnvelopesByRangeRequest {
                start_slot: fulu_start(),
                count: 1,
                hello,
            };
            whole(rpc.get_envelopes_by_range(from(request, caller)).await?).await
        } else {
            let request = pb::GetEnvelopesByRootRequest {
                roots: Vec::new(),
                hello,
            };
            whole(rpc.get_envelopes_by_root(from(request, caller)).await?).await
        }
    }

    /// A store with two blocks, the second one finalized.
    fn two_blocks() -> Store {
        let store = Store::new();
        let blocks = chain(2);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[1], &blocks[1]));
        store
    }

    /// A caller whose unsent answers are its whole share is refused, in both calls. Another caller
    /// is served. The callers are the UIDs that the kernel reports.
    #[tokio::test]
    async fn each_caller_has_its_own_envelope_answers() {
        let store = two_blocks();
        let rpc = Rpc(server(&store));
        let me = Some(own_cred());
        let mut unsent = Vec::new();
        for n in 0..MAX_CALLER_ENVELOPE_ANSWERS {
            let answer = envelope_call(&rpc, n % 2 == 0, me).await;
            unsent.push(answer.unwrap_or_else(|e| panic!("answer {n}: {e}")));
        }
        for by_range in [true, false] {
            let refused = envelope_call(&rpc, by_range, me).await.err();
            let code = refused.map(|status| status.code());
            assert_eq!(code, Some(Code::ResourceExhausted), "{by_range}");
            let other = envelope_call(&rpc, by_range, None).await.err();
            assert!(other.is_none(), "{by_range}: {other:?}");
        }
        unsent.pop();
        let again = envelope_call(&rpc, true, me).await.err();
        assert!(again.is_none(), "{again:?}");
    }

    /// A call whose client is gone holds its place until its read ends. So calls that are opened and
    /// cancelled start no more reads than there are places.
    #[tokio::test]
    async fn a_cancelled_envelope_call_holds_its_place() {
        let store = two_blocks();
        for by_range in [true, false] {
            let shut = Arc::new(AtomicBool::new(true));
            let (gate, calls) = (Arc::clone(&shut), std::thread::current().id());
            // A read looks at the clock on a thread of its own. There it waits.
            let clock = Arc::new(move || {
                while std::thread::current().id() != calls && gate.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Instant::now()
            });
            let rpc = Rpc(server(&store).with_clock(clock));
            let mut gone = Vec::new();
            for _ in 0..MAX_ENVELOPE_READS {
                let call = envelope_call(&rpc, by_range, None);
                let call = tokio::time::timeout(Duration::from_millis(20), call).await;
                gone.push(call.is_err());
            }
            let last = envelope_call(&rpc, by_range, None);
            let last = tokio::time::timeout(Duration::from_secs(1), last).await;
            // Before the asserts: the runtime waits for the reads when the test ends.
            shut.store(false, Ordering::SeqCst);
            assert_eq!(gone, [true; MAX_ENVELOPE_READS], "reads that wait");
            let code = last.ok().and_then(Result::err).map(|status| status.code());
            assert_eq!(code, Some(Code::ResourceExhausted), "{by_range}");
            tokio::time::timeout(Duration::from_secs(5), async {
                while envelope_call(&rpc, by_range, None).await.is_err() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the place of a read that ended");
        }
    }

    /// `GetBlocksByHead`: newest first along the parents, every body stamped with the stamp of
    /// the first read; `count` over 128 is served as 128; a parent that is not stored ends the
    /// stream OK; an unknown root gives no body, OK; with no stamp the call is UNAVAILABLE.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_head_stream() {
        let store = Store::new();
        let blocks = chain(140);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        let (head, fin) = (&blocks[139], &blocks[99]);
        let stamped = stamp_of(1, head, fin);
        store.import(&all, stamped);
        let mut client = client(server(&store)).await;

        let bodies = client
            .get_blocks_by_head(by_head(&head.root, 5))
            .await
            .unwrap();
        let newest: Vec<&Stored> = blocks[135..].iter().rev().collect();
        assert_eq!(walked(&bodies), want(&newest));
        for body in &bodies {
            assert_eq!(body.meta, meta(&stamped, false));
        }

        let bodies = client
            .get_blocks_by_head(by_head(&head.root, 1_000))
            .await
            .unwrap();
        assert_eq!(bodies.len(), 128, "count is clamped to 128");
        let newest: Vec<&Stored> = blocks[12..].iter().rev().collect();
        assert_eq!(walked(&bodies), want(&newest));
        for (body, b) in bodies.iter().zip(&newest) {
            assert_eq!(body.meta, meta(&stamped, b.slot <= fin.slot), "{}", b.slot);
        }

        let from = &blocks[30];
        let bodies = client
            .get_blocks_by_head(by_head(&from.root, 100))
            .await
            .unwrap();
        let down: Vec<&Stored> = blocks[..=30].iter().rev().collect();
        assert_eq!(
            walked(&bodies),
            want(&down),
            "ends at the first unstored parent"
        );

        let none = client
            .get_blocks_by_head(by_head(&[0xee; 32], 10))
            .await
            .unwrap();
        assert!(none.is_empty(), "an unknown root streams no body");

        let short = client.get_blocks_by_head(by_head(&[1; 31], 10)).await;
        assert_eq!(short.unwrap_err().code(), ErrorCode::Invalid);

        let empty = Store::new();
        let err = client_of(&empty)
            .await
            .get_blocks_by_head(by_head(&head.root, 10))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceUnavailable, "{err}");
    }

    async fn client_of(store: &Store) -> StoreReader<ipc::testkit::Transport> {
        client(server(store)).await
    }

    /// #146: `GetChainHead` carries the stamp's finalized slot (`finalized_slot`, 8), the split
    /// point cl-p2p serves a BlocksByRange answer around, from the same read as the head; in
    /// process and over a Unix socket.
    #[tokio::test(flavor = "multi_thread")]
    async fn chain_head_carries_finalized_slot() {
        let store = Store::new();
        let blocks = chain(8);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[7], &blocks[4]));
        let dir = ipc::testkit::tempdir();
        for mode in [Mode::InProcess, Mode::over_uds(dir.path())] {
            let conn = mode.connect(Server::new(server(&store).routes())).await;
            let mut reader = StoreReader::new(conn.transport.clone(), fixture::v1_link());
            let head = reader.get_chain_head().await.unwrap();
            assert_eq!(head.head_slot, blocks[7].slot, "{}", mode.name());
            assert_eq!(head.finalized_slot, blocks[4].slot, "{}", mode.name());
        }
    }

    /// #1643: `GetChainHead.earliest_available_slot` is the slot from which `GetBlocksByRange`
    /// serves: the lowest stored block, then the floor of the finalized slot index when that is
    /// higher.
    #[tokio::test]
    async fn chain_head_carries_the_block_floor() {
        let store = Store::new();
        let blocks = chain(8);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[7], &blocks[4]));
        let mut reader = client_of(&store).await;
        let head = reader.get_chain_head().await.unwrap();
        assert_eq!(head.earliest_available_slot, blocks[0].slot);

        let from = blocks[2].slot.to_be_bytes();
        let row = (FINALIZED_INDEX_FROM_KEY, &from[..]);
        seed_unstamped(store.writer(), META, &[row]).unwrap();
        let floor = reader.get_chain_head().await.unwrap();
        let floor = floor.earliest_available_slot;
        assert_eq!(floor, blocks[2].slot);
        let raw = server(&store);
        let range = |start_slot| {
            Request::new(pb::GetBlocksByRangeRequest {
                start_slot,
                count: 1,
                include_envelopes: false,
                hello: Some(fixture::v1_link().local()),
            })
        };
        let rpc = Rpc(raw);
        assert!(rpc.get_blocks_by_range(range(floor)).await.is_ok());
        let below = rpc.get_blocks_by_range(range(floor - 1)).await.err();
        assert_eq!(below.unwrap().code(), Code::OutOfRange);
    }

    /// A commit that lands while a `GetBlocksByHead` stream is being read (a new head, a new
    /// stamp) leaves the stream gap-free and without a duplicate: every parent of the root,
    /// once each, all under the first read's stamp. The stream produces at most a body ahead
    /// of the reader, so the commit lands after three bodies and before most reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_head_commit_mid_walk() {
        let store = Store::new();
        let blocks = chain(40);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        let first = stamp_of(1, &blocks[39], &blocks[9]);
        store.import(&all, first);
        let link = fixture::v1_link();
        let conn = Mode::InProcess
            .connect(Server::new(server(&store).routes()))
            .await;
        let mut raw = StoreServiceClient::new(conn.transport.clone());
        let mut stream = raw
            .get_blocks_by_head(pb::GetBlocksByHeadRequest {
                root: blocks[39].root.to_vec(),
                count: 40,
                hello: Some(link.local()),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(frame(&mut stream).await, Some(Frame::Hello(_))));
        let mut bodies = Vec::new();
        for _ in 0..3 {
            match frame(&mut stream).await {
                Some(Frame::Body(b)) => bodies.push(b),
                other => panic!("{other:?}"),
            }
        }
        // cl-chain commits: five blocks on the head, a new stamp, finality moved.
        let mut parent = blocks[39].root;
        let mut more = Vec::new();
        for i in 0..5 {
            let (ssz, root) = block(blocks[39].slot + 1 + i, parent, 100 + i);
            more.push((ssz, root));
            parent = root;
        }
        let ssz: Vec<&[u8]> = more.iter().map(|(s, _)| s.as_slice()).collect();
        let new_head = Stored {
            slot: blocks[39].slot + 5,
            root: parent,
            ssz: Vec::new(),
        };
        store.import(&ssz, stamp_of(2, &new_head, &blocks[29]));
        while let Some(f) = frame(&mut stream).await {
            match f {
                Frame::Body(b) => bodies.push(b),
                Frame::Hello(h) => panic!("a second hello {h:?}"),
            }
        }

        let down: Vec<&Stored> = blocks.iter().rev().collect();
        assert_eq!(walked(&bodies), want(&down), "no gap, no duplicate");
        let seqs: Vec<u64> = bodies
            .iter()
            .map(|b| b.block.as_ref().unwrap().seq)
            .collect();
        assert_eq!(seqs, (1..=40).collect::<Vec<_>>());
        for (body, b) in bodies.iter().zip(&down) {
            assert_eq!(
                body.meta,
                meta(&first, b.slot <= blocks[9].slot),
                "{}",
                b.slot
            );
        }
        let now = store.reader().head(&crate::testkit::deadline()).unwrap();
        assert_eq!(now.head_seq, 2, "the commit landed");
    }

    /// The next frame of a `GetBlocksByHead` stream, `None` at its end.
    async fn frame(
        stream: &mut tonic::Streaming<pb::GetBlocksByHeadResponse>,
    ) -> Option<Frame<pb::GetBlocksByHeadResponseBody>> {
        let message = stream.message().await.unwrap()?;
        Some(message.into_frame().expect("hello or body"))
    }

    /// A clock the test moves: `t0` and the milliseconds added to the counter.
    fn manual() -> (Clock, Arc<AtomicU64>) {
        let (t0, ms) = (Instant::now(), Arc::new(AtomicU64::new(0)));
        let read = Arc::clone(&ms);
        let clock: Clock =
            Arc::new(move || t0 + Duration::from_millis(read.load(Ordering::SeqCst)));
        (clock, ms)
    }

    /// #230 D3b: cl-p2p reads a `GetBlocksByHead` stream at its peer's pace, a block per token
    /// (20 ms by default), for up to its 9.5 s answer. The stream lives 10 s, past the call's
    /// 2 s (each step's read transaction still under it): 128 bodies read 50 ms apart (6.4 s)
    /// all arrive, and a reader that comes back past 10 s gets `DEADLINE_EXCEEDED` after what
    /// was sent. The late reader takes the server's own stream: over the transport, tonic's
    /// encoder packs as many ready bodies as fit in a chunk before the client sees the first,
    /// so a count there is the chunk's, not the server's.
    #[tokio::test(start_paused = true)]
    async fn blocks_by_head_paced_reader() {
        use tokio_stream::{Stream, StreamExt as _};
        let store = Store::new();
        let blocks = chain(140);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[139], &blocks[99]));
        let (clock, ms) = manual();
        let server = server(&store).with_clock(clock);
        let conn = Mode::InProcess
            .connect(Server::new(server.clone().routes()))
            .await;
        let mut raw = StoreServiceClient::new(conn.transport.clone());
        let link = fixture::v1_link();
        let request = || pb::GetBlocksByHeadRequest {
            root: blocks[139].root.to_vec(),
            count: 128,
            hello: Some(link.local()),
        };
        // Reads to the end: the bodies, and the status the stream ended with.
        async fn drain(
            stream: &mut (impl Stream<Item = Result<pb::GetBlocksByHeadResponse, Status>> + Unpin),
            ms: &AtomicU64,
            pause: u64,
        ) -> (usize, Option<Code>) {
            let mut bodies = 0;
            loop {
                match stream.next().await {
                    Some(Ok(m)) => match m.into_frame().expect("hello or body") {
                        Frame::Hello(_) => continue,
                        Frame::Body(_) => bodies += 1,
                    },
                    None => return (bodies, None),
                    Some(Err(status)) => return (bodies, Some(status.code())),
                }
                ms.fetch_add(pause, Ordering::SeqCst);
            }
        }
        let mut paced = raw
            .get_blocks_by_head(request())
            .await
            .unwrap()
            .into_inner();
        let read = drain(&mut paced, &ms, 50).await;
        assert_eq!(read, (128, None), "every body, read over 6.4 s");

        let mut late = Rpc(server.clone())
            .get_blocks_by_head(Request::new(request()))
            .await
            .unwrap()
            .into_inner();
        for _ in 0..4 {
            let sent = late.next().await.expect("the hello and 3 bodies");
            assert!(sent.is_ok(), "{sent:?}");
        }
        // Paused time moves only once the server waits on its full queue: one body queued, the
        // next in hand. The step after those two is the first past 10 s.
        tokio::time::sleep(Duration::from_millis(1)).await;
        ms.fetch_add(11_000, Ordering::SeqCst);
        let read = drain(&mut late, &ms, 0).await;
        assert_eq!(
            read,
            (2, Some(Code::DeadlineExceeded)),
            "what was sent first"
        );
    }

    /// A clock that reads `t0` its first `reads` times, then an hour later: time passes once
    /// the call's read txn is open (its first two reads are the call's start and the txn's
    /// open).
    fn late_after(reads: usize) -> Clock {
        late_by(reads, Duration::from_secs(3600))
    }

    /// A clock that reads `t0` its first `reads` times, then `by` later.
    fn late_by(reads: usize, by: Duration) -> Clock {
        let t0 = Instant::now();
        let calls = AtomicUsize::new(0);
        Arc::new(move || {
            if calls.fetch_add(1, Ordering::SeqCst) < reads {
                t0
            } else {
                t0 + by
            }
        })
    }

    /// #230 (Cole NIT 3 of part A): a `GetBlocksByHead` call's first read is checked against
    /// the call's deadline from when the call came in, not from when its first step started.
    /// On a clock that reads `t0` once (the call's start) and later from then on (time queued
    /// in the blocking hops), a 1 s call 1.5 s late fails `DEADLINE_EXCEEDED` before its
    /// stream opens; 0.5 s late it walks.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_head_first_read_from_the_call() {
        async fn walk(server: StoreServer, root: &[u8]) -> Result<usize, ErrorCode> {
            let bodies = client(server)
                .await
                .get_blocks_by_head(by_head(root, 4))
                .await;
            bodies.map(|b| b.len()).map_err(|e| e.code())
        }
        let store = Store::new();
        let blocks = chain(4);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[3], &blocks[2]));
        let late = |ms| {
            server(&store)
                .with_timeout(Duration::from_secs(1))
                .with_clock(late_by(1, Duration::from_millis(ms)))
        };
        let head = blocks[3].root;
        assert_eq!(
            walk(late(1_500), &head).await,
            Err(ErrorCode::DeadlineExceeded),
            "queued past the call's 1 s"
        );
        assert_eq!(walk(late(500), &head).await, Ok(4), "within it");
    }

    /// #230 (Vera N2, Cole NIT 2 of part A): a client that stops reading a `GetBlocksByHead`
    /// stream holds it no longer than the stream lives: each frame waits for the client until
    /// then at most, and the stream ends there, after what was queued, freeing its walk, its
    /// block and its place. The server holds a place per open stream, at most
    /// `with_head_streams` (here 1): a call past them is `RESOURCE_EXHAUSTED`
    /// (`ERROR_CODE_OVERLOADED`, #1858) before any read; once the
    /// stalled stream ended a call is served again, and a stream read to its end gives its
    /// place back.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_head_stalled_reader_released() {
        use tokio_stream::StreamExt as _;
        let store = Store::new();
        let blocks = chain(8);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[7], &blocks[0]));
        let lives = Duration::from_millis(300);
        let server = Rpc(server(&store).with_walk_timeout(lives).with_head_streams(1));
        let request = || {
            Request::new(pb::GetBlocksByHeadRequest {
                root: blocks[7].root.to_vec(),
                count: 8,
                hello: Some(fixture::v1_link().local()),
            })
        };
        // A place: retried until the one place is free again, for at most 5 s.
        let (server, request) = (&server, &request);
        let placed = move || async move {
            let start = Instant::now();
            loop {
                match server.get_blocks_by_head(request()).await {
                    Ok(stream) => return stream.into_inner(),
                    Err(status) => {
                        assert_eq!(status.code(), Code::ResourceExhausted, "{status:?}");
                    }
                }
                assert!(start.elapsed() < Duration::from_secs(5), "no place in 5 s");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };

        let called = Instant::now();
        // Never read: its one-frame queue holds the hello, and its first body waits.
        let stalled = placed().await;
        let refused = server.get_blocks_by_head(request()).await.err();
        let refused = refused.expect("a call past the cap");
        assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
        assert_eq!(
            ipc::error::error_from_status(&refused).code,
            ErrorCode::Overloaded as i32,
        );
        let served = placed().await;
        assert!(
            called.elapsed() >= lives,
            "the stalled stream lived out its time"
        );
        let frames: Vec<_> = stalled.collect().await;
        assert_eq!(
            frames.len(),
            1,
            "the hello it never read, then the end: {frames:?}"
        );
        assert!(frames[0].is_ok());

        let frames: Vec<_> = served.collect().await;
        assert_eq!(frames.len(), 9, "the hello and 8 bodies");
        assert!(frames.iter().all(Result::is_ok));
        drop(placed().await);
    }

    /// #1858: a range below what is stored and a store that cannot be read have one error code, and
    /// a gRPC code each. cl-p2p gives its peer `3` for the first and `2` for the second.
    #[test]
    fn a_range_below_the_floor_has_its_own_grpc_code() {
        for (err, code) in [
            (ReadError::BelowFloor, Code::OutOfRange),
            (ReadError::Unavailable, Code::Unavailable),
        ] {
            let failed = status(err);
            assert_eq!(failed.code(), code);
            assert_eq!(
                ipc::error::error_from_status(&failed).code,
                ErrorCode::ResourceUnavailable as i32,
            );
        }
    }

    /// A `GetBlocksByHead` request for `count` blocks down from `root`, with its hello.
    fn head_request(root: &Root, count: u64) -> Request<pb::GetBlocksByHeadRequest> {
        Request::new(pb::GetBlocksByHeadRequest {
            root: root.to_vec(),
            count,
            hello: Some(fixture::v1_link().local()),
        })
    }

    /// Vera N2, Cole NIT 3 (and #303 N4): a client that never reads its `GetBlocksByHead`
    /// stream holds the walk's reader only until that reader is found broken, not for the
    /// stream's life ([`HEAD_WALK_TIMEOUT`]). On a real env opened read-only (MDBX refuses a
    /// second open of it in this process while the old handle lives), once a read finds the
    /// reader broken the stalled stream ends and drops it, and the env reopens read-only far
    /// sooner, on a paused clock. The stream ends after the hello it never read: no room for
    /// an UNAVAILABLE frame, which is not waited for.
    #[test]
    fn blocks_by_head_broken_reader_ends_a_stalled_stream() {
        use tokio_stream::StreamExt as _;
        let _serial = crate::testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        let blocks = chain(8);
        {
            let writer = store_schema::env::test_writer(dir.path()).unwrap();
            let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
            crate::testkit::import(&writer, &all, stamp_of(1, &blocks[7], &blocks[0]));
        }
        let store = Arc::new(Recovering::open(dir.path()));
        let server = StoreServer::recovering(fixture::v1_link(), Arc::clone(&store));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let start = tokio::time::Instant::now();
            let soon = HEAD_WALK_TIMEOUT / 10;
            // Never read: its one-frame queue holds the hello, and its first body waits.
            let stalled = Rpc(server.clone())
                .get_blocks_by_head(head_request(&blocks[7].root, 8))
                .await
                .unwrap()
                .into_inner();
            // Its task runs: the hello queued, the first body waiting for room.
            tokio::time::sleep(Duration::from_millis(1)).await;
            let reader = store.reader().unwrap();
            let held = Arc::downgrade(&reader);
            reader.poison();
            drop(reader);
            // A hint makes each read try a reopen at once, whatever the backoff.
            loop {
                store.hint();
                if store.read(|r| r.head(&crate::testkit::deadline())).is_ok() {
                    break;
                }
                assert!(
                    start.elapsed() < soon,
                    "no reopen in {soon:?}: the stalled stream still holds the broken reader \
                     ({} holders)",
                    held.strong_count()
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(held.strong_count(), 0, "the broken reader is gone");
            assert!(start.elapsed() < soon, "reopened at {:?}", start.elapsed());
            let frames: Vec<_> = stalled.collect().await;
            assert_eq!(frames.len(), 1, "the hello, then the end: {frames:?}");
            assert!(frames[0].is_ok());
            assert!(
                start.elapsed() < soon,
                "the stream ended at {:?}",
                start.elapsed()
            );
        });
    }

    /// A reader found broken mid-walk ends the `GetBlocksByHead` stream before its next step:
    /// a client reading along gets at most the one body already queued, then the end
    /// (UNAVAILABLE when there was room for it), never the rest of the walk.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocks_by_head_broken_reader_takes_no_further_step() {
        use tokio_stream::StreamExt as _;
        let store = Store::new();
        let blocks = chain(8);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[7], &blocks[0]));
        let reader = Arc::new(store.reader());
        let server = StoreServer::new(fixture::v1_link(), Arc::clone(&reader));
        let mut stream = Rpc(server.clone())
            .get_blocks_by_head(head_request(&blocks[7].root, 8))
            .await
            .unwrap()
            .into_inner();
        let mut bodies = 0;
        while bodies < 1 {
            let message = stream.next().await.expect("a frame").expect("not an error");
            if let Frame::Body(_) = message.into_frame().expect("hello or body") {
                bodies += 1;
            }
        }
        reader.poison();
        let rest: Vec<_> = stream.collect().await;
        let mut after = 0;
        for frame in &rest {
            match frame {
                Ok(message) => match message.clone().into_frame().expect("hello or body") {
                    Frame::Body(_) => after += 1,
                    Frame::Hello(_) => panic!("a second hello"),
                },
                Err(status) => assert_eq!(status.code(), Code::Unavailable, "{status:?}"),
            }
        }
        assert!(after <= 1, "{after} bodies after the reader broke");
    }

    /// A read txn held past the call's deadline fails the call `DEADLINE_EXCEEDED`, on every
    /// served RPC (`GetBlocksByHead`: its first step's txn, past the call timeout from the
    /// call's start). The method ACL gives every method of the descriptor to cl-api, cl-sync and
    /// cl-p2p: each of them passes on every method, and any other caller, or one with no
    /// credentials, is refused `PERMISSION_DENIED` before the service sees the call.
    #[tokio::test(flavor = "multi_thread")]
    async fn acl() {
        let store = Store::new();
        let blocks = chain(4);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        store.import(&all, stamp_of(1, &blocks[3], &blocks[2]));
        let reader = Arc::new(store.reader());
        let late = || {
            StoreServer::new(fixture::v1_link(), Arc::clone(&reader))
                .with_timeout(Duration::from_secs(1))
                .with_clock(late_after(2))
        };
        let head = blocks[3].root.to_vec();
        let block_req = || pb::GetBlockRequest {
            id: Some(pb::BlockId {
                id: Some(pb::block_id::Id::Root(head.clone())),
            }),
        };
        let conn = Mode::InProcess.connect(Server::new(late().routes())).await;
        let status = StoreServiceClient::new(conn.transport.clone())
            .get_block(block_req())
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
        let deadline = ErrorCode::DeadlineExceeded;
        let code = |e: ipc::ContractError| e.code();
        assert_eq!(
            client(late())
                .await
                .get_block(block_req())
                .await
                .map_err(code)
                .err(),
            Some(deadline)
        );
        assert_eq!(
            client(late())
                .await
                .get_chain_head()
                .await
                .map_err(code)
                .err(),
            Some(deadline)
        );
        let range = pb::GetBlocksByRangeRequest {
            start_slot: blocks[0].slot,
            count: 4,
            ..Default::default()
        };
        assert_eq!(
            client(late())
                .await
                .get_blocks_by_range(range)
                .await
                .map_err(code)
                .err(),
            Some(deadline)
        );
        assert_eq!(
            client(late())
                .await
                .get_blocks_by_head(by_head(&head, 4))
                .await
                .map_err(code)
                .err(),
            Some(deadline)
        );

        let methods: BTreeSet<String> = surface("ethswarm.store.v1")
            .rpcs
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(methods.len(), METHODS.len());
        let me = own_cred().uid();
        let [a, b, c] = [1, 2, 3].map(|n| me.wrapping_add(n));
        let allowed = [
            Callers {
                api: me,
                sync: a,
                p2p: b,
            },
            Callers {
                api: a,
                sync: me,
                p2p: b,
            },
            Callers {
                api: a,
                sync: b,
                p2p: me,
            },
        ];
        let off = Callers {
            api: a,
            sync: b,
            p2p: c,
        };
        let through = |callers: Callers, credentials: bool| {
            let reader = Arc::clone(&reader);
            let methods = methods.clone();
            async move {
                let acl = store_acl(callers).expect("the ACL loads");
                assert_eq!(
                    acl.methods().map(str::to_owned).collect::<BTreeSet<_>>(),
                    methods
                );
                let server = StoreServer::new(fixture::v1_link(), reader);
                let conn = Mode::InProcess
                    .connect_behind_acl(Server::new(server.routes()), Arc::new(acl), credentials)
                    .await;
                let mut denied = Vec::new();
                for path in &methods {
                    let r = call_unary_empty(conn.connection.transport.clone(), path).await;
                    denied.push(r.err().is_some_and(|s| s.code() == Code::PermissionDenied));
                }
                (denied, conn.reached())
            }
        };
        let n = methods.len();
        for callers in allowed {
            assert_eq!(
                through(callers, true).await,
                (vec![false; n], n as u64),
                "{callers:?}"
            );
        }
        assert_eq!(
            through(off, true).await,
            (vec![true; n], 0),
            "off the allowlist"
        );
        assert_eq!(
            through(allowed[0], false).await,
            (vec![true; n], 0),
            "no credentials"
        );
    }

    /// `GetDataColumnsByRange` with a column reader: one stamped sidecar at or below the column
    /// watermark, nothing above it. Without a reader the stream still opens with hello and then
    /// fails unimplemented.
    #[tokio::test(flavor = "multi_thread")]
    async fn finalized_columns_by_range_carry_the_chain_stamp() {
        use cl_chain_columns::testing::Seeded;
        use tokio_stream::StreamExt as _;

        let (store, _dir, columns, stamped, slot, later, root) = {
            let _serial = crate::testkit::serial();
            let store = Store::new();
            let blocks = chain(2);
            let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
            let stamped = stamp_of(2, &blocks[1], &blocks[0]);
            store.import(&all, stamped);
            let dir = tempfile::tempdir().unwrap();
            let writer = Seeded::open(dir.path()).unwrap();
            writer.custody(&[1]).unwrap();
            let root = blocks[0].root;
            let slot = blocks[0].slot;
            let later = blocks[1].slot;
            writer.store(slot, &root, &[1], b"x").unwrap();
            writer.store(later, &blocks[1].root, &[1], b"y").unwrap();
            writer.finalize(slot, &[root], 0).unwrap();
            drop(writer);
            let columns = Columns::open(dir.path()).unwrap();
            let columns = Arc::new(Recovering::fixed(Arc::new(columns)));
            (store, dir, columns, stamped, slot, later, root)
        };
        let request = |start: u64| pb::GetDataColumnsByRangeRequest {
            start_slot: start,
            count: 4,
            columns: vec![1],
            hello: None,
        };
        let mut reader = client(server(&store).with_columns(columns)).await;
        let bodies = reader
            .get_data_columns_by_range(request(slot))
            .await
            .unwrap();
        assert_eq!(bodies.len(), 1);
        let column = bodies[0].column.as_ref().expect("one sidecar");
        assert_eq!(column.payload_type, PayloadType::DataColumnSidecar as i32);
        assert_eq!(column.seq, 1);
        assert_eq!(column.slot, slot);
        assert_eq!(column.root, root.to_vec());
        assert_eq!(column.ssz, b"x");
        assert_eq!(bodies[0].meta, meta(&stamped, true));
        let above = reader
            .get_data_columns_by_range(request(later))
            .await
            .unwrap();
        assert!(
            above.is_empty(),
            "a column above the watermark is not served"
        );

        let bare = Rpc(server(&store));
        let mut stream = bare
            .get_data_columns_by_range(Request::new(pb::GetDataColumnsByRangeRequest {
                start_slot: slot,
                count: 1,
                columns: vec![1],
                hello: Some(fixture::v1_link().local()),
            }))
            .await
            .expect("the stream opens")
            .into_inner();
        let hello = stream.next().await.expect("a hello frame").expect("hello");
        assert!(matches!(
            hello.frame,
            Some(pb::get_data_columns_by_range_response::Frame::Hello(_))
        ));
        let err = stream
            .next()
            .await
            .expect("the stub fails")
            .expect_err("unimplemented");
        assert_eq!(err.code(), Code::Unimplemented);
    }

    /// cl-chain commits the two envs one after the other. With the column env ahead, finalized
    /// past the stamp's head, only columns that the stamp finalizes are served under it.
    #[tokio::test(flavor = "multi_thread")]
    async fn columns_stop_at_the_finalized_slot_of_their_stamp() {
        let (store, dir, blocks) = (Store::new(), tempfile::tempdir().unwrap(), chain(3));
        let columns = {
            let _serial = crate::testkit::serial();
            store.import(
                &[&blocks[0].ssz, &blocks[1].ssz],
                stamp_of(2, &blocks[1], &blocks[0]),
            );
            let writer = cl_chain_columns::testing::Seeded::open(dir.path()).unwrap();
            writer.custody(&[1]).unwrap();
            for block in &blocks {
                writer.store(block.slot, &block.root, &[1], b"x").unwrap();
            }
            let roots: Vec<_> = blocks.iter().map(|b| b.root).collect();
            writer.finalize(blocks[2].slot, &roots, 0).unwrap();
            drop(writer);
            Recovering::fixed(Arc::new(Columns::open(dir.path()).unwrap()))
        };
        let mut reader = client(server(&store).with_columns(Arc::new(columns))).await;
        let request = pb::GetDataColumnsByRangeRequest {
            start_slot: blocks[0].slot,
            count: 8,
            columns: vec![1],
            hello: None,
        };
        let bodies = reader.get_data_columns_by_range(request).await.unwrap();
        let slots: Vec<_> = bodies
            .iter()
            .map(|b| b.column.as_ref().unwrap().slot)
            .collect();
        assert_eq!(slots, [blocks[0].slot]);
    }

    /// The column-read cap is cl-chain's. A call past it (here, no place at all) is
    /// `UNAVAILABLE` before any read. The same request with a place is served, so this fails
    /// when the cap is not taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_column_read_past_the_cap_is_unavailable() {
        use cl_chain_columns::testing::Seeded;
        use tokio_stream::StreamExt as _;

        let (store, _dir, columns, slot) = {
            let _serial = crate::testkit::serial();
            let store = Store::new();
            let blocks = chain(1);
            let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
            store.import(&all, stamp_of(1, &blocks[0], &blocks[0]));
            let dir = tempfile::tempdir().unwrap();
            let writer = Seeded::open(dir.path()).unwrap();
            writer.custody(&[1]).unwrap();
            let root = blocks[0].root;
            let slot = blocks[0].slot;
            writer.store(slot, &root, &[1], b"x").unwrap();
            writer.finalize(slot, &[root], 0).unwrap();
            drop(writer);
            let columns = Columns::open(dir.path()).unwrap();
            let columns = Arc::new(Recovering::fixed(Arc::new(columns)));
            (store, dir, columns, slot)
        };
        let request = || {
            Request::new(pb::GetDataColumnsByRangeRequest {
                start_slot: slot,
                count: 1,
                columns: vec![1],
                hello: Some(fixture::v1_link().local()),
            })
        };
        let capped = server(&store)
            .with_columns(Arc::clone(&columns))
            .with_column_reads(0);
        let refused = Rpc(capped).get_data_columns_by_range(request()).await;
        let Err(refused) = refused else {
            panic!("past the cap the call is served");
        };
        assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
        let served = Rpc(server(&store).with_columns(columns))
            .get_data_columns_by_range(request())
            .await
            .expect("a place serves the column");
        let mut stream = served.into_inner();
        let mut bodies = 0usize;
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("a frame");
            if matches!(
                frame.frame,
                Some(pb::get_data_columns_by_range_response::Frame::Body(_))
            ) {
                bodies += 1;
            }
        }
        assert_eq!(bodies, 1, "the same request is served when a place is free");
    }

    /// Two Hoodi states are the most that fit under the 512M cap. A call with no place left is
    /// `UNAVAILABLE` before any read. The same request with a place is served.
    #[tokio::test]
    async fn a_state_read_past_the_cap_is_unavailable() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = crate::fixture::Chain::open(dir.path(), true);
        let reader = Arc::new(chain.reader());
        let request = || {
            Request::new(pb::GetStateRequest {
                id: Some(pb::BlockId {
                    id: Some(Id::Slot(8)),
                }),
                path: "root".into(),
                ..Default::default()
            })
        };
        let capped = StoreServer::new(crate::fixture::minimal_link(), Arc::clone(&reader));
        let refused = Rpc(capped.with_state_reads(0))
            .get_state(request())
            .await
            .expect_err("past the cap");
        assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
        assert_eq!(
            ipc::error::error_from_status(&refused).code,
            ErrorCode::ResourceUnavailable as i32
        );
        let served = Rpc(StoreServer::new(crate::fixture::minimal_link(), reader))
            .get_state(request())
            .await
            .expect("a place serves the state");
        assert!(served.into_inner().json.windows(4).any(|b| b == b"root"));
    }

    /// `message` with `wait` as its `grpc-timeout`, if any.
    fn timed<T>(message: T, wait: Option<&str>) -> Request<T> {
        let mut request = Request::new(message);
        if let Some(wait) = wait {
            let wait = wait.parse().unwrap();
            request.metadata_mut().insert("grpc-timeout", wait);
        }
        request
    }

    /// A server over `n` finalized blocks, and the blocks.
    fn finalized_chain(n: u64) -> (StoreServer, Vec<Stored>) {
        let store = Store::new();
        let blocks = chain(n);
        let all: Vec<&[u8]> = blocks.iter().map(|b| b.ssz.as_slice()).collect();
        let last = blocks.last().unwrap();
        store.import(&all, stamp_of(1, last, last));
        (server(&store), blocks)
    }

    fn block_at(root: &Root) -> pb::GetBlockRequest {
        pb::GetBlockRequest {
            id: Some(pb::BlockId {
                id: Some(Id::Root(root.to_vec())),
            }),
        }
    }

    fn roots_of(blocks: &[Stored]) -> pb::GetBlocksByRootRequest {
        pb::GetBlocksByRootRequest {
            roots: blocks.iter().map(|b| b.root.to_vec()).collect(),
            hello: Some(fixture::v1_link().local()),
        }
    }

    /// The calls that open with a store read, by name.
    const OPENING: [&str; 7] = [
        "GetBlock",
        "GetChainHead",
        "GetBlocksByRange",
        "GetBlocksByRoot",
        "GetBlocksByHead",
        "GetEnvelopesByRange",
        "GetEnvelopesByRoot",
    ];

    /// The code `call` of [`OPENING`] fails with for `block`, or `None` if it is served.
    async fn opening_code(
        rpc: &Rpc,
        call: &str,
        block: &Stored,
        wait: Option<&str>,
    ) -> Option<Code> {
        let hello = Some(fixture::v1_link().local());
        let roots = vec![block.root.to_vec()];
        let refused = match call {
            "GetBlock" => rpc
                .get_block(timed(block_at(&block.root), wait))
                .await
                .err(),
            "GetChainHead" => {
                let request = timed(pb::GetChainHeadRequest {}, wait);
                rpc.get_chain_head(request).await.err()
            }
            "GetBlocksByRange" => {
                let request = timed(range_of(block, 1), wait);
                rpc.get_blocks_by_range(request).await.err()
            }
            "GetBlocksByRoot" => {
                let request = pb::GetBlocksByRootRequest { roots, hello };
                rpc.get_blocks_by_root(timed(request, wait)).await.err()
            }
            "GetBlocksByHead" => {
                let request = head_request(&block.root, 1).into_inner();
                rpc.get_blocks_by_head(timed(request, wait)).await.err()
            }
            "GetEnvelopesByRange" => {
                let request = pb::GetEnvelopesByRangeRequest {
                    start_slot: block.slot,
                    count: 1,
                    hello,
                };
                rpc.get_envelopes_by_range(timed(request, wait)).await.err()
            }
            "GetEnvelopesByRoot" => {
                let request = pb::GetEnvelopesByRootRequest { roots, hello };
                rpc.get_envelopes_by_root(timed(request, wait)).await.err()
            }
            _ => panic!("{call}"),
        };
        refused.map(|status| status.code())
    }

    /// #1636: a read stops at the earlier of the server's timeout and the caller's `grpc-timeout`.
    /// A header that does not parse is no deadline.
    #[tokio::test]
    async fn a_read_ends_at_the_earlier_deadline() {
        let (server, blocks) = finalized_chain(2);
        for (wait, late, want) in [
            (None, 500, None),
            (Some("1S"), 500, None),
            (Some("300m"), 500, Some(Code::DeadlineExceeded)),
            (Some("60S"), 2_500, Some(Code::DeadlineExceeded)),
            (Some("300"), 500, None),
            (Some("+300m"), 500, None),
        ] {
            for call in OPENING {
                // The call reads `t0` as it comes in, and the later time in its transaction.
                let clock = late_by(2, Duration::from_millis(late));
                let rpc = Rpc(server.clone().with_clock(clock));
                let code = opening_code(&rpc, call, &blocks[1], wait).await;
                assert_eq!(code, want, "{call}: {wait:?}, {late} ms late");
            }
        }
    }

    /// #1636: the caller's `grpc-timeout` bounds the whole call, so the blocks that a stream reads
    /// after it opened stop there too. A call without one goes on.
    #[tokio::test]
    async fn a_stream_reads_no_block_past_its_callers_deadline() {
        let (server, blocks) = finalized_chain(3);
        for (wait, want) in [(Some("1S"), Some(Code::DeadlineExceeded)), (None, None)] {
            let (clock, ms) = manual();
            let rpc = Rpc(server.clone().with_clock(clock));
            let range = rpc
                .get_blocks_by_range(timed(range_of(&blocks[0], 8), wait))
                .await;
            let mut range = range.unwrap().into_inner();
            let roots = rpc.get_blocks_by_root(timed(roots_of(&blocks), wait)).await;
            let mut roots = roots.unwrap().into_inner();
            for _ in ["the hello", "a block"] {
                range.next().await.unwrap().unwrap();
                roots.next().await.unwrap().unwrap();
            }
            ms.fetch_add(1_500, Ordering::SeqCst);
            let range = range.next().await.unwrap().err();
            assert_eq!(range.map(|status| status.code()), want, "range, {wait:?}");
            let roots = roots.next().await.unwrap().err();
            assert_eq!(roots.map(|status| status.code()), want, "roots, {wait:?}");
        }
    }

    /// #1636: a `GetBlocksByHead` stream that its client does not read gives its place back at the
    /// caller's `grpc-timeout`, before the end of the stream's own time.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_walk_ends_at_its_callers_deadline() {
        let (server, blocks) = finalized_chain(4);
        let server = Rpc(server.with_head_streams(1));
        let request = || head_request(&blocks[3].root, 4).into_inner();
        let start = tokio::time::Instant::now();
        let stalled = server
            .get_blocks_by_head(timed(request(), Some("1S")))
            .await;
        let _stalled = stalled.unwrap();
        let refused = server.get_blocks_by_head(timed(request(), None)).await;
        assert_eq!(refused.err().unwrap().code(), Code::ResourceExhausted);
        let _place = server.head_streams.acquire().await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 1);
    }

    /// #1636: a `GetBlocksByHead` of no block fails on a store with no stamp, as every other call
    /// does. With a stamp it is a hello and the end.
    #[tokio::test]
    async fn blocks_by_head_of_no_block_needs_a_stamp() {
        let empty = Rpc(server(&Store::new()));
        let refused = empty.get_blocks_by_head(head_request(&[1; 32], 0)).await;
        assert_eq!(refused.err().map(|e| e.code()), Some(Code::Unavailable));
        let (server, blocks) = finalized_chain(1);
        let served = Rpc(server)
            .get_blocks_by_head(head_request(&blocks[0].root, 0))
            .await;
        let frames: Vec<_> = served.unwrap().into_inner().collect().await;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert!(frames[0].is_ok());
    }

    /// The column env of `blocks` in `dir`: column 1 of each, all of them finalized.
    fn column_env(dir: &std::path::Path, blocks: &[Stored]) -> Arc<Recovering<Columns>> {
        let _serial = crate::testkit::serial();
        let writer = cl_chain_columns::testing::Seeded::open(dir).unwrap();
        writer.custody(&[1]).unwrap();
        for block in blocks {
            writer.store(block.slot, &block.root, &[1], b"x").unwrap();
        }
        let roots: Vec<_> = blocks.iter().map(|b| b.root).collect();
        let last = blocks.last().unwrap().slot;
        writer.finalize(last, &roots, 0).unwrap();
        drop(writer);
        let columns = Columns::open(dir).unwrap();
        Arc::new(Recovering::fixed(Arc::new(columns)))
    }

    fn columns_of(start: u64, count: u64) -> Request<pb::GetDataColumnsByRangeRequest> {
        Request::new(pb::GetDataColumnsByRangeRequest {
            start_slot: start,
            count,
            columns: vec![1],
            hello: Some(fixture::v1_link().local()),
        })
    }

    /// #1636: columns are served under the stamp of the store env. While that env has none, a
    /// column that is stored and finalized in the column env is not served.
    #[tokio::test]
    async fn columns_need_the_stamp_of_the_store() {
        let (dir, blocks) = (tempfile::tempdir().unwrap(), chain(1));
        let columns = column_env(dir.path(), &blocks);
        let rpc = Rpc(server(&Store::new()).with_columns(columns));
        let refused = rpc
            .get_data_columns_by_range(columns_of(blocks[0].slot, 1))
            .await;
        assert_eq!(refused.err().map(|e| e.code()), Some(Code::Unavailable));
    }

    /// #1636: a slot range whose end does not fit in 64 bits is INVALID_ARGUMENT, not a shorter
    /// range. One that ends at the largest slot number is served: it holds nothing finalized.
    #[tokio::test]
    async fn a_range_past_the_last_slot_is_invalid() {
        let (server, blocks) = finalized_chain(1);
        let dir = tempfile::tempdir().unwrap();
        let rpc = Rpc(server.with_columns(column_env(dir.path(), &blocks)));
        for (start_slot, want) in [
            (u64::MAX - 1, Some(ErrorCode::Invalid as i32)),
            (u64::MAX - 2, None),
        ] {
            let blocks = pb::GetBlocksByRangeRequest {
                start_slot,
                ..range_of(&blocks[0], 2)
            };
            let envelopes = pb::GetEnvelopesByRangeRequest {
                start_slot,
                count: 2,
                hello: Some(fixture::v1_link().local()),
            };
            let blocks = rpc.get_blocks_by_range(Request::new(blocks)).await.err();
            let columns = columns_of(start_slot, 2);
            let columns = rpc.get_data_columns_by_range(columns).await.err();
            let envelopes = rpc.get_envelopes_by_range(Request::new(envelopes));
            let envelopes = envelopes.await.err();
            for (what, refused) in [
                ("blocks", blocks),
                ("columns", columns),
                ("envelopes", envelopes),
            ] {
                let code = refused.map(|status| ipc::error::error_from_status(&status).code);
                assert_eq!(code, want, "{what} from {start_slot}");
            }
        }
    }

    /// #1636: `GetBlocksByRoot` reads a block only when the client takes it, so an answer never
    /// holds the blocks of all its roots. The first transaction looks at the clock twice after the
    /// call's start, and so does the read of each block.
    #[tokio::test]
    async fn a_by_root_answer_reads_each_block_as_the_client_takes_it() {
        let (server, blocks) = finalized_chain(4);
        let looks = Arc::new(AtomicUsize::new(0));
        let clock: Clock = {
            let (looks, t0) = (Arc::clone(&looks), Instant::now());
            Arc::new(move || {
                looks.fetch_add(1, Ordering::SeqCst);
                t0
            })
        };
        let answer = Rpc(server.with_clock(clock))
            .get_blocks_by_root(Request::new(roots_of(&blocks)))
            .await;
        let mut answer = answer.unwrap().into_inner();
        answer.next().await.unwrap().unwrap();
        assert_eq!(looks.load(Ordering::SeqCst), 3, "no block with the hello");
        for (block, n) in blocks.iter().zip(1..) {
            let frame = answer.next().await.unwrap().unwrap();
            let Some(pb::get_blocks_by_root_response::Frame::Body(body)) = frame.frame else {
                panic!("not a body");
            };
            assert_eq!(body.block.unwrap().ssz, block.ssz);
            assert_eq!(looks.load(Ordering::SeqCst), 3 + 3 * n, "block {n}");
        }
        assert!(answer.next().await.is_none());
    }

    /// #1636: a call that finds every place for a block read taken is RESOURCE_EXHAUSTED, unread.
    #[tokio::test]
    async fn a_block_read_past_the_cap_is_refused() {
        let (server, blocks) = finalized_chain(1);
        let rpc = Rpc(server.with_block_reads(0));
        let one = Request::new(block_at(&blocks[0].root));
        let range = Request::new(range_of(&blocks[0], 1));
        let roots = Request::new(roots_of(&blocks));
        for refused in [
            rpc.get_block(one).await.err(),
            rpc.get_blocks_by_range(range).await.err(),
            rpc.get_blocks_by_root(roots).await.err(),
        ] {
            let refused = refused.expect("past the cap");
            assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
            assert_eq!(
                ipc::error::error_from_status(&refused).code,
                ErrorCode::Overloaded as i32,
            );
        }
    }

    /// #1636: an open stream waits for a place to read its next block, for the call timeout at
    /// most. It holds none while its client does not read.
    #[tokio::test(start_paused = true)]
    async fn an_open_stream_waits_for_a_block_read() {
        let (server, blocks) = finalized_chain(3);
        let rpc = Rpc(server.with_block_reads(1));
        let range = Request::new(range_of(&blocks[0], 3));
        let mut stream = rpc.get_blocks_by_range(range).await.unwrap().into_inner();
        for _ in ["the hello", "a block"] {
            stream.next().await.unwrap().unwrap();
        }
        let place = Arc::clone(&rpc.block_reads).try_acquire_owned();
        let place = place.expect("the open stream holds no place");
        let released = tokio::spawn(async move {
            tokio::time::sleep(DEFAULT_TIMEOUT / 2).await;
            drop(place);
        });
        stream.next().await.unwrap().expect("a place came free");
        released.await.unwrap();

        let _place = rpc.block_reads.acquire().await.unwrap();
        let start = tokio::time::Instant::now();
        let late = stream.next().await.unwrap().unwrap_err();
        assert_eq!(late.code(), Code::DeadlineExceeded);
        assert_eq!(start.elapsed().as_secs(), DEFAULT_TIMEOUT.as_secs());
    }

    /// #1636: a client that does not read its columns loses them after [`FRAME_TIMEOUT`], and the
    /// answer gives its place back.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_column_answer_gives_its_place_back() {
        let (server, blocks) = finalized_chain(4);
        let dir = tempfile::tempdir().unwrap();
        let columns = column_env(dir.path(), &blocks);
        let rpc = Rpc(server.with_columns(columns).with_column_reads(1));
        let ask = || rpc.get_data_columns_by_range(columns_of(blocks[0].slot, 8));
        let stalled = ask().await.unwrap().into_inner();
        let refused = ask().await.err().map(|status| status.code());
        assert_eq!(refused, Some(Code::Unavailable), "its answer is not read");
        tokio::time::sleep(FRAME_TIMEOUT + Duration::from_millis(10)).await;
        assert!(ask().await.is_ok(), "the place of the stalled answer");
        let end = stalled.collect::<Vec<_>>().await.pop().unwrap();
        assert_eq!(end.unwrap_err().code(), Code::DeadlineExceeded);
    }

    /// #1636: a client that does not read its state holds the state and its place for
    /// [`STATE_CHUNK_SEND_TIMEOUT`], or up to its own `grpc-timeout`. The cut stream does not end
    /// like a whole one.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_state_stream_gives_its_place_back() {
        let dir = tempfile::tempdir().unwrap();
        let chain = crate::fixture::Chain::open(dir.path(), true);
        let link = crate::fixture::minimal_link();
        let server = StoreServer::new(link.clone(), Arc::new(chain.reader()));
        let rpc = Rpc(server.with_state_reads(1));
        for (wait, held) in [
            (None, STATE_CHUNK_SEND_TIMEOUT),
            (Some("1S"), Duration::from_secs(1)),
        ] {
            let request = pb::GetStateSszRequest {
                id: Some(pb::BlockId {
                    id: Some(Id::Slot(8)),
                }),
                by_block_root: false,
                hello: Some(link.local()),
            };
            let start = tokio::time::Instant::now();
            let stalled = rpc.get_state_ssz(timed(request, wait)).await;
            let stalled = stalled.unwrap().into_inner();
            assert_eq!(rpc.state_reads.available_permits(), 0);
            let free = tokio::time::timeout(held * 2, rpc.state_reads.acquire()).await;
            drop(free.expect("the place of the stalled stream").unwrap());
            assert_eq!(start.elapsed().as_secs(), held.as_secs(), "{wait:?}");
            let end = stalled.collect::<Vec<_>>().await.pop().unwrap();
            assert_eq!(end.unwrap_err().code(), Code::DeadlineExceeded);
        }
    }

    #[test]
    fn column_read_cap_matches_the_chain_read_cap() {
        assert_eq!(MAX_COLUMN_READS, cl_chain::reqresp::DEFAULT_MAX_READS);
    }
}

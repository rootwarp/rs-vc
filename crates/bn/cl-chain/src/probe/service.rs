//! cl-chain in probe mode as one service: the column store, the column server over it, our
//! Status and the custody subscriptions, all on `ethswarm.chain.v1`.
//!
//! - **The network** ([`crate::network`]) that the probe runs on.
//! - **The service** ([`ProbeService`]):
//!   - the column store ([`ColumnIngest`]): the reference node vouches for each block root,
//!     cl-verify checks the cells by KZG, and only custody columns are kept;
//!   - the reference follower ([`ColumnIngest::follow_head`]): the reference's `block` events
//!     announce its roots ahead of their columns, and its `head`, `chain_reorg` and
//!     `finalized_checkpoint` events keep its canonical chain, which range answers follow.
//!     With the wall clock they prune the store of the blocks off the finalized chain and of
//!     the columns out of retention;
//!   - the column server ([`ColumnServer`]) and our Status ([`StatusProvider`], its
//!     `earliest_available_slot` the column server's), on `ReqRespService`
//!     ([`ReqRespServer`]), with `BlocksByRange` over the store's env: probe mode stores only
//!     its anchor block, so that is all it serves;
//!   - the custody subscriptions on `GossipService/WatchSubscriptions` ([`GossipServer`]);
//!   - the column hand-off on `GossipService/Validate` ([`validate`]): cl-p2p hands over the
//!     column sidecars that its gossipsub captured, [`ColumnHandOff`] gives them to the store,
//!     and every verdict is IGNORE.
//!
//!   The store is opened in its directory, and opened again after a restart: the custody
//!   record in it keeps the custody group count and `cgc_set_slot` of the first start.
//! - **The stamp** ([`Anchor`], [`fetch_anchor`]): probe mode has no chain head, so a new store
//!   is stamped with `Update::New` from its anchor, the reference's finalized block, stored
//!   with it, before its first custody or column write; every write after carries that stamp.
//! - **The method ACL** ([`chain_acl`]): only the caller `cl-p2p`, by its UID, may call
//!   [`CHAIN_METHODS`], and nothing else.
//! - **The KZG link** ([`connect_verify`], [`verify_client`]): cl-verify's socket, whose
//!   directory other users cannot change ([`check_verify_socket_dir`]) and whose server must run
//!   as cl-verify's UID.
//!
//! The service itself binds no socket: [`ProbeService::routes`] are served by the caller (the
//! `cl-chain` binary through `svc_runtime::run_with`, `devnet-probe serve` on a socket of its
//! own), behind [`chain_acl`].

use crate::da::custody::{subnets_of, Advertise, Custody};
use crate::events::{ChainEvents, EventsServer};
use crate::gossip::server::{serve_stream, validate_place};
use crate::gossip::subscriptions::WatchSubscriptions;
use crate::persist::budget::{Budget, BudgetMetrics, DiskBudget};
use crate::probe::{
    ApiError, BeaconApi, BlockApi, ColumnContract, ColumnIngest, ColumnMetrics, GossipColumn,
    HeadFollow, IngestLimits, QueueMetrics, RefLimits, RefView, ReferenceApi, ServedColumns,
    StatusProvider, DEFAULT_API_TIMEOUT,
};
use crate::reqresp::{
    BlockStore, ChainStatus, ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ServeClock,
    WallClock,
};
use crate::store_dir::claim_node_id;
use crate::verify::client::KzgVerifier;
use crate::{finalized_index, ChainStub};
use cl_chain_columns::{ColumnReader, ColumnWriter, WriterOptions};
use consensus_types::caps::NetworkCaps;
use consensus_types::das::compute_subscribed_subnets;
use consensus_types::primitives::U256;
use consensus_types::{forked, EthSpec};
use ethswarm_proto::chain as pb;
use ipc::acl::{AclTables, MethodAcl};
use ipc::stub::StubStream;
use ipc::Link;
use network_config::Epoch;
use pb::gossip_service_server::{GossipService, GossipServiceServer};
use prometheus_client::registry::Registry;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};

pub mod validate;

pub use crate::da::custody::NoEnr;
pub use crate::gossip::server::{MAX_GOSSIP_REQUEST_BYTES, MAX_VALIDATE_STREAMS};
pub use crate::gossip::subscriptions::{
    Attnets, Backbone, Subscriptions, CLOCK_CHECK, MAX_WATCHERS, SUBSCRIBE_AHEAD,
};
pub use crate::network::{
    chain_link, chain_link_on, system_ms, ChainNetwork as ProbeNetwork, WallMs, API_VERSION,
};
pub use crate::service::{BLOCKS_BY_ROOT, CHAIN_SERVICE, P2P_CALLER};
pub use crate::store_dir::{open_store_dir, stamp_from_anchor, Anchor, OpenError, NODE_ID_FILE};
pub use crate::verify::link::{
    check_verify_socket_dir, connect_verify, error_chain, is_not_ready, verify_client,
    verify_dir_state, VerifyDirError, DEFAULT_VERIFY_TIMEOUT, VERIFY_SOCKET_WAIT,
};
pub use validate::{ColumnHandOff, GossipColumnBytes, HandOff, MAX_BATCH_MESSAGES};

/// The `ethswarm.chain.v1` methods that cl-p2p calls, and only those: our Status, the blocks
/// above cl-store's finalized slot by range and by root, the custody columns by range and by
/// root, the custody subscriptions, and the column hand-off.
pub const CHAIN_METHODS: [&str; 7] = [
    "/ethswarm.chain.v1.ReqRespService/GetStatus",
    "/ethswarm.chain.v1.ReqRespService/BlocksByRange",
    BLOCKS_BY_ROOT,
    "/ethswarm.chain.v1.ReqRespService/DataColumnsByRange",
    "/ethswarm.chain.v1.ReqRespService/DataColumnsByRoot",
    "/ethswarm.chain.v1.GossipService/WatchSubscriptions",
    "/ethswarm.chain.v1.GossipService/Validate",
];

/// How long a reference sample is reused for our Status \[est\]: every Status that goes out
/// reads the store again, the reference API at most every 2 s.
pub const STATUS_SAMPLE_REUSE: Duration = Duration::from_secs(2);

/// cl-chain's method ACL: [`CHAIN_METHODS`] to [`P2P_CALLER`] at `caller_uid`, nothing else.
///
/// # Errors
///
/// The ACL does not load (it always does).
pub fn chain_acl(caller_uid: u32) -> Result<MethodAcl, String> {
    let tables = AclTables {
        callers: [(P2P_CALLER.to_owned(), caller_uid)].into(),
        methods: CHAIN_METHODS
            .iter()
            .map(|m| ((*m).to_owned(), vec![P2P_CALLER.to_owned()]))
            .collect(),
    };
    MethodAcl::from_tables(CHAIN_SERVICE, &tables).map_err(|e| e.to_string())
}

/// What [`ProbeService::open`] needs.
pub struct ProbePlan<V> {
    /// The link both ends of the socket hold ([`chain_link`]).
    pub link: Link,
    /// Our node ID: the custody columns and the attestation subnets.
    pub node_id: U256,
    /// The column store's directory. It must exist ([`open_store_dir`]).
    pub columns_dir: PathBuf,
    /// The reference node's beacon API: the block roots it vouches for, and our Status.
    pub reference: BeaconApi,
    /// cl-verify's KZG checks.
    pub kzg: V,
    /// How long one KZG check may take.
    pub verify_timeout: Duration,
    /// The slot custody is set at on a new store: columns are stored from there on. A store
    /// opened again keeps the slot of its first start.
    pub cgc_set_slot: u64,
    /// The block a new store is stamped with ([`fetch_anchor`]). A store stamped before needs
    /// none.
    pub anchor: Option<Anchor>,
    /// The non-finality disk budget the column store's writes are admitted by; its metrics go
    /// to the service's registry.
    pub disk_budget: DiskBudget,
}

/// The reference's finalized block as an [`Anchor`]: its finalized checkpoint, then that
/// block's SSZ, each request under the API's timeout.
///
/// # Errors
///
/// [`ApiError`] if either request fails.
pub async fn fetch_anchor<A: ReferenceApi + BlockApi>(api: &A) -> Result<Anchor, ApiError> {
    let root = api.finalized_checkpoint().await?.root;
    let ssz = api.block(root).await?;
    Ok(Anchor { root, ssz })
}

/// The column store of cl-chain's probe mode.
type Ingest<E, V> = ColumnIngest<BeaconApi, E, V, Arc<ColumnWriter>, NoEnr>;

/// cl-chain in probe mode (see the module docs).
pub struct ProbeService<E: EthSpec, V> {
    /// The only lasting hold of the store: [`StoreHandOff`] holds it weakly, and strongly only
    /// for one column. The service's drop waits until no hand-off holds it, so the store closes
    /// (its writer thread joined) in that drop.
    ingest: Arc<Ingest<E, V>>,
    writer: Arc<ColumnWriter>,
    columns: Arc<ColumnServer>,
    status: Arc<StatusProvider<BeaconApi>>,
    custody: Vec<u64>,
    /// The node ID of the custody columns and of the attestation subnets.
    node_id: U256,
    cgc: u64,
    caps: NetworkCaps,
    net: ProbeNetwork,
    link: Link,
    /// Tells every `WatchSubscriptions` stream to end; dropped with the service.
    stop: Arc<watch::Sender<bool>>,
}

impl<E: EthSpec, V: KzgVerifier + 'static> ProbeService<E, V> {
    /// Opens the store (again, after a restart), stamps a new one from `plan.anchor` before
    /// its first write ([`stamp_from_anchor`]), backfills its finalized slot index
    /// ([`finalized_index::backfill`]), starts the ingest and the reference follower. Must be called within a tokio runtime. The store's metrics go to `registry`.
    ///
    /// Blocking: [`ColumnWriter::open`] can sleep the calling thread for about two seconds while
    /// a lingering writer lock clears. Call it once at startup (as `devnet-probe` does), or
    /// from async code through `tokio::task::spawn_blocking` (whose thread is inside the
    /// runtime, so the tasks this starts are spawned there), never directly on a runtime worker.
    ///
    /// # Errors
    ///
    /// [`OpenError::NodeIdChanged`] for a store of another node ID ([`NODE_ID_FILE`]);
    /// [`OpenError::NoAnchor`] for a new store and no anchor; [`OpenError::Failed`] if the
    /// clock, the store, the anchor's block, the custody record or the ingest failed.
    pub fn open(
        net: &ProbeNetwork,
        plan: ProbePlan<V>,
        registry: &mut Registry,
    ) -> Result<Self, OpenError> {
        let clock: Arc<dyn ServeClock> = Arc::new(WallClock::new(net.params())?);
        let budget = Arc::new(Budget::new(plan.disk_budget.caps()));
        let writer = Arc::new(
            ColumnWriter::open_with_budget(
                &plan.columns_dir,
                WriterOptions::default(),
                Arc::clone(&budget),
            )
            .map_err(|e| format!("column store {}: {e}", plan.columns_dir.display()))?,
        );
        BudgetMetrics::register(registry, budget, None);
        // Under the writer's lock: no other start compares or writes it meanwhile.
        let has_custody = writer
            .reader()
            .custody()
            .map_err(|e| format!("custody: {e}"))?
            .is_some();
        claim_node_id(&plan.columns_dir, plan.node_id, has_custody)?;
        // No write commits before the first stamp: a new store is stamped from its anchor first.
        stamp_from_anchor::<E>(&writer, net.config().fork_schedule(), plan.anchor.as_ref())?;
        // A store an older cl-chain left without its finalized slot index: indexed down to the
        // serve window's start before the first column write (probe mode holds its anchor).
        let floor = finalized_index::window_floor(&net.params(), ipc::hello::system_ms());
        finalized_index::backfill(&writer, floor, finalized_index::BACKFILL_BATCH)
            .map_err(|e| format!("finalized slot index: {e}"))?;
        let custody = Custody::open(
            Arc::clone(&writer),
            NoEnr,
            plan.node_id,
            Advertise::Custody,
            plan.cgc_set_slot,
        )
        .map_err(|e| format!("custody: {e}"))?;
        let columns_of = custody.custody_columns();
        let cgc = custody.advertised_cgc();
        let contract = ColumnContract {
            kzg: plan.kzg,
            verify_timeout: plan.verify_timeout,
            metrics: ColumnMetrics::register(registry),
        };
        let refs = RefView::<_, E>::new(
            plan.reference.clone(),
            *net.config().fork_schedule(),
            RefLimits::default(),
        );
        let ingest = ColumnIngest::start(
            refs,
            custody,
            contract,
            Arc::clone(&writer),
            IngestLimits::default(),
            QueueMetrics::register(registry),
        )
        .map_err(|e| format!("column ingest: {e}"))?;
        // The reference's block events seed its view: a root it imports is looked up before its
        // columns arrive, so a flood of made-up roots cannot delay them. Its head, re-org and
        // finality events keep its chain, which range answers follow, and with the wall clock
        // they prune the store of the blocks off the finalized chain and out of retention.
        ingest.follow_head(
            plan.reference.clone(),
            HeadFollow::default(),
            Arc::clone(&clock),
        );
        let columns = Arc::new(
            ColumnServer::new(
                Arc::clone(&writer) as Arc<dyn ColumnStore>,
                plan.node_id,
                clock,
                ServeBudget::default(),
            )
            .following(ingest.canonical()),
        );
        let status = Arc::new(
            StatusProvider::new(plan.reference, net.params(), DEFAULT_API_TIMEOUT)
                .serving_columns(Arc::clone(&columns) as Arc<dyn ServedColumns>)
                .reusing_samples(STATUS_SAMPLE_REUSE),
        );
        let (stop, _) = watch::channel(false);
        Ok(Self {
            ingest: Arc::new(ingest),
            writer,
            columns,
            status,
            custody: columns_of,
            node_id: plan.node_id,
            cgc,
            caps: NetworkCaps::from_config(net.config()),
            net: net.clone(),
            link: plan.link,
            stop: Arc::new(stop),
        })
    }

    /// Takes one column sidecar from gossip, its topic's fork digest `fork_digest` and its
    /// subnet `subnet_id`: decoded by the fork of its slot, and stored if the storage contract
    /// passes it. A `fork_digest` that is not the digest of its slot's epoch is dropped without
    /// decoding (`proto/README.md`). Returns whether it was handed to the store. Every column
    /// is IGNOREd: none is forwarded. `GossipService/Validate` hands columns over the same way
    /// ([`Self::column_hand_off`]), with the slot of their envelope.
    pub fn accept_column(&self, fork_digest: [u8; 4], subnet_id: u64, data: &[u8]) -> bool {
        let Ok(slot) = forked::DataColumnSidecar::<E>::peek_slot(data) else {
            tracing::debug!("a column sidecar without a slot: dropped");
            return false;
        };
        let column = GossipColumnBytes {
            fork_digest,
            slot,
            subnet_id,
            ssz: data,
        };
        self.store_hand_off().hand_over(column) == HandOff::Stored
    }

    /// The store as `GossipService/Validate` hands column sidecars to it (`StoreHandOff`).
    #[must_use]
    pub fn column_hand_off(&self) -> Arc<dyn ColumnHandOff> {
        Arc::new(self.store_hand_off())
    }

    fn store_hand_off(&self) -> StoreHandOff<E, V> {
        StoreHandOff {
            ingest: Arc::downgrade(&self.ingest),
            net: self.net.clone(),
            caps: self.caps,
            stop: self.stop.subscribe(),
        }
    }

    /// Every `ethswarm.chain.v1` service: `ReqRespService` from the column server and our
    /// Status, `GossipService` from the custody and the column store, `EventsService` from
    /// [`Self::events_server`], the rest stubs. Serve them behind [`chain_acl`].
    #[must_use]
    pub fn routes(&self) -> Routes {
        ChainStub::new(self.link.clone())
            .serving(self.req_resp_server())
            .serving_gossip(self.gossip_server())
            .serving_events(self.events_server())
            .routes()
    }

    /// `EventsService`. The probe runs no fork choice, so nothing publishes to its bus: a
    /// stream carries our hello until [`Self::stream_stop`] ends it.
    #[must_use]
    pub fn events_server(&self) -> EventsServer {
        let bus = ChainEvents::new(self.link.slots_per_epoch());
        EventsServer::new(self.link.clone(), bus).stopping(self.stop.subscribe())
    }

    /// The custody columns and the attestation subnets of our node ID, as
    /// `GossipService/WatchSubscriptions` gives them.
    #[must_use]
    pub fn subscriptions(&self) -> Subscriptions {
        Subscriptions::new(&self.net, self.custody.clone()).with_backbone(Arc::new(StoreBackbone {
            ingest: Arc::downgrade(&self.ingest),
            node_id: self.node_id,
        }))
    }

    /// `GossipService`: [`Self::subscriptions`] on the wall clock and the column hand-off
    /// to the store, its streams ended by [`Self::stream_stop`].
    #[must_use]
    pub fn gossip_server(&self) -> GossipServer {
        GossipServer::new(
            self.link.clone(),
            self.subscriptions(),
            Arc::new(system_ms),
            self.stop.subscribe(),
        )
        .validating(self.column_hand_off())
    }
}

/// The column store of a [`ProbeService`] as [`ColumnHandOff`]: it holds the store weakly, so a
/// `Validate` stream that outlives the service holds no store open, and from the stop on it
/// hands nothing over.
struct StoreHandOff<E: EthSpec, V> {
    ingest: Weak<Ingest<E, V>>,
    net: ProbeNetwork,
    caps: NetworkCaps,
    /// The service's stop ([`StreamStop::end_streams`]).
    stop: watch::Receiver<bool>,
}

impl<E: EthSpec, V: KzgVerifier + 'static> ColumnHandOff for StoreHandOff<E, V> {
    /// The sidecar's own slot must be its envelope's, and the fork digest the digest of that
    /// slot's epoch; else it is dropped undecoded. Then it is decoded by the fork of its slot,
    /// and a Gloas sidecar goes to the store ([`ColumnIngest::on_column`]).
    fn hand_over(&self, column: GossipColumnBytes<'_>) -> HandOff {
        let Ok(slot) = forked::DataColumnSidecar::<E>::peek_slot(column.ssz) else {
            tracing::debug!("a column sidecar without a slot: dropped");
            return HandOff::Dropped("probe: IGNORE: a column sidecar without a slot");
        };
        if slot != column.slot {
            tracing::debug!(
                slot,
                envelope_slot = column.slot,
                "a column sidecar whose slot is not its envelope's: dropped"
            );
            return HandOff::Dropped("probe: IGNORE: the sidecar's slot is not its envelope's");
        }
        let epoch = slot / self.net.slots_per_epoch().max(1);
        if self.net.digest_at(epoch) != Some(column.fork_digest) {
            tracing::debug!(
                slot,
                "a column sidecar on another fork digest's topic: dropped"
            );
            return HandOff::Dropped("probe: IGNORE: another fork digest's topic, not decoded");
        }
        let schedule = self.net.config().fork_schedule();
        let sidecar = match forked::DataColumnSidecar::<E>::from_ssz_bytes_by_slot(
            column.ssz, schedule, &self.caps,
        ) {
            Ok(forked::DataColumnSidecar::Gloas(sidecar)) => sidecar,
            Ok(other) => {
                tracing::debug!(
                    slot = other.slot(),
                    "a column sidecar before Gloas: not stored"
                );
                return HandOff::Dropped("probe: IGNORE: a column sidecar before Gloas");
            }
            Err(e) => {
                tracing::debug!(error = ?e, "a column sidecar that does not decode: dropped");
                return HandOff::Dropped("probe: IGNORE: a column sidecar that does not decode");
            }
        };
        // Held for this column only; the service's drop waits for it.
        let stopping = HandOff::Dropped("probe: IGNORE: cl-chain is stopping");
        if *self.stop.borrow() {
            return stopping;
        }
        let Some(ingest) = self.ingest.upgrade() else {
            return stopping;
        };
        let _ = ingest.on_column(GossipColumn {
            sidecar,
            subnet_id: column.subnet_id,
        });
        HandOff::Stored
    }
}

impl<E: EthSpec, V> ProbeService<E, V> {
    /// `ReqRespService`: the column server and our Status.
    #[must_use]
    pub fn req_resp_server(&self) -> ReqRespServer {
        ReqRespServer::new(self.link.clone(), Arc::clone(&self.columns))
            .serving_status(Arc::clone(&self.status) as Arc<dyn ChainStatus>)
            .serving_blocks(Arc::clone(&self.writer) as Arc<dyn BlockStore>)
    }

    /// The handle that ends every `WatchSubscriptions` and `Subscribe` stream
    /// ([`StreamStop::end_streams`]), for a shutdown future that does not hold the service.
    #[must_use]
    pub fn stream_stop(&self) -> StreamStop {
        StreamStop(Arc::clone(&self.stop))
    }

    /// The chain.v1 link of the service.
    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Our custody columns, sorted.
    #[must_use]
    pub fn custody_columns(&self) -> &[u64] {
        &self.custody
    }

    /// The custody group count we advertise.
    #[must_use]
    pub fn custody_group_count(&self) -> u64 {
        self.cgc
    }

    /// The slot custody was set at: the one of the store's first start.
    #[must_use]
    pub fn cgc_set_slot(&self) -> u64 {
        self.ingest.custody().cgc_set_slot()
    }

    /// The store, read only.
    #[must_use]
    pub fn reader(&self) -> &ColumnReader {
        self.writer.reader()
    }

    /// The slot the columns are served from (the Status `earliest_available_slot`); `None`
    /// while nothing is.
    #[must_use]
    pub fn earliest_available_slot(&self) -> Option<u64> {
        self.columns.earliest_available_slot()
    }

    /// What our Status must advertise at least: the slot a range request is served from
    /// ([`ColumnServer::status_floor`]).
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    pub fn status_floor(&self) -> Result<u64, String> {
        self.columns.status_floor()
    }

    /// Columns on their way into the store.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.ingest.pending()
    }

    /// Waits until the store's writer has done everything handed to it so far, the settle of
    /// pending links after it included ([`ColumnIngest::settled`]); `false` if it is gone.
    pub async fn settled(&self) -> bool {
        self.ingest.settled().await
    }

    /// Samples the reference API for our Status now, so the first `GetStatus` has one: a
    /// Status never waits on the API, and before its first good sample is `UNAVAILABLE`.
    ///
    /// # Errors
    ///
    /// The sample failed or timed out; a later Status refreshes it in the background.
    pub async fn sample_reference(&self) -> Result<(), String> {
        self.status.refresh().await.map_err(|e| e.to_string())
    }
}

impl<E: EthSpec, V> Drop for ProbeService<E, V> {
    /// Waits until no hand-off holds the store (one holds it for one column at most, and none
    /// takes it from the stop on), so the store closes in this drop: the drop that the
    /// service's stop times (`cl_chain::service::close_within`).
    fn drop(&mut self) {
        while Arc::strong_count(&self.ingest) > 1 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Ends the `WatchSubscriptions` and `Subscribe` streams of a [`ProbeService`]
/// ([`ProbeService::stream_stop`]).
#[derive(Clone, Debug)]
pub struct StreamStop(Arc<watch::Sender<bool>>);

impl StreamStop {
    /// Ends every stream now, with `UNAVAILABLE`: a stream that stays open would hold the
    /// shutdown's drain to its deadline. Streams opened after this end at once, and the column
    /// hand-off takes no more columns. Called at the start of a shutdown.
    pub fn end_streams(&self) {
        self.0.send_replace(true);
    }
}

/// The [`Backbone`] of a [`ProbeService`]: the subnets of its node ID, kept in its custody
/// record. It holds the store weakly, as [`StoreHandOff`] does.
struct StoreBackbone<E: EthSpec, V> {
    ingest: Weak<Ingest<E, V>>,
    node_id: U256,
}

impl<E: EthSpec, V> std::fmt::Debug for StoreBackbone<E, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreBackbone").finish_non_exhaustive()
    }
}

impl<E: EthSpec, V: KzgVerifier + 'static> Backbone for StoreBackbone<E, V> {
    fn at(&self, epoch: Epoch) -> Option<Attnets> {
        let ingest = self.ingest.upgrade()?;
        let custody = ingest.custody();
        let before = custody.record();
        let bits = compute_subscribed_subnets::<E>(self.node_id, epoch)
            .iter()
            .fold(0, |bits, subnet| bits | 1 << subnet);
        let record = custody.set_attnets(bits).unwrap_or_else(|e| {
            tracing::warn!(error = %e, epoch, "the new attestation subnets are not stored: the old ones stay");
            before
        });
        if record != before {
            tracing::info!(
                epoch,
                attnets = ?subnets_of(record.attnets),
                before = ?subnets_of(before.attnets),
                metadata_seq = record.metadata_seq,
                "the attestation subnets changed"
            );
        }
        Some(Attnets {
            bits: record.attnets,
            metadata_seq: record.metadata_seq,
        })
    }
}

/// `ethswarm.chain.v1.GossipService` with `WatchSubscriptions` served from [`Subscriptions`]
/// and, once it is given a column hand-off ([`Self::validating`]), `Validate` ([`validate`]);
/// the rest are stubs (contract checks, then `UNIMPLEMENTED`).
///
/// A `WatchSubscriptions` stream is the one of [`crate::gossip::subscriptions`]. A `Validate` stream
/// ends the same way.
#[derive(Clone)]
pub struct GossipServer {
    link: Link,
    watch: WatchSubscriptions,
    stop: watch::Receiver<bool>,
    /// A place per open `Validate` stream ([`MAX_VALIDATE_STREAMS`]).
    validators: Arc<tokio::sync::Semaphore>,
    columns: Option<Arc<dyn ColumnHandOff>>,
}

impl std::fmt::Debug for GossipServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipServer")
            .field("link", &self.link)
            .field("watch", &self.watch)
            .field("validating", &self.columns.is_some())
            .finish_non_exhaustive()
    }
}

impl GossipServer {
    /// A server of `subscriptions` holding every stream to `link`.
    #[must_use]
    pub fn new(
        link: Link,
        subscriptions: Subscriptions,
        clock: WallMs,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            link,
            watch: WatchSubscriptions::new(subscriptions, clock, stop.clone()),
            stop,
            validators: Arc::new(tokio::sync::Semaphore::new(MAX_VALIDATE_STREAMS)),
            columns: None,
        }
    }

    /// The same server with `Validate` served: every column sidecar goes to `columns`, and every
    /// verdict is IGNORE ([`validate`]).
    #[must_use]
    pub fn validating(mut self, columns: Arc<dyn ColumnHandOff>) -> Self {
        self.columns = Some(columns);
        self
    }

    /// The tonic service. It decodes request frames of up to [`MAX_GOSSIP_REQUEST_BYTES`].
    #[must_use]
    pub fn into_service(self) -> GossipServiceServer<Self> {
        GossipServiceServer::new(self).max_decoding_message_size(MAX_GOSSIP_REQUEST_BYTES)
    }
}

#[tonic::async_trait]
impl GossipService for GossipServer {
    async fn get_fork_schedule(
        &self,
        _: Request<pb::GetForkScheduleRequest>,
    ) -> Result<Response<pb::GetForkScheduleResponse>, Status> {
        ipc::stub::unary(&self.link, "get_fork_schedule", &[])
    }

    type WatchPublishStream = StubStream<pb::WatchPublishResponse>;

    async fn watch_publish(
        &self,
        request: Request<pb::WatchPublishRequest>,
    ) -> Result<Response<Self::WatchPublishStream>, Status> {
        ipc::stub::server_stream(&self.link, "watch_publish", request.get_ref())
    }

    type WatchSubscriptionsStream = StubStream<pb::WatchSubscriptionsResponse>;

    async fn watch_subscriptions(
        &self,
        request: Request<pb::WatchSubscriptionsRequest>,
    ) -> Result<Response<Self::WatchSubscriptionsStream>, Status> {
        self.watch.serve(&self.link, request.get_ref())
    }

    type ValidateStream = StubStream<pb::ValidateResponse>;

    async fn validate(
        &self,
        request: Request<Streaming<pb::ValidateRequest>>,
    ) -> Result<Response<Self::ValidateStream>, Status> {
        let Some(columns) = self.columns.clone() else {
            return ipc::stub::bidi(&self.link, "validate", request);
        };
        let frames = serve_stream(
            self.link.clone(),
            columns,
            request.into_inner(),
            self.stop.clone(),
            validate_place(&self.validators)?,
        );
        Ok(Response::new(Box::pin(ReceiverStream::new(frames))))
    }
}

#[cfg(test)]
mod tests;

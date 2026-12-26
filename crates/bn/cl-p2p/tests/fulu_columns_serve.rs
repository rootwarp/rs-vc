//! `DataColumnsByRange` serves held Fulu columns from a Fulu `start_slot`.
//! A range below that slot is `3: ResourceUnavailable`.

use cl_chain::reqresp::{ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ServeClock};
use cl_chain_columns::{BlockLink, Column, ColumnWriter};
use cl_p2p::behaviour::SpecBehaviour;
use cl_p2p::rpc::columns::{ChainColumns, ColumnReply, ColumnSource};
use cl_p2p::rpc::columns_range::ColumnsRangeAsk;
use cl_p2p::rpc::inbound::{Control, SharedStatus, StatusSource};
use cl_p2p::rpc::limits::MAX_COLUMN_RESPONSE_BYTES;
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::transport::{build_swarm, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::{Slot, U256};
use consensus_types::Minimal;
use ethswarm_proto::common::Hello;
use futures::StreamExt as _;
use ipc::envelope::DigestTable;
use ipc::Link;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::Swarm;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{DataColumnsByRangeV1Request, StatusV2};
use p2p_wire::rpc::protocols::ResultCode;
use p2p_wire::testkit::{fulu_sidecar, FULU_DIGEST};
use prometheus_client::registry::Registry;
use ssz::Encode;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tree_hash::TreeHash;

type E = Minimal;

const WAIT: Duration = Duration::from_secs(20);
const START: u64 = 4;
const COLUMN: u64 = 1;
const CUSTODY: [u64; 4] = [1, 47, 87, 102];

fn schedule() -> ForkSchedule {
    let at = |version, epoch| ScheduledFork { version, epoch };
    ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], u64::MAX)).unwrap()
}

fn contexts() -> Arc<ContextTable> {
    let mut table = ContextTable::new().with_network_caps(NetworkCaps::from_blob_schedule(21, &[]));
    table.insert_from(0, FULU_DIGEST, ForkName::Fulu);
    Arc::new(table)
}

fn link() -> Link {
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = DigestTable::new(vec![(0, ForkName::Fulu, FULU_DIGEST)]).unwrap();
    Link::new::<E>(hello, 1, schedule(), digests)
}

struct Clock;

impl ServeClock for Clock {
    fn serve_range(&self) -> Option<(u64, u64)> {
        Some((0, 1000))
    }

    fn fork_digest(&self, _: Slot) -> Option<[u8; 4]> {
        Some(FULU_DIGEST)
    }
}

fn root(slot: u64) -> [u8; 32] {
    let mut root = [0xb0; 32];
    root[..8].copy_from_slice(&slot.to_be_bytes());
    root
}

fn status() -> StatusV2 {
    StatusV2 {
        fork_digest: FULU_DIGEST,
        finalized_root: root(START + 2).into(),
        finalized_epoch: 0,
        head_root: root(START + 2).into(),
        head_slot: START + 2,
        earliest_available_slot: START,
    }
}

async fn serve(dir: &Path, routes: tonic::service::Routes) -> tonic::transport::Channel {
    let path = dir.join("cl-chain.sock");
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        routes,
        std::future::pending(),
    ));
    let uid = rustix::process::geteuid().as_raw();
    ipc::uds::connect_path(&path, uid).await.unwrap()
}

fn swarm(control: Control<E>, listen: bool, registry: &mut Registry) -> Swarm<SpecBehaviour<E>> {
    let transport = TransportMetrics::register(registry);
    let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
    cfg.listen_addrs = if listen {
        vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]
    } else {
        Vec::new()
    };
    cfg.idle_connection_timeout = WAIT;
    build_swarm(Keypair::generate_secp256k1(), &cfg, control).unwrap()
}

fn control(
    registry: &mut Registry,
    status: &Arc<SharedStatus>,
    columns: ChainColumns,
) -> Control<E> {
    let mut cfg = cl_p2p::testkit::control_config(None);
    cfg.status = Arc::clone(status) as Arc<dyn StatusSource>;
    cfg.contexts = contexts();
    cfg.columns = Some(Arc::new(columns));
    Control::new(cfg, RpcMetrics::register(registry))
}

fn held_fulu_columns(dir: &Path) -> Arc<ColumnWriter> {
    let writer = ColumnWriter::open_seeded(dir).unwrap();
    writer
        .set_custody_with_columns(
            &cl_chain_columns::CustodyRecord {
                cgc: 4,
                cgc_set_slot: START,
                metadata_seq: 1,
                advertised_cgc: 4,
                attnets: 0,
                configured_supernode: false,
            },
            &CUSTODY,
        )
        .unwrap();
    let mut link = BlockLink::Start;
    let mut roots = HashSet::new();
    for slot in START..START + 3 {
        let sidecars: Vec<_> = CUSTODY
            .iter()
            .map(|&index| fulu_sidecar::<E>(slot, index).as_ssz_bytes())
            .collect();
        let block_root = fulu_sidecar::<E>(slot, COLUMN)
            .signed_block_header
            .message
            .tree_hash_root()
            .0;
        let columns: Vec<_> = CUSTODY
            .iter()
            .zip(sidecars.iter())
            .map(|(&index, ssz)| Column { index, ssz })
            .collect();
        writer
            .write_block_columns(slot, &block_root, link, &columns)
            .unwrap();
        roots.insert(block_root);
        link = BlockLink::Parent(block_root);
    }
    writer
        .finalize_held(START + 2, &roots, START, START)
        .unwrap();
    writer.note_backfill_floor().unwrap();
    Arc::new(writer)
}

/// Held Fulu columns go out on `DataColumnsByRange` from a Fulu `start_slot`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_columns_by_range_serves_held_fulu_columns_from_a_fulu_start_slot() {
    let columns_dir = tempfile::tempdir().unwrap();
    let writer = held_fulu_columns(columns_dir.path());
    let server = ColumnServer::new(
        writer as Arc<dyn ColumnStore>,
        U256::MAX,
        Arc::new(Clock),
        ServeBudget::default(),
    );
    assert_eq!(
        server.earliest_available_slot(),
        Some(START),
        "the serving floor is the first held Fulu slot"
    );
    let sockets = tempfile::tempdir().unwrap();
    let chain = ReqRespServer::new(link(), Arc::new(server));
    let channel = serve(
        sockets.path(),
        tonic::service::Routes::new(chain.into_service()),
    )
    .await;
    let source = ChainColumns::new(channel.clone(), link(), MAX_COLUMN_RESPONSE_BYTES);
    let lookup = ChainColumns::new(channel, link(), MAX_COLUMN_RESPONSE_BYTES);

    let ours = Arc::new(SharedStatus::new(Some(status())));
    let mut registry = Registry::default();
    let node = control(&mut registry, &ours, source);
    let mut node = swarm(node, true, &mut registry);
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
            break address;
        }
    };
    let node_id = *node.local_peer_id();
    tokio::spawn(async move {
        loop {
            node.select_next_some().await;
        }
    });

    let theirs = Arc::new(SharedStatus::new(Some(status())));
    let requester_cfg = {
        let mut cfg = cl_p2p::testkit::control_config(None);
        cfg.status = theirs as Arc<dyn StatusSource>;
        cfg.contexts = contexts();
        cfg
    };
    let mut requester = swarm(
        Control::new(requester_cfg, RpcMetrics::register(&mut registry)),
        false,
        &mut registry,
    );
    requester.dial(addr).unwrap();
    tokio::time::timeout(WAIT, async {
        while requester
            .behaviour()
            .req_resp
            .status_valid_peers()
            .is_empty()
        {
            requester.select_next_some().await;
        }
    })
    .await
    .expect("our node is Status-valid");

    let mut asked = requester
        .behaviour_mut()
        .req_resp
        .ask_columns_range(&ColumnsRangeAsk {
            peer: node_id,
            start_slot: START,
            count: 3,
            columns: vec![COLUMN],
        })
        .expect("the Fulu range is asked");
    let served = tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                _ = requester.select_next_some() => {}
                answer = &mut asked.answer => break answer.expect("the range answer"),
            }
        }
    })
    .await
    .expect("answered")
    .expect("held Fulu columns are served");
    let slots: Vec<u64> = served.iter().map(|column| column.slot).collect();
    assert_eq!(
        slots,
        [START, START + 1, START + 2],
        "DataColumnsByRange serves the held Fulu columns from the Fulu start slot"
    );
    assert!(
        served.iter().all(|column| column.context == FULU_DIGEST),
        "each Fulu sidecar carries the Fulu digest"
    );

    let refused = lookup
        .by_range(&DataColumnsByRangeV1Request {
            start_slot: START - 1,
            count: 1,
            columns: vec![COLUMN].try_into().unwrap(),
        })
        .await;
    assert!(
        matches!(
            refused,
            ColumnReply::Refused(ResultCode::ResourceUnavailable, _)
        ),
        "a range below the Fulu serving floor is ResourceUnavailable: {refused:?}"
    );
}

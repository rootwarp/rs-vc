//! `answers` against a peer that serves a column store over libp2p: the swarm of cl-p2p, with a source
//! that reads the store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain_columns::{Column, ColumnWriter};
use cl_p2p::rpc::columns::{ColumnLookup, ColumnReply, ColumnSource, ServedColumn};
use cl_p2p::rpc::inbound::{SharedStatus, PING_INTERVAL};
use cl_p2p::rpc::limits::RpcLimits;
use consensus_types::das::{custody_columns, CUSTODY_REQUIREMENT};
use consensus_types::primitives::U256;
use consensus_types::{gloas, Minimal};
use devnet_probe::answers::{answers_with, AnswersPlan};
use devnet_probe::devnet::Devnet;
use devnet_probe::fixtures::{devnet, now_ms};
use devnet_probe::report::Check;
use devnet_probe::serve::{stored_blocks, StoredBlock};
use devnet_probe::swarm::{fixed_metadata, serving_swarm, Sources, SwarmPlan};
use futures::StreamExt as _;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use network_config::ForkName;
use p2p_wire::rpc::messages::{DataColumnsByRangeV1Request, DataColumnsByRootV1Request, StatusV2};
use p2p_wire::rpc::protocols::ResultCode;
use ssz::Encode as _;
use std::sync::Arc;
use std::time::Duration;

type E = Minimal;

/// The blocks stored, the last one in the slot before the clock.
const BLOCKS: u64 = 5;

fn node_id() -> U256 {
    U256::from(7)
}

/// The root of the block at `slot`.
fn root(slot: u64) -> [u8; 32] {
    let mut root = [0x40; 32];
    root[..8].copy_from_slice(&slot.to_be_bytes());
    root
}

/// Column `index` of the block at `slot`: one cell, distinct for each column.
fn sidecar(slot: u64, index: u64) -> Vec<u8> {
    gloas::DataColumnSidecar::<E> {
        index,
        column: vec![vec![index as u8 ^ slot as u8; 2048].try_into().unwrap()]
            .try_into()
            .unwrap(),
        kzg_proofs: vec![[0x0b; 48]].try_into().unwrap(),
        slot,
        beacon_block_root: root(slot).into(),
    }
    .as_ssz_bytes()
}

/// Serves `custody` from `store`.
struct Stored {
    devnet: Devnet,
    store: Arc<ColumnWriter>,
    custody: Vec<u64>,
    first: u64,
    /// A column that it leaves out of its range answers.
    lost: Option<u64>,
}

impl Stored {
    fn served(&self, block: StoredBlock, columns: &[u64]) -> Vec<ServedColumn> {
        let context = (self.devnet)
            .digest_at(block.slot / self.devnet.slots_per_epoch())
            .unwrap();
        let wanted = (block.columns.into_iter()).filter(|(index, _)| columns.contains(index));
        wanted
            .map(|(_, ssz)| ServedColumn {
                context,
                fork: ForkName::Gloas,
                slot: block.slot,
                block_root: block.root,
                ssz,
            })
            .collect()
    }

    fn blocks(&self, slots: (u64, u64)) -> Vec<StoredBlock> {
        stored_blocks(self.store.reader(), slots, &self.custody).unwrap()
    }
}

impl ColumnSource for Stored {
    fn by_range(&self, request: &DataColumnsByRangeV1Request) -> ColumnLookup {
        let mut columns = request.columns.to_vec();
        let reply = if columns.iter().all(|c| self.custody.contains(c)) {
            columns.retain(|c| Some(*c) != self.lost);
            let blocks = self.blocks((request.start_slot, request.start_slot + request.count - 1));
            let served = blocks.into_iter().flat_map(|b| self.served(b, &columns));
            ColumnReply::Sidecars(served.collect())
        } else {
            ColumnReply::Refused(ResultCode::ResourceUnavailable, "not in custody".into())
        };
        Box::pin(std::future::ready(reply))
    }

    fn by_root(&self, request: &DataColumnsByRootV1Request) -> ColumnLookup {
        let mut served = Vec::new();
        for id in request.0.iter() {
            let blocks = self.blocks((self.first, self.first + BLOCKS));
            let named = blocks.into_iter().find(|b| b.root == id.block_root.0);
            served.extend(named.into_iter().flat_map(|b| self.served(b, &id.columns)));
        }
        Box::pin(std::future::ready(ColumnReply::Sidecars(served)))
    }
}

/// The check `answers` of a node whose range answers have no column at `lost` of its custody.
async fn judged(lost: Option<usize>) -> Check {
    let devnet = devnet();
    let now = now_ms();
    let first = devnet.slot_at(now).unwrap() - BLOCKS;
    let custody = custody_columns(node_id(), CUSTODY_REQUIREMENT).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path().join("env")).unwrap());
    for slot in first..first + BLOCKS {
        let stored: Vec<_> = custody.iter().map(|i| (*i, sidecar(slot, *i))).collect();
        let columns: Vec<_> = stored
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        store.write_columns(slot, &root(slot), &columns).unwrap();
    }
    let status = StatusV2 {
        fork_digest: devnet.fork_digest(now).unwrap(),
        finalized_root: [0; 32].into(),
        finalized_epoch: 0,
        head_root: root(first + BLOCKS - 1).into(),
        head_slot: first + BLOCKS - 1,
        earliest_available_slot: first,
    };
    let source = Stored {
        devnet: devnet.clone(),
        store: Arc::clone(&store),
        custody: custody.clone(),
        first,
        lost: lost.map(|n| custody[n]),
    };
    let sources = Sources {
        status: Arc::new(SharedStatus::new(Some(status))),
        metadata: fixed_metadata(CUSTODY_REQUIREMENT),
        columns: Some(Arc::new(source)),
        blocks: None,
        envelopes: None,
    };
    let plan = SwarmPlan {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        idle: Duration::from_secs(60),
        bypass: Vec::new(),
        muxer_observer: None,
        ping_interval: PING_INTERVAL,
        gossip: None,
        limits: RpcLimits::default(),
    };
    let key = Keypair::generate_secp256k1();
    let mut swarm = serving_swarm::<E>(&devnet, key, sources, plan, None).unwrap();
    let listening = async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    };
    let node = tokio::time::timeout(Duration::from_secs(30), listening)
        .await
        .expect("the node listens");
    let serving = tokio::spawn(async move {
        loop {
            swarm.select_next_some().await;
        }
    });
    let plan = AnswersPlan {
        node,
        columns_dir: dir.path().join("env"),
        node_id: node_id(),
        behind_slots: Some(1),
    };
    let check = answers_with::<E>(&devnet, &plan, store.reader(), now).await;
    serving.abort();
    check
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_serves_its_store_passes() {
    let check = judged(None).await;
    assert!(check.passed(), "{:?}", check.render());
    assert_eq!(check.lines().len(), 4, "{:?}", check.render());
}

/// The source has 3 of the 4 custody columns of each block for a range. The server of cl-p2p sends no
/// incomplete block, so it refuses the whole answer. The other answers are right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_range_answer_without_a_custody_column_fails() {
    let check = judged(Some(2)).await;
    let failed: Vec<_> = check.lines().iter().filter(|line| !line.pass).collect();
    assert_eq!(failed.len(), 1, "{:?}", check.render());
    assert!(
        failed[0]
            .detail
            .contains("refused ServerError with 5 blocks stored"),
        "{:?}",
        check.render()
    );
}

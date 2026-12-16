//! One test per simulated DA-peer mode. Each one drives `RequestDataColumnsByRoot` on the
//! in-process p2p.v1 service and reads `DaPeer::gossip`.
#![cfg(feature = "da-peers")]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use consensus_types::das::{compute_subnet_for_data_column_sidecar, NUMBER_OF_COLUMNS};
use consensus_types::fulu;
use consensus_types::primitives::{Root, Slot};
use consensus_types::{ForkName, Minimal};
use crypto_kzg::{
    Blob, Bytes48, Cell, TrustedSetup, BETA4_MAINNET_SHA256, BYTES_PER_BLOB, BYTES_PER_CELL,
};
use ethswarm_proto::common::{ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use ethswarm_proto::p2p::network_service_client::NetworkServiceClient;
use ethswarm_proto::p2p::network_service_server::NetworkServiceServer;
use ipc::frame::{Frame, InFrame};
use ipc::testkit::fixture::{digest_epochs, v1_link};
use ipc::testkit::{Connection, Mode as TransportMode, Server};
use ipc::Link;
use p2p_wire::testkit::fulu_sidecar;
use ssz::{Decode, Encode};
use testkit::da_peers::{Custody, DaPeer, GossipColumn, Mode, FLOOD_CAP, PEER_ID};
use tokio_stream::StreamExt;
use tonic::Request;

struct Answer {
    sidecars: Vec<fulu::DataColumnSidecar<Minimal>>,
    raw: Vec<Vec<u8>>,
    error: Option<i32>,
}

fn fixture() -> (Link, Slot, Root) {
    let link = v1_link();
    let epoch = digest_epochs()
        .iter()
        .find(|row| row.fork == ForkName::Fulu)
        .expect("the fixture schedule has a Fulu epoch")
        .epoch;
    let slot = epoch * link.slots_per_epoch();
    (link, slot, Root::repeat_byte(0x44))
}

fn dummy(slot: Slot, root: Root, indices: &[u64]) -> Vec<Custody<Minimal>> {
    indices
        .iter()
        .copied()
        .map(|index| Custody {
            block_root: root,
            sidecar: fulu_sidecar::<Minimal>(slot, index),
        })
        .collect()
}

fn setup_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../bn/crypto-kzg/data/trusted_setup_4096.json")
}

/// Commitment of the unit blob `e_0`: `g1_lagrange[bit_reverse(0)]`, which is entry 0.
fn unit_commitment() -> [u8; 48] {
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(setup_path()).unwrap()).unwrap();
    let hex = json["g1_lagrange"][0].as_str().unwrap();
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    let bytes = hex::decode(hex).unwrap();
    bytes.try_into().unwrap()
}

fn consensus_cell(bytes: &[u8]) -> fulu::Cell<Minimal> {
    bytes.to_vec().try_into().expect("a cell is 2048 bytes")
}

/// Real KZG columns on top of [`fulu_sidecar`]: the cell, commitment, and proof replace
/// the fixture's dummy ones. The SSZ is still the container's own encoding.
fn kzg_custody(slot: Slot, root: Root, indices: &[u64]) -> (Vec<Custody<Minimal>>, TrustedSetup) {
    let setup = TrustedSetup::load_pinned(setup_path(), BETA4_MAINNET_SHA256).unwrap();
    let mut bytes = vec![0u8; BYTES_PER_BLOB];
    bytes[31] = 1;
    let blob = Blob::from_bytes(&bytes).unwrap();
    let (cells, proofs) = setup.compute_cells_and_kzg_proofs(&blob).unwrap();
    let commitment = unit_commitment();
    let held = indices
        .iter()
        .copied()
        .map(|index| {
            let mut sidecar = fulu_sidecar::<Minimal>(slot, index);
            let cell = cells[usize::try_from(index).unwrap()].to_bytes();
            assert_eq!(cell.len(), BYTES_PER_CELL);
            sidecar.column = vec![consensus_cell(&cell)].try_into().unwrap();
            sidecar.kzg_commitments = vec![commitment].try_into().unwrap();
            let proof = proofs[usize::try_from(index).unwrap()]
                .to_bytes()
                .into_inner();
            sidecar.kzg_proofs = vec![proof].try_into().unwrap();
            Custody {
                block_root: root,
                sidecar,
            }
        })
        .collect();
    (held, setup)
}

fn prove(
    setup: &TrustedSetup,
    sidecar: &fulu::DataColumnSidecar<Minimal>,
) -> Result<bool, crypto_kzg::KzgError> {
    let commitments: Vec<Bytes48> = sidecar
        .kzg_commitments
        .iter()
        .map(|commitment| Bytes48::from_bytes(commitment).unwrap())
        .collect();
    let cells: Vec<Cell> = sidecar
        .column
        .iter()
        .map(|cell| Cell::from_bytes(&cell[..]).unwrap())
        .collect();
    let proofs: Vec<Bytes48> = sidecar
        .kzg_proofs
        .iter()
        .map(|proof| Bytes48::from_bytes(proof).unwrap())
        .collect();
    let indices = vec![sidecar.index; cells.len()];
    setup.verify_cell_kzg_proof_batch(&commitments, &indices, &cells, &proofs)
}

fn decode(ssz: &[u8]) -> fulu::DataColumnSidecar<Minimal> {
    fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(ssz).unwrap()
}

fn diff_count(left: &[u8], right: &[u8]) -> usize {
    assert_eq!(left.len(), right.len());
    left.iter().zip(right).filter(|(a, b)| a != b).count()
}

async fn call(
    peer: &DaPeer<Minimal>,
    link: &Link,
    root: Root,
    columns: &[u64],
) -> (
    tonic::Streaming<pb::RequestDataColumnsByRootResponse>,
    Connection,
) {
    let routes = tonic::service::Routes::new(NetworkServiceServer::new(peer.clone()));
    let conn = TransportMode::InProcess.connect(Server::new(routes)).await;
    let mut client = NetworkServiceClient::new(conn.transport.clone());
    let request = pb::RequestDataColumnsByRootRequest {
        target: None,
        ids: vec![pb::ColumnsIdentifier {
            block_root: root.to_vec(),
            columns: columns.to_vec(),
        }],
        hello: Some(link.local()),
    };
    let stream = client
        .request_data_columns_by_root(Request::new(request))
        .await
        .unwrap()
        .into_inner();
    (stream, conn)
}

fn take_chunk(body: pb::RequestDataColumnsByRootResponseBody) -> pb::ResponseChunk {
    let chunk = body.item.expect("a response chunk");
    let peer = chunk.peer.as_ref().map(|peer| peer.id.as_str());
    assert_eq!(peer, Some(PEER_ID));
    assert!(chunk.result.is_some(), "a chunk always carries a result");
    chunk
}

async fn read(peer: &DaPeer<Minimal>, link: &Link, root: Root, columns: &[u64]) -> Answer {
    let (mut stream, _conn) = call(peer, link, root, columns).await;
    let first = stream.next().await.expect("a hello frame").unwrap();
    let Frame::Hello(hello) = first.into_frame().expect("a frame") else {
        panic!("the first frame is the server hello");
    };
    assert_ne!(hello.generation, 0, "server hello generation is non-zero");

    let mut answer = Answer {
        sidecars: Vec::new(),
        raw: Vec::new(),
        error: None,
    };
    let mut seq = 0u64;
    while let Some(item) = stream.next().await {
        match item.unwrap().into_frame() {
            Some(Frame::Hello(_)) => panic!("a second hello"),
            None => panic!("an empty frame"),
            Some(Frame::Body(body)) => {
                assert!(answer.error.is_none(), "the error chunk is last");
                let next = accept_body(link, root, body, &mut seq);
                if let Some(code) = next.error {
                    assert_ne!(code, ErrorCode::ContractViolation as i32);
                }
                answer.sidecars.extend(next.sidecars);
                answer.raw.extend(next.raw);
                answer.error = next.error;
            }
        }
    }
    answer
}

fn check_gossip(link: &Link, columns: &[GossipColumn]) -> Vec<fulu::DataColumnSidecar<Minimal>> {
    let mut out = Vec::with_capacity(columns.len());
    for (seq, column) in (1u64..).zip(columns) {
        assert_eq!(column.envelope.seq, seq);
        assert_ne!(column.envelope.payload_type, 0);
        assert_eq!(
            column.envelope.payload_type,
            PayloadType::DataColumnSidecar as i32
        );
        link.check_envelope(&column.envelope).unwrap();
        let sidecar = decode(&column.envelope.ssz);
        assert_eq!(
            column.envelope.slot,
            sidecar.signed_block_header.message.slot
        );
        assert!(sidecar.index < NUMBER_OF_COLUMNS);
        assert_eq!(
            column.subnet_id,
            compute_subnet_for_data_column_sidecar(sidecar.index)
        );
        assert_eq!(column.subnet_id, sidecar.index);
        out.push(sidecar);
    }
    out
}

fn indices(sidecars: &[fulu::DataColumnSidecar<Minimal>]) -> Vec<u64> {
    sidecars.iter().map(|sidecar| sidecar.index).collect()
}

#[tokio::test]
async fn honest_serves_requested_columns() {
    let (link, slot, root) = fixture();
    let peer = DaPeer::new(Mode::Honest)
        .hold(dummy(slot, root, &[1, 2, 3]))
        .on(link.clone());
    let answer = read(&peer, &link, root, &[1, 2]).await;
    assert_eq!(indices(&answer.sidecars), vec![1, 2]);
    assert_eq!(answer.error, None);
    let gossip = check_gossip(&link, &peer.gossip().await.unwrap());
    assert_eq!(indices(&gossip), vec![1, 2, 3]);
}

#[tokio::test]
async fn withhold_omits_named_columns() {
    let (link, slot, root) = fixture();
    let peer = DaPeer::new(Mode::Withhold {
        columns: BTreeSet::from([2]),
    })
    .hold(dummy(slot, root, &[1, 2, 3]))
    .on(link.clone());
    let answer = read(&peer, &link, root, &[1, 2, 3]).await;
    assert_eq!(indices(&answer.sidecars), vec![1, 3]);
    assert_eq!(answer.error, Some(ErrorCode::ResourceUnavailable as i32));
    let gossip = check_gossip(&link, &peer.gossip().await.unwrap());
    assert_eq!(indices(&gossip), vec![1, 3]);
}

#[tokio::test]
async fn invalid_kzg_flips_one_proof_byte() {
    let (link, slot, root) = fixture();
    let (held, setup) = kzg_custody(slot, root, &[1, 5]);
    let originals: Vec<Vec<u8>> = held
        .iter()
        .map(|custody| custody.sidecar.as_ssz_bytes())
        .collect();
    let peer = DaPeer::new(Mode::InvalidKzg {
        columns: BTreeSet::from([5]),
    })
    .hold(held)
    .on(link.clone());
    let answer = read(&peer, &link, root, &[1, 5]).await;
    assert_eq!(indices(&answer.sidecars), vec![1, 5]);
    assert_eq!(answer.error, None);
    assert_eq!(answer.raw[0], originals[0]);
    assert_eq!(diff_count(&answer.raw[1], &originals[1]), 1);
    assert!(matches!(prove(&setup, &answer.sidecars[0]), Ok(true)));
    assert!(!matches!(prove(&setup, &answer.sidecars[1]), Ok(true)));

    let gossip = check_gossip(&link, &peer.gossip().await.unwrap());
    assert_eq!(indices(&gossip), vec![1, 5]);
    assert_eq!(gossip[0].as_ssz_bytes(), originals[0]);
    assert_eq!(diff_count(&gossip[1].as_ssz_bytes(), &originals[1]), 1);
    assert!(matches!(prove(&setup, &gossip[0]), Ok(true)));
    assert!(!matches!(prove(&setup, &gossip[1]), Ok(true)));
}

#[tokio::test(start_paused = true)]
async fn slow_serves_columns_after_the_delay() {
    let delay = Duration::from_secs(5);
    let (link, slot, root) = fixture();
    let peer = DaPeer::new(Mode::Slow { delay })
        .hold(dummy(slot, root, &[1, 2]))
        .on(link.clone());
    let started = tokio::time::Instant::now();
    let (mut stream, _conn) = call(&peer, &link, root, &[1, 2]).await;
    let first = stream.next().await.expect("a hello frame").unwrap();
    assert!(matches!(first.into_frame(), Some(Frame::Hello(_))));
    assert!(
        started.elapsed() < delay,
        "hello is not delayed: {:?}",
        started.elapsed()
    );
    let body = stream.next().await.expect("a column").unwrap();
    assert!(
        started.elapsed() >= delay,
        "body arrived in {:?}",
        started.elapsed()
    );
    let Frame::Body(body) = body.into_frame().expect("a frame") else {
        panic!("the column is a body frame");
    };
    let mut answer = accept_body(&link, root, body, &mut 0);
    let rest = read_rest(&link, root, &mut stream, 1).await;
    answer.sidecars.extend(rest.sidecars);
    answer.error = rest.error;
    assert_eq!(indices(&answer.sidecars), vec![1, 2]);
    assert_eq!(answer.error, None);

    let gossip_at = tokio::time::Instant::now();
    let gossip = check_gossip(&link, &peer.gossip().await.unwrap());
    assert!(
        gossip_at.elapsed() >= delay,
        "gossip returned in {:?}",
        gossip_at.elapsed()
    );
    assert_eq!(indices(&gossip), vec![1, 2]);
}

/// `seq` is the last accepted envelope seq (0 before the first body).
fn accept_body(
    link: &Link,
    root: Root,
    body: pb::RequestDataColumnsByRootResponseBody,
    seq: &mut u64,
) -> Answer {
    let mut answer = Answer {
        sidecars: Vec::new(),
        raw: Vec::new(),
        error: None,
    };
    match take_chunk(body).result.unwrap() {
        pb::response_chunk::Result::Chunk(envelope) => {
            *seq += 1;
            assert_eq!(envelope.seq, *seq);
            assert_ne!(envelope.payload_type, 0);
            assert_eq!(envelope.payload_type, PayloadType::DataColumnSidecar as i32);
            assert_eq!(envelope.root, root.to_vec());
            link.check_envelope(&envelope).unwrap();
            let sidecar = decode(&envelope.ssz);
            assert_eq!(envelope.slot, sidecar.signed_block_header.message.slot);
            answer.raw.push(envelope.ssz);
            answer.sidecars.push(sidecar);
        }
        pb::response_chunk::Result::Error(error) => {
            assert_ne!(error.code, 0);
            answer.error = Some(error.code);
        }
    }
    answer
}

/// The frames after those already taken. `seq` is the last accepted envelope seq.
async fn read_rest(
    link: &Link,
    root: Root,
    stream: &mut tonic::Streaming<pb::RequestDataColumnsByRootResponse>,
    mut seq: u64,
) -> Answer {
    let mut answer = Answer {
        sidecars: Vec::new(),
        raw: Vec::new(),
        error: None,
    };
    while let Some(item) = stream.next().await {
        match item.unwrap().into_frame() {
            Some(Frame::Hello(_)) => panic!("a second hello"),
            None => panic!("an empty frame"),
            Some(Frame::Body(body)) => {
                assert!(answer.error.is_none(), "the error chunk is last");
                let next = accept_body(link, root, body, &mut seq);
                answer.sidecars.extend(next.sidecars);
                answer.raw.extend(next.raw);
                answer.error = next.error;
            }
        }
    }
    answer
}

#[tokio::test]
async fn flood_serves_a_bounded_burst() {
    assert_eq!(FLOOD_CAP, 32);
    let (link, slot, root) = fixture();
    let held = dummy(slot, root, &[1, 5]);
    let originals: Vec<Vec<u8>> = held
        .iter()
        .map(|custody| custody.sidecar.as_ssz_bytes())
        .collect();
    let peer = DaPeer::new(Mode::Flood {
        rate: u32::MAX,
        invalid_ratio: 0.5,
    })
    .hold(held)
    .on(link.clone());
    let answer = read(&peer, &link, root, &[1, 5]).await;
    assert_eq!(answer.error, None);
    assert_bounded(&originals, &answer.raw);

    let gossip = peer.gossip().await.unwrap();
    assert_eq!(
        gossip.len(),
        originals.len() + usize::try_from(FLOOD_CAP).unwrap()
    );
    let raw: Vec<Vec<u8>> = gossip
        .iter()
        .map(|column| column.envelope.ssz.clone())
        .collect();
    assert_bounded(&originals, &raw);
    let decoded = check_gossip(&link, &gossip);
    assert_eq!(decoded.len(), raw.len());
}

/// The requested columns, unchanged, then [`FLOOD_CAP`] extras. The first half of the
/// extras differ by one proof byte. The second half are exact copies.
fn assert_bounded(originals: &[Vec<u8>], raw: &[Vec<u8>]) {
    let primary = originals.len();
    let extra = usize::try_from(FLOOD_CAP).unwrap();
    assert_eq!(raw.len(), primary + extra);
    let invalid_extras = extra / 2;
    for (i, bytes) in raw.iter().enumerate() {
        let src = &originals[i % primary];
        if i < primary || i >= primary + invalid_extras {
            assert_eq!(bytes, src, "column {i}");
        } else {
            assert_eq!(diff_count(bytes, src), 1, "column {i}");
        }
    }
}

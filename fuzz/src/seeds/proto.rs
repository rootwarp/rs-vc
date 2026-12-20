//! The seeds of `open_envelope` and of the request targets: an empty message to each RPC, the rules of
//! the contract suite (`ipc::testkit::suite`) and of the request fence
//! (`crates/bn/ipc/tests/fence.rs`), and a valid request to each handler, each with its outcome.

use super::{cat, Seed};
use crate::servers::{block_root, chain_slot, unhex, COLUMNS, PEER, PUBKEY, SESSION};
use crate::{proto_rpcs, proto_targets, E, PROTO_GENERATION_BIT, PROTO_GIVEN_BIT, PROTO_RAW_BIT};
use chain::bootstrap_stream_request_body::Part;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::{chain, discv5, engine, p2p, store, sync, verify};
use ipc::testkit::fixture::{digest_epochs, SLOTS_PER_EPOCH};
use p2p_wire::testkit;
use prost::Message;
use sha2::{Digest, Sha256};
use ssz::Encode;
use store::block_id::Id;
use tonic::Code;

const CHAIN: &str = "proto_chain_request";
const STORE: &str = "proto_store_request";
const ENGINE: &str = "proto_engine_request";
const P2P: &str = "proto_p2p_request";
const DISCV5: &str = "proto_discv5_request";
const SYNC: &str = "proto_sync_request";
const VERIFY: &str = "proto_verify_request";
const API: &str = "proto_api_request";

/// 2100-01-01: after each run.
const DEADLINE_MS: u64 = 4_102_444_800_000;
/// The signature of the secret key 1 on 32 bytes of 7, from py_ecc.
const SIGNATURE: &str = "9612a38c6153eac236a65dad00c711f74fc26ed501024d7886ab26c38401bf3237d1e69b\
    5f797f6167906ab78cf9911416df6aff81176fd783db8dd3ea83f26cc7d4341615b7026b48bd91c3fa8d2e2ded13\
    6a0e1fa326ee9872baeda044f480";
/// A row that cl-verify recovers. It takes too long to fuzz from.
const RECOVER_ROW: &str = "recover-a-row";
/// An enum value that v1 does not have.
const UNKNOWN: i32 = 99;

/// `(name, the first three bytes, zero bytes of SSZ)` of `open_envelope`. A `SignedVoluntaryExit`
/// (type 11) has 112 bytes.
pub const ENVELOPE_CASES: [(&str, [u8; 3], usize); 19] = [
    ("exit-fulu", [11, 0, 0], 112),
    ("exit-gloas", [11, 0x1b, 0], 112),
    ("exit-last-slot-before-gloas", [11, 0x5a, 0], 112),
    ("exit-last-slot", [11, 0x1b, 0x10], 112),
    ("exit-truncated", [11, 0, 0], 111),
    ("exit-trailing-byte", [11, 0, 0], 113),
    ("gloas-digest-in-fulu", [11, 0x5b, 0], 112),
    ("before-fulu", [11, 0x40, 0], 112),
    ("slot-zero", [11, 0, 0x08], 112),
    ("digest-empty", [11, 0, 4], 112),
    ("digest-3-bytes", [11, 0, 1], 112),
    ("digest-5-bytes", [11, 0, 5], 112),
    ("digest-7-bytes", [11, 0, 7], 112),
    ("digest-unknown", [11, 0x07, 0], 112),
    ("type-zero", [0, 0, 0], 112),
    ("type-unknown", [20, 0, 0], 112),
    ("type-negative", [0xff, 0, 0], 112),
    ("type-lowest", [0x80, 0, 0], 112),
    ("type-without-a-decoder", [3, 0, 0], 112),
];

/// One request, and what the server does with it.
pub struct ProtoCase {
    pub target: &'static str,
    pub name: &'static str,
    /// The method.
    pub rpc: &'static str,
    pub flags: u8,
    /// The messages; with [`PROTO_RAW_BIT`], the HTTP body.
    pub messages: Vec<Vec<u8>>,
    /// The gRPC code; `None` for a stream that stays open.
    pub code: Option<Code>,
    pub error: Option<ErrorCode>,
    /// The number of messages in the answer.
    pub answers: usize,
}

/// An envelope of the first Fulu slot, with the digest of the digest epoch `digest`.
fn envelope(payload_type: i32, seq: u64, digest: usize) -> Envelope {
    let epochs = digest_epochs();
    Envelope {
        fork_digest: epochs[digest].digest.to_vec(),
        slot: epochs[0].epoch * SLOTS_PER_EPOCH,
        payload_type,
        seq,
        ..Default::default()
    }
}

/// An envelope of the first Gloas slot with `ssz`.
fn object(payload_type: PayloadType, seq: u64, ssz: Vec<u8>) -> Envelope {
    let gloas = digest_epochs().len() - 1;
    Envelope {
        slot: chain_slot(1),
        ssz,
        ..envelope(payload_type as i32, seq, gloas)
    }
}

/// A batch of one message, which has a time, so it is not late.
fn gossip(topic: chain::Topic, payload: Envelope) -> Vec<u8> {
    gossip_at(1, topic, payload)
}

fn gossip_at(received_unix_ms: u64, topic: chain::Topic, payload: Envelope) -> Vec<u8> {
    let message = chain::GossipMessage {
        topic: topic as i32,
        payload: Some(payload),
        received_unix_ms,
        ..Default::default()
    };
    let batch = chain::ValidateBatch {
        messages: vec![message],
        request_id: 1,
        ..Default::default()
    };
    batch.encode_to_vec()
}

fn import(block: Envelope) -> Vec<u8> {
    let batch = chain::ImportBatchRequestBody {
        batch_id: b"seed".to_vec(),
        blocks: vec![block],
        request_id: 1,
        ..Default::default()
    };
    batch.encode_to_vec()
}

fn new_payload(version: i32, session: u64) -> Vec<u8> {
    let params = engine::VersionedData {
        version,
        encoding: engine::PayloadEncoding::Json as i32,
        data: b"[]".to_vec(),
    };
    let request = engine::NewPayloadRequest {
        seq: 1,
        params: Some(params),
        session,
        ..Default::default()
    };
    request.encode_to_vec()
}

fn disconnect(reason: i32) -> Vec<u8> {
    let peer = Some(PeerId { id: PEER.into() });
    p2p::DisconnectPeerRequest { peer, reason }.encode_to_vec()
}

/// One set of the validator `index`, with a true signature of the validator 0.
fn bls(origin: i32, index: u64) -> Vec<u8> {
    let signer = verify::Signer {
        validator_index: index,
        namespace: verify::KeyNamespace::Validator as i32,
        ..Default::default()
    };
    let set = verify::BlsSet {
        signers: vec![signer],
        signing_root: vec![7; 32],
        signature: unhex(SIGNATURE),
    };
    let body = verify::VerifyBlsRequestBody {
        request_id: 1,
        sets: vec![set],
        deadline_unix_ms: DEADLINE_MS,
        origin,
        generation: 0,
    };
    body.encode_to_vec()
}

/// One row with the first `cells` cells of the zero blob.
fn recover(cells: u64) -> Vec<u8> {
    let row = verify::RecoverCellsRow {
        cell_indices: (0..cells).collect(),
        cells: (0..cells).map(|_| vec![0; 2048]).collect(),
    };
    let body = verify::RecoverCellsRequestBody {
        request_id: 1,
        rows: vec![row],
        deadline_unix_ms: DEADLINE_MS,
        generation: 0,
    };
    body.encode_to_vec()
}

/// `body` as a frame.
fn body_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    prost::encoding::bytes::encode(2, &body.to_vec(), &mut frame);
    frame
}

/// Each case but the empty messages. One line for each, so it stays a table.
#[rustfmt::skip]
pub fn proto_cases() -> Vec<ProtoCase> {
    let exit = PayloadType::SignedVoluntaryExit as i32;
    let block = PayloadType::SignedBeaconBlock as i32;
    let validate = gossip(chain::Topic::BeaconBlock, envelope(block, 1, 0));
    let no_topic = gossip(chain::Topic::Unspecified, envelope(exit, 1, 0));
    let unknown_type = gossip(chain::Topic::BeaconBlock, envelope(UNKNOWN, 1, 0));
    let other_digest = gossip(chain::Topic::BeaconBlock, envelope(block, 1, 3));
    let events =
        |kinds| chain::SubscribeRequest { kinds, ..Default::default() }.encode_to_vec();
    let named = |name: &str| Id::Named(name.into());
    let block_id = |id| Some(store::BlockId { id: Some(id) });
    let head = store::GetBlockRequest { id: block_id(named("head")) };

    let mut cases = Vec::new();
    let mut add = |target, name, rpc, flags, message: Vec<u8>, code, error, answers| {
        cases.push(ProtoCase {
            target,
            name,
            rpc,
            flags,
            messages: vec![message],
            code,
            error,
            answers,
        });
    };
    let ok = Some(Code::Ok);
    let invalid = Some(Code::InvalidArgument);
    let violation = Some(ErrorCode::ContractViolation);
    // The zero of an enum fails the call. Another unknown value is ignored.
    add(CHAIN, "validate-topic-zero", "Validate", 0, no_topic, invalid, violation, 1);
    add(CHAIN, "validate-type-unknown", "Validate", 0, unknown_type, ok, None, 2);
    add(CHAIN, "subscribe-kind-zero", "Subscribe", 0, events(vec![0]), invalid, violation, 0);
    add(CHAIN, "subscribe-kind-unknown", "Subscribe", 0, events(vec![UNKNOWN, 1]), None, None, 1);
    let import_unknown = import(envelope(UNKNOWN, 1, 0));
    add(CHAIN, "import-type-unknown", "ImportBatch", 0, import_unknown, ok, None, 2);
    // The digest, the `seq` and the fence.
    add(CHAIN, "validate-digest-mismatch", "Validate", 0, other_digest, ok, None, 2);
    let gap = import(envelope(block, 2, 0));
    add(CHAIN, "import-seq-gap", "ImportBatch", 0, gap, invalid, violation, 1);
    let own = PROTO_GENERATION_BIT;
    add(CHAIN, "validate-no-generation", "Validate", own, validate.clone(), invalid, violation, 1);
    // No hello.
    let given = PROTO_GIVEN_BIT;
    let body = body_frame(&validate);
    add(CHAIN, "validate-no-hello", "Validate", given, body, invalid, violation, 0);
    add(STORE, "blocks-by-range-no-hello", "GetBlocksByRange", given, vec![], invalid, violation, 0);
    // A request that the handler takes.
    add(STORE, "block-head", "GetBlock", 0, head.encode_to_vec(), ok, None, 1);
    // A message that claims 4 GiB less one byte, or one byte over the cap: refused from its length
    // prefix.
    let (raw, claim) = (PROTO_RAW_BIT, vec![0, 0xff, 0xff, 0xff, 0xff]);
    let (over, over_cap) = (Some(Code::OutOfRange), vec![0, 0, 0x40, 0, 1]);
    for (target, rpc) in [(CHAIN, "GetChainStatus"), (STORE, "GetBlock")] {
        add(target, "claims-4-gib", rpc, raw, claim.clone(), over, violation, 0);
    }
    for (target, rpc) in [(CHAIN, "GetStatus"), (STORE, "GetBlock")] {
        add(target, "claims-4-mib-and-a-byte", rpc, raw, over_cap.clone(), over, violation, 0);
    }

    // Whole objects: each is decoded and goes to the queue of the core.
    let block = testkit::gloas_block::<E>(chain_slot(1)).as_ssz_bytes();
    let block = object(PayloadType::SignedBeaconBlock, 1, block);
    let payload = testkit::gloas_envelope::<E>(chain_slot(1), vec![vec![1, 2], Vec::new()]);
    let payload_type = PayloadType::SignedExecutionPayloadEnvelope;
    let payload = object(payload_type, 1, payload.as_ssz_bytes());
    let exit = object(PayloadType::SignedVoluntaryExit, 1, vec![0; 112]);
    let late = gossip_at(0, chain::Topic::BeaconBlock, block.clone());
    let payloads = chain::ImportBatchRequestBody {
        payload_envelopes: vec![payload.clone()],
        request_id: 1,
        ..Default::default()
    };
    add(CHAIN, "validate-late", "Validate", 0, late, ok, None, 2);
    for (name, topic, object) in [
        ("validate-block", chain::Topic::BeaconBlock, block.clone()),
        ("validate-envelope", chain::Topic::ExecutionPayload, payload),
        ("validate-exit", chain::Topic::VoluntaryExit, exit),
    ] {
        add(CHAIN, name, "Validate", 0, gossip(topic, object), ok, None, 2);
    }
    add(CHAIN, "import-block", "ImportBatch", 0, import(block.clone()), ok, None, 2);
    add(CHAIN, "import-envelope", "ImportBatch", 0, payloads.encode_to_vec(), ok, None, 2);

    // Reads of the stored chain of cl-chain: one block of Fulu, then three of Gloas.
    let summary = chain::GetStateSummaryRequest {
        state: Some(chain::HotStateId {
            id: Some(chain::hot_state_id::Id::Named("head".into())),
        }),
    };
    let range = chain::BlocksByRangeRequest { start_slot: chain_slot(0), count: 8, hello: None };
    let roots = vec![block_root(2).to_vec(), block_root(3).to_vec()];
    let by_root = chain::BlocksByRootRequest { roots: roots.clone(), hello: None };
    let payload_range =
        chain::PayloadEnvelopesByRangeRequest { start_slot: chain_slot(1), count: 3, hello: None };
    let payload_by_root = chain::PayloadEnvelopesByRootRequest { roots, hello: None };
    let columns = chain::DataColumnsByRangeRequest {
        start_slot: chain_slot(1),
        count: 1,
        columns: COLUMNS.to_vec(),
        hello: None,
    };
    let id = chain::DataColumnsByRootIdentifier {
        block_root: block_root(1).to_vec(),
        columns: COLUMNS.to_vec(),
    };
    let columns_by_root = chain::DataColumnsByRootRequest { ids: vec![id], hello: None };
    for (name, rpc, request, answers) in [
        ("state-summary", "GetStateSummary", summary.encode_to_vec(), 1),
        ("blocks-by-range", "BlocksByRange", range.encode_to_vec(), 5),
        ("blocks-by-root", "BlocksByRoot", by_root.encode_to_vec(), 3),
        ("envelopes-by-range", "PayloadEnvelopesByRange", payload_range.encode_to_vec(), 4),
        ("envelopes-by-root", "PayloadEnvelopesByRoot", payload_by_root.encode_to_vec(), 3),
        ("columns-by-range", "DataColumnsByRange", columns.encode_to_vec(), 5),
        ("columns-by-root", "DataColumnsByRoot", columns_by_root.encode_to_vec(), 5),
    ] {
        add(CHAIN, name, rpc, 0, request, ok, None, answers);
    }

    // Reads of cl-store: the blocks at 0, 8, 16 and 24 are finalized, and the one at 25 is on the last.
    // Those from 16 on are Gloas blocks.
    let state = |path: &str, id, params: &str| {
        let (id, path, params_json) = (block_id(id), path.into(), params.into());
        store::GetStateRequest { id, path, params_json, ..Default::default() }.encode_to_vec()
    };
    let filter = r#"{"ids":["0"],"statuses":["active"]}"#;
    let validators = store::GetValidatorsRequest { id: block_id(named("head")), ..Default::default() };
    let state_ssz = store::GetStateSszRequest { id: block_id(named("finalized")), ..Default::default() };
    let range = store::GetBlocksByRangeRequest { count: 25, ..Default::default() };
    let roots = vec![block_root(0).to_vec(), block_root(2).to_vec()];
    let by_root = store::GetBlocksByRootRequest { roots: roots.clone(), hello: None };
    let by_head =
        store::GetBlocksByHeadRequest { root: block_root(2).to_vec(), count: 3, hello: None };
    let payload_range = store::GetEnvelopesByRangeRequest { count: 25, ..Default::default() };
    let payload_by_root = store::GetEnvelopesByRootRequest { roots, hello: None };
    let columns = store::GetDataColumnsByRangeRequest {
        start_slot: 8,
        count: 1,
        columns: COLUMNS.to_vec(),
        hello: None,
    };
    for (name, rpc, request, answers) in [
        ("state-root", "GetState", state("root", Id::Slot(8), ""), 1),
        ("state-fork", "GetState", state("fork", named("genesis"), ""), 1),
        ("state-finality", "GetState", state("finality_checkpoints", named("finalized"), ""), 1),
        ("state-justified", "GetState", state("root", named("justified"), ""), 1),
        ("state-validators", "GetState", state("validators", named("head"), filter), 1),
        ("validators", "GetValidators", validators.encode_to_vec(), 2),
        ("state-ssz", "GetStateSsz", state_ssz.encode_to_vec(), 2),
        ("blocks-by-range", "GetBlocksByRange", range.encode_to_vec(), 5),
        ("blocks-by-root", "GetBlocksByRoot", by_root.encode_to_vec(), 3),
        ("blocks-by-head", "GetBlocksByHead", by_head.encode_to_vec(), 4),
        ("envelopes-by-range", "GetEnvelopesByRange", payload_range.encode_to_vec(), 3),
        ("envelopes-by-root", "GetEnvelopesByRoot", payload_by_root.encode_to_vec(), 3),
        ("columns-by-range", "GetDataColumnsByRange", columns.encode_to_vec(), 5),
    ] {
        add(STORE, name, rpc, 0, request, ok, None, answers);
    }

    // An anchor that is whole goes to the install.
    let start = |state_bytes| {
        let start = chain::BootstrapStart {
            request_id: 1,
            state_bytes,
            block: Some(block.clone()),
            ..Default::default()
        };
        chain::BootstrapStreamRequestBody { part: Some(Part::Start(start)) }.encode_to_vec()
    };
    let state = Some(object(PayloadType::BeaconState, 2, b"state".to_vec()));
    let chunk = Part::StateChunk(chain::BootstrapStateChunk { state, offset: 0 });
    let chunk = chain::BootstrapStreamRequestBody { part: Some(chunk) };
    let too_long = start((1 << 30) + 1);
    add(CHAIN, "bootstrap-too-long", "BootstrapStream", 0, too_long, invalid, violation, 1);
    add(CHAIN, "bootstrap", "BootstrapStream", 0, start(5), ok, None, 2);

    // The services without a store. A unary engine call has no IGNORE: cl-engine refuses each version
    // that it does not know.
    let gloas = engine::EngineMethodVersion::GloasAmsterdam as i32;
    let payload = new_payload(gloas, SESSION);
    let forkchoice = engine::ForkchoiceUpdatedRequest {
        seq: 1,
        head_block_hash: vec![1; 32],
        safe_block_hash: vec![1; 32],
        finalized_block_hash: vec![1; 32],
        custody_columns: vec![0; 16],
        session: SESSION,
        ..Default::default()
    };
    let gated = engine::forkchoice_updated_gated_request_body::Step::Request(forkchoice.clone());
    let gated = engine::ForkchoiceUpdatedGatedRequestBody { step: Some(gated) };
    let get_payload = engine::GetPayloadRequest {
        seq: 1,
        version: gloas,
        payload_id: vec![1; 8],
        session: SESSION,
        ..Default::default()
    };
    let blobs = engine::GetBlobsRequest {
        seq: 1,
        version: gloas,
        versioned_hashes: vec![vec![1; 32]],
        indices_bitarray: vec![1; 16],
        session: SESSION,
        ..Default::default()
    };
    for (name, rpc, request, code, error, answers) in [
        ("new-payload-version-zero", "NewPayload", new_payload(0, 1), invalid, violation, 0),
        ("new-payload-version-unknown", "NewPayload", new_payload(UNKNOWN, 1), invalid, violation, 0),
        ("new-payload-no-session", "NewPayload", new_payload(gloas, 0), invalid, violation, 0),
        ("new-payload", "NewPayload", payload, ok, None, 1),
        ("forkchoice", "ForkchoiceUpdated", forkchoice.encode_to_vec(), ok, None, 1),
        ("forkchoice-gated", "ForkchoiceUpdatedGated", gated.encode_to_vec(), ok, None, 2),
        ("get-payload", "GetPayload", get_payload.encode_to_vec(), ok, None, 1),
        ("get-blobs", "GetBlobs", blobs.encode_to_vec(), ok, None, 1),
    ] {
        add(ENGINE, name, rpc, 0, request, code, error, answers);
    }

    let peer = || Some(PeerId { id: PEER.into() });
    let any = || Some(p2p::PeerTarget::default());
    let named = Some(p2p::PeerTarget { peer: peer(), ..Default::default() });
    let range = p2p::RequestBlocksByRangeRequest { target: named, count: 1, ..Default::default() };
    let roots = vec![vec![1; 32]];
    let by_root =
        p2p::RequestBlocksByRootRequest { target: any(), roots: roots.clone(), hello: None };
    let payloads = p2p::RequestPayloadEnvelopesByRootRequest { target: any(), roots, hello: None };
    let ids = vec![p2p::ColumnsIdentifier { block_root: vec![1; 32], columns: vec![1, 2] }];
    let columns =
        p2p::RequestDataColumnsByRootRequest { target: any(), ids: ids.clone(), hello: None };
    let report = p2p::ReportPeerRequest { peer: peer(), delta: -1, reason: "seed".into() };
    let confirm = p2p::ConfirmDataColumnsRequest { peer: peer(), ids };
    let (gone, not_found) = (Some(Code::Unavailable), Some(ErrorCode::NotFound));
    let bad_kzg = disconnect(p2p::DisconnectReason::InvalidKzg as i32);
    for (name, rpc, request, code, error, answers) in [
        ("disconnect-reason-zero", "DisconnectPeer", disconnect(0), invalid, violation, 0),
        ("disconnect-reason-unknown", "DisconnectPeer", disconnect(UNKNOWN), ok, None, 1),
        ("disconnect", "DisconnectPeer", bad_kzg, gone, not_found, 0),
        ("report", "ReportPeer", report.encode_to_vec(), gone, not_found, 0),
        ("confirm", "ConfirmDataColumns", confirm.encode_to_vec(), ok, None, 1),
        ("blocks-by-range", "RequestBlocksByRange", range.encode_to_vec(), ok, None, 2),
        ("blocks-by-root", "RequestBlocksByRoot", by_root.encode_to_vec(), ok, None, 2),
        ("envelopes-by-root", "RequestPayloadEnvelopesByRoot", payloads.encode_to_vec(), ok, None, 2),
        ("columns-by-root", "RequestDataColumnsByRoot", columns.encode_to_vec(), ok, None, 2),
    ] {
        add(P2P, name, rpc, 0, request, code, error, answers);
    }

    let update = |cgc| {
        let attnets = vec![1, 0, 0, 0, 0, 0, 0, 0x80];
        discv5::UpdateEnrRequest { attnets, cgc, ..Default::default() }.encode_to_vec()
    };
    let banned = discv5::BannedNode { node_id: vec![7; 32], remaining_ms: 1000 };
    let banned = discv5::SetBannedNodesRequest { nodes: vec![banned] };
    let find = discv5::FindPeersRequest { attnets: vec![1], target: 1, ..Default::default() };
    add(DISCV5, "update-enr", "UpdateEnr", 0, update(0), ok, None, 1);
    add(DISCV5, "update-enr-cgc", "UpdateEnr", 0, update(8), ok, None, 1);
    add(DISCV5, "update-enr-cgc-129", "UpdateEnr", 0, update(129), invalid, violation, 0);
    add(DISCV5, "ban-a-node", "SetBannedNodes", 0, banned.encode_to_vec(), ok, None, 1);
    add(DISCV5, "find-peers", "FindPeers", 0, find.encode_to_vec(), ok, None, 2);

    let to_slot = sync::StartBackfillRequest { to_slot: 1 }.encode_to_vec();
    let unavailable = Some(ErrorCode::ResourceUnavailable);
    let down = Some(Code::Unavailable);
    add(SYNC, "backfill-to-a-slot", "StartBackfill", 0, to_slot, down, unavailable, 0);

    // cl-verify. The zero blob has the point at infinity as its commitment and as each proof.
    let gossip = verify::VerifyOrigin::Gossip as i32;
    let no_fence = bls(UNKNOWN, 0);
    let infinity = || [&[0xc0][..], &[0; 47]].concat();
    let cell = verify::KzgCellProof {
        commitment: infinity(),
        cell_index: 0,
        cell: vec![0; 2048],
        proof: infinity(),
    };
    let kzg = |cells| {
        let body = verify::VerifyKzgRequestBody {
            request_id: 1,
            cells: vec![cell.clone(); cells],
            deadline_unix_ms: DEADLINE_MS,
            ..Default::default()
        };
        body.encode_to_vec()
    };
    let pubkey = unhex(PUBKEY);
    let registry = verify::FinalizedRegistry {
        len: 1,
        sha256: Sha256::digest(&pubkey).to_vec(),
    };
    let restore = verify::PubkeyFeedRequestBody {
        start_index: 0,
        count: 1,
        pubkeys: vec![pubkey],
        finalized_registry: Some(registry),
        ..Default::default()
    };
    let entry = verify::BuilderKeyEntry { pubkey: unhex(PUBKEY), ..Default::default() };
    let builders = verify::BuilderKeyFeedRequestBody {
        namespace: verify::KeyNamespace::Builder as i32,
        count: 1,
        entries: vec![entry],
        ..Default::default()
    };
    for (name, rpc, request, code, error, answers) in [
        ("bls-origin-zero", "VerifyBls", bls(0, 0), invalid, violation, 1),
        ("bls-origin-unknown", "VerifyBls", bls(UNKNOWN, 0), ok, None, 2),
        ("bls", "VerifyBls", bls(gossip, 0), ok, None, 2),
        ("bls-unknown-index", "VerifyBls", bls(gossip, 5), ok, None, 2),
        ("kzg-no-cells", "VerifyKzg", kzg(0), invalid, violation, 1),
        ("kzg", "VerifyKzg", kzg(1), ok, None, 2),
        ("recover-2-cells", "RecoverCells", recover(2), invalid, violation, 1),
        (RECOVER_ROW, "RecoverCells", recover(64), ok, None, 2),
        ("restore-the-keys", "PubkeyFeed", restore.encode_to_vec(), ok, None, 3),
        ("feed-a-key", "PubkeyFeed", restore.encode_to_vec(), ok, None, 3),
        ("feed-a-builder", "BuilderKeyFeed", builders.encode_to_vec(), ok, None, 3),
    ] {
        add(VERIFY, name, rpc, 0, request, code, error, answers);
    }
    add(VERIFY, "bls-no-generation", "VerifyBls", own, no_fence.clone(), invalid, violation, 1);
    let body = body_frame(&no_fence);
    add(VERIFY, "bls-no-hello", "VerifyBls", given, body, invalid, violation, 0);

    // As above: no hello, and a message that claims too much.
    for (target, name, rpc) in [
        (P2P, "blocks-by-range-no-hello", "RequestBlocksByRange"),
        (DISCV5, "find-peers-no-hello", "FindPeers"),
    ] {
        add(target, name, rpc, given, vec![], invalid, violation, 0);
    }
    for (target, rpc, code) in [
        (ENGINE, "NewPayload", over),
        (P2P, "ListPeers", over),
        (DISCV5, "GetLocalEnr", over),
        (SYNC, "StartBackfill", over),
        (API, "GetHealth", over),
        (VERIFY, "VerifyBls", invalid),
    ] {
        add(target, "claims-4-gib", rpc, raw, claim.clone(), code, violation, 0);
    }

    let bootstrap = cases.iter_mut().find(|case| case.name == "bootstrap");
    bootstrap.expect("the anchor").messages.push(chunk.encode_to_vec());
    cases
}

/// The input: the RPC, the flags, and the messages after their lengths.
fn input(case: &ProtoCase) -> Vec<u8> {
    let method = format!("/{}", case.rpc);
    let rpcs = proto_rpcs(case.target);
    let rpc = rpcs.iter().position(|path| path.ends_with(&method));
    let rpc = u8::try_from(rpc.expect("an RPC of the target")).expect("under 256 RPCs");
    let mut input = vec![rpc, case.flags];
    for message in &case.messages {
        if case.flags & PROTO_RAW_BIT == 0 {
            let len = u16::try_from(message.len()).unwrap_or(u16::MAX);
            input.extend(len.to_le_bytes());
        }
        input.extend(message);
    }
    input
}

pub(super) fn all(seeds: &mut Vec<Seed>) {
    let mut add = |target, name: String, bytes| {
        seeds.push(Seed {
            target,
            slow: name == RECOVER_ROW,
            name,
            bytes,
        });
    };
    for (name, head, len) in ENVELOPE_CASES {
        let bytes = cat(&[&head, &vec![0; len]]);
        add("open_envelope", name.into(), bytes);
    }
    for payload_type in 1..20u8 {
        for (fork, at) in [("fulu", 0), ("gloas", 0x1b)] {
            let name = format!("type-{payload_type}-{fork}-4-bytes");
            add("open_envelope", name, vec![payload_type, at, 0, 0, 0, 0, 0]);
        }
    }
    for target in proto_targets() {
        for (rpc, path) in (0u8..).zip(proto_rpcs(target)) {
            let method = path.rsplit('/').next().expect("a method");
            add(target, format!("empty-{method}"), vec![rpc, 0, 0, 0]);
        }
    }
    for case in proto_cases() {
        add(case.target, case.name.into(), input(&case));
    }
}

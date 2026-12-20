//! The seeds of `open_envelope` and of the request targets: an empty message to each RPC, the rules of
//! the contract suite (`ipc::testkit::suite`) and of the request fence
//! (`crates/bn/ipc/tests/fence.rs`), and a valid request to each handler, each with its outcome.

use super::{cat, Seed};
use crate::servers::{block_root, chain_slot, COLUMNS};
use crate::{proto_rpcs, proto_targets, E, PROTO_GENERATION_BIT, PROTO_GIVEN_BIT, PROTO_RAW_BIT};
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::{chain, store};
use ipc::testkit::fixture::{digest_epochs, SLOTS_PER_EPOCH};
use p2p_wire::testkit;
use prost::Message;
use ssz::Encode;
use store::block_id::Id;
use tonic::Code;

const CHAIN: &str = "proto_chain_request";
const STORE: &str = "proto_store_request";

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
        ("blocks-by-range", "GetBlocksByRange", range.encode_to_vec(), 5),
        ("blocks-by-root", "GetBlocksByRoot", by_root.encode_to_vec(), 3),
        ("blocks-by-head", "GetBlocksByHead", by_head.encode_to_vec(), 4),
        ("envelopes-by-range", "GetEnvelopesByRange", payload_range.encode_to_vec(), 3),
        ("envelopes-by-root", "GetEnvelopesByRoot", payload_by_root.encode_to_vec(), 3),
        ("columns-by-range", "GetDataColumnsByRange", columns.encode_to_vec(), 5),
    ] {
        add(STORE, name, rpc, 0, request, ok, None, answers);
    }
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
            slow: false,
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

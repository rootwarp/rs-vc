//! The gossip prefilter on the pinned Sepolia schedule (Fulu, two BPO digests and Gloas).

use consensus_types::caps::{NetworkCaps, ObjectKind, MAX_PAYLOAD_SIZE};
use consensus_types::codec::{decode_for, DecodeError};
use consensus_types::common::{AttestationData, Checkpoint, SignedVoluntaryExit, VoluntaryExit};
use consensus_types::gloas::{AttesterSlashing, IndexedAttestation};
use consensus_types::{EthSpec, ForkName, Mainnet};
use network_config::digest::{compute_fork_digest, digest_schedule, DigestInputs};
use network_config::{ChainConfig, Genesis, Network};
use p2p_wire::gossip::{
    Decoded, GossipKind, GossipTopic, PreIgnore, PreReject, PreVerdict, Prefilter, TopicCaps,
    TransformError,
};
use p2p_wire::rpc::codec::{encode_varint, max_compressed_len};
use p2p_wire::testkit;
use proptest::prelude::*;
use ssz::Encode;
use std::sync::OnceLock;

type E = Mainnet;

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md` L303).
const DISPARITY_MS: u64 = 500;
/// The topics whose messages have a slot.
const SLOTTED: [GossipKind; 6] = [
    GossipKind::BeaconBlock,
    GossipKind::BeaconAggregateAndProof,
    GossipKind::BeaconAttestation { subnet_id: 3 },
    GossipKind::DataColumnSidecar { subnet_id: 5 },
    GossipKind::ExecutionPayload,
    GossipKind::PayloadAttestationMessage,
];

/// The end of the slot in the SSZ of a `kind` in the shape of `fork`: all before it has a fixed
/// size.
fn slot_end(kind: GossipKind, fork: ForkName) -> usize {
    match (kind, fork) {
        (GossipKind::BeaconBlock, _) => 108,
        (GossipKind::BeaconAggregateAndProof, _) => 220,
        (GossipKind::BeaconAttestation { .. }, _) => 24,
        (GossipKind::DataColumnSidecar { .. }, ForkName::Fulu) => 28,
        (GossipKind::DataColumnSidecar { .. }, ForkName::Gloas) => 24,
        (GossipKind::ExecutionPayload, _) => 720,
        (GossipKind::PayloadAttestationMessage, _) => 48,
        _ => panic!("{kind:?} has no slot"),
    }
}

/// Whether the fork of the `n`th digest has messages of `kind`.
fn exists(n: usize, kind: GossipKind) -> bool {
    kind.object_kind().exists_in(net().schedule[n].fork)
}

struct Net {
    config: ChainConfig,
    genesis: Genesis,
    schedule: Vec<DigestInputs>,
    prefilter: Prefilter<E>,
}

fn net() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let genesis = Network::Sepolia.genesis().unwrap();
        let schedule = digest_schedule(&config, &genesis.genesis_validators_root);
        assert_eq!(schedule.len(), 4, "Fulu, two BPO digests, Gloas");
        let prefilter = Prefilter::new(&config, &genesis);
        Net { config, genesis, schedule, prefilter }
    })
}

/// The first slot of the `n`th digest of the schedule.
fn first_slot(n: usize) -> u64 {
    net().schedule[n].epoch * E::slots_per_epoch()
}

/// The Unix milliseconds at the start of `slot`.
fn time_at(slot: u64) -> u64 {
    net().genesis.genesis_time * 1000 + slot * net().config.slot_duration_ms()
}

/// `kind` under the `n`th digest of the schedule.
fn topic(n: usize, kind: GossipKind) -> String {
    GossipTopic::new(net().schedule[n].fork_digest, kind).to_string()
}

/// The SSZ of a `kind` at `slot`, in the shape of the `n`th digest. A kind that is new in Gloas
/// has its Gloas shape under each digest.
fn object(kind: GossipKind, n: usize, slot: u64) -> Vec<u8> {
    let fulu = net().schedule[n].fork == ForkName::Fulu;
    match kind {
        GossipKind::BeaconBlock if fulu => testkit::fulu_block::<E>(slot).as_ssz_bytes(),
        GossipKind::BeaconBlock => testkit::gloas_block::<E>(slot).as_ssz_bytes(),
        GossipKind::BeaconAggregateAndProof if fulu => {
            testkit::fulu_aggregate::<E>(slot).as_ssz_bytes()
        }
        GossipKind::BeaconAggregateAndProof => testkit::gloas_aggregate::<E>(slot).as_ssz_bytes(),
        GossipKind::BeaconAttestation { .. } => testkit::single_attestation(slot).as_ssz_bytes(),
        GossipKind::DataColumnSidecar { subnet_id } if fulu => {
            testkit::fulu_sidecar::<E>(slot, subnet_id).as_ssz_bytes()
        }
        GossipKind::DataColumnSidecar { subnet_id } => {
            testkit::gloas_sidecar::<E>(slot, subnet_id).as_ssz_bytes()
        }
        GossipKind::ExecutionPayload => {
            testkit::gloas_envelope::<E>(slot, vec![vec![1, 2], Vec::new()]).as_ssz_bytes()
        }
        GossipKind::PayloadAttestationMessage => {
            testkit::payload_attestation_message(slot).as_ssz_bytes()
        }
        _ => panic!("{kind:?} has no slot"),
    }
}

/// The kind of topic that `decoded` is for, the fork of its shape if it has one for each fork,
/// and its SSZ.
fn content(decoded: &Decoded<E>) -> (ObjectKind, Option<ForkName>, Vec<u8>) {
    match decoded {
        Decoded::BeaconBlock(o) => {
            (ObjectKind::SignedBeaconBlock, Some(o.fork_name()), o.as_ssz_bytes())
        }
        Decoded::BeaconAggregateAndProof(o) => {
            (ObjectKind::SignedAggregateAndProof, Some(o.fork_name()), o.as_ssz_bytes())
        }
        Decoded::BeaconAttestation(o) => (ObjectKind::SingleAttestation, None, o.as_ssz_bytes()),
        Decoded::DataColumnSidecar(o) => {
            (ObjectKind::DataColumnSidecar, Some(o.fork_name()), o.as_ssz_bytes())
        }
        Decoded::ExecutionPayload(o) => {
            (ObjectKind::SignedExecutionPayloadEnvelope, None, o.as_ssz_bytes())
        }
        Decoded::PayloadAttestationMessage(o) => {
            (ObjectKind::PayloadAttestationMessage, None, o.as_ssz_bytes())
        }
        Decoded::VoluntaryExit(o) => (ObjectKind::SignedVoluntaryExit, None, o.as_ssz_bytes()),
        Decoded::ProposerSlashing(o) => (ObjectKind::ProposerSlashing, None, o.as_ssz_bytes()),
        Decoded::AttesterSlashing(o) => {
            (ObjectKind::AttesterSlashing, Some(o.fork_name()), o.as_ssz_bytes())
        }
    }
}

fn compress(ssz: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new().compress_vec(ssz).unwrap()
}

fn check(topic: &str, data: &[u8], now_ms: u64) -> Result<Decoded<E>, PreVerdict> {
    net().prefilter.prefilter(topic, data, now_ms)
}

fn ignore(why: PreIgnore) -> Result<Decoded<E>, PreVerdict> {
    Err(PreVerdict::Ignore(why))
}

fn reject(why: PreReject) -> Result<Decoded<E>, PreVerdict> {
    Err(PreVerdict::Reject(why))
}

/// The cap of `kind` under the `n`th digest.
fn cap(n: usize, kind: GossipKind) -> Option<usize> {
    let caps = TopicCaps::from_config::<E>(&net().config, &net().genesis.genesis_validators_root);
    caps.cap_at(net().schedule[n].fork_digest, kind)
}

/// The transform of cl-p2p gives the prefilter the SSZ. That check is the check of the
/// compressed message after the snappy decode.
#[test]
fn prefilter_ssz_matches_prefilter_on_the_decompressed_bytes() {
    let kind = GossipKind::BeaconBlock;
    let n = 3;
    let slot = first_slot(n);
    let ssz = object(kind, n, slot);
    let topic = topic(n, kind);
    let now = time_at(slot);
    let compressed = check(&topic, &compress(&ssz), now);
    let decompressed = net().prefilter.prefilter_ssz(&topic, &ssz, now);
    assert_eq!(
        decompressed, compressed,
        "The SSZ check must give the same result as the compressed check."
    );
    assert!(decompressed.is_ok(), "A valid block must pass the SSZ check: {decompressed:?}");

    let bad = vec![0xff; 8];
    let bad_ssz = net().prefilter.prefilter_ssz(&topic, &bad, now);
    assert!(
        matches!(bad_ssz, Err(PreVerdict::Reject(_))),
        "Bytes that do not decode must be REJECT: {bad_ssz:?}"
    );
}

/// A valid message of each topic passes under each digest of its forks, at the first and the last
/// slot of that digest, in the shape of that fork.
#[test]
fn valid_messages_pass_under_the_digest_of_their_slot() {
    for kind in SLOTTED {
        for n in (0..4).filter(|n| exists(*n, kind)) {
            let last = if n == 3 { first_slot(3) + 1 } else { first_slot(n + 1) - 1 };
            for slot in [first_slot(n), last] {
                let ssz = object(kind, n, slot);
                let got = check(&topic(n, kind), &compress(&ssz), time_at(slot));
                assert!(got.is_ok(), "{kind:?} {n} at {slot}: {got:?}");
                let (object_kind, fork, bytes) = content(&got.unwrap());
                assert_eq!(object_kind, kind.object_kind(), "{kind:?} {n} at {slot}");
                assert!(fork.is_none_or(|f| f == net().schedule[n].fork), "{kind:?} {n}: {fork:?}");
                assert_eq!(bytes, ssz, "{kind:?} {n} at {slot}");
            }
        }
    }
}

/// A declared length over the cap of the topic, and compressed data over the snappy bound, are
/// REJECT with the size as the reason. Neither body is a snappy block, so a decoder that ran first
/// would give another reason.
#[test]
fn oversize_rejected_before_decode() {
    for kind in SLOTTED {
        let cap = cap(3, kind).unwrap();
        for declared in [cap + 1, u32::MAX as usize] {
            let mut data = Vec::new();
            encode_varint(declared as u64, &mut data);
            data.extend_from_slice(&[0xff; 16]);
            assert_eq!(
                check(&topic(3, kind), &data, u64::MAX),
                reject(PreReject::Data(TransformError::DeclaredTooLarge { declared, cap }))
            );
        }
        let max = max_compressed_len(MAX_PAYLOAD_SIZE);
        assert_eq!(
            check(&topic(3, kind), &vec![0xff; max + 1], u64::MAX),
            reject(PreReject::Data(TransformError::FrameTooLarge { len: max + 1, max }))
        );
    }
}

/// The column sidecar of the largest blob limit of the Sepolia schedule (21) passes under the
/// Gloas digest. Its size is the cap.
#[test]
fn the_largest_column_passes() {
    let (kind, slot) = (GossipKind::DataColumnSidecar { subnet_id: 5 }, first_slot(3));
    let mut sidecar = testkit::gloas_sidecar::<E>(slot, 5);
    sidecar.column = vec![sidecar.column[0].clone(); 21].try_into().unwrap();
    sidecar.kzg_proofs = vec![sidecar.kzg_proofs[0]; 21].try_into().unwrap();
    let ssz = sidecar.as_ssz_bytes();
    assert_eq!(Some(ssz.len()), cap(3, kind));
    assert!(check(&topic(3, kind), &compress(&ssz), time_at(slot)).is_ok());
}

#[test]
fn bad_snappy_rejected() {
    for kind in SLOTTED {
        let good = compress(&object(kind, 3, first_slot(3)));
        let bad = [
            Vec::new(),
            vec![0x05, 0xff],
            good[..good.len() - 1].to_vec(),
            [&good[..], &[0]].concat(),
        ];
        for data in bad {
            let got = check(&topic(3, kind), &data, u64::MAX);
            let snappy =
                matches!(got, Err(PreVerdict::Reject(PreReject::Data(TransformError::Snappy(_)))));
            assert!(snappy, "{kind:?}, {} bytes: {got:?}", data.len());
        }
    }
}

/// A message passes from `MAXIMUM_GOSSIP_CLOCK_DISPARITY` before its slot. One millisecond
/// earlier it is IGNORE, also when its SSZ is broken: the slot is read before the decode.
#[test]
fn future_slot_ignored() {
    let slot = first_slot(3) + 5;
    let edge = time_at(slot) - DISPARITY_MS;
    for kind in SLOTTED {
        let (text, ssz) = (topic(3, kind), object(kind, 3, slot));
        assert!(check(&text, &compress(&ssz), edge).is_ok(), "{kind:?}");
        for ssz in [&ssz[..], &ssz[..slot_end(kind, ForkName::Gloas)]] {
            for now in [0, edge - 1] {
                assert_eq!(
                    check(&text, &compress(ssz), now),
                    ignore(PreIgnore::FutureSlot { slot }),
                    "{kind:?}, {} bytes at {now}",
                    ssz.len()
                );
            }
        }
        // The largest slot: its start time is past 64 bits.
        assert_eq!(
            check(&text, &compress(&object(kind, 3, u64::MAX)), u64::MAX),
            ignore(PreIgnore::FutureSlot { slot: u64::MAX })
        );
    }
}

/// A message under the digest of another epoch is IGNORE and is not decoded: each side of the
/// BPO and the fork boundaries, and a slot before Fulu. The second body is no object at all.
#[test]
fn digest_of_another_epoch_ignored_without_a_decode() {
    let cases = [
        (0, first_slot(1)),
        (1, first_slot(1) - 1),
        (2, first_slot(3)),
        (3, first_slot(3) - 1),
        (0, first_slot(0) - 1),
        (0, 0),
    ];
    for kind in SLOTTED {
        for (n, slot) in cases.into_iter().filter(|(n, _)| exists(*n, kind)) {
            let ssz = object(kind, n, slot);
            for ssz in [&ssz[..], &ssz[..slot_end(kind, net().schedule[n].fork)]] {
                assert_eq!(
                    check(&topic(n, kind), &compress(ssz), u64::MAX),
                    ignore(PreIgnore::OtherDigest { slot }),
                    "{kind:?}, digest {n} at {slot}, {} bytes",
                    ssz.len()
                );
            }
        }
    }
}

/// Bytes that are not an object of the fork of their slot are REJECT, also when they are too
/// short to hold a slot.
#[test]
fn undecodable_payload_rejected() {
    let gloas = first_slot(3);
    for kind in SLOTTED {
        let (good, end) = (object(kind, 3, gloas), slot_end(kind, ForkName::Gloas));
        let mut bad = vec![
            Vec::new(),
            good[..end - 1].to_vec(),
            good[..end].to_vec(),
            // Without both bytes of its aggregation bits, an aggregate has no delimiter bit.
            good[..good.len() - 2].to_vec(),
        ];
        // The Fulu shape at a Gloas slot. An aggregate and an attestation have one shape.
        if matches!(kind, GossipKind::BeaconBlock | GossipKind::DataColumnSidecar { .. }) {
            bad.push(object(kind, 0, gloas));
        }
        for ssz in bad {
            let got = check(&topic(3, kind), &compress(&ssz), time_at(gloas));
            let payload =
                matches!(got, Err(PreVerdict::Reject(PreReject::Payload(DecodeError::Ssz(_)))));
            assert!(payload, "{kind:?}, {} bytes: {got:?}", ssz.len());
        }
    }
}

/// A topic that this node does not know, a digest off the schedule and a topic with no decoder
/// are IGNORE, whatever the data is: here it is over each size limit.
#[test]
fn unserved_topics_ignored_unread() {
    let data = vec![0xff; max_compressed_len(MAX_PAYLOAD_SIZE) + 1];
    let off_schedule = GossipTopic::new(testkit::UNKNOWN_DIGEST, GossipKind::BeaconBlock);
    for topic in [
        "",
        "/eth2/669E6C11/beacon_block/ssz_snappy",
        "/eth2/669e6c11/bls_to_execution_change/ssz_snappy",
        &off_schedule.to_string(),
        &topic(2, GossipKind::ExecutionPayload),
    ] {
        let got = check(topic, &data, u64::MAX);
        assert!(matches!(got, Err(PreVerdict::Ignore(PreIgnore::Topic(_)))), "{topic}: {got:?}");
    }
    let bid = GossipKind::ExecutionPayloadBid;
    assert_eq!(check(&topic(3, bid), &data, u64::MAX), ignore(PreIgnore::NoDecoder(bid)));
}

/// A message of each operation topic, with its SSZ: an exit from epoch 7 and two slashings with
/// slots before Fulu.
fn operations() -> [(GossipKind, Vec<u8>); 3] {
    let exit = SignedVoluntaryExit {
        message: VoluntaryExit { epoch: 7, validator_index: 5 },
        signature: [1; 96],
    };
    let checkpoint = Checkpoint { epoch: 1, root: Default::default() };
    let attestation = IndexedAttestation::<E> {
        attesting_indices: vec![2, 5].try_into().unwrap(),
        data: AttestationData {
            slot: 32,
            index: 0,
            beacon_block_root: Default::default(),
            source: checkpoint.clone(),
            target: checkpoint,
        },
        signature: [2; 96],
    };
    let slashing =
        AttesterSlashing { attestation_1: attestation.clone(), attestation_2: attestation };
    [
        (GossipKind::VoluntaryExit, exit.as_ssz_bytes()),
        (GossipKind::ProposerSlashing, vec![3; 416]),
        (GossipKind::AttesterSlashing, slashing.as_ssz_bytes()),
    ]
}

/// An operation decodes as the fork of the topic digest, under each digest and at any time: no
/// epoch and no slot in it selects a fork.
#[test]
fn operations_decode_by_the_fork_of_the_topic_digest() {
    for (n, inputs) in net().schedule.iter().enumerate() {
        for (kind, ssz) in operations() {
            for now in [0, time_at(first_slot(n)), u64::MAX] {
                let got = check(&topic(n, kind), &compress(&ssz), now).unwrap();
                let (object_kind, fork, bytes) = content(&got);
                assert!(fork.is_none_or(|f| f == inputs.fork), "digest {n}: {fork:?}");
                assert_eq!(
                    (object_kind, bytes),
                    (kind.object_kind(), ssz.clone()),
                    "digest {n} at {now}"
                );
            }
        }
    }
}

/// A declared length over the cap, a body that is no snappy block, and an SSZ that is cut short
/// are REJECT, each with its own reason.
#[test]
fn malformed_operations_rejected() {
    for (kind, ssz) in operations() {
        let (topic, cap) = (topic(3, kind), [112, 416, 2_097_616][kind_index(kind)]);
        let mut bomb = Vec::new();
        encode_varint(cap as u64 + 1, &mut bomb);
        let declared = cap + 1;
        assert_eq!(
            check(&topic, &bomb, 0),
            reject(PreReject::Data(TransformError::DeclaredTooLarge { declared, cap }))
        );
        let got = check(&topic, &[0x05, 0xff], 0);
        let snappy =
            matches!(got, Err(PreVerdict::Reject(PreReject::Data(TransformError::Snappy(_)))));
        assert!(snappy, "{kind:?}: {got:?}");
        for ssz in [&ssz[..0], &ssz[..ssz.len() - 1]] {
            let got = check(&topic, &compress(ssz), 0);
            assert!(
                matches!(got, Err(PreVerdict::Reject(PreReject::Payload(DecodeError::Ssz(_))))),
                "{kind:?}, {} bytes: {got:?}",
                ssz.len()
            );
        }
    }
}

/// The place of `kind` in [`operations`].
fn kind_index(kind: GossipKind) -> usize {
    operations().iter().position(|(k, _)| *k == kind).unwrap()
}

/// What the prefilter may say of a message.
#[derive(Debug, PartialEq)]
enum Answer {
    Passed,
    Ignore,
    Reject,
}

/// The answer of the spec to `data` on the `kind` topic of the `n`th digest, from the rules alone:
/// the snappy block, the slot bytes, `compute_fork_digest` and `is_future_slot`.
fn spec_answer(n: usize, kind: GossipKind, data: &[u8], now_ms: u64) -> Answer {
    let Net { config, genesis, schedule, .. } = net();
    let Some(cap) = cap(n, kind) else {
        return Answer::Ignore;
    };
    if snap::raw::decompress_len(data).map_or(true, |len| len > cap) {
        return Answer::Reject;
    }
    let Ok(ssz) = snap::raw::Decoder::new().decompress_vec(data) else {
        return Answer::Reject;
    };
    // The first offset of a sidecar, its fixed size, names the shape.
    let shape = match kind {
        GossipKind::DataColumnSidecar { .. } => match ssz.get(8..12) {
            Some([0x64, 0x01, 0, 0]) => ForkName::Fulu,
            Some([0x38, 0, 0, 0]) => ForkName::Gloas,
            _ => return Answer::Reject,
        },
        _ => schedule[n].fork,
    };
    let end = slot_end(kind, shape);
    let Some(slot) = ssz.get(end - 8..end) else {
        return Answer::Reject;
    };
    let slot = u64::from_le_bytes(slot.try_into().unwrap());
    let epoch = slot / E::slots_per_epoch();
    let digest = compute_fork_digest(config, &genesis.genesis_validators_root, epoch);
    if digest.ok() != Some(schedule[n].fork_digest) {
        return Answer::Ignore;
    }
    let start = u128::from(genesis.genesis_time) * 1000
        + u128::from(slot) * u128::from(config.slot_duration_ms());
    if u128::from(now_ms) + u128::from(DISPARITY_MS) < start {
        return Answer::Ignore;
    }
    let network = NetworkCaps::from_config(config);
    match decode_for::<E>(kind.object_kind(), schedule[n].fork, &network, &ssz) {
        Ok(_) => Answer::Passed,
        Err(_) => Answer::Reject,
    }
}

/// A change to a valid message.
#[derive(Clone, Debug)]
enum Damage {
    None,
    FlipSsz(prop::sample::Index, u8),
    CutSsz(prop::sample::Index),
    FlipData(prop::sample::Index, u8),
    CutData(prop::sample::Index),
    Replace(Vec<u8>),
}

fn damage() -> impl Strategy<Value = Damage> {
    let at = any::<prop::sample::Index>;
    prop_oneof![
        3 => Just(Damage::None),
        3 => (at(), 1..=u8::MAX).prop_map(|(i, x)| Damage::FlipSsz(i, x)),
        1 => at().prop_map(Damage::CutSsz),
        2 => (at(), 1..=u8::MAX).prop_map(|(i, x)| Damage::FlipData(i, x)),
        1 => at().prop_map(Damage::CutData),
        1 => prop::collection::vec(any::<u8>(), 0..64).prop_map(Damage::Replace),
    ]
}

fn damaged(mut ssz: Vec<u8>, damage: Damage) -> Vec<u8> {
    match &damage {
        Damage::FlipSsz(i, x) => *i.get_mut(&mut ssz) ^= x,
        Damage::CutSsz(i) => ssz.truncate(i.index(ssz.len())),
        _ => {}
    }
    let mut data = compress(&ssz);
    match damage {
        Damage::FlipData(i, x) => *i.get_mut(&mut data) ^= x,
        Damage::CutData(i) => data.truncate(i.index(data.len())),
        Damage::Replace(bytes) => data = bytes,
        _ => {}
    }
    data
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8_000))]

    /// A message is IGNORE or REJECT or only decoded, never ACCEPT: the match has no arm for
    /// another verdict, so an ACCEPT variant does not compile here. The answer is the answer of
    /// the spec, so REJECT is always a proven violation.
    #[test]
    fn prefilter_never_returns_accept(
        kind in prop::sample::select(&SLOTTED[..]),
        shape in 0..4usize,
        under in 0..4usize,
        same_digest in prop::bool::weighted(0.8),
        from_boundary in -2i64..40,
        clock_ms in prop_oneof![-1_000i64..1_000, Just(i64::from(i32::MAX))],
        damage in damage(),
    ) {
        let n = if same_digest { shape } else { under };
        let slot = first_slot(shape).saturating_add_signed(from_boundary);
        let data = damaged(object(kind, shape, slot), damage);
        let now = time_at(slot).saturating_add_signed(clock_ms);
        let got = check(&topic(n, kind), &data, now);
        let answer = match &got {
            Ok(_) => Answer::Passed,
            Err(PreVerdict::Ignore(_)) => Answer::Ignore,
            Err(PreVerdict::Reject(_)) => Answer::Reject,
        };
        prop_assert_eq!(answer, spec_answer(n, kind, &data, now), "{:?}", got);
        if let Ok(got) = got {
            let ssz = snap::raw::Decoder::new().decompress_vec(&data).unwrap();
            let (object_kind, _, bytes) = content(&got);
            prop_assert_eq!((object_kind, bytes), (kind.object_kind(), ssz));
        }
    }
}

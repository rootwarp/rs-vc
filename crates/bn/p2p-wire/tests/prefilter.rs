//! The gossip prefilter on the pinned Sepolia schedule (Fulu, two BPO digests and Gloas).

use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::codec::DecodeError;
use consensus_types::forked::SignedBeaconBlock;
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
/// The end of the fixed part of a block that holds its slot: `message` offset (4), `signature`
/// (96), `slot` (8).
const SLOT_END: usize = 108;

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

fn block_topic(n: usize) -> String {
    topic(n, GossipKind::BeaconBlock)
}

/// The SSZ of a block at `slot`, in the shape of the `n`th digest.
fn block(n: usize, slot: u64) -> Vec<u8> {
    match net().schedule[n].fork {
        ForkName::Fulu => testkit::fulu_block::<E>(slot).as_ssz_bytes(),
        ForkName::Gloas => testkit::gloas_block::<E>(slot).as_ssz_bytes(),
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

/// A valid block passes under each digest, at the first and the last slot of that digest.
#[test]
fn valid_blocks_pass_under_the_digest_of_their_slot() {
    for n in 0..4 {
        let last = if n == 3 { first_slot(3) + 1 } else { first_slot(n + 1) - 1 };
        for slot in [first_slot(n), last] {
            let ssz = block(n, slot);
            let Decoded::BeaconBlock(got) =
                check(&block_topic(n), &compress(&ssz), time_at(slot)).unwrap();
            assert_eq!(got.fork_name(), net().schedule[n].fork, "{n} at {slot}");
            assert_eq!((got.slot(), got.as_ssz_bytes()), (slot, ssz), "{n} at {slot}");
        }
    }
}

/// A declared length over the block cap, and compressed data over the snappy bound, are REJECT
/// with the size as the reason. Neither body is a snappy block, so a decoder that ran first
/// would give another reason.
#[test]
fn oversize_rejected_before_decode() {
    let caps = TopicCaps::from_config::<E>(&net().config, &net().genesis.genesis_validators_root);
    let cap = caps.cap_at(net().schedule[3].fork_digest, GossipKind::BeaconBlock).unwrap();
    for declared in [cap + 1, u32::MAX as usize] {
        let mut data = Vec::new();
        encode_varint(declared as u64, &mut data);
        data.extend_from_slice(&[0xff; 16]);
        assert_eq!(
            check(&block_topic(3), &data, u64::MAX),
            reject(PreReject::Data(TransformError::DeclaredTooLarge { declared, cap }))
        );
    }
    let max = max_compressed_len(MAX_PAYLOAD_SIZE);
    assert_eq!(
        check(&block_topic(3), &vec![0xff; max + 1], u64::MAX),
        reject(PreReject::Data(TransformError::FrameTooLarge { len: max + 1, max }))
    );
}

#[test]
fn bad_snappy_rejected() {
    let good = compress(&block(3, first_slot(3)));
    let bad = [
        Vec::new(),
        vec![0xff, 0x00, 0x01],
        good[..good.len() - 1].to_vec(),
        [&good[..], &[0]].concat(),
    ];
    for data in bad {
        let got = check(&block_topic(3), &data, u64::MAX);
        let snappy =
            matches!(got, Err(PreVerdict::Reject(PreReject::Data(TransformError::Snappy(_)))));
        assert!(snappy, "{} bytes: {got:?}", data.len());
    }
}

/// A block passes from `MAXIMUM_GOSSIP_CLOCK_DISPARITY` before its slot. One millisecond
/// earlier it is IGNORE, also when its SSZ is broken: the slot is read before the decode.
#[test]
fn future_slot_ignored() {
    let slot = first_slot(3) + 5;
    let edge = time_at(slot) - DISPARITY_MS;
    let ssz = block(3, slot);
    assert!(check(&block_topic(3), &compress(&ssz), edge).is_ok());
    for ssz in [&ssz[..], &ssz[..SLOT_END]] {
        for now in [0, edge - 1] {
            assert_eq!(
                check(&block_topic(3), &compress(ssz), now),
                ignore(PreIgnore::FutureSlot { slot }),
                "{} bytes at {now}",
                ssz.len()
            );
        }
    }
    // The largest slot: its start time is past 64 bits.
    let last = block(3, u64::MAX);
    assert_eq!(
        check(&block_topic(3), &compress(&last), u64::MAX),
        ignore(PreIgnore::FutureSlot { slot: u64::MAX })
    );
}

/// A block under the digest of another epoch is IGNORE and is not decoded: each side of the
/// BPO and the fork boundaries, and a slot before Fulu. The second body is no block at all.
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
    for (n, slot) in cases {
        let ssz = block(n, slot);
        for ssz in [&ssz[..], &ssz[..SLOT_END]] {
            assert_eq!(
                check(&block_topic(n), &compress(ssz), u64::MAX),
                ignore(PreIgnore::OtherDigest { slot }),
                "digest {n} at {slot}, {} bytes",
                ssz.len()
            );
        }
    }
}

/// Bytes that are not a block of the fork of their slot are REJECT, also when they are too
/// short to hold a slot.
#[test]
fn undecodable_payload_rejected() {
    let gloas = first_slot(3);
    let good = block(3, gloas);
    let bad = [
        Vec::new(),
        good[..SLOT_END - 1].to_vec(),
        good[..SLOT_END].to_vec(),
        good[..good.len() - 1].to_vec(),
        block(0, gloas),
    ];
    for ssz in bad {
        let got = check(&block_topic(3), &compress(&ssz), time_at(gloas));
        let payload =
            matches!(got, Err(PreVerdict::Reject(PreReject::Payload(DecodeError::Ssz(_)))));
        assert!(payload, "{} bytes: {got:?}", ssz.len());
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
        "/eth2/669e6c11/voluntary_exit/ssz_snappy",
        &off_schedule.to_string(),
        &topic(2, GossipKind::ExecutionPayload),
    ] {
        let got = check(topic, &data, u64::MAX);
        assert!(matches!(got, Err(PreVerdict::Ignore(PreIgnore::Topic(_)))), "{topic}: {got:?}");
    }
    for kind in [GossipKind::ExecutionPayload, GossipKind::DataColumnSidecar { subnet_id: 0 }] {
        assert_eq!(
            check(&topic(3, kind), &data, u64::MAX),
            ignore(PreIgnore::NoDecoder(kind)),
            "{kind:?}"
        );
    }
}

/// What the prefilter may say of a message.
#[derive(Debug, PartialEq)]
enum Answer {
    Passed,
    Ignore,
    Reject,
}

/// The answer of the spec to `data` on the `beacon_block` topic of the `n`th digest, from the
/// rules alone: the snappy block, the slot bytes, `compute_fork_digest` and `is_future_slot`.
fn spec_answer(n: usize, data: &[u8], now_ms: u64) -> Answer {
    let Net { config, genesis, schedule, .. } = net();
    if snap::raw::decompress_len(data).map_or(true, |len| len > MAX_PAYLOAD_SIZE) {
        return Answer::Reject;
    }
    let Ok(ssz) = snap::raw::Decoder::new().decompress_vec(data) else {
        return Answer::Reject;
    };
    let Some(slot) = ssz.get(SLOT_END - 8..SLOT_END) else {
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
    match SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&ssz, schedule[n].fork) {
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
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    /// A message is IGNORE or REJECT or only decoded, never ACCEPT: the match has no arm for
    /// another verdict, so an ACCEPT variant does not compile here. The answer is the answer of
    /// the spec, so REJECT is always a proven violation.
    #[test]
    fn prefilter_never_returns_accept(
        shape in 0..4usize,
        under in 0..4usize,
        same_digest in prop::bool::weighted(0.8),
        from_boundary in -2i64..40,
        clock_ms in prop_oneof![-1_000i64..1_000, Just(i64::from(i32::MAX))],
        damage in damage(),
    ) {
        let n = if same_digest { shape } else { under };
        let slot = first_slot(shape).saturating_add_signed(from_boundary);
        let data = damaged(block(shape, slot), damage);
        let now = time_at(slot).saturating_add_signed(clock_ms);
        let got = check(&block_topic(n), &data, now);
        let answer = match &got {
            Ok(Decoded::BeaconBlock(_)) => Answer::Passed,
            Err(PreVerdict::Ignore(_)) => Answer::Ignore,
            Err(PreVerdict::Reject(_)) => Answer::Reject,
        };
        prop_assert_eq!(answer, spec_answer(n, &data, now), "{:?}", got);
        if let Ok(Decoded::BeaconBlock(block)) = got {
            let ssz = snap::raw::Decoder::new().decompress_vec(&data).unwrap();
            prop_assert_eq!(block.as_ssz_bytes(), ssz);
        }
    }
}

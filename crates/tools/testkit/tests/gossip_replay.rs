//! Gossip replay: archived payloads, monotonic offsets, and a seeded invalid-sender rate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use testkit::archive::fixtures::{self, Spec, GLOAS_SLOT};
use testkit::archive::{Capture, CaptureConfig, Writer};
use testkit::collector::{ArrivalRecord, Source};
use testkit::gossip_replay::{plan, GossipPlan, GossipReplayError};

fn capture_config() -> CaptureConfig {
    CaptureConfig {
        network: "devnet".into(),
        topics: vec!["beacon_block".into()],
        capture_host: "probe-1".into(),
        clock_source: "chrony".into(),
        slots_per_segment: 64,
        max_bytes: 1 << 30,
        fork_digests: fixtures::fork_digests(),
    }
}

fn write_archive(out: &Path, slots: &[u64]) -> PathBuf {
    let mut writer = Writer::<Spec>::create(out, capture_config(), fixtures::chain()).unwrap();
    for &slot in slots {
        let (payload, _) = fixtures::block(slot, 0);
        writer
            .put(Capture {
                topic: "beacon_block",
                fork_digest: fixtures::fork_digest(slot),
                payload: &payload,
            })
            .unwrap();
    }
    let sealed = writer.close().unwrap();
    sealed.into_iter().next().expect("one segment")
}

fn record(slot: u64, root: consensus_types::primitives::Root, mono: u64) -> ArrivalRecord {
    ArrivalRecord {
        source: Source::Gossip,
        topic: "beacon_block".into(),
        subnet: None,
        msg_id: None,
        block_root: Some(root),
        slot: Some(slot),
        recv_mono_ns: mono,
        recv_wall_ns: mono,
        peer: None,
        bytes: 1,
    }
}

fn write_records(dir: &Path, rows: &[ArrivalRecord]) -> PathBuf {
    let path = dir.join("records.jsonl");
    let mut body = String::new();
    for row in rows {
        body.push_str(&serde_json::to_string(row).unwrap());
        body.push('\n');
    }
    fs::write(&path, body).unwrap();
    path
}

fn fixture(slots: u64) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let scratch = tempfile::tempdir().unwrap();
    let start = GLOAS_SLOT;
    let slot_ids: Vec<u64> = (0..slots).map(|i| start + i).collect();
    let segment = write_archive(scratch.path(), &slot_ids);
    let mut rows = Vec::new();
    for (i, &slot) in slot_ids.iter().enumerate() {
        let (_, root) = fixtures::block(slot, 0);
        // Later slots arrive first in the file; replay must follow monotonic time.
        let mono = 1_000_000 + (slots - 1 - i as u64) * 50_000_000;
        rows.push(record(slot, root, mono));
    }
    let records = write_records(scratch.path(), &rows);
    (scratch, segment, records)
}

/// Honest archive messages keep their recorded monotonic order and relative offsets.
#[test]
fn gossip_plan_follows_monotonic_offsets() {
    let (_scratch, segment, records) = fixture(3);
    let plan = plan(&segment, &records, 0.0, 1, None).unwrap();
    assert_eq!(plan.messages.len(), 3, "one honest message a slot");
    let offsets: Vec<u64> = plan.messages.iter().map(|m| m.offset_ns).collect();
    assert_eq!(offsets, vec![0, 50_000_000, 100_000_000]);
    assert!(plan.messages.iter().all(|m| !m.invalid));
    assert!(plan
        .messages
        .windows(2)
        .all(|w| w[0].offset_ns <= w[1].offset_ns));
}

/// The invalid sender adds mutated copies at the configured rate. The same seed repeats.
#[test]
fn gossip_plan_invalid_rate_is_seeded() {
    let (_scratch, segment, records) = fixture(10);
    let a = plan(&segment, &records, 0.5, 1607, None).unwrap();
    let b = plan(&segment, &records, 0.5, 1607, None).unwrap();
    let c = plan(&segment, &records, 0.5, 1608, None).unwrap();
    let invalid = |p: &GossipPlan| p.messages.iter().filter(|m| m.invalid).count();
    assert!(invalid(&a) > 0, "rate 0.5 must emit invalid messages");
    assert_eq!(a.messages, b.messages, "the same seed must repeat");
    assert_ne!(
        a.messages.iter().map(|m| m.invalid).collect::<Vec<_>>(),
        c.messages.iter().map(|m| m.invalid).collect::<Vec<_>>(),
        "a different seed must be able to change the invalid set"
    );
    for msg in a.messages.iter().filter(|m| m.invalid) {
        let honest = a
            .messages
            .iter()
            .find(|h| !h.invalid && h.slot == msg.slot && h.topic == msg.topic)
            .expect("each invalid message has its honest twin");
        assert_ne!(msg.payload, honest.payload, "an invalid payload is mutated");
    }
}

/// `--slots` keeps the first N slots of the archive.
#[test]
fn gossip_plan_honours_the_slot_subset() {
    let (_scratch, segment, records) = fixture(5);
    let plan = plan(&segment, &records, 0.0, 1, Some(2)).unwrap();
    let slots: Vec<u64> = plan.messages.iter().map(|m| m.slot).collect();
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().all(|&s| s < GLOAS_SLOT + 2));
}

/// A missing records file is refused.
#[test]
fn gossip_plan_refuses_missing_records() {
    let (_scratch, segment, _records) = fixture(1);
    let err = plan(&segment, Path::new("/no/such/records.jsonl"), 0.0, 1, None).unwrap_err();
    assert!(matches!(err, GossipReplayError::Io { .. }), "{err}");
}

/// A payload with no matching collector record is refused. The error names the topic, the slot
/// and the block root.
#[test]
fn gossip_plan_refuses_a_missing_record() {
    let (scratch, segment, _records) = fixture(3);
    let start = GLOAS_SLOT;
    let mut rows = Vec::new();
    for i in 0..2 {
        let slot = start + i;
        let (_, root) = fixtures::block(slot, 0);
        rows.push(record(slot, root, 1_000_000 + i * 50_000_000));
    }
    let records = write_records(scratch.path(), &rows);
    let err = plan(&segment, &records, 0.0, 1, None).unwrap_err();
    let missing_slot = start + 2;
    let (_, missing_root) = fixtures::block(missing_slot, 0);
    let text = err.to_string();
    assert!(
        matches!(err, GossipReplayError::MissingRecord { .. }),
        "a missing record must fail the plan: {text}"
    );
    assert!(text.contains("beacon_block"), "{text}");
    assert!(text.contains(&missing_slot.to_string()), "{text}");
    assert!(text.contains(&format!("{missing_root}")), "{text}");
}

/// `replay --gossip` writes the publish schedule and a summary.
#[test]
fn replay_gossip_cli_writes_the_schedule() {
    let (scratch, segment, records) = fixture(3);
    let out = scratch.path().join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_replay"))
        .args([
            "--gossip",
            "--archive",
            segment.to_str().unwrap(),
            "--records",
            records.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--invalid-rate",
            "0",
            "--seed",
            "1",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "replay --gossip must exit 0");
    let schedule = fs::read_to_string(out.join("schedule.jsonl")).unwrap();
    assert_eq!(schedule.lines().count(), 3);
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("honest: 3"), "{report}");
    assert!(report.contains("invalid: 0"), "{report}");
}

//! Gossip replay: archived payloads published per topic at their recorded monotonic offsets.
//!
//! [`plan`] opens each archive segment through [`open_verified`], joins collector
//! `records.jsonl` on `(topic, slot, block_root)`, and orders messages by `recv_mono_ns`.
//! Offsets are relative to the first kept message. A seeded invalid-sender rate appends a
//! mutated copy of selected honest payloads. The `replay --gossip` binary writes the schedule.

use crate::archive::{open_verified, ArchiveFile};
use crate::collector::{records, ArrivalRecord, Source, RECORDS_FILE};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// One message the replay publishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipMessage {
    /// Topic name without fork digest (`beacon_block`).
    pub topic: String,
    /// Fork digest of the archived file.
    pub fork_digest: [u8; 4],
    /// Slot of the payload.
    pub slot: u64,
    /// Block root, `0x` hex.
    pub root: String,
    /// Nanoseconds after the first kept message.
    pub offset_ns: u64,
    /// Snappy-compressed payload as gossip carries it.
    pub payload: Vec<u8>,
    /// Whether this copy is a mutated invalid-sender message.
    pub invalid: bool,
}

/// The ordered publish schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipPlan {
    /// Messages in publish order.
    pub messages: Vec<GossipMessage>,
}

impl GossipPlan {
    /// Honest messages in the plan.
    #[must_use]
    pub fn honest(&self) -> usize {
        self.messages.iter().filter(|m| !m.invalid).count()
    }

    /// Invalid-sender messages in the plan.
    #[must_use]
    pub fn invalid(&self) -> usize {
        self.messages.iter().filter(|m| m.invalid).count()
    }
}

/// Why gossip replay refused its inputs.
#[derive(Debug, thiserror::Error)]
pub enum GossipReplayError {
    /// A path could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: String,
        /// The I/O error.
        source: io::Error,
    },
    /// The archive failed verification.
    #[error("archive: {0}")]
    Archive(String),
    /// A collector record could not be read.
    #[error("records: {0}")]
    Records(String),
    /// `invalid_rate` is outside `[0, 1]`.
    #[error("invalid-rate {0}: want a number from 0 to 1")]
    Rate(f64),
    /// The archive holds no payload.
    #[error("archive {0}: no payload to replay")]
    Empty(String),
    /// An archived message has no matching collector record.
    #[error("no collector record for topic {topic} slot {slot} root {root}")]
    MissingRecord {
        /// Topic name without fork digest.
        topic: String,
        /// Slot of the payload.
        slot: u64,
        /// Block root, `0x` hex.
        root: String,
    },
}

impl GossipReplayError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.display().to_string(),
            source,
        }
    }
}

/// Builds the publish schedule of `archive` with the monotonic offsets of `records`.
///
/// `archive` is a sealed segment, a network directory, or a capture root. `records` is
/// `records.jsonl` or the collector directory that holds it. `slots` keeps the first N
/// distinct slots when set.
///
/// # Errors
///
/// [`GossipReplayError`] when a path, the archive, the records or the rate is refused.
pub fn plan(
    archive: &Path,
    records_path: &Path,
    invalid_rate: f64,
    seed: u64,
    slots: Option<u64>,
) -> Result<GossipPlan, GossipReplayError> {
    if !(0.0..=1.0).contains(&invalid_rate) || !invalid_rate.is_finite() {
        return Err(GossipReplayError::Rate(invalid_rate));
    }
    let files = load_files(archive)?;
    if files.is_empty() {
        return Err(GossipReplayError::Empty(archive.display().to_string()));
    }
    let stamps = load_stamps(records_path)?;
    let mut files = files;
    if let Some(limit) = slots {
        let mut slot_ids: Vec<u64> = files.iter().map(|(file, _)| file.slot).collect();
        slot_ids.sort_unstable();
        slot_ids.dedup();
        slot_ids.truncate(limit as usize);
        files.retain(|(file, _)| slot_ids.contains(&file.slot));
    }
    let mut timed: Vec<(u64, GossipMessage)> = Vec::new();
    for (file, payload) in files {
        let root = format!("{}", file.root);
        let key = (file.topic.clone(), file.slot, root.clone());
        let Some(&mono) = stamps.get(&key) else {
            return Err(GossipReplayError::MissingRecord {
                topic: file.topic,
                slot: file.slot,
                root,
            });
        };
        timed.push((
            mono,
            GossipMessage {
                topic: file.topic,
                fork_digest: file.fork_digest,
                slot: file.slot,
                root,
                offset_ns: 0,
                payload,
                invalid: false,
            },
        ));
    }
    timed.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.slot.cmp(&b.1.slot))
            .then(a.1.topic.cmp(&b.1.topic))
            .then(a.1.root.cmp(&b.1.root))
    });
    let origin = timed.first().map(|(mono, _)| *mono).unwrap_or(0);
    let mut rng = seed | 1;
    let mut messages = Vec::new();
    for (mono, mut msg) in timed {
        msg.offset_ns = mono.saturating_sub(origin);
        let invalid = invalid_rate > 0.0 && unit(&mut rng) < invalid_rate;
        let twin = invalid.then(|| {
            let mut copy = msg.clone();
            copy.payload = mutate(&msg.payload);
            copy.invalid = true;
            copy.offset_ns = msg.offset_ns.saturating_add(1);
            copy
        });
        messages.push(msg);
        if let Some(twin) = twin {
            messages.push(twin);
        }
    }
    messages.sort_by(|a, b| {
        a.offset_ns
            .cmp(&b.offset_ns)
            .then(a.invalid.cmp(&b.invalid))
            .then(a.slot.cmp(&b.slot))
    });
    Ok(GossipPlan { messages })
}

/// Writes `schedule.jsonl` and `report.md` under `out`.
///
/// # Errors
///
/// [`GossipReplayError::Io`] when a file cannot be written.
pub fn write_plan(plan: &GossipPlan, out: &Path) -> Result<String, GossipReplayError> {
    fs::create_dir_all(out).map_err(GossipReplayError::io(out))?;
    let schedule = out.join("schedule.jsonl");
    let mut file = fs::File::create(&schedule).map_err(GossipReplayError::io(&schedule))?;
    for msg in &plan.messages {
        let digest = hex4(msg.fork_digest);
        let line = format!(
            "{{\"topic\":\"{}\",\"fork_digest\":\"{digest}\",\"slot\":{},\"root\":\"{}\",\"offset_ns\":{},\"invalid\":{},\"payload\":\"{}\"}}\n",
            msg.topic,
            msg.slot,
            msg.root,
            msg.offset_ns,
            msg.invalid,
            hex_bytes(&msg.payload)
        );
        file.write_all(line.as_bytes())
            .map_err(GossipReplayError::io(&schedule))?;
    }
    let report = format!(
        "gossip replay\nhonest: {}\ninvalid: {}\nmessages: {}\n",
        plan.honest(),
        plan.invalid(),
        plan.messages.len()
    );
    let report_path = out.join("report.md");
    fs::write(&report_path, &report).map_err(GossipReplayError::io(&report_path))?;
    Ok(report)
}

fn load_files(archive: &Path) -> Result<Vec<(ArchiveFile, Vec<u8>)>, GossipReplayError> {
    let mut out = Vec::new();
    for segment in segments(archive)? {
        let opened =
            open_verified(&segment).map_err(|e| GossipReplayError::Archive(e.to_string()))?;
        for file in opened.files() {
            let payload = opened
                .read(file)
                .map_err(|e| GossipReplayError::Archive(e.to_string()))?;
            out.push((file.clone(), payload));
        }
    }
    Ok(out)
}

fn segments(archive: &Path) -> Result<Vec<PathBuf>, GossipReplayError> {
    if archive.join("manifest.toml").is_file() {
        return Ok(vec![archive.to_path_buf()]);
    }
    let mut found = Vec::new();
    let entries = fs::read_dir(archive).map_err(GossipReplayError::io(archive))?;
    for entry in entries {
        let path = entry.map_err(GossipReplayError::io(archive))?.path();
        if path.join("manifest.toml").is_file() {
            found.push(path);
            continue;
        }
        if path.is_dir() {
            let nested = fs::read_dir(&path).map_err(GossipReplayError::io(&path))?;
            for child in nested {
                let child = child.map_err(GossipReplayError::io(&path))?.path();
                if child.join("manifest.toml").is_file() {
                    found.push(child);
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn load_stamps(
    records_path: &Path,
) -> Result<BTreeMap<(String, u64, String), u64>, GossipReplayError> {
    let dir = if records_path.is_dir() {
        records_path.to_path_buf()
    } else {
        records_path.parent().unwrap_or(records_path).to_path_buf()
    };
    let file = if records_path.is_dir() {
        records_path.join(RECORDS_FILE)
    } else {
        records_path.to_path_buf()
    };
    if !file.is_file() {
        return Err(GossipReplayError::Io {
            path: file.display().to_string(),
            source: io::Error::new(io::ErrorKind::NotFound, "records.jsonl is missing"),
        });
    }
    let iter = records(&dir).map_err(|e| GossipReplayError::Records(e.to_string()))?;
    let mut stamps = BTreeMap::new();
    for row in iter {
        let row: ArrivalRecord = row.map_err(|e| GossipReplayError::Records(e.to_string()))?;
        if row.source != Source::Gossip {
            continue;
        }
        let (Some(slot), Some(root)) = (row.slot, row.block_root) else {
            continue;
        };
        stamps
            .entry((row.topic, slot, format!("{root}")))
            .or_insert(row.recv_mono_ns);
    }
    Ok(stamps)
}

fn mutate(payload: &[u8]) -> Vec<u8> {
    if let Ok(mut ssz) = snap::raw::Decoder::new().decompress_vec(payload) {
        if let Some(last) = ssz.last_mut() {
            *last ^= 0xff;
        } else {
            ssz.push(0xff);
        }
        if let Ok(encoded) = snap::raw::Encoder::new().compress_vec(&ssz) {
            return encoded;
        }
    }
    let mut out = payload.to_vec();
    if let Some(last) = out.last_mut() {
        *last ^= 0xff;
    } else {
        out.push(0xff);
    }
    out
}

fn unit(state: &mut u64) -> f64 {
    *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
    ((*state >> 11) as f64) / ((1u64 << 53) as f64)
}

fn hex4(digest: [u8; 4]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

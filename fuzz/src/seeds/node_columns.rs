//! The gate-2b seeds: `node_columns` inputs (operation sequences of the column path
//! of node mode).
//!
//! The corpus starts from the seeds of the old gate 2b that still apply: each
//! gate-2a gossip message and each gate-2a column request, wrapped as a raw
//! operation, and the serving cases that one committed block can still hold
//! (KZG INVALID, no verdict, another root, other commitments, a column outside
//! custody, a whole block, and the bounds of the two requests).

use super::Seed;
use crate::CHUNK_BIT;

const TARGET: &str = "node_columns";
const OP_GOSSIP: u8 = 0;
const OP_RAW_GOSSIP: u8 = 1;
const OP_RANGE: u8 = 4;
const OP_ROOT: u8 = 5;
const OP_RAW_RANGE: u8 = 6;
const OP_RAW_ROOT: u8 = 7;
const CUSTODY: [u8; 4] = [1, 47, 87, 102];

/// Every gate-2b seed. `gate2a` is the corpus of gate 2a, which this wraps.
pub fn all(seeds: &mut Vec<Seed>, gate2a: &[Seed]) {
    named(seeds);
    wrap_gate2a(seeds, gate2a);
}

fn add(seeds: &mut Vec<Seed>, name: &str, bytes: Vec<u8>) {
    seeds.push(Seed { target: TARGET, slow: false, name: name.into(), bytes });
}

fn gossip(index: u8, flags: u8, verdict: u8, fill: u8) -> Vec<u8> {
    vec![OP_GOSSIP, index, flags, verdict, fill]
}

fn range_custody() -> Vec<u8> {
    let mut out = vec![OP_RANGE, 1, 1, 4];
    out.extend(CUSTODY);
    out
}

fn root_custody() -> Vec<u8> {
    let mut out = vec![OP_ROOT, 0, 4];
    out.extend(CUSTODY);
    out
}

fn whole() -> Vec<u8> {
    let mut out = Vec::new();
    for (i, index) in CUSTODY.iter().enumerate() {
        out.extend(gossip(*index, 0, 0, 0x10 + i as u8));
    }
    out.extend(range_custody());
    out.extend(root_custody());
    out
}

fn named(seeds: &mut Vec<Seed>) {
    add(seeds, "chain-whole", whole());
    add(seeds, "every-operation", {
        let mut out = whole();
        out.extend([3]); // commit again
        out.extend([2, 1, 1, 0, 0, 0x21]); // fetch one column
        out
    });
    add(seeds, "scripted-fetch-stores-and-serves", {
        // Fetch each custody column, then ask the range of that set.
        let mut out = vec![2, 4];
        for (i, index) in CUSTODY.iter().enumerate() {
            out.extend([*index, 0, 0, 0x21 + i as u8]);
        }
        out.extend(range_custody());
        out
    });
    add(seeds, "kzg-invalid-never-served", {
        let mut out = gossip(1, 0, 1, 0x11);
        out.extend(range_custody());
        out
    });
    add(seeds, "kzg-no-verdict-never-served", {
        let mut out = gossip(1, 0, 2, 0x11);
        out.extend(range_custody());
        out
    });
    add(seeds, "wrong-root-never-served", {
        let mut out = gossip(1, 1, 0, 0x11);
        out.extend(range_custody());
        out
    });
    add(seeds, "other-block-commitments-never-served", {
        let mut out = gossip(1, 2, 0, 0x11);
        out.extend(range_custody());
        out
    });
    add(seeds, "non-custody-never-served", {
        let mut out = gossip(2, 0, 0, 0x11);
        out.extend(range_custody());
        out
    });
    add(seeds, "invalid-then-valid-copy", {
        let mut out = gossip(1, 0, 1, 0x11);
        out.extend(gossip(1, 0, 0, 0x22));
        out.extend(range_custody());
        out
    });
    add(seeds, "broken-structure", gossip(1, 2, 0, 0x11));
    add(seeds, "range-bounds", {
        let mut out = whole();
        out.extend([OP_RANGE, 0, 0, 0]);
        out.extend([OP_RANGE, 1, 3, 1, 1]);
        out
    });
    add(seeds, "root-bounds", {
        let mut out = whole();
        out.extend([OP_ROOT, 0, 0]);
        out.extend([OP_ROOT, 1, 1, 1]);
        out
    });
}

fn wrap_gate2a(seeds: &mut Vec<Seed>, gate2a: &[Seed]) {
    for seed in gate2a {
        match seed.target {
            "data_column_sidecar" if seed.bytes.first().is_some_and(|b| b & CHUNK_BIT == 0) => {
                let selector = seed.bytes[0];
                let body = &seed.bytes[1..];
                let len = u16::try_from(body.len()).unwrap_or(u16::MAX);
                let body = &body[..usize::from(len).min(body.len())];
                let mut bytes = vec![OP_RAW_GOSSIP, selector >> 1];
                bytes.extend(len.to_le_bytes());
                bytes.extend(body);
                add(seeds, &format!("gate2a-{}", seed.name), bytes);
            }
            "columns_by_range_req" => {
                add(seeds, &format!("gate2a-range-{}", seed.name), raw(OP_RAW_RANGE, &seed.bytes));
            }
            "columns_by_root_req" => {
                add(seeds, &format!("gate2a-root-{}", seed.name), raw(OP_RAW_ROOT, &seed.bytes));
            }
            _ => {}
        }
    }
}

fn raw(op: u8, wire: &[u8]) -> Vec<u8> {
    let len = wire.len().min(0xff_ffff);
    let mut out =
        vec![op, (len & 0xff) as u8, ((len >> 8) & 0xff) as u8, ((len >> 16) & 0xff) as u8];
    out.extend(&wire[..len]);
    out
}

//! The `store_values` seeds: each valid row and file, and one value for each way that a reader
//! refuses a row. The base env makes the valid values, so a seed holds only its selector, its key
//! index and its edit.
//!
//! They are not dumps of a devnet database: that part of #1615 is open.

use super::Seed;
use crate::{store_kind, STORE_KINDS, STORE_PATCH_BIT, STORE_RAW_KEY_BIT};
use crate::{STORE_REOPEN_BIT, STORE_SEAL_BIT};

const PATCH: u8 = STORE_PATCH_BIT;
const SEAL: u8 = STORE_SEAL_BIT;
const REOPEN: u8 = STORE_REOPEN_BIT;
/// A key of four bytes in the input.
const RAW_4: u8 = STORE_RAW_KEY_BIT | 3;

/// The number of valid rows of each kind, in selector order. A file has no row.
pub const STORE_ROWS: [u8; STORE_KINDS] = [2, 2, 23, 2, 3, 3, 3, 1, 1, 2, 1, 0, 0];

/// `(name, kind, bits, key byte, the rest, accepted)`. A file has no key byte.
type StoreCase = (
    &'static str,
    &'static str,
    u8,
    Option<u8>,
    &'static [u8],
    bool,
);

/// The seeds that are not a valid row. An edit starts with its offset (`u16 LE`).
#[rustfmt::skip]
pub const STORE_CASES: &[StoreCase] = &[
    ("column-short-key", "columns", 0, Some(RAW_4), b"\x01\x01\x01\x01x", false),
    ("column-root-7-bytes", "column_roots", 0, Some(0), &[0; 7], false),
    ("schema-version-2", "meta", 0, Some(0), b"\0\0\0\0\0\0\0\x02", false),
    ("schema-version-4", "meta", 0, Some(0), b"\0\0\0\0\0\0\0\x04", false),
    ("schema-version-7-bytes", "meta", 0, Some(0), &[0; 7], false),
    ("stamp-87-bytes", "meta", 0, Some(1), &[0; 87], false),
    ("stamp-of-no-block", "meta", PATCH, Some(1), b"\x08\0\x01", false),
    ("stamp-finalized-over-head", "meta", PATCH, Some(1), b"\x50\0\x01", false),
    ("index-from-7-bytes", "meta", 0, Some(2), &[0; 7], false),
    ("index-from-over-the-stamp", "meta", 0, Some(2), &[0xff; 8], true),
    ("confirmed-root-31-bytes", "meta", 0, Some(3), &[0; 31], false),
    ("settled-7-bytes", "meta", 0, Some(4), &[0; 7], false),
    ("settled-over-the-stamp", "meta", 0, Some(4), &[0xff; 8], true),
    ("budget-15-bytes", "meta", 0, Some(5), &[0; 15], false),
    ("budget-full", "meta", 0, Some(9), &[0xff; 16], true),
    ("cgc-7-bytes", "meta", 0, Some(11), &[0; 7], false),
    ("configured-supernode-2", "meta", 0, Some(16), b"\0\0\0\0\0\0\0\x02", false),
    ("custody-columns-9-bytes", "meta", 0, Some(22), &[0; 9], false),
    ("custody-columns-129", "meta", 0, Some(22), &[0; 1032], false),
    ("link-unknown-kind", "column_links", PATCH, Some(1), b"\0\0\x05", false),
    ("link-pending", "column_links", 0, Some(1), &[3; 41], true),
    ("link-pending-without-slot", "column_links", PATCH, Some(1), b"\0\0\x02", true),
    ("block-empty", "blocks", 0, Some(1), b"", false),
    ("block-other-slot", "blocks", PATCH, Some(1), b"\x64\0\x01", false),
    ("block-other-proposer", "blocks", PATCH, Some(1), b"\x6c\0\x01", true),
    ("block-bad-body-offset", "blocks", PATCH, Some(1), b"\xb4\0\xff\xff\xff\xff", true),
    ("block-without-a-stamp", "blocks", PATCH | REOPEN, Some(1), b"", true),
    ("state-empty", "states", 0, Some(0), b"", false),
    ("state-length-1-gib", "states", 0, Some(0), b"\x80\x80\x80\x80\x04", false),
    ("state-length-over-the-row", "states", 0, Some(0), b"\x17", false),
    ("state-not-snappy", "states", 0, Some(0), b"\x04\xff\xff\xff\xff", false),
    ("state-edited", "states", PATCH | SEAL, Some(0), b"\0\0\x01", false),
    ("state-edited-slot", "states", PATCH | SEAL, Some(0), b"\x28\0\xff\xff\xff\xff\xff\xff\xff\xff", false),
    ("state-short-key", "states", PATCH, Some(RAW_4), b"\0\0\0\0", false),
    ("index-7-bytes", "block_index", 0, Some(0), &[0; 7], false),
    ("index-of-no-block", "block_index", 0, Some(0), &[0xff; 8], false),
    ("envelope-empty", "envelopes", 0, Some(0), b"", false),
    ("envelope-bad-offset", "envelopes", PATCH, Some(0), b"\0\0\x01", false),
    ("envelope-short-key", "envelopes", PATCH, Some(RAW_4), b"\0\0\0\0", false),
    ("snapshot-short-header", "fc_snapshot", 0, Some(0), &[0; 79], false),
    ("snapshot-schema-2", "fc_snapshot", PATCH, Some(0), b"\0\0\x01", false),
    ("snapshot-bad-hash", "fc_snapshot", PATCH, Some(0), b"\x58\0\x01", false),
    ("snapshot-other-time", "fc_snapshot", PATCH | SEAL, Some(0), b"\x58\0\x01", true),
    ("snapshot-slot-of-0-ms", "fc_snapshot", PATCH | SEAL, Some(0), b"\x50\0\x70\x17", false),
    ("snapshot-registry-u64", "fc_snapshot", PATCH | SEAL, Some(0), b"\x28\x01\xff\xff\xff\xff\xff\xff\xff\xff", false),
    ("snapshot-registry-2-pow-32", "fc_snapshot", PATCH | SEAL, Some(0), b"\x2c\x01\x01", false),
    ("finalized-31-bytes", "finalized_slots", 0, Some(1), &[0; 31], false),
    ("finalized-of-no-block", "finalized_slots", PATCH, Some(1), b"\0\0\x01", true),
    ("finalized-short-key", "finalized_slots", PATCH, Some(RAW_4), b"\0\0\0\0", false),
    ("verdict-invalid", "deposit_verdicts", 0, Some(0), b"\0", true),
    ("verdict-2", "deposit_verdicts", 0, Some(0), b"\x02", false),
    ("verdict-empty", "deposit_verdicts", 0, Some(0), b"", false),
    ("log-empty", "import.log", 0, None, b"", true),
    ("log-torn-tail", "import.log", 0, None, &[0; 49], true),
    ("log-bad-last-frame", "import.log", PATCH, None, b"\x36\0\x01", true),
    ("log-bad-first-crc", "import.log", PATCH, None, b"\x04\0\x01", false),
    ("log-bad-first-length", "import.log", PATCH, None, b"\0\0\x01", false),
    ("log-bad-first-status", "import.log", PATCH | SEAL, None, b"\x30\0\x02", false),
    ("log-pending-payload", "import.log", PATCH | SEAL, None, b"\x30\0\x03", true),
    ("anchor-39-bytes", "anchor", 0, None, &[0; 39], false),
    ("anchor-other-root", "anchor", PATCH, None, b"\0\0\x01", false),
    ("anchor-other-epoch", "anchor", PATCH, None, b"\x20\0\xff", true),
];

fn selector(kind: &str, bits: u8) -> u8 {
    let mut kinds = (0..STORE_KINDS as u8).filter(|at| store_kind(*at) == kind);
    kinds.next().expect("a kind of store_values") | bits
}

/// `(name, kind, key byte)` of each valid row and file.
pub fn valid_store_rows() -> Vec<(String, &'static str, Option<u8>)> {
    let kinds = (0..).zip(STORE_ROWS);
    kinds
        .flat_map(|(at, rows)| {
            let kind = store_kind(at);
            let keys = match rows {
                0 => vec![None],
                rows => (0..rows).map(Some).collect(),
            };
            keys.into_iter().map(move |key| match key {
                None => (format!("valid-{kind}"), kind, key),
                Some(row) => (format!("valid-{kind}-{row}"), kind, key),
            })
        })
        .collect()
}

pub fn all(seeds: &mut Vec<Seed>) {
    let mut push = |name: String, kind, bits, key: Option<u8>, rest: &[u8]| {
        let mut bytes = vec![selector(kind, bits)];
        bytes.extend(key);
        bytes.extend_from_slice(rest);
        seeds.push(Seed {
            target: "store_values",
            slow: false,
            name,
            bytes,
        });
    };
    for (name, kind, key) in valid_store_rows() {
        push(name, kind, PATCH, key, &[]);
    }
    for (name, kind, bits, key, rest, _) in STORE_CASES {
        push((*name).to_owned(), *kind, *bits, *key, rest);
    }
}

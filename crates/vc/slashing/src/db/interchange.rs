//! EIP-3076 interchange import/export and genesis validators root metadata.
//!
//! Pure code motion from the former monolithic `db` module (E2 part 2).

use std::collections::HashSet;

use common_metrics::Histogram;
use rusqlite::{OptionalExtension, TransactionBehavior};

use observability::logging::TruncatedPubkey;
use observability::pubkey::CanonicalPubkey;

use super::watermarks::{read_watermark, WatermarkKind};
use eth_types::canonical::pubkey_hex::{parse_pubkey_hex, PubkeyHex};

use super::{
    canonical_root_from_digits, normalize_pubkey, root_hex_digits, to_sql_i64, SlashingDb,
};
use crate::error::SlashingError;
use crate::types::{
    InterchangeAttestation, InterchangeBlock, InterchangeFormat, InterchangeMetadata,
    SignedAttestation, SignedBlock, ValidatorRecord,
};
use eth_types::{Epoch, Root, Slot};

fn wire_attestation(attestation: SignedAttestation) -> InterchangeAttestation {
    InterchangeAttestation {
        source_epoch: attestation.source_epoch.to_string(),
        target_epoch: attestation.target_epoch.to_string(),
        signing_root: attestation.signing_root.map(String::from),
    }
}

fn wire_block(block: SignedBlock) -> InterchangeBlock {
    InterchangeBlock {
        slot: block.slot.to_string(),
        signing_root: block.signing_root.map(String::from),
    }
}

/// Records elapsed milliseconds into `histogram` on drop, unless disarmed.
///
/// `observe_now` samples immediately so a later drop does not sample twice.
struct ImportElapsedMs<'a> {
    start: std::time::Instant,
    histogram: &'a Histogram,
    armed: bool,
}

impl<'a> ImportElapsedMs<'a> {
    fn start(histogram: &'a Histogram) -> Self {
        Self { start: std::time::Instant::now(), histogram, armed: true }
    }

    fn observe_now(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let ms = self.start.elapsed().as_secs_f64() * 1000.0;
        self.histogram.observe(ms);
    }
}

impl Drop for ImportElapsedMs<'_> {
    fn drop(&mut self) {
        self.observe_now();
    }
}

// Test-only pause after the GVR check and before `import` takes `conn`.
// A successful genesis-validators-root check cannot be made slow: the wire
// value is 32 bytes. The pause stands in for that pre-lock work so a test
// can show the hold sample excludes it. Production builds omit it.
#[cfg(any(test, feature = "test-utils"))]
thread_local! {
    static IMPORT_PRE_LOCK_PAUSE: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// Fixed point of the attestation rows, plus the clamped export floor.
///
/// `pre_clamp_target` is the fixed point before `T* = max(T*, S*)`. The
/// synthetic record uses `(source_bound, target_bound)` with
/// `target_bound = max(pre_clamp_target, source_bound)`. Rows with
/// `target > pre_clamp_target` are still emitted: the clamp never drops a
/// row the unclamped fixed point would have kept.
struct SyntheticBounds {
    source_bound: Epoch,
    pre_clamp_target: Epoch,
    target_bound: Epoch,
}

/// Infallible fixed point. A two-sided `S* > T*` becomes `(S*, S*)`.
fn attestation_synthetic_bounds(
    rows: &[(Epoch, Epoch)],
    source_wm: Epoch,
    target_wm: Epoch,
) -> SyntheticBounds {
    let mut pre_clamp_target = target_wm;
    let mut source_bound;
    loop {
        source_bound = source_wm;
        for &(source, target) in rows {
            if target <= pre_clamp_target {
                source_bound = source_bound.max(source);
            }
        }
        let mut raised: Option<Epoch> = None;
        for &(source, target) in rows {
            if target > pre_clamp_target && source < source_bound {
                raised = Some(raised.map_or(target, |current| current.max(target)));
            }
        }
        match raised {
            Some(next) => pre_clamp_target = next,
            None => break,
        }
    }
    SyntheticBounds {
        source_bound,
        pre_clamp_target,
        target_bound: pre_clamp_target.max(source_bound),
    }
}

fn export_validator(
    conn: &rusqlite::Connection,
    pubkey: String,
) -> Result<(ValidatorRecord, u64), SlashingError> {
    let attestations = SlashingDb::read_attestations(conn, &pubkey)?;
    let blocks = SlashingDb::read_blocks(conn, &pubkey)?;
    let source_wm = read_watermark(conn, &pubkey, WatermarkKind::AttestationSource)?;
    let target_wm = read_watermark(conn, &pubkey, WatermarkKind::AttestationTarget)?;
    let block_wm = read_watermark(conn, &pubkey, WatermarkKind::Block)?;

    let mut synthetics = 0u64;
    let signed_attestations = match (source_wm, target_wm) {
        (None, None) => attestations.into_iter().map(wire_attestation).collect(),
        (Some(source_wm), Some(target_wm)) => {
            let rows: Vec<(Epoch, Epoch)> =
                attestations.iter().map(|att| (att.source_epoch, att.target_epoch)).collect();
            let bounds = attestation_synthetic_bounds(&rows, source_wm, target_wm);
            synthetics += 1;
            let mut out = Vec::with_capacity(1 + attestations.len());
            out.push(InterchangeAttestation {
                source_epoch: bounds.source_bound.to_string(),
                target_epoch: bounds.target_bound.to_string(),
                signing_root: None,
            });
            // Pre-clamp target: a row between `T*` and `max(T*, S*)` is still emitted.
            for attestation in attestations {
                if attestation.target_epoch > bounds.pre_clamp_target {
                    out.push(wire_attestation(attestation));
                }
            }
            out
        }
        (source_wm, target_wm) => {
            return Err(SlashingError::UnrepresentableFloor {
                pubkey,
                source_bound: source_wm.unwrap_or(0),
                target_bound: target_wm.unwrap_or(0),
            });
        }
    };

    let signed_blocks = if let Some(slot_wm) = block_wm {
        synthetics += 1;
        let mut out = Vec::with_capacity(1 + blocks.len());
        out.push(InterchangeBlock { slot: slot_wm.to_string(), signing_root: None });
        for block in blocks {
            if block.slot > slot_wm {
                out.push(wire_block(block));
            }
        }
        out
    } else {
        blocks.into_iter().map(wire_block).collect()
    };

    Ok((ValidatorRecord { pubkey, signed_blocks, signed_attestations }, synthetics))
}

/// An empty record has no rows and no watermarks.
///
/// `export_validator` copies every row when the matching watermark is absent
/// and emits a synthetic floor whenever a watermark is present. Both lists
/// empty is therefore "nothing to protect", not a pruned key.
fn record_has_history(record: &ValidatorRecord) -> bool {
    !record.signed_attestations.is_empty() || !record.signed_blocks.is_empty()
}

/// Which history table [`SlashingDb::history_row_count`] counts.
///
/// The table name is this enum, never a caller string.
#[derive(Clone, Copy)]
enum HistoryTable {
    Attestations,
    Blocks,
}

impl HistoryTable {
    fn name(self) -> &'static str {
        match self {
            Self::Attestations => "attestations",
            Self::Blocks => "blocks",
        }
    }
}

/// The canonical form of each requested key, without duplicates, in first-seen order.
///
/// A text that is not 48 bytes of hex is [`SlashingError::InvalidPubkey`].
fn requested_pubkeys(pubkeys: &[String]) -> Result<Vec<String>, SlashingError> {
    let mut seen = HashSet::with_capacity(pubkeys.len());
    let mut requested = Vec::with_capacity(pubkeys.len());
    for pubkey in pubkeys {
        let parsed = eth_types::canonical::pubkey_hex::parse_pubkey_hex(pubkey)
            .map_err(|_| SlashingError::InvalidPubkey("not 48 bytes of hex"))?;
        let canonical = format!("0x{}", hex::encode(parsed.as_bytes()));
        if seen.insert(canonical.clone()) {
            requested.push(canonical);
        }
    }
    Ok(requested)
}

/// Most pubkeys that one `COUNT(*)` statement binds.
///
/// 999 is the SQLite variable limit before 3.32. The bundled build allows
/// 32,766, so each chunk is far below it. A 10 MiB DELETE body holds about
/// 32,700 keys.
const COUNT_CHUNK: usize = 999;

/// `COUNT(*)` for `pubkeys` in one history table.
///
/// `pubkeys` is deduped by the caller. Each chunk of [`COUNT_CHUNK`] keys is
/// one statement on the same `conn`, and the chunk counts are added with
/// saturating arithmetic. Placeholders are bound, not interpolated.
fn count_rows_for_pubkeys(
    conn: &rusqlite::Connection,
    table: HistoryTable,
    pubkeys: &[String],
) -> Result<usize, SlashingError> {
    pubkeys.chunks(COUNT_CHUNK).try_fold(0usize, |total, chunk| {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT COUNT(*) FROM {} WHERE pubkey IN ({placeholders})", table.name());
        let count: i64 =
            conn.query_row(&sql, rusqlite::params_from_iter(chunk.iter()), |row| row.get(0))?;
        Ok(total.saturating_add(usize_from_sql_count(count)?))
    })
}

/// A `COUNT(*)` is never negative. A negative value is a broken driver, not
/// an empty history.
fn usize_from_sql_count(count: i64) -> Result<usize, SlashingError> {
    let non_negative = u64::try_from(count)
        .map_err(|_| SlashingError::InternalInvariant("history row count was negative"))?;
    Ok(usize::try_from(non_negative).unwrap_or(usize::MAX))
}

fn saturating_history_rows(attestations: usize, blocks: usize) -> usize {
    attestations.saturating_add(blocks)
}

/// One attestation row parsed before the connection is taken.
struct ParsedAttestation {
    source_epoch: Epoch,
    target_epoch: Epoch,
    signing_root: Option<String>,
}

/// One block row parsed before the connection is taken.
struct ParsedBlock {
    slot: Slot,
    signing_root: Option<String>,
}

/// One interchange validator, parsed before `conn.lock()`.
///
/// Carries the normalised pubkey, the per-row attestations and blocks, and the
/// `max_source` / `max_target` / `max_slot` maxima used for raise-only watermarks.
struct ParsedValidator {
    pubkey: CanonicalPubkey,
    attestations: Vec<ParsedAttestation>,
    blocks: Vec<ParsedBlock>,
    max_source: Option<Epoch>,
    max_target: Option<Epoch>,
    max_slot: Option<Slot>,
}

const INSERT_ATTESTATION_SQL: &str = "\
INSERT INTO attestations \
(client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root) \
SELECT 'local-vc', ?1, ?2, ?3, ?4, ?5 \
WHERE NOT EXISTS ( \
SELECT 1 FROM attestations WHERE pubkey = ?1 AND target_epoch = ?3 \
)";

const INSERT_BLOCK_SQL: &str = "\
INSERT INTO blocks \
(client_cn, pubkey, slot, signing_root, genesis_validators_root) \
SELECT 'local-vc', ?1, ?2, ?3, ?4 \
WHERE NOT EXISTS ( \
SELECT 1 FROM blocks WHERE pubkey = ?1 AND slot = ?2 \
)";

/// The slot or epoch in `text`, for the `field` of `record`.
///
/// A text that is not a `u64`, or a value above `i64::MAX`, is
/// [`SlashingError::InvalidInterchangeFormat`]. The error names the record, the
/// field and the reason, and holds no character of the text.
fn parse_in_range(
    text: &str,
    field: &'static str,
    record: impl FnOnce() -> String,
) -> Result<u64, SlashingError> {
    let reason = match text.parse::<u64>() {
        Ok(value) if to_sql_i64(value, field).is_ok() => return Ok(value),
        Ok(_) => "is above i64::MAX",
        Err(_) => "is not a number",
    };
    Err(SlashingError::InvalidInterchangeFormat(format!("{}: {field} {reason}", record())))
}

/// The canonical pubkey of record `data[index]`.
///
/// A text that is not 48 bytes of hex is [`SlashingError::InvalidInterchangeFormat`].
/// The error gives the length of the text, not its characters.
fn checked_pubkey(index: usize, text: &str) -> Result<PubkeyHex, SlashingError> {
    parse_pubkey_hex(text).map_err(|_| {
        SlashingError::InvalidInterchangeFormat(format!(
            "data[{index}]: pubkey is not 48 bytes of hex ({} characters)",
            text.chars().count()
        ))
    })
}

/// The hex digits of a `signing_root`, or `None` when the record has no root.
///
/// A root that is not 32 bytes of hex is [`SlashingError::InvalidInterchangeFormat`].
/// The error names the record and gives the length of the root, not its characters.
fn checked_signing_root(
    root: Option<&str>,
    record: impl FnOnce() -> String,
) -> Result<Option<&str>, SlashingError> {
    let Some(root) = root else {
        return Ok(None);
    };
    root_hex_digits(root).map(Some).ok_or_else(|| {
        SlashingError::InvalidInterchangeFormat(format!(
            "{}: signing_root is not 32 bytes of hex ({} characters)",
            record(),
            root.chars().count()
        ))
    })
}

fn canonical_pubkey_hex(pubkey: &PubkeyHex) -> String {
    format!("0x{}", hex::encode(pubkey.as_bytes()))
}

/// Check one validator of an interchange in import order, before `conn.lock()`.
///
/// The pubkey comes first, then each attestation (`source_epoch`, `target_epoch`,
/// `signing_root`), then each block (`slot`, `signing_root`). `on_attestation` and
/// `on_block` get each checked record, with the hex digits of its root.
/// [`SlashingDb::validate_interchange_ranges`] and [`parse_interchange`] both use
/// this function, so the pre-check refuses what the import refuses.
fn check_validator<'a>(
    index: usize,
    validator: &'a ValidatorRecord,
    mut on_attestation: impl FnMut(Epoch, Epoch, Option<&'a str>),
    mut on_block: impl FnMut(Slot, Option<&'a str>),
) -> Result<PubkeyHex, SlashingError> {
    let pubkey = checked_pubkey(index, &validator.pubkey)?;
    let shown = || TruncatedPubkey::new(&canonical_pubkey_hex(&pubkey)).to_string();
    for (position, attestation) in validator.signed_attestations.iter().enumerate() {
        let record = || format!("data[{index}] {} signed_attestations[{position}]", shown());
        let source_epoch = parse_in_range(&attestation.source_epoch, "source_epoch", record)?;
        let target_epoch = parse_in_range(&attestation.target_epoch, "target_epoch", record)?;
        let root = checked_signing_root(attestation.signing_root.as_deref(), || {
            format!(
                "data[{index}] {} signed_attestations[{position}] \
                 (source_epoch {source_epoch}, target_epoch {target_epoch})",
                shown()
            )
        })?;
        on_attestation(source_epoch, target_epoch, root);
    }
    for (position, block) in validator.signed_blocks.iter().enumerate() {
        let slot = parse_in_range(&block.slot, "slot", || {
            format!("data[{index}] {} signed_blocks[{position}]", shown())
        })?;
        let root = checked_signing_root(block.signing_root.as_deref(), || {
            format!("data[{index}] {} signed_blocks[{position}] (slot {slot})", shown())
        })?;
        on_block(slot, root);
    }
    Ok(pubkey)
}

/// Parse pubkeys, numeric fields and signing roots before `import` takes `conn`.
///
/// A pubkey that is not 48 bytes of hex, a malformed `source_epoch`,
/// `target_epoch`, or `slot`, or a `signing_root` that is not 32 bytes of hex
/// returns `Err` here. The caller does not lock the database for that file.
/// Each pubkey and root comes out in the canonical form of schema v4. The
/// format-version check and the genesis-validators-root check stay in `import`,
/// ahead of this function.
fn parse_interchange(
    interchange: &InterchangeFormat,
) -> Result<Vec<ParsedValidator>, SlashingError> {
    let mut parsed = Vec::with_capacity(interchange.data.len());
    for (index, validator) in interchange.data.iter().enumerate() {
        let mut attestations = Vec::with_capacity(validator.signed_attestations.len());
        let mut blocks = Vec::with_capacity(validator.signed_blocks.len());
        let pubkey = check_validator(
            index,
            validator,
            |source_epoch, target_epoch, root| {
                attestations.push(ParsedAttestation {
                    source_epoch,
                    target_epoch,
                    signing_root: root.map(canonical_root_from_digits),
                });
            },
            |slot, root| {
                blocks
                    .push(ParsedBlock { slot, signing_root: root.map(canonical_root_from_digits) });
            },
        )?;
        let max_source = attestations.iter().map(|att| att.source_epoch).max();
        let max_target = attestations.iter().map(|att| att.target_epoch).max();
        let max_slot = blocks.iter().map(|block| block.slot).max();
        parsed.push(ParsedValidator {
            pubkey: normalize_pubkey(&canonical_pubkey_hex(&pubkey))?,
            attestations,
            blocks,
            max_source,
            max_target,
            max_slot,
        });
    }
    Ok(parsed)
}

impl SlashingDb {
    /// Parse a hex string (with or without `0x` prefix) into a `Root`.
    ///
    /// Delegates length/prefix/hex validation to
    /// [`eth_types::canonical::gvr_hex::parse_gvr_hex`], then rejects the all-zeros
    /// builder-registration sentinel (slashing-specific policy, not in eth-types).
    ///
    /// Returns `SlashingError::InvalidInterchangeFormat` if the string is not
    /// valid hex, not exactly 32 bytes, or all zeros.
    pub(crate) fn parse_gvr_hex(s: &str) -> Result<Root, SlashingError> {
        use eth_types::canonical::{gvr_hex, ParseError};
        let root = gvr_hex::parse_gvr_hex(s).map_err(|e| {
            let msg = match e {
                ParseError::DoublePrefix => {
                    "genesis_validators_root has double 0x prefix".to_string()
                }
                ParseError::InvalidHex(detail) => {
                    format!("genesis_validators_root is not valid hex: {detail}")
                }
                ParseError::InvalidLength { expected, got } => {
                    format!("genesis_validators_root must be exactly {expected} bytes, got {got}")
                }
            };
            SlashingError::InvalidInterchangeFormat(msg)
        })?;
        // All-zeros is the builder-registration sentinel and never a real chain
        // identifier. Reject it to catch operator misconfiguration.
        if root == [0u8; 32] {
            return Err(SlashingError::InvalidInterchangeFormat(
                "genesis_validators_root must not be all zeros".to_string(),
            ));
        }
        Ok(root)
    }

    /// Read `metadata.genesis_validators_root` from the DB (acquires the mutex).
    ///
    /// Returns `Ok(None)` if no row is present (backward compat: skip the check).
    /// Returns `Ok(Some(root))` if the row is present and parseable.
    pub(super) fn read_metadata_gvr(&self) -> Result<Option<Root>, SlashingError> {
        let conn = self.conn.lock();
        let hex_str: Option<String> = conn
            .query_row(
                "SELECT value FROM metadata WHERE key = 'genesis_validators_root'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match hex_str {
            None => Ok(None),
            Some(s) => Ok(Some(Self::parse_gvr_hex(&s)?)),
        }
    }

    /// Export all slashing-protection records as an EIP-3076 interchange.
    ///
    /// # Drop-and-synthesise
    ///
    /// Sub-watermark rows are not copied out. For each validator with
    /// attestation watermarks `(S_wm, T_wm)`, export derives a fixed point
    /// `(S*, T*)`: start at `T* = T_wm`, set `S*` to the max of `S_wm` and
    /// the sources of rows with `target <= T*`, and if any row has
    /// `target > T*` and `source < S*` raise `T*` to the largest such target
    /// and repeat. Rows with `target <= T*` are dropped and replaced by one
    /// synthetic attestation `{source: S*, target: max(T*, S*), signing_root: null}`.
    /// Rows with `target > T*` are kept. Block rows with `slot <= B_wm` are
    /// dropped and replaced by one synthetic block `{slot: B_wm, signing_root: null}`.
    ///
    /// Appending `(S_wm, T_wm)` beside the lower rows was rejected. Importers
    /// floor on the file's **minimum**, so a lower neighbour keeps that
    /// minimum below the watermark — the floor never travels — and the two
    /// records are a double vote or a surround inside the file.
    ///
    /// Only one of the two attestation watermarks fails the whole export with
    /// [`SlashingError::UnrepresentableFloor`]. No partial interchange is
    /// returned. A two-sided fixed point with `S* > T*` is exported as
    /// `(S*, max(T*, S*))`; rows above the pre-clamp target are still emitted.
    /// A validator with neither attestation watermark exports its attestation
    /// rows unchanged.
    ///
    /// The protection invariant is non-weakening: if this database would
    /// refuse a candidate, an EIP-3076 importer of the file refuses it too.
    /// Exported minima are at least the database watermarks, not necessarily
    /// equal to them.
    ///
    /// # Consistent-snapshot guarantee (KM-1/ADR-008)
    ///
    /// The lock on `self.conn` is acquired ONCE and held for the entire
    /// duration of the export — `read_all_pubkeys`, watermark reads,
    /// `read_attestations`, and `read_blocks` all operate on the
    /// already-borrowed `&Connection`. Because `parking_lot::Mutex` is NOT
    /// reentrant, calling the public getters from here would deadlock; the
    /// private `read_*` helpers avoid re-locking.
    ///
    /// Holding a single lock = no concurrent `seed_attestation` or
    /// `seed_block` write can interleave between the pubkey scan and the
    /// per-pubkey row reads, so the exported interchange is an atomic,
    /// consistent snapshot of the DB at the moment of the call.
    #[tracing::instrument(name = "slashing.db.export", skip_all)]
    pub fn export(
        &self,
        genesis_validators_root: &Root,
    ) -> Result<InterchangeFormat, SlashingError> {
        // KM-1/ADR-008: single held lock = consistent snapshot; no interleaved writes.
        let conn = self.conn.lock();

        let pubkeys = Self::read_all_pubkeys(&conn)?;

        let mut data = Vec::with_capacity(pubkeys.len());
        let mut synthetic_records = 0u64;
        for pubkey in pubkeys {
            let (record, synthetics) = export_validator(&conn, pubkey)?;
            synthetic_records += synthetics;
            data.push(record);
        }
        let result = self.finish_export(genesis_validators_root, data, synthetic_records);
        drop(conn);
        Ok(result)
    }

    /// Export slashing protection for `pubkeys` only.
    ///
    /// The second value lists the requested keys that had any row or any
    /// watermark, in first-seen order after `requested_pubkeys` dedup. A key
    /// with neither is an explicit empty record and is absent from that list.
    /// A watermark-only key is included: `export_validator` emits a synthetic
    /// floor for every watermark, so an empty record is exactly "no rows and
    /// no watermarks".
    ///
    /// Read-only. One `conn` lock covers every requested key, and
    /// `export_validator` runs only for those keys. An unrepresentable floor
    /// on a key that was not requested does not fail this call. A requested
    /// key that cannot be represented fails the whole call; no partial
    /// interchange is returned and the synthetic-record counter is unchanged.
    ///
    /// Watermarks and row epochs are compared in the `u64` domain. A legacy
    /// value stored as `i64::MIN` reads back as `2^63`. This function does not
    /// use a signed SQL `MAX` or `MIN` on those columns.
    ///
    /// A requested text that is not 48 bytes of hex fails the call.
    ///
    /// [`SlashingDb::export`] remains the whole-database export.
    #[tracing::instrument(name = "slashing.db.export_pubkeys", skip_all)]
    pub fn export_pubkeys(
        &self,
        genesis_validators_root: &Root,
        pubkeys: &[String],
    ) -> Result<(InterchangeFormat, Vec<String>), SlashingError> {
        let requested = requested_pubkeys(pubkeys)?;

        // Single held lock: the same consistent snapshot as [`Self::export`],
        // limited to the requested keys. Normalisation happens before the lock.
        let conn = self.conn.lock();
        let mut data = Vec::with_capacity(requested.len());
        let mut with_history = Vec::new();
        let mut synthetic_records = 0u64;
        for pubkey in requested {
            let (record, synthetics) = export_validator(&conn, pubkey)?;
            synthetic_records += synthetics;
            if record_has_history(&record) {
                with_history.push(record.pubkey.clone());
            }
            data.push(record);
        }
        let interchange = self.finish_export(genesis_validators_root, data, synthetic_records);
        drop(conn);
        Ok((interchange, with_history))
    }

    /// Count attestation and block rows for the deduped `pubkeys`.
    ///
    /// The admission estimate for a DELETE export. Watermark-only keys add
    /// nothing: a watermark is not a history row. An empty request is `0`
    /// and does not take `conn`.
    ///
    /// One `conn` hold covers both counts. The totals are added with
    /// saturating arithmetic. This function does not read slot or epoch
    /// values, so a legacy `i64::MIN` row (meaning `2^63`) is still a row.
    /// A query error is `Err`, never `Ok(0)`. So is a requested text that is
    /// not 48 bytes of hex.
    #[tracing::instrument(name = "slashing.db.history_row_count", skip_all)]
    pub fn history_row_count(&self, pubkeys: &[String]) -> Result<usize, SlashingError> {
        let requested = requested_pubkeys(pubkeys)?;
        if requested.is_empty() {
            return Ok(0);
        }

        let conn = self.conn.lock();
        let attestations = count_rows_for_pubkeys(&conn, HistoryTable::Attestations, &requested)?;
        let blocks = count_rows_for_pubkeys(&conn, HistoryTable::Blocks, &requested)?;
        drop(conn);
        Ok(saturating_history_rows(attestations, blocks))
    }

    /// Increment the synthetic counter only after every validator succeeded.
    fn finish_export(
        &self,
        genesis_validators_root: &Root,
        data: Vec<ValidatorRecord>,
        synthetic_records: u64,
    ) -> InterchangeFormat {
        if synthetic_records > 0 {
            self.metrics.export_synthetic_records.inc_by(synthetic_records);
        }

        let record_count = data.len();
        // Always emit canonical 0x+lowercase hex (RF3-18) so re-import compares
        // cleanly against any accepted encoding of the same Root.
        let gvr_hex = Self::root_to_hex(genesis_validators_root);
        let result = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: gvr_hex,
            },
            data,
        };
        tracing::info!(
            record_count,
            path = self.path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "slashing DB export completed"
        );
        result
    }

    /// Version and genesis-validators-root checks, with no connection lock.
    ///
    /// [`Self::import`] calls this before it parses rows or takes `conn`.
    /// Callers that admit an import into a slot window run it first so a
    /// rejected file does not wait for that window.
    pub fn validate_interchange_metadata(
        interchange: &InterchangeFormat,
        expected_genesis_validators_root: &Root,
    ) -> Result<(), SlashingError> {
        if interchange.metadata.interchange_format_version != "5" {
            return Err(SlashingError::InvalidInterchangeFormat(format!(
                "unsupported interchange_format_version: expected \"5\", got \"{}\"",
                interchange.metadata.interchange_format_version
            )));
        }

        // RF3-18: byte-based metadata compare — bare hex, 0x-prefixed, and mixed-case
        // encodings of the same 32-byte root must not spuriously reject a valid import.
        // Use eth-types parse (no all-zeros policy) so interchange wire forms stay open;
        // row storage always uses the caller's typed Root in canonical form.
        let expected_hex = Self::root_to_hex(expected_genesis_validators_root);
        let actual_root = match eth_types::canonical::gvr_hex::parse_gvr_hex(
            &interchange.metadata.genesis_validators_root,
        ) {
            Ok(root) => root,
            Err(_) => {
                return Err(SlashingError::GenesisValidatorsRootMismatch {
                    expected: expected_hex,
                    actual: interchange.metadata.genesis_validators_root.clone(),
                });
            }
        };
        if actual_root != *expected_genesis_validators_root {
            return Err(SlashingError::GenesisValidatorsRootMismatch {
                expected: expected_hex,
                actual: interchange.metadata.genesis_validators_root.clone(),
            });
        }
        Ok(())
    }

    /// Pubkey, range and `signing_root` check of every record in `interchange`, with
    /// no connection lock.
    ///
    /// Same checks as [`Self::import`], in the same order, and it keeps no parsed
    /// record. A slot or epoch that is not a number or is above `i64::MAX`, a pubkey
    /// that is not 48 bytes of hex, or a `signing_root` that is not 32 bytes of hex
    /// is [`SlashingError::InvalidInterchangeFormat`]. The error names the record and
    /// holds no character of the refused text. Callers that admit an import into a
    /// slot window run this before admission so a rejected file does not wait.
    pub fn validate_interchange_ranges(
        interchange: &InterchangeFormat,
    ) -> Result<(), SlashingError> {
        for (index, validator) in interchange.data.iter().enumerate() {
            check_validator(index, validator, |_, _, _| {}, |_, _| {})?;
        }
        Ok(())
    }

    #[tracing::instrument(name = "slashing.db.import", skip_all)]
    /// Import an EIP-3076 interchange into the history tables and raise per-pubkey
    /// watermarks to the interchange maxima.
    ///
    /// # Watermarks (RF2-12 / B5)
    ///
    /// For each validator in the interchange, after inserting rows:
    /// - block watermark ← `MAX(signed_blocks.slot)`
    /// - attestation watermarks ← `(MAX(source_epoch), max(MAX(target_epoch), MAX(source_epoch), stored S*))`
    ///
    /// The target raise uses the source watermark stored after that source
    /// update, so an incoming file whose maxima are both below a stored source
    /// still leaves `T* >= S*`. A stored watermark that does not fit in `i64`
    /// (a legacy wrapped source) fails the import closed and rolls the
    /// transaction back. A negative stored value is not replaced.
    ///
    /// Watermark updates are **raise-only** and share the same transaction as the
    /// row inserts: a partial import cannot leave watermarks ahead of rows, and
    /// re-importing an older (lower-maxima) interchange **does not lower**
    /// a non-negative watermark and **does not fail** that import (EIP-3076
    /// import is additive; `WatermarkLowered` is reserved for the explicit
    /// `set_*_watermark` APIs). A legacy wrapped source is the exception
    /// above: representing it as the new target fails the import closed.
    ///
    /// A `WHERE NOT EXISTS` conflict drops the row and still raises the watermark
    /// from the parsed maxima. An audit table for those drops was rejected: no
    /// schema migration; the drop is a `warn` plus `rvc_slashing_import_conflicts_total`.
    ///
    /// # Metrics
    ///
    /// `rvc_slashing_import_duration_ms` is the whole call.
    /// `rvc_slashing_import_conn_hold_ms` is `conn.lock()` through `COMMIT`
    /// (one sample on rollback after the lock is taken; none if the call
    /// returns before the lock). Numeric fields and signing roots are parsed by
    /// `parse_interchange` before the lock.
    ///
    /// # Signing roots
    ///
    /// Each `signing_root` is stored in the canonical form of schema v4 (`0x` +
    /// lowercase hex). A root that is not 32 bytes of hex refuses the whole file
    /// with [`SlashingError::InvalidInterchangeFormat`], which names the record.
    pub fn import(
        &self,
        interchange: &InterchangeFormat,
        expected_genesis_validators_root: &Root,
    ) -> Result<(), SlashingError> {
        let _duration = ImportElapsedMs::start(&self.metrics.import_duration_ms);
        Self::validate_interchange_metadata(interchange, expected_genesis_validators_root)?;

        // Canonical 0x+lowercase for every imported row so the v3 unique index
        // (pubkey, genesis_validators_root, slot/target_epoch) matches runtime
        // inserts that also go through root_to_hex (RF3-18).  SQLite treats NULL
        // as DISTINCT, so a NULL gvr would bypass the index silently.
        let gvr_hex = Self::root_to_hex(expected_genesis_validators_root);
        let parsed = parse_interchange(interchange)?;

        #[cfg(any(test, feature = "test-utils"))]
        if let Some(pause) = IMPORT_PRE_LOCK_PAUSE.with(std::cell::Cell::get) {
            std::thread::sleep(pause);
        }

        let mut hold = ImportElapsedMs::start(&self.metrics.import_conn_hold_ms);
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        {
            let mut insert_attestation = tx.prepare_cached(INSERT_ATTESTATION_SQL)?;
            let mut insert_block = tx.prepare_cached(INSERT_BLOCK_SQL)?;
            let mut raise_watermark =
                tx.prepare_cached(super::watermarks::RAISE_WATERMARK_MAX_SQL)?;

            for validator in &parsed {
                let pubkey = validator.pubkey.as_ref();
                for attestation in &validator.attestations {
                    let inserted = insert_attestation.execute((
                        pubkey,
                        to_sql_i64(attestation.source_epoch, "source_epoch")?,
                        to_sql_i64(attestation.target_epoch, "target_epoch")?,
                        &attestation.signing_root,
                        &gvr_hex,
                    ))?;
                    if inserted == 0 {
                        tracing::warn!(
                            pubkey = %TruncatedPubkey::new(pubkey),
                            source_epoch = attestation.source_epoch,
                            target_epoch = attestation.target_epoch,
                            "dropped conflicting interchange attestation (source, target)=({}, {}); watermark still raised",
                            attestation.source_epoch,
                            attestation.target_epoch
                        );
                        self.metrics.import_conflicts.inc();
                    }
                }

                for block in &validator.blocks {
                    let inserted = insert_block.execute((
                        pubkey,
                        to_sql_i64(block.slot, "slot")?,
                        &block.signing_root,
                        &gvr_hex,
                    ))?;
                    if inserted == 0 {
                        tracing::warn!(
                            pubkey = %TruncatedPubkey::new(pubkey),
                            slot = block.slot,
                            "dropped conflicting interchange block slot={}",
                            block.slot
                        );
                        self.metrics.import_conflicts.inc();
                    }
                }

                // Raise watermarks from this interchange's maxima (same transaction).
                // Raise-only SQL: re-import of older maxima is a silent no-op.
                if let Some(slot) = validator.max_slot {
                    raise_watermark.execute((
                        pubkey,
                        WatermarkKind::Block.as_sql_str(),
                        to_sql_i64(slot, "slot")?,
                    ))?;
                }
                if let (Some(source), Some(target)) = (validator.max_source, validator.max_target) {
                    raise_watermark.execute((
                        pubkey,
                        WatermarkKind::AttestationSource.as_sql_str(),
                        to_sql_i64(source, "source_epoch")?,
                    ))?;
                    // Same prepared statement. Target is at least the source, so
                    // an interchange with S > T cannot leave the watermarks inverted.
                    raise_watermark.execute((
                        pubkey,
                        WatermarkKind::AttestationTarget.as_sql_str(),
                        to_sql_i64(target.max(source), "target_epoch")?,
                    ))?;
                    // Stored S* can sit above both incoming maxima. Raise T*
                    // to that source in this transaction. `read_watermark`
                    // returns the unsigned view, so a wrapped source does not
                    // fit in `i64` and this fails closed instead of leaving
                    // `T* < S*`. The upsert keeps a negative stored target.
                    let stored_source = super::watermarks::read_watermark(
                        &tx,
                        pubkey,
                        WatermarkKind::AttestationSource,
                    )?
                    .ok_or(SlashingError::InternalInvariant(
                        "attestation source watermark missing after raise",
                    ))?;
                    super::watermarks::raise_watermark_max(
                        &tx,
                        pubkey,
                        WatermarkKind::AttestationTarget,
                        stored_source,
                    )?;
                }
            }
        }

        tx.commit()?;
        hold.observe_now();
        let record_count = interchange.data.len();
        tracing::info!(
            record_count,
            path = self.path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "slashing DB import completed"
        );
        Ok(())
    }

    /// Pause after the GVR check and before `import` takes `conn`, on this thread.
    ///
    /// # Test-only
    ///
    /// Production builds omit the pause. Pass `None` to clear it. `import` is
    /// synchronous, so the pause applies to imports on the calling thread.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_import_pre_lock_pause_for_test(pause: Option<std::time::Duration>) {
        IMPORT_PRE_LOCK_PAUSE.with(|cell| cell.set(pause));
    }

    /// Read the stored genesis validators root from the metadata table.
    pub fn genesis_validators_root(&self) -> Result<Option<String>, SlashingError> {
        let conn = self.conn.lock();
        let result: Option<String> = conn
            .query_row(
                "SELECT value FROM metadata WHERE key = 'genesis_validators_root'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(result)
    }

    /// Whether an attestation or a block record holds `root`.
    ///
    /// A signing request stores the root of its chain in the record, but does
    /// not pin the database. Legacy bare and upper-case hex also match.
    pub fn records_hold_genesis_validators_root(&self, root: &Root) -> Result<bool, SlashingError> {
        let canonical_hex = Self::root_to_hex(root);
        let conn = self.conn.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM attestations WHERE lower(genesis_validators_root) IN (?1, ?2)
                 UNION ALL
                 SELECT 1 FROM blocks WHERE lower(genesis_validators_root) IN (?1, ?2)
                 LIMIT 1",
                [canonical_hex.as_str(), &canonical_hex[2..]],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Store the genesis validators root in the metadata table.
    ///
    /// Comparison is **byte-based** (RF3-17): bare hex, `0x`-prefixed, and mixed-case
    /// hex that decode to the same 32 bytes are treated as the same chain. On first
    /// insert the value is written in canonical form (`0x` + lowercase hex). On a
    /// match against a non-canonical stored form, the row is rewritten to canonical
    /// in the same transaction (one-time upgrade compatibility).
    ///
    /// Takes a typed [`Root`] (RF3-18). All-zeros is rejected (builder-registration
    /// sentinel, not a real chain id).
    pub fn set_genesis_validators_root(&self, root: &Root) -> Result<(), SlashingError> {
        self.store_genesis_validators_root(root, false)
    }

    /// The random id of this database. The first call creates it.
    ///
    /// The id stays with the database file. An EIP-3076 export does not carry
    /// it, so a database that got its history from an interchange import has a
    /// different id.
    pub fn instance_id(&self) -> Result<String, SlashingError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR IGNORE INTO metadata (key, value)
             VALUES ('instance_id', lower(hex(randomblob(16))))",
            [],
        )?;
        Ok(conn.query_row("SELECT value FROM metadata WHERE key = 'instance_id'", [], |row| {
            row.get(0)
        })?)
    }

    fn store_genesis_validators_root(
        &self,
        root: &Root,
        check_records: bool,
    ) -> Result<(), SlashingError> {
        // All-zeros is the builder-registration sentinel and never a real chain
        // identifier. Reject it to catch operator misconfiguration.
        if *root == [0u8; 32] {
            return Err(SlashingError::InvalidInterchangeFormat(
                "genesis_validators_root must not be all zeros".to_string(),
            ));
        }
        let canonical_hex = Self::root_to_hex(root);

        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key = 'genesis_validators_root'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(stored) => {
                let stored_root = Self::parse_gvr_hex(&stored)?;
                if stored_root != *root {
                    return Err(SlashingError::GenesisValidatorsRootMismatch {
                        expected: stored,
                        actual: canonical_hex,
                    });
                }
                // Same chain: normalise legacy bare/mixed-case metadata to canonical.
                if stored != canonical_hex {
                    tx.execute(
                        "UPDATE metadata SET value = ?1 WHERE key = 'genesis_validators_root'",
                        [&canonical_hex],
                    )?;
                }
            }
            None => {
                let foreign: Option<Option<String>> = if check_records {
                    tx.query_row(
                        "SELECT genesis_validators_root FROM attestations
                         WHERE genesis_validators_root IS NULL
                            OR lower(genesis_validators_root) NOT IN (?1, ?2)
                         UNION ALL
                         SELECT genesis_validators_root FROM blocks
                         WHERE genesis_validators_root IS NULL
                            OR lower(genesis_validators_root) NOT IN (?1, ?2)
                         LIMIT 1",
                        [canonical_hex.as_str(), &canonical_hex[2..]],
                        |row| row.get(0),
                    )
                    .optional()?
                } else {
                    None
                };
                if let Some(record_root) = foreign {
                    return Err(SlashingError::GenesisValidatorsRootMismatch {
                        expected: record_root.unwrap_or_else(|| "a record without a root".into()),
                        actual: canonical_hex,
                    });
                }
                tx.execute(
                    "INSERT INTO metadata (key, value) VALUES ('genesis_validators_root', ?1)",
                    [&canonical_hex],
                )?;
            }
        }
        tx.commit()?;
        let _ = self.gvr_cache.set(*root);
        Ok(())
    }

    /// Fill the cache that [`Self::check_chain`] reads.
    pub(super) fn load_chain(&self) -> Result<(), SlashingError> {
        if let Some(root) = self.read_metadata_gvr()? {
            let _ = self.gvr_cache.set(root);
        }
        Ok(())
    }

    /// [`Self::set_genesis_validators_root`] for a database that can have records but no root.
    ///
    /// Refuses the root if a record belongs to another chain, or to none.
    pub fn pin_genesis_validators_root(&self, root: &Root) -> Result<(), SlashingError> {
        self.store_genesis_validators_root(root, true)
    }

    /// Refuse a request for another chain than the pinned one.
    ///
    /// Takes no lock: it uses the root that was read on open, or stored since then.
    pub fn check_chain(&self, gvr: &Root) -> Result<(), SlashingError> {
        match self.gvr_cache.get() {
            Some(pinned) if pinned != gvr => {
                Err(SlashingError::GenesisRootMismatch { expected: *pinned, got: *gvr })
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{SignedAttestation, SignedBlock};
    use tempfile::tempdir;

    const TEST_GVR: Root = [0u8; 32];

    /// Non-zero chain GVR used by import/export/set tests (RF3-18 typed API).
    const CHAIN_GVR_HEX: &str =
        "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

    fn chain_gvr() -> Root {
        gvr_from_hex(CHAIN_GVR_HEX)
    }

    /// A 32-byte signing root in the canonical form, every byte `byte`.
    fn root(byte: &str) -> String {
        format!("0x{}", byte.repeat(32))
    }

    fn gvr_from_hex(hex: &str) -> Root {
        let h = hex.strip_prefix("0x").unwrap_or(hex);
        let bytes = hex::decode(h).expect("valid hex");
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes);
        root
    }

    #[test]
    fn test_export_empty_db() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();

        let interchange = db.export(&genesis_root_bytes).expect("export should succeed");

        assert_eq!(interchange.metadata.interchange_format_version, "5");
        assert_eq!(interchange.metadata.genesis_validators_root, genesis_root);
        assert!(interchange.data.is_empty());
    }

    #[test]
    fn test_export_with_attestations() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root_bytes = chain_gvr();

        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";
        db.seed_attestation(pubkey, 100, 101, Some("0xabcd".to_string()), &TEST_GVR)
            .expect("record should succeed");
        db.seed_attestation(pubkey, 101, 102, None, &TEST_GVR).expect("record should succeed");

        let interchange = db.export(&genesis_root_bytes).expect("export should succeed");

        assert_eq!(interchange.data.len(), 1);
        let validator = &interchange.data[0];
        assert_eq!(validator.pubkey, pubkey);
        assert_eq!(validator.signed_attestations.len(), 2);
        assert_eq!(validator.signed_attestations[0].source_epoch, "100");
        assert_eq!(validator.signed_attestations[0].target_epoch, "101");
        assert_eq!(validator.signed_attestations[0].signing_root, Some("0xabcd".to_string()));
        assert_eq!(validator.signed_attestations[1].source_epoch, "101");
        assert_eq!(validator.signed_attestations[1].target_epoch, "102");
        assert!(validator.signed_attestations[1].signing_root.is_none());
    }

    #[test]
    fn test_export_with_blocks() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root_bytes = chain_gvr();

        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";
        let block = SignedBlock::new(pubkey, 1000, Some("0xefgh")).expect("valid hex pubkey");
        db.insert_block(&block, &TEST_GVR).expect("insert should succeed");

        let interchange = db.export(&genesis_root_bytes).expect("export should succeed");

        assert_eq!(interchange.data.len(), 1);
        let validator = &interchange.data[0];
        assert_eq!(validator.pubkey, pubkey);
        assert_eq!(validator.signed_blocks.len(), 1);
        assert_eq!(validator.signed_blocks[0].slot, "1000");
        assert_eq!(validator.signed_blocks[0].signing_root, Some("0xefgh".to_string()));
    }

    #[test]
    fn test_export_multiple_validators() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root_bytes = chain_gvr();

        let pubkey1 = "0x1111";
        let pubkey2 = "0x2222";

        db.seed_attestation(pubkey1, 100, 101, None, &TEST_GVR).expect("record should succeed");
        db.seed_attestation(pubkey2, 200, 201, None, &TEST_GVR).expect("record should succeed");

        let interchange = db.export(&genesis_root_bytes).expect("export should succeed");

        assert_eq!(interchange.data.len(), 2);
    }

    #[test]
    fn test_import_interchange_with_no_records() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![],
        };

        let result = db.import(&interchange, &genesis_root_bytes);
        assert!(result.is_ok());
    }

    #[test]
    fn test_import_genesis_root_mismatch() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let expected_root_hex = CHAIN_GVR_HEX;
        let expected_root = chain_gvr();
        let actual_root = "0xdifferent00000000000000000000000000000000000000000000000000000000";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: actual_root.to_string(), // mismatched chain
            },
            data: vec![],
        };

        let result = db.import(&interchange, &expected_root);
        assert!(result.is_err());

        match result.unwrap_err() {
            SlashingError::GenesisValidatorsRootMismatch { expected, actual } => {
                assert_eq!(expected, expected_root_hex);
                assert_eq!(actual, actual_root);
            }
            _ => panic!("expected GenesisValidatorsRootMismatch error"),
        }
    }

    #[test]
    fn test_import_with_attestations() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![
                    InterchangeAttestation {
                        source_epoch: "100".to_string(),
                        target_epoch: "101".to_string(),
                        signing_root: Some(root("ab")),
                    },
                    InterchangeAttestation {
                        source_epoch: "101".to_string(),
                        target_epoch: "102".to_string(),
                        signing_root: None,
                    },
                ],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import should succeed");

        let attestations = db.get_attestations(pubkey).expect("get should succeed");
        assert_eq!(attestations.len(), 2);
        assert_eq!(attestations[0].source_epoch, 100);
        assert_eq!(attestations[0].target_epoch, 101);
        assert_eq!(
            attestations[0].signing_root.as_ref().map(|r| r.as_hex()),
            Some(root("ab").as_str())
        );
        assert_eq!(attestations[1].source_epoch, 101);
        assert_eq!(attestations[1].target_epoch, 102);
        assert!(attestations[1].signing_root.is_none());
    }

    #[test]
    fn test_import_with_blocks() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: "1000".to_string(),
                    signing_root: Some(root("ef")),
                }],
                signed_attestations: vec![],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import should succeed");

        let blocks = db.get_blocks(pubkey).expect("get should succeed");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].slot, 1000);
        assert_eq!(blocks[0].signing_root.as_ref().map(|r| r.as_hex()), Some(root("ef").as_str()));
    }

    #[test]
    fn test_roundtrip_export_import() {
        let db1 = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        db1.seed_attestation(pubkey, 100, 101, Some(root("ab")), &TEST_GVR)
            .expect("record should succeed");
        db1.seed_attestation(pubkey, 101, 102, None, &TEST_GVR).expect("record should succeed");

        let block = SignedBlock::new(pubkey, 1000, Some(&root("ef"))).expect("valid hex pubkey");
        db1.insert_block(&block, &TEST_GVR).expect("insert should succeed");

        let interchange = db1.export(&genesis_root_bytes).expect("export should succeed");

        let json =
            serde_json::to_string_pretty(&interchange).expect("serialization should succeed");
        let parsed: InterchangeFormat =
            serde_json::from_str(&json).expect("deserialization should succeed");

        let db2 = SlashingDb::open_in_memory().expect("failed to open db");
        db2.import(&parsed, &genesis_root_bytes).expect("import should succeed");

        let attestations = db2.get_attestations(pubkey).expect("get should succeed");
        assert_eq!(attestations.len(), 2);
        assert_eq!(attestations[0].source_epoch, 100);
        assert_eq!(attestations[0].target_epoch, 101);
        assert_eq!(attestations[1].source_epoch, 101);
        assert_eq!(attestations[1].target_epoch, 102);

        let blocks = db2.get_blocks(pubkey).expect("get should succeed");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].slot, 1000);
    }

    #[test]
    fn test_import_idempotent() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "100".to_string(),
                    target_epoch: "101".to_string(),
                    signing_root: None,
                }],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("first import should succeed");
        db.import(&interchange, &genesis_root_bytes).expect("second import should succeed");

        let attestations = db.get_attestations(pubkey).expect("get should succeed");
        assert_eq!(attestations.len(), 1);
    }

    // ── RF2-12: interchange import raises watermarks from maxima ─────────────

    /// RF2-12: import sets block and attestation watermarks to interchange maxima.
    #[test]
    fn test_import_sets_watermarks_from_interchange_maxima() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![
                    InterchangeBlock { slot: "100".to_string(), signing_root: None },
                    InterchangeBlock { slot: "500".to_string(), signing_root: None },
                    InterchangeBlock { slot: "250".to_string(), signing_root: None },
                ],
                signed_attestations: vec![
                    InterchangeAttestation {
                        source_epoch: "10".to_string(),
                        target_epoch: "20".to_string(),
                        signing_root: None,
                    },
                    InterchangeAttestation {
                        source_epoch: "30".to_string(),
                        target_epoch: "40".to_string(),
                        signing_root: None,
                    },
                    InterchangeAttestation {
                        source_epoch: "15".to_string(),
                        target_epoch: "35".to_string(),
                        signing_root: None,
                    },
                ],
            }],
        };

        assert!(db.get_block_watermark(pubkey).unwrap().is_none());
        assert!(db.get_attestation_watermark(pubkey).unwrap().is_none());

        db.import(&interchange, &genesis_root_bytes).expect("import");

        assert_eq!(db.get_block_watermark(pubkey).unwrap(), Some(500));
        assert_eq!(db.get_attestation_watermark(pubkey).unwrap(), Some((30, 40)));
        // Rows also landed.
        assert_eq!(db.get_blocks(pubkey).unwrap().len(), 3);
        assert_eq!(db.get_attestations(pubkey).unwrap().len(), 3);
    }

    /// RF2-12 / A1: after import with max target T, stage at T is blocked and T+1 is allowed.
    #[test]
    fn test_import_watermark_blocks_stage_at_equality_allows_above() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = "0x0000000000000000000000000000000000000000000000000000000000000000";
        let genesis_root_bytes = TEST_GVR;
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";
        const T: u64 = 200;
        const BLOCK_MAX: u64 = 1000;

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: BLOCK_MAX.to_string(),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "100".to_string(),
                    target_epoch: T.to_string(),
                    signing_root: None,
                }],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import");

        // Attestation at target == T blocked (A1 `<=`).
        let err = db
            .stage_attestation(pubkey, 100, T, Some("0xat_eq".into()), &TEST_GVR)
            .expect_err("target == watermark must be blocked");
        let msg = err.to_string();
        assert!(msg.contains("b845089a"), "msg names pubkey: {msg}");
        assert!(msg.contains(&T.to_string()), "msg names target: {msg}");
        match err {
            SlashingError::BelowAttestationWatermark {
                pubkey: ref err_pk,
                target_epoch,
                watermark_target,
            } => {
                assert!(err_pk.contains("b845089a"), "pubkey in error: {err_pk}");
                assert_eq!(target_epoch, T);
                assert_eq!(watermark_target, T);
            }
            other => panic!("expected BelowAttestationWatermark, got: {other:?}"),
        }

        // Attestation at target T+1 allowed.
        db.stage_attestation(pubkey, 100, T + 1, Some("0xat_above".into()), &TEST_GVR)
            .expect("target T+1 must stage")
            .discard();

        // Block at slot == max blocked.
        let err = db
            .stage_block(pubkey, BLOCK_MAX, Some("0xblk_eq".into()), &TEST_GVR)
            .expect_err("slot == watermark must be blocked");
        match err {
            SlashingError::BelowBlockWatermark { pubkey: ref err_pk, slot, watermark_slot } => {
                assert!(err_pk.contains("b845089a"), "pubkey in error: {err_pk}");
                assert_eq!(slot, BLOCK_MAX);
                assert_eq!(watermark_slot, BLOCK_MAX);
            }
            other => panic!("expected BelowBlockWatermark, got: {other:?}"),
        }

        // Block at max+1 allowed.
        db.stage_block(pubkey, BLOCK_MAX + 1, Some("0xblk_above".into()), &TEST_GVR)
            .expect("slot max+1 must stage")
            .discard();
    }

    /// RF2-12: re-importing an older interchange does not lower watermarks and succeeds.
    #[test]
    fn test_reimport_older_interchange_does_not_lower_watermarks() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let newer = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: "9000".to_string(),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "500".to_string(),
                    target_epoch: "600".to_string(),
                    signing_root: None,
                }],
            }],
        };
        let older = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: "100".to_string(),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "10".to_string(),
                    target_epoch: "20".to_string(),
                    signing_root: None,
                }],
            }],
        };

        db.import(&newer, &genesis_root_bytes).expect("import newer");
        assert_eq!(db.get_block_watermark(pubkey).unwrap(), Some(9000));
        assert_eq!(db.get_attestation_watermark(pubkey).unwrap(), Some((500, 600)));

        // Re-import older maxima: must succeed and leave watermarks raised.
        db.import(&older, &genesis_root_bytes).expect("re-import older must not fail");
        assert_eq!(db.get_block_watermark(pubkey).unwrap(), Some(9000));
        assert_eq!(db.get_attestation_watermark(pubkey).unwrap(), Some((500, 600)));

        // Older rows are still additive.
        assert!(db.get_blocks(pubkey).unwrap().iter().any(|b| b.slot == 100));
        assert!(db.get_attestations(pubkey).unwrap().iter().any(|a| a.target_epoch == 20));
    }

    /// RF2-12: import of only blocks sets block watermark; att watermark stays unset.
    #[test]
    fn test_import_blocks_only_sets_block_watermark() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: "42".to_string(),
                    signing_root: Some(root("ef")),
                }],
                signed_attestations: vec![],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import");
        assert_eq!(db.get_block_watermark(pubkey).unwrap(), Some(42));
        assert!(db.get_attestation_watermark(pubkey).unwrap().is_none());
    }

    /// RF2-12: import of only attestations sets att watermarks; block watermark stays unset.
    #[test]
    fn test_import_attestations_only_sets_attestation_watermark() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "7".to_string(),
                    target_epoch: "9".to_string(),
                    signing_root: None,
                }],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import");
        assert!(db.get_block_watermark(pubkey).unwrap().is_none());
        assert_eq!(db.get_attestation_watermark(pubkey).unwrap(), Some((7, 9)));
    }

    /// RF2-12-M1: clear_watermarks is test-only and wipes import floors (strategy isolation).
    #[test]
    fn test_clear_watermarks_wipes_import_floors() {
        let db = SlashingDb::open_in_memory().expect("open");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![InterchangeBlock {
                    slot: "100".to_string(),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "1".to_string(),
                    target_epoch: "2".to_string(),
                    signing_root: None,
                }],
            }],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import");
        assert_eq!(db.get_block_watermark(pubkey).unwrap(), Some(100));
        assert_eq!(db.get_attestation_watermark(pubkey).unwrap(), Some((1, 2)));

        db.clear_watermarks().expect("clear");
        assert!(db.get_block_watermark(pubkey).unwrap().is_none());
        assert!(db.get_attestation_watermark(pubkey).unwrap().is_none());
        // History rows remain.
        assert_eq!(db.get_blocks(pubkey).unwrap().len(), 1);
        assert_eq!(db.get_attestations(pubkey).unwrap().len(), 1);
    }

    /// RF2-12: WatermarkLowered error message names pubkey and offending values.
    #[test]
    fn test_watermark_lowered_error_names_pubkey_and_values() {
        let db = SlashingDb::open_in_memory().expect("open");
        db.set_block_watermark("0xabc", 1000).expect("set");
        let err = db.set_block_watermark("0xabc", 500).expect_err("must not lower");
        let msg = err.to_string();
        assert!(msg.contains("0xabc") || msg.contains("abc"), "names pubkey: {msg}");
        assert!(msg.contains("1000"), "names current: {msg}");
        assert!(msg.contains("500"), "names attempted: {msg}");
        match err {
            SlashingError::WatermarkLowered {
                ref pubkey,
                ref watermark_type,
                current,
                attempted,
            } => {
                assert!(pubkey.contains("abc"));
                assert_eq!(watermark_type, "block");
                assert_eq!(current, 1000);
                assert_eq!(attempted, 500);
            }
            other => panic!("expected WatermarkLowered, got: {other:?}"),
        }
    }

    #[test]
    fn test_import_invalid_epoch_format() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "not_a_number".to_string(),
                    target_epoch: "101".to_string(),
                    signing_root: None,
                }],
            }],
        };

        let result = db.import(&interchange, &genesis_root_bytes);
        assert!(result.is_err());

        match result.unwrap_err() {
            SlashingError::InvalidInterchangeFormat(_) => {}
            _ => panic!("expected InvalidInterchangeFormat error"),
        }
    }

    /// RF2-11: pin the documented contract that `seed_attestation` / `seed_block`
    /// perform **no** EIP-3076 rule evaluation. Fixtures may plant history that
    /// `check_and_record_*` would reject (e.g. a surrounding-vote pair, or a
    /// same-slot double proposal that only fails on the production path).

    #[test]
    fn test_integrity_genesis_validators_root_empty() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let root = db.genesis_validators_root().expect("query should succeed");
        assert!(root.is_none());
    }

    #[test]
    fn test_pin_needs_every_record_on_the_chain() {
        let chain = chain_gvr();
        for (second, accepted) in [(chain, true), ([0x22; 32], false)] {
            for block in [false, true] {
                let db = SlashingDb::open_in_memory().unwrap();
                db.check_and_record_attestation("0xpk1", 1, 2, None, &chain).unwrap();
                if block {
                    db.check_and_record_block("0xpk2", 1, None, &second).unwrap();
                } else {
                    db.check_and_record_attestation("0xpk2", 1, 2, None, &second).unwrap();
                }

                assert_eq!(db.pin_genesis_validators_root(&chain).is_ok(), accepted);
                assert_eq!(db.genesis_validators_root().unwrap().is_some(), accepted);
            }
        }
    }

    /// #1330: rvc-signer finds the chain of the records when the metadata has no root.
    #[test]
    fn test_records_hold_the_root_of_their_chain() {
        let db = SlashingDb::open_in_memory().unwrap();
        let chain = chain_gvr();
        let other: Root = [0xab; 32];
        assert!(!db.records_hold_genesis_validators_root(&chain).unwrap(), "no record");

        db.conn.lock().execute("INSERT INTO blocks (pubkey, slot) VALUES ('0xpk', 1)", []).unwrap();
        assert!(!db.records_hold_genesis_validators_root(&chain).unwrap(), "a NULL root");

        db.check_and_record_attestation("0xpk", 1, 2, None, &chain).unwrap();
        assert_eq!(db.genesis_validators_root().unwrap(), None, "a request does not pin");
        assert!(db.records_hold_genesis_validators_root(&chain).unwrap(), "an attestation");
        assert!(!db.records_hold_genesis_validators_root(&other).unwrap(), "another chain");

        // A legacy block row: bare, upper-case hex.
        let legacy = hex::encode_upper(other);
        db.conn
            .lock()
            .execute(
                "INSERT INTO blocks (pubkey, slot, genesis_validators_root) VALUES ('0xpk', 2, ?1)",
                [&legacy],
            )
            .unwrap();
        assert!(db.records_hold_genesis_validators_root(&other).unwrap(), "a legacy block row");
    }

    #[test]
    fn test_pin_refuses_a_record_of_no_chain() {
        let db = SlashingDb::open_in_memory().unwrap();
        db.conn.lock().execute("INSERT INTO blocks (pubkey, slot) VALUES ('0xpk', 1)", []).unwrap();

        assert!(db.pin_genesis_validators_root(&chain_gvr()).is_err());
        assert_eq!(db.genesis_validators_root().unwrap(), None);
    }

    #[test]
    fn test_pin_sees_a_record_that_another_process_commits_first() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("slashing.db");
        let running = SlashingDb::open(&path).unwrap();
        let starting = SlashingDb::open(&path).unwrap();
        let (blocked_tx, blocked) = std::sync::mpsc::channel();
        starting
            .conn
            .lock()
            .busy_handler(Some(move |_| {
                let _ = blocked_tx.send(());
                std::thread::yield_now();
                true
            }))
            .unwrap();

        let staged = running.stage_attestation("0xpk", 1, 2, None, &[0x22; 32]).unwrap();
        std::thread::scope(|scope| {
            let pin = scope.spawn(|| starting.pin_genesis_validators_root(&chain_gvr()));
            blocked
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the pin waits for the staged record");
            staged.commit().unwrap();
            let err = pin.join().unwrap().unwrap_err();
            assert!(
                matches!(err, SlashingError::GenesisValidatorsRootMismatch { .. }),
                "unexpected error: {err:?}"
            );
        });
        assert_eq!(starting.genesis_validators_root().unwrap(), None);
    }

    #[test]
    fn test_concurrent_pins_store_one_chain() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("slashing.db");
        let (one, two) = (SlashingDb::open(&path).unwrap(), SlashingDb::open(&path).unwrap());

        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| one.pin_genesis_validators_root(&[0x11; 32]));
            let second = scope.spawn(|| two.pin_genesis_validators_root(&[0x22; 32]));
            [first.join().unwrap(), second.join().unwrap()]
        });
        let errors: Vec<_> = results.into_iter().filter_map(Result::err).collect();
        assert!(
            matches!(errors.as_slice(), [SlashingError::GenesisValidatorsRootMismatch { .. }]),
            "exactly one root is stored: {errors:?}"
        );
    }

    #[test]
    fn test_check_chain_knows_a_stored_chain_at_once() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("slashing.db");

        let db = SlashingDb::open(&path).unwrap();
        db.set_genesis_validators_root(&chain_gvr()).unwrap();
        assert!(db.check_chain(&[0x22; 32]).is_err(), "after the root is stored");
        drop(db);

        let db = SlashingDb::open(&path).unwrap();
        assert!(db.check_chain(&[0x22; 32]).is_err(), "after a reopen");
        db.check_chain(&chain_gvr()).unwrap();
    }

    #[test]
    fn test_integrity_set_genesis_validators_root() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let root = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        db.set_genesis_validators_root(&gvr_from_hex(root)).expect("set should succeed");

        let stored = db.genesis_validators_root().expect("query should succeed");
        assert_eq!(stored, Some(root.to_string()));
    }

    /// The id stays with the database file, and an interchange import does not
    /// carry it to another database.
    #[test]
    fn instance_id_survives_a_reopen_and_not_an_interchange_import() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("slashing.sqlite");
        let db = SlashingDb::open(&path).expect("open");
        let root =
            gvr_from_hex("0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673");
        db.set_genesis_validators_root(&root).expect("pin gvr");
        let id = db.instance_id().expect("id");
        assert_eq!(id.len(), 32);
        assert_eq!(db.instance_id().expect("second read"), id);
        let exported = db.export(&root).expect("export");
        drop(db);
        assert_eq!(SlashingDb::open(&path).expect("reopen").instance_id().expect("id"), id);

        let other = SlashingDb::open_in_memory().expect("open");
        other.import(&exported, &root).expect("import");
        assert_ne!(other.instance_id().expect("id"), id);
    }

    #[test]
    fn test_integrity_genesis_validators_root_roundtrip() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let root = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        db.set_genesis_validators_root(&gvr_from_hex(root)).expect("first set should succeed");
        db.set_genesis_validators_root(&gvr_from_hex(root)).expect("same root should succeed");

        let stored = db.genesis_validators_root().expect("query should succeed");
        assert_eq!(stored, Some(root.to_string()));
    }

    #[test]
    fn test_integrity_genesis_validators_root_mismatch() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let root1 = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        // Must be valid 32-byte hex that differs by value (parse-before-compare).
        let root2 = "0xd1ffe00000000000000000000000000000000000000000000000000000000000";

        db.set_genesis_validators_root(&gvr_from_hex(root1)).expect("first set should succeed");
        let result = db.set_genesis_validators_root(&gvr_from_hex(root2));
        assert!(result.is_err());

        match result.unwrap_err() {
            // Stored form is canonical (0x + lowercase); root1 already is.
            SlashingError::GenesisValidatorsRootMismatch { expected, actual } => {
                assert_eq!(expected, root1);
                assert_eq!(actual, root2);
            }
            other => panic!("expected GenesisValidatorsRootMismatch, got: {other:?}"),
        }
    }

    // ── RF3-17: byte-based GVR metadata comparison + upgrade compatibility ──

    /// Upgrade hazard: existing nodes store bare lowercase hex (startup pre-RF3-17).
    /// A release that starts passing `0x`-prefixed form must not fail to start.
    #[test]
    fn test_existing_bare_hex_metadata_matches_canonical_prefixed_root() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("bare_gvr.db");
        let bare = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let prefixed = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        // Simulate pre-RF3-17 startup write: bare lowercase hex in metadata.
        {
            let db = SlashingDb::open(&path).expect("open");
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO metadata (key, value) VALUES ('genesis_validators_root', ?1)",
                [bare],
            )
            .expect("insert bare-hex metadata");
        }

        let db = SlashingDb::open(&path).expect("reopen");
        db.set_genesis_validators_root(&gvr_from_hex(prefixed))
            .expect("bare stored + 0x input must match by bytes");
    }

    /// On a successful match against non-canonical metadata, rewrite to canonical.
    #[test]
    fn test_metadata_normalised_to_canonical_on_first_match() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("normalize_gvr.db");
        let bare = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let prefixed = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        {
            let db = SlashingDb::open(&path).expect("open");
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO metadata (key, value) VALUES ('genesis_validators_root', ?1)",
                [bare],
            )
            .expect("insert bare-hex metadata");
        }

        let db = SlashingDb::open(&path).expect("reopen");
        db.set_genesis_validators_root(&gvr_from_hex(prefixed)).expect("match");

        let stored = db.genesis_validators_root().expect("read");
        assert_eq!(stored.as_deref(), Some(prefixed));
    }

    /// First-run insert always writes canonical form regardless of input encoding.
    #[test]
    fn test_first_insert_writes_canonical_form() {
        let db = SlashingDb::open_in_memory().expect("open");
        let bare = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let canonical = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        db.set_genesis_validators_root(&gvr_from_hex(bare)).expect("set bare");
        assert_eq!(db.genesis_validators_root().expect("read").as_deref(), Some(canonical));
    }

    #[test]
    fn test_different_chain_still_rejected() {
        let db = SlashingDb::open_in_memory().expect("open");
        let chain_a = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        // Valid 32-byte hex that differs by bytes from chain_a.
        let chain_b = "0xd1ffe00000000000000000000000000000000000000000000000000000000000";
        let chain_b_bare = "d1ffe00000000000000000000000000000000000000000000000000000000000";

        db.set_genesis_validators_root(&gvr_from_hex(chain_a)).expect("pin chain A");
        let err =
            db.set_genesis_validators_root(&gvr_from_hex(chain_b)).expect_err("different chain");
        match err {
            SlashingError::GenesisValidatorsRootMismatch { expected, actual } => {
                assert_eq!(expected, chain_a);
                assert_eq!(actual, chain_b);
            }
            other => panic!("expected GenesisValidatorsRootMismatch, got: {other:?}"),
        }
        // Bare form of a different root must also mismatch (not a false positive from
        // encoding-only differences).
        let err = db
            .set_genesis_validators_root(&gvr_from_hex(chain_b_bare))
            .expect_err("bare different chain");
        assert!(matches!(err, SlashingError::GenesisValidatorsRootMismatch { .. }));
    }

    #[test]
    fn test_all_zero_gvr_still_rejected() {
        let db = SlashingDb::open_in_memory().expect("open");
        let zeros = "0x0000000000000000000000000000000000000000000000000000000000000000";
        let err = db.set_genesis_validators_root(&gvr_from_hex(zeros)).expect_err("all zeros");
        match err {
            SlashingError::InvalidInterchangeFormat(msg) => {
                assert!(msg.contains("all zeros"), "msg={msg}");
            }
            other => panic!("expected InvalidInterchangeFormat, got: {other:?}"),
        }
    }

    #[test]
    fn test_mixed_case_stored_value_matches() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("mixed_gvr.db");
        let mixed = "0x04700007FaBc8282644AeD6d1c7c9E21d38a03a0c4Ba193f3AfE428824B3a673";
        let canonical = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        {
            let db = SlashingDb::open(&path).expect("open");
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO metadata (key, value) VALUES ('genesis_validators_root', ?1)",
                [mixed],
            )
            .expect("insert mixed-case metadata");
        }

        let db = SlashingDb::open(&path).expect("reopen");
        db.set_genesis_validators_root(&gvr_from_hex(canonical))
            .expect("mixed-case stored must match lowercase input");
        assert_eq!(db.genesis_validators_root().expect("read").as_deref(), Some(canonical));
    }

    // ── RF3-18: typed GVR through rows, import/export, interchange compare ───

    /// Spurious-rejection bug: interchange metadata with `0x` prefix against a bare
    /// config (or vice versa) must import successfully via byte comparison.
    #[test]
    fn test_import_with_0x_prefixed_metadata_against_bare_config_succeeds() {
        let db = SlashingDb::open_in_memory().expect("open");
        let bare = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let prefixed = CHAIN_GVR_HEX;
        let expected = chain_gvr();

        // Interchange carries 0x-prefixed metadata; expected Root is the same chain.
        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: prefixed.to_string(),
            },
            data: vec![],
        };
        db.import(&interchange, &expected)
            .expect("0x-prefixed interchange must match bare-equivalent Root");

        // Reverse encoding: bare-hex interchange metadata vs same Root.
        let interchange_bare = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: bare.to_string(),
            },
            data: vec![],
        };
        db.import(&interchange_bare, &expected)
            .expect("bare-hex interchange must match 0x-derived Root");

        // Mixed-case metadata of the same chain also matches.
        let mixed = "0x04700007FaBc8282644AeD6d1c7c9E21d38a03a0c4Ba193f3AfE428824B3a673";
        let interchange_mixed = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: mixed.to_string(),
            },
            data: vec![],
        };
        db.import(&interchange_mixed, &expected)
            .expect("mixed-case interchange must match by bytes");
    }

    /// Import-written and runtime-written rows for the same chain must share one
    /// canonical GVR encoding so the v3 unique index actually fires across both paths.
    #[test]
    fn test_import_and_runtime_rows_share_one_gvr_encoding() {
        let db = SlashingDb::open_in_memory().expect("open");
        let gvr = chain_gvr();
        // Simulate a bare-hex "config" encoding on the interchange wire form.
        let bare_meta = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";
        let target_epoch = 42u64;

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: bare_meta.to_string(),
            },
            data: vec![ValidatorRecord {
                pubkey: pubkey.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: "40".to_string(),
                    target_epoch: target_epoch.to_string(),
                    signing_root: Some(root("11")),
                }],
            }],
        };
        db.import(&interchange, &gvr).expect("import with bare metadata");

        // Prove the import path stored the *canonical* form (not the bare wire string).
        let stored_gvr: String = {
            let conn = db.conn.lock();
            conn.query_row(
                "SELECT genesis_validators_root FROM attestations WHERE pubkey = ?1 AND target_epoch = ?2",
                (
                    normalize_pubkey(pubkey).expect("valid hex pubkey").as_ref(),
                    i64::try_from(target_epoch).expect("test target fits i64"),
                ),
                |row| row.get(0),
            )
            .expect("import row must exist")
        };
        assert_eq!(
            stored_gvr,
            SlashingDb::root_to_hex(&gvr),
            "import must write canonical 0x+lowercase, not the wire form"
        );

        // Runtime path uses the same root_to_hex encoding; plain INSERT must hit the
        // v3 unique index (pubkey, gvr, target_epoch). insert_attestation bypasses
        // EIP-3076 checks so the unique-index backstop is what we measure.
        let dup = SignedAttestation::new(pubkey, 41, target_epoch, Some("0xruntime_root"))
            .expect("valid hex pubkey");
        let err = db
            .insert_attestation(&dup, &gvr)
            .expect_err("runtime insert of same (pubkey, target) must collide on unique index");
        assert!(
            err.to_string().contains("UNIQUE constraint failed")
                || matches!(err, SlashingError::DatabaseError(_)),
            "expected unique-constraint failure, got: {err:?}"
        );
    }

    /// Export always emits canonical GVR metadata; re-import against the same Root
    /// must succeed and preserve rows.
    #[test]
    fn test_export_roundtrips_through_import() {
        let db1 = SlashingDb::open_in_memory().expect("open");
        let gvr = chain_gvr();
        let pubkey = "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

        db1.seed_attestation(pubkey, 10, 11, Some(root("a7")), &gvr).expect("seed att");
        db1.seed_block(pubkey, 99, Some(root("b1")), &gvr).expect("seed block");

        let exported = db1.export(&gvr).expect("export");
        assert_eq!(
            exported.metadata.genesis_validators_root,
            SlashingDb::root_to_hex(&gvr),
            "export metadata must be canonical"
        );

        let db2 = SlashingDb::open_in_memory().expect("open db2");
        db2.import(&exported, &gvr).expect("re-import");
        assert_eq!(db2.get_attestations(pubkey).expect("atts").len(), 1);
        assert_eq!(db2.get_blocks(pubkey).expect("blocks").len(), 1);
    }

    /// No bulk row rewrite is performed: legacy bare-hex GVR rows remain readable
    /// by the stage path (which keys on pubkey, not the GVR TEXT encoding).
    #[test]
    fn test_existing_rows_with_legacy_encoding_still_readable() {
        let db = SlashingDb::open_in_memory().expect("open");
        let gvr = chain_gvr();
        let bare = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
        let pubkey = normalize_pubkey(
            "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed",
        )
        .expect("valid hex pubkey");

        // Simulate a pre-RF3-18 import that wrote the bare wire form into the row.
        {
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO attestations \
                 (client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root)
                 VALUES ('local-vc', ?1, 1, 5, '0xlegacy', ?2)",
                (pubkey.as_ref(), bare),
            )
            .expect("insert legacy bare-gvr row");
        }

        // Stage path must still find the row and reject a double-vote at target 5.
        let err = db
            .check_and_record_attestation(pubkey.as_ref(), 2, 5, Some("0xnew".into()), &gvr)
            .expect_err("legacy bare-gvr row must still block double vote");
        assert!(
            matches!(err, SlashingError::SlashableAttestation(_)),
            "expected double-vote rejection, got: {err:?}"
        );
    }

    #[test]
    fn test_integrity_genesis_root_persists_across_connections() {
        let dir = tempdir().expect("failed to create temp dir");
        let path = dir.path().join("genesis.db");
        let root = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

        {
            let db = SlashingDb::open(&path).expect("failed to open db");
            db.set_genesis_validators_root(&gvr_from_hex(root)).expect("set should succeed");
        }

        {
            let db = SlashingDb::open(&path).expect("failed to reopen db");
            let stored = db.genesis_validators_root().expect("query should succeed");
            assert_eq!(stored, Some(root.to_string()));
        }
    }

    #[test]
    fn test_integrity_metadata_table_created() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let conn = db.conn.lock();
        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = 'metadata'",
                [],
                |row| row.get(0),
            )
            .expect("failed to query tables");
        assert_eq!(table_count, 1);
    }

    // --- Watermark and pruning tests ---

    #[test]
    fn test_import_atomic_success() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data: vec![
                ValidatorRecord {
                    pubkey: format!("0x{}", "aa".repeat(48)),
                    signed_blocks: vec![InterchangeBlock {
                        slot: "10".to_string(),
                        signing_root: None,
                    }],
                    signed_attestations: vec![InterchangeAttestation {
                        source_epoch: "1".to_string(),
                        target_epoch: "2".to_string(),
                        signing_root: None,
                    }],
                },
                ValidatorRecord {
                    pubkey: format!("0x{}", "bb".repeat(48)),
                    signed_blocks: vec![InterchangeBlock {
                        slot: "20".to_string(),
                        signing_root: Some(root("01")),
                    }],
                    signed_attestations: vec![InterchangeAttestation {
                        source_epoch: "3".to_string(),
                        target_epoch: "4".to_string(),
                        signing_root: Some(root("02")),
                    }],
                },
            ],
        };

        db.import(&interchange, &genesis_root_bytes).expect("import should succeed");

        let att_a = db.get_attestations(&format!("0x{}", "aa".repeat(48))).expect("query failed");
        assert_eq!(att_a.len(), 1);
        assert_eq!(att_a[0].source_epoch, 1);

        let blocks_b = db.get_blocks(&format!("0x{}", "bb".repeat(48))).expect("query failed");
        assert_eq!(blocks_b.len(), 1);
        assert_eq!(blocks_b[0].slot, 20);
    }

    #[test]
    fn test_import_atomic_rollback_on_error() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();
        let pubkey = |i: usize| format!("0x{i:096x}");

        // Validators 0-4 are valid, validator 5 has an invalid epoch.
        let mut data = Vec::new();
        for i in 0..5 {
            data.push(ValidatorRecord {
                pubkey: pubkey(i),
                signed_blocks: vec![InterchangeBlock {
                    slot: format!("{}", i * 100),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: format!("{}", i),
                    target_epoch: format!("{}", i + 1),
                    signing_root: Some(root("ab")),
                }],
            });
        }
        data.push(ValidatorRecord {
            pubkey: pubkey(5),
            signed_blocks: vec![],
            signed_attestations: vec![InterchangeAttestation {
                source_epoch: "not_a_number".to_string(),
                target_epoch: "10".to_string(),
                signing_root: None,
            }],
        });

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data,
        };

        match db.import(&interchange, &genesis_root_bytes) {
            Err(SlashingError::InvalidInterchangeFormat(msg)) => {
                assert!(msg.starts_with("data[5] "), "{msg}");
                assert!(
                    msg.ends_with("signed_attestations[0]: source_epoch is not a number"),
                    "{msg}"
                );
            }
            other => panic!("validator 5 must refuse the file, got {other:?}"),
        }

        // The malformed epoch is rejected before BEGIN IMMEDIATE, so the valid
        // prefix never lands.
        for i in 0..6 {
            let key = pubkey(i);
            assert!(db.get_attestations(&key).expect("query").is_empty(), "validator {i}");
            assert!(db.get_blocks(&key).expect("query").is_empty(), "validator {i}");
            assert_eq!(db.get_attestation_watermark(&key).expect("wm"), None, "validator {i}");
            assert_eq!(db.get_block_watermark(&key).expect("wm"), None, "validator {i}");
        }
    }

    #[test]
    fn test_import_atomic_large_batch() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let genesis_root = CHAIN_GVR_HEX;
        let genesis_root_bytes = chain_gvr();

        let mut data = Vec::new();
        for i in 0..1000 {
            data.push(ValidatorRecord {
                pubkey: format!("0x{:096x}", i),
                signed_blocks: vec![InterchangeBlock {
                    slot: format!("{}", i * 10),
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeAttestation {
                    source_epoch: format!("{}", i),
                    target_epoch: format!("{}", i + 1),
                    signing_root: None,
                }],
            });
        }

        let interchange = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: genesis_root.to_string(),
            },
            data,
        };

        db.import(&interchange, &genesis_root_bytes).expect("large import should succeed");

        // Spot-check a few validators
        let att_0 = db.get_attestations(&format!("0x{:096x}", 0)).expect("query failed");
        assert_eq!(att_0.len(), 1);
        let att_999 = db.get_attestations(&format!("0x{:096x}", 999)).expect("query failed");
        assert_eq!(att_999.len(), 1);
        assert_eq!(att_999[0].source_epoch, 999);

        let blocks_500 = db.get_blocks(&format!("0x{:096x}", 500)).expect("query failed");
        assert_eq!(blocks_500.len(), 1);
        assert_eq!(blocks_500[0].slot, 5000);
    }

    #[test]
    fn history_row_total_uses_saturating_math() {
        assert_eq!(super::saturating_history_rows(usize::MAX, 1), usize::MAX);
        assert_eq!(super::saturating_history_rows(2, 3), 5);
        assert_eq!(super::usize_from_sql_count(0).expect("zero"), 0);
        assert_eq!(super::usize_from_sql_count(3).expect("three"), 3);
        assert!(
            super::usize_from_sql_count(-1).is_err(),
            "a negative COUNT is not an empty history"
        );
        let max_i64 = super::usize_from_sql_count(i64::MAX).expect("max signed count");
        assert_eq!(u64::try_from(max_i64).expect("fits"), u64::try_from(i64::MAX).expect("i64"));
    }
}

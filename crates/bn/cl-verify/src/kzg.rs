//! KZG cell-proof batch verification through `crypto-kzg`.
//!
//! The only setup this crate can use is a [`crypto_kzg::TrustedSetup`] from
//! [`TrustedSetup::load_pinned`] under [`BETA4_MAINNET_SHA256`], the consensus-specs
//! `v1.7.0-beta.4` mainnet setup; any other file is refused before it is parsed. The digest is
//! fixed here, not configurable. cl-verify has no c-kzg dependency and no loader of its own.
//!
//! The RPC answer is one batch status ([`verify_cells`]): every cell of the request goes to
//! c-kzg's `verify_cell_kzg_proof_batch` in one call, and a batch that fails is `INVALID` with no
//! further call. Naming the invalid columns is a separate, costlier path ([`verify_columns`]):
//! only a batch that fails is bisected by column, at most `2n - 1` calls for `n` columns (255 for
//! 128 columns that all fail).
//!
//! Recovery ([`recover_rows_gated`]) gives data and no verdict: c-kzg does not check that the cells
//! of a row belong to one blob.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crypto_kzg::{
    BackendError, Bytes48, Cell, KzgError, SetupError, TrustedSetup, BETA4_MAINNET_SHA256,
    BYTES_PER_CELL, BYTES_PER_COMMITMENT, BYTES_PER_PROOF,
};

use crate::proto::common::{Error, ErrorCode};
use crate::proto::verify::{KzgCellProof, RecoverCellsRow, RecoveredRow, VerifyStatus};
use crate::wire::{wire_error, Deadline, WallClock};

/// `NUMBER_OF_COLUMNS` (fulu/das-core.md); a `cell_index` must be below it.
pub const NUMBER_OF_COLUMNS: u64 = 128;

/// Where the trusted setup lives. Its sha256 must be [`BETA4_MAINNET_SHA256`].
#[derive(Clone, Debug)]
pub struct TrustedSetupConfig {
    pub path: PathBuf,
}

/// Why the backend gave no verdict.
#[derive(Debug, PartialEq, Eq)]
pub enum KzgFailure {
    /// A commitment or proof is not a valid point, or an argument is malformed.
    BadInput,
    /// The library failed for a reason unrelated to the input.
    Internal(String),
}

/// Request cells decoded into fixed-size types; parallel arrays, one entry per cell. Built only by
/// [`prepare_cells`], after every length and index has been checked.
pub struct PreparedCells {
    commitments: Vec<Bytes48>,
    cell_indices: Vec<u64>,
    cells: Vec<Cell>,
    proofs: Vec<Bytes48>,
}

impl PreparedCells {
    #[must_use]
    pub fn commitments(&self) -> &[Bytes48] {
        &self.commitments
    }
    #[must_use]
    pub fn cell_indices(&self) -> &[u64] {
        &self.cell_indices
    }
    #[must_use]
    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }
    #[must_use]
    pub fn proofs(&self) -> &[Bytes48] {
        &self.proofs
    }
}

mod backend {
    use super::{Cell, KzgFailure, PreparedCells, RecoveredRow};

    /// The batch check behind [`super::verify_columns`] and [`super::verify_cells`], and the
    /// recovery behind [`super::recover_rows_gated`]; injected so tests can stand in a failing
    /// verifier.
    pub trait KzgBackend: Send + Sync + 'static {
        fn verify(&self, cells: &PreparedCells) -> Result<bool, KzgFailure>;

        /// Every cell and proof of the blob whose cells at `cell_indices` are `cells`.
        fn recover(
            &self,
            cell_indices: &[u64],
            cells: &[Cell],
        ) -> Result<RecoveredRow, KzgFailure> {
            let _ = (cell_indices, cells);
            Err(KzgFailure::Internal("this backend cannot recover".into()))
        }
    }
}

/// Nameable (so implementable) outside this crate only with the `test-backends` feature; without
/// it the only implementation is [`PinnedKzgBackend`].
#[cfg(any(test, feature = "test-backends"))]
pub use backend::KzgBackend;
#[cfg(not(any(test, feature = "test-backends")))]
pub(crate) use backend::KzgBackend;

/// The batch check and the recovery of crypto-kzg over the digest-pinned trusted setup.
pub struct PinnedKzgBackend {
    setup: TrustedSetup,
}

impl PinnedKzgBackend {
    /// Loads the setup at `config.path`, refusing it unless its sha256 is
    /// [`BETA4_MAINNET_SHA256`]. On a mismatch nothing is parsed and c-kzg is not called.
    pub fn load(config: &TrustedSetupConfig) -> Result<Self, SetupError> {
        Ok(Self {
            setup: TrustedSetup::load_pinned(&config.path, BETA4_MAINNET_SHA256)?,
        })
    }
}

impl KzgBackend for PinnedKzgBackend {
    fn verify(&self, c: &PreparedCells) -> Result<bool, KzgFailure> {
        self.setup
            .verify_cell_kzg_proof_batch(&c.commitments, &c.cell_indices, &c.cells, &c.proofs)
            .map_err(classify)
    }

    fn recover(&self, cell_indices: &[u64], cells: &[Cell]) -> Result<RecoveredRow, KzgFailure> {
        let (cells, proofs) = self
            .setup
            .recover_cells_and_kzg_proofs(cell_indices, cells)
            .map_err(classify)?;
        Ok(RecoveredRow {
            cells: cells.iter().map(|c| c.to_bytes().to_vec()).collect(),
            proofs: proofs.iter().map(|p| p.to_bytes().to_vec()).collect(),
        })
    }
}

fn classify(err: KzgError) -> KzgFailure {
    match err {
        KzgError::LengthMismatch { .. }
        | KzgError::CellIndexOutOfRange { .. }
        | KzgError::RecoverInput(_) => KzgFailure::BadInput,
        KzgError::Backend(e) => classify_backend(e),
    }
}

fn classify_backend(err: BackendError) -> KzgFailure {
    match err {
        BackendError::InvalidBytesLength(_)
        | BackendError::InvalidKzgProof(_)
        | BackendError::InvalidKzgCommitment(_)
        | BackendError::MismatchLength(_) => KzgFailure::BadInput,
        // `C_KZG_RET` is not re-exported by crypto-kzg; its Debug form is the C enum name.
        BackendError::CError(ret) if format!("{ret:?}") == "C_KZG_BADARGS" => KzgFailure::BadInput,
        other => KzgFailure::Internal(other.to_string()),
    }
}

/// Decodes the request cells. Every length and `cell_index` is checked before anything is
/// allocated, so a request of many tiny malformed cells never reserves `BYTES_PER_CELL` per entry.
/// A wrong length or an index `>= NUMBER_OF_COLUMNS` is `DECODE_ERROR`.
pub fn prepare_cells(cells: &[KzgCellProof]) -> Result<PreparedCells, VerifyStatus> {
    if !cells.iter().all(well_formed) {
        return Err(VerifyStatus::DecodeError);
    }
    decode(cells.iter(), cells.len())
}

/// The spec's lengths and a `cell_index` below `NUMBER_OF_COLUMNS`.
fn well_formed(c: &KzgCellProof) -> bool {
    c.cell_index < NUMBER_OF_COLUMNS
        && c.commitment.len() == BYTES_PER_COMMITMENT
        && c.cell.len() == BYTES_PER_CELL
        && c.proof.len() == BYTES_PER_PROOF
}

/// Decodes `n` cells that are all [`well_formed`].
fn decode<'a>(
    cells: impl Iterator<Item = &'a KzgCellProof>,
    n: usize,
) -> Result<PreparedCells, VerifyStatus> {
    let decode = |_| VerifyStatus::DecodeError;
    let mut out = PreparedCells {
        commitments: Vec::with_capacity(n),
        cell_indices: Vec::with_capacity(n),
        cells: Vec::with_capacity(n),
        proofs: Vec::with_capacity(n),
    };
    for c in cells {
        out.commitments
            .push(Bytes48::from_bytes(&c.commitment).map_err(decode)?);
        out.cells.push(Cell::from_bytes(&c.cell).map_err(decode)?);
        out.proofs
            .push(Bytes48::from_bytes(&c.proof).map_err(decode)?);
        out.cell_indices.push(c.cell_index);
    }
    Ok(out)
}

/// What [`verify_columns`] found for one column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnVerdict {
    /// Every cell of the column verifies.
    Valid,
    /// At least one cell of the column does not.
    Invalid,
    /// A cell of the column has a wrong length or a `cell_index >= NUMBER_OF_COLUMNS`; the column
    /// is not verified.
    DecodeError,
}

/// The verdict for one column of a request: the cells that share `cell_index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnResult {
    pub cell_index: u64,
    pub verdict: ColumnVerdict,
}

/// Per-column verdicts for `cells`, one per distinct `cell_index` in order of first appearance. A
/// column is the cells that share a `cell_index`: a data column sidecar is one column
/// (`verify_data_column_sidecar_kzg_proofs` passes `[sidecar.index] * len(sidecar.column)`,
/// fulu/p2p-interface.md).
///
/// A column with a malformed cell (see [`prepare_cells`]) is `DecodeError` and is not verified.
/// The cells of the other columns go to the backend as one batch. Only if it returns false are
/// those columns bisected, re-verifying halves of whole columns until every invalid column is
/// named: at most `2n - 1` backend calls for `n` columns. A backend error at any step is returned
/// as is, with no column verdict. The column cap is the caller's ([`crate::caps::check_kzg`]).
pub fn verify_columns(
    cells: &[KzgCellProof],
    backend: &dyn KzgBackend,
) -> Result<Vec<ColumnResult>, KzgFailure> {
    attribute(cells, backend, || Ok(()))
}

/// [`verify_columns`], calling `step` before each bisect batch; its error stops the bisect.
fn attribute<E: From<KzgFailure>>(
    cells: &[KzgCellProof],
    backend: &dyn KzgBackend,
    mut step: impl FnMut() -> Result<(), E>,
) -> Result<Vec<ColumnResult>, E> {
    let columns = group(cells);
    // Ascending positions in `columns` of the columns that are verified.
    let checked: Vec<usize> = (0..columns.len())
        .filter(|&c| columns[c].1.iter().all(|&i| well_formed(&cells[i])))
        .collect();
    // Columns `checked[from..to]` as one batch.
    let verify = |from: usize, to: usize| -> Result<bool, E> {
        let picked = &checked[from..to];
        let n = picked.iter().map(|&c| columns[c].1.len()).sum();
        let members = picked
            .iter()
            .flat_map(|&c| columns[c].1.iter().map(|&i| &cells[i]));
        let batch = decode(members, n).map_err(|_| KzgFailure::BadInput)?;
        Ok(backend.verify(&batch)?)
    };
    let mut valid = vec![true; checked.len()];
    if !checked.is_empty() && !verify(0, checked.len())? {
        let mut half = |from, to| {
            step()?;
            verify(from, to)
        };
        bisect(0, checked.len(), &mut half, &mut valid)?;
    }
    Ok(columns
        .iter()
        .enumerate()
        .map(|(c, &(cell_index, _))| {
            let verdict = match checked.binary_search(&c) {
                Ok(k) if valid[k] => ColumnVerdict::Valid,
                Ok(_) => ColumnVerdict::Invalid,
                Err(_) => ColumnVerdict::DecodeError,
            };
            ColumnResult {
                cell_index,
                verdict,
            }
        })
        .collect())
}

/// The columns of `cells` in order of first appearance: each `cell_index` with the positions of
/// its cells.
fn group(cells: &[KzgCellProof]) -> Vec<(u64, Vec<usize>)> {
    let mut slots = HashMap::new();
    let mut columns: Vec<(u64, Vec<usize>)> = Vec::new();
    for (i, c) in cells.iter().enumerate() {
        let slot = *slots.entry(c.cell_index).or_insert_with(|| {
            columns.push((c.cell_index, Vec::new()));
            columns.len() - 1
        });
        columns[slot].1.push(i);
    }
    columns
}

/// Columns `from..to` failed as one batch: clears `valid` for each invalid one. `verify(a, b)`
/// checks columns `a..b` as one batch. A half that verifies is valid. When the first half
/// verifies, the failure is in the second, which is split without being verified whole again (a
/// batch of valid cells always verifies).
fn bisect<E>(
    from: usize,
    to: usize,
    verify: &mut dyn FnMut(usize, usize) -> Result<bool, E>,
    valid: &mut [bool],
) -> Result<(), E> {
    if to - from == 1 {
        valid[from] = false;
        return Ok(());
    }
    let mid = from + (to - from) / 2;
    if verify(from, mid)? {
        return bisect(mid, to, verify, valid);
    }
    bisect(from, mid, verify, valid)?;
    if verify(mid, to)? {
        return Ok(());
    }
    bisect(mid, to, verify, valid)
}

/// Batch verdict for `cells`, from one backend call over every cell: VALID if the batch
/// verifies, `INVALID` if it does not, `DECODE_ERROR` with no KZG work if any cell is malformed.
/// A failing batch is not bisected, so no column is named ([`verify_columns`] names them). An
/// `Error` is returned only when there is no verdict; its status is then `OVERLOADED` (core
/// unavailable), never VALID. The server refuses an empty request before it gets here (see
/// [`crate::caps::check_kzg`]).
pub fn verify_cells(
    cells: &[KzgCellProof],
    backend: &dyn KzgBackend,
) -> (VerifyStatus, Option<Error>) {
    match batch_status(cells, backend) {
        Ok(status) => (status, None),
        Err(failure) => no_verdict(failure),
    }
}

/// [`verify_cells`]'s status: one backend call, never a bisect.
fn batch_status(
    cells: &[KzgCellProof],
    backend: &dyn KzgBackend,
) -> Result<VerifyStatus, KzgFailure> {
    if !cells.iter().all(well_formed) {
        return Ok(VerifyStatus::DecodeError);
    }
    let batch = decode(cells.iter(), cells.len()).map_err(|_| KzgFailure::BadInput)?;
    if backend.verify(&batch)? {
        return Ok(VerifyStatus::Valid);
    }
    tracing::debug!(cells = cells.len(), "KZG batch failed verification");
    Ok(VerifyStatus::Invalid)
}

fn no_verdict(failure: KzgFailure) -> (VerifyStatus, Option<Error>) {
    match failure {
        KzgFailure::BadInput => (VerifyStatus::DecodeError, None),
        KzgFailure::Internal(detail) => unavailable(&detail),
    }
}

/// Why a gated job stopped without its verdict.
enum Halt {
    Failed(KzgFailure),
    Closed,
    Late,
}

impl From<KzgFailure> for Halt {
    fn from(failure: KzgFailure) -> Self {
        Self::Failed(failure)
    }
}

/// Whether a gated job may go on: its stream is open and so is its deadline, on both clocks.
fn gate(deadline: &Deadline, closed: &AtomicBool, clock: &dyn WallClock) -> Result<(), Halt> {
    if closed.load(Ordering::SeqCst) {
        Err(Halt::Closed)
    } else if deadline.open(clock) {
        Ok(())
    } else {
        Err(Halt::Late)
    }
}

/// [`verify_cells`] for a job admitted with `deadline`, run on a blocking thread: `None` if its
/// stream closed before it ran (nothing is answered), `DEADLINE_EXCEEDED` with no KZG work if the
/// deadline is no longer open on both clocks (the job may have waited for a thread past it, and a
/// wall clock that steps backwards cannot reopen it). Both are checked again once the one batch
/// call returns, so a verdict reached past the deadline is `DEADLINE_EXCEEDED` and one for a
/// closed stream is not answered.
pub fn verify_cells_gated(
    cells: &[KzgCellProof],
    deadline: &Deadline,
    closed: &AtomicBool,
    clock: &dyn WallClock,
    backend: &dyn KzgBackend,
) -> Option<(VerifyStatus, Option<Error>)> {
    let run = || -> Result<VerifyStatus, Halt> {
        gate(deadline, closed, clock)?;
        let status = batch_status(cells, backend)?;
        gate(deadline, closed, clock)?;
        Ok(status)
    };
    match run() {
        Ok(status) => Some((status, None)),
        Err(Halt::Failed(failure)) => Some(no_verdict(failure)),
        Err(Halt::Closed) => None,
        Err(Halt::Late) => Some((VerifyStatus::DeadlineExceeded, None)),
    }
}

/// Every cell and proof of each of `rows`, for a job admitted with `deadline`, run on a blocking
/// thread: all the rows, or the error that stopped them. `None` if the stream closed (nothing is
/// answered). The stream and the deadline are checked before each row and after the last one, so a
/// job runs at most one row past its deadline.
///
/// A row with a field element that is not canonical is `ERROR_CODE_INVALID`. The shape of the rows
/// is the caller's check ([`crate::caps::check_recover`]).
pub fn recover_rows_gated(
    rows: &[RecoverCellsRow],
    deadline: &Deadline,
    closed: &AtomicBool,
    clock: &dyn WallClock,
    backend: &dyn KzgBackend,
) -> Option<Result<Vec<RecoveredRow>, Error>> {
    let run = || -> Result<Vec<RecoveredRow>, Halt> {
        let mut recovered = Vec::with_capacity(rows.len());
        for row in rows {
            gate(deadline, closed, clock)?;
            let cells: Vec<Cell> = row
                .cells
                .iter()
                .map(|c| Cell::from_bytes(c).map_err(|_| KzgFailure::BadInput))
                .collect::<Result<_, _>>()?;
            recovered.push(backend.recover(&row.cell_indices, &cells)?);
        }
        gate(deadline, closed, clock)?;
        Ok(recovered)
    };
    match run() {
        Ok(recovered) => Some(Ok(recovered)),
        Err(Halt::Closed) => None,
        Err(Halt::Late) => Some(Err(recovery_late())),
        Err(Halt::Failed(KzgFailure::BadInput)) => Some(Err(wire_error(
            ErrorCode::Invalid,
            "a cell does not decode to canonical field elements",
        ))),
        Err(Halt::Failed(KzgFailure::Internal(detail))) => {
            Some(Err(wire_error(ErrorCode::ResourceUnavailable, detail)))
        }
    }
}

/// The answer to a recovery that was not finished by its deadline.
#[must_use]
pub fn recovery_late() -> Error {
    wire_error(
        ErrorCode::DeadlineExceeded,
        "not recovered by the request's deadline",
    )
}

/// The no-verdict answer: `OVERLOADED` plus `ERROR_CODE_RESOURCE_UNAVAILABLE`.
#[must_use]
pub fn unavailable(detail: &str) -> (VerifyStatus, Option<Error>) {
    (
        VerifyStatus::Overloaded,
        Some(wire_error(ErrorCode::ResourceUnavailable, detail)),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::proto::verify::verify_service_client::VerifyServiceClient;
    use crate::proto::verify::{
        recover_cells_response, RecoverCellsRequest, RecoverCellsRequestBody,
    };
    use std::sync::OnceLock;

    /// crypto-kzg's vendored consensus-specs v1.7.0-beta.4 mainnet setup.
    pub(crate) fn setup_config() -> TrustedSetupConfig {
        TrustedSetupConfig {
            path: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../crypto-kzg/data/trusted_setup_4096.json"),
        }
    }

    fn backend() -> &'static PinnedKzgBackend {
        static B: OnceLock<PinnedKzgBackend> = OnceLock::new();
        B.get_or_init(|| PinnedKzgBackend::load(&setup_config()).unwrap())
    }

    fn cell(index: u64) -> KzgCellProof {
        KzgCellProof {
            commitment: [&[0xc0u8][..], &[0u8; 47][..]].concat(),
            cell_index: index,
            cell: vec![0; 2048],
            proof: [&[0xc0u8][..], &[0u8; 47][..]].concat(),
        }
    }

    #[test]
    fn only_the_beta4_mainnet_setup_loads() {
        assert!(PinnedKzgBackend::load(&setup_config()).is_ok());

        let mut bytes = std::fs::read(setup_config().path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x20;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trusted_setup_4096.json");
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            PinnedKzgBackend::load(&TrustedSetupConfig { path }),
            Err(SetupError::DigestMismatch { expected, .. }) if expected == BETA4_MAINNET_SHA256
        ));
    }

    #[test]
    fn zero_polynomial_cell_verifies_against_the_pinned_setup() {
        // Commitment and proof at infinity open the all-zero cell: a valid identity case.
        assert_eq!(
            verify_cells(&[cell(0), cell(127)], backend()),
            (VerifyStatus::Valid, None)
        );
    }

    #[test]
    fn wrong_lengths_and_out_of_range_index_are_decode_errors() {
        let mut short_commitment = cell(0);
        short_commitment.commitment.pop();
        let mut short_cell = cell(0);
        short_cell.cell.pop();
        let mut long_proof = cell(0);
        long_proof.proof.push(0);
        let mut empty_proof = cell(0);
        empty_proof.proof.clear();
        for bad in [
            short_commitment,
            short_cell,
            long_proof,
            empty_proof,
            cell(128),
        ] {
            assert_eq!(
                verify_cells(&[cell(1), bad], backend()),
                (VerifyStatus::DecodeError, None)
            );
        }
    }

    #[test]
    fn invalid_point_is_a_decode_error_and_wrong_proof_is_invalid() {
        let mut not_on_curve = cell(0);
        not_on_curve.commitment = vec![0xff; 48];
        assert_eq!(
            verify_cells(&[not_on_curve], backend()),
            (VerifyStatus::DecodeError, None)
        );
        let mut nonzero_cell = cell(3);
        nonzero_cell.cell[31] = 1;
        assert_eq!(
            verify_cells(&[nonzero_cell], backend()),
            (VerifyStatus::Invalid, None)
        );
    }

    #[test]
    fn internal_failure_is_an_error_never_a_verdict() {
        struct Broken;
        impl KzgBackend for Broken {
            fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
                Err(KzgFailure::Internal("c-kzg malloc".into()))
            }
        }
        let (status, err) = verify_cells(&[cell(0)], &Broken);
        assert_ne!(status, VerifyStatus::Valid);
        assert_ne!(status, VerifyStatus::Unspecified);
        assert_eq!(err.unwrap().code(), ErrorCode::ResourceUnavailable);
    }

    /// Counts the batches it is asked to verify; every one verifies.
    #[derive(Default)]
    struct Counting(std::sync::atomic::AtomicUsize);
    impl KzgBackend for Counting {
        fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(true)
        }
    }

    /// A wall clock the test sets by hand.
    struct Manual(std::sync::atomic::AtomicU64);
    impl WallClock for Manual {
        fn now_unix_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_monotonic_deadline_past_stops_the_job_though_the_wall_clock_stepped_back() {
        use std::sync::atomic::Ordering;
        let clock = Manual(std::sync::atomic::AtomicU64::new(1_000));
        let deadline = Deadline::new(1_010, &clock).unwrap();
        let open = AtomicBool::new(false);
        let counting = Counting::default();
        assert_eq!(
            verify_cells_gated(&[cell(0)], &deadline, &open, &clock, &counting),
            Some((VerifyStatus::Valid, None))
        );
        // The job then waits for a blocking thread past its monotonic deadline, and the wall
        // clock steps back meanwhile: the wire deadline alone would still look open.
        tokio::time::advance(std::time::Duration::from_millis(20)).await;
        clock.0.store(500, Ordering::SeqCst);
        assert_eq!(
            verify_cells_gated(&[cell(0)], &deadline, &open, &clock, &counting),
            Some((VerifyStatus::DeadlineExceeded, None))
        );
        assert_eq!(counting.0.load(Ordering::SeqCst), 1, "no KZG work after it");
        let closed = AtomicBool::new(true);
        assert_eq!(
            verify_cells_gated(&[cell(0)], &deadline, &closed, &clock, &counting),
            None,
            "a closed stream answers nothing"
        );
    }

    /// A batch verifies unless it holds a cell of a `bad` column. Records the `cell_index` of
    /// every cell of every batch it is asked to verify.
    struct BadColumns {
        bad: Vec<u64>,
        calls: std::sync::Mutex<Vec<Vec<u64>>>,
    }

    impl BadColumns {
        fn new(bad: impl IntoIterator<Item = u64>) -> Self {
            Self {
                bad: bad.into_iter().collect(),
                calls: std::sync::Mutex::default(),
            }
        }
        fn calls(&self) -> Vec<Vec<u64>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl KzgBackend for BadColumns {
        fn verify(&self, c: &PreparedCells) -> Result<bool, KzgFailure> {
            self.calls.lock().unwrap().push(c.cell_indices().to_vec());
            Ok(!c.cell_indices().iter().any(|i| self.bad.contains(i)))
        }
    }

    fn results(order: impl IntoIterator<Item = u64>, invalid: &[u64]) -> Vec<ColumnResult> {
        order
            .into_iter()
            .map(|cell_index| ColumnResult {
                cell_index,
                verdict: if invalid.contains(&cell_index) {
                    ColumnVerdict::Invalid
                } else {
                    ColumnVerdict::Valid
                },
            })
            .collect()
    }

    #[test]
    fn a_valid_request_is_one_batch_call() {
        let cells: Vec<_> = (0..128).rev().chain(0..128).map(cell).collect();
        let backend = BadColumns::new([]);
        assert_eq!(
            verify_columns(&cells, &backend),
            Ok(results((0..128).rev(), &[]))
        );
        let calls = backend.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 256, "every cell, flattened");
    }

    #[test]
    fn every_invalid_column_is_named() {
        // Two blobs per column; the columns first appear in reverse order.
        let cells: Vec<_> = (0..128).rev().chain(0..128).map(cell).collect();
        let bad = [0, 41, 42, 127];
        let backend = BadColumns::new(bad);
        assert_eq!(
            verify_columns(&cells, &backend),
            Ok(results((0..128).rev(), &bad))
        );
        let calls = backend.calls();
        assert_eq!(calls[0].len(), 256, "the whole request first");
        assert!(calls.len() > 1, "then a bisect");
        for call in &calls[1..] {
            assert!(call.len() < 256);
            for index in call {
                let n = call.iter().filter(|i| *i == index).count();
                assert_eq!(n, 2, "column {index} is checked whole: {call:?}");
            }
        }
    }

    #[test]
    fn malformed_columns_are_decode_errors_and_the_rest_are_verified() {
        let mut short = cell(5);
        short.cell.pop();
        let cells = [cell(1), short, cell(5), cell(200), cell(3)];
        let backend = BadColumns::new([3]);
        let mut want = results([1, 5, 200, 3], &[3]);
        want[1].verdict = ColumnVerdict::DecodeError;
        want[2].verdict = ColumnVerdict::DecodeError;
        assert_eq!(verify_columns(&cells, &backend), Ok(want));
        assert_eq!(
            backend.calls()[0],
            [1, 3],
            "one call over the well-formed columns"
        );
        // The batch status does no KZG work for a request with a malformed cell.
        let backend = BadColumns::new([]);
        assert_eq!(
            verify_cells(&cells, &backend),
            (VerifyStatus::DecodeError, None)
        );
        assert!(backend.calls().is_empty());
    }

    #[test]
    fn the_batch_status_is_valid_only_if_every_column_is() {
        let cells: Vec<_> = (0..8).map(cell).collect();
        assert_eq!(
            verify_cells(&cells, &BadColumns::new([])),
            (VerifyStatus::Valid, None)
        );
        assert_eq!(
            verify_cells(&cells, &BadColumns::new([6])),
            (VerifyStatus::Invalid, None)
        );
    }

    /// In the bisect of the naming path, a backend error is no verdict. The aggregate status
    /// takes one call, so the same backend gives it `INVALID` and is not asked again.
    #[test]
    fn a_backend_error_in_the_bisect_is_no_verdict() {
        /// The whole batch fails; every later call fails inside the library.
        #[derive(Default)]
        struct FailsThenBreaks(std::sync::atomic::AtomicUsize);
        impl KzgBackend for FailsThenBreaks {
            fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
                match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    0 => Ok(false),
                    _ => Err(KzgFailure::Internal("c-kzg malloc".into())),
                }
            }
        }
        let cells: Vec<_> = (0..4).map(cell).collect();
        assert_eq!(
            verify_columns(&cells, &FailsThenBreaks::default()),
            Err(KzgFailure::Internal("c-kzg malloc".into()))
        );
        let backend = FailsThenBreaks::default();
        assert_eq!(
            verify_cells(&cells, &backend),
            (VerifyStatus::Invalid, None)
        );
        assert_eq!(backend.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Fails every batch. Its first call steps the wall clock past the deadline or closes the
    /// stream.
    struct FailsAndStops {
        clock: std::sync::Arc<Manual>,
        closed: std::sync::Arc<AtomicBool>,
        close: bool,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl KzgBackend for FailsAndStops {
        fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.close {
                self.closed.store(true, Ordering::SeqCst);
            } else {
                self.clock.0.store(u64::MAX, Ordering::SeqCst);
            }
            Ok(false)
        }
    }

    /// The deadline passes or the stream closes while the first batch runs: the gated status
    /// gives no verdict, and no KZG work follows.
    #[test]
    fn a_batch_that_ends_late_or_after_close_gives_no_verdict() {
        let cells: Vec<_> = (0..16).map(cell).collect();
        for close in [false, true] {
            let backend = FailsAndStops {
                clock: std::sync::Arc::new(Manual(std::sync::atomic::AtomicU64::new(1_000))),
                closed: std::sync::Arc::default(),
                close,
                calls: std::sync::atomic::AtomicUsize::new(0),
            };
            let (clock, closed) = (backend.clock.as_ref(), backend.closed.as_ref());
            let deadline = Deadline::new(60_000, clock).unwrap();
            let got = verify_cells_gated(&cells, &deadline, closed, clock, &backend);
            let want = (!close).then_some((VerifyStatus::DeadlineExceeded, None));
            assert_eq!(got, want, "close: {close}");
            assert_eq!(
                backend.calls.load(Ordering::SeqCst),
                1,
                "no KZG work after the first batch"
            );
        }
    }

    /// The aggregate status does not name columns. A request whose 128 columns all fail is one
    /// backend call, not the 255 calls of a full bisect. So is a request with one failing
    /// column, and so is the gated path the server runs.
    #[test]
    fn an_aggregate_status_is_one_backend_call() {
        let cells: Vec<_> = (0..128).map(cell).collect();
        for bad in [(0..128).collect::<Vec<u64>>(), vec![77]] {
            let backend = BadColumns::new(bad.iter().copied());
            assert_eq!(
                verify_cells(&cells, &backend),
                (VerifyStatus::Invalid, None)
            );
            assert_eq!(
                backend.calls().len(),
                1,
                "{} failing columns: one batch call",
                bad.len()
            );
        }
        let clock = Manual(std::sync::atomic::AtomicU64::new(1_000));
        let deadline = Deadline::new(60_000, &clock).unwrap();
        let open = AtomicBool::new(false);
        let backend = BadColumns::new(0..128);
        assert_eq!(
            verify_cells_gated(&cells, &deadline, &open, &clock, &backend),
            Some((VerifyStatus::Invalid, None))
        );
        assert_eq!(backend.calls().len(), 1, "gated: one batch call");
    }

    /// The naming path keeps full attribution: it names every failing column. When all 128
    /// columns fail, that is 255 backend calls (the worst case). A smaller mixed request names
    /// each failing column and no other.
    #[test]
    fn verify_columns_names_every_failing_column() {
        let all: Vec<u64> = (0..128).collect();
        let cells: Vec<_> = all.iter().copied().map(cell).collect();
        let backend = BadColumns::new(all.iter().copied());
        assert_eq!(
            verify_columns(&cells, &backend),
            Ok(results(all.iter().copied(), &all))
        );
        assert_eq!(backend.calls().len(), 255);

        // Twelve columns of two blobs each; four of them fail.
        let cells: Vec<_> = (0..12).chain(0..12).map(cell).collect();
        let bad = [1, 6, 7, 11];
        let backend = BadColumns::new(bad);
        assert_eq!(verify_columns(&cells, &backend), Ok(results(0..12, &bad)));
    }

    /// Fails every batch that holds a cell of a `bad` column, and records each batch. When it
    /// is asked about a batch that is one bad column, which the bisect names next, it steps the
    /// wall clock past the deadline or closes the stream.
    struct StopsAtTheFirstNamedColumn {
        bad: Vec<u64>,
        clock: std::sync::Arc<Manual>,
        closed: std::sync::Arc<AtomicBool>,
        close: bool,
        calls: std::sync::Mutex<Vec<Vec<u64>>>,
    }

    impl KzgBackend for StopsAtTheFirstNamedColumn {
        fn verify(&self, c: &PreparedCells) -> Result<bool, KzgFailure> {
            let indices = c.cell_indices();
            self.calls.lock().unwrap().push(indices.to_vec());
            let fails = indices.iter().any(|i| self.bad.contains(i));
            let one_column = indices.iter().all(|i| *i == indices[0]);
            if fails && one_column {
                if self.close {
                    self.closed.store(true, Ordering::SeqCst);
                } else {
                    self.clock.0.store(u64::MAX, Ordering::SeqCst);
                }
            }
            Ok(!fails)
        }
    }

    /// A gated bisect runs several sub-batches deep and names its first failing column. Then
    /// the deadline passes or the stream closes: the next step stops the bisect. No backend
    /// call follows, and the result is the halt, not a partial list of column verdicts.
    #[test]
    fn a_gated_bisect_stops_after_the_first_named_column() {
        // Sixteen columns of two blobs each; columns 0 and 9 fail.
        let cells: Vec<_> = (0..16).chain(0..16).map(cell).collect();
        for close in [false, true] {
            let backend = StopsAtTheFirstNamedColumn {
                bad: vec![0, 9],
                clock: std::sync::Arc::new(Manual(std::sync::atomic::AtomicU64::new(1_000))),
                closed: std::sync::Arc::default(),
                close,
                calls: std::sync::Mutex::default(),
            };
            let (clock, closed) = (backend.clock.as_ref(), backend.closed.as_ref());
            let deadline = Deadline::new(60_000, clock).unwrap();
            // The gate of the gated entry points: closed first, then the deadline.
            let gate = || {
                if closed.load(Ordering::SeqCst) {
                    Err(Halt::Closed)
                } else if deadline.open(clock) {
                    Ok(())
                } else {
                    Err(Halt::Late)
                }
            };
            let got = attribute(&cells, &backend, gate);
            if close {
                assert!(matches!(got, Err(Halt::Closed)), "close: the bisect halts");
            } else {
                assert!(matches!(got, Err(Halt::Late)), "deadline: the bisect halts");
            }
            let calls = backend.calls.lock().unwrap().clone();
            // The whole request, then columns 0..8, 0..4, 0..2 and column 0 alone, each batch
            // with the two cells of a column side by side.
            let want: Vec<Vec<u64>> = [8, 4, 2, 1]
                .into_iter()
                .map(|n| (0..n).flat_map(|c| [c, c]).collect())
                .collect();
            assert_eq!(
                calls.len(),
                5,
                "close: {close}: no backend call after the stop"
            );
            assert_eq!(calls[0].len(), 32, "close: {close}");
            assert_eq!(calls[1..], want[..], "close: {close}");
        }
    }

    #[test]
    fn crypto_kzg_errors_are_classified() {
        assert_eq!(
            classify(KzgError::CellIndexOutOfRange {
                position: 0,
                cell_index: 128
            }),
            KzgFailure::BadInput
        );
        assert_eq!(
            classify(KzgError::Backend(BackendError::InvalidBytesLength(
                "x".into()
            ))),
            KzgFailure::BadInput
        );
        assert!(matches!(
            classify(KzgError::Backend(BackendError::InvalidTrustedSetup(
                "x".into()
            ))),
            KzgFailure::Internal(_)
        ));
    }

    /// 64 cells whose bytes are all `fill`.
    fn half(fill: u8) -> RecoverCellsRow {
        RecoverCellsRow {
            cell_indices: (0..64).collect(),
            cells: vec![vec![fill; BYTES_PER_CELL]; 64],
        }
    }

    /// Answers each row with its first cell only, and then runs `after` with the count of calls.
    struct Rows<F> {
        calls: std::sync::atomic::AtomicUsize,
        after: F,
    }

    impl<F: Fn(usize) + Send + Sync + 'static> Rows<F> {
        fn new(after: F) -> Self {
            let calls = std::sync::atomic::AtomicUsize::new(0);
            Self { calls, after }
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl<F: Fn(usize) + Send + Sync + 'static> KzgBackend for Rows<F> {
        fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
            Ok(false)
        }
        fn recover(&self, _: &[u64], cells: &[Cell]) -> Result<RecoveredRow, KzgFailure> {
            (self.after)(self.calls.fetch_add(1, Ordering::SeqCst) + 1);
            Ok(RecoveredRow {
                cells: vec![cells[0].to_bytes().to_vec()],
                proofs: vec![],
            })
        }
    }

    /// [`recover_rows_gated`] with an open stream and a far deadline.
    fn recover(
        rows: &[RecoverCellsRow],
        backend: &dyn KzgBackend,
    ) -> Result<Vec<RecoveredRow>, Error> {
        let clock = Manual(std::sync::atomic::AtomicU64::new(1_000));
        let deadline = Deadline::new(60_000, &clock).unwrap();
        recover_rows_gated(rows, &deadline, &AtomicBool::new(false), &clock, backend)
            .expect("the stream is open")
    }

    #[test]
    fn each_row_is_recovered_in_request_order() {
        let got = recover(&[half(1), half(2)], &Rows::new(|_| {})).unwrap();
        let first: Vec<u8> = got.iter().map(|row| row.cells[0][0]).collect();
        assert_eq!(first, [1, 2]);
    }

    #[test]
    fn a_row_that_is_not_canonical_is_invalid_and_a_library_failure_is_unavailable() {
        let err = recover(&[half(0), half(0xff)], backend()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Invalid, "no row of the request");
        let err = recover(&[half(0)], &Counting::default()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceUnavailable);
    }

    /// The deadline passes or the stream closes while row `at` of three runs: no row follows it,
    /// and no row is answered, not even when `at` is the last one.
    #[test]
    fn a_recovery_stops_between_rows() {
        use std::sync::{atomic::AtomicU64, Arc};
        for (close, at) in [(false, 2), (true, 2), (false, 3), (true, 3)] {
            let clock = Arc::new(Manual(AtomicU64::new(1_000)));
            let closed = Arc::new(AtomicBool::new(false));
            let (late, end) = (clock.clone(), closed.clone());
            let backend = Rows::new(move |calls| {
                if calls == at && close {
                    end.store(true, Ordering::SeqCst);
                } else if calls == at {
                    late.0.store(60_001, Ordering::SeqCst);
                }
            });
            let deadline = Deadline::new(60_000, clock.as_ref()).unwrap();
            let rows = vec![half(0); 3];
            let got = recover_rows_gated(&rows, &deadline, &closed, clock.as_ref(), &backend);
            let got = got.map(|r| r.map_err(|e| e.code()));
            let want = (!close).then_some(Err(ErrorCode::DeadlineExceeded));
            assert_eq!(got, want, "close: {close}, at {at}");
            assert_eq!(backend.calls(), at, "close: {close}, at {at}");
        }
    }

    /// Sends `rows` as request 1 of a new RecoverCells stream to `client`, padded to `total`
    /// encoded bytes through its last cell if given, and returns the error the stream fails with.
    async fn refused(
        mut client: VerifyServiceClient<tonic::transport::Channel>,
        hello: crate::proto::common::Hello,
        rows: Vec<RecoverCellsRow>,
        total: Option<usize>,
    ) -> Error {
        use crate::frame::OutFrame;
        use prost::Message;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.send(RecoverCellsRequest::hello(hello)).await.unwrap();
        let frames = tokio_stream::wrappers::ReceiverStream::new(rx);
        let mut replies = client.recover_cells(frames).await.unwrap().into_inner();
        let generation = match replies.message().await.unwrap().unwrap().frame {
            Some(recover_cells_response::Frame::Hello(h)) => h.generation,
            other => panic!("expected the server hello, got {other:?}"),
        };
        let mut body = RecoverCellsRequestBody {
            request_id: 1,
            rows,
            deadline_unix_ms: crate::wire::now_unix_ms() + 60_000,
            generation,
        };
        while let Some(total) = total {
            let len = RecoverCellsRequest::body(body.clone()).encoded_len();
            if len == total {
                break;
            }
            let cell = body.rows.last_mut().unwrap().cells.last_mut().unwrap();
            cell.resize(cell.len() + total - len, 0);
        }
        tx.send(RecoverCellsRequest::body(body)).await.unwrap();
        let failed = replies.message().await.expect_err("the stream fails");
        crate::wire::error_from_status(&failed)
    }

    /// An oversize RecoverCells request never reaches the KZG library. A message over 8 MiB is
    /// refused from the gRPC frame header, before the protobuf is decoded. One of exactly 8 MiB
    /// is decoded, and then refused for its cell of the wrong length. One row over the blob limit
    /// is refused before a cell is decoded.
    #[tokio::test]
    async fn recover_oversize() {
        use crate::caps::MAX_KZG_MESSAGE_BYTES;
        use crate::server::{serve_uds, Limits, ServerConfig, VerifyServer};
        let hello = crate::proto::common::Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            blob_schedule: vec![crate::proto::common::BlobScheduleEntry {
                epoch: 0,
                max_blobs_per_block: 21,
            }],
            ..Default::default()
        };
        let uid = ipc::uds::Ownership::current().uid;
        let dir = tempfile::tempdir().unwrap();
        let kzg = std::sync::Arc::new(Rows::new(|_| {}));
        let server = VerifyServer::with_backends(
            ServerConfig {
                handshake: crate::handshake::Handshake::new(hello.clone(), 1),
                peer_uid: uid,
                trusted_setup: setup_config(),
                limits: Limits::default(),
                pubkey_snapshot: dir.path().join("pubkeys.bin"),
                snapshot_interval: crate::server::DEFAULT_SNAPSHOT_INTERVAL,
            },
            crate::feed::SharedCache::default(),
            std::sync::Arc::new(crate::bls::BlstBackend),
            kzg.clone(),
        );
        let socket = dir.path().join("verify.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(serve_uds(listener, server.clone(), std::future::pending()));
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        let client = VerifyServiceClient::new(channel);

        for (rows, total, why) in [
            (1, Some(MAX_KZG_MESSAGE_BYTES + 1), "message cap"),
            (1, Some(MAX_KZG_MESSAGE_BYTES), "at position 63"),
            (22, None, "22 rows"),
        ] {
            let rows = vec![half(0); rows];
            let err = refused(client.clone(), hello.clone(), rows, total).await;
            assert_eq!(err.code(), ErrorCode::ContractViolation, "{why}");
            assert!(err.detail.contains(why), "{why}: {}", err.detail);
        }
        assert_eq!(kzg.calls(), 0);
        assert_eq!(server.contract_violations(), 3);
    }
}

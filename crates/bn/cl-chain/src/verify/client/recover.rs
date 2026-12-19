//! `RecoverCells` on the link of [`KzgClient`]: the rest of a block's cells and proofs from at
//! least half of them.
//!
//! The call has a stream of its own, with the same hello and fence counters as the VerifyKzg
//! stream, so a recovery that takes seconds holds no verdict back. It recovers, or it does not:
//! the outcome is never a verdict on a cell.

use super::{unix_deadline, KzgClient, Method, Opened, Received, Streams, LATE};
use ethswarm_proto::common::Hello;
use ethswarm_proto::verify::recover_cells_response_body::Result as Recovery;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{
    recover_cells_request, recover_cells_response, RecoverCellsRequest, RecoverCellsRequestBody,
    RecoverCellsResponse, RecoverCellsResponseBody, RecoverCellsRow, RecoveredRow,
};
use ipc::fence::{FencedRequest, RequestTag};
use std::time::Duration;
use tokio::time::Instant;
use tonic::transport::Channel;

/// verify.v1: the most rows in one RecoverCells request, if the network allows that many blobs.
pub const MAX_RECOVER_ROWS: usize = 31;
/// verify.v1: the largest encoded RecoverCells message in either direction, 8 MiB. The default
/// cap of a tonic client is 4 MiB, less than the answer for 16 rows.
pub const MAX_RECOVER_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Requests in flight on the stream: cl-verify runs no more at once, and each holds megabytes.
pub(super) const MAX_OUTSTANDING: usize = 4;

/// `CELLS_PER_EXT_BLOB`, and half of it: the fewest cells that recover a blob.
const CELLS: usize = 128;
const MIN_CELLS: usize = CELLS / 2;
const BYTES_PER_CELL: usize = 2_048;
const BYTES_PER_PROOF: usize = 48;

/// What cl-verify answered to one RecoverCells call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverOutcome {
    /// Every cell and proof of each row, in the order of the rows. They are right only if each
    /// row's cells were verified before the call.
    Recovered(Vec<RecoveredRow>),
    /// No rows: why, for the log. It proves nothing about the cells or about who sent them.
    NotRecovered(String),
}

/// `RecoverCells`.
pub(super) struct Recover;

impl Method for Recover {
    type Request = RecoverCellsRequest;
    type Response = RecoverCellsResponse;
    type Body = RecoverCellsResponseBody;
    const NAME: &'static str = "RecoverCells";

    fn hello(hello: Hello) -> RecoverCellsRequest {
        RecoverCellsRequest {
            frame: Some(recover_cells_request::Frame::Hello(hello)),
        }
    }

    fn received(response: RecoverCellsResponse) -> Received<RecoverCellsResponseBody> {
        match response.frame {
            Some(recover_cells_response::Frame::Hello(hello)) => Received::Hello(hello),
            Some(recover_cells_response::Frame::Body(body)) => Received::Body(body),
            None => Received::Empty,
        }
    }

    async fn open<S>(
        client: VerifyServiceClient<Channel>,
        requests: S,
    ) -> Opened<RecoverCellsResponse>
    where
        S: tokio_stream::Stream<Item = RecoverCellsRequest> + Send + 'static,
    {
        client
            .max_decoding_message_size(MAX_RECOVER_MESSAGE_BYTES)
            .recover_cells(requests)
            .await
    }
}

impl KzgClient {
    /// Every cell and proof of each of `rows`, within `timeout`. Each row is the known cells of one
    /// blob, at least 64 of them, that cl-verify found valid.
    ///
    /// Rows that cl-verify would refuse as a contract violation are not sent, as that would fail
    /// the other calls on the stream. cl-verify needs about 0.25 s of CPU for each row: split the
    /// rows of a full block over several calls to recover them in parallel.
    pub async fn recover_cells(
        &self,
        rows: Vec<RecoverCellsRow>,
        timeout: Duration,
    ) -> RecoverOutcome {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            let why = format!("not sent: no deadline {timeout:?} from now");
            return RecoverOutcome::NotRecovered(why);
        };
        match request(&self.recoveries, rows, deadline).await {
            Ok(recovered) => RecoverOutcome::Recovered(recovered),
            Err(why) => RecoverOutcome::NotRecovered(why),
        }
    }
}

/// The most rows that cl-verify takes on a stream opened with `hello`: one per blob of the largest
/// block in its schedules, and at most [`MAX_RECOVER_ROWS`].
fn max_rows(hello: &Hello) -> usize {
    let forks = hello.fork_schedule.iter().map(|f| f.max_blobs_per_block);
    let blobs = hello.blob_schedule.iter().map(|b| b.max_blobs_per_block);
    let most = forks.chain(blobs).max().unwrap_or(0);
    usize::try_from(most).map_or(MAX_RECOVER_ROWS, |most| most.min(MAX_RECOVER_ROWS))
}

/// The row rules of verify.v1.
fn recoverable(row: &RecoverCellsRow) -> bool {
    let indices = &row.cell_indices;
    indices.len() >= MIN_CELLS
        && indices.len() == row.cells.len()
        && indices.is_sorted_by(|a, b| a < b)
        && indices.last().is_some_and(|last| *last < CELLS as u64)
        && row.cells.iter().all(|c| c.len() == BYTES_PER_CELL)
}

async fn request(
    streams: &Streams<Recover>,
    rows: Vec<RecoverCellsRow>,
    deadline: Instant,
) -> Result<Vec<RecoveredRow>, String> {
    // `timeout_at` polls before its timer, so a call without time would open a stream.
    if Instant::now() >= deadline {
        return Err(LATE.into());
    }
    let max = max_rows(&streams.hello.now()?);
    if rows.is_empty() || rows.len() > max || !rows.iter().all(recoverable) {
        let got = rows.len();
        return Err(format!(
            "not sent: {got} rows of at most {max}, or a malformed row"
        ));
    }
    let link = match tokio::time::timeout_at(deadline, streams.live()).await {
        Ok(link) => link?,
        Err(_) => return Err(LATE.into()),
    };
    let asked = rows.len();
    let build = |tag: RequestTag| {
        let body = RecoverCellsRequestBody {
            request_id: tag.request_id,
            rows,
            deadline_unix_ms: unix_deadline(deadline),
            generation: tag.generation.get(),
        };
        let hashes = body.item_hashes();
        let frame = Some(recover_cells_request::Frame::Body(body));
        (RecoverCellsRequest { frame }, hashes)
    };
    let answer = link.exchange(build, deadline, Box::new(())).await;
    recovered(answer.map_err(super::Failure::why)?, asked)
}

/// The rows of a settled response: one whole row for each of the `asked` rows.
fn recovered(body: RecoverCellsResponseBody, asked: usize) -> Result<Vec<RecoveredRow>, String> {
    let rows = match body.result {
        Some(Recovery::Recovered(recovered)) => recovered.rows,
        Some(Recovery::Err(e)) => {
            return Err(format!("cl-verify error {:?}: {}", e.code(), e.detail))
        }
        None => {
            tracing::warn!("contract violation: a RecoverCells answer without a result");
            return Err("an answer without a result".into());
        }
    };
    let whole = |row: &RecoveredRow| {
        row.cells.len() == CELLS
            && row.proofs.len() == CELLS
            && row.cells.iter().all(|c| c.len() == BYTES_PER_CELL)
            && row.proofs.iter().all(|p| p.len() == BYTES_PER_PROOF)
    };
    if rows.len() != asked || !rows.iter().all(whole) {
        tracing::warn!(
            asked,
            answered = rows.len(),
            "contract violation: malformed RecoverCells rows"
        );
        return Err(format!("malformed answer: {} rows for {asked}", rows.len()));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::super::{KzgOutcome, KzgVerifier};
    use super::*;
    use crate::testing::{hello, ClVerify, Stub, StubVerify};
    use ipc::testkit::devnet::{devnet_hello, devnet_ms};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const TIMEOUT: Duration = Duration::from_secs(60);

    /// The `output` of cryptography-specs v0.1.0 `compute_cells_and_kzg_proofs_case_valid_2`,
    /// which crypto-kzg vendors: every cell and proof of one blob.
    fn vector() -> RecoveredRow {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crypto-kzg/tests/data/compute_cells_and_kzg_proofs_case_valid_2/data.yaml"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let values: Vec<Vec<u8>> = text
            .split('\'')
            .filter_map(|s| s.strip_prefix("0x"))
            .map(|s| hex::decode(s).unwrap())
            .collect();
        RecoveredRow {
            cells: values[1..=CELLS].to_vec(),
            proofs: values[CELLS + 1..].to_vec(),
        }
    }

    fn zero_row() -> RecoverCellsRow {
        RecoverCellsRow {
            cell_indices: (0..MIN_CELLS as u64).collect(),
            cells: vec![vec![0; BYTES_PER_CELL]; MIN_CELLS],
        }
    }

    fn why(outcome: RecoverOutcome) -> String {
        match outcome {
            RecoverOutcome::NotRecovered(why) => why,
            RecoverOutcome::Recovered(rows) => panic!("{} rows recovered", rows.len()),
        }
    }

    #[test]
    fn the_caps_are_those_of_cl_verify() {
        assert_eq!(MAX_RECOVER_ROWS, cl_verify::caps::MAX_RECOVER_ROWS);
        assert_eq!(
            MAX_RECOVER_MESSAGE_BYTES,
            cl_verify::caps::MAX_KZG_MESSAGE_BYTES
        );
        let limits = cl_verify::server::Limits::default();
        assert_eq!(MAX_OUTSTANDING, limits.max_recoveries);
        assert_eq!(MIN_CELLS, crypto_kzg::CELLS_PER_EXT_BLOB / 2);
        for (blobs, want) in [
            (9, 21),
            (21, 21),
            (24, 24),
            (31, 31),
            (32, 31),
            (u64::MAX, 31),
        ] {
            let mut hello = hello();
            hello.blob_schedule[0].max_blobs_per_block = blobs;
            assert_eq!(max_rows(&hello), want, "{blobs} blobs");
            assert_eq!(cl_verify::caps::max_recover_rows(&hello), want);
        }
    }

    #[tokio::test]
    async fn cl_verify_recovers_the_vector_from_its_second_half() {
        let served = ClVerify::start();
        let client = served.kzg_client().await;
        let whole = vector();
        let half = RecoverCellsRow {
            cell_indices: (64..128).collect(),
            cells: whole.cells[64..].to_vec(),
        };
        let mut bad = half.clone();
        bad.cells[0] = vec![0xff; BYTES_PER_CELL];
        let refused = why(client.recover_cells(vec![bad], TIMEOUT).await);
        assert!(refused.contains("Invalid"), "{refused}");
        assert_eq!(
            client.recover_cells(vec![half], TIMEOUT).await,
            RecoverOutcome::Recovered(vec![whole])
        );
    }

    /// The answer for 21 blobs is 5.6 MiB, over the 4 MiB that a tonic client takes by default.
    #[tokio::test]
    async fn the_answer_for_the_most_rows_is_received() {
        let served = StubVerify::start(Stub::Recovers(21));
        let client = served.kzg_client().await;
        let rows = vec![zero_row(); 21];
        let got = match client.recover_cells(rows, TIMEOUT).await {
            RecoverOutcome::Recovered(got) => Ok(got.len()),
            RecoverOutcome::NotRecovered(why) => Err(why),
        };
        assert_eq!(got, Ok(21));
    }

    #[test]
    fn only_whole_rows_are_recovered() {
        let whole = RecoveredRow {
            cells: vec![vec![0; BYTES_PER_CELL]; CELLS],
            proofs: vec![vec![0; BYTES_PER_PROOF]; CELLS],
        };
        let answer = |result| RecoverCellsResponseBody {
            result,
            ..Default::default()
        };
        let rows = |row: &RecoveredRow| {
            let rows = vec![row.clone()];
            answer(Some(Recovery::Recovered(
                ethswarm_proto::verify::RecoveredRows { rows },
            )))
        };
        assert_eq!(recovered(rows(&whole), 1), Ok(vec![whole.clone()]));
        let edits: [fn(&mut RecoveredRow); 4] = [
            |r| drop(r.cells.pop()),
            |r| drop(r.proofs.pop()),
            |r| r.cells[5].truncate(BYTES_PER_CELL - 1),
            |r| r.proofs[5].truncate(BYTES_PER_PROOF - 1),
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let mut row = whole.clone();
            edit(&mut row);
            assert!(recovered(rows(&row), 1).is_err(), "edit {i}");
        }
        assert!(recovered(rows(&whole), 2).is_err(), "a row is missing");
        assert!(recovered(answer(None), 1).is_err());
    }

    #[tokio::test]
    async fn a_silent_cl_verify_recovers_nothing_and_holds_no_verdict_back() {
        let served = StubVerify::start(Stub::Silent);
        let client = served.kzg_client().await;
        let late = why(client
            .recover_cells(vec![zero_row()], Duration::from_millis(50))
            .await);
        assert_eq!(late, LATE);
        assert_eq!(client.fence_metrics().counts().ignored, 1);
        let verdict = client.verify_cells(vec![Default::default()], Duration::from_millis(50));
        assert!(matches!(verdict.await, KzgOutcome::NoVerdict(_)));
        assert_eq!(served.streams_opened(), 2, "a stream for each method");
    }

    #[tokio::test]
    async fn a_call_without_time_or_without_a_deadline_opens_no_stream() {
        let served = StubVerify::start(Stub::Recovers(1));
        // Each stream open reads the clock for its hello.
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let clock = Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            u128::from(devnet_ms(0))
        });
        let client = served
            .network_kzg_client_on(devnet_hello("test"), clock)
            .await;
        let late = client.recover_cells(vec![zero_row()], Duration::ZERO);
        assert_eq!(why(late.await), LATE);
        let endless = client.recover_cells(vec![zero_row()], Duration::MAX);
        assert!(why(endless.await).contains("not sent"));
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rows_that_cl_verify_refuses_are_not_sent() {
        let served = StubVerify::start(Stub::Silent);
        let client = served.kzg_client().await;
        let edits: [fn(&mut RecoverCellsRow); 5] = [
            |r| {
                r.cell_indices.pop();
                r.cells.pop();
            },
            |r| drop(r.cells.pop()),
            |r| r.cell_indices[63] = 62,
            |r| r.cell_indices[63] = 128,
            |r| r.cells[9].truncate(BYTES_PER_CELL - 1),
        ];
        let mut refused: Vec<_> = edits
            .into_iter()
            .map(|edit| {
                let mut row = zero_row();
                edit(&mut row);
                vec![zero_row(), row]
            })
            .collect();
        // The test network has at most 21 blobs in a block.
        refused.extend([vec![], vec![zero_row(); 22]]);
        for rows in refused {
            let why = why(client.recover_cells(rows, TIMEOUT).await);
            assert!(why.contains("not sent"), "{why}");
        }
        assert_eq!(served.streams_opened(), 0);
    }
}

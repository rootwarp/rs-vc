//! recover_stream: what a RecoverCells stream answers when it recovers nothing. Every answer is an
//! error with the fence of its request, never an empty list of rows. Few recoveries run at once,
//! over all streams.

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cl_verify::kzg::{KzgBackend, KzgFailure, PreparedCells};
use cl_verify::proto::common::ErrorCode;
use cl_verify::proto::verify::{RecoverCellsRequest, RecoverCellsRow, RecoveredRow};
use cl_verify::server::Limits;
use cl_verify::wire::{error_from_status, now_unix_ms};
use common::*;
use crypto_kzg::Cell;

/// Holds every recovery until `open` is set.
#[derive(Default)]
struct Gate {
    calls: AtomicUsize,
    open: AtomicBool,
    /// A recovery waited about 10 s for `open`.
    gave_up: AtomicBool,
}

impl Gate {
    fn release(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl KzgBackend for Gate {
    fn verify(&self, _: &PreparedCells) -> Result<bool, KzgFailure> {
        Ok(false)
    }
    fn recover(&self, _: &[u64], _: &[Cell]) -> Result<RecoveredRow, KzgFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        for _ in 0..2_000 {
            if self.open.load(Ordering::SeqCst) {
                return Ok(RecoveredRow::default());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.gave_up.store(true, Ordering::SeqCst);
        panic!("the test never released the gate");
    }
}

async fn gated(max_recoveries: usize) -> (Harness, Arc<Gate>) {
    let gate = Arc::new(Gate::default());
    let h = start_with(Options {
        kzg: gate.clone(),
        limits: Limits {
            max_recoveries,
            ..Limits::default()
        },
        ..Options::default()
    })
    .await;
    (h, gate)
}

fn zero_row() -> RecoverCellsRow {
    RecoverCellsRow {
        cell_indices: (0..64).collect(),
        cells: vec![vec![0; 2048]; 64],
    }
}

fn one_row(request_id: u64) -> RecoverCellsRequest {
    recover_request(request_id, vec![zero_row()], far_deadline())
}

#[tokio::test]
async fn a_recovery_over_the_limit_is_overloaded_on_any_stream() {
    let (mut h, gate) = gated(1).await;
    let mut first = recover_open(&mut h.client, hello()).await;
    let mut second = recover_open(&mut h.client, hello()).await;
    first.send(one_row(1)).await;
    wait_for(|| gate.calls() == 1).await;
    // Answered at once, not after a wait for the slot until its deadline.
    let by = now_unix_ms() + 5_000;
    second.send(recover_request(1, vec![zero_row()], by)).await;
    assert_eq!(
        recover_reply(&mut second, 1).await,
        Err(ErrorCode::Overloaded)
    );
    gate.release();
    assert_eq!(
        recover_reply(&mut first, 1).await,
        Ok(vec![RecoveredRow::default()])
    );
    // The slot is free again.
    second.send(one_row(2)).await;
    assert!(recover_reply(&mut second, 2).await.is_ok());
    assert_eq!(gate.calls(), 2);
}

#[tokio::test]
async fn a_deadline_that_passed_recovers_nothing() {
    let (mut h, gate) = gated(4).await;
    let mut s = recover_open(&mut h.client, hello()).await;
    for (request_id, deadline) in [(1, 0), (2, now_unix_ms() - 1)] {
        s.send(recover_request(request_id, vec![zero_row()], deadline))
            .await;
        assert_eq!(
            recover_reply(&mut s, request_id).await,
            Err(ErrorCode::DeadlineExceeded)
        );
    }
    assert_eq!(gate.calls(), 0);
    // The deadline passes while the recovery runs: answered at the deadline, with the gate still
    // closed. On a loaded host a request can be late before its recovery starts: then the next
    // one gets twice the time.
    let mut request_id = 3;
    while gate.calls() == 0 {
        let by = now_unix_ms() + (100 << (request_id - 2));
        s.send(recover_request(request_id, vec![zero_row()], by))
            .await;
        assert_eq!(
            recover_reply(&mut s, request_id).await,
            Err(ErrorCode::DeadlineExceeded)
        );
        request_id += 1;
    }
    let waited = gate.gave_up.load(Ordering::SeqCst);
    assert!(!waited, "answered only when the recovery ended");
    gate.release();
}

/// The shape checks run before the deadline check, as for the two verification methods.
#[tokio::test]
async fn a_bad_shape_fails_the_stream_even_past_the_deadline() {
    let (mut h, gate) = gated(4).await;
    let mut short = zero_row();
    short.cells[3].pop();
    for rows in [vec![], vec![zero_row(), short]] {
        let mut s = recover_open(&mut h.client, hello()).await;
        s.send(recover_request(1, rows, 0)).await;
        let status = s.next().await.expect_err("no answer to a bad shape");
        let err = error_from_status(&status);
        assert_eq!(err.code(), ErrorCode::ContractViolation);
    }
    let mut s = recover_open(&mut h.client, hello()).await;
    let mut stale = one_row(1);
    common::Stamp::stamp(&mut stale, s.generation + 1);
    s.send_unstamped(stale).await;
    let err = s.expect_failure().await;
    assert_eq!(err.code(), ErrorCode::ContractViolation);
    assert_eq!(gate.calls(), 0);
}

//! A server-streaming answer of big frames with limits on its time and on its memory ([`bounded`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{timeout_at, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::Status;

use crate::stub::StubStream;

/// How long one answer may take \[est\].
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client may leave a frame \[est\].
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(2);

/// `frames` as a stream that holds `place` until the client has them or is gone. A client that does
/// not take a frame for [`FRAME_TIMEOUT`], or the whole answer in [`ANSWER_TIMEOUT`], loses the rest:
/// the frames and `place` are free then, but for the one frame on its way, and the stream ends with
/// `DEADLINE_EXCEEDED`.
pub fn bounded<T: Send + 'static>(
    frames: Vec<Result<T, Status>>,
    place: impl Send + 'static,
) -> StubStream<T> {
    let (tx, rx) = mpsc::channel(1);
    let cut = Arc::new(AtomicBool::new(false));
    let late = Arc::clone(&cut);
    crate::spawn_in_span(async move {
        let _place = place;
        let end = Instant::now() + ANSWER_TIMEOUT;
        for frame in frames {
            match timeout_at(end.min(Instant::now() + FRAME_TIMEOUT), tx.send(frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => return late.store(true, Ordering::Release),
            }
        }
    });
    let end = tokio_stream::once(()).filter_map(move |()| {
        let why = "the client did not take the answer in time";
        cut.load(Ordering::Acquire)
            .then(|| Err(Status::deadline_exceeded(why)))
    });
    Box::pin(ReceiverStream::new(rx).chain(end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Semaphore;
    use tokio::time::sleep;

    /// Reads an answer of `frames` frames, each after `wait`: the frames that came, the code of the
    /// end, and how long the place was held.
    async fn read(frames: u64, wait: Duration) -> (u64, Option<tonic::Code>, Duration) {
        let places = Arc::new(Semaphore::new(1));
        let place = Arc::clone(&places).try_acquire_owned().unwrap();
        let start = Instant::now();
        let mut answer = bounded((0..frames).map(Ok).collect(), place);
        let free = tokio::spawn(async move {
            let _free = places.acquire().await.unwrap();
            start.elapsed()
        });
        let (mut came, mut code) = (0, None);
        loop {
            sleep(wait).await;
            match answer.next().await {
                Some(Ok(frame)) => {
                    assert_eq!(frame, came);
                    came += 1;
                }
                Some(Err(status)) => code = Some(status.code()),
                None => return (came, code, free.await.unwrap()),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_reads_gets_the_whole_answer() {
        let (came, code, _) = read(20, Duration::from_millis(100)).await;
        assert_eq!((came, code), (20, None));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_frees_the_place() {
        let (came, code, held) = read(20, Duration::from_secs(60)).await;
        assert_eq!((came, code), (1, Some(tonic::Code::DeadlineExceeded)));
        assert!(
            (FRAME_TIMEOUT..FRAME_TIMEOUT * 2).contains(&held),
            "{held:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_client_loses_the_rest_at_the_end_of_the_answer() {
        let (came, code, held) = read(20, Duration::from_millis(1_500)).await;
        assert!((6..=8).contains(&came), "{came}");
        assert_eq!(code, Some(tonic::Code::DeadlineExceeded));
        assert!(
            (ANSWER_TIMEOUT..ANSWER_TIMEOUT * 2).contains(&held),
            "{held:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_is_gone_frees_the_place_at_once() {
        let places = Arc::new(Semaphore::new(1));
        let place = Arc::clone(&places).try_acquire_owned().unwrap();
        let start = Instant::now();
        drop(bounded((0..20).map(Ok).collect(), place));
        let _free = places.acquire().await.unwrap();
        assert!(start.elapsed() < FRAME_TIMEOUT);
    }
}

//! A server-streaming answer of big frames with limits on its time and on its memory ([`bounded`]).

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;

use crate::stub::StubStream;

/// How long one answer may take \[est\].
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client may leave a frame \[est\].
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(2);

/// The answers of one server whose bytes the clients do not all have \[est\].
pub const MAX_UNSENT_ANSWERS: usize = 16;

/// The places of a server's big answers. A place has two parts. An answer is open until its last
/// frame is on its way. It is unsent until the client has the bytes: the HTTP/2 layer takes a frame
/// whole, and keeps it as long as the client does not read.
#[derive(Clone, Debug)]
pub struct AnswerPlaces {
    open: Arc<Semaphore>,
    unsent: Arc<Semaphore>,
}

/// The place of one answer ([`AnswerPlaces::try_take`]), held until its last clone is gone.
#[derive(Clone, Debug)]
pub struct AnswerPlace {
    open: Arc<OwnedSemaphorePermit>,
    unsent: Arc<OwnedSemaphorePermit>,
}

impl AnswerPlaces {
    /// Places for `open` open answers, and for [`MAX_UNSENT_ANSWERS`] unsent ones.
    #[must_use]
    pub fn new(open: usize) -> Self {
        Self {
            open: Arc::new(Semaphore::new(open)),
            unsent: Arc::new(Semaphore::new(MAX_UNSENT_ANSWERS)),
        }
    }

    /// A place, if one is free.
    #[must_use]
    pub fn try_take(&self) -> Option<AnswerPlace> {
        let take = |places: &Arc<Semaphore>| Arc::clone(places).try_acquire_owned().ok();
        Some(AnswerPlace {
            open: Arc::new(take(&self.open)?),
            unsent: Arc::new(take(&self.unsent)?),
        })
    }
}

/// `frames` as a stream that holds `place`: its open part until the last frame is on its way, and the
/// other until the stream is dropped, which is after the client has the bytes or is gone. For that, a
/// small last frame must follow the big ones, as in each answer of payload envelopes. A client
/// that does not take a frame for [`FRAME_TIMEOUT`], or the whole answer in [`ANSWER_TIMEOUT`], loses
/// the rest: the frames and the open part are free then, but for the one frame on its way, and the
/// stream ends with `DEADLINE_EXCEEDED`.
pub fn bounded<T: Send + 'static>(
    frames: Vec<Result<T, Status>>,
    place: Option<AnswerPlace>,
) -> StubStream<T> {
    let (open, unsent) = place.map(|place| (place.open, place.unsent)).unzip();
    let (tx, rx) = mpsc::channel(1);
    let cut = Arc::new(AtomicBool::new(false));
    let late = Arc::clone(&cut);
    crate::spawn_in_span(async move {
        let _open = open;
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
    Box::pin(Unsent {
        frames: Box::pin(ReceiverStream::new(rx).chain(end)),
        pause: false,
        _place: unsent,
    })
}

/// `frames`, with a pause after each one. tonic drops a stream when it sees the end, and without the
/// pause it looks for the end together with the last frame. With it, the HTTP/2 layer first waits
/// until it has sent the frames before that one, but for its send buffer (400 KiB).
struct Unsent<T> {
    frames: StubStream<T>,
    pause: bool,
    _place: Option<Arc<OwnedSemaphorePermit>>,
}

impl<T> Stream for Unsent<T> {
    type Item = Result<T, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if std::mem::take(&mut self.pause) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let frame = ready!(self.frames.as_mut().poll_next(cx));
        self.pause = frame.is_some();
        Poll::Ready(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::sleep;

    /// Reads an answer of `frames` frames, each after `wait`: the frames that came, the code of the
    /// end, and how long the place was held.
    async fn read(frames: u64, wait: Duration) -> (u64, Option<tonic::Code>, Duration) {
        let places = AnswerPlaces::new(1);
        let place = places.try_take();
        let start = Instant::now();
        let mut answer = bounded((0..frames).map(Ok).collect(), place);
        let free = tokio::spawn(async move {
            let _free = places.open.acquire().await.unwrap();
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
    async fn an_answer_is_unsent_until_its_stream_is_gone() {
        let places = AnswerPlaces::new(1);
        let mut held = Vec::new();
        for _ in 0..MAX_UNSENT_ANSWERS {
            let mut answer = bounded(vec![Ok(0)], places.try_take());
            assert!(matches!(answer.next().await, Some(Ok(0))));
            assert!(answer.next().await.is_none());
            held.push(answer);
        }
        assert_eq!(places.open.available_permits(), 1);
        assert!(places.try_take().is_none());
        held.pop();
        assert!(places.try_take().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_is_gone_frees_the_place_at_once() {
        let places = AnswerPlaces::new(1);
        let place = places.try_take();
        let start = Instant::now();
        drop(bounded((0..20).map(Ok).collect(), place));
        let _free = places.open.acquire().await.unwrap();
        assert!(start.elapsed() < FRAME_TIMEOUT);
    }
}

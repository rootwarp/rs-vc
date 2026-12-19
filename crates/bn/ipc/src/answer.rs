//! A server-streaming answer of big frames with limits on its time and on its memory ([`bounded`]).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
///
/// Each caller UID has only a share of the unsent places, so the answers that a caller does not read
/// take no unsent place of another one. The share does not cover the open places, which all callers
/// have together: a caller that reads slowly, or opens a new call for each one that ends, can hold all
/// of them. Services with one UID are one caller, with one share.
#[derive(Clone, Debug)]
pub struct AnswerPlaces {
    open: Arc<Semaphore>,
    unsent: UnsentPlaces,
}

/// The place of one answer ([`AnswerPlaces::try_take`]), held until its last clone is gone.
#[derive(Clone, Debug)]
pub struct AnswerPlace {
    open: Arc<OwnedSemaphorePermit>,
    unsent: Arc<UnsentPlace>,
}

impl AnswerPlaces {
    /// Places for `open` open answers, and for [`MAX_UNSENT_ANSWERS`] unsent ones, at most
    /// `per_caller` of them for one caller UID. No caller can take the share of another one if the
    /// shares of all callers together are at most [`MAX_UNSENT_ANSWERS`].
    #[must_use]
    pub fn new(open: usize, per_caller: usize) -> Self {
        Self {
            open: Arc::new(Semaphore::new(open)),
            unsent: UnsentPlaces {
                held: Arc::default(),
                per_caller,
            },
        }
    }

    /// A place for `caller` ([`crate::peercred::peer_uid`]), if one is free and `caller` does not
    /// have its whole share.
    #[must_use]
    pub fn try_take(&self, caller: Option<u32>) -> Option<AnswerPlace> {
        Some(AnswerPlace {
            open: Arc::new(Arc::clone(&self.open).try_acquire_owned().ok()?),
            unsent: Arc::new(self.unsent.take(caller)?),
        })
    }
}

/// The unsent answers of each caller UID, `None` for a caller that is not on a Unix socket. A
/// caller without one has no entry.
#[derive(Clone, Debug)]
struct UnsentPlaces {
    held: Arc<Mutex<HashMap<Option<u32>, usize>>>,
    per_caller: usize,
}

impl UnsentPlaces {
    fn take(&self, caller: Option<u32>) -> Option<UnsentPlace> {
        let mut held = self.lock();
        let of_caller = held.get(&caller).copied().unwrap_or(0);
        if of_caller >= self.per_caller || held.values().sum::<usize>() >= MAX_UNSENT_ANSWERS {
            return None;
        }
        held.insert(caller, of_caller + 1);
        Some(UnsentPlace {
            places: self.clone(),
            caller,
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Option<u32>, usize>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The unsent part of one place. The drop gives it back.
#[derive(Debug)]
struct UnsentPlace {
    places: UnsentPlaces,
    caller: Option<u32>,
}

impl Drop for UnsentPlace {
    fn drop(&mut self) {
        let mut held = self.places.lock();
        if let Some(of_caller) = held.get_mut(&self.caller) {
            *of_caller -= 1;
            if *of_caller == 0 {
                held.remove(&self.caller);
            }
        }
    }
}

/// `frames` as a stream that holds `place`: its open part until the last frame is on its way, and the
/// unsent part until the stream is dropped. That is when the client is gone, or when the HTTP/2 layer
/// takes the end of the stream.
///
/// - If a small last frame follows the big ones, as in each answer of payload envelopes, the HTTP/2
///   layer takes the end only when less than 400 KiB (hyper's send buffer) of the big frames is not
///   sent. But a frame that is sent in part keeps its whole buffer. So after the place is back, one
///   big frame can stay in memory until the client takes those last bytes or its connection ends. If
///   the process of the client hangs, the HTTP/2 keepalive of `svc_runtime` ends it after 30 s.
/// - An answer that ends with an error, from `frames` or from the limits below, has no such last
///   frame. The HTTP/2 layer takes the error directly after the frame before it, and the place is
///   back then. That frame can be unsent as a whole.
///
/// A client that does not take a frame for [`FRAME_TIMEOUT`], or the whole answer in
/// [`ANSWER_TIMEOUT`], loses the rest, and the stream ends with `DEADLINE_EXCEEDED`. The open part and
/// the frames are free then, but not the frames on their way: one in the channel and at most two in
/// the HTTP/2 layer. These stay until the client reads them or is gone. The unsent part does not stay
/// as long: if the client reads again, the HTTP/2 layer takes the last of these frames and then the
/// error, and the place is back while that frame can be unsent as a whole.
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
/// pause it looks for the end together with a small last frame. With it, tonic gives that frame to
/// hyper first. hyper waits with the frame in hand until it has room, which is when less than 400 KiB
/// of the frames before is not sent, and only then looks for the end. This depends on the versions of
/// hyper, tonic and h2: see the entry of hyper in the root `Cargo.toml`.
struct Unsent<T> {
    frames: StubStream<T>,
    pause: bool,
    _place: Option<Arc<UnsentPlace>>,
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
        let places = AnswerPlaces::new(1, MAX_UNSENT_ANSWERS);
        let place = places.try_take(None);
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
        let places = AnswerPlaces::new(1, MAX_UNSENT_ANSWERS);
        let mut held = Vec::new();
        for _ in 0..MAX_UNSENT_ANSWERS {
            let mut answer = bounded(vec![Ok(0)], places.try_take(None));
            assert!(matches!(answer.next().await, Some(Ok(0))));
            assert!(answer.next().await.is_none());
            held.push(answer);
        }
        assert_eq!(places.open.available_permits(), 1);
        assert!(places.try_take(None).is_none());
        held.pop();
        assert!(places.try_take(None).is_some());
    }

    /// A caller with its whole share gets no place, and the others still have theirs. All callers
    /// together have [`MAX_UNSENT_ANSWERS`]. A caller that gave its places back leaves no entry.
    #[test]
    fn each_caller_has_its_own_share() {
        const SHARE: usize = 5;
        let places = AnswerPlaces::new(2 * MAX_UNSENT_ANSWERS, SHARE);
        let take_all = |caller| -> Vec<AnswerPlace> {
            std::iter::from_fn(|| places.try_take(caller)).collect()
        };
        let mut held: Vec<_> = [None, Some(1), Some(2)].map(take_all).into();
        assert!(held.iter().all(|of_caller| of_caller.len() == SHARE));
        held.push(take_all(Some(3)));
        assert_eq!(held[3].len(), MAX_UNSENT_ANSWERS - 3 * SHARE);
        assert!(places.try_take(Some(4)).is_none());

        held[1].pop();
        assert!(places.try_take(Some(2)).is_none(), "its share is taken");
        assert!(places.try_take(Some(1)).is_some());
        drop(held);
        assert!(places.unsent.lock().is_empty());
        assert_eq!(places.open.available_permits(), 2 * MAX_UNSENT_ANSWERS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_is_gone_frees_the_place_at_once() {
        let places = AnswerPlaces::new(1, MAX_UNSENT_ANSWERS);
        let place = places.try_take(None);
        let start = Instant::now();
        drop(bounded((0..20).map(Ok).collect(), place));
        let _free = places.open.acquire().await.unwrap();
        assert!(start.elapsed() < FRAME_TIMEOUT);
    }
}

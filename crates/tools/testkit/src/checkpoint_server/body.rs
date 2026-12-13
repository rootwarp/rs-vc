//! The response bodies: made and paced while they are sent.

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::time::{sleep, Sleep};

static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];

/// What a body holds.
#[derive(Clone)]
pub(super) enum Content {
    Bytes(Bytes),
    /// This many zero bytes.
    Zeros(u64),
}

/// How a body is sent.
#[derive(Clone, Copy)]
pub(super) enum Transfer {
    Whole,
    /// At no more than this many bytes each second.
    Paced(u64),
    /// Only its first half, then the connection closes.
    Half,
}

/// A body with an exact length, so the response has a `Content-Length`.
pub(super) struct FixtureBody {
    content: Content,
    transfer: Transfer,
    sent: u64,
    pause: Option<Pin<Box<Sleep>>>,
    flushed: bool,
}

impl FixtureBody {
    pub(super) fn new(content: Content, transfer: Transfer) -> Self {
        Self {
            content,
            transfer,
            sent: 0,
            pause: None,
            flushed: false,
        }
    }

    fn len(&self) -> u64 {
        match &self.content {
            Content::Bytes(bytes) => bytes.len() as u64,
            Content::Zeros(len) => *len,
        }
    }

    /// The next `n` bytes, at most one chunk.
    fn chunk(&self, n: u64) -> Bytes {
        let n = n as usize;
        match &self.content {
            Content::Bytes(bytes) => bytes.slice(self.sent as usize..self.sent as usize + n),
            Content::Zeros(_) => Bytes::from_static(&ZEROS[..n]),
        }
    }
}

impl Body for FixtureBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        let mut n = (this.len() - this.sent).min(ZEROS.len() as u64);
        if n == 0 {
            return Poll::Ready(None);
        }
        match this.transfer {
            Transfer::Whole => {}
            Transfer::Paced(rate) => {
                // Ten chunks a second, or one byte at a time.
                n = n.min((rate / 10).max(1));
                let pause = this.pause.get_or_insert_with(|| {
                    Box::pin(sleep(Duration::from_secs_f64(n as f64 / rate as f64)))
                });
                ready!(pause.as_mut().poll(cx));
                this.pause = None;
            }
            Transfer::Half => {
                n = n.min(this.len() / 2 - this.sent);
                if n == 0 {
                    // hyper writes what it holds when the body is pending, not when it fails.
                    if !std::mem::replace(&mut this.flushed, true) {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    return Poll::Ready(Some(Err(io::Error::other("the fixture drops the rest"))));
                }
            }
        }
        let chunk = this.chunk(n);
        this.sent += n;
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent == self.len()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len() - self.sent)
    }
}

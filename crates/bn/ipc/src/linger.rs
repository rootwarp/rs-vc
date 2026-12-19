//! A server's side of a Unix connection that lingers at its close.
//!
//! tonic closes a drained connection as soon as the last frame is in the socket. The client can
//! still write at that moment: a WINDOW_UPDATE for the frames that it has read. On a Unix socket
//! whose peer is closed, that write fails with `EPIPE`. The client's HTTP/2 connection then ends
//! on that error and drops the frames that it has not read yet. So the end of an answer that the
//! server sent in full is lost.
//!
//! [`Lingering`] closes in two steps. It ends its write side, so the client reads the end of the
//! stream after the last frame. Then it reads and discards what the client still sends, until the
//! client closes too, for the limit of its [`Linger`] at most.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tonic::transport::server::Connected;

/// How long a server waits for its client's close after its own. A client closes as soon as it
/// has read the end of the stream. So this limits only the wait for one that is stuck. It counts
/// in the drain deadline of a service that stops.
pub const LINGER: Duration = Duration::from_secs(2);

/// How the connections of one server close, and how far each of them is. Cloning shares the
/// counts.
#[derive(Clone, Debug)]
pub struct Linger {
    limit: Duration,
    /// The open connections.
    open: Arc<AtomicUsize>,
    /// Those of them whose last frame is not sent yet.
    sending: Arc<AtomicUsize>,
}

impl Linger {
    /// A wait of `limit` at most for a client's close. A server uses [`LINGER`].
    #[must_use]
    pub fn new(limit: Duration) -> Self {
        Self {
            limit,
            open: Arc::default(),
            sending: Arc::default(),
        }
    }

    /// `inner`, a connection that the server has accepted.
    pub fn wrap<S>(&self, inner: S) -> Lingering<S> {
        Lingering {
            inner,
            limit: self.limit,
            _open: Counted::new(&self.open),
            sending: Some(Counted::new(&self.sending)),
            until: None,
        }
    }

    /// Whether connections are open and each of them only waits for its client's close: every
    /// answer is sent in full.
    #[must_use]
    pub fn only_waits(&self) -> bool {
        self.sending.load(Ordering::Acquire) == 0 && self.open.load(Ordering::Acquire) > 0
    }
}

impl Default for Linger {
    /// [`LINGER`].
    fn default() -> Self {
        Self::new(LINGER)
    }
}

/// One more in a count, until it is dropped.
#[derive(Debug)]
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(count))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `S`, with a shutdown that waits for the peer's close (see the module docs). From
/// [`Linger::wrap`].
#[derive(Debug)]
pub struct Lingering<S> {
    inner: S,
    limit: Duration,
    _open: Counted,
    /// Until the write side is shut down.
    sending: Option<Counted>,
    /// The end of the wait, once the write side is shut down.
    until: Option<Pin<Box<Sleep>>>,
}

impl<S: Connected> Connected for Lingering<S> {
    type ConnectInfo = S::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.connect_info()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Lingering<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Lingering<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let until = match &mut this.until {
            Some(until) => until,
            none => {
                std::task::ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
                this.sending = None;
                none.insert(Box::pin(tokio::time::sleep(this.limit)))
            }
        };
        // Before the reads: a peer that keeps sending is cut off too.
        if until.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        let mut discarded = [0u8; 1024];
        loop {
            let mut buf = ReadBuf::new(&mut discarded);
            match std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf)) {
                Ok(()) if !buf.filled().is_empty() => {}
                // The peer closed, or its side is broken: nothing is left to wait for.
                _ => return Poll::Ready(Ok(())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::time::Instant;

    /// A longer wait than any step of these tests needs on a busy machine.
    const WAIT: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn a_shutdown_ends_once_the_peer_closes() {
        let (ours, mut peer) = UnixStream::pair().unwrap();
        // Far past the test: only the close can end the wait.
        let mut ours = Linger::new(WAIT * 10).wrap(ours);
        ours.write_all(b"last").await.unwrap();
        let closing = tokio::spawn(async move { ours.shutdown().await });
        let mut read = Vec::new();
        peer.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"last", "our write side ends after the last bytes");
        peer.write_all(b"still reading").await.unwrap();
        assert!(!closing.is_finished(), "the peer is still there");
        drop(peer);
        let closed = tokio::time::timeout(WAIT, closing).await;
        assert!(
            matches!(closed, Ok(Ok(Ok(())))),
            "the close ends it: {closed:?}"
        );
    }

    /// Not before the last byte of each connection is sent, and not once all are closed. A
    /// connection that is dropped without a shutdown does not count on.
    #[tokio::test]
    async fn only_waits_while_sent_connections_are_open() {
        let linger = Linger::new(WAIT * 10);
        assert!(!linger.only_waits(), "no connection");
        let (a, mut peer) = UnixStream::pair().unwrap();
        let (b, _other) = UnixStream::pair().unwrap();
        let (mut a, b) = (linger.wrap(a), linger.wrap(b));
        assert!(!linger.only_waits(), "two before their last byte");
        let closing = tokio::spawn(async move { a.shutdown().await });
        // One poll sends the end and counts it.
        peer.read_to_end(&mut Vec::new()).await.unwrap();
        assert!(!linger.only_waits(), "one before its last byte");
        drop(b);
        assert!(linger.only_waits(), "one, and it waits for its peer");
        drop(peer);
        closing.await.unwrap().unwrap();
        assert!(!linger.only_waits(), "all closed");
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_closes_is_left_after_the_limit() {
        let (ours, _peer) = UnixStream::pair().unwrap();
        let mut ours = Linger::default().wrap(ours);
        let before = Instant::now();
        let shut = tokio::time::timeout(WAIT, ours.shutdown()).await;
        shut.expect("the limit ends the wait").unwrap();
        let waited = before.elapsed();
        assert!(
            (LINGER..LINGER + Duration::from_millis(10)).contains(&waited),
            "{waited:?}"
        );
    }

    /// The limit is read from a fixed instant: bytes of the peer do not move it.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_keeps_sending_is_left_after_the_limit() {
        let (ours, mut peer) = UnixStream::pair().unwrap();
        let mut ours = Linger::default().wrap(ours);
        let sending = tokio::spawn(async move {
            for _ in 0..30 {
                if peer.write_all(&[0; 512]).await.is_err() {
                    return;
                }
                tokio::time::sleep(LINGER / 10).await;
            }
        });
        let before = Instant::now();
        let shut = tokio::time::timeout(WAIT, ours.shutdown()).await;
        shut.expect("the limit ends the wait").unwrap();
        let waited = before.elapsed();
        assert!(
            (LINGER..LINGER + Duration::from_millis(10)).contains(&waited),
            "{waited:?}"
        );
        drop(ours);
        sending.await.unwrap();
    }
}

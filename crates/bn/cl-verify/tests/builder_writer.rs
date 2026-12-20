//! CR-006: a BuilderKeyFeed error path must not hold `builder_writer` while it sends the failure.
//! A peer that does not read its responses fills the queue. A reconnecting stream then waits on
//! the same lock before its first response.

mod common;

use cl_verify::proto::verify::builder_key_feed_response;
use cl_verify::proto::verify::verify_service_client::VerifyServiceClient;
use common::*;
use hyper_util::rt::TokioIo;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};

/// Enough empty frames to fill the HTTP/2 window, the kernel buffer and the 64-slot queue.
const FLOOD: usize = 400;

/// A Unix socket whose reads stop once `halt` is set. Writes still go out.
struct HaltIo {
    inner: UnixStream,
    halt: Arc<AtomicBool>,
}

impl AsyncRead for HaltIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.halt.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HaltIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A channel to `path` whose reads stop once `halt` is set. The HTTP/2 window is small, so a
/// peer that stops reading fills the server response queue.
async fn halt_channel(path: std::path::PathBuf, halt: Arc<AtomicBool>) -> Channel {
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .initial_stream_window_size(256)
        .initial_connection_window_size(256)
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            let halt = Arc::clone(&halt);
            async move {
                let inner = UnixStream::connect(path).await?;
                Ok::<_, io::Error>(TokioIo::new(HaltIo { inner, halt }))
            }
        }))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_does_not_read_does_not_block_a_reconnecting_builder_feed() {
    let mut h = start().await;
    let halt = Arc::new(AtomicBool::new(false));
    let mut stalled_client =
        VerifyServiceClient::new(halt_channel(h.socket.clone(), Arc::clone(&halt)).await);

    let (tx, rx) = mpsc::channel(8);
    let mut replies = stalled_client
        .builder_key_feed(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    tx.send(builder_hello(hello())).await.unwrap();
    match replies.message().await.unwrap().unwrap().frame {
        Some(builder_key_feed_response::Frame::Hello(_)) => {}
        other => panic!("a hello, got {other:?}"),
    }
    match replies.message().await.unwrap().unwrap().frame {
        Some(builder_key_feed_response::Frame::Body(_)) => {}
        other => panic!("a high-water mark, got {other:?}"),
    }

    // The peer stops reading. Empty frames fill the response path.
    halt.store(true, Ordering::SeqCst);
    let flood = tokio::spawn(async move {
        for _ in 0..FLOOD {
            if tx.send(builder_body(builder_frame(0, []))).await.is_err() {
                break;
            }
        }
    });
    let opened = tokio::time::timeout(Duration::from_secs(2), builder_open(&mut h)).await;
    let (_stream, high_water) = opened.expect("a reconnecting stream gets its first response");
    assert_eq!(high_water, 0);
    flood.abort();
}

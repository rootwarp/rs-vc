//! `GossipService/WatchSubscriptions`: cl-chain tells cl-p2p what to subscribe to
//! ([`Subscriptions`]).
//!
//! A stream sends our hello, then the body, then a new body each time it changes (checked at each epoch
//! start of the wall clock, and each [`CLOCK_CHECK`]). It ends with `UNAVAILABLE` when cl-chain stops,
//! and ends when the client goes.

use super::server::stopping;
use crate::network::WallMs;
use crate::probe::service::{Subscriptions, CLOCK_CHECK, MAX_WATCHERS};
use ethswarm_proto::chain as pb;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::Link;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status};

/// The `WatchSubscriptions` streams of one service, over its [`Subscriptions`].
#[derive(Clone)]
pub(crate) struct WatchSubscriptions {
    subscriptions: Arc<Subscriptions>,
    clock: WallMs,
    stop: watch::Receiver<bool>,
    /// A place per open stream ([`MAX_WATCHERS`]).
    places: Arc<Semaphore>,
}

impl std::fmt::Debug for WatchSubscriptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchSubscriptions")
            .field("subscriptions", &self.subscriptions)
            .finish_non_exhaustive()
    }
}

impl WatchSubscriptions {
    /// The streams of `subscriptions` at the wall clock `clock`. Each one ends when `stop` turns true or
    /// its sender is dropped.
    pub(crate) fn new(
        subscriptions: Subscriptions,
        clock: WallMs,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            subscriptions: Arc::new(subscriptions),
            clock,
            stop,
            places: Arc::new(Semaphore::new(MAX_WATCHERS)),
        }
    }

    /// Opens the stream of `request` on a task of its own, after the contract checks of `link`.
    pub(crate) fn serve(
        &self,
        link: &Link,
        request: &pb::WatchSubscriptionsRequest,
    ) -> Result<Response<StubStream<pb::WatchSubscriptionsResponse>>, Status> {
        link.accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
        // Held by the stream's task until the stream ends.
        let place = Arc::clone(&self.places).try_acquire_owned().map_err(|_| {
            Status::resource_exhausted(format!(
                "{MAX_WATCHERS} WatchSubscriptions streams are open already"
            ))
        })?;
        let (tx, rx) = mpsc::channel(2);
        let subscriptions = Arc::clone(&self.subscriptions);
        let clock = Arc::clone(&self.clock);
        let mut stop = self.stop.clone();
        ipc::spawn_in_span(async move {
            let _place = place;
            if tx
                .send(Ok(pb::WatchSubscriptionsResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            let mut sent = None;
            loop {
                if *stop.borrow_and_update() {
                    let _ = tx.send(Err(stopping())).await;
                    return;
                }
                let now = clock();
                // Off the runtime's workers: new attestation subnets are stored first.
                let read = Arc::clone(&subscriptions);
                let body = tokio::task::spawn_blocking(move || read.body_at(now)).await;
                if let Ok(Some(body)) = body {
                    if sent.as_ref() != Some(&body) {
                        let frame = pb::WatchSubscriptionsResponse::body(body.clone());
                        if tx.send(Ok(frame)).await.is_err() {
                            return;
                        }
                        sent = Some(body);
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(subscriptions.wait_from(now).min(CLOCK_CHECK)) => {}
                    changed = stop.changed() => if changed.is_err() {
                        let _ = tx.send(Err(stopping())).await;
                        return;
                    },
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

//! `GossipService/WatchPublish`: cl-chain offers core-originated columns for cl-p2p to publish.
//!
//! After reconstruction, each recovered column is one body: `TOPIC_DATA_COLUMN_SIDECAR`, the
//! subnet of the column, and an envelope of the sidecar SSZ. The stream sends our hello first,
//! then one body per column. `Envelope.seq` starts at 1 on each stream.

use super::server::stopping;
use crate::network::ChainNetwork;
use consensus_types::das::compute_subnet_for_data_column_sidecar;
use consensus_types::primitives::{ColumnIndex, Root, Slot};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType};
use ipc::frame::{OutFrame, SeqCounter};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::Link;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status};

/// The `WatchPublish` streams open at once at most: cl-p2p holds one, and a reconnect may
/// briefly hold a second.
pub const MAX_WATCHERS: usize = 4;

/// Columns queued for a `WatchPublish` stream.
const QUEUE: usize = 128;

/// One recovered column offered for publish.
#[derive(Clone, Debug)]
pub struct Outbound {
    /// The slot of the sidecar.
    pub slot: Slot,
    /// The block root of the sidecar.
    pub root: Root,
    /// The column index.
    pub index: ColumnIndex,
    /// The sidecar SSZ.
    pub ssz: Vec<u8>,
}

/// Offers recovered columns to the open `WatchPublish` streams.
#[derive(Clone, Debug)]
pub struct Publisher {
    tx: broadcast::Sender<Outbound>,
    net: ChainNetwork,
}

impl Publisher {
    /// A publisher of `net`.
    #[must_use]
    pub fn new(net: ChainNetwork) -> Self {
        let (tx, _) = broadcast::channel(QUEUE);
        Self { tx, net }
    }

    /// Offers one recovered column. A send with no open stream is dropped.
    pub fn offer(&self, slot: Slot, root: Root, index: ColumnIndex, ssz: Vec<u8>) {
        let _ = self.tx.send(Outbound {
            slot,
            root,
            index,
            ssz,
        });
    }

    /// A receiver of columns offered after this call.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Outbound> {
        self.tx.subscribe()
    }

    fn digest_of(&self, slot: Slot) -> Option<[u8; 4]> {
        let epoch = slot / self.net.slots_per_epoch().max(1);
        self.net.digest_at(epoch)
    }
}

/// The streams of [`Publisher`].
pub(crate) struct WatchPublish {
    publisher: Publisher,
    stop: watch::Receiver<bool>,
    places: Arc<Semaphore>,
}

impl WatchPublish {
    pub(crate) fn new(publisher: Publisher, stop: watch::Receiver<bool>) -> Self {
        Self {
            publisher,
            stop,
            places: Arc::new(Semaphore::new(MAX_WATCHERS)),
        }
    }

    pub(crate) fn serve(
        &self,
        link: &Link,
        request: &pb::WatchPublishRequest,
    ) -> Result<Response<StubStream<pb::WatchPublishResponse>>, Status> {
        link.accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
        let place = Arc::clone(&self.places).try_acquire_owned().map_err(|_| {
            Status::resource_exhausted(format!(
                "{MAX_WATCHERS} WatchPublish streams are open already"
            ))
        })?;
        let (tx, rx) = mpsc::channel(2);
        let mut columns = self.publisher.subscribe();
        let publisher = self.publisher.clone();
        let mut stop = self.stop.clone();
        ipc::spawn_in_span(async move {
            let _place = place;
            if tx
                .send(Ok(pb::WatchPublishResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            let mut seq = SeqCounter::new();
            loop {
                if *stop.borrow_and_update() {
                    let _ = tx.send(Err(stopping())).await;
                    return;
                }
                tokio::select! {
                    got = columns.recv() => {
                        let Ok(column) = got else { continue };
                        let Some(body) = body_of(&publisher, &column, seq.next_seq()) else {
                            continue;
                        };
                        if tx.send(Ok(pb::WatchPublishResponse::body(body))).await.is_err() {
                            return;
                        }
                    }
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

fn body_of(
    publisher: &Publisher,
    column: &Outbound,
    seq: u64,
) -> Option<pb::WatchPublishResponseBody> {
    let digest = publisher.digest_of(column.slot)?;
    let subnet = compute_subnet_for_data_column_sidecar(column.index);
    Some(pb::WatchPublishResponseBody {
        topic: pb::Topic::DataColumnSidecar as i32,
        subnet_id: u32::try_from(subnet).ok()?,
        payload: Some(Envelope {
            fork_digest: digest.to_vec(),
            slot: column.slot,
            root: column.root.0.to_vec(),
            ssz: column.ssz.clone(),
            payload_type: PayloadType::DataColumnSidecar as i32,
            trace_id: Vec::new(),
            seq,
        }),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::network::chain_link;
    use crate::network::testkit::devnet;
    use consensus_types::Minimal;
    use tokio_stream::StreamExt;

    fn watch_request(link: &Link) -> pb::WatchPublishRequest {
        pb::WatchPublishRequest {
            hello: Some(link.local()),
        }
    }

    /// The stream sends our hello, then one body per offered column, with `seq` from 1.
    #[tokio::test]
    async fn watch_publish_sends_hello_then_each_offered_column() {
        use pb::watch_publish_response::Frame;
        let net = devnet();
        let link = chain_link::<Minimal>(&net, crate::network::system_ms()).unwrap();
        let publisher = Publisher::new(net);
        let (_stop, stopped) = watch::channel(false);
        let watch = WatchPublish::new(publisher.clone(), stopped);
        let mut stream = watch
            .serve(&link, &watch_request(&link))
            .unwrap()
            .into_inner();
        match stream.next().await.unwrap().unwrap().frame {
            Some(Frame::Hello(h)) => assert_ne!(h.generation, 0),
            other => panic!("The first frame must be hello, got {other:?}."),
        }
        publisher.offer(8, Root::repeat_byte(3), 7, b"sidecar-7".to_vec());
        match stream.next().await.unwrap().unwrap().frame {
            Some(Frame::Body(body)) => {
                assert_eq!(body.topic, pb::Topic::DataColumnSidecar as i32);
                assert_eq!(body.subnet_id, 7);
                let payload = body.payload.expect("The body must carry the envelope.");
                assert_eq!(payload.seq, 1, "The first envelope seq must be 1.");
                assert_eq!(payload.ssz, b"sidecar-7");
                assert_eq!(payload.slot, 8);
                assert_eq!(payload.payload_type, PayloadType::DataColumnSidecar as i32);
            }
            other => panic!("The second frame must be a body, got {other:?}."),
        }
    }
}

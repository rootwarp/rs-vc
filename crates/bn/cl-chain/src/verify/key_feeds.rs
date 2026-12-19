//! The streams that feed cl-verify the keys of a finalized state: `PubkeyFeed` for the validators and
//! `BuilderKeyFeed` for the builders ([`BuilderFeed`] makes and checks its frames).
//!
//! [`KeyFeeds::start`] runs one task for each stream. A task opens its stream, feeds its registry and
//! then keeps the stream open: while it is open, cl-verify holds the registry. When the stream ends or
//! breaks, the task opens a new one after a wait, and cl-verify says on it where to go on. The wait is
//! [`FIRST_RETRY`] and doubles up to [`MAX_RETRY`]. Each step of a stream has [`STEP_TIMEOUT`].
//!
//! # PubkeyFeed
//!
//! cl-verify reports its high-water mark after the hello. The first frame announces the registry, its
//! length and its hash. A cl-verify that just started restores its cache from that announcement: from
//! its snapshot, or over this stream from index 0. Each frame has the keys from the last mark on, at
//! most [`VALIDATOR_CHUNK_ENTRIES`]. The reply with the length of the registry ends the restore.
//!
//! # What the imports may send
//!
//! cl-verify refuses an inline key of an index that it holds, and a key must not go inline while
//! cl-verify restores its cache. [`FeedStatus`] tells the import client both
//! ([`BlsClient::with_key_feeds`](crate::verify::client::BlsClient::with_key_feeds)). The registry does
//! not grow after the start, so no frame covers an index that went inline, and the hold-back of
//! verify.v1 has nothing to hold.
//!
//! # Not here yet
//!
//! #1627 sends the registry of each later finalized state. Until then the tasks keep the state that
//! they started with: of the anchor at an install, and of the finalized checkpoint at a restart
//! ([`crate::import::install::Installer::resume`]).

use crate::gossip::server::stopped;
use crate::verify::pubkey_feed::{BuilderFeed, BuilderFeedError, FeedEpochs};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::Epoch;
use ethswarm_proto::common::Error as WireError;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{
    BuilderKeyFeedRequest, FinalizedRegistry, PubkeyFeedRequest, PubkeyFeedRequestBody,
    PubkeyFeedResponse, PubkeyFeedResponseBody,
};
use ipc::fence::item_hash;
use ipc::frame::{InFrame, Inbound, OutFrame};
use ipc::hello::negotiate;
use ipc::{ContractError, Link};
use state_transition::Preset;
use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Response, Status, Streaming};

/// Most keys in one validator feed frame (verify.v1: at most 4,096 per frame).
pub const VALIDATOR_CHUNK_ENTRIES: u64 = 4_096;

/// The time for one step of a stream \[est\]: its open with both hellos, or one frame and its reply.
/// cl-verify waits as long for a frame while it restores.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait before the first new stream \[est\]. A stream that fed its whole registry resets it.
pub const FIRST_RETRY: Duration = Duration::from_millis(200);

/// The longest wait before a new stream \[est\].
pub const MAX_RETRY: Duration = Duration::from_secs(10);

/// What cl-verify holds of the finalized registries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedStatus {
    /// The length of the validator registry that the feed announces. 0 before the feed starts.
    pub validators: u64,
    /// cl-verify holds that registry, on the PubkeyFeed stream that is open now.
    pub validators_held: bool,
    /// cl-verify holds the builder registry, on the BuilderKeyFeed stream that is open now.
    pub builders_held: bool,
}

/// The two key feeds of cl-chain. A clone is the same feeds.
#[derive(Clone)]
pub struct KeyFeeds {
    client: VerifyServiceClient<Channel>,
    link: Link,
    stop: watch::Receiver<bool>,
    status: Arc<watch::Sender<FeedStatus>>,
}

/// Why a stream of a feed ended.
#[derive(Debug, thiserror::Error)]
enum FeedError {
    /// cl-verify failed the stream, or broke the contract.
    #[error(transparent)]
    Contract(#[from] ContractError),
    /// The same, on the builder feed.
    #[error(transparent)]
    Builder(#[from] BuilderFeedError),
    /// cl-verify refused a frame.
    #[error("cl-verify refused a frame ({:?}): {}", .0.code(), .0.detail)]
    Refused(WireError),
    /// The stream ended.
    #[error("the stream ended")]
    Ended,
    /// A step took too long.
    #[error("no answer in {STEP_TIMEOUT:?}")]
    Late,
}

/// The validator registry of a finalized state.
struct Validators<E: Preset> {
    state: Arc<BeaconState<E>>,
    epoch: Epoch,
    registry: FinalizedRegistry,
}

/// The builder registry of a finalized state.
struct Builders<E: Preset> {
    state: Arc<BeaconState<E>>,
    epoch: Epoch,
}

/// One feed: what it sends, and where it says that cl-verify holds it.
trait Feed: Send + Sync + 'static {
    const NAME: &'static str;

    /// The place of this feed in `status`.
    fn held(status: &mut FeedStatus) -> &mut bool;

    /// Feeds the registry on a new stream, and then waits for the end of that stream.
    fn run(&self, feeds: &KeyFeeds) -> impl Future<Output = Result<Infallible, FeedError>> + Send;
}

impl KeyFeeds {
    /// The feeds to `client`, not started. They end once `stop` is true or its sender is gone.
    #[must_use]
    pub fn new(
        client: VerifyServiceClient<Channel>,
        link: Link,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            client,
            link,
            stop,
            status: Arc::new(watch::Sender::new(FeedStatus::default())),
        }
    }

    /// The status, and each change of it.
    #[must_use]
    pub fn status(&self) -> watch::Receiver<FeedStatus> {
        self.status.subscribe()
    }

    /// Starts both feeds on `runtime`, with the registries of `finalized`, the state of the finalized
    /// checkpoint of `epoch`. Call it once. It hashes the validator keys, so do not call it on an async
    /// worker.
    pub fn start<E: Preset>(&self, runtime: &Handle, finalized: BeaconState<E>, epoch: Epoch) {
        let state = Arc::new(finalized);
        let validators = Validators::new(Arc::clone(&state), epoch);
        self.status
            .send_modify(|status| status.validators = validators.registry.len);
        runtime.spawn(self.clone().keep(validators));
        runtime.spawn(self.clone().keep(Builders { state, epoch }));
    }

    /// Runs `feed` until the stop, on one stream after the other.
    async fn keep<F: Feed>(self, feed: F) {
        let mut stop = self.stop.clone();
        let streams = async {
            let mut wait = FIRST_RETRY;
            loop {
                let Err(why) = feed.run(&self).await;
                if self.set_held::<F>(false) {
                    wait = FIRST_RETRY;
                }
                tracing::warn!(feed = F::NAME, %why, ?wait, "a key feed stream ended");
                sleep(wait).await;
                wait = (wait * 2).min(MAX_RETRY);
            }
        };
        tokio::select! {
            () = streams => {}
            () = stopped(&mut stop) => {
                self.set_held::<F>(false);
            }
        }
    }

    /// Says if cl-verify holds the registry of `F`, and returns what it was.
    fn set_held<F: Feed>(&self, held: bool) -> bool {
        let mut before = false;
        self.status.send_if_modified(|status| {
            before = std::mem::replace(F::held(status), held);
            before != held
        });
        before
    }

    /// Opens a stream with `call`: our hello, then the one of cl-verify.
    async fn open<Q, R, F>(
        &self,
        call: impl FnOnce(VerifyServiceClient<Channel>, ReceiverStream<Q>) -> F,
    ) -> Result<Exchange<Q, R>, FeedError>
    where
        Q: OutFrame,
        R: InFrame,
        F: Future<Output = Result<Response<Streaming<R>>, Status>>,
    {
        step(async {
            let (requests, outbound) = mpsc::channel(1);
            let ours = self.link.local();
            let hello = requests.send(Q::hello(ours.clone())).await;
            hello.map_err(|_| FeedError::Ended)?;
            let replies = call(self.client.clone(), ReceiverStream::new(outbound))
                .await
                .map_err(|status| ContractError::from_status(&status))?;
            let mut replies = Inbound::from_server(replies.into_inner());
            negotiate(&ours, &replies.hello().await?, self.link.floor())?;
            Ok(Exchange { requests, replies })
        })
        .await
    }
}

/// An open stream of a feed.
struct Exchange<Q, R> {
    requests: mpsc::Sender<Q>,
    replies: Inbound<Streaming<R>>,
}

impl<Q: OutFrame, R: InFrame> Exchange<Q, R> {
    /// The next body of cl-verify.
    async fn reply(&mut self) -> Result<R::Body, FeedError> {
        step(async { self.replies.body().await?.ok_or(FeedError::Ended) }).await
    }

    /// Sends `body`, and returns its reply.
    async fn send(&mut self, body: Q::Body) -> Result<R::Body, FeedError> {
        let sent = step(async { Ok(self.requests.send(Q::body(body)).await) }).await?;
        sent.map_err(|_| FeedError::Ended)?;
        self.reply().await
    }

    /// Waits for the end of a stream that has nothing more to say.
    async fn ended(mut self) -> FeedError {
        match self.replies.body().await {
            Ok(None) => FeedError::Ended,
            Ok(Some(_)) => ContractError::violation("a reply to no frame").into(),
            Err(e) => e.into(),
        }
    }
}

/// `work`, in [`STEP_TIMEOUT`].
async fn step<T>(work: impl Future<Output = Result<T, FeedError>>) -> Result<T, FeedError> {
    timeout(STEP_TIMEOUT, work)
        .await
        .unwrap_or(Err(FeedError::Late))
}

impl<E: Preset> Validators<E> {
    fn new(state: Arc<BeaconState<E>>, epoch: Epoch) -> Self {
        let mut keys = Vec::with_capacity(state.validators.len() * 48);
        for validator in &state.validators {
            keys.extend_from_slice(&validator.pubkey);
        }
        let registry = FinalizedRegistry {
            len: state.validators.len() as u64,
            sha256: item_hash(&keys).to_vec(),
        };
        Self {
            state,
            epoch,
            registry,
        }
    }

    /// The keys from `start` on, as many as one frame takes. At the end of the registry, none. A
    /// `restored` cl-verify holds the registry of `epoch` from the last frame on. Before it, it holds
    /// one that this feed does not know, and the epoch is 0: that only raises the lag.
    fn frame(&self, start: u64, announce: bool, restored: bool) -> PubkeyFeedRequestBody {
        let end = self.registry.len.min(start + VALIDATOR_CHUNK_ENTRIES);
        let pubkeys: Vec<_> = (start..end)
            .map_while(|i| self.state.validators.get(usize::try_from(i).ok()?))
            .map(|validator| validator.pubkey.to_vec())
            .collect();
        let whole = !restored || end == self.registry.len;
        PubkeyFeedRequestBody {
            start_index: start,
            count: pubkeys.len() as u64,
            pubkeys,
            finalized_registry: announce.then(|| self.registry.clone()),
            feed_finalized_epoch: if whole { self.epoch } else { 0 },
            chain_finalized_epoch: self.epoch,
        }
    }
}

/// The high-water mark of `reply`, if it is not an error.
fn mark(reply: PubkeyFeedResponseBody) -> Result<u64, FeedError> {
    match reply.err {
        None => Ok(reply.high_water),
        Some(err) => Err(FeedError::Refused(err)),
    }
}

impl<E: Preset> Feed for Validators<E> {
    const NAME: &'static str = "PubkeyFeed";

    fn held(status: &mut FeedStatus) -> &mut bool {
        &mut status.validators_held
    }

    async fn run(&self, feeds: &KeyFeeds) -> Result<Infallible, FeedError> {
        let mut stream: Exchange<PubkeyFeedRequest, PubkeyFeedResponse> = feeds
            .open(|mut client, frames| async move { client.pubkey_feed(frames).await })
            .await?;
        let len = self.registry.len;
        let mut at = mark(stream.reply().await?)?;
        if at > len {
            let why = format!("cl-verify holds {at} validators, and the finalized registry {len}");
            return Err(ContractError::violation(why).into());
        }
        // A cl-verify that holds keys has restored its cache. One that holds none can be restoring.
        let restored = at > 0;
        let mut announce = true;
        while announce || at < len {
            let frame = self.frame(at, announce, restored);
            let end = at + frame.count;
            let next = mark(stream.send(frame).await?)?;
            // A snapshot gives cl-verify the whole registry at once, on the first frame only.
            if next != end && !(announce && next == len) {
                let why = format!("high_water {next} after a frame that ends at {end}");
                return Err(ContractError::violation(why).into());
            }
            (at, announce) = (next, false);
        }
        feeds.set_held::<Self>(true);
        Err(stream.ended().await)
    }
}

impl<E: Preset> Feed for Builders<E> {
    const NAME: &'static str = "BuilderKeyFeed";

    fn held(status: &mut FeedStatus) -> &mut bool {
        &mut status.builders_held
    }

    async fn run(&self, feeds: &KeyFeeds) -> Result<Infallible, FeedError> {
        let mut stream: Exchange<BuilderKeyFeedRequest, _> = feeds
            .open(|mut client, frames| async move { client.builder_key_feed(frames).await })
            .await?;
        let mut feed = BuilderFeed::new();
        feed.start(Some(&stream.reply().await?))?;
        let epochs = FeedEpochs {
            feed_finalized_epoch: self.epoch,
            chain_finalized_epoch: self.epoch,
        };
        for frame in feed.frames(&self.state, epochs)? {
            let reply = stream.send(frame.clone()).await?;
            feed.on_reply(&frame, Some(&reply))?;
        }
        feeds.set_held::<Self>(true);
        Err(stream.ended().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::pubkey_feed::test_state::state_with_builders;
    use consensus_types::common::Validator;
    use consensus_types::Minimal;

    /// verify.v1: in a restore each frame has the epoch of the announced registry. After it, a frame
    /// has the epoch of the registry that cl-verify holds with that frame.
    #[test]
    fn a_frame_names_the_epoch_of_the_registry_that_cl_verify_then_holds() {
        const LEN: u64 = 2 * VALIDATOR_CHUNK_ENTRIES + 1;
        let mut state = state_with_builders::<Minimal>(&[]);
        let validator = Validator {
            pubkey: [1; 48],
            withdrawal_credentials: Default::default(),
            effective_balance: 0,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: 0,
            withdrawable_epoch: 0,
        };
        while (state.validators.len() as u64) < LEN {
            state.validators.push(validator.clone()).unwrap();
        }
        let feed = Validators::new(Arc::new(state), 7);
        let last = LEN - VALIDATOR_CHUNK_ENTRIES;
        for (start, restored, epoch) in [
            (0, false, 7),
            (VALIDATOR_CHUNK_ENTRIES, false, 7),
            (1, true, 0),
            (last, true, 7),
            (LEN, true, 7),
        ] {
            let frame = feed.frame(start, false, restored);
            let got = (frame.feed_finalized_epoch, frame.chain_finalized_epoch);
            assert_eq!(got, (epoch, 7), "from {start}, restored: {restored}");
        }
    }
}

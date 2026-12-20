//! The production key feeds and VerifyBls client of cl-chain, over a Unix socket to cl-verify.
//!
//! The tests cover the start of both streams, a reconnect that replays more than 4,096 builders,
//! a stalled inline request that holds back a feed range, an inline request that waits for the
//! send lock while a finality update covers its index, a pending range that blocks a new
//! inline key, a finality update that overwrites a reused builder index, and a cl-verify restart
//! whose empty cache gives IGNORE before the first feed frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../src/verify/pubkey_feed/test_state.rs"]
mod test_state;

use blst::min_pk::SecretKey;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::verify::client::{AnswerPause, BlsClient, BlsOutcome, BlsVerifier, SendWait};
use cl_chain::verify::key_feeds::{FeedStatus, KeyFeeds};
use cl_verify::bls::DST;
use cl_verify::feed::SharedCache;
use cl_verify::handshake::Handshake;
use cl_verify::kzg::TrustedSetupConfig;
use cl_verify::server::{
    serve_uds_draining, Limits, ServerConfig, VerifyServer, DEFAULT_SNAPSHOT_INTERVAL,
};
use consensus_types::common::Validator;
use consensus_types::gloas::{BeaconState, Builder};
use consensus_types::primitives::{Address, FAR_FUTURE_EPOCH};
use consensus_types::Minimal;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{
    builder_key_feed_response, BlsSet, BuilderKeyFeedRequest, BuilderSigner, KeyNamespace, Signer,
};
use ipc::uds::{Ownership, PeerCheckedConnector};
use ipc::Link;
use state_transition::accessors::builder_key_version;
use std::path::{Path, PathBuf};
use std::time::Duration;
use test_state::state_with_builders;
use testkit::anchor::fixtures::pinned_export;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Endpoint;

/// A test fails if an answer takes longer. No test waits for it.
const PATIENCE: Duration = Duration::from_secs(60);

/// The secret key of validator or builder `i`. Each index has its own key.
fn secret(i: u64) -> SecretKey {
    let mut ikm = [0x5au8; 32];
    ikm[..8].copy_from_slice(&i.to_le_bytes());
    SecretKey::key_gen(&ikm, &[]).unwrap()
}

/// The compressed public key of [`secret`].
fn pubkey(i: u64) -> [u8; 48] {
    secret(i).sk_to_pk().compress()
}

/// A Gloas state with `validators` validators and `builders` builders, each with a valid key.
fn registry(validators: u64, builders: u64) -> BeaconState<Minimal> {
    let mut state = state_with_builders::<Minimal>(&[]);
    for i in 0..validators {
        state
            .validators
            .push(Validator {
                pubkey: pubkey(i),
                withdrawal_credentials: Default::default(),
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: 0,
                activation_epoch: 0,
                exit_epoch: FAR_FUTURE_EPOCH,
                withdrawable_epoch: FAR_FUTURE_EPOCH,
            })
            .unwrap();
        state.balances.push(32_000_000_000).unwrap();
    }
    for i in 0..builders {
        state
            .builders
            .push(Builder {
                pubkey: pubkey(1_000_000 + i),
                version: 0,
                execution_address: Address::ZERO,
                balance: 1,
                deposit_epoch: 0,
                withdrawable_epoch: FAR_FUTURE_EPOCH,
            })
            .unwrap();
    }
    state
}

/// The real cl-verify of a test, at a socket, with an empty cache and no snapshot.
struct ClVerify {
    cache: SharedCache,
    stop: oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<()>,
}

impl ClVerify {
    fn start(socket: &Path, link: &Link) -> Self {
        let setup = "../crypto-kzg/data/trusted_setup_4096.json";
        let config = ServerConfig {
            handshake: Handshake::new(link.local(), 1),
            peer_uid: Ownership::current().uid,
            trusted_setup: TrustedSetupConfig {
                path: Path::new(env!("CARGO_MANIFEST_DIR")).join(setup),
            },
            limits: Limits::default(),
            pubkey_snapshot: socket.with_file_name("no-such-dir").join("pubkeys.bin"),
            snapshot_interval: DEFAULT_SNAPSHOT_INTERVAL,
        };
        let cache = SharedCache::default();
        let server = VerifyServer::new(config, cache.clone()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let stopped = async {
                let _ = stopped.await;
            };
            let _ = serve_uds_draining(listener, server, stopped, Duration::ZERO).await;
        });
        Self {
            cache,
            stop,
            serving,
        }
    }

    fn validators(&self) -> u64 {
        self.cache.read().unwrap().high_water()
    }

    async fn stop(self, socket: &Path) {
        self.stop.send(()).unwrap();
        self.serving.await.unwrap();
        let _ = std::fs::remove_file(socket);
    }
}

/// cl-chain's side of the verify.v1 link.
struct Feeds {
    socket: PathBuf,
    link: Link,
    client: VerifyServiceClient<tonic::transport::Channel>,
    feeds: KeyFeeds,
    stop: watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

impl Feeds {
    fn new() -> Self {
        let pinned = pinned_export().unwrap();
        let genesis = network_config::Genesis {
            genesis_time: 0,
            genesis_validators_root: [0; 32],
        };
        let net = ChainNetwork::new("cl-chain/test", pinned.config, genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("verify.sock");
        let uid = Ownership::current().uid;
        let channel = Endpoint::from_static("http://localhost")
            .connect_with_connector_lazy(PeerCheckedConnector::new(&socket, uid));
        let client = VerifyServiceClient::new(channel);
        let (stop, stopped) = watch::channel(false);
        Self {
            socket,
            feeds: KeyFeeds::new(client.clone(), link.clone(), stopped),
            link,
            client,
            stop,
            _dir: dir,
        }
    }

    async fn status(&self, what: &str, is: impl FnMut(&FeedStatus) -> bool) -> FeedStatus {
        let mut status = self.feeds.status();
        let waited = tokio::time::timeout(PATIENCE, status.wait_for(is)).await;
        let now = waited.expect(what).unwrap();
        *now
    }

    async fn held(&self) -> FeedStatus {
        self.status("the feeds hold both registries", |s| {
            s.validators_held && s.builders_held
        })
        .await
    }

    /// The builder high-water mark of cl-verify. This stream fences the feed stream.
    async fn builders(&self) -> u64 {
        let (tx, rx) = mpsc::channel(1);
        tx.send(BuilderKeyFeedRequest {
            frame: Some(
                ethswarm_proto::verify::builder_key_feed_request::Frame::Hello(self.link.local()),
            ),
        })
        .await
        .unwrap();
        let mut client = self.client.clone();
        let mut answers = client
            .builder_key_feed(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        answers.message().await.unwrap().unwrap();
        match answers.message().await.unwrap().unwrap().frame {
            Some(builder_key_feed_response::Frame::Body(body)) => body.high_water,
            other => panic!("a high-water mark, got {other:?}"),
        }
    }

    fn gossip(&self) -> BlsClient {
        BlsClient::new(self.client.clone(), self.link.local()).for_gossip()
    }

    fn import(&self) -> BlsClient {
        BlsClient::new(self.client.clone(), self.link.local()).with_key_feeds(self.feeds.clone())
    }

    fn stop(&self) {
        self.stop.send(true).unwrap();
    }
}

/// An import set of validator `index` that carries the key of [`secret`] inline.
fn inline_validator_set(index: u64, root: u8) -> BlsSet {
    let mut set = validator_set(index, root);
    set.signers[0].inline_pubkey = pubkey(index).to_vec();
    set
}

/// A gossip set of validator `index` with no inline key, signed by [`secret`].
fn validator_set(index: u64, root: u8) -> BlsSet {
    let msg = [root; 32];
    BlsSet {
        signers: vec![Signer {
            validator_index: index,
            namespace: KeyNamespace::Validator as i32,
            ..Default::default()
        }],
        signing_root: msg.to_vec(),
        signature: secret(index).sign(&msg, DST, &[]).compress().to_vec(),
    }
}

/// A gossip set of builder `index` that carries `key` as the state key and is not inline.
fn builder_set(state: &BeaconState<Minimal>, index: u64, key: u64, root: u8) -> BlsSet {
    let msg = [root; 32];
    BlsSet {
        signers: vec![Signer {
            validator_index: 0,
            namespace: KeyNamespace::Builder as i32,
            builder: Some(BuilderSigner {
                builder_index: index,
                key_version: builder_key_version(state, index).unwrap(),
                pubkey: pubkey(key).to_vec(),
                inline: false,
            }),
            ..Default::default()
        }],
        signing_root: msg.to_vec(),
        signature: secret(key).sign(&msg, DST, &[]).compress().to_vec(),
    }
}

async fn verdict(client: &BlsClient, set: BlsSet) -> BlsOutcome {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    client.verify_sets(vec![set], deadline).await
}

/// After the start, cl-verify holds both registries of the finalized state.
#[tokio::test(flavor = "multi_thread")]
async fn feeds_open_at_startup_and_hold_the_finalized_registries() {
    let harness = Feeds::new();
    let verify = ClVerify::start(&harness.socket, &harness.link);
    let state = registry(3, 2);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state, 4);

    let held = harness.held().await;
    assert_eq!(
        held.validators, 3,
        "the feed announces the validator registry"
    );
    assert_eq!(verify.validators(), 3, "cl-verify holds the validator keys");
    assert_eq!(
        harness.builders().await,
        2,
        "cl-verify holds the builder keys"
    );
    harness.stop();
    verify.stop(&harness.socket).await;
}

/// A dropped stream reconnects and a replay of more than 4,096 builders is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconnect_replays_more_than_4096_builders() {
    const LEN: u64 = 4_097;
    let harness = Feeds::new();
    let state = registry(LEN, LEN);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state, 7);

    for start in ["first", "second"] {
        let verify = ClVerify::start(&harness.socket, &harness.link);
        assert_eq!(harness.held().await.validators, LEN, "{start}");
        assert_eq!(verify.validators(), LEN, "{start}");
        verify.stop(&harness.socket).await;
        harness
            .status("cl-verify is gone", |s| {
                !s.validators_held && !s.builders_held
            })
            .await;
    }
    harness.stop();
}

/// A stalled import request holds back a PubkeyFeed range that covers its inline index.
/// A pending range does not admit a new inline key for that index.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_inline_request_holds_back_the_feed_range() {
    let harness = Feeds::new();
    let verify = ClVerify::start(&harness.socket, &harness.link);
    let state = registry(3, 1);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state.clone(), 2);
    harness.held().await;

    let pause = AnswerPause::new();
    let import = std::sync::Arc::new(harness.import().pause_answers(pause.clone()));
    let pending = {
        let import = std::sync::Arc::clone(&import);
        tokio::spawn(async move { verdict(&import, inline_validator_set(3, 6)).await })
    };
    pause.wait_entered().await;

    let mut next = state;
    next.validators
        .push(Validator {
            pubkey: pubkey(3),
            withdrawal_credentials: Default::default(),
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        })
        .unwrap();
    next.balances.push(32_000_000_000).unwrap();
    harness.feeds.finalized(next, 3);

    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if harness.feeds.waiting_on_inline() || verify.validators() == 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the feed neither waits nor sends the new validator key"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        verify.validators(),
        3,
        "the feed must not send a range that covers an inline index of a request in flight"
    );
    assert!(
        harness.feeds.waiting_on_inline(),
        "the feed waits while the inline request is in flight"
    );

    let later = harness.import();
    let blocked = verdict(&later, inline_validator_set(3, 7)).await;
    assert!(
        matches!(blocked, BlsOutcome::NoVerdict(_)),
        "a pending range does not admit a new inline key, got {blocked:?}"
    );
    assert_eq!(
        verify.validators(),
        3,
        "the feed still holds the range while the first request is in flight"
    );

    pause.release();
    assert_eq!(
        pending.await.unwrap(),
        BlsOutcome::Valid,
        "the stalled request keeps its inline key until cl-verify answers"
    );
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if verify.validators() == 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "after the response the feed sends the new validator key"
        );
        tokio::task::yield_now().await;
    }
    harness.stop();
    verify.stop(&harness.socket).await;
}

/// An inline request that waits for the send lock still succeeds when a finality update covers
/// its index. The feed holds the range, or the request goes out without the inline key.
#[tokio::test(flavor = "multi_thread")]
async fn an_inline_request_blocked_on_the_send_lock_still_gets_a_valid_verdict() {
    let harness = Feeds::new();
    let verify = ClVerify::start(&harness.socket, &harness.link);
    let state = registry(3, 1);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state.clone(), 2);
    harness.held().await;

    let pause = AnswerPause::new();
    let send_wait = SendWait::new();
    let import = std::sync::Arc::new(
        harness
            .import()
            .pause_answers(pause.clone())
            .watch_send(send_wait.clone()),
    );
    let opened = {
        let import = std::sync::Arc::clone(&import);
        tokio::spawn(async move { verdict(&import, validator_set(0, 1)).await })
    };
    send_wait.wait_entered().await;
    pause.wait_entered().await;
    pause.release();
    assert_eq!(
        opened.await.unwrap(),
        BlsOutcome::Valid,
        "the first request opens the VerifyBls stream"
    );

    let send_lock = import.hold_send_lock().await;
    let pending = {
        let import = std::sync::Arc::clone(&import);
        tokio::spawn(async move { verdict(&import, inline_validator_set(3, 6)).await })
    };
    send_wait.wait_entered().await;

    let mut next = state;
    next.validators
        .push(Validator {
            pubkey: pubkey(3),
            withdrawal_credentials: Default::default(),
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        })
        .unwrap();
    next.balances.push(32_000_000_000).unwrap();
    harness.feeds.finalized(next, 3);

    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if harness.feeds.waiting_on_inline() || verify.validators() == 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the feed neither waits nor sends the new validator key"
        );
        tokio::task::yield_now().await;
    }
    let held_back = verify.validators() == 3;
    if held_back {
        assert!(
            harness.feeds.waiting_on_inline(),
            "the feed waits while the inline request holds the send lock"
        );
    }

    drop(send_lock);
    pause.wait_entered().await;
    if held_back {
        assert_eq!(
            verify.validators(),
            3,
            "the feed must not send the range before the inline response"
        );
    }
    pause.release();
    let outcome = pending.await.unwrap();
    assert_eq!(
        outcome,
        BlsOutcome::Valid,
        "the request is Valid, and it is not ContractViolation or NoVerdict, got {outcome:?}"
    );
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if verify.validators() == 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "after the response the feed sends the new validator key"
        );
        tokio::task::yield_now().await;
    }
    harness.stop();
    verify.stop(&harness.socket).await;
}

/// A finality update overwrites a reused builder index on the open stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_finality_update_overwrites_a_reused_builder_index() {
    let harness = Feeds::new();
    let verify = ClVerify::start(&harness.socket, &harness.link);
    let mut state = registry(2, 2);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state.clone(), 3);
    harness.held().await;

    let gossip = harness.gossip();
    assert_eq!(
        verdict(&gossip, builder_set(&state, 0, 1_000_000, 1)).await,
        BlsOutcome::Valid,
        "the first finalized key of builder 0 verifies"
    );

    // Index 0 takes a new key at the next finalized epoch.
    state.builders.get_mut(0).unwrap().pubkey = pubkey(9_000);
    harness.feeds.finalized(state.clone(), 4);

    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let outcome = verdict(&gossip, builder_set(&state, 0, 9_000, 2)).await;
        if outcome == BlsOutcome::Valid {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the reused builder index still has the old key: {outcome:?}"
        );
        tokio::task::yield_now().await;
    }
    let old = verdict(&gossip, builder_set(&state, 0, 1_000_000, 3)).await;
    assert_ne!(
        old,
        BlsOutcome::Valid,
        "the old key of the reused index is not ACCEPT"
    );
    harness.stop();
    verify.stop(&harness.socket).await;
}

/// After a cl-verify restart the empty cache gives IGNORE, never ACCEPT, until the feed lands.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_gives_ignore_until_the_first_feed_frame() {
    let harness = Feeds::new();
    let state = registry(2, 1);
    let gossip = harness.gossip();

    let first = ClVerify::start(&harness.socket, &harness.link);
    assert!(
        matches!(
            verdict(&gossip, validator_set(0, 1)).await,
            BlsOutcome::NoVerdict(_)
        ),
        "an empty cache is IGNORE, never ACCEPT"
    );

    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state.clone(), 5);
    harness.held().await;
    assert_eq!(
        verdict(&gossip, validator_set(0, 1)).await,
        BlsOutcome::Valid
    );
    first.stop(&harness.socket).await;
    harness
        .status("cl-verify is gone", |s| {
            !s.validators_held && !s.builders_held
        })
        .await;

    let restarted = ClVerify::start(&harness.socket, &harness.link);
    // The first call after the restart sees the empty cache, before the feed reconnects.
    let first_after = verdict(&gossip, validator_set(0, 2)).await;
    assert!(
        matches!(first_after, BlsOutcome::NoVerdict(_)),
        "the empty cache after the restart is IGNORE, never ACCEPT, got {first_after:?}"
    );
    harness.held().await;
    assert_eq!(
        verdict(&gossip, validator_set(0, 3)).await,
        BlsOutcome::Valid,
        "after the feed lands the same set is VALID"
    );
    harness.stop();
    restarted.stop(&harness.socket).await;
}

/// A bad signature is invalid. An unavailable cl-verify is no verdict.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_signature_is_invalid_and_an_unavailable_verify_is_no_verdict() {
    let harness = Feeds::new();
    let verify = ClVerify::start(&harness.socket, &harness.link);
    let state = registry(1, 0);
    harness
        .feeds
        .start(&tokio::runtime::Handle::current(), state, 1);
    harness.held().await;

    let gossip = harness.gossip();
    let mut bad = validator_set(0, 4);
    bad.signature[0] ^= 1;
    assert_eq!(verdict(&gossip, bad).await, BlsOutcome::Invalid);

    verify.stop(&harness.socket).await;
    assert!(
        matches!(
            verdict(&gossip, validator_set(0, 5)).await,
            BlsOutcome::NoVerdict(_)
        ),
        "an unavailable cl-verify is IGNORE"
    );
    harness.stop();
}

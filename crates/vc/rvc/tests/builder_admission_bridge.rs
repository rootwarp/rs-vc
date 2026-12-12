//! The builder service on the production beacon bridge.
//!
//! Each test builds `BuilderService` as `config/builder.rs` builds it: over
//! `Arc<dyn BeaconNodeClient>` on a real `BnManager` with two wiremock nodes,
//! and over the real `SignerService`. A signer wrapper revokes node 0 after
//! the first signature of one kind, in the middle of the duty. No mock beacon
//! client is in the path. Each call runs under
//! `require_beacon_admission_scope`, so a sign with no admission scope fails
//! as it does in a production build, and the wrapper counts each signature.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bn_manager::{BeaconNodeClient, BnManager, BnManagerConfig};
use builder::{BuilderService, BuilderServiceError, RegistrationSigner, UpcomingProposal};
use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey, SecretKey, Signature};
use eth_types::{
    BuilderRequestAuth, ForkSchedule, ProposerPreferences, Root, ValidatorRegistrationV1,
};
use serde_json::Value;
use signer::{
    always_enabled, require_beacon_admission_scope, SignerError, SignerService, ValidatorSigner,
};
use slashing::SlashingDb;
use validator_store::{ValidatorConfig, ValidatorStore};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const GLOAS_EPOCH: u64 = 100;
const SLOTS: u64 = 32;
const PREFERENCES_PATH: &str = "/eth/v1/validator/proposer_preferences";
const REGISTRATION_PATH: &str = "/eth/v1/validator/register_validator";
const BUILDER_URLS: [&str; 2] = ["https://builder-a.example", "https://builder-b.example"];

/// The signature kind after which [`RevokingSigner`] revokes node 0.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Registration,
    Preferences,
    Auth,
}

/// Sends each call to the real signer and counts the signatures it returns.
/// After the first call of `revoke_after` returns, it revokes node 0 of the
/// beacon node manager.
struct RevokingSigner {
    inner: Arc<dyn ValidatorSigner>,
    manager: Arc<BnManager>,
    revoke_after: Kind,
    revoked: AtomicBool,
    signed: Arc<[AtomicUsize; 3]>,
}

impl RevokingSigner {
    fn after(&self, kind: Kind, signed: &Result<Signature, SignerError>) {
        if signed.is_ok() {
            self.signed[kind as usize].fetch_add(1, Ordering::SeqCst);
        }
        if kind == self.revoke_after && !self.revoked.swap(true, Ordering::AcqRel) {
            self.manager.testing_revoke_admission(0);
        }
    }
}

#[async_trait]
impl RegistrationSigner for RevokingSigner {
    async fn sign_builder_registration(
        &self,
        registration: &ValidatorRegistrationV1,
        pubkey: &PublicKey,
        fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        let signed = self.inner.sign_builder_registration(registration, pubkey, fork_version).await;
        self.after(Kind::Registration, &signed);
        signed
    }

    async fn sign_proposer_preferences(
        &self,
        prefs: &ProposerPreferences,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let signed = self
            .inner
            .sign_proposer_preferences(prefs, pubkey, fork_schedule, genesis_validators_root)
            .await;
        self.after(Kind::Preferences, &signed);
        signed
    }

    async fn sign_builder_request_auth(
        &self,
        auth: &BuilderRequestAuth,
        pubkey: &PublicKey,
        genesis_fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        let signed = self.inner.sign_builder_request_auth(auth, pubkey, genesis_fork_version).await;
        self.after(Kind::Auth, &signed);
        signed
    }
}

/// A beacon node that accepts each builder POST.
async fn accepting_node() -> MockServer {
    let node = MockServer::start().await;
    for route in [PREFERENCES_PATH, REGISTRATION_PATH, beacon::BUILDER_PREFERENCES_PATH] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200))
            .mount(&node)
            .await;
    }
    node
}

/// The JSON body of each POST to `route` that `node` received.
async fn posts(node: &MockServer, route: &str) -> Vec<Value> {
    let requests = node.received_requests().await.expect("The node must record its requests.");
    requests
        .iter()
        .filter(|request| request.url.path() == route)
        .map(|request| serde_json::from_slice(&request.body).expect("The body must be JSON."))
        .collect()
}

/// Two beacon nodes behind one `BnManager`, and the builder service on it.
struct Bridge {
    nodes: [MockServer; 2],
    manager: Arc<BnManager>,
    builder: BuilderService,
    pubkeys: Vec<[u8; 48]>,
    signed: Arc<[AtomicUsize; 3]>,
}

impl Bridge {
    async fn start(keys: usize, revoke_after: Kind) -> Self {
        let nodes = [accepting_node().await, accepting_node().await];
        let urls = nodes.iter().map(MockServer::uri).collect();
        let manager = Arc::new(
            BnManager::for_test(BnManagerConfig::new(urls)).expect("The manager must start."),
        );
        let store = Arc::new(ValidatorStore::new([0xee; 20], 30_000_000));
        let mut key_manager = KeyManager::new();
        let mut pubkeys = Vec::new();
        for _ in 0..keys {
            let secret = SecretKey::generate();
            let pubkey = secret.public_key().to_bytes();
            let mut config = ValidatorConfig::new(pubkey);
            config.builder_proposals = true;
            config.builders = Some(BUILDER_URLS.map(String::from).to_vec());
            store.add_validator(config).expect("The store must add the key.");
            key_manager.insert(secret);
            pubkeys.push(pubkey);
        }
        pubkeys.sort_unstable();
        let service = SignerService::for_test(
            Arc::new(CompositeSigner::new(LocalSigner::new(key_manager))),
            Arc::new(SlashingDb::open_in_memory().expect("The slashing database must open.")),
        )
        .with_enablement(always_enabled());
        let inner: Arc<dyn ValidatorSigner> = Arc::new(service);
        let signed: Arc<[AtomicUsize; 3]> = Arc::default();
        let signer = RevokingSigner {
            inner,
            manager: Arc::clone(&manager),
            revoke_after,
            revoked: AtomicBool::new(false),
            signed: Arc::clone(&signed),
        };
        let mut schedule = ForkSchedule::unscheduled_gloas();
        schedule.gloas_fork_epoch = GLOAS_EPOCH;
        let schedule = Arc::new(schedule);
        // The same bridge as `ServiceBuilder::build_builder_service`.
        let beacon: Arc<dyn BeaconNodeClient> = manager.clone();
        let builder = BuilderService::with_batching(
            Arc::new(signer),
            Arc::new(beacon),
            store,
            schedule.genesis_fork_version,
            0,
            0,
            Arc::clone(&schedule),
        );
        Self { nodes, manager, builder, pubkeys, signed }
    }

    fn proposal(&self, key: usize, epoch: u64) -> UpcomingProposal {
        UpcomingProposal {
            pubkey: self.pubkeys[key],
            validator_index: 42 + key as u64,
            proposal_slot: epoch * SLOTS + 5,
            dependent_root: [0x33; 32],
        }
    }

    /// The signatures that the real signer returned for `kind`.
    fn signed(&self, kind: Kind) -> usize {
        self.signed[kind as usize].load(Ordering::SeqCst)
    }

    /// The POST bodies to `route` of node 0 and node 1.
    async fn posts(&self, route: &str) -> [Vec<Value>; 2] {
        [posts(&self.nodes[0], route).await, posts(&self.nodes[1], route).await]
    }
}

fn signing_failed(kind: &str, failed: usize, total: usize) -> String {
    BuilderServiceError::PreferencesSigningFailed {
        kind: match kind {
            "auth" => "builder request auth",
            _ => "proposer preferences",
        },
        failed,
        total,
    }
    .to_string()
}

/// A revocation after the first preference signature refuses the second
/// one. The signed preference goes only to the node that is still admitted.
#[tokio::test]
async fn preferences_revoked_mid_duty_sign_nothing_more_and_skip_the_revoked_node() {
    let bridge = Bridge::start(1, Kind::Preferences).await;
    let proposals = [bridge.proposal(0, GLOAS_EPOCH), bridge.proposal(0, GLOAS_EPOCH + 1)];

    let result = require_beacon_admission_scope(bridge.builder.broadcast_proposer_preferences(
        GLOAS_EPOCH,
        &proposals,
        &[0xaa; 32],
    ))
    .await;

    assert_eq!(bridge.signed(Kind::Preferences), 1, "Only the first preference is signed.");
    assert_eq!(
        result.map_err(|err| err.to_string()),
        Err(signing_failed("preferences", 1, 2)),
        "The preference after the revocation must not be signed."
    );
    let [revoked, admitted] = bridge.posts(PREFERENCES_PATH).await;
    assert!(revoked.is_empty(), "The revoked node must get no preferences: {revoked:?}");
    let slots: Vec<Vec<&Value>> = admitted
        .iter()
        .map(|body| {
            let entries = body.as_array().expect("The body must be a list.");
            entries.iter().map(|signed| &signed["message"]["proposal_slot"]).collect()
        })
        .collect();
    let first = Value::String((GLOAS_EPOCH * SLOTS + 5).to_string());
    assert_eq!(slots, [vec![&first]], "Only the preference signed before the revocation is sent.");
}

/// A revocation after the first builder request auth refuses the second
/// one. The signed entry goes only to the node that is still admitted.
#[tokio::test]
async fn builder_auth_revoked_mid_duty_signs_nothing_more_and_skips_the_revoked_node() {
    let bridge = Bridge::start(1, Kind::Auth).await;
    let proposals = [bridge.proposal(0, GLOAS_EPOCH)];

    let result = require_beacon_admission_scope(
        bridge.builder.broadcast_builder_preferences(GLOAS_EPOCH, &proposals),
    )
    .await;

    assert_eq!(bridge.signed(Kind::Auth), 1, "Only the first auth is signed.");

    assert_eq!(
        result.map_err(|err| err.to_string()),
        Err(signing_failed("auth", 1, 2)),
        "The auth after the revocation must not be signed."
    );
    let [revoked, admitted] = bridge.posts(beacon::BUILDER_PREFERENCES_PATH).await;
    assert!(revoked.is_empty(), "The revoked node must get no builder preferences: {revoked:?}");
    let urls: Vec<Vec<&Value>> = admitted
        .iter()
        .map(|body| body.as_array().expect("list").iter().map(|entry| &entry["url"]).collect())
        .collect();
    let first = Value::String(BUILDER_URLS[0].to_string());
    assert_eq!(urls, [vec![&first]], "Only the entry signed before the revocation is sent.");
}

/// Registration is local config, so a revocation does not stop its
/// signatures. Each signed registration goes only to the node that is
/// still admitted.
#[tokio::test]
async fn registration_signs_through_a_revocation_and_skips_the_revoked_node() {
    let bridge = Bridge::start(2, Kind::Registration).await;

    let result =
        require_beacon_admission_scope(bridge.builder.submit_epoch_registrations(GLOAS_EPOCH))
            .await;

    assert_eq!(bridge.signed(Kind::Registration), 2, "Both registrations must sign.");
    result.expect("The registrations must sign and send.");

    let [revoked, admitted] = bridge.posts(REGISTRATION_PATH).await;
    assert!(revoked.is_empty(), "The revoked node must get no registrations: {revoked:?}");
    let sent: Vec<Vec<&Value>> = admitted
        .iter()
        .map(|body| {
            body.as_array()
                .expect("list")
                .iter()
                .map(|signed| &signed["message"]["pubkey"])
                .collect()
        })
        .collect();
    let keys: Vec<Value> =
        bridge.pubkeys.iter().map(|pk| Value::String(format!("0x{}", hex::encode(pk)))).collect();
    assert_eq!(sent, [keys.iter().collect::<Vec<_>>()], "Both registrations must be sent.");
}

/// With no admitted node, the bridge gives no admission: the preferences
/// and the builder request auth sign nothing and send nothing.
#[tokio::test]
async fn no_admitted_node_signs_and_sends_no_preferences() {
    let bridge = Bridge::start(1, Kind::Preferences).await;
    bridge.manager.testing_revoke_admission(0);
    bridge.manager.testing_revoke_admission(1);
    let proposals = [bridge.proposal(0, GLOAS_EPOCH)];

    let preferences = require_beacon_admission_scope(
        bridge.builder.broadcast_proposer_preferences(GLOAS_EPOCH, &proposals, &[0xaa; 32]),
    )
    .await;
    let auth = require_beacon_admission_scope(
        bridge.builder.broadcast_builder_preferences(GLOAS_EPOCH, &proposals),
    )
    .await;

    assert_eq!(bridge.signed(Kind::Preferences), 0, "No preference may be signed.");
    assert_eq!(bridge.signed(Kind::Auth), 0, "No builder request auth may be signed.");
    for route in [PREFERENCES_PATH, beacon::BUILDER_PREFERENCES_PATH] {
        let [first, second] = bridge.posts(route).await;
        assert!(first.is_empty() && second.is_empty(), "{route} must get no POST.");
    }
    preferences.expect("No admission is a skip, not an error.");
    auth.expect("No admission is a skip, not an error.");
}

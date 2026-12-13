//! #1045: an endpoint can hold a secret in its path, query and fragment. No
//! event and no span of a failover or of a broadcast may show one. The two
//! nodes of each test share one host, so only `bn_index` tells them apart.

use std::fmt::{Debug, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rvc_bn_manager::{BlockProducer, BnManager, BnManagerConfig, NodeStatusApi};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRETS: [&str; 6] =
    ["s3path-a", "s3query-a", "s3frag-a", "s3path-b", "s3query-b", "s3frag-b"];

const GENESIS: &str = r#"{"data":{"genesis_time":"1606824023","genesis_validators_root":"0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95","genesis_fork_version":"0x00000000"}}"#;

/// Keeps one line for each event, each new span and each span record.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

struct Line(String);

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        write!(self.0, " {}={value:?}", field.name()).expect("A String write must not fail.");
    }
}

impl Lines {
    fn push(&self, name: &str, record: impl FnOnce(&mut dyn Visit)) {
        let mut line = Line(name.to_string());
        record(&mut line);
        self.0.lock().expect("The lock must not be poisoned.").push(line.0);
    }

    fn all(&self) -> Vec<String> {
        self.0.lock().expect("The lock must not be poisoned.").clone()
    }

    fn assert_line(&self, parts: &[&str]) {
        let lines = self.all();
        assert!(
            lines.iter().any(|line| parts.iter().all(|part| line.contains(part))),
            "No line has all of {parts:?}: {lines:#?}"
        );
    }

    fn assert_no_secret(&self) {
        for line in self.all() {
            for secret in SECRETS {
                assert!(!line.contains(secret), "The line shows {secret}: {line}");
            }
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for Lines {
    fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
        self.push(attrs.metadata().name(), |visit| attrs.record(visit));
    }

    fn on_record(&self, _id: &Id, values: &Record<'_>, _ctx: Context<'_, S>) {
        self.push("record", |visit| values.record(visit));
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        self.push("event", |visit| event.record(visit));
    }
}

/// Two nodes behind the host of `server`, with a secret in each URL part.
fn manager(server: &MockServer) -> BnManager {
    let endpoint =
        |node: &str| format!("{}/s3path-{node}/?token=s3query-{node}#s3frag-{node}", server.uri());
    BnManager::for_test(BnManagerConfig::new(vec![endpoint("a"), endpoint("b")]))
        .expect("The manager must start.")
}

async fn mount(server: &MockServer, node: &str, route: &str, answer: ResponseTemplate) {
    Mock::given(path(format!("/s3path-{node}{route}")))
        .respond_with(answer)
        .expect(1..)
        .mount(server)
        .await;
}

// A current-thread runtime polls each spawned broadcast task on this thread,
// so the thread-local subscriber also records the lines of those tasks.
#[tokio::test(flavor = "current_thread")]
async fn query_first_failover_logs_show_no_secret_part_of_an_endpoint() {
    const ROUTE: &str = "/eth/v1/beacon/genesis";
    let server = MockServer::start().await;
    mount(&server, "a", ROUTE, ResponseTemplate::new(500)).await;
    mount(&server, "b", ROUTE, ResponseTemplate::new(200).set_body_string(GENESIS)).await;
    let lines = Lines::default();
    let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

    manager(&server).get_genesis().await.expect("The second node must answer.");

    let shown = format!("{}/", server.uri());
    lines.assert_line(&[
        "BN failover triggered",
        " bn_index=0 ",
        &format!(" failed_bn={shown} "),
        " selected_bn_index=1 ",
        &format!(" selected_bn={shown} "),
    ]);
    for index in 0..2 {
        let url = format!(" bn_url={shown}");
        lines.assert_line(&["bn.attempt", &format!(" bn_index={index} "), &url]);
    }
    lines.assert_line(&["query succeeded", " bn_index=1 "]);
    lines.assert_no_secret();
}

#[tokio::test(flavor = "current_thread")]
async fn query_first_exhausted_logs_show_no_secret_part_of_an_endpoint() {
    const ROUTE: &str = "/eth/v1/beacon/genesis";
    let server = MockServer::start().await;
    mount(&server, "a", ROUTE, ResponseTemplate::new(500)).await;
    mount(&server, "b", ROUTE, ResponseTemplate::new(503)).await;
    let lines = Lines::default();
    let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

    let err = manager(&server).get_genesis().await.expect_err("Each node must fail.");

    lines.assert_line(&["BN query failed, no more BNs to try", " bn_index=1 "]);
    lines.assert_no_secret();
    let text = format!("{err} {err:?}");
    assert!(SECRETS.iter().all(|secret| !text.contains(secret)), "{text}");
}

#[tokio::test(flavor = "current_thread")]
async fn broadcast_logs_show_no_secret_part_of_an_endpoint() {
    const ROUTE: &str = "/eth/v1/validator/prepare_beacon_proposer";
    let server = MockServer::start().await;
    mount(&server, "a", ROUTE, ResponseTemplate::new(400)).await;
    mount(&server, "b", ROUTE, ResponseTemplate::new(200)).await;
    let lines = Lines::default();
    let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

    let manager = manager(&server);
    manager.prepare_beacon_proposer(&[]).await.expect("One node must accept.");
    manager.wait_for_broadcast_drains(Duration::from_secs(5)).await;

    let shown = format!("{}/", server.uri());
    lines.assert_line(&["broadcast failed on BN", " bn_index=0 ", &format!(" endpoint={shown} ")]);
    lines.assert_line(&["broadcast succeeded on BN", " bn_index=1 "]);
    lines.assert_line(&[
        "partial broadcast failure",
        " failed_bn_indices=[0] ",
        &format!(" failed_endpoints=[{shown:?}] "),
    ]);
    lines.assert_no_secret();
}

#[test]
fn an_invalid_scheme_error_shows_no_secret_part_of_the_endpoint() {
    let endpoint = "ftp://bn.example/s3path-a?token=s3query-a#s3frag-a".to_string();

    let err =
        BnManager::for_test(BnManagerConfig::new(vec![endpoint])).err().expect("ftp must fail.");

    let text = format!("{err} {err:?}");
    assert!(text.contains("http or https scheme: <invalid endpoint>"), "{text}");
    assert!(SECRETS.iter().all(|secret| !text.contains(secret)), "{text}");
}

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::header;
use axum::http::Method;
use axum::routing::{get, post};
use axum::Router;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, CorsLayer};
use zeroize::Zeroizing;

use crate::auth;
use crate::handlers::{self, AppState};
use crate::lifecycle::{DoppelgangerLifecycle, ImportKind};
use crate::traits::{
    DoppelgangerMonitor, KeystoreManager, RemoteKeyManager, SigningQuiesce, SlashingProtection,
    ValidatorConfigManager, ValidatorManager, VoluntaryExitManager,
};

pub const DEFAULT_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 5062);

pub const DEFAULT_BODY_LIMIT: usize = 10 * 1024 * 1024; // 10 MB

/// Trait-object dependencies required to assemble a [`KeymanagerServer`].
///
/// Field order matches the former positional parameter list of
/// `KeymanagerServer::new` for reviewability.
pub struct KeymanagerDeps {
    pub keystore_manager: Arc<dyn KeystoreManager>,
    pub slashing_protection: Arc<dyn SlashingProtection>,
    pub validator_manager: Arc<dyn ValidatorManager>,
    pub doppelganger_monitor: Arc<dyn DoppelgangerMonitor>,
    pub remote_key_manager: Arc<dyn RemoteKeyManager>,
    pub config_manager: Arc<dyn ValidatorConfigManager>,
    pub exit_manager: Option<Arc<dyn VoluntaryExitManager>>,
    /// Slashable-lock drain for DELETE. `None` keeps the lifecycle no-op so
    /// direct `AppState` tests stay on export-then-delete. Production
    /// `build_keymanager_api` always passes the VC adapter.
    pub signing_quiesce: Option<Arc<dyn SigningQuiesce>>,
    /// The gauge that `POST /rvc/v1/attesting` writes.
    pub attesting_enabled_gauge: common_metrics::Gauge,
}

/// Transport and policy settings for a [`KeymanagerServer`].
///
/// Field order matches the former positional parameter list of
/// `KeymanagerServer::new` for reviewability.
pub struct KeymanagerSettings {
    /// The bearer token. It stays in a zeroized buffer from the token file to
    /// the server.
    pub token: Zeroizing<String>,
    pub addr: SocketAddr,
    pub cors_origins: Vec<String>,
    pub body_limit: usize,
    pub allow_insecure_remote_signer: bool,
    pub attesting_enabled: Arc<AtomicBool>,
    pub doppelganger_window: Duration,
}

impl Default for KeymanagerSettings {
    fn default() -> Self {
        Self {
            token: Zeroizing::new(String::new()),
            addr: DEFAULT_ADDR,
            cors_origins: Vec::new(),
            body_limit: DEFAULT_BODY_LIMIT,
            allow_insecure_remote_signer: false,
            attesting_enabled: Arc::new(AtomicBool::new(true)),
            doppelganger_window: Duration::ZERO,
        }
    }
}

pub struct KeymanagerServer {
    state: Arc<AppState>,
    token: Arc<Zeroizing<String>>,
    addr: SocketAddr,
    cors_origins: Vec<String>,
    body_limit: usize,
}

impl KeymanagerServer {
    pub fn new(deps: KeymanagerDeps, settings: KeymanagerSettings) -> Self {
        let validator_manager = deps.validator_manager;
        let keystores = Arc::clone(&deps.keystore_manager);
        let remote_keys = Arc::clone(&deps.remote_key_manager);
        let mut doppelganger = DoppelgangerLifecycle::new(
            settings.doppelganger_window,
            deps.doppelganger_monitor,
            Arc::clone(&validator_manager),
        )
        .with_key_loaded(Arc::new(move |pubkey, kind| match kind {
            ImportKind::Local => keystores.has_key(pubkey),
            ImportKind::Remote => remote_keys.has_remote_key(pubkey),
        }));
        if let Some(quiesce) = deps.signing_quiesce {
            doppelganger = doppelganger
                .with_signing_quiesce(quiesce, crate::lifecycle::DEFAULT_DELETE_QUIESCE_TIMEOUT);
        }
        let doppelganger = Arc::new(doppelganger);
        Self {
            state: Arc::new(AppState {
                keystore_manager: deps.keystore_manager,
                slashing_protection: deps.slashing_protection,
                validator_manager,
                doppelganger,
                remote_key_manager: deps.remote_key_manager,
                config_manager: deps.config_manager,
                exit_manager: deps.exit_manager,
                allow_insecure_remote_signer: settings.allow_insecure_remote_signer,
                attesting_enabled: settings.attesting_enabled,
                attesting_enabled_gauge: deps.attesting_enabled_gauge,
                last_set_attesting_enabled: std::sync::Mutex::new(None),
                import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
                remote_key_limits: Default::default(),
            }),
            token: Arc::new(settings.token),
            addr: settings.addr,
            cors_origins: settings.cors_origins,
            body_limit: settings.body_limit,
        }
    }

    pub fn router(&self) -> Router {
        let cors = if self.cors_origins.is_empty() {
            CorsLayer::new()
        } else {
            let origins: Vec<_> = self.cors_origins.iter().filter_map(|o| o.parse().ok()).collect();
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        };

        let api = Router::new()
            .route(
                "/eth/v1/keystores",
                get(handlers::list_keystores)
                    .post(handlers::import_keystores)
                    .delete(handlers::delete_keystores),
            )
            .route(
                "/eth/v1/remotekeys",
                get(handlers::list_remote_keys)
                    .post(handlers::import_remote_keys)
                    .delete(handlers::delete_remote_keys),
            )
            .route(
                "/eth/v1/validator/{pubkey}/feerecipient",
                get(handlers::get_fee_recipient)
                    .post(handlers::set_fee_recipient)
                    .delete(handlers::delete_fee_recipient),
            )
            .route(
                "/eth/v1/validator/{pubkey}/gas_limit",
                get(handlers::get_gas_limit)
                    .post(handlers::set_gas_limit)
                    .delete(handlers::delete_gas_limit),
            )
            .route(
                "/eth/v1/validator/{pubkey}/graffiti",
                get(handlers::get_graffiti)
                    .post(handlers::set_graffiti)
                    .delete(handlers::delete_graffiti),
            )
            .route("/eth/v1/validator/{pubkey}/voluntary_exit", post(handlers::sign_voluntary_exit))
            .route("/rvc/v1/validator/{pubkey}/prepare_exit", post(handlers::prepare_exit))
            .route("/rvc/v1/attesting", post(handlers::set_attesting_enabled))
            .layer(DefaultBodyLimit::max(self.body_limit))
            .with_state(self.state.clone());

        // CORS wraps outside auth so preflight OPTIONS is handled before token check
        auth::with_auth(api, self.token.clone()).layer(cors)
    }

    /// Bind and serve until the process is stopped. Equivalent to
    /// [`Self::run_with_shutdown`] with a never-cancelled token (no graceful stop).
    pub async fn run(self) -> Result<(), std::io::Error> {
        self.run_with_shutdown(CancellationToken::new()).await
    }

    /// Bind and serve until `token` is cancelled, then drain in-flight requests.
    pub async fn run_with_shutdown(self, token: CancellationToken) -> Result<(), std::io::Error> {
        let listener = tokio::net::TcpListener::bind(self.addr).await?;
        self.serve_on(listener, token).await
    }

    /// Lifecycle that arms and cancels doppelganger enable tasks.
    pub fn doppelganger_lifecycle(&self) -> Arc<DoppelgangerLifecycle> {
        Arc::clone(&self.state.doppelganger)
    }

    /// Spawn enable tasks for doppelganger holds that are still inside their window.
    pub fn rearm_persisted_doppelganger_holds(&self, holds: Vec<(crate::traits::Pubkey, u64)>) {
        let life = Arc::clone(&self.state.doppelganger);
        for (pk, residual_secs) in holds {
            life.rearm_persisted_hold(pk, Duration::from_secs(residual_secs));
        }
    }

    /// Serve on a caller-supplied listener until `token` is cancelled, then
    /// drain in-flight requests.
    ///
    /// Does not bind. [`Self::run_with_shutdown`] binds `self.addr` and then
    /// calls this method.
    ///
    /// # Errors
    /// Returns an error if the server stops serving.
    pub async fn serve_on(
        self,
        listener: tokio::net::TcpListener,
        token: CancellationToken,
    ) -> Result<(), std::io::Error> {
        let router = self.router();
        let bound = listener.local_addr().unwrap_or(self.addr);
        tracing::info!(addr = %bound, "Starting Keymanager API server");
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                token.cancelled().await;
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;
    use crate::traits::{
        DeleteKeystoreError, DeleteRemoteKeyError, ExportedInterchange, ImportKeystoreError,
        ImportRemoteKeyError, Pubkey,
    };
    use async_trait::async_trait;
    use axum::http::StatusCode;
    use tower::ServiceExt;

    /// Path templates registered by [`KeymanagerServer::router`]. Source of truth
    /// for construction tests — probes are derived from this list so a
    /// removed/renamed `.route(...)` fails the live oneshot checks below.
    const REGISTERED_ROUTE_PATHS: &[&str] = &[
        "/eth/v1/keystores",
        "/eth/v1/remotekeys",
        "/eth/v1/validator/{pubkey}/feerecipient",
        "/eth/v1/validator/{pubkey}/gas_limit",
        "/eth/v1/validator/{pubkey}/graffiti",
        "/eth/v1/validator/{pubkey}/voluntary_exit",
        "/rvc/v1/validator/{pubkey}/prepare_exit",
        "/rvc/v1/attesting",
    ];

    /// Expand an axum path template into a concrete URI for oneshot probing.
    fn concrete_uri(template: &str) -> String {
        template.replace("{pubkey}", "0x00")
    }

    /// Method used by the primary handler for each registered path template.
    fn primary_method(template: &str) -> &'static str {
        if template.contains("voluntary_exit")
            || template.contains("prepare_exit")
            || template.ends_with("/attesting")
        {
            "POST"
        } else {
            "GET"
        }
    }

    #[test]
    fn test_default_addr() {
        assert_eq!(DEFAULT_ADDR, SocketAddr::from(([127, 0, 0, 1], 5062)));
    }

    #[test]
    fn test_default_body_limit() {
        assert_eq!(DEFAULT_BODY_LIMIT, 10 * 1024 * 1024);
    }

    #[test]
    fn test_keymanager_settings_default_uses_declared_constants() {
        let settings = KeymanagerSettings::default();
        assert_eq!(settings.addr, DEFAULT_ADDR);
        assert_eq!(settings.body_limit, DEFAULT_BODY_LIMIT);
        assert!(settings.cors_origins.is_empty());
        assert!(!settings.allow_insecure_remote_signer);
        assert_eq!(settings.doppelganger_window, Duration::ZERO);
    }

    struct StubKeystore;
    #[async_trait]
    impl KeystoreManager for StubKeystore {
        fn list_keys(&self) -> Vec<Pubkey> {
            vec![]
        }
        fn has_key(&self, _pubkey: &Pubkey) -> bool {
            false
        }
        async fn import_keystore(
            &self,
            _keystore_json: &str,
            _password: &str,
        ) -> Result<Pubkey, ImportKeystoreError> {
            Err(ImportKeystoreError::InvalidKeystore("stub".into()))
        }
        fn delete_keystore(&self, _pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
            Ok(false)
        }
    }

    struct StubSlashing;
    #[async_trait]
    impl SlashingProtection for StubSlashing {
        async fn import_interchange(
            &self,
            _interchange_json: &str,
        ) -> Result<(), crate::traits::SlashingProtectionError> {
            Ok(())
        }
        async fn export_interchange(
            &self,
            _pubkeys: &[Pubkey],
        ) -> Result<ExportedInterchange, crate::traits::SlashingProtectionError> {
            Ok(ExportedInterchange { json: String::new(), with_history: Vec::new() })
        }
    }

    struct StubValidator;
    impl ValidatorManager for StubValidator {
        fn add_validator(&self, _pubkey: Pubkey, _enabled: bool) -> Result<(), String> {
            Ok(())
        }
        fn remove_validator(&self, _pubkey: &Pubkey) -> Result<bool, String> {
            Ok(false)
        }
        fn set_validator_enabled(&self, _pubkey: &Pubkey, _enabled: bool) -> Result<(), String> {
            Ok(())
        }
    }

    /// Records each `start_monitoring` call, so a hold armed twice shows up.
    #[derive(Default)]
    struct StubDoppelganger {
        started: std::sync::Mutex<Vec<Pubkey>>,
    }
    impl DoppelgangerMonitor for StubDoppelganger {
        fn start_monitoring(&self, pubkey: Pubkey) {
            self.started.lock().expect("started").push(pubkey);
        }
        fn stop_monitoring(&self, _pubkey: &Pubkey) {}
        fn is_doppelganger_safe(&self, _pubkey: &Pubkey) -> bool {
            true
        }
    }

    struct StubRemote;
    impl RemoteKeyManager for StubRemote {
        fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
            vec![]
        }
        fn has_remote_key(&self, _pubkey: &Pubkey) -> bool {
            false
        }
        fn import_remote_key(
            &self,
            _pubkey: Pubkey,
            _url: String,
        ) -> Result<(), ImportRemoteKeyError> {
            Ok(())
        }
        fn delete_remote_key(&self, _pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
            Ok(false)
        }
    }

    struct StubConfig;
    impl ValidatorConfigManager for StubConfig {
        fn get_fee_recipient(&self, _pubkey: &Pubkey) -> Result<[u8; 20], ApiError> {
            Ok([0u8; 20])
        }
        fn set_fee_recipient(&self, _pubkey: &Pubkey, _address: [u8; 20]) -> Result<(), ApiError> {
            Ok(())
        }
        fn delete_fee_recipient(&self, _pubkey: &Pubkey) -> Result<(), ApiError> {
            Ok(())
        }
        fn get_gas_limit(&self, _pubkey: &Pubkey) -> Result<u64, ApiError> {
            Ok(0)
        }
        fn set_gas_limit(&self, _pubkey: &Pubkey, _limit: u64) -> Result<(), ApiError> {
            Ok(())
        }
        fn delete_gas_limit(&self, _pubkey: &Pubkey) -> Result<(), ApiError> {
            Ok(())
        }
        fn get_graffiti(&self, _pubkey: &Pubkey) -> Result<String, ApiError> {
            Ok(String::new())
        }
        fn set_graffiti(&self, _pubkey: &Pubkey, _graffiti: &str) -> Result<(), ApiError> {
            Ok(())
        }
        fn delete_graffiti(&self, _pubkey: &Pubkey) -> Result<(), ApiError> {
            Ok(())
        }
    }

    fn stub_deps() -> KeymanagerDeps {
        KeymanagerDeps {
            keystore_manager: Arc::new(StubKeystore),
            slashing_protection: Arc::new(StubSlashing),
            validator_manager: Arc::new(StubValidator),
            doppelganger_monitor: Arc::new(StubDoppelganger::default()),
            remote_key_manager: Arc::new(StubRemote),
            config_manager: Arc::new(StubConfig),
            exit_manager: None,
            signing_quiesce: None,
            attesting_enabled_gauge: common_metrics::Gauge::new("attesting_enabled", "test")
                .expect("gauge"),
        }
    }

    /// Builds the server from deps+settings and asserts every snapshot path is
    /// registered on the live router. Probes use a valid Bearer token so the
    /// auth layer is not the discriminator: unregistered paths return 404;
    /// registered paths return any non-404 status from the handler.
    #[tokio::test]
    async fn test_server_new_from_deps_and_settings_builds_same_router() {
        assert_eq!(
            REGISTERED_ROUTE_PATHS.len(),
            8,
            "snapshot must list all eight keymanager routes"
        );

        let token = "test_token".to_string();
        let settings =
            KeymanagerSettings { token: token.clone().into(), ..KeymanagerSettings::default() };
        let server = KeymanagerServer::new(stub_deps(), settings);
        let router = server.router();

        let auth_header = format!("Bearer {token}");

        // Control: an unregistered path yields 404 so "not 404" below is meaningful.
        let missing = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/eth/v1/does-not-exist")
                    .header("Authorization", auth_header.as_str())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            missing.status(),
            StatusCode::NOT_FOUND,
            "control path must 404 so registration probes are meaningful"
        );

        for template in REGISTERED_ROUTE_PATHS {
            let uri = concrete_uri(template);
            let method = primary_method(template);
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(&uri)
                        .header("Authorization", auth_header.as_str())
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(
                response.status(),
                StatusCode::NOT_FOUND,
                "router must register template {template} (probed {method} {uri}); got 404"
            );
        }
    }

    fn ephemeral_addr() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("local_addr")
    }

    async fn wait_until_accepting(addr: SocketAddr) {
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("server did not accept connections at {addr}");
    }

    async fn get_keystores(addr: SocketAddr, bearer: &str) -> StatusCode {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let req = format!(
            "GET /eth/v1/keystores HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Authorization: Bearer {bearer}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        let text = String::from_utf8_lossy(&buf);
        let code = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .expect("HTTP status line");
        StatusCode::from_u16(code).expect("status code")
    }

    #[tokio::test]
    async fn test_keymanager_server_stops_on_token_cancel() {
        let addr = ephemeral_addr();
        let bearer = "shutdown-token";
        let token = CancellationToken::new();
        let settings = KeymanagerSettings {
            token: bearer.to_string().into(),
            addr,
            ..KeymanagerSettings::default()
        };
        let server = KeymanagerServer::new(stub_deps(), settings);
        let cancel = token.clone();
        let join = tokio::spawn(async move { server.run_with_shutdown(cancel).await });

        wait_until_accepting(addr).await;
        let status = get_keystores(addr, bearer).await;
        assert_ne!(status, StatusCode::NOT_FOUND, "server must answer while running; got {status}");

        token.cancel();
        let finished = tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("run_with_shutdown must return within 2s after cancel");
        finished.expect("server task must not panic").expect("server must exit cleanly");
    }

    /// Slow `list_keys` so an in-flight GET holds the connection across cancel.
    struct SlowKeystore;
    #[async_trait]
    impl KeystoreManager for SlowKeystore {
        fn list_keys(&self) -> Vec<Pubkey> {
            std::thread::sleep(Duration::from_millis(500));
            vec![]
        }
        fn has_key(&self, _pubkey: &Pubkey) -> bool {
            false
        }
        async fn import_keystore(
            &self,
            _keystore_json: &str,
            _password: &str,
        ) -> Result<Pubkey, ImportKeystoreError> {
            Err(ImportKeystoreError::InvalidKeystore("stub".into()))
        }
        fn delete_keystore(&self, _pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
            Ok(false)
        }
    }

    #[tokio::test]
    async fn test_in_flight_request_completes_during_graceful_shutdown() {
        let addr = ephemeral_addr();
        let bearer = "inflight-token";
        let token = CancellationToken::new();
        let mut deps = stub_deps();
        deps.keystore_manager = Arc::new(SlowKeystore);
        let settings = KeymanagerSettings {
            token: bearer.to_string().into(),
            addr,
            ..KeymanagerSettings::default()
        };
        let server = KeymanagerServer::new(deps, settings);
        let cancel = token.clone();
        let join = tokio::spawn(async move { server.run_with_shutdown(cancel).await });

        wait_until_accepting(addr).await;

        let client = tokio::spawn(async move { get_keystores(addr, bearer).await });
        // Let the slow handler start before cancelling.
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();

        let status = tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .expect("in-flight client must finish")
            .expect("client task must not panic");
        assert_eq!(
            status,
            StatusCode::OK,
            "with_graceful_shutdown must finish in-flight request; got {status}"
        );

        let finished = tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("server must return after draining");
        finished.expect("server task must not panic").expect("server must exit cleanly");
    }

    #[tokio::test]
    async fn test_run_without_token_is_unchanged() {
        // `run()` must still bind and serve (never-cancelled token wrapper).
        let addr = ephemeral_addr();
        let bearer = "run-compat-token";
        let settings = KeymanagerSettings {
            token: bearer.to_string().into(),
            addr,
            ..KeymanagerSettings::default()
        };
        let server = KeymanagerServer::new(stub_deps(), settings);
        let join = tokio::spawn(async move { server.run().await });

        wait_until_accepting(addr).await;
        let status = get_keystores(addr, bearer).await;
        assert_eq!(status, StatusCode::OK, "run() must serve requests; got {status}");

        // No external token: abort the task (pre-graceful behaviour for stop).
        join.abort();
        let _ = join.await;
    }

    /// Caller binds port 0 and hands the listener to `serve_on`.
    /// The probe must hit that listener's address.
    #[tokio::test]
    async fn keymanager_serve_on_accepts_a_prebound_listener() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let bearer = "prebound-token";
        let token = CancellationToken::new();
        let settings = KeymanagerSettings {
            token: bearer.to_string().into(),
            ..KeymanagerSettings::default()
        };
        let server = KeymanagerServer::new(stub_deps(), settings);
        let cancel = token.clone();
        let join = tokio::spawn(async move { server.serve_on(listener, cancel).await });

        wait_until_accepting(addr).await;
        let status = get_keystores(addr, bearer).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "serve_on must answer GET /eth/v1/keystores on the pre-bound listener; got {status}"
        );

        token.cancel();
        let finished = tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("serve_on must return within 2s after cancel");
        finished.expect("server task must not panic").expect("server must exit cleanly");
    }

    /// Wait until `done` holds, for a bounded real time. An enable task works
    /// on the blocking pool. A nap there does not move the paused clock.
    async fn settles(done: impl Fn() -> bool) -> bool {
        for _ in 0..200 {
            if done() {
                return true;
            }
            let nap = || std::thread::sleep(Duration::from_millis(1));
            tokio::task::spawn_blocking(nap).await.expect("nap");
        }
        done()
    }

    /// 662-AC4: the boot re-arm arms every persisted hold once, each for its
    /// own residual.
    #[tokio::test(start_paused = true)]
    async fn rearm_persisted_doppelganger_holds_arms_every_hold() {
        let recorder = Arc::new(StubDoppelganger::default());
        let deps = KeymanagerDeps {
            doppelganger_monitor: Arc::clone(&recorder) as Arc<dyn DoppelgangerMonitor>,
            ..stub_deps()
        };
        let server = KeymanagerServer::new(deps, KeymanagerSettings::default());
        let life = server.doppelganger_lifecycle();
        let (first, second): (Pubkey, Pubkey) = ([1; 48], [2; 48]);
        let unarmed = Arc::strong_count(&life);

        server.rearm_persisted_doppelganger_holds(vec![(first, 30), (second, 60)]);

        assert!(life.current_cancel_token(&first).is_some(), "the first hold is armed");
        assert!(life.current_cancel_token(&second).is_some(), "the second hold is armed");
        assert_eq!(
            *recorder.started.lock().expect("started"),
            [first, second],
            "each hold is monitored once"
        );
        // Each enable task holds the lifecycle until it runs, and none has run
        // yet. A second arming cancels the first token, but not its task.
        assert_eq!(Arc::strong_count(&life), unarmed + 2, "each hold spawns one enable task");

        let done = |pk: Pubkey| life.current_cancel_token(&pk).is_none();
        let just_before = Duration::from_secs(30) - Duration::from_millis(1);
        tokio::time::advance(just_before).await;
        assert!(!settles(|| done(first)).await, "the first hold's task waits its whole 30 s");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(settles(|| done(first)).await, "the first hold's task finishes at 30 s");
        assert!(!done(second), "the second hold's task waits for its own 60 s residual");
        tokio::time::advance(just_before).await;
        assert!(!settles(|| done(second)).await, "the second hold's task waits its whole 60 s");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(settles(|| done(second)).await, "the second hold's task finishes at 60 s");
    }
}

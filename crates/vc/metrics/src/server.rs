//! HTTP server for exposing OpenMetrics metrics and health checks.
//!
//! Provides:
//! - `/metrics` endpoint that returns metrics in OpenMetrics 1.0.0 text format
//! - `/health` and `/readyz` endpoints that ask a [`HealthSource`] on each request
//! - `/livez` endpoint that always returns 200

use std::future::Future;
use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::{Registry, OPENMETRICS_CONTENT_TYPE};

/// Health status of the validator client.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HealthStatus {
    pub healthy: bool,
    pub beacon_connected: bool,
    pub validators_loaded: usize,
    pub slashing_db_initialized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_slot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl HealthStatus {
    pub fn update_healthy(&mut self) {
        self.healthy =
            self.beacon_connected && self.validators_loaded > 0 && self.slashing_db_initialized;
    }
}

/// Gives the live health to the `/health` and `/readyz` endpoints.
///
/// # Examples
///
/// ```
/// use rvc_metrics::{HealthSource, HealthStatus};
///
/// struct AlwaysReady;
///
/// impl HealthSource for AlwaysReady {
///     async fn health(&self) -> HealthStatus {
///         HealthStatus { healthy: true, ..Default::default() }
///     }
/// }
/// ```
pub trait HealthSource: Send + Sync + 'static {
    /// Returns the health at the time of the call. Each request calls this one time.
    fn health(&self) -> impl Future<Output = HealthStatus> + Send;
}

/// Creates an axum Router with the `/metrics`, `/health`, `/livez` and `/readyz` endpoints.
///
/// `/metrics` encodes `registry`, and no other registry.
fn create_metrics_router_with_health<H: HealthSource>(registry: Registry, source: H) -> Router {
    Router::new()
        .route("/metrics", get(move || metrics_handler(registry.clone())))
        .route("/health", get(health_handler::<H>))
        .route("/livez", get(livez_handler))
        .route("/readyz", get(readyz_handler::<H>))
        .with_state(Arc::new(source))
}

/// Serves the families of `registry` and the health of `source` on a
/// caller-supplied listener. A clone of a [`Registry`] is the same registry.
///
/// Does not bind. A serve failure is returned as [`std::io::Error`].
///
/// # Errors
/// Returns an error if the server stops serving.
pub async fn serve_metrics_on(
    listener: TcpListener,
    registry: Registry,
    source: impl HealthSource,
) -> Result<(), std::io::Error> {
    let router = create_metrics_router_with_health(registry, source);
    let bound = listener.local_addr()?;
    tracing::info!("Metrics server with health endpoint listening on {}", bound);
    axum::serve(listener, router)
        .await
        .inspect_err(|e| tracing::error!(error = %e, "metrics server stopped serving"))
}

async fn metrics_handler(registry: Registry) -> impl IntoResponse {
    match registry.encode() {
        Ok(body) => {
            (StatusCode::OK, [(header::CONTENT_TYPE, OPENMETRICS_CONTENT_TYPE)], body.into_bytes())
        }
        Err(e) => {
            tracing::error!("Failed to encode metrics: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!("Failed to encode metrics: {}", e).into_bytes(),
            )
        }
    }
}

async fn health_handler<H: HealthSource>(State(source): State<Arc<H>>) -> impl IntoResponse {
    let status = source.health().await;
    let http_status = if status.healthy { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };

    (http_status, Json(status))
}

async fn livez_handler() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn readyz_handler<H: HealthSource>(State(source): State<Arc<H>>) -> impl IntoResponse {
    if source.health().await.healthy {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::Mutex;
    use tower::util::ServiceExt;

    /// A source whose status a test can change between two requests.
    #[derive(Clone, Default)]
    struct StubHealth(Arc<Mutex<HealthStatus>>);

    impl HealthSource for StubHealth {
        async fn health(&self) -> HealthStatus {
            self.0.lock().unwrap().clone()
        }
    }

    /// A status that is ready when `validators_loaded` is more than zero.
    fn status(validators_loaded: usize) -> HealthStatus {
        let mut status = HealthStatus {
            beacon_connected: true,
            validators_loaded,
            slashing_db_initialized: true,
            current_slot: Some(42),
            ..Default::default()
        };
        status.update_healthy();
        status
    }

    /// Sends one `GET` to `router`, and returns the status and the body.
    async fn get_text(router: &Router, uri: &str) -> (StatusCode, String) {
        let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// Registers a counter on `registry` and increments it once.
    fn add_counter(registry: &Registry, name: &str) {
        let counter = crate::IntCounter::new(name, "A test counter.").expect("counter");
        registry.register(counter.clone()).expect("new family");
        counter.inc();
    }

    #[tokio::test]
    async fn test_metrics_endpoint_returns_openmetrics_format() {
        let router = create_metrics_router_with_health(Registry::new(), StubHealth::default());

        let request = Request::builder().uri("/metrics").body(Body::empty()).unwrap();

        let response = router.oneshot(request).await.unwrap();

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("Content-Type header should be present");

        assert_eq!(
            content_type.to_str().unwrap(),
            OPENMETRICS_CONTENT_TYPE,
            "Content-Type should be OpenMetrics 1.0.0"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body_str = String::from_utf8(body.to_vec()).unwrap();
        assert!(body_str.ends_with("# EOF\n"), "OpenMetrics body must end with # EOF: {body_str}");
    }

    #[tokio::test]
    async fn test_registered_metrics_appear_in_output() {
        let registry = Registry::new();
        let router = create_metrics_router_with_health(registry.clone(), StubHealth::default());
        // The scrape reads the registry on each request, not at router build.
        add_counter(&registry, "test_server_counter_total");
        let (_, body_str) = get_text(&router, "/metrics").await;

        assert!(
            body_str.contains("# TYPE test_server_counter counter\n"),
            "OpenMetrics # TYPE must use base name without _total. Body: {body_str}"
        );
        assert!(
            body_str.contains("test_server_counter_total 1\n"),
            "Response should contain registered counter sample with _total. Body: {body_str}"
        );
        assert!(body_str.ends_with("# EOF\n"), "Response must end with # EOF. Body: {body_str}");
    }

    #[test]
    fn test_health_status_default() {
        let status = HealthStatus::default();
        assert!(!status.healthy);
        assert!(!status.beacon_connected);
        assert_eq!(status.validators_loaded, 0);
        assert!(!status.slashing_db_initialized);
        assert!(status.current_slot.is_none());
        assert!(status.error.is_none());
    }

    #[test]
    fn test_health_status_update_healthy() {
        let mut status = HealthStatus {
            beacon_connected: true,
            validators_loaded: 5,
            slashing_db_initialized: true,
            ..Default::default()
        };
        status.update_healthy();

        assert!(status.healthy);
    }

    #[test]
    fn test_health_status_update_unhealthy_no_beacon() {
        let mut status = HealthStatus {
            beacon_connected: false,
            validators_loaded: 5,
            slashing_db_initialized: true,
            ..Default::default()
        };
        status.update_healthy();

        assert!(!status.healthy);
    }

    #[test]
    fn test_health_status_update_unhealthy_no_validators() {
        let mut status = HealthStatus {
            beacon_connected: true,
            validators_loaded: 0,
            slashing_db_initialized: true,
            ..Default::default()
        };
        status.update_healthy();

        assert!(!status.healthy);
    }

    #[tokio::test]
    async fn readyz_asks_the_source_on_each_request() {
        let source = StubHealth(Arc::new(Mutex::new(status(0))));
        let router = create_metrics_router_with_health(Registry::new(), source.clone());
        assert_eq!(
            get_text(&router, "/readyz").await,
            (StatusCode::SERVICE_UNAVAILABLE, "not ready".to_string())
        );

        *source.0.lock().unwrap() = status(5);
        assert_eq!(get_text(&router, "/readyz").await, (StatusCode::OK, "ready".to_string()));
    }

    #[tokio::test]
    async fn health_gives_the_json_fields_of_the_source_on_each_request() {
        let source = StubHealth(Arc::new(Mutex::new(status(0))));
        let router = create_metrics_router_with_health(Registry::new(), source.clone());
        let not_ready = r#"{"healthy":false,"beacon_connected":true,"validators_loaded":0,"slashing_db_initialized":true,"current_slot":42}"#;
        assert_eq!(
            get_text(&router, "/health").await,
            (StatusCode::SERVICE_UNAVAILABLE, not_ready.to_string())
        );

        *source.0.lock().unwrap() = status(5);
        let ready = r#"{"healthy":true,"beacon_connected":true,"validators_loaded":5,"slashing_db_initialized":true,"current_slot":42}"#;
        assert_eq!(get_text(&router, "/health").await, (StatusCode::OK, ready.to_string()));
    }

    #[tokio::test]
    async fn livez_is_ok_when_the_source_is_not_ready() {
        let router = create_metrics_router_with_health(Registry::new(), StubHealth::default());
        assert_eq!(get_text(&router, "/livez").await, (StatusCode::OK, "ok".to_string()));
    }

    #[tokio::test]
    async fn test_metrics_with_health_router_has_metrics() {
        let router = create_metrics_router_with_health(Registry::new(), StubHealth::default());
        assert_eq!(get_text(&router, "/metrics").await.0, StatusCode::OK);
    }

    /// Caller binds port 0 and hands the listener to `serve_metrics_on`.
    /// The scrape must hit that listener's address, not a port the server binds itself.
    #[tokio::test]
    async fn serve_metrics_on_accepts_a_prebound_listener() {
        use std::net::Ipv4Addr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(serve_metrics_on(listener, Registry::new(), StubHealth::default()));

        let mut stream = None;
        for _ in 0..50 {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
        let mut stream =
            stream.unwrap_or_else(|| panic!("metrics server did not accept at {addr}"));
        let req = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let body = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            String::from_utf8(buf).unwrap()
        })
        .await
        .expect("scrape /metrics on the pre-bound listener");

        let status = body
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("HTTP status line missing: {body}"));
        assert_eq!(status, 200, "GET /metrics on {addr} must succeed; body: {body}");
        assert!(
            body.to_ascii_lowercase().contains(OPENMETRICS_CONTENT_TYPE),
            "scrape must be OpenMetrics 1.0.0; body: {body}"
        );
        assert!(body.ends_with("# EOF\n"), "scrape must end with # EOF; body: {body}");

        server.abort();
        let _ = server.await;
    }
}

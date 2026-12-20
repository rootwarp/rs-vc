//! The check of the started node: `GetHealth` of cl-api, the only service call that cl-node may make.

use std::error::Error;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use ethswarm_proto::api::api_service_client::ApiServiceClient;
use ethswarm_proto::api::{GetHealthRequest, GetHealthResponse};
use ipc::uds::{is_not_ready, peer_refusal, PeerCheckedConnector};
use tokio::time::{sleep, timeout};
use tonic::transport::Endpoint;
use tonic::{Code, Request, Status};

use crate::log::say;

/// The limit of one call, after which it is tried again. cl-api gives cl-store 2 s of it.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// The wait between two calls.
const CALL_INTERVAL: Duration = Duration::from_millis(250);

/// Why a call failed.
#[derive(Debug)]
struct Failed {
    why: String,
    /// No later call can pass.
    permanent: bool,
}

impl From<Status> for Failed {
    fn from(status: Status) -> Self {
        // cl-api refuses the call or does not have it, its socket is gone or has no listener (it sent
        // READY=1, so it had both), or the server is not cl-api's user.
        let permanent = matches!(
            status.code(),
            Code::PermissionDenied | Code::Unauthenticated | Code::Unimplemented
        ) || is_not_ready(&status)
            || peer_refusal(&status).is_some();
        let mut why = format!("{:?}: {}", status.code(), status.message());
        // The transport error of tonic does not give its sources.
        let mut source = status.source();
        while let Some(err) = source {
            why = format!("{why}: {err}");
            source = err.source();
        }
        Self { why, permanent }
    }
}

/// Makes `call` until it reports cl-chain and its events as connected. Logs each new failure.
async fn poll<F>(call: impl Fn() -> F) -> Result<GetHealthResponse, String>
where
    F: Future<Output = Result<GetHealthResponse, Failed>>,
{
    let mut logged = String::new();
    loop {
        let failed = match timeout(CALL_TIMEOUT, call()).await {
            Ok(Ok(health)) if health.chain_connected && health.events_connected => {
                return Ok(health)
            }
            Ok(Ok(_)) => None,
            Ok(Err(failed)) if failed.permanent => {
                return Err(format!("GetHealth of cl-api failed: {}", failed.why))
            }
            Ok(Err(failed)) => Some(failed.why),
            Err(_) => Some(format!("no answer within {CALL_TIMEOUT:?}")),
        };
        if let Some(why) = failed.filter(|why| *why != logged) {
            say(format_args!("GetHealth of cl-api: {why}; trying again"));
            logged = why;
        }
        sleep(CALL_INTERVAL).await;
    }
}

/// Returns once cl-chain answers the cl-api on `socket`, whose server must run as `uid`, and cl-api has
/// the stream of its events. A cl-chain without an anchor does both. `db_readable` is no condition: such
/// a node has no head to read. All calls use one channel. The caller bounds the wait.
///
/// # Errors
///
/// The first error that no later call can get past.
pub async fn connected(socket: &Path, uid: u32) -> Result<GetHealthResponse, String> {
    let channel = Endpoint::from_static("http://localhost")
        .connect_timeout(CALL_TIMEOUT)
        .connect_with_connector_lazy(PeerCheckedConnector::new(socket, uid));
    let client = ApiServiceClient::new(channel);
    poll(|| {
        let mut client = client.clone();
        async move {
            let mut request = Request::new(GetHealthRequest {});
            request.set_timeout(CALL_TIMEOUT);
            let answer = client.get_health(request).await;
            answer
                .map(tonic::Response::into_inner)
                .map_err(Failed::from)
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethswarm_proto::api::api_service_server::{ApiService, ApiServiceServer};
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::Instant;
    use tonic::Response;

    fn health(connected: bool) -> GetHealthResponse {
        GetHealthResponse {
            chain_connected: true,
            events_connected: connected,
            ..Default::default()
        }
    }

    /// A call without an answer, an error that can pass, and a cl-api that is not connected yet: each is
    /// tried again.
    #[tokio::test(start_paused = true)]
    async fn the_call_is_tried_again_until_it_is_connected() {
        let calls = Cell::new(0);
        let start = Instant::now();
        let answer = poll(|| {
            let call = calls.replace(calls.get() + 1);
            async move {
                match call {
                    0 => std::future::pending().await,
                    1 => Err(Failed::from(Status::unavailable("a broken connection"))),
                    2 => Ok(health(false)),
                    _ => Ok(health(true)),
                }
            }
        })
        .await;
        assert_eq!(answer, Ok(health(true)));
        assert_eq!(calls.get(), 4);
        assert_eq!(start.elapsed(), CALL_TIMEOUT + 3 * CALL_INTERVAL);
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_error_that_cannot_pass_ends_the_wait() {
        for (code, permanent) in [
            (Code::PermissionDenied, true),
            (Code::Unauthenticated, true),
            (Code::Unimplemented, true),
            (Code::Unavailable, false),
            (Code::DeadlineExceeded, false),
            (Code::Cancelled, false),
            (Code::ResourceExhausted, false),
            (Code::Internal, false),
            (Code::Unknown, false),
        ] {
            let calls = Cell::new(0);
            let answer = poll(|| {
                let first = calls.replace(calls.get() + 1) == 0;
                async move {
                    if first {
                        Err(Failed::from(Status::new(code, "no")))
                    } else {
                        Ok(health(true))
                    }
                }
            })
            .await;
            assert_eq!(answer.is_err(), permanent, "{code:?}: {answer:?}");
            assert_eq!(calls.get(), if permanent { 1 } else { 2 }, "{code:?}");
        }
    }

    /// Takes its socket away at the first call, so that no second connection is possible, and is
    /// connected from the second call on.
    struct Once {
        socket: PathBuf,
        called: AtomicBool,
    }

    #[tonic::async_trait]
    impl ApiService for Once {
        async fn get_health(
            &self,
            request: Request<GetHealthRequest>,
        ) -> Result<Response<GetHealthResponse>, Status> {
            if !request.metadata().contains_key("grpc-timeout") {
                return Err(Status::unimplemented("a call without a limit"));
            }
            let again = self.called.swap(true, Ordering::SeqCst);
            if !again {
                std::fs::remove_file(&self.socket).unwrap();
            }
            Ok(Response::new(health(again)))
        }
    }

    /// cl-api listens, but accepts nothing until the first call is over.
    #[tokio::test(start_paused = true)]
    async fn a_cl_api_that_stalls_at_first_is_called_again() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cl-api.sock");
        let uid = rustix::process::geteuid().as_raw();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let api = Once {
            socket: socket.clone(),
            called: AtomicBool::new(false),
        };
        let routes = tonic::service::Routes::new(ApiServiceServer::new(api));
        let start = Instant::now();
        let server = tokio::spawn(async move {
            sleep(CALL_TIMEOUT + CALL_INTERVAL / 2).await;
            ipc::stub::serve_uds(listener, routes, std::future::pending()).await
        });
        assert_eq!(connected(&socket, uid).await, Ok(health(true)));
        assert!(start.elapsed() > CALL_TIMEOUT);
        server.abort();
    }

    #[tokio::test]
    async fn all_calls_use_one_connection_to_the_user_of_cl_api() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cl-api.sock");
        let uid = rustix::process::geteuid().as_raw();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let api = Once {
            socket: socket.clone(),
            called: AtomicBool::new(false),
        };
        let routes = tonic::service::Routes::new(ApiServiceServer::new(api));
        let server = tokio::spawn(ipc::stub::serve_uds(
            listener,
            routes,
            std::future::pending(),
        ));
        let limit = Duration::from_secs(30);

        let other = timeout(limit, connected(&socket, uid + 1)).await.unwrap();
        assert!(other.is_err(), "a server of another user: {other:?}");
        let answer = timeout(limit, connected(&socket, uid)).await.unwrap();
        assert_eq!(answer, Ok(health(true)));
        let gone = timeout(limit, connected(&socket, uid)).await.unwrap();
        assert!(gone.is_err(), "no socket: {gone:?}");
        server.abort();
    }
}

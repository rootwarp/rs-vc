//! What the log says of a method of cl-p2p that does not work: the node cannot get a missing object
//! then, and only the operator can change that.

use ethswarm_proto::common::ErrorCode;
use ipc::ContractError;
use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The least time between two warnings about one method \[est\].
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The calls of one method of `ethswarm.p2p.v1.NetworkService`.
#[derive(Debug)]
pub(crate) struct Calls {
    method: &'static str,
    /// The last warning. `None` while the calls work.
    warned: Mutex<Option<Instant>>,
}

impl Calls {
    pub(crate) fn new(method: &'static str) -> Self {
        Self {
            method,
            warned: Mutex::new(None),
        }
    }

    /// The output of `call`, or `None` if it has none within `limit`: cl-p2p ends each call itself, so it
    /// hangs. Logs how the call ended: a warning once in [`WARN_EVERY`] while the calls fail, and one line
    /// when they work again.
    pub(crate) async fn within<T>(
        &self,
        limit: Duration,
        call: impl Future<Output = Result<T, ContractError>>,
    ) -> Option<Result<T, ContractError>> {
        let ended = tokio::time::timeout(limit, call).await;
        let failure = match &ended {
            Ok(Ok(_)) => None,
            Ok(Err(error)) => Some(Failure::Error(error)),
            Err(_) => Some(Failure::Silent(limit)),
        };
        match (self.line(failure, Instant::now()), failure) {
            (Some(line), Some(_)) => tracing::warn!("{line}"),
            (Some(line), None) => tracing::info!("{line}"),
            (None, Some(failure)) => {
                tracing::debug!(?failure, method = self.method, "a call to cl-p2p failed");
            }
            (None, None) => {}
        }
        ended.ok()
    }

    fn line(&self, failure: Option<Failure<'_>>, now: Instant) -> Option<String> {
        let method = self.method;
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(failure) = failure else {
            return warned
                .take()
                .map(|_| format!("cl-p2p takes {method} again"));
        };
        if failure.is_of_one_call()
            || warned.is_some_and(|at| now.saturating_duration_since(at) < WARN_EVERY)
        {
            return None;
        }
        *warned = Some(now);
        let without = "so missing objects do not come";
        Some(match failure {
            Failure::Silent(limit) => {
                format!("cl-p2p takes {method} and does not answer within {limit:?}, {without}")
            }
            // The code of a call that the ACL of cl-p2p denies.
            Failure::Error(error) if error.code() == ErrorCode::ContractViolation => format!(
                "cl-p2p does not take {method}, {without}: {error}. If it is denied, give \
                 /ethswarm.p2p.v1.NetworkService/{method} to cl-chain in the [methods] of cl-p2p"
            ),
            Failure::Error(error) => {
                format!("cl-p2p does not take {method}, {without}: {error}")
            }
        })
    }
}

/// How a call failed.
#[derive(Debug, Clone, Copy)]
enum Failure<'a> {
    Error(&'a ContractError),
    /// No end within this time.
    Silent(Duration),
}

impl Failure<'_> {
    /// The method works: cl-p2p has too much to do, a slow peer, or an answer that ends with error code 0.
    fn is_of_one_call(self) -> bool {
        let Self::Error(error) = self else {
            return false;
        };
        matches!(
            error.code(),
            ErrorCode::Overloaded | ErrorCode::DeadlineExceeded
        ) || error.detail().contains("error code 0")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::{Code, Status};

    /// The warning has the code and the detail, and the config that a denied call needs. It comes once
    /// in a minute, and the end of the failure is told once.
    #[test]
    fn a_method_that_does_not_work_is_a_warning() {
        let calls = Calls::new("RequestBlocksByRoot");
        let start = Instant::now();
        let error = |code, why: &str| ContractError::from_status(&Status::new(code, why));
        let busy = error(Code::ResourceExhausted, "busy");
        assert_eq!(calls.line(None, start), None);
        assert_eq!(calls.line(Some(Failure::Error(&busy)), start), None);
        let broken = ContractError::new(ErrorCode::ContractViolation, "error code 0");
        assert_eq!(calls.line(Some(Failure::Error(&broken)), start), None);

        let away = error(Code::Unavailable, "no socket");
        let line = calls.line(Some(Failure::Error(&away)), start).unwrap();
        assert!(line.contains("ERROR_CODE_RESOURCE_UNAVAILABLE: no socket"));
        assert!(!line.contains("[methods]"), "{line}");
        let denied = error(Code::PermissionDenied, "uid 7");
        let soon = start + WARN_EVERY - Duration::from_millis(1);
        assert_eq!(calls.line(Some(Failure::Error(&denied)), soon), None);
        let line = calls
            .line(Some(Failure::Error(&denied)), start + WARN_EVERY)
            .unwrap();
        assert!(line.contains("uid 7"), "{line}");
        let method = "/ethswarm.p2p.v1.NetworkService/RequestBlocksByRoot to cl-chain";
        assert!(line.contains(method), "{line}");

        let again = calls.line(None, start + WARN_EVERY).unwrap();
        assert!(again.contains("RequestBlocksByRoot again"), "{again}");
        assert_eq!(calls.line(None, start + WARN_EVERY), None);
        assert!(calls
            .line(Some(Failure::Error(&away)), start + WARN_EVERY)
            .is_some());
    }

    /// A call without an end is a failure too, with its own text.
    #[tokio::test(start_paused = true)]
    async fn a_call_without_an_answer_is_a_warning() {
        let calls = Calls::new("RequestBlocksByRoot");
        let limit = Duration::from_secs(11);
        let hung = std::future::pending::<Result<(), ContractError>>();
        assert!(calls.within(limit, hung).await.is_none());
        let again = calls.line(None, Instant::now()).unwrap();
        assert!(again.contains("RequestBlocksByRoot again"), "{again}");
        let line = calls.line(Some(Failure::Silent(limit)), Instant::now());
        let line = line.unwrap();
        assert!(
            line.contains("RequestBlocksByRoot and does not answer within 11s"),
            "{line}"
        );
        let works = std::future::ready(Ok::<_, ContractError>(7));
        assert_eq!(calls.within(limit, works).await.unwrap().unwrap(), 7);
        assert_eq!(calls.line(None, Instant::now()), None);
    }
}

//! What the log says of a method of cl-p2p that does not work: the node cannot get a missing object
//! then, and only the operator can change that.

use ethswarm_proto::common::ErrorCode;
use ipc::ContractError;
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

    /// Logs how a call ended: a warning once in [`WARN_EVERY`] while it fails, and one line when the
    /// calls work again.
    pub(crate) fn note(&self, failure: Option<&ContractError>) {
        match (self.line(failure, Instant::now()), failure) {
            (Some(line), Some(_)) => tracing::warn!("{line}"),
            (Some(line), None) => tracing::info!("{line}"),
            (None, Some(error)) => {
                tracing::debug!(%error, method = self.method, "a call to cl-p2p failed");
            }
            (None, None) => {}
        }
    }

    fn line(&self, failure: Option<&ContractError>, now: Instant) -> Option<String> {
        let method = self.method;
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(error) = failure else {
            return warned
                .take()
                .map(|_| format!("cl-p2p takes {method} again"));
        };
        // It works, and it has too much to do or a slow peer.
        if matches!(
            error.code(),
            ErrorCode::Overloaded | ErrorCode::DeadlineExceeded
        ) || warned.is_some_and(|at| now.saturating_duration_since(at) < WARN_EVERY)
        {
            return None;
        }
        *warned = Some(now);
        // The code of a call that the ACL of cl-p2p denies.
        let help = if error.code() == ErrorCode::ContractViolation {
            format!(
                ". If it is denied, give /ethswarm.p2p.v1.NetworkService/{method} to cl-chain in the \
                 [methods] of cl-p2p"
            )
        } else {
            String::new()
        };
        Some(format!(
            "cl-p2p does not take {method}, so missing objects do not come: {error}{help}"
        ))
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
        assert_eq!(calls.line(Some(&busy), start), None);

        let away = error(Code::Unavailable, "no socket");
        let line = calls.line(Some(&away), start).unwrap();
        assert!(line.contains("ERROR_CODE_RESOURCE_UNAVAILABLE: no socket"));
        assert!(!line.contains("[methods]"), "{line}");
        let denied = error(Code::PermissionDenied, "uid 7");
        let soon = start + WARN_EVERY - Duration::from_millis(1);
        assert_eq!(calls.line(Some(&denied), soon), None);
        let line = calls.line(Some(&denied), start + WARN_EVERY).unwrap();
        assert!(line.contains("uid 7"), "{line}");
        let method = "/ethswarm.p2p.v1.NetworkService/RequestBlocksByRoot to cl-chain";
        assert!(line.contains(method), "{line}");

        let again = calls.line(None, start + WARN_EVERY).unwrap();
        assert!(again.contains("RequestBlocksByRoot again"), "{again}");
        assert_eq!(calls.line(None, start + WARN_EVERY), None);
        assert!(calls.line(Some(&away), start + WARN_EVERY).is_some());
    }
}

//! cl-chain's link to cl-verify: its socket, whose directory other users cannot change
//! ([`check_verify_socket_dir`]) and whose server must run as cl-verify's UID ([`connect_verify`]), and
//! the KZG client on it ([`verify_client`]).

use crate::network::ChainNetwork;
use crate::verify::client::KzgClient;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How long cl-verify may take for one column's cells \[est\].
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long cl-chain waits for cl-verify's socket to accept a connection \[est\]: a cl-verify
/// started a moment before loads its trusted setup before it binds.
pub const VERIFY_SOCKET_WAIT: Duration = Duration::from_secs(30);

/// cl-chain's side of the verify.v1 link on `channel`: a KZG client that opens each stream
/// with the network hello at the time of the stream open ([`KzgClient::network`]). That hello
/// equals the one that cl-verify sends for `--network-dir` of the same network, apart from
/// `build`, before and after each fork or BPO digest change.
#[must_use]
pub fn verify_client(net: &ChainNetwork, channel: tonic::transport::Channel) -> KzgClient {
    KzgClient::network(VerifyServiceClient::new(channel), Arc::clone(net.hello()))
}

/// Refuses a verify socket whose directory other users could change, or the way to it
/// ([`ipc::uds::open_closed_dir`], as for the socket root and the store's parent): walked from
/// `/` without following a symlink, it and every directory above it must be owned by `uid`
/// (cl-verify's user) or root, and not group or world writable unless sticky. The directory
/// itself must be writable only by its owner, also when it is sticky, as the socket root.
/// Otherwise another user could put a socket of their own in its place. The connector refuses a
/// server of another user anyway, so such a socket could only stop the run. A relative
/// `socket` is taken from the working directory.
///
/// # Errors
///
/// The directory is not closed, cannot be opened, or `socket` names no file in it.
pub fn check_verify_socket_dir(socket: &Path, uid: u32) -> Result<(), String> {
    verify_dir_state(socket, uid).map_err(|e| e.to_string())
}

/// What [`verify_dir_state`] found wrong with the directory of cl-verify's socket.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyDirError {
    /// The directory, or one above it, is not there (a typed `NotFound`): after a reboot, or
    /// after systemd removed cl-verify's runtime directory at its stop. A wait can fix it.
    #[error("{0}")]
    Missing(String),
    /// The directory is there and closed to others, but owned by neither cl-verify's user nor
    /// root: systemd makes it, then gives it to its user, so a wait can fix it.
    #[error("{0}")]
    Owner(String),
    /// The directory, or one above it, is open to other users, or cannot be read: no wait fixes
    /// it.
    #[error("{0}")]
    Refused(String),
}

/// [`check_verify_socket_dir`], with what it found wrong told apart ([`VerifyDirError`]).
///
/// # Errors
///
/// [`VerifyDirError`].
pub fn verify_dir_state(socket: &Path, uid: u32) -> Result<(), VerifyDirError> {
    use std::os::unix::fs::MetadataExt;
    let shown = socket.display();
    let path = std::env::current_dir()
        .map_err(|e| {
            VerifyDirError::Refused(format!("verify socket {shown}: the working directory: {e}"))
        })?
        .join(socket);
    let (Some(dir), Some(_)) = (path.parent(), path.file_name()) else {
        return Err(VerifyDirError::Refused(format!(
            "verify socket {shown} names no file"
        )));
    };
    let fd = match ipc::uds::open_closed_dir(dir, uid) {
        Ok(fd) => fd,
        Err(e) => {
            let shown = format!("verify socket directory {e}");
            return Err(match &e {
                ipc::uds::BindError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    VerifyDirError::Missing(shown)
                }
                // The directory itself, closed to others, of another user than cl-verify's.
                ipc::uds::BindError::Insecure { path, .. }
                    if path.as_path() == dir
                        && std::fs::symlink_metadata(dir).is_ok_and(|m| {
                            m.is_dir() && m.uid() != uid && m.uid() != 0 && m.mode() & 0o022 == 0
                        }) =>
                {
                    VerifyDirError::Owner(shown)
                }
                _ => VerifyDirError::Refused(shown),
            });
        }
    };
    // The directory itself, as the socket root ([`ipc::uds::bind`]): writable only by its
    // owner, sticky or not. In a sticky directory that others can write (`/tmp`), another
    // user could create the socket name first.
    let meta = std::fs::File::from(fd).metadata().map_err(|e| {
        VerifyDirError::Refused(format!("verify socket directory {}: {e}", dir.display()))
    })?;
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(VerifyDirError::Refused(format!(
            "verify socket directory {} must be writable only by its owner (mode {mode:o})",
            dir.display()
        )));
    }
    Ok(())
}

/// A channel to cl-verify at `path`, which must run as `uid` ([`ipc::uds::connect_path`]). While
/// the socket is not there yet or refuses connections ([`is_not_ready`]), the connection is
/// tried again every 200 ms until `wait` is over, and the wait is logged once. Any other error
/// (a server of another user included) is returned at once.
///
/// # Errors
///
/// The last connection error. [`error_chain`] shows it with its causes.
pub async fn connect_verify(
    path: &Path,
    uid: u32,
    wait: Duration,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    ipc::uds::connect_path_waiting(path, uid, wait, || {
        tracing::info!(
            socket = %path.display(),
            wait_ms = wait.as_millis() as u64,
            retry_ms = ipc::uds::CONNECT_RETRY.as_millis() as u64,
            "cl-verify is not accepting yet; trying again until the wait is over"
        );
    })
    .await
}

pub use ipc::uds::is_not_ready;

/// `err` and each error in its source chain, joined by `": "`. A tonic transport error alone
/// shows only "transport error".
#[must_use]
pub fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut shown = err.to_string();
    let mut next = err.source();
    while let Some(e) = next {
        shown.push_str(": ");
        shown.push_str(&e.to_string());
        next = e.source();
    }
    shown
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::store_dir::testkit::closed_tempdir;

    /// The cl-verify directory's check tells apart what a wait can fix from what it cannot: a
    /// directory not there yet under closed directories, or one that another user still owns
    /// (systemd makes it, then gives it to its user), is retried; an ancestor that others can
    /// write is refused at once, whether or not the directory under it is there.
    #[test]
    fn the_verify_dir_check_tells_apart_what_a_wait_can_fix() {
        use std::os::unix::fs::PermissionsExt;
        let uid = ipc::uds::Ownership::current().uid;
        let root = closed_tempdir();
        let sock = |dir: &str| root.path().join(dir).join("cl-verify.sock");
        // Not there yet, under closed directories.
        assert!(matches!(
            verify_dir_state(&sock("absent"), uid),
            Err(VerifyDirError::Missing(_))
        ));
        // Not there, under a directory that others can write: refused.
        let open = root.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            verify_dir_state(&sock("open/absent"), uid),
            Err(VerifyDirError::Refused(_))
        ));
        // There, closed, and ours.
        let ours = root.path().join("verify");
        std::fs::create_dir(&ours).unwrap();
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(verify_dir_state(&sock("verify"), uid).is_ok());
        // There and closed, but of another user than cl-verify's: retried.
        assert!(matches!(
            verify_dir_state(&sock("verify"), uid + 1),
            Err(VerifyDirError::Owner(_))
        ));
        // There, but writable by the group: refused.
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            verify_dir_state(&sock("verify"), uid),
            Err(VerifyDirError::Refused(_))
        ));
    }
}

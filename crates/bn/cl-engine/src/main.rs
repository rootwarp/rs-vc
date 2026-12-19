//! `cl-engine` binary: the Engine API adapter as `ethswarm-engine.service` runs it (`cl-node
//! units`). It takes no argument, reads `/etc/ethswarm/cl-engine.toml` and loads the JWT secret
//! only from the systemd credential `$CREDENTIALS_DIRECTORY/jwt`, never as root. See
//! [`cl_engine::service`] for the config and the exit codes.
//!
//! Logs are svc-runtime's JSON lines on stderr through its bounded writer. If that writer cannot
//! start, the binary exits at once with `EXIT_NO_LOG_WRITER` (71) and writes nothing.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_engine::service::main(
        cl_engine::service::Build::Deployed,
    ))
}

//! `cl-store` binary: the read side of the store env as its unit runs it. It takes no argument
//! and reads `/etc/ethswarm/cl-store.toml`. See [`cl_store::service`] for the config and the
//! exit codes.
//!
//! Logs are svc-runtime's JSON lines on stderr through its bounded writer. If that writer cannot
//! start, the binary exits at once with `EXIT_NO_LOG_WRITER` (71) and writes nothing.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_store::service::main(cl_store::service::Build::Deployed))
}

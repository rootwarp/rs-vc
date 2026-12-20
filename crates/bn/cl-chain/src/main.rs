//! `cl-chain` binary: node mode, or probe mode as `ops/probe/ethswarm-chain.service` runs it if
//! the config names it. The binary takes no argument and reads
//! `/etc/ethswarm/cl-chain.toml`; see [`cl_chain::service`] for the config and the exit codes.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_chain::service::main(cl_chain::service::Build::Deployed))
}

//! `cl-sync-test`: the `cl-sync` binary built for the integration tests only (cargo feature
//! `test-config`, which only cl-sync's own dev-dependency turns on). It runs the same code
//! ([`cl_sync::service::main`]) with [`cl_sync::service::Build::Test`]: it reads its config
//! from `$CL_SYNC_TEST_CONFIG`, accepts a config that the test user owns, and lets the OS pick
//! the `/metrics` port. Never deploy it: the deployed binary is `cl-sync`.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_sync::service::main(cl_sync::service::Build::Test))
}

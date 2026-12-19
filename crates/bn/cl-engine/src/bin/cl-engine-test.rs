//! `cl-engine-test`: the `cl-engine` binary built for the integration tests only (cargo feature
//! `test-config`, which only cl-engine's own dev-dependency turns on). It runs the same code
//! ([`cl_engine::service::main`]) with [`cl_engine::service::Build::Test`]: it reads its config
//! from `$CL_ENGINE_TEST_CONFIG`, accepts a config that the test user owns, and lets the OS pick
//! the `/metrics` port. Never deploy it: the deployed binary is `cl-engine`.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_engine::service::main(cl_engine::service::Build::Test))
}

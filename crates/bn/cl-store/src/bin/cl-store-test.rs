//! `cl-store-test`: the `cl-store` binary built for the integration tests only (cargo feature
//! `test-config`, which only cl-store's own dev-dependency turns on). It runs the same code
//! ([`cl_store::service::main`]) with [`cl_store::service::Build::Test`]: it reads its config
//! from `$CL_STORE_TEST_CONFIG`, accepts a config that the test user owns, and lets the OS pick
//! the `/metrics` port. Never deploy it: the deployed binary is `cl-store`.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_store::service::main(cl_store::service::Build::Test))
}

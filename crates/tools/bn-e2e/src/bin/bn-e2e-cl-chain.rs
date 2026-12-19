//! `cl-chain-test` for the tests of this crate (feature `test-config`): cargo builds the programs of a
//! crate only for its own tests. It reads its config from `$CL_CHAIN_TEST_CONFIG`. Never deploy it.

use cl_chain::service::{main as cl_chain, Build};
use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_chain(Build::Test))
}

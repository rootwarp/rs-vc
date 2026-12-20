//! `cl-node`: see [`cl_node::cli::USAGE`].

use std::path::Path;
use std::process::ExitCode;

use cl_node::cli::{parse, write_units, Command, USAGE};
use cl_node::log::say;
use cl_node::units::{generate, Config};

/// The UID of cl-chain's user on this host, if it has one.
#[cfg(target_os = "linux")]
fn chain_uid() -> Option<u32> {
    cl_node::launch::user_id(&cl_node::units::Service::Chain.user())
}

/// Only Linux has the units: elsewhere `--chain-uid` gives it.
#[cfg(not(target_os = "linux"))]
fn chain_uid() -> Option<u32> {
    None
}

/// `units`: with the UID of `--chain-uid`, or else of this host.
fn units(out: &Path, mut config: Config) -> Result<(), String> {
    if config.chain_uid().is_none() {
        if let Some(uid) = chain_uid() {
            config = config.with_chain_uid(uid).map_err(|e| e.to_string())?;
        }
    }
    let units = generate(&config).map_err(|e| e.to_string())?;
    write_units(out, &units).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    // The message, and the exit status for it.
    let result: Result<(), (String, u8)> = match parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            Ok(())
        }
        Ok(Command::Units { out, config }) => units(&out, config).map_err(|e| (e, 1)),
        #[cfg(target_os = "linux")]
        Ok(Command::Launch(launch)) => {
            cl_node::launch::run(&launch).map_err(|e| (e.message, e.code))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Command::Launch(_)) => Err(("launch runs on Linux only".into(), 1)),
        Ok(Command::WaitReady { pid, health }) => {
            cl_node::ready::wait_ready(pid, &health).map_err(|e| (e, 1))
        }
        Err(e) => {
            say(format_args!("{e}\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((e, status)) => {
            say(format_args!("{e}"));
            ExitCode::from(status)
        }
    }
}

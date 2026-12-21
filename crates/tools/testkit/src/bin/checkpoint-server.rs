//! `checkpoint-server`: one loopback fixture provider for the exit-8 run.
//!
//! ```text
//! checkpoint-server --mode match|mismatch-state-root [--ip ADDR]
//! checkpoint-server --help
//! ```
//!
//! The process prints `url=` and `ws_checkpoint=`, then serves until SIGTERM.
//! Exit 64 is a usage error.

use std::env;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::process::ExitCode;

use testkit::checkpoint_server::{CheckpointServer, Mode};

const HELP: &str = "\
usage: checkpoint-server --mode match|mismatch-state-root [--ip ADDR]
       checkpoint-server --help

Serves one fixture checkpoint provider on a loopback address.
The first stdout line is url=http://ADDR:PORT.
The second stdout line is ws_checkpoint=ROOT:EPOCH of the Match anchor.
";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

async fn run() -> Result<(), ExitCode> {
    let mut mode = None;
    let mut ip: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(());
            }
            "--mode" => {
                let value = args.next().ok_or(ExitCode::from(64))?;
                mode = Some(parse_mode(&value)?);
            }
            "--ip" => {
                let value = args.next().ok_or(ExitCode::from(64))?;
                ip = value.parse().map_err(|_| ExitCode::from(64))?;
            }
            _ => return Err(ExitCode::from(64)),
        }
    }
    let mode = mode.ok_or(ExitCode::from(64))?;
    let server = CheckpointServer::start_on(ip, mode).await.map_err(|e| {
        eprintln!("checkpoint-server: {e}");
        ExitCode::from(1)
    })?;
    println!("url={}", server.url());
    println!("ws_checkpoint={}", server.anchor().ws_checkpoint());
    io::stdout().flush().map_err(|e| {
        eprintln!("checkpoint-server: {e}");
        ExitCode::from(1)
    })?;
    tokio::signal::ctrl_c().await.ok();
    server.stop().await;
    Ok(())
}

fn parse_mode(value: &str) -> Result<Mode, ExitCode> {
    match value {
        "match" => Ok(Mode::Match),
        "mismatch-state-root" => Ok(Mode::MismatchStateRoot),
        _ => Err(ExitCode::from(64)),
    }
}

//! `check-release-inputs [--repo DIR] [--rustc-version TEXT | --installed-rustc]`
//!
//! With no version flag, exits 1 when a release input is unpinned. With
//! `--rustc-version` or `--installed-rustc`, exits 1 when that compiler is not
//! the channel of `rust-toolchain.toml`. `--installed-rustc` reads
//! `rustup run <channel>`, which ignores a `rust-toolchain.toml` in the working
//! directory, and requires rustfmt and clippy on that pinned toolchain.
//!
//! Exit: 0 clean, 1 a finding, 2 usage, 3 the scan or the compiler command failed.

use ci_checks::release_inputs::{self, components_cover};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: check-release-inputs [--repo DIR] [--rustc-version TEXT | --installed-rustc]";

fn main() -> ExitCode {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    if args.iter().any(|arg| arg.as_os_str() == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let repo = match release_inputs::repo_arg(&args) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let version_flag = args.windows(2).find_map(|pair| {
        (pair[0].as_os_str() == "--rustc-version").then(|| pair[1].to_string_lossy().into_owned())
    });
    let installed = args
        .iter()
        .any(|arg| arg.as_os_str() == "--installed-rustc");
    if version_flag.is_some() && installed {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    if let Some(version) = version_flag {
        return version_exit(&repo, &version, None);
    }
    if installed {
        let (version, components) = match release_inputs::installed_toolchain(&repo) {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::from(3);
            }
        };
        return version_exit(&repo, &version, Some(components.as_str()));
    }
    if has_unknown_flag(&args) {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match release_inputs::check_repo(&repo) {
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(3)
        }
        Ok(findings) if findings.is_empty() => {
            println!("release inputs OK");
            ExitCode::SUCCESS
        }
        Ok(findings) => {
            for finding in &findings {
                eprintln!("{finding}");
            }
            ExitCode::FAILURE
        }
    }
}

fn has_unknown_flag(args: &[PathBuf]) -> bool {
    let mut index = 0;
    while index < args.len() {
        if args[index].as_os_str() == "--repo" {
            index += 2;
            continue;
        }
        if args[index].to_string_lossy().starts_with('-') {
            return true;
        }
        index += 1;
    }
    false
}

fn version_exit(repo: &std::path::Path, version: &str, components: Option<&str>) -> ExitCode {
    if let Err(err) = release_inputs::check_rustc_version(repo, version) {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    if let Some(installed) = components {
        let missing = components_cover(installed, &["rustfmt", "clippy"]);
        if !missing.is_empty() {
            eprintln!("ERROR: rustup is missing {}", missing.join(", "));
            return ExitCode::FAILURE;
        }
    }
    println!("toolchain pin OK");
    ExitCode::SUCCESS
}

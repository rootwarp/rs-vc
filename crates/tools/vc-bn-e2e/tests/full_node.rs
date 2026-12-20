//! The command lines, ports and exit status that `cl-node` gives rvc and rvc-signer, against the
//! real programs (cl-node links neither), and docs/single-host-full-node.md against both.

use std::path::{Path, PathBuf};

use cl_node::units::{
    Config, Dirs, Service, BN_METRICS_PORTS, DEFAULT_RVC_CONFIG, DEFAULT_RVC_METRICS_PORT,
    DEFAULT_SIGNER_CONFIG, DEFAULT_SIGNER_METRICS_PORT, DEFAULT_SIGNER_PORT, DOPPELGANGER_EXIT,
};
use clap::Parser;
use rvc::config::StartArgs;
use signer_server::config::{resolve_config, ServeArgs};

/// The directories of the command lines here.
const DIRS: Dirs<'static> = Dirs { credentials: "/creds", ..Dirs::UNIT };

const GUIDE: &str = include_str!("../../../../docs/single-host-full-node.md");

#[derive(Parser)]
struct Rvc {
    #[command(flatten)]
    start: StartArgs,
}

/// `dir/<n>.toml` with the guide's `n`th TOML sample.
fn sample(dir: &tempfile::TempDir, n: usize) -> PathBuf {
    let block = GUIDE.split("```toml\n").nth(n + 1).expect("a TOML sample");
    let path = dir.path().join(format!("{n}.toml"));
    std::fs::write(&path, block.split("```").next().unwrap()).unwrap();
    path
}

fn full_node() -> Config {
    let (grpc, metrics) = (DEFAULT_SIGNER_PORT, DEFAULT_SIGNER_METRICS_PORT);
    Config::default()
        .with_rvc_signer(Path::new(DEFAULT_SIGNER_CONFIG), grpc, metrics)
        .and_then(|c| c.with_rvc(Path::new(DEFAULT_RVC_CONFIG), DEFAULT_RVC_METRICS_PORT))
        .unwrap()
}

/// What rvc makes of its command line and of the guide's config file.
fn rvc(config: &Config) -> rvc::config::Config {
    let args = config.args(Service::Rvc, &DIRS);
    assert_eq!(args[..3], ["start", "--config", DEFAULT_RVC_CONFIG]);
    let dir = tempfile::tempdir().unwrap();
    rvc::config::Config::load(Some(&sample(&dir, 0)), Rvc::parse_from(args).start).unwrap()
}

#[test]
fn rvc_and_rvc_signer_accept_their_command_lines() {
    let file = |name: &str| Some(PathBuf::from(format!("/creds/{name}")));
    let vc = rvc(&full_node());
    assert_eq!(vc.metrics_port, 8080);
    assert_eq!(vc.grpc_signer.url.as_deref(), Some("https://localhost:50052"));
    assert_eq!(vc.grpc_signer.tls_key, file("rvc-signer-client-key.pem"));
    assert_eq!(vc.password_file, None);
    let alone = Config::default().with_rvc(Path::new(DEFAULT_RVC_CONFIG), 8080).unwrap();
    let vc = rvc(&alone);
    assert_eq!(vc.password_file, file("rvc-keystore-passwords"));
    assert_eq!(vc.grpc_signer.url, None);

    let args = full_node().args(Service::RvcSigner, &DIRS);
    assert_eq!(args[..3], ["serve", "--config", DEFAULT_SIGNER_CONFIG]);
    let dir = tempfile::tempdir().unwrap();
    let mut cli = ServeArgs::parse_from(args);
    cli.config = Some(sample(&dir, 1));
    let signer = resolve_config(&cli).unwrap();
    assert_eq!(signer.listen_address, "127.0.0.1:50052");
    assert_eq!(signer.metrics_address, "127.0.0.1:9201");
    assert_eq!(signer.http_listen_address, "127.0.0.1:9202");
    assert_eq!(signer.password_file, file("rvc-signer-password"));
    assert_eq!(signer.tls_ca_cert, file("rvc-signer-ca.pem"));
}

/// The guide's cl-engine config is one that cl-engine takes.
#[test]
fn cl_engine_accepts_the_config_of_the_guide() {
    let dir = tempfile::tempdir().unwrap();
    let service = cl_engine::service::SERVICE;
    let config = svc_runtime::Config::load(service, &sample(&dir, 2)).unwrap();
    assert_eq!(config.metrics_port, 9104);
    let settings = cl_engine::service::settings(&config).unwrap();
    assert_eq!(settings.endpoint.authority(), "127.0.0.1:8551");
}

#[test]
fn ports_and_exit_status_match_the_programs_and_the_guide() {
    assert_eq!(DOPPELGANGER_EXIT, rvc::startup::EXIT_DOPPELGANGER_DETECTED);
    assert_eq!(BN_METRICS_PORTS, svc_runtime::config::METRICS_PORTS);
    let ports = full_node().ports();
    let api = cl_api::server::DEFAULT_HTTP_ADDR.port();
    assert!(ports.contains(&(Service::Api, "tcp", api, "Beacon API")));
    for (i, (svc, protocol, port, purpose)) in ports.iter().enumerate() {
        let taken = ports[..i].iter().any(|p| (p.1, p.2) == (*protocol, *port));
        assert!(!taken, "{svc:?} {purpose}: {protocol} {port} is taken");
        let bn_metrics = *purpose == "metrics" && !svc.is_vc();
        assert_eq!(BN_METRICS_PORTS.contains(port), bn_metrics, "{svc:?} {purpose}");
    }
    for svc in full_node().services() {
        let metrics = |p: &cl_node::units::Port| p.0 == svc && p.3.starts_with("metrics");
        assert!(ports.iter().any(metrics), "{svc:?} has no metrics port");
    }
    let table = GUIDE.lines().filter(|l| l.contains("| tcp |") || l.contains("| udp |"));
    let table: Vec<&str> = table.collect();
    assert_eq!(table.len(), ports.len());
    for (line, (svc, protocol, port, purpose)) in table.iter().zip(&ports) {
        let row = format!("| {} | {protocol} | {port} | {purpose} |", svc.binary());
        assert!(line.starts_with(&row), "{line} is not {row}");
    }
}

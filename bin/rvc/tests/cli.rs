//! Real CLI-level tests for the `rvc` binary (RF6-20 / H3 / F17).
//!
//! Every case spawns the Cargo-built binary via `env!("CARGO_BIN_EXE_rvc")` —
//! none shells out to `cargo build`. Assertions are on exit status plus a
//! stable substring (never full stderr dumps).
//!
//! ## Case inventory (vs Phase 5 F1 smoke in `integration_test.rs`)
//!
//! | Case | Source |
//! |------|--------|
//! | `--help` / `--version` / `start --help` exit 0 | Moved from `integration_test` (flag surface) |
//! | Unknown flag → non-zero + usage on stderr | **New** |
//! | Missing config path → non-zero | Moved from `integration_test` |
//! | Missing slashing DB refuses start (SEC-3) | **New** |
//! | `--tracing-sample-rate 0.01` survives `OTEL_TRACES_SAMPLER_ARG` | **New** (e2e of RF5-15 / F20) |
//!
//! Startup-ready + SIGTERM clean exit remain in `integration_test.rs` (F1 smoke);
//! this file deliberately does not re-run the full mock-BN ready path.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::{NamedTempFile, TempDir};

/// Absolute path to the `rvc` binary built as a test prerequisite.
fn rvc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rvc"))
}

/// Spawn with an explicit wall-clock timeout so a hung child cannot stall CI.
fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Output {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn rvc");
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                return child.wait_with_output().expect("collect output");
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("rvc did not exit within {timeout:?}");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("try_wait failed: {e}"),
        }
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------
// Flag parsing + exit codes (fast)
// ---------------------------------------------------------------------------

#[test]
fn help_exits_zero() {
    let output = run_with_timeout(Command::new(rvc_bin()).arg("--help"), Duration::from_secs(10));
    assert!(output.status.success(), "stderr={}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Rust Validator Client"), "stdout={stdout}");
    assert!(stdout.contains("start"), "stdout={stdout}");
}

#[test]
fn version_exits_zero() {
    let output =
        run_with_timeout(Command::new(rvc_bin()).arg("--version"), Duration::from_secs(10));
    assert!(output.status.success(), "stderr={}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("rvc"), "stdout={stdout}");
}

/// Exit status of `start --help`. The flag list itself is
/// `test_start_help_lists_every_flag`.
#[test]
fn start_help_exits_zero_and_lists_flags() {
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["start", "--help"]),
        Duration::from_secs(60),
    );
    assert!(output.status.success(), "stderr={}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn unknown_flag_exits_nonzero_with_usage() {
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["--not-a-real-flag"]),
        Duration::from_secs(10),
    );
    assert!(!output.status.success(), "unknown flag must exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // clap prints usage / unexpected argument on stderr
    assert!(
        stderr.contains("unexpected")
            || stderr.contains("Usage")
            || stderr.contains("usage")
            || stderr.contains("error"),
        "expected clap usage/error on stderr, got: {stderr}"
    );
}

#[test]
fn test_unknown_grpc_cli_flag_is_rejected() {
    for args in [
        ["start", "--grpc-port", "1"].as_slice(),
        ["start", "--grpc-address", "127.0.0.1"].as_slice(),
    ] {
        let output = run_with_timeout(Command::new(rvc_bin()).args(args), Duration::from_secs(10));
        assert!(
            !output.status.success(),
            "{args:?} must exit non-zero after the flags were removed; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unexpected")
                || stderr.contains("Usage")
                || stderr.contains("usage")
                || stderr.contains("error"),
            "expected clap rejection for {args:?}, got: {stderr}"
        );
    }
}

#[test]
fn start_unknown_flag_exits_nonzero_with_usage() {
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["start", "--definitely-not-a-flag"]),
        Duration::from_secs(10),
    );
    assert!(!output.status.success(), "unknown start flag must exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected")
            || stderr.contains("Usage")
            || stderr.contains("usage")
            || stderr.contains("error"),
        "expected clap usage/error on stderr, got: {stderr}"
    );
}

#[test]
fn missing_config_exits_nonzero() {
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["start", "--config", "/nonexistent/config.toml"]),
        Duration::from_secs(15),
    );
    assert!(!output.status.success(), "missing config must exit non-zero");
    let text = combined(&output);
    assert!(
        text.contains("not found") || text.contains("No such file") || text.contains("config"),
        "expected config-not-found diagnostics, got: {text}"
    );
}

/// A reload reads the config file, so the reload flag requires a config file.
#[test]
fn enable_log_reload_without_config_exits_nonzero_and_names_both_flags() {
    let dir = TempDir::new().expect("temp dir");
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["start", "--enable-log-reload"]).current_dir(dir.path()),
        Duration::from_secs(15),
    );
    assert!(!output.status.success(), "The start must fail: {}", combined(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--enable-log-reload") && stderr.contains("--config"),
        "The message must name both flags: {stderr}"
    );
    assert!(output.stdout.is_empty(), "The check must run before the logging init.");
}

// ---------------------------------------------------------------------------
// Startup fail-closed paths (no full ready-path; exits before duty loop)
// ---------------------------------------------------------------------------

/// Minimal config that passes `Config::validate` and reaches slashing-DB open.
fn write_start_config(
    dir: &TempDir,
    slashing_db_path: &Path,
    beacon_url: &str,
    metrics_port: u16,
    extra_toml: &str,
) -> NamedTempFile {
    let keystore = dir.path().join("keystores");
    std::fs::create_dir_all(&keystore).expect("keystore dir");
    let mut file = NamedTempFile::new().expect("temp config");
    writeln!(
        file,
        r#"
beacon_url = "{beacon_url}"
keystore_path = "{keystore}"
slashing_db_path = "{slashing}"
metrics_address = "127.0.0.1"
metrics_port = {metrics_port}
network = "mainnet"
log_level = "info"
keymanager_enabled = false
{extra}
"#,
        beacon_url = beacon_url,
        keystore = keystore.display(),
        slashing = slashing_db_path.display(),
        metrics_port = metrics_port,
        extra = extra_toml,
    )
    .expect("write config");
    file
}

/// SEC-3: missing slashing DB without `--init-slashing-db` must refuse to start
/// and must not leave a fresh DB (or SQLite sidecars) behind.
#[test]
fn missing_slashing_db_refuses_start() {
    let dir = rvc_test_support::real_tempdir().expect("temp dir");
    let slashing_path = dir.path().join("missing-slashing.db");
    assert!(!slashing_path.exists());

    let metrics = free_port();
    let config = write_start_config(
        &dir,
        &slashing_path,
        "http://127.0.0.1:9", // unreachable; open fails before BN connect
        metrics,
        "",
    );

    let output = run_with_timeout(
        Command::new(rvc_bin())
            .args([
                "start",
                "--config",
                config.path().to_str().unwrap(),
                // deliberately NO --init-slashing-db
                "--metrics-port",
                &metrics.to_string(),
            ])
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .env_remove("OTEL_TRACES_SAMPLER_ARG"),
        Duration::from_secs(20),
    );

    assert!(
        !output.status.success(),
        "missing slashing DB must exit non-zero, got {}\n--- output ---\n{}",
        output.status,
        combined(&output)
    );
    let text = combined(&output);
    assert!(
        text.contains("slashing protection database does not exist")
            || text.contains("Refusing to create a fresh empty DB")
            || text.contains("--init-slashing-db"),
        "expected SEC-3 refuse message, got: {text}"
    );
    assert!(!slashing_path.exists(), "must not create a fresh slashing DB");
    assert!(!dir.path().join("missing-slashing.db-wal").exists(), "must not leave -wal sidecar");
    assert!(!dir.path().join("missing-slashing.db-shm").exists(), "must not leave -shm sidecar");
}

/// The `rvc starting` console line of a start with `RVC_LOG_FORMAT=json`.
fn starting_line_with_json_env(extra_args: &[&str]) -> String {
    let dir = TempDir::new().expect("temp dir");
    let slashing_path = dir.path().join("missing-slashing.db");
    let config = write_start_config(&dir, &slashing_path, "http://127.0.0.1:9", free_port(), "");
    let output = run_with_timeout(
        Command::new(rvc_bin())
            .args(["start", "--config", config.path().to_str().unwrap()])
            .args(extra_args)
            .env("RVC_LOG_FORMAT", "json")
            .env_remove("RUST_LOG"),
        Duration::from_secs(20),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().find(|line| line.contains("rvc starting"));
    line.unwrap_or_else(|| panic!("No start line: {}", combined(&output))).to_string()
}

#[test]
fn log_format_env_applies_to_start_when_the_flag_is_absent() {
    let line = starting_line_with_json_env(&[]);
    let event: serde_json::Value = serde_json::from_str(&line)
        .unwrap_or_else(|e| panic!("RVC_LOG_FORMAT=json must give a JSON line ({e}): {line}"));
    assert_eq!(event["message"], "rvc starting");
}

#[test]
fn log_format_flag_wins_over_the_env() {
    let line = starting_line_with_json_env(&["--log-format", "pretty"]);
    assert!(!line.starts_with('{'), "--log-format pretty must win over the env: {line}");
}

/// RF5-15 / F20 e2e: explicit `--tracing-sample-rate 0.01` must win over
/// `OTEL_TRACES_SAMPLER_ARG`. Observed via the OTEL enable line on stderr
/// (printed after precedence resolution, before duty loop).
///
/// The process is expected to fail later (missing slashing DB / no BN) — we
/// only care that logging init printed the resolved sample_rate.
#[test]
fn tracing_sample_rate_cli_survives_otel_env() {
    let dir = TempDir::new().expect("temp dir");
    let slashing_path = dir.path().join("missing-slashing.db");
    let metrics = free_port();
    // Point OTLP at a closed local port so exporter construction is cheap and
    // does not require a real collector. init_tracing typically succeeds; if it
    // fails we still assert the sample_rate appeared in the enable line or the
    // failure path still exercised merge (test will fail loudly either way).
    let otlp = format!("http://127.0.0.1:{}", free_port());
    let config = write_start_config(&dir, &slashing_path, "http://127.0.0.1:9", metrics, "");

    let output = run_with_timeout(
        Command::new(rvc_bin())
            .args([
                "start",
                "--config",
                config.path().to_str().unwrap(),
                "--tracing-endpoint",
                &otlp,
                "--tracing-sample-rate",
                "0.01",
                "--metrics-port",
                &metrics.to_string(),
            ])
            // Env would win under the pre-F20 bug when the explicit value was 0.01.
            .env("OTEL_TRACES_SAMPLER_ARG", "0.5")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT"),
        Duration::from_secs(25),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = format!("{stdout}{stderr}");

    assert!(
        text.contains("sample_rate: 0.01") || text.contains("sample_rate: 0.01,"),
        "CLI --tracing-sample-rate 0.01 must survive OTEL_TRACES_SAMPLER_ARG=0.5.\n\
         expected sample_rate: 0.01 in process output.\n--- combined ---\n{text}"
    );
    assert!(
        !text.contains("sample_rate: 0.5"),
        "env sample rate must not override explicit CLI 0.01.\n--- combined ---\n{text}"
    );
}

/// TRC-1a / ADR-005: resolved sample_rate < 1.0 emits a startup `warn!`
/// **after** subscriber init (CD-12). Rate `1.0` stays silent; `0.0` names
/// exporter-receives-nothing.
fn run_start_with_tracing_sample_rate(rate: &str) -> String {
    let dir = TempDir::new().expect("temp dir");
    let slashing_path = dir.path().join("missing-slashing.db");
    let metrics = free_port();
    let otlp = format!("http://127.0.0.1:{}", free_port());
    let config = write_start_config(&dir, &slashing_path, "http://127.0.0.1:9", metrics, "");

    let output = run_with_timeout(
        Command::new(rvc_bin())
            .args([
                "start",
                "--config",
                config.path().to_str().unwrap(),
                "--tracing-endpoint",
                &otlp,
                "--tracing-sample-rate",
                rate,
                "--metrics-port",
                &metrics.to_string(),
            ])
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .env_remove("OTEL_TRACES_SAMPLER_ARG"),
        Duration::from_secs(25),
    );

    combined(&output)
}

#[test]
fn tracing_sample_rate_below_one_warns_after_subscriber_init() {
    // Case 1: 0.9 → warn after init (visible on the subscriber).
    let text_09 = run_start_with_tracing_sample_rate("0.9");
    assert!(
        text_09.contains("tracing sample_rate is below 1.0"),
        "resolved 0.9 must warn after subscriber init.\n--- combined ---\n{text_09}"
    );

    // Case 2: 0.0 → warn naming exporter-receives-nothing.
    let text_00 = run_start_with_tracing_sample_rate("0.0");
    assert!(
        text_00.contains("exporter receives nothing"),
        "resolved 0.0 must warn that exporter receives nothing.\n--- combined ---\n{text_00}"
    );

    // Case 3: 1.0 → silent (no below-1.0 / exporter-nothing warn).
    let text_10 = run_start_with_tracing_sample_rate("1.0");
    assert!(
        !text_10.contains("tracing sample_rate is below 1.0")
            && !text_10.contains("exporter receives nothing"),
        "resolved 1.0 must not emit the sample-rate warn.\n--- combined ---\n{text_10}"
    );
}

/// TRC-1b: the non-localhost `http://` warn fires only for dotted remotes
/// (Compose host `jaeger` and loopback stay silent). The `/v1/traces` append is
/// not in the output (#669). `build_tracing_config` has unit tests for it.
fn run_start_with_tracing_endpoint(endpoint: &str) -> String {
    let dir = TempDir::new().expect("temp dir");
    let slashing_path = dir.path().join("missing-slashing.db");
    let metrics = free_port();
    let config = write_start_config(&dir, &slashing_path, "http://127.0.0.1:9", metrics, "");

    let output = run_with_timeout(
        Command::new(rvc_bin())
            .args([
                "start",
                "--config",
                config.path().to_str().unwrap(),
                "--tracing-endpoint",
                endpoint,
                "--tracing-sample-rate",
                "1.0",
                "--metrics-port",
                &metrics.to_string(),
            ])
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .env_remove("OTEL_TRACES_SAMPLER_ARG"),
        Duration::from_secs(25),
    );

    combined(&output)
}

#[test]
fn tracing_otlp_enable_line_and_compose_host_http_warn() {
    const HTTP_WARN: &str = "tracing endpoint uses http:// with non-localhost host";

    // Path-less Compose host → `/v1/traces` appended; no http warn.
    let jaeger = run_start_with_tracing_endpoint("http://jaeger:4318");
    assert!(
        jaeger.contains("(endpoint: http://jaeger:4318/)"),
        "the enable line must show the scheme, host and port.\n--- combined ---\n{jaeger}"
    );
    assert!(
        !jaeger.contains(HTTP_WARN),
        "dot-less compose host must not emit non-localhost http warn.\n--- combined ---\n{jaeger}"
    );

    // Loopback → path append; no http warn.
    let loopback = format!("http://127.0.0.1:{}", free_port());
    let local = run_start_with_tracing_endpoint(&loopback);
    assert!(
        local.contains(&format!("(endpoint: {loopback}/)")),
        "the enable line must show the scheme, host and port.\n--- combined ---\n{local}"
    );
    assert!(
        !local.contains(HTTP_WARN),
        "localhost must not emit non-localhost http warn.\n--- combined ---\n{local}"
    );

    // Dotted remote → warn after subscriber init.
    let remote = run_start_with_tracing_endpoint("http://collector.example.invalid:9");
    assert!(
        remote.contains("(endpoint: http://collector.example.invalid:9/)"),
        "the enable line must show the scheme, host and port.\n--- combined ---\n{remote}"
    );
    assert!(
        remote.contains(HTTP_WARN),
        "dotted remote http:// must warn after subscriber init.\n--- combined ---\n{remote}"
    );
}

// ---------------------------------------------------------------------------
// `rvc health`: the image HEALTHCHECK probe
// ---------------------------------------------------------------------------

struct NotReady;

impl metrics::HealthSource for NotReady {
    async fn health(&self) -> metrics::HealthStatus {
        metrics::HealthStatus::default()
    }
}

/// Serves the production metrics router on an ephemeral loopback port.
fn spawn_metrics_server() -> std::net::SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            tx.send(listener.local_addr().expect("local_addr")).expect("send addr");
            let _ = metrics::serve_metrics_on(listener, metrics::Registry::new(), NotReady).await;
        });
    });
    rx.recv_timeout(Duration::from_secs(5)).expect("metrics server address")
}

/// #669: the startup output never has the credentials, a path token or the
/// query of the OTLP endpoint. An endpoint that the exporter refuses goes
/// through the fallback warning, which must not quote it either.
#[test]
fn tracing_endpoint_secrets_are_not_in_the_startup_output() {
    let port = free_port();
    let shown = format!("(endpoint: http://127.0.0.1:{port}/");
    let fallback = "Failed to initialize OpenTelemetry tracing";
    let cases = [
        (format!("http://s3user:s3pass@127.0.0.1:{port}/s3path?token=s3query"), &*shown, "enabled"),
        (
            format!("http://s3user:s3pass@127.0.0.1:{port}/s3 path?s3query"),
            "<invalid endpoint>",
            fallback,
        ),
        ("http://s3user:s3/pass@collector/s3path".into(), "<invalid endpoint>", "enabled"),
        ("s3user:s3pass@collector:4318/s3path".into(), "<invalid endpoint>", fallback),
        // Each of these gets `/v1/traces`. The `@` is lost in that rewrite.
        ("http://s3user:12/34@collector/..".into(), "<invalid endpoint>", "enabled"),
        ("http://s3user:12/34@collector/%2e%2e".into(), "<invalid endpoint>", "enabled"),
        ("https:/s3path".into(), "<invalid endpoint>", "enabled"),
        ("grpc://s3user:12/34@collector/..".into(), "<invalid endpoint>", fallback),
        ("http://s3user.x:12/34@collector/..".into(), "<invalid endpoint>", "non-localhost host"),
    ];
    for (endpoint, shown, outcome) in cases {
        let text = run_start_with_tracing_endpoint(&endpoint);
        assert!(text.contains("OpenTelemetry tracing config"), "{endpoint}:\n{text}");
        assert!(text.contains(shown), "{endpoint} must show {shown}:\n{text}");
        assert!(text.contains(outcome), "{endpoint} must give {outcome}:\n{text}");
        for secret in ["s3user", "s3pass", "s3path", "s3 path", "s3query", "s3/pass"] {
            assert!(!text.contains(secret), "{endpoint} shows {secret}:\n{text}");
        }
    }
}

/// #669: the stderr of a failed probe never shows the URL.
#[test]
fn health_error_does_not_show_the_url() {
    let refused = format!("http://s3user:s3pass@127.0.0.1:{}/s3path?s3query", free_port());
    for url in [refused.as_str(), "http://s3user:s3pass@[::1"] {
        let out = run_health(url);
        assert_eq!(out.status.code(), Some(1), "{}", combined(&out));
        assert!(combined(&out).contains("health probe"), "{}", combined(&out));
        assert!(!combined(&out).contains("s3"), "{}", combined(&out));
    }
}

fn run_health(url: &str) -> Output {
    run_with_timeout(
        Command::new(rvc_bin()).args(["health", "--url", url]),
        Duration::from_secs(15),
    )
}

#[test]
fn health_exits_zero_on_the_route_of_the_image_healthcheck() {
    let addr = spawn_metrics_server();
    let path = rvc_test_support::image_healthcheck_path("rvc");
    let out = run_health(&format!("http://{addr}{path}"));
    assert!(out.status.success(), "health on {path} must pass: {}", combined(&out));
}

#[test]
fn health_exits_nonzero_on_the_unserved_healthz_route() {
    let addr = spawn_metrics_server();
    let out = run_health(&format!("http://{addr}/healthz"));
    assert!(!out.status.success(), "health on /healthz must fail: {}", combined(&out));
    assert!(combined(&out).contains("404"), "stderr must name the status: {}", combined(&out));
}

#[test]
fn health_exits_nonzero_on_readyz_before_the_client_is_ready() {
    let addr = spawn_metrics_server();
    let out = run_health(&format!("http://{addr}/readyz"));
    assert!(!out.status.success(), "health on /readyz must fail: {}", combined(&out));
    assert!(combined(&out).contains("503"), "stderr must name the status: {}", combined(&out));
}

#[test]
fn health_exits_nonzero_when_nothing_listens() {
    let out = run_health(&format!("http://127.0.0.1:{}/livez", free_port()));
    assert!(!out.status.success(), "health with no listener must fail: {}", combined(&out));
    assert!(combined(&out).contains("health probe"), "stderr: {}", combined(&out));
}

/// The last error of the process can hold text of a beacon node.
#[test]
fn final_error_escapes_the_text_of_a_beacon_node() {
    use std::io::Read;
    let dir = TempDir::new().unwrap();
    let exit = dir.path().join("exit.json");
    let signed = eth_types::SignedVoluntaryExit {
        message: eth_types::VoluntaryExit { epoch: 1, validator_index: 2 },
        signature: vec![0xaa; 96],
    };
    std::fs::write(&exit, serde_json::to_string(&signed).unwrap()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let body = "bad\r\nforged line\u{1b}[2K";
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0u8; 4096]);
            let length = body.len();
            let _ = write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            );
        }
    });
    let output = run_with_timeout(
        Command::new(rvc_bin()).args(["submit-exit", "--beacon-url", &url, "--file"]).arg(&exit),
        Duration::from_secs(60),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("Error: ") && stderr.contains("bad\\r\\nforged line"), "{stderr:?}");
    assert!(!stderr.contains(['\r', '\u{1b}']), "{stderr:?}");
}

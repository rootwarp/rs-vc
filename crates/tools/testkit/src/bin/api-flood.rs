//! `api-flood`: concurrent Beacon API and SSE load against one HTTP base.
//!
//! ```text
//! api-flood --url URL [--clients N] [--sse M] [--slow-sse K] [--seconds S]
//!           [--import-ms FILE] [--unloaded-p99 MS]
//! api-flood --help
//! ```
//!
//! N clients request states, validators and debug in a loop. M SSE readers
//! open `/eth/v1/events`; K of them never read the body. The report is JSON:
//! request counts, 429 and 413 counts, SSE opens, slow-reader evictions, and
//! import p99 when `--import-ms` names a file of one duration per line.
//!
//! Exit 1d compares loaded and unloaded import p99 on the same host and chain
//! segment. That replay needs the soak-host archive. Without `--import-ms` the
//! binary still floods and reports HTTP metrics.
//!
//! Exit codes: 0 the run finished and any given p99 bound held, 1 a bound
//! failed or a slow reader was not evicted, 64 usage.

use std::env;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;

const HELP: &str = "\
usage: api-flood --url URL [--clients N] [--sse M] [--slow-sse K] [--seconds S]
                 [--import-ms FILE] [--unloaded-p99 MS]
       api-flood --help

N concurrent clients on states, validators and debug, plus M SSE readers of
which K never read. Loaded vs unloaded import p99 needs --import-ms from a
soak-host archive replay of the same chain segment.

Exit codes: 0 ok, 1 bound failed, 64 usage.";

struct Args {
    url: String,
    clients: u64,
    sse: u64,
    slow_sse: u64,
    seconds: u64,
    import_ms: Option<String>,
    unloaded_p99: Option<f64>,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let args = match parse(&raw) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("api-flood: {message}\n{HELP}");
            return ExitCode::from(64);
        }
    };
    match run(args).await {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("api-flood: {message}");
            ExitCode::from(1)
        }
    }
}

fn parse(raw: &[String]) -> Result<Args, String> {
    let mut url = None;
    let mut clients = 4;
    let mut sse = 2;
    let mut slow_sse = 1;
    let mut seconds = 8;
    let mut import_ms = None;
    let mut unloaded_p99 = None;
    let mut i = 0;
    while i < raw.len() {
        let key = raw[i].as_str();
        let mut take = |name: &str| -> Result<String, String> {
            i += 1;
            raw.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match key {
            "--url" => url = Some(take("--url")?),
            "--clients" => clients = take("--clients")?.parse().map_err(|e| format!("{e}"))?,
            "--sse" => sse = take("--sse")?.parse().map_err(|e| format!("{e}"))?,
            "--slow-sse" => slow_sse = take("--slow-sse")?.parse().map_err(|e| format!("{e}"))?,
            "--seconds" => seconds = take("--seconds")?.parse().map_err(|e| format!("{e}"))?,
            "--import-ms" => import_ms = Some(take("--import-ms")?),
            "--unloaded-p99" => {
                unloaded_p99 = Some(
                    take("--unloaded-p99")?
                        .parse()
                        .map_err(|e| format!("{e}"))?,
                )
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    let url = url.ok_or("--url is required")?;
    if clients == 0 || seconds == 0 {
        return Err("--clients and --seconds must be at least 1".into());
    }
    if slow_sse > sse {
        return Err("--slow-sse cannot exceed --sse".into());
    }
    Ok(Args {
        url,
        clients,
        sse,
        slow_sse,
        seconds,
        import_ms,
        unloaded_p99,
    })
}

struct Counters {
    ok: AtomicU64,
    too_many: AtomicU64,
    too_large: AtomicU64,
    other: AtomicU64,
    sse_open: AtomicU64,
    sse_slow_open: AtomicU64,
    sse_evicted: AtomicU64,
}

async fn run(args: Args) -> Result<u8, String> {
    let base = parse_base(&args.url)?;
    let counters = Arc::new(Counters {
        ok: AtomicU64::new(0),
        too_many: AtomicU64::new(0),
        too_large: AtomicU64::new(0),
        other: AtomicU64::new(0),
        sse_open: AtomicU64::new(0),
        sse_slow_open: AtomicU64::new(0),
        sse_evicted: AtomicU64::new(0),
    });
    let (stop, stopped) = watch::channel(false);
    let mut tasks = Vec::new();
    let paths = [
        "/eth/v1/beacon/states/head/root",
        "/eth/v1/beacon/states/head/validators",
        "/eth/v2/debug/beacon/states/head",
        "/eth/v1/node/version",
    ];
    for n in 0..args.clients {
        let counters = counters.clone();
        let stopped = stopped.clone();
        let host = base.clone();
        let path = paths[(n as usize) % paths.len()].to_owned();
        tasks.push(tokio::spawn(async move {
            while !*stopped.borrow() {
                match get(&host, &path).await {
                    Ok(status) => match status {
                        200 => counters.ok.fetch_add(1, Ordering::Relaxed),
                        429 => counters.too_many.fetch_add(1, Ordering::Relaxed),
                        413 => counters.too_large.fetch_add(1, Ordering::Relaxed),
                        _ => counters.other.fetch_add(1, Ordering::Relaxed),
                    },
                    Err(_) => counters.other.fetch_add(1, Ordering::Relaxed),
                };
            }
        }));
    }
    for n in 0..args.sse {
        let counters = counters.clone();
        let host = base.clone();
        let slow = n < args.slow_sse;
        let mut stopped = stopped.clone();
        tasks.push(tokio::spawn(async move {
            if let Ok(evicted) = sse(&host, slow, &mut stopped).await {
                counters.sse_open.fetch_add(1, Ordering::Relaxed);
                if slow {
                    counters.sse_slow_open.fetch_add(1, Ordering::Relaxed);
                }
                if evicted {
                    counters.sse_evicted.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(args.seconds)).await;
    stop.send_replace(true);
    for task in tasks {
        let _ = task.await;
    }

    let import = match &args.import_ms {
        Some(path) => Some(read_import_ms(path)?),
        None => None,
    };
    let p99 = import.as_ref().map(|samples| percentile(samples, 99));
    let max = import
        .as_ref()
        .and_then(|samples| samples.iter().copied().reduce(f64::max));
    let sha = env::var("GITHUB_SHA").unwrap_or_else(|_| "unknown".into());
    println!(
        "{{\"url\":\"{}\",\"clients\":{},\"sse\":{},\"slow_sse\":{},\"seconds\":{},\
         \"ok\":{},\"http_429\":{},\"http_413\":{},\"other\":{},         \"sse_open\":{},\"sse_slow_open\":{},\
         \"sse_evicted\":{},\"import_p99_ms\":{},\"import_max_ms\":{},\"commit\":\"{}\"}}",
        args.url,
        args.clients,
        args.sse,
        args.slow_sse,
        args.seconds,
        counters.ok.load(Ordering::Relaxed),
        counters.too_many.load(Ordering::Relaxed),
        counters.too_large.load(Ordering::Relaxed),
        counters.other.load(Ordering::Relaxed),
        counters.sse_open.load(Ordering::Relaxed),
        counters.sse_slow_open.load(Ordering::Relaxed),
        counters.sse_evicted.load(Ordering::Relaxed),
        opt_num(p99),
        opt_num(max),
        sha
    );

    let slow_open = counters.sse_slow_open.load(Ordering::Relaxed);
    let evicted = counters.sse_evicted.load(Ordering::Relaxed);
    if slow_open > 0 && evicted < slow_open {
        eprintln!("api-flood: {evicted} of {slow_open} slow SSE readers were evicted");
        return Ok(1);
    }
    if let Some(max) = max {
        if max > 4_000.0 {
            eprintln!("api-flood: an import took {max} ms, over 4 s");
            return Ok(1);
        }
    }
    if let (Some(loaded), Some(unloaded)) = (p99, args.unloaded_p99) {
        if loaded > 1.25 * unloaded {
            eprintln!("api-flood: loaded p99 {loaded} > 1.25 × unloaded p99 {unloaded}");
            return Ok(1);
        }
    }
    if import.is_none() {
        eprintln!(
            "api-flood: no --import-ms file; exit 1d p99 needs a soak-host archive replay \
             of the same host and chain segment"
        );
    }
    Ok(0)
}

fn opt_num(value: Option<f64>) -> String {
    value.map_or_else(|| "null".into(), |n| format!("{n:.3}"))
}

fn parse_base(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only http:// loopback URLs are supported")?;
    let host = rest.split('/').next().unwrap_or(rest);
    if host.is_empty() {
        return Err("URL has no host".into());
    }
    Ok(host.to_owned())
}

async fn connect(
    host: &str,
) -> Result<hyper::client::conn::http1::SendRequest<Empty<Bytes>>, String> {
    let stream = TcpStream::connect(host)
        .await
        .map_err(|e| format!("connect {host}: {e}"))?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

async fn get(host: &str, path: &str) -> Result<u16, String> {
    let mut sender = connect(host).await?;
    let request = Request::get(path)
        .header("Host", host)
        .header("Accept", "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| format!("GET {path}: {e}"))?;
    let status = response.status().as_u16();
    let _ = response.into_body().collect().await;
    Ok(status)
}

async fn sse(host: &str, slow: bool, stop: &mut watch::Receiver<bool>) -> Result<bool, String> {
    // A hyper client keeps reading the socket after the headers. A slow reader
    // must stop at the headers, so the server queue can stay full.
    let mut stream = connect_sse(host, slow).await?;
    let request = format!(
        "GET /eth/v1/events?topics=head HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("SSE write: {e}"))?;
    let status = read_status(&mut stream).await?;
    if status != 200 {
        return Ok(false);
    }
    if slow {
        let _ = stop.changed().await;
        return reader_closed(&mut stream).await;
    }
    let mut buf = [0_u8; 1024];
    loop {
        if *stop.borrow() {
            return Ok(false);
        }
        tokio::select! {
            read = stream.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => return Ok(false),
                    Ok(_) => {}
                }
            }
            _ = stop.changed() => return Ok(false),
        }
    }
}

async fn connect_sse(host: &str, slow: bool) -> Result<TcpStream, String> {
    let addr = tokio::net::lookup_host(host)
        .await
        .map_err(|e| format!("resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))?;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| e.to_string())?;
    if slow {
        socket
            .set_recv_buffer_size(4 << 10)
            .map_err(|e| format!("recv buffer: {e}"))?;
    }
    socket
        .connect(addr)
        .await
        .map_err(|e| format!("connect {host}: {e}"))
}

async fn read_status(stream: &mut TcpStream) -> Result<u16, String> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 512];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("SSE headers: {e}"))?;
        if n == 0 {
            return Err("SSE closed before headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let line = buf[..end]
                .split(|byte| *byte == b'\n')
                .next()
                .ok_or("SSE status line is missing")?;
            let line = std::str::from_utf8(line).map_err(|e| e.to_string())?;
            let code = line
                .split_whitespace()
                .nth(1)
                .ok_or("SSE status line has no code")?;
            return code.parse().map_err(|e| format!("{e}"));
        }
        if buf.len() > 16 * 1024 {
            return Err("SSE headers are too large".into());
        }
    }
}

async fn reader_closed(stream: &mut TcpStream) -> Result<bool, String> {
    let mut byte = [0_u8; 1];
    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte)).await {
        Ok(Ok(0) | Err(_)) => Ok(true),
        Ok(Ok(_)) | Err(_) => Ok(false),
    }
}

fn read_import_ms(path: &str) -> Result<Vec<f64>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut samples = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: f64 = line.parse().map_err(|e| format!("{path}:{}: {e}", i + 1))?;
        samples.push(value);
    }
    if samples.is_empty() {
        return Err(format!("{path} has no import samples"));
    }
    Ok(samples)
}

fn percentile(samples: &[f64], pct: u8) -> f64 {
    let mut ordered = samples.to_vec();
    ordered.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = ((pct as usize) * ordered.len()).div_ceil(100).max(1);
    ordered[rank - 1]
}

//! The `exit8-dial` binary opens inbound libp2p connections for the exit-8 caps.
#![cfg(feature = "exit8-dial")]

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use libp2p::{identify, noise, tcp, Multiaddr, PeerId, SwarmBuilder};
use tokio::sync::oneshot;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_exit8-dial"))
}

struct Listener {
    addr: Multiaddr,
    stop: oneshot::Sender<()>,
    established: Arc<AtomicUsize>,
    last_peer: Arc<Mutex<Option<PeerId>>>,
}

/// A secp256k1 listener that accepts Noise and yamux, as cl-p2p does.
async fn secp256k1_listener(close_inbound: bool) -> Listener {
    let key = libp2p::identity::Keypair::generate_secp256k1();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .expect("tcp transport")
        .with_behaviour(|key| {
            identify::Behaviour::new(identify::Config::new("/ipfs/id/1.0.0".into(), key.public()))
        })
        .expect("identify behaviour")
        .build();
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("listen multiaddr"))
        .expect("listen");
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            break address;
        }
    };
    let established = Arc::new(AtomicUsize::new(0));
    let last_peer = Arc::new(Mutex::new(None));
    let established_task = established.clone();
    let last_peer_task = last_peer.clone();
    let (stop, mut stopped) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                event = swarm.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. } => {
                        established_task.fetch_add(1, Ordering::SeqCst);
                        *last_peer_task.lock().expect("peer lock") = Some(peer_id);
                        if close_inbound {
                            swarm.close_connection(connection_id);
                        }
                    }
                    SwarmEvent::ConnectionClosed { .. } => {
                        established_task.fetch_sub(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
        }
    });
    Listener {
        addr,
        stop,
        established,
        last_peer,
    }
}

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if ready() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn help_exits_0() {
    let out = bin().arg("--help").output().expect("exit8-dial --help");
    assert!(
        out.status.success(),
        "exit8-dial --help must exit 0. stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("exit8-dial"),
        "The help text must name the binary. Got: {stdout}"
    );
}

#[test]
fn a_missing_listen_address_is_a_usage_error() {
    let out = bin().output().expect("exit8-dial with no arguments");
    assert_eq!(
        out.status.code(),
        Some(64),
        "A missing --listen must exit 64. stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn a_secp256k1_listener_accepts_one_dial() {
    let listener = secp256k1_listener(false).await;
    let listen = listener.addr.to_string();
    let out = tokio::task::spawn_blocking(move || {
        bin()
            .args(["--listen", &listen, "--source", "127.0.0.1", "--count", "1"])
            .output()
            .expect("exit8-dial")
    })
    .await
    .expect("join the dial");
    wait_until("the listener to record the peer", || {
        listener.last_peer.lock().expect("peer lock").is_some()
    })
    .await;
    let peer = listener
        .last_peer
        .lock()
        .expect("peer lock")
        .expect("a peer id");
    let _ = listener.stop.send(());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "One dial to a secp256k1 listener must exit 0. stderr: {stderr}"
    );
    assert!(
        stdout.contains("established=1 refused=0"),
        "The dialer must establish one connection. stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        peer.to_base58().starts_with("16Uiu2HA"),
        "The dialer must use a secp256k1 identity. Peer: {peer}"
    );
}

#[tokio::test]
async fn a_connection_that_closes_at_once_counts_as_refused() {
    let listener = secp256k1_listener(true).await;
    let listen = listener.addr.to_string();
    let out = tokio::task::spawn_blocking(move || {
        bin()
            .args(["--listen", &listen, "--source", "127.0.0.1", "--count", "1"])
            .output()
            .expect("exit8-dial")
    })
    .await
    .expect("join the dial");
    let _ = listener.stop.send(());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "A refused dial must still exit 0. stderr: {stderr}"
    );
    assert!(
        stdout.contains("established=0 refused=1"),
        "A connection that the listener closes must count as refused. stdout: {stdout} stderr: {stderr}"
    );
}

#[tokio::test]
async fn hold_keeps_the_connection_until_sigterm() {
    let listener = secp256k1_listener(false).await;
    let listen = listener.addr.to_string();
    let mut child = bin()
        .args([
            "--listen",
            &listen,
            "--source",
            "127.0.0.1",
            "--count",
            "1",
            "--hold",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start exit8-dial --hold");
    let stdout = child.stdout.take().expect("stdout");
    let line = tokio::task::spawn_blocking(move || {
        let mut lines = std::io::BufRead::lines(std::io::BufReader::new(stdout));
        lines
            .next()
            .expect("a result line")
            .expect("read the result")
    })
    .await
    .expect("join the result line");
    assert!(
        line.contains("established=1 refused=0"),
        "The held dial must establish one connection. Got: {line}"
    );
    wait_until("the listener to keep the held connection", || {
        listener.established.load(Ordering::SeqCst) == 1
    })
    .await;
    let held_until = tokio::time::Instant::now() + Duration::from_millis(400);
    while tokio::time::Instant::now() < held_until {
        assert_eq!(
            listener.established.load(Ordering::SeqCst),
            1,
            "The held connection must stay up until SIGTERM."
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        child.try_wait().expect("poll exit8-dial").is_none(),
        "The held dialer must stay up until SIGTERM."
    );
    nix_sigterm(child.id());
    let status = tokio::task::spawn_blocking(move || child.wait().expect("wait for exit8-dial"))
        .await
        .expect("join wait");
    let _ = listener.stop.send(());
    assert!(
        status.success(),
        "SIGTERM must stop the held dialer with exit 0. status: {status}"
    );
}

fn nix_sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("kill -TERM");
    assert!(status.success(), "kill -TERM must succeed.");
}

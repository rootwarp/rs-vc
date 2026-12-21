//! `exit8-dial`: inbound libp2p connections from one source IP.
//!
//! ```text
//! exit8-dial --listen MULTIADDR [--source IP] --count N [--hold]
//! exit8-dial --help
//! ```
//!
//! Each connection uses a new identity. The process prints
//! `established=N refused=M`. With `--hold` it keeps the connections until
//! SIGTERM. Exit 64 is a usage error. Exit 1 is a dial that did not finish.

use std::env;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::process::ExitCode;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, FutureExt};
use futures::StreamExt;
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::{identify, noise, Multiaddr, SwarmBuilder};
use tokio::io::{AsyncRead as _, AsyncWrite as _};
use tokio::net::{TcpSocket, TcpStream};

const HELP: &str = "\
usage: exit8-dial --listen MULTIADDR [--source IP] --count N [--hold]
       exit8-dial --help

Opens COUNT inbound connections to LISTEN. SOURCE is the local IP of each dial.
Prints established=N refused=M. --hold keeps the connections until SIGTERM.
";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

async fn run() -> Result<(), ExitCode> {
    let mut listen = None;
    let mut source = None;
    let mut count = None;
    let mut hold = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(());
            }
            "--listen" => listen = Some(args.next().ok_or(ExitCode::from(64))?),
            "--source" => {
                let value = args.next().ok_or(ExitCode::from(64))?;
                source = Some(value.parse::<IpAddr>().map_err(|_| ExitCode::from(64))?);
            }
            "--count" => {
                let value = args.next().ok_or(ExitCode::from(64))?;
                count = Some(value.parse::<u32>().map_err(|_| ExitCode::from(64))?);
            }
            "--hold" => hold = true,
            _ => return Err(ExitCode::from(64)),
        }
    }
    let listen: Multiaddr = listen
        .ok_or(ExitCode::from(64))?
        .parse()
        .map_err(|_| ExitCode::from(64))?;
    let count = count.ok_or(ExitCode::from(64))?;
    if count == 0 {
        return Err(ExitCode::from(64));
    }

    let mut held = Vec::new();
    let mut established = 0u32;
    let mut refused = 0u32;
    for _ in 0..count {
        match dial_one(&listen, source).await {
            Ok(swarm) => {
                established += 1;
                held.push(swarm);
            }
            Err(error) => {
                eprintln!("{error}");
                refused += 1;
            }
        }
    }
    println!("established={established} refused={refused}");
    if hold {
        hold_until_stop(&mut held).await;
    }
    Ok(())
}

async fn hold_until_stop(held: &mut [DialSwarm]) {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = sigterm.recv() => break,
            () = poll_held(held) => {}
        }
    }
}

async fn poll_held(held: &mut [DialSwarm]) {
    if held.is_empty() {
        std::future::pending::<()>().await;
        return;
    }
    let next: Vec<_> = held
        .iter_mut()
        .map(|swarm| Box::pin(async move { swarm.select_next_some().await }))
        .collect();
    let _ = futures::future::select_all(next).await;
}

type DialSwarm = libp2p::Swarm<identify::Behaviour>;

async fn dial_one(listen: &Multiaddr, source: Option<IpAddr>) -> Result<DialSwarm, String> {
    let mut swarm =
        SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_secp256k1())
            .with_tokio()
            .with_other_transport(|key| {
                let tcp = BoundTcp { source };
                let noise = noise::Config::new(key)
                    .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e.to_string()))?;
                Ok(tcp
                    .upgrade(libp2p::core::upgrade::Version::V1)
                    .authenticate(noise)
                    .multiplex(libp2p::yamux::Config::default())
                    .map(|(peer, muxer), _| {
                        (peer, libp2p::core::muxing::StreamMuxerBox::new(muxer))
                    })
                    .boxed())
            })
            .map_err(|e| e.to_string())?
            .with_behaviour(|key| {
                identify::Behaviour::new(identify::Config::new(
                    "/ipfs/id/1.0.0".into(),
                    key.public(),
                ))
            })
            .expect("identify behaviour")
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(3600)))
            .build();
    swarm
        .dial(listen.clone())
        .map_err(|e| format!("dial: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { .. } => {
                    return confirm_kept(swarm).await;
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    return Err(format!("refused: {error}"));
                }
                _ => {}
            },
            () = tokio::time::sleep_until(deadline) => {
                return Err("dial timed out".into());
            }
        }
    }
}

/// A cap refusal can close the connection after the handshake. Keep the swarm
/// only when the connection stays up.
async fn confirm_kept(mut swarm: DialSwarm) -> Result<DialSwarm, String> {
    let grace = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                if let SwarmEvent::ConnectionClosed { cause, .. } = event {
                    return Err(format!("closed: {cause:?}"));
                }
            },
            () = tokio::time::sleep_until(grace) => return Ok(swarm),
        }
    }
}

/// TCP dials that bind `source` when it is set.
#[derive(Clone)]
struct BoundTcp {
    source: Option<IpAddr>,
}

impl Transport for BoundTcp {
    type Output = CompatStream;
    type Error = io::Error;
    type ListenerUpgrade = BoxFuture<'static, Result<Self::Output, Self::Error>>;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn listen_on(
        &mut self,
        _: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, _: ListenerId) -> bool {
        false
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        _: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let dest =
            tcp_dest(&addr).ok_or_else(|| TransportError::MultiaddrNotSupported(addr.clone()))?;
        let source = self.source;
        Ok(async move { connect(source, dest).await }.boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

fn tcp_dest(addr: &Multiaddr) -> Option<SocketAddr> {
    let mut ip = None;
    let mut port = None;
    for part in addr.iter() {
        match part {
            Protocol::Ip4(value) => ip = Some(IpAddr::V4(value)),
            Protocol::Ip6(value) => ip = Some(IpAddr::V6(value)),
            Protocol::Tcp(value) => port = Some(value),
            _ => {}
        }
    }
    Some(SocketAddr::new(ip?, port?))
}

async fn connect(source: Option<IpAddr>, dest: SocketAddr) -> io::Result<CompatStream> {
    let stream = match (source, dest) {
        (Some(IpAddr::V4(ip)), SocketAddr::V4(_)) => {
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((ip, 0)))?;
            socket.connect(dest).await?
        }
        (Some(IpAddr::V6(ip)), SocketAddr::V6(_)) => {
            let socket = TcpSocket::new_v6()?;
            socket.bind(SocketAddr::from((ip, 0)))?;
            socket.connect(dest).await?
        }
        (None, SocketAddr::V4(_)) => TcpStream::connect(dest).await?,
        (None, SocketAddr::V6(_)) => TcpStream::connect(dest).await?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source and destination address families differ",
            ))
        }
    };
    stream.set_nodelay(true)?;
    Ok(CompatStream(stream))
}

/// A Tokio TCP stream with the futures IO traits that Noise needs.
struct CompatStream(TcpStream);

impl futures::AsyncRead for CompatStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl futures::AsyncWrite for CompatStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

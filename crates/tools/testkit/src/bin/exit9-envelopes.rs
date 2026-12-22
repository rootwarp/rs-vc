//! Exit-9 helpers: one envelopes-by-root request, and a one-way feed of both branches.

use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::Root;
use futures::StreamExt;
use hex::{decode_to_slice, encode};
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity, PublishError, ValidationMode};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{noise, tcp, Multiaddr, StreamProtocol, SwarmBuilder};
use network_config::digest::compute_fork_digest;
use network_config::ChainConfig;
use p2p_wire::gossip::{message_id_of_decompressed, SnappyTransform, TopicCaps};
use p2p_wire::rpc::codec::{
    decode_request, decode_response_chunk, encode_request, encode_success_chunk, ContextTable,
};
use p2p_wire::rpc::messages::{EnvelopesByRootV1Request, StatusV2};
use p2p_wire::rpc::protocols::{Protocol, Request, Response, ResponseChunk};
use ssz::Encode;
use ssz_types::VariableList;
use std::collections::HashSet;
use std::env;
use std::process::ExitCode;
use std::time::Duration;
const HELP: &str = "usage: exit9-envelopes --addr MULTIADDR --root HEX --config YAML --gvr HEX\nSends execution_payload_envelopes_by_root/1 for ROOT.\nexit9-envelopes feed --addr MULTIADDR --api URL --api URL --config YAML --gvr HEX\nReads both Beacon APIs and publishes each new block, envelope and column to our node.\n";
const OURS: &str = "http://127.0.0.1:5052";
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}
async fn run() -> Result<(), ExitCode> {
    let mut vals = [None, None, None, None];
    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("feed") {
        args.next();
        return feed_cmd(args).await;
    }
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            print!("{HELP}");
            return Ok(());
        }
        let slot = match arg.as_str() {
            "--addr" => 0,
            "--root" => 1,
            "--config" => 2,
            "--gvr" => 3,
            _ => return Err(ExitCode::from(64)),
        };
        vals[slot] = Some(args.next().ok_or(ExitCode::from(64))?);
    }
    let [addr, root, config, gvr] = vals.map(|v| v.ok_or(ExitCode::from(64)));
    let addr: Multiaddr = addr?.parse().map_err(|_| ExitCode::from(64))?;
    let want = parse_hex32(&root?)?;
    let chain = load_config(&config?)?;
    let digest = fork_digest(&chain, &parse_hex32(&gvr?)?, head_epoch())?;
    let got = request(addr, want, digest).await.map_err(|err| {
        eprintln!("{err}");
        ExitCode::from(1)
    })?;
    if got.0 != want {
        return Err(ExitCode::from(1));
    }
    println!("beacon_block_root=0x{}", encode(got.0));
    println!("slot={}", got.1);
    Ok(())
}
fn parse_hex32(raw: &str) -> Result<[u8; 32], ExitCode> {
    let mut out = [0u8; 32];
    decode_to_slice(raw.strip_prefix("0x").unwrap_or(raw), &mut out)
        .map_err(|_| ExitCode::from(64))?;
    Ok(out)
}
fn load_config(path: &str) -> Result<ChainConfig, ExitCode> {
    let yaml = std::fs::read(path).map_err(|_| ExitCode::from(1))?;
    ChainConfig::from_devnet_yaml(&yaml).map_err(|_| ExitCode::from(1))
}
fn fork_digest(config: &ChainConfig, gvr: &[u8; 32], epoch: u64) -> Result<[u8; 4], ExitCode> {
    compute_fork_digest(config, gvr, epoch).map_err(|_| ExitCode::from(1))
}
fn head_epoch() -> u64 {
    header(OURS, "head").map_or(0, |(_, _, slot)| slot / 8)
}
fn may_publish(name: &str, ours_serves_block: bool) -> bool {
    name == "beacon_block" || ours_serves_block
}
fn root_is_done(ours_serves_block: bool, envelope_published: bool) -> bool {
    ours_serves_block && envelope_published
}
fn publish_ok(result: Result<gossipsub::MessageId, PublishError>) -> bool {
    matches!(result, Ok(_) | Err(PublishError::Duplicate))
}
#[derive(Clone, Default)]
struct Codec;
impl request_response::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        io.read_to_end(&mut buf).await?;
        Ok(buf)
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        p: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Vec<u8>> {
        self.read_request(p, io).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Vec<u8>,
    ) -> std::io::Result<()> {
        io.write_all(&req).await?;
        io.close().await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        p: &Self::Protocol,
        io: &mut T,
        resp: Vec<u8>,
    ) -> std::io::Result<()> {
        self.write_request(p, io, resp).await
    }
}
async fn request(
    addr: Multiaddr,
    root: [u8; 32],
    digest: [u8; 4],
) -> Result<([u8; 32], u64), String> {
    let roots =
        VariableList::try_from(vec![Root::from(root)]).map_err(|_| "root list".to_string())?;
    let bytes = encode_request(&Request::EnvelopesByRoot(EnvelopesByRootV1Request(roots)))
        .map_err(|e| e.to_string())?;
    let mut swarm =
        SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_secp256k1())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(|e| e.to_string())?
            .with_behaviour(|_| {
                request_response::Behaviour::with_codec(
                    Codec,
                    [(
                        StreamProtocol::new(Protocol::EnvelopesByRootV1.id()),
                        ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(15)),
                )
            })
            .expect("request-response behaviour")
            .build();
    swarm.dial(addr).map_err(|e| format!("dial: {e}"))?;
    let peer = loop {
        match swarm.select_next_some().await {
            SwarmEvent::ConnectionEstablished { peer_id, .. } => break peer_id,
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                return Err(format!("connect: {error}"))
            }
            _ => {}
        }
    };
    let id = swarm.behaviour_mut().send_request(&peer, bytes);
    let body = loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(request_response::Event::Message {
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            }) if request_id == id => break response,
            SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                request_id,
                error,
                ..
            }) if request_id == id => return Err(format!("{error}")),
            _ => {}
        }
    };
    if body.is_empty() {
        return Err("the peer returned no envelope".into());
    }
    let mut table = ContextTable::new();
    table.insert(digest, consensus_types::ForkName::Gloas);
    if body.len() >= 5 {
        table.insert(
            body[1..5].try_into().map_err(|_| "context")?,
            consensus_types::ForkName::Gloas,
        );
    }
    match decode_response_chunk::<consensus_types::Minimal>(
        &body,
        Protocol::EnvelopesByRootV1,
        &table,
    ) {
        Ok(ResponseChunk::Success(Response::Envelope(env))) => {
            Ok((env.key().beacon_block_root.0, env.key().slot))
        }
        Ok(other) => Err(format!("{other:?}")),
        Err(err) => Err(err.to_string()),
    }
}
fn curl(url: &str, accept: &str) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("curl")
        .args(["-sf", "-H", &format!("Accept: {accept}"), url])
        .output()
        .map_err(|e| e.to_string())?;
    out.status
        .success()
        .then_some(out.stdout)
        .ok_or_else(|| format!("curl {url}"))
}
fn header(api: &str, id: &str) -> Result<(String, String, u64), String> {
    let v: serde_json::Value = serde_json::from_slice(&curl(
        &format!("{api}/eth/v1/beacon/headers/{id}"),
        "application/json",
    )?)
    .map_err(|e| e.to_string())?;
    let msg = &v["data"]["header"]["message"];
    Ok((
        v["data"]["root"].as_str().ok_or("root")?.into(),
        msg["parent_root"].as_str().ok_or("parent")?.into(),
        msg["slot"]
            .as_str()
            .ok_or("slot")?
            .parse()
            .map_err(|_| "slot")?,
    ))
}
fn walk(api: &str, stop: impl Fn(&str) -> bool) -> Result<Vec<String>, String> {
    let (mut root, _, _) = header(api, "head")?;
    let mut chain = Vec::new();
    while !stop(&root) {
        let (_, parent, slot) = header(api, &root)?;
        chain.push(root);
        if slot == 0 {
            break;
        }
        root = parent;
    }
    chain.reverse();
    Ok(chain)
}
fn columns(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let first = u32::from_le_bytes(
        bytes
            .get(..4)
            .ok_or("columns")?
            .try_into()
            .map_err(|_| "columns")?,
    ) as usize;
    if first < 4 || !first.is_multiple_of(4) || first > bytes.len() {
        return Err("columns".into());
    }
    let mut offs: Vec<usize> = bytes[..first]
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap_or([0; 4])) as usize)
        .collect();
    offs.push(bytes.len());
    offs.windows(2)
        .map(|w| {
            let side = bytes.get(w[0]..w[1]).ok_or("columns")?;
            let index = u64::from_le_bytes(
                side.get(..8)
                    .ok_or("column")?
                    .try_into()
                    .map_err(|_| "column")?,
            );
            Ok((
                format!("data_column_sidecar_{}", index % 128),
                side.to_vec(),
            ))
        })
        .collect()
}
fn batch(api: &str, root: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let get = |path: &str| curl(&format!("{api}{path}{root}"), "application/octet-stream");
    let mut out = vec![
        ("beacon_block".into(), get("/eth/v2/beacon/blocks/")?),
        (
            "execution_payload".into(),
            get("/eth/v1/beacon/execution_payload_envelopes/")?,
        ),
    ];
    out.extend(columns(&get(
        "/eth/v1/debug/beacon/data_column_sidecars/",
    )?)?);
    Ok(out)
}
fn our_status(digest: [u8; 4]) -> Result<StatusV2, String> {
    let (head, _, head_slot) = header(OURS, "head")?;
    let (finalized, _, slot) = header(OURS, "finalized")?;
    let root = |hex: &str| {
        parse_hex32(hex)
            .map(Root::from)
            .map_err(|_| "root".to_string())
    };
    Ok(StatusV2 {
        fork_digest: digest,
        finalized_root: root(&finalized)?,
        finalized_epoch: slot / 8,
        head_root: root(&head)?,
        head_slot,
        earliest_available_slot: 0,
    })
}
#[derive(Clone)]
struct Snap(SnappyTransform);
impl gossipsub::DataTransform for Snap {
    fn inbound_transform(&self, raw: gossipsub::RawMessage) -> std::io::Result<gossipsub::Message> {
        let data = self
            .0
            .inbound(raw.topic.as_str(), &raw.data)
            .map_err(invalid)?;
        Ok(gossipsub::Message {
            source: raw.source,
            data,
            sequence_number: raw.sequence_number,
            topic: raw.topic,
        })
    }
    fn outbound_transform(
        &self,
        topic: &gossipsub::TopicHash,
        data: Vec<u8>,
    ) -> std::io::Result<Vec<u8>> {
        self.0.outbound(topic.as_str(), &data).map_err(invalid)
    }
}
fn invalid(err: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}
#[derive(NetworkBehaviour)]
struct Feed {
    gossip: gossipsub::Behaviour<Snap>,
    status: request_response::Behaviour<Codec>,
    ping: request_response::Behaviour<Codec>,
}
fn rpc(protocol: Protocol) -> request_response::Behaviour<Codec> {
    request_response::Behaviour::with_codec(
        Codec,
        [(StreamProtocol::new(protocol.id()), ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}
fn answer(protocol: Protocol, request: &[u8], digest: [u8; 4]) -> Result<Vec<u8>, String> {
    let bytes = match protocol {
        Protocol::PingV1 => match decode_request(protocol, request).map_err(|e| e.to_string())? {
            Request::Ping(ping) => ping.as_ssz_bytes(),
            _ => return Err("ping".into()),
        },
        _ => our_status(digest)?.as_ssz_bytes(),
    };
    encode_success_chunk(None, &bytes).map_err(|e| e.to_string())
}
async fn feed_cmd(mut args: impl Iterator<Item = String>) -> Result<(), ExitCode> {
    let (mut addr, mut apis, mut config, mut gvr) = (None, Vec::new(), None, None);
    while let Some(arg) = args.next() {
        let val = args.next().ok_or(ExitCode::from(64))?;
        match arg.as_str() {
            "--addr" => addr = Some(val),
            "--api" => apis.push(val),
            "--config" => config = Some(val),
            "--gvr" => gvr = Some(val),
            _ => return Err(ExitCode::from(64)),
        }
    }
    if apis.len() != 2 {
        return Err(ExitCode::from(64));
    }
    let addr = addr
        .ok_or(ExitCode::from(64))?
        .parse()
        .map_err(|_| ExitCode::from(64))?;
    let chain = load_config(&config.ok_or(ExitCode::from(64))?)?;
    let gvr = parse_hex32(&gvr.ok_or(ExitCode::from(64))?)?;
    let digest = fork_digest(&chain, &gvr, head_epoch())?;
    feed(addr, apis, digest, chain).await.map_err(|err| {
        eprintln!("{err}");
        ExitCode::from(1)
    })
}
async fn feed(
    addr: Multiaddr,
    apis: Vec<String>,
    digest: [u8; 4],
    chain: ChainConfig,
) -> Result<(), String> {
    let hex = encode(digest);
    let topic = |name: &str| IdentTopic::new(format!("/eth2/{hex}/{name}/ssz_snappy"));
    let caps = TopicCaps::gloas::<consensus_types::Minimal>(&NetworkCaps::from_config(&chain));
    let cfg = gossipsub::ConfigBuilder::default()
        .validation_mode(ValidationMode::Anonymous)
        .message_id_fn(|m: &gossipsub::Message| {
            gossipsub::MessageId::new(&message_id_of_decompressed(m.topic.as_str(), &m.data))
        })
        .heartbeat_interval(Duration::from_millis(700))
        .build()
        .map_err(|e| e.to_string())?;
    let gossip = gossipsub::Behaviour::new_with_transform(
        MessageAuthenticity::Anonymous,
        cfg,
        Snap(SnappyTransform::new(caps)),
    )
    .map_err(|e| e.to_string())?;
    let mut swarm =
        SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_secp256k1())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(|e| e.to_string())?
            .with_behaviour(|_| Feed {
                gossip,
                status: rpc(Protocol::StatusV2),
                ping: rpc(Protocol::PingV1),
            })
            .expect("feed behaviour")
            .build();
    for name in ["beacon_block".to_string(), "execution_payload".to_string()]
        .into_iter()
        .chain((0..128).map(|n| format!("data_column_sidecar_{n}")))
    {
        swarm
            .behaviour_mut()
            .gossip
            .subscribe(&topic(&name))
            .map_err(|e| e.to_string())?;
    }
    swarm.dial(addr).map_err(|e| e.to_string())?;
    let (mut ready, mut done) = (false, HashSet::new());
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    let bytes = encode_request(&Request::Status(our_status(digest)?)).map_err(|e| e.to_string())?;
                    swarm.behaviour_mut().status.send_request(&peer_id, bytes);
                }
                SwarmEvent::Behaviour(FeedEvent::Gossip(gossipsub::Event::Subscribed { .. })) => ready = true,
                SwarmEvent::Behaviour(FeedEvent::Status(request_response::Event::Message {
                    message: request_response::Message::Request { request, channel, .. }, ..
                })) => {
                    let body = answer(Protocol::StatusV2, &request, digest)?;
                    swarm.behaviour_mut().status.send_response(channel, body).map_err(|_| "status")?;
                }
                SwarmEvent::Behaviour(FeedEvent::Ping(request_response::Event::Message {
                    message: request_response::Message::Request { request, channel, .. }, ..
                })) => {
                    let body = answer(Protocol::PingV1, &request, digest)?;
                    swarm.behaviour_mut().ping.send_response(channel, body).map_err(|_| "ping")?;
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => return Err(error.to_string()),
                _ => {}
            },
            _ = tokio::time::sleep(Duration::from_secs(1)), if ready => {
                let (apis, seen) = (apis.clone(), done.clone());
                let (seeded, jobs) = tokio::task::spawn_blocking(move || {
                    let mut done = seen;
                    let ours = |root: &str| curl(&format!("{OURS}/eth/v1/beacon/headers/{root}"), "application/json").is_ok();
                    if done.is_empty() {
                        for api in &apis {
                            for root in walk(api, |root| !ours(root))? { done.insert(root); }
                        }
                    }
                    let mut jobs = Vec::new();
                    for api in &apis {
                        for root in walk(api, |root| done.contains(root))? {
                            if let Ok(batch) = batch(api, &root) { jobs.push((root, batch)); }
                        }
                    }
                    Ok::<_, String>((done, jobs))
                }).await.map_err(|e| e.to_string())??;
                done = seeded;
                for (root, batch) in jobs {
                    let (mut envelope, mut ok) = (false, true);
                    for (name, ssz) in batch {
                        if !may_publish(&name, curl(&format!("{OURS}/eth/v1/beacon/headers/{root}"), "application/json").is_ok()) { ok = false; break; }
                        if !publish_ok(swarm.behaviour_mut().gossip.publish(topic(&name), ssz)) { ok = false; break; }
                        envelope |= name == "execution_payload";
                    }
                    if ok && root_is_done(curl(&format!("{OURS}/eth/v1/beacon/headers/{root}"), "application/json").is_ok(), envelope) { done.insert(root); }
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const GVR: &str = "d1ec305b97bf6336571c2348e4a8bf173684b0cdb7e55f7e6554d51f8478b5a3";
    const CONFIG: &str = "PRESET_BASE: 'minimal'\nCONFIG_NAME: 'testnet'\nGENESIS_FORK_VERSION: 0x10000038\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_VERSION: 0x70000038\nFULU_FORK_EPOCH: 0\nGLOAS_FORK_VERSION: 0x80000038\nGLOAS_FORK_EPOCH: 0\nSLOT_DURATION_MS: 6000\nMAX_PAYLOAD_SIZE: 10485760\nMAX_BLOBS_PER_BLOCK_ELECTRA: 9\nBLOB_SCHEDULE:\n  - EPOCH: 0\n    MAX_BLOBS_PER_BLOCK: 21\n";
    #[test]
    fn the_recorded_devnet_digest_uses_the_blob_schedule() {
        let chain = ChainConfig::from_devnet_yaml(CONFIG.as_bytes()).expect("config");
        let digest = fork_digest(&chain, &parse_hex32(GVR).unwrap(), 0).unwrap();
        // The recorded genesis with 21 blobs has digest 0x6c29705f, not 0x450757b9.
        assert_eq!(digest, [0x6c, 0x29, 0x70, 0x5f]);
        assert_ne!(digest, [0x45, 0x07, 0x57, 0xb9]);
    }
    #[test]
    fn the_feeder_waits_for_the_block_before_the_envelope() {
        // The feeder publishes the block first and waits until our node serves it.
        assert!(may_publish("beacon_block", false));
        assert!(!may_publish("execution_payload", false));
        assert!(may_publish("execution_payload", true));
        // The feeder marks the root done only after the block is visible and the envelope is published.
        assert!(!root_is_done(false, true));
        assert!(!root_is_done(true, false));
        assert!(root_is_done(true, true));
        // A duplicate publish does not stop the envelope or the columns.
        assert!(publish_ok(Err(PublishError::Duplicate)));
    }
}

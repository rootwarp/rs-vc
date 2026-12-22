//! Sign and publish a second block of one slot for the exit-7 harness.
//! Stock VCs do not equivocate. The helper reads the parent `state_root`,
//! varies graffiti until the second root is larger, signs, and gossips.

use consensus_types::caps::NetworkCaps;
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{BLSPubkey, Epoch, Root};
use consensus_types::Minimal;
use crypto::eip2333::derive_key_from_path;
use crypto::mnemonic::{mnemonic_to_seed, validate_mnemonic};
use crypto::{compute_domain, compute_signing_root, SecretKey, DOMAIN_BEACON_PROPOSER};
use crypto_bls::{eth_aggregate_pubkeys, eth_fast_aggregate_verify, verify, PublicKey, Signature};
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
use p2p_wire::rpc::codec::{decode_request, encode_request, encode_success_chunk};
use p2p_wire::rpc::messages::StatusV2;
use p2p_wire::rpc::protocols::{Protocol, Request};
use sha2::{Digest, Sha256};
use ssz::{Decode, Encode};
use state_transition::per_block::{process_block_with, BlockContext};
use state_transition::per_slot::process_slots;
use state_transition::{
    state_root, AggregationError, BackendError, BlobSchedule, BlsContext, PubkeyAggregator,
    SignatureBackend, SignatureSet, SignerRef,
};
use std::env;
use std::fs;
use std::process::{Command, ExitCode};
use std::time::Duration;
use tree_hash::TreeHash;

const MNEMONIC: &str = "giant issue aisle success illegal bike spike question tent bar rely arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky have athlete";
const KEYS: u32 = 128;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let name = args
        .next()
        .ok_or("usage: exit7-equivocate SCENARIO SLOT --api URL --config YAML --addr MULTIADDR")?;
    let slot: u64 = args
        .next()
        .ok_or("missing slot")?
        .parse()
        .map_err(|_| "slot")?;
    let mut api = env::var("EXIT7_API").unwrap_or_default();
    let mut config_path = env::var("EXIT7_CONFIG").unwrap_or_default();
    let mut addr = env::var("EXIT7_ADDR").unwrap_or_default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--api" => api = args.next().ok_or("--api")?,
            "--config" => config_path = args.next().ok_or("--config")?,
            "--addr" => addr = args.next().ok_or("--addr")?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if api.is_empty() || config_path.is_empty() || addr.is_empty() {
        return Err("need --api, --config and --addr".into());
    }
    if name != "equivocation" && name != "boost_manipulation" {
        return Err(format!("unknown scenario {name}"));
    }
    publish_second(&api, &config_path, &addr, slot)
}

fn publish_second(api: &str, config_path: &str, addr: &str, slot: u64) -> Result<(), String> {
    let yaml = fs::read(config_path).map_err(|e| e.to_string())?;
    let sha: [u8; 32] = Sha256::digest(&yaml).into();
    let config = ChainConfig::from_yaml(&yaml, &sha).map_err(|e| e.to_string())?;
    if config.preset_base() != "minimal" {
        return Err("exit7-equivocate needs the minimal preset".into());
    }
    let first = get_ssz(&format!("{api}/eth/v2/beacon/blocks/{slot}"))?;
    let signed =
        SignedBeaconBlock::<Minimal>::from_ssz_bytes(&first).map_err(|e| format!("{e:?}"))?;
    let parent = format!("0x{}", encode(signed.message.parent_root.as_slice()));
    let header = get_json(&format!("{api}/eth/v1/beacon/headers/{parent}"))?;
    let state_root_hex = json_str(&header, "state_root")?;
    let state_ssz = get_ssz(&format!(
        "{api}/eth/v2/debug/beacon/states/{state_root_hex}"
    ))?;
    let mut state =
        BeaconState::<Minimal>::from_ssz_bytes(&state_ssz).map_err(|e| format!("{e:?}"))?;
    let keys = StateKeys::new(&state);
    let blobs = Blobs(&config);
    let capella = config.capella_fork_version().map_err(|e| e.to_string())?;
    let bls = BlsContext {
        backend: &keys,
        aggregator: &Aggregator,
        genesis_fork_version: config.genesis_fork_version(),
        capella_fork_version: capella,
        blob_schedule: &blobs,
    };
    if state.slot < signed.message.slot {
        process_slots(&mut state, signed.message.slot, &bls).map_err(|e| e.to_string())?;
    }
    let out = larger_second(&signed, &state, &keys, &blobs, &config)?;
    let genesis = get_json(&format!("{api}/eth/v1/beacon/genesis"))?;
    let gvr = parse_hex32(&json_str(&genesis, "genesis_validators_root")?)?;
    let digest =
        compute_fork_digest(&config, &gvr, signed.message.slot / 8).map_err(|e| e.to_string())?;
    let second = format!("0x{}", encode(out.message.tree_hash_root().as_slice()));
    tokio::runtime::Runtime::new()
        .map_err(|e| e.to_string())?
        .block_on(gossip_block(
            addr,
            api,
            &config,
            digest,
            slot,
            &second,
            out.as_ssz_bytes(),
        ))?;
    println!("published second block of slot {slot}");
    Ok(())
}

fn larger_second(
    signed: &SignedBeaconBlock<Minimal>,
    start: &BeaconState<Minimal>,
    keys: &StateKeys,
    blobs: &Blobs<'_>,
    config: &ChainConfig,
) -> Result<SignedBeaconBlock<Minimal>, String> {
    let first_root = signed.message.tree_hash_root();
    let epoch = state_transition::accessors::get_current_epoch(start);
    let sk = proposer_key(signed.message.proposer_index, start)?;
    let domain = compute_domain(
        DOMAIN_BEACON_PROPOSER,
        start.fork.current_version,
        start.genesis_validators_root.0,
    );
    for n in 0..=255u8 {
        if n == signed.message.body.graffiti[31] {
            continue;
        }
        let (mut state, mut block) = (start.clone(), signed.message.clone());
        block.body.graffiti[31] = n;
        let mut ctx = BlockContext::default();
        ctx.set_deposit_verdicts(keys, config.genesis_fork_version());
        ctx.set_max_blobs_per_block(epoch, blobs.max_blobs_per_block(epoch));
        process_block_with(&mut state, &block, &mut ctx).map_err(|e| e.to_string())?;
        block.state_root = state_root(&mut state).map_err(|e| e.to_string())?;
        if block.tree_hash_root() > first_root {
            let signature = sk.sign(compute_signing_root(&block, domain).as_slice());
            return Ok(SignedBeaconBlock {
                message: block,
                signature: signature.to_bytes(),
            });
        }
    }
    Err("no graffiti makes the second root larger than the first".into())
}
fn proposer_key(index: u64, state: &BeaconState<Minimal>) -> Result<SecretKey, String> {
    let mnemonic = validate_mnemonic(MNEMONIC).map_err(|e| e.to_string())?;
    let seed = mnemonic_to_seed(&mnemonic, "");
    let want = state
        .validators
        .get(index as usize)
        .ok_or("proposer index")?
        .pubkey;
    for i in 0..KEYS {
        let sk = derive_key_from_path(seed.as_ref(), &format!("m/12381/3600/{i}/0/0"))
            .map_err(|e| e.to_string())?;
        if sk.public_key().to_bytes() == want {
            return Ok(sk);
        }
    }
    Err("proposer key is not in the harness mnemonic".into())
}

fn curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("curl")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    out.status
        .success()
        .then_some(out.stdout)
        .ok_or_else(|| format!("curl {} failed", args[args.len() - 1]))
}

fn get_json(url: &str) -> Result<String, String> {
    String::from_utf8(curl(&["-sf", url])?).map_err(|e| e.to_string())
}

fn get_ssz(url: &str) -> Result<Vec<u8>, String> {
    curl(&["-sf", "-H", "Accept: application/octet-stream", url])
}

fn json_str(text: &str, key: &str) -> Result<String, String> {
    let rest = text.split(&format!("\"{key}\":")).nth(1).ok_or(key)?;
    let start = rest.find('"').ok_or(key)? + 1;
    let end = rest[start..].find('"').ok_or(key)?;
    Ok(rest[start..start + end].to_string())
}

fn parse_hex32(raw: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    decode_to_slice(raw.strip_prefix("0x").unwrap_or(raw), &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn invalid(err: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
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
fn status_of(api: &str, digest: [u8; 4]) -> Result<StatusV2, String> {
    let head = get_json(&format!("{api}/eth/v1/beacon/headers/head"))?;
    let fin = get_json(&format!("{api}/eth/v1/beacon/headers/finalized"))?;
    let slot = |text: &str| {
        json_str(text, "slot")?
            .parse::<u64>()
            .map_err(|_| "slot".to_string())
    };
    Ok(StatusV2 {
        fork_digest: digest,
        finalized_root: Root::from(parse_hex32(&json_str(&fin, "root")?)?),
        finalized_epoch: slot(&fin)? / 8,
        head_root: Root::from(parse_hex32(&json_str(&head, "root")?)?),
        head_slot: slot(&head)?,
        earliest_available_slot: 0,
    })
}
fn answer(
    protocol: Protocol,
    request: &[u8],
    api: &str,
    digest: [u8; 4],
) -> Result<Vec<u8>, String> {
    let bytes = match decode_request(protocol, request).map_err(|e| e.to_string())? {
        Request::Ping(ping) => ping.as_ssz_bytes(),
        Request::Status(_) => status_of(api, digest)?.as_ssz_bytes(),
        _ => return Err("rpc".into()),
    };
    encode_success_chunk(None, &bytes).map_err(|e| e.to_string())
}
fn api_has_root(api: &str, slot: u64, root: &str) -> bool {
    get_json(&format!("{api}/eth/v1/beacon/headers?slot={slot}"))
        .map(|text| text.contains(root))
        .unwrap_or(false)
}
async fn gossip_block(
    addr: &str,
    api: &str,
    chain: &ChainConfig,
    digest: [u8; 4],
    slot: u64,
    second: &str,
    ssz: Vec<u8>,
) -> Result<(), String> {
    let addr: Multiaddr = addr.parse().map_err(|e| format!("addr: {e}"))?;
    let topic = IdentTopic::new(format!("/eth2/{}/beacon_block/ssz_snappy", encode(digest)));
    let caps = TopicCaps::gloas::<Minimal>(&NetworkCaps::from_config(chain));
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
                (
                    libp2p::yamux::Config::default,
                    libp2p_mplex::Config::default,
                ),
            )
            .map_err(|e| e.to_string())?
            .with_behaviour(|_| Feed {
                gossip,
                status: rpc(Protocol::StatusV2),
                ping: rpc(Protocol::PingV1),
            })
            .expect("gossip behaviour")
            .build();
    swarm
        .behaviour_mut()
        .gossip
        .subscribe(&topic)
        .map_err(|e| e.to_string())?;
    swarm.dial(addr).map_err(|e| e.to_string())?;
    let (mut ready, mut published, deadline) = (
        false,
        false,
        tokio::time::Instant::now() + Duration::from_secs(12),
    );
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    let bytes = encode_request(&Request::Status(status_of(api, digest)?)).map_err(|e| e.to_string())?;
                    swarm.behaviour_mut().status.send_request(&peer_id, bytes);
                }
                SwarmEvent::Behaviour(FeedEvent::Gossip(gossipsub::Event::Subscribed { .. })) => ready = true,
                SwarmEvent::Behaviour(FeedEvent::Status(request_response::Event::Message { message: request_response::Message::Request { request, channel, .. }, .. })) => {
                    swarm.behaviour_mut().status.send_response(channel, answer(Protocol::StatusV2, &request, api, digest)?).map_err(|_| "status")?;
                }
                SwarmEvent::Behaviour(FeedEvent::Ping(request_response::Event::Message { message: request_response::Message::Request { request, channel, .. }, .. })) => {
                    swarm.behaviour_mut().ping.send_response(channel, answer(Protocol::PingV1, &request, api, digest)?).map_err(|_| "ping")?;
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => return Err(error.to_string()),
                _ => {}
            },
            _ = tokio::time::sleep(Duration::from_millis(200)), if ready && !published => match swarm.behaviour_mut().gossip.publish(topic.clone(), ssz.clone()) {
                Ok(_) | Err(PublishError::Duplicate) => published = true,
                Err(PublishError::NoPeersSubscribedToTopic) => {}
                Err(err) => return Err(err.to_string()),
            },
            _ = tokio::time::sleep(Duration::from_millis(200)), if published => if api_has_root(api, slot, second) { return Ok(()); },
            _ = tokio::time::sleep_until(deadline) => return Err(if published { "the second root did not appear on the API".into() } else { "gossip publish timed out".into() }),
        }
    }
}

struct Blobs<'a>(&'a ChainConfig);
impl BlobSchedule for Blobs<'_> {
    fn max_blobs_per_block(&self, epoch: Epoch) -> u64 {
        self.0.get_blob_parameters(epoch).max_blobs_per_block
    }
}

struct Aggregator;
impl PubkeyAggregator for Aggregator {
    fn aggregate_pubkeys(&self, pubkeys: &[BLSPubkey]) -> Result<BLSPubkey, AggregationError> {
        let keys: Result<Vec<_>, _> = pubkeys
            .iter()
            .map(|raw| {
                PublicKey::from_validated_bytes(raw).map_err(|e| AggregationError(e.to_string()))
            })
            .collect();
        let keys = keys?;
        let refs: Vec<&PublicKey> = keys.iter().collect();
        eth_aggregate_pubkeys(&refs)
            .map(|sum| sum.to_bytes())
            .map_err(|e| AggregationError(e.to_string()))
    }
}

struct StateKeys {
    validators: Vec<BLSPubkey>,
    builders: Vec<BLSPubkey>,
}
impl StateKeys {
    fn new(state: &BeaconState<Minimal>) -> Self {
        Self {
            validators: state.validators.iter().map(|v| v.pubkey).collect(),
            builders: state.builders.iter().map(|b| b.pubkey).collect(),
        }
    }
    fn lookup(&self, signer: &SignerRef) -> Result<BLSPubkey, BackendError> {
        let found = match signer {
            SignerRef::Validator(index) => self.validators.get(*index as usize).copied(),
            SignerRef::Builder { index, .. } => self.builders.get(*index as usize).copied(),
            SignerRef::Inline(key) => Some(*key),
        };
        found.ok_or_else(|| BackendError(format!("unknown signer {signer:?}")))
    }
    fn verify_one(&self, set: &SignatureSet) -> Result<bool, BackendError> {
        let mut keys = Vec::with_capacity(set.signers().len());
        for signer in set.signers() {
            match PublicKey::from_validated_bytes(&self.lookup(signer)?) {
                Ok(key) => keys.push(key),
                Err(_) => return Ok(false),
            }
        }
        let Ok(signature) = Signature::from_validated_bytes(set.signature()) else {
            return Ok(false);
        };
        let message = set.signing_root();
        Ok(match keys.as_slice() {
            [key] => verify(key, message.as_slice(), &signature),
            many => eth_fast_aggregate_verify(
                &many.iter().collect::<Vec<_>>(),
                message.as_slice(),
                &signature,
            ),
        })
    }
}
impl SignatureBackend for StateKeys {
    fn verify_signature_sets(&self, sets: &[SignatureSet]) -> Result<bool, BackendError> {
        for set in sets {
            if !self.verify_one(set)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

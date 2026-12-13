//! Three in-process DVT nodes start from stopped and complete threshold signatures.

#![cfg(feature = "dvt")]
#![allow(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bls12_381_plus::{ff::Field, Scalar};
use signer_server::backend::dvt::{DvtSigner, PartialSignDuty, PeerRequester};
use signer_server::commands::split_key::{execute, SplitKeyArgs};
use signer_server::config::{Backend, DvtAllowedDuties, HttpTlsMode, ResolvedConfig};
use signer_server::dvt::bridge::scalar_to_blst_sk;
use signer_server::dvt::peer_client::{GrpcPeerRequester, PeerConnectInfo};
use signer_server::dvt::types::{load_shares, ShareInfo, ShareMetadata};
use signer_server::metrics::SignerMetrics;
use signer_server::proto::signer_v2::peer_signer_service_server::{
    PeerSignerService, PeerSignerServiceServer,
};
use signer_server::proto::signer_v2::signer_service_client::SignerServiceClient;
use signer_server::proto::signer_v2::{
    self as v2, Duty, ForkInfo, GetStatusRequest, PartialSignAttestationDataRequest,
    PartialSignBeaconBlockRequest, PartialSignBlockHeaderRequest,
    PartialSignPayloadAttestationRequest, PartialSignResponse, PartialSignRootRequest,
    PartialSignSyncCommitteeRequest,
};
use signer_server::server::run_with_grpc_listener;
use signer_server::ServerError;
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tree_hash::TreeHash;
use zeroize::Zeroizing;

const SHARE_PASSWORD: &str = "share-pw";

fn allow_insecure() {
    unsafe {
        std::env::set_var("RVC_SIGNER_ALLOW_INSECURE", "true");
        std::env::set_var("RVC_ALLOW_INSECURE", "true");
    }
}

fn peer_ready_sample(metrics: &SignerMetrics, peer: &str) -> Option<i64> {
    let text = String::from_utf8(metrics.encode().expect("encode metrics")).expect("utf8");
    assert!(text.ends_with("# EOF\n"), "{text}");
    let series = format!("rvc_dvt_peer_ready{{peer=\"{peer}\"}} ");
    let sample = text.lines().find_map(|line| line.strip_prefix(&series)?.parse().ok());
    if sample.is_some() {
        assert!(text.contains("# TYPE rvc_dvt_peer_ready gauge\n"), "{text}");
    }
    sample
}

struct Running {
    listen: SocketAddr,
    shutdown: CancellationToken,
    /// `None` after `Cluster::stop_node` joined it.
    handle: Option<JoinHandle<Result<(), ServerError>>>,
}

fn node_config(
    keystore_dir: PathBuf,
    password_file: PathBuf,
    data_dir: PathBuf,
    allow_list: PathBuf,
    listen: SocketAddr,
    peers: Vec<String>,
    index: u64,
) -> ResolvedConfig {
    ResolvedConfig {
        listen_address: listen.to_string(),
        keystore_dir,
        password_file: Some(password_file),
        backend: Backend::Dvt,
        dry_run: false,
        tls_cert: None,
        tls_key: None,
        tls_ca_cert: None,
        reload_interval_secs: 0,
        enable_hot_reload: false,
        dvt_peers: peers,
        dvt_threshold: Some(2),
        dvt_index: Some(index),
        dvt_timeout_ms: 2_000,
        dvt_allowed_duties: DvtAllowedDuties::default(),
        http_enabled: false,
        http_listen_address: "127.0.0.1:0".to_string(),
        http_tls_mode: HttpTlsMode::Mtls,
        http_tls_cert: None,
        http_tls_key: None,
        http_tls_ca_cert: None,
        genesis_fork_version: eth_types::NetworkPreset::mainnet().genesis_fork_version,
        genesis_validators_root: None,
        insecure: true,
        data_dir: Some(data_dir),
        disable_slashing_protection: false,
        init_slashing_db: true,
        group_commit_batch_size: None,
        group_commit_wait_to_fill_ms: None,
        gloas_fork_epoch: u64::MAX,
        metrics_address: "127.0.0.1:0".to_string(),
        enable_log_reload: false,
        allowed_client_cns: None,
        dvt_allowed_peers: Some(allow_list),
    }
}

/// The test binds each listener first, so a TCP connect succeeds from the
/// backlog before the node serves. Only a gRPC answer shows that it serves.
async fn answers_get_status(listen: SocketAddr) {
    loop {
        if let Ok(mut client) = SignerServiceClient::connect(format!("http://{listen}")).await {
            if client.get_status(GetStatusRequest {}).await.is_ok() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_serving(node: &mut Running) {
    let bound = Duration::from_secs(20);
    let listen = node.listen;
    tokio::select! {
        joined = node.handle.as_mut().expect("node is running") => {
            let result = joined.expect("run task panicked");
            panic!("startup exited before {listen} served: {result:?}");
        }
        () = answers_get_status(listen) => {}
        () = tokio::time::sleep(bound) => {
            panic!("gRPC listener {listen} did not answer GetStatus within {bound:?}");
        }
    }
}

fn sync_duty(fork_version: [u8; 4], gvr: [u8; 32], beacon_block_root: [u8; 32]) -> PartialSignDuty {
    PartialSignDuty::SyncCommittee {
        fork_info: ForkInfo {
            previous_version: vec![0, 0, 0, 0],
            current_version: fork_version.to_vec(),
            epoch: 0,
            genesis_validators_root: gvr.to_vec(),
        },
        slot: 1,
        beacon_block_root: beacon_block_root.to_vec(),
        fork_id: 4,
    }
}

struct Cluster {
    _tmp: TempDir,
    nodes: Vec<Running>,
    listens: Vec<SocketAddr>,
    loaded: Vec<ShareInfo>,
    secret_key: crypto::SecretKey,
}

fn share_dir(tmp: &TempDir, index: u64) -> PathBuf {
    tmp.path().join("shares").join(format!("share-{index}"))
}

/// The nodes decrypt their shares one after another on the test thread, inside the bound
/// of `wait_serving`. In a debug build under CPU load, the production KDF exceeds it.
fn encrypt_with_cheap_kdf(secret_key: &crypto::SecretKey) -> crypto::Keystore {
    let kdf = crypto::EncryptionKdf::scrypt_cheap_for_tests();
    crypto::Keystore::encrypt(secret_key, SHARE_PASSWORD.as_bytes(), "", kdf)
        .expect("encrypt share")
}

/// Writes the files of `split-key` for a new key, without its production KDF.
fn write_cheap_shares(tmp: &TempDir) -> crypto::SecretKey {
    let key = |scalar: Scalar| {
        let sk = scalar_to_blst_sk(&scalar).expect("scalar is not zero");
        crypto::SecretKey::from_bytes(&sk.to_bytes()).expect("secret key")
    };
    let (secret, slope) = (Scalar::random(rand::rngs::OsRng), Scalar::random(rand::rngs::OsRng));
    let secret_key = key(secret);
    for index in 1..=3 {
        let mut keystore = encrypt_with_cheap_kdf(&key(secret + slope * Scalar::from(index)));
        keystore.description = Some("shamir-share".to_string());
        keystore.pubkey = Some(hex::encode(secret_key.public_key().to_bytes()));
        let meta = ShareMetadata { threshold: 2, total: 3, index };
        let dir = share_dir(tmp, index);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keystore.json"), keystore.to_json().unwrap()).unwrap();
        std::fs::write(dir.join("share-meta.json"), serde_json::to_string(&meta).unwrap()).unwrap();
    }
    secret_key
}

/// Replaces only the `crypto` section of a keystore that `split-key` wrote.
fn reencrypt_with_cheap_kdf(path: &Path) {
    let mut keystore = crypto::Keystore::from_file(path).expect("read share");
    let secret_key = keystore.decrypt(SHARE_PASSWORD.as_bytes()).expect("decrypt share");
    keystore.crypto = encrypt_with_cheap_kdf(&secret_key).crypto.clone();
    std::fs::write(path, keystore.to_json().unwrap()).unwrap();
}

/// Three nodes with threshold 2, each with its own slashing database.
async fn start_cluster() -> Cluster {
    start_cluster_with(Default::default()).await
}

async fn start_cluster_with(allowed_duties: [DvtAllowedDuties; 3]) -> Cluster {
    let tmp = TempDir::new().unwrap();
    let secret_key = write_cheap_shares(&tmp);
    start_nodes(tmp, secret_key, allowed_duties).await
}

/// Like [`start_cluster`], with the shares that `split-key` wrote.
async fn start_cluster_from_split_key() -> Cluster {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src-keys");
    std::fs::create_dir(&src).unwrap();
    let fixture = crypto::test_utils::create_test_keystore(&src, "src-pw", None);
    execute(SplitKeyArgs {
        keystore: fixture.path.clone(),
        password: Zeroizing::new("src-pw".to_string()),
        threshold: 2,
        shares: 3,
        output_dir: tmp.path().join("shares"),
        output_password: Zeroizing::new(SHARE_PASSWORD.to_string()),
    })
    .expect("split key");
    std::thread::scope(|scope| {
        for index in 1..=3 {
            let path = share_dir(&tmp, index).join("keystore.json");
            scope.spawn(move || reencrypt_with_cheap_kdf(&path));
        }
    });
    start_nodes(tmp, fixture.secret_key, Default::default()).await
}

async fn start_nodes(
    tmp: TempDir,
    secret_key: crypto::SecretKey,
    allowed_duties: [DvtAllowedDuties; 3],
) -> Cluster {
    allow_insecure();
    let password = Zeroizing::new(SHARE_PASSWORD.to_string());
    let share_dirs: Vec<PathBuf> = (1..=3).map(|i| share_dir(&tmp, i)).collect();
    let loaded: Vec<_> = share_dirs
        .iter()
        .map(|dir| {
            let mut shares = load_shares(dir, &password).expect("load share");
            assert_eq!(shares.len(), 1, "one share per node dir {}", dir.display());
            shares.pop().unwrap()
        })
        .collect();
    let aggregate_pubkey = secret_key.public_key().to_bytes();
    assert!(loaded.iter().all(|s| s.aggregate_pubkey == aggregate_pubkey));
    assert_eq!(loaded[0].threshold, 2);

    let password_file = tmp.path().join("password.txt");
    std::fs::write(&password_file, SHARE_PASSWORD).unwrap();
    let allow_list = tmp.path().join("dvt-allowed-peers.toml");
    // Insecure dials have no client cert, so every peer CN is "unknown".
    // The entry authorizes the coordinator's share index.
    std::fs::write(
        &allow_list,
        format!("[[peer]]\npeer_cn = \"unknown\"\nshare_index = {}\n", loaded[0].index),
    )
    .unwrap();

    let mut grpc_listeners = Vec::new();
    for _ in 0..3 {
        grpc_listeners.push(tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind gRPC"));
    }
    let listens: Vec<SocketAddr> =
        grpc_listeners.iter().map(|l| l.local_addr().expect("gRPC local_addr")).collect();
    let mut nodes = Vec::new();
    for ((i, dir), grpc) in share_dirs.iter().enumerate().zip(grpc_listeners) {
        let peers: Vec<String> = listens
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, addr)| addr.to_string())
            .collect();
        let data_dir = tmp.path().join(format!("data-{i}"));
        std::fs::create_dir(&data_dir).unwrap();
        let mut cfg = node_config(
            dir.clone(),
            password_file.clone(),
            data_dir,
            allow_list.clone(),
            listens[i],
            peers,
            loaded[i].index,
        );
        cfg.dvt_allowed_duties = allowed_duties[i].clone();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let handle = tokio::spawn(async move { run_with_grpc_listener(cfg, grpc, token).await });
        nodes.push(Running { listen: listens[i], shutdown, handle: Some(handle) });
    }
    for node in &mut nodes {
        wait_serving(node).await;
    }
    Cluster { _tmp: tmp, nodes, listens, loaded, secret_key }
}

impl Cluster {
    async fn client(&self) -> SignerServiceClient<tonic::transport::Channel> {
        SignerServiceClient::connect(format!("http://{}", self.listens[0])).await.expect("connect")
    }

    /// What one key with the whole secret signs for `root`.
    fn signature(&self, root: &str) -> Vec<u8> {
        self.secret_key.sign(&root32(root)).to_bytes().to_vec()
    }

    /// Stops node `i` and waits until its `run` returned and closed its listener.
    async fn stop_node(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        node.shutdown.cancel();
        join_stopped(node.handle.take().expect("node is running")).await;
    }

    async fn stop(self) {
        for node in &self.nodes {
            node.shutdown.cancel();
        }
        for handle in self.nodes.into_iter().filter_map(|node| node.handle) {
            join_stopped(handle).await;
        }
    }
}

async fn join_stopped(handle: JoinHandle<Result<(), ServerError>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("shutdown hung")
        .expect("run task panicked");
    assert!(result.is_ok(), "server failed after serving: {result:?}");
}

#[tokio::test]
async fn three_nodes_threshold_two_start_from_cold_and_sign() {
    let mut cluster = start_cluster_from_split_key().await;
    let fork_version = [0x01, 0x00, 0x00, 0x00];
    let gvr = [0x11; 32];
    let beacon_block_root = [0xAB; 32];
    let domain = crypto::compute_domain(eth_types::DOMAIN_SYNC_COMMITTEE, fork_version, gvr);
    let signing_root = crypto::compute_signing_root(&beacon_block_root, domain);
    let duty = sync_duty(fork_version, gvr, beacon_block_root);
    let peer_addrs: Vec<String> = cluster.listens[1..].iter().map(ToString::to_string).collect();
    let infos: Vec<PeerConnectInfo> = peer_addrs
        .iter()
        .map(|addr| PeerConnectInfo { addr: addr.clone(), sni_cn: String::new() })
        .collect();
    let requester = GrpcPeerRequester::connect(
        &infos,
        None,
        Duration::from_secs(5),
        Duration::from_secs(2),
        Arc::new(SignerMetrics::new().dvt),
    )
    .await
    .expect("lazy connect");
    let coord = cluster.loaded.remove(0);
    let coord_index = coord.index;
    let pubkey = coord.aggregate_pubkey;
    let signer = DvtSigner::new(
        vec![coord],
        coord_index,
        peer_addrs,
        Some(Arc::new(requester) as Arc<dyn PeerRequester>),
        Duration::from_secs(5),
    );

    let started = Instant::now();
    let sig = loop {
        match signer.sign_with_duty(&signing_root, &pubkey, &duty).await {
            Ok(sig) => break sig,
            Err(err) => {
                let msg = err.to_string();
                let retryable = msg.contains("RPC failed")
                    || msg.contains("timed out")
                    || msg.contains("connect");
                if !retryable || started.elapsed() > Duration::from_secs(8) {
                    panic!("threshold signature failed: {msg}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    assert_eq!(sig, cluster.secret_key.sign(&signing_root).to_bytes());

    cluster.stop().await;
}

fn root32(hex: &str) -> [u8; 32] {
    hex::decode(hex.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

fn fork(current_version: [u8; 4], genesis_validators_root: &[u8; 32]) -> Option<ForkInfo> {
    Some(ForkInfo {
        previous_version: current_version.to_vec(),
        current_version: current_version.to_vec(),
        epoch: 0,
        genesis_validators_root: genesis_validators_root.to_vec(),
    })
}

/// Fork of the `KAT_DUTY_*` roots.
fn duty_fork() -> Option<ForkInfo> {
    let gvr = root32("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
    fork([4, 0, 0, 0], &gvr)
}

fn header(slot: u64, body_root: &str) -> Option<v2::BeaconBlockHeader> {
    Some(v2::BeaconBlockHeader {
        slot,
        proposer_index: 42,
        parent_root: vec![0x11; 32],
        state_root: vec![0x22; 32],
        body_root: root32(body_root).to_vec(),
    })
}

/// Fields of `SPEC_GLOAS_PROPOSERPREFERENCES_ROOT`, whose fee recipient is `0x44..`.
fn preferences(fee_recipient: u8) -> v2::ProposerPreferencesDuty {
    v2::ProposerPreferencesDuty {
        dependent_root: vec![0x33; 32],
        proposal_slot: 32,
        validator_index: 3,
        fee_recipient: vec![fee_recipient; 20],
        target_gas_limit: 36_000_000,
    }
}

/// #1127: no request of the v2 `SignerService` may stop at the raw-root refusal.
#[tokio::test]
async fn every_signer_request_gets_a_threshold_signature() {
    use rvc_spec_vectors::{
        builder_request_auth_kat as auth, gloas_signing_kat as gloas, spec_kat as kat,
    };

    let allowed =
        DvtAllowedDuties { voluntary_exits: true, fee_recipients: vec![[0xab; 20], [0x44; 20]] };
    let cluster = start_cluster_with(std::array::from_fn(|_| allowed.clone())).await;
    let mut c = cluster.client().await;
    let pubkey = cluster.loaded[0].aggregate_pubkey.to_vec();
    let check = |name: &str,
                 response: Result<tonic::Response<v2::SignResponse>, tonic::Status>,
                 root: &str| {
        let response = response.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(response.into_inner().signature, cluster.signature(root), "{name}");
    };
    macro_rules! sign {
        ($rpc:ident, $root:expr, $request:ident { $($field:ident : $value:expr),+ $(,)? }) => {
            check(
                stringify!($rpc),
                c.$rpc(v2::$request { pubkey: pubkey.clone(), $($field: $value),+ }).await,
                $root,
            )
        };
    }

    let block = eth_types::external_vector_deneb_block();
    let blinded = eth_types::external_vector_deneb_blinded_block();
    let body_root = eth_types::EXTERNAL_DENEB_BODY_ROOT_HEX;
    let block_kat = kat::KAT_DUTY_BLOCK_SIGNING_ROOT;
    sign!(
        sign_beacon_block,
        block_kat,
        SignBeaconBlockRequest {
            fork_info: duty_fork(),
            block_ssz: eth_types::encode_beacon_block_ssz(&block, 4),
            fork_id: 4,
        }
    );
    sign!(
        sign_blinded_beacon_block,
        block_kat,
        SignBlindedBeaconBlockRequest {
            fork_info: duty_fork(),
            block_ssz: eth_types::encode_blinded_beacon_block_ssz(&blinded, 4),
            fork_id: 4,
        }
    );
    sign!(
        sign_block_header,
        block_kat,
        SignBlockHeaderRequest {
            fork_info: duty_fork(),
            header: header(3_000_000, body_root),
            fork_id: 4,
        }
    );

    let checkpoint = |epoch, byte| Some(v2::Checkpoint { epoch, root: vec![byte; 32] });
    let attestation_kat =
        hex::encode(crypto::test_utils::KAT_ATTESTATION_SIGNING_ROOT_ELECTRA_BOUNDARY);
    sign!(
        sign_attestation_data,
        &attestation_kat,
        SignAttestationDataRequest {
            fork_info: fork([5, 0, 0, 0], &[0xaa; 32]),
            data: Some(v2::AttestationData {
                slot: 1600,
                index: 0,
                beacon_block_root: vec![0x11; 32],
                source: checkpoint(49, 0x22),
                target: checkpoint(50, 0x33),
            }),
            fork_id: 5,
        }
    );

    let aggregate = eth_types::Attestation {
        aggregation_bits: vec![0x01],
        data: eth_types::AttestationData {
            slot: 5,
            index: 0,
            beacon_block_root: [0; 32],
            source: eth_types::Checkpoint { epoch: 1, root: [0; 32] },
            target: eth_types::Checkpoint { epoch: 2, root: [0; 32] },
        },
        signature: vec![0xab; 96],
    };
    sign!(
        sign_aggregate_and_proof,
        kat::KAT_DUTY_AGGREGATE_AND_PROOF_SIGNING_ROOT,
        SignAggregateAndProofRequest {
            fork_info: duty_fork(),
            aggregator_index: 1,
            aggregate_ssz: eth_types::encode_attestation_ssz(&aggregate, 4),
            selection_proof: vec![0xcd; 96],
            fork_id: 4,
        }
    );
    let electra = crypto::test_utils::kat_electra_aggregate_and_proof();
    let electra_kat = hex::encode(crypto::test_utils::KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT);
    sign!(
        sign_electra_aggregate_and_proof,
        &electra_kat,
        SignElectraAggregateAndProofRequest {
            fork_info: fork([5, 0, 0, 0], &[0xaa; 32]),
            aggregator_index: electra.aggregator_index,
            aggregate_ssz: eth_types::encode_electra_attestation_ssz(&electra.aggregate).unwrap(),
            selection_proof: electra.selection_proof.clone(),
            fork_id: 5,
        }
    );
    sign!(
        sign_sync_committee_message,
        kat::KAT_DUTY_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT,
        SignSyncCommitteeMessageRequest {
            fork_info: duty_fork(),
            slot: 5,
            beacon_block_root: vec![0x22; 32],
            fork_id: 4,
        }
    );
    sign!(
        sign_sync_aggregator_selection_data,
        kat::KAT_DUTY_SYNC_SELECTION_SIGNING_ROOT,
        SignSyncAggregatorSelectionDataRequest {
            fork_info: duty_fork(),
            slot: 5,
            subcommittee_index: 1,
            fork_id: 4,
        }
    );
    let selection_kat = hex::encode(crypto::test_utils::KAT_SELECTION_PROOF_SIGNING_ROOT_PHASE0);
    sign!(
        sign_selection_proof,
        &selection_kat,
        SignSelectionProofRequest { fork_info: fork([0; 4], &[0xaa; 32]), slot: 100 }
    );
    let contribution = eth_types::SyncCommitteeContribution {
        slot: 5,
        beacon_block_root: [0x11; 32],
        subcommittee_index: 0,
        aggregation_bits: vec![0; 16],
        signature: vec![0xab; 96],
    };
    sign!(
        sign_contribution_and_proof,
        kat::KAT_DUTY_CONTRIBUTION_AND_PROOF_SIGNING_ROOT,
        SignContributionAndProofRequest {
            fork_info: duty_fork(),
            aggregator_index: 1,
            contribution_ssz: eth_types::encode_sync_committee_contribution_ssz(&contribution, 4),
            selection_proof: vec![0xcd; 96],
            fork_id: 4,
        }
    );
    sign!(
        sign_randao_reveal,
        kat::KAT_DUTY_RANDAO_REVEAL_SIGNING_ROOT,
        SignRandaoRevealRequest { fork_info: duty_fork(), epoch: 42, fork_id: 4 }
    );
    let exit_kat = hex::encode(crypto::test_utils::KAT_VOLUNTARY_EXIT_SIGNING_ROOT_EIP7044_DENEB);
    sign!(
        sign_voluntary_exit,
        &exit_kat,
        SignVoluntaryExitRequest {
            fork_info: fork([3, 0, 0, 0], &[0xaa; 32]),
            epoch: 45,
            validator_index: 42,
            fork_id: 4,
        }
    );
    // The message holds the key of the test, so no fixed vector exists for it.
    // `signing_root_kat.rs` in crypto checks these two functions for this duty.
    let genesis = eth_types::NetworkPreset::mainnet().genesis_fork_version;
    let registration = eth_types::ValidatorRegistrationV1 {
        fee_recipient: [0xab; 20],
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000,
        pubkey: cluster.loaded[0].aggregate_pubkey,
    };
    let domain = crypto::compute_domain(eth_types::DOMAIN_APPLICATION_BUILDER, genesis, [0; 32]);
    let registration_root = hex::encode(crypto::compute_signing_root(&registration, domain));
    sign!(
        sign_builder_registration,
        &registration_root,
        SignBuilderRegistrationRequest {
            fee_recipient: vec![0xab; 20],
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
            genesis_fork_version: genesis.to_vec(),
        }
    );
    let foreign = v2::SignBuilderRegistrationRequest {
        pubkey: pubkey.clone(),
        fee_recipient: vec![0xcd; 20],
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000,
        genesis_fork_version: genesis.to_vec(),
    };
    c.sign_builder_registration(foreign).await.expect_err("no peer allows this fee recipient");

    let envelope = "98f593cc36356b342abda8c5d87daa12afb5ea0595eeeb7393bf04d39acc381a";
    for (duty, object_root, root) in [
        (
            Duty::AggregateAndProof,
            "8e20d3aab21ae5374ec249d072afa489e501d89e5c098f6792b2771cf5509bd1",
            gloas::KAT_GLOAS_AGGREGATE_AND_PROOF_SIGNING_ROOT,
        ),
        (
            Duty::PayloadAttestation,
            kat::SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT,
            kat::KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT,
        ),
        (
            Duty::ProposerPreferences,
            kat::SPEC_GLOAS_PROPOSERPREFERENCES_ROOT,
            kat::KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT,
        ),
        (
            Duty::ExecutionPayloadEnvelope,
            envelope,
            gloas::KAT_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SIGNING_ROOT,
        ),
        (
            Duty::BuilderRequestAuth,
            auth::SPEC_GLOAS_BUILDERREQUESTAUTH_ROOT,
            auth::KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT,
        ),
    ] {
        let request = v2::SignRootRequest {
            pubkey: pubkey.clone(),
            fork_info: fork([7, 0, 0, 1], &[0; 32]),
            object_root: root32(object_root).to_vec(),
            duty: duty as i32,
            fork_id: 7,
            proposer_preferences: (duty == Duty::ProposerPreferences).then(|| preferences(0x44)),
        };
        check(&format!("sign_root {duty:?}"), c.sign_root(request).await, root);
    }
    // Node 1 signs no root that hides the fee recipient from its peers.
    for fields in [None, Some(preferences(0xab))] {
        let request = v2::SignRootRequest {
            pubkey: pubkey.clone(),
            fork_info: fork([7, 0, 0, 1], &[0; 32]),
            object_root: root32(kat::SPEC_GLOAS_PROPOSERPREFERENCES_ROOT).to_vec(),
            duty: Duty::ProposerPreferences as i32,
            fork_id: 7,
            proposer_preferences: fields,
        };
        let err = c.sign_root(request).await.expect_err("the fields must match the root");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
    let contribution_and_proof = eth_types::ContributionAndProof {
        aggregator_index: 1,
        contribution,
        selection_proof: vec![0xcd; 96],
    };
    let request = v2::SignRootRequest {
        pubkey: pubkey.clone(),
        fork_info: duty_fork(),
        object_root: contribution_and_proof.tree_hash_root().0.to_vec(),
        duty: Duty::ContributionAndProof as i32,
        fork_id: 4,
        proposer_preferences: None,
    };
    check(
        "sign_root ContributionAndProof",
        c.sign_root(request).await,
        kat::KAT_DUTY_CONTRIBUTION_AND_PROOF_SIGNING_ROOT,
    );
    cluster.stop().await;
}

/// An exit cannot be undone and a fee recipient moves money, so one node must not get them alone.
#[tokio::test]
async fn peers_refuse_an_exit_and_a_fee_recipient_by_default() {
    use v2::partial_sign_typed_duty_request::Duty as TypedDuty;

    let cluster = start_cluster().await;
    let pubkey = cluster.loaded[0].aggregate_pubkey.to_vec();
    let url = format!("http://{}", cluster.listens[1]);
    let mut peer =
        v2::peer_signer_service_client::PeerSignerServiceClient::connect(url).await.unwrap();
    for duty in [
        TypedDuty::VoluntaryExit(v2::VoluntaryExitDuty { epoch: 45, validator_index: 42 }),
        TypedDuty::BuilderRegistration(v2::BuilderRegistrationDuty {
            fee_recipient: vec![0xab; 20],
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
        }),
        TypedDuty::ProposerPreferences(preferences(0x44)),
    ] {
        let request = v2::PartialSignTypedDutyRequest {
            requester_index: cluster.loaded[0].index,
            pubkey: pubkey.clone(),
            fork_info: duty_fork(),
            duty: Some(duty.clone()),
        };
        let err = peer.partial_sign_typed_duty(request).await.expect_err("off by default");
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{duty:?}");
    }

    let request = PartialSignRootRequest {
        requester_index: cluster.loaded[0].index,
        pubkey,
        fork_info: duty_fork(),
        object_root: vec![0x11; 32],
        duty: Duty::ProposerPreferences as i32,
        fork_id: 4,
    };
    let err = peer.partial_sign_root(request).await.expect_err("a root hides the fee recipient");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    cluster.stop().await;
}

/// The node that gets the request has a share too, so its own setting counts.
#[tokio::test]
async fn an_exit_needs_the_setting_on_two_nodes() {
    let (on, off) = (
        DvtAllowedDuties { voluntary_exits: true, ..Default::default() },
        DvtAllowedDuties::default(),
    );
    for (nodes, expected) in
        [([&on, &on, &off], Ok(())), ([&off, &on, &on], Err(true)), ([&on, &off, &off], Err(false))]
    {
        let cluster = start_cluster_with(nodes.map(Clone::clone)).await;
        let request = v2::SignVoluntaryExitRequest {
            pubkey: cluster.loaded[0].aggregate_pubkey.to_vec(),
            fork_info: duty_fork(),
            epoch: 45,
            validator_index: 42,
            fork_id: 4,
        };
        let signed = cluster.client().await.sign_voluntary_exit(request).await;
        let refused_by_node_1 = |e: tonic::Status| e.code() == tonic::Code::PermissionDenied;
        assert_eq!(signed.map(|_| ()).map_err(refused_by_node_1), expected);
        cluster.stop().await;
    }
}

/// A double vote and a surrounding vote, each against the databases of the peers only.
#[tokio::test]
async fn a_peer_refuses_a_slashable_attestation() {
    let cluster = start_cluster().await;
    let pubkey = cluster.loaded[0].aggregate_pubkey.to_vec();
    let vote = |source: u64, target: u64, root: u8| {
        let checkpoint = |epoch| Some(v2::Checkpoint { epoch, root: vec![0x33; 32] });
        Some(v2::AttestationData {
            slot: target * 32,
            index: 0,
            beacon_block_root: vec![root; 32],
            source: checkpoint(source),
            target: checkpoint(target),
        })
    };
    for node in [1, 2] {
        let url = format!("http://{}", cluster.listens[node]);
        let mut peer =
            v2::peer_signer_service_client::PeerSignerServiceClient::connect(url).await.unwrap();
        for data in [vote(9, 10, 1), vote(19, 20, 1)] {
            let request = PartialSignAttestationDataRequest {
                requester_index: cluster.loaded[0].index,
                pubkey: pubkey.clone(),
                fork_info: duty_fork(),
                data,
                fork_id: 4,
            };
            peer.partial_sign_attestation_data(request).await.expect("not slashable");
        }
    }
    let mut c = cluster.client().await;
    for (data, slashable) in
        [(vote(8, 11, 2), true), (vote(19, 20, 2), true), (vote(29, 30, 2), false)]
    {
        let request = v2::SignAttestationDataRequest {
            pubkey: pubkey.clone(),
            fork_info: duty_fork(),
            data,
            fork_id: 4,
        };
        let refused = c.sign_attestation_data(request).await.err().map(|e| e.code());
        assert_eq!(refused, slashable.then_some(tonic::Code::Internal));
    }
    cluster.stop().await;
}

/// Each peer checks a block against its own slashing database, not against the one of node 1.
#[tokio::test]
async fn a_peer_refuses_a_slashable_block() {
    let cluster = start_cluster().await;
    let pubkey = cluster.loaded[0].aggregate_pubkey.to_vec();
    let (first, other) = ("01".repeat(32), "02".repeat(32));
    let peer_signs_first = |node: usize, slot: u64| {
        let request = PartialSignBlockHeaderRequest {
            requester_index: cluster.loaded[0].index,
            pubkey: pubkey.clone(),
            fork_info: duty_fork(),
            header: header(slot, &first),
            fork_id: 4,
        };
        let url = format!("http://{}", cluster.listens[node]);
        async move {
            let mut peer = v2::peer_signer_service_client::PeerSignerServiceClient::connect(url)
                .await
                .unwrap();
            peer.partial_sign_block_header(request)
                .await
                .expect("the first block is not slashable");
        }
    };
    let mut c = cluster.client().await;
    let mut sign = async |slot: u64, body_root: &str| {
        let request = v2::SignBlockHeaderRequest {
            pubkey: pubkey.clone(),
            fork_info: duty_fork(),
            header: header(slot, body_root),
            fork_id: 4,
        };
        c.sign_block_header(request).await
    };

    // One peer refuses. Node 1 and the other peer reach the threshold.
    peer_signs_first(1, 10).await;
    sign(10, &other).await.expect("two nodes have no conflicting block");

    // Both peers refuse, so there is no signature.
    peer_signs_first(1, 11).await;
    peer_signs_first(2, 11).await;
    let err = sign(11, &other).await.expect_err("both peers have signed another block for slot 11");
    assert_eq!(err.code(), tonic::Code::Internal);

    // Node 1 asked its peers, so it keeps its row: no other block for that slot.
    let err = sign(11, &first).await.expect_err("node 1 has a row for the refused block");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    // Node 1 signed this block as a peer. A retry through node 1 is the same block.
    peer_signs_first(0, 12).await;
    sign(12, &first).await.expect("a retry through another node");
    cluster.stop().await;
}

#[tokio::test]
async fn one_node_down_still_signs_and_two_do_not() {
    let mut cluster = start_cluster().await;
    let mut c = cluster.client().await;
    let request = v2::SignSyncCommitteeMessageRequest {
        pubkey: cluster.loaded[0].aggregate_pubkey.to_vec(),
        fork_info: duty_fork(),
        slot: 5,
        beacon_block_root: vec![0x22; 32],
        fork_id: 4,
    };
    cluster.stop_node(2).await;
    let signed = c.sign_sync_committee_message(request.clone()).await.expect("two of three nodes");
    let root = rvc_spec_vectors::spec_kat::KAT_DUTY_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT;
    assert_eq!(signed.into_inner().signature, cluster.signature(root));

    cluster.stop_node(1).await;
    c.sign_sync_committee_message(request).await.expect_err("one node is below the threshold");
    cluster.stop().await;
}

struct StubPeer;

fn dummy_partial() -> PartialSignResponse {
    PartialSignResponse { partial_signature: vec![1u8; 96], share_index: 1 }
}

#[tonic::async_trait]
impl PeerSignerService for StubPeer {
    async fn partial_sign_beacon_block(
        &self,
        _request: tonic::Request<PartialSignBeaconBlockRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_attestation_data(
        &self,
        _request: tonic::Request<PartialSignAttestationDataRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_sync_committee(
        &self,
        _request: tonic::Request<PartialSignSyncCommitteeRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_payload_attestation(
        &self,
        _request: tonic::Request<PartialSignPayloadAttestationRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_block_header(
        &self,
        _request: tonic::Request<PartialSignBlockHeaderRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_root(
        &self,
        _request: tonic::Request<PartialSignRootRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
    async fn partial_sign_typed_duty(
        &self,
        _request: tonic::Request<v2::PartialSignTypedDutyRequest>,
    ) -> Result<tonic::Response<PartialSignResponse>, tonic::Status> {
        Ok(tonic::Response::new(dummy_partial()))
    }
}

async fn start_stub_peer() -> (SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(PeerSignerServiceServer::new(StubPeer))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    (addr, handle)
}

async fn connect_to(peer: &str, metrics: &SignerMetrics) -> GrpcPeerRequester {
    GrpcPeerRequester::connect(
        &[PeerConnectInfo { addr: peer.to_string(), sni_cn: String::new() }],
        None,
        Duration::from_secs(2),
        Duration::from_secs(2),
        Arc::new(metrics.dvt.clone()),
    )
    .await
    .expect("lazy connect")
}

#[tokio::test]
async fn peer_ready_gauge_flips_zero_to_one_on_first_successful_rpc() {
    let metrics = SignerMetrics::new();
    let (addr, handle) = start_stub_peer().await;

    let peer = addr.to_string();
    assert!(
        peer_ready_sample(&metrics, &peer).is_none(),
        "gauge must not exist before connect_lazy"
    );
    let requester = connect_to(&peer, &metrics).await;
    assert_eq!(peer_ready_sample(&metrics, &peer), Some(0));

    let duty = sync_duty([1, 0, 0, 0], [0; 32], [0xAB; 32]);
    requester.request_partial(&peer, &duty, &[0u8; 48], 1).await.expect("first rpc");
    assert_eq!(peer_ready_sample(&metrics, &peer), Some(1));
    requester.request_partial(&peer, &duty, &[0u8; 48], 1).await.expect("second rpc");
    assert_eq!(peer_ready_sample(&metrics, &peer), Some(1));
    handle.abort();
}

/// Two signers in one process with the same peer address: each one reports
/// only its own connect and its own RPCs.
#[tokio::test]
async fn peer_ready_is_reported_only_on_the_registry_of_its_own_signer() {
    let first = SignerMetrics::new();
    let second = SignerMetrics::new();
    let (addr, handle) = start_stub_peer().await;
    let peer = addr.to_string();
    let samples = || (peer_ready_sample(&first, &peer), peer_ready_sample(&second, &peer));
    let duty = sync_duty([1, 0, 0, 0], [0; 32], [0xAB; 32]);

    let first_requester = connect_to(&peer, &first).await;
    assert_eq!(samples(), (Some(0), None));
    first_requester.request_partial(&peer, &duty, &[0u8; 48], 1).await.expect("first signer rpc");
    assert_eq!(samples(), (Some(1), None));

    let second_requester = connect_to(&peer, &second).await;
    assert_eq!(samples(), (Some(1), Some(0)), "a connect must not reset the other signer");
    let partials = second_requester.request_all_partials(&duty, &[0u8; 48], 1).await;
    assert_eq!(partials.len(), 1);
    assert_eq!(samples(), (Some(1), Some(1)));
    handle.abort();
}

//! The `cl-chain` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-chain` itself: an argument is a usage error (exit 64), and a config that is not at
//!   `/etc/ethswarm/cl-chain.toml` is refused (exit 2).
//! - `cl-chain-test` (the same code, its config from `$CL_CHAIN_TEST_CONFIG`, owned by the test
//!   user): it serves chain.v1 on its socket behind its ACL, keeps a
//!   `WatchSubscriptions` and a `Validate` stream open (a column batch answered IGNORE through its
//!   fences), and on SIGTERM ends those streams, drains, removes its socket and exits 0. A
//!   second start on the same state directory opens the store again, with the same custody.
//! - `cl-chain-test` on the network of `support/node.rs`: the install of an anchor, the restart from the
//!   data directory, a start with more custody groups, and the starts that are refused.
//!   `crates/tools/bn-e2e` runs it with the real cl-p2p.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[path = "support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "support/node.rs"]
mod node;
#[allow(dead_code)]
mod support;

use cl_chain::engine::fcu::custody_column_bits;
use cl_chain::store_dir::NODE_ID_FILE;
use consensus_types::das;
use consensus_types::primitives::{Root, U256};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::ErrorCode;
use host::{connect, ended, me, mkdir, stop, Host, Owned, SHARED_UID, VERIFY_WAIT, WAIT};
use ipc::Link;
use pb::gossip_service_client::GossipServiceClient;
use pb::import_failed_item::Item;
use pb::req_resp_service_client::ReqRespServiceClient;
use pb::subscribe_response::Frame;
use pb::EventKind;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use store_schema::backfill;
use store_schema::env::{open_writer, WriterEnv, WriterOptions};
use store_schema::keys::OLDEST_SLOT_KEY;
use store_schema::tables::META;

/// The program of a [`Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_cl-chain-test");

/// Every stderr line is one JSON object.
fn assert_json_lines(log: &str) {
    assert!(!log.is_empty(), "nothing logged");
    for line in log.lines() {
        assert!(line.starts_with(r#"{"timestamp":""#), "{line}");
    }
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut child = Owned::spawn({
        let mut c = Command::new(env!("CARGO_BIN_EXE_cl-chain"));
        c.arg("--config").arg("/tmp/x.toml");
        c
    });
    assert_eq!(child.wait(), Some(64));
    let log = child.log();
    assert_json_lines(&log);
    assert!(log.contains("takes no argument"), "{log}");
    assert!(!log.contains("/tmp/x.toml"), "{log}");
}

#[test]
fn a_config_that_is_not_installed_is_refused() {
    if Path::new(cl_chain::service::CONFIG_PATH).exists() {
        eprintln!("skipped: this host has {}", cl_chain::service::CONFIG_PATH);
        return;
    }
    let mut child = Owned::spawn(Command::new(env!("CARGO_BIN_EXE_cl-chain")));
    assert_eq!(child.wait(), Some(2));
    let log = child.log();
    assert_json_lines(&log);
    assert!(log.contains("config refused"), "{log}");
}

/// A node whose start waits `verify_wait_ms` for cl-verify, its config changed by `edit`.
fn waiting_host(verify_wait_ms: u32, edit: impl FnOnce(String) -> String) -> Host {
    let network = node::Net::new();
    Host::on((network.yaml, network.genesis), U256::from(7), |text| {
        assert!(text.contains(VERIFY_WAIT), "{text}");
        let wait = format!("verify_wait_ms = {verify_wait_ms}\n");
        edit(text.replace(VERIFY_WAIT, &wait))
    })
}

/// Opens a `Validate` stream on `channel`, sends one column sidecar on a topic of another
/// fork digest (dropped undecoded), and checks the IGNORE verdict through its fence. Returns
/// the open stream.
async fn validate_one(
    channel: tonic::transport::Channel,
    hello: ethswarm_proto::common::Hello,
) -> (
    tokio::sync::mpsc::Sender<pb::ValidateRequest>,
    tonic::Streaming<pb::ValidateResponse>,
) {
    use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
    use ipc::fence::{FencedRequest, Outstanding};
    use ipc::frame::OutFrame;
    use ipc::hello::Generation;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(pb::ValidateRequest::hello(hello)).await.unwrap();
    let mut responses = GossipServiceClient::new(channel)
        .validate(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let server = match responses.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::validate_response::Frame::Hello(h)) => h,
        other => panic!("a hello, got {other:?}"),
    };
    let mut out = Outstanding::new(Generation::from_hello(&server).unwrap(), 2);
    let (_, batch) = out
        .issue(|tag| {
            let batch = pb::ValidateBatch {
                messages: vec![pb::GossipMessage {
                    message_id: vec![7; 20],
                    topic: pb::Topic::DataColumnSidecar as i32,
                    subnet_id: 3,
                    payload: Some(Envelope {
                        fork_digest: vec![0xde, 0xad, 0xbe, 0xef],
                        slot: 1,
                        ssz: vec![1, 2, 3],
                        payload_type: PayloadType::DataColumnSidecar as i32,
                        seq: 1,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                request_id: tag.request_id,
                generation: tag.generation.get(),
            };
            let hashes = batch.item_hashes();
            (batch, hashes)
        })
        .unwrap();
    tx.send(pb::ValidateRequest::body(batch)).await.unwrap();
    let verdicts = match responses.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::validate_response::Frame::Verdicts(v)) => v,
        other => panic!("verdicts, got {other:?}"),
    };
    assert_eq!(out.settle_body(&verdicts), Ok(1));
    assert_eq!(verdicts.verdicts[0].verdict, Verdict::Ignore as i32);
    (tx, responses)
}

/// One run: serves, holds a `WatchSubscriptions` and a `Validate` stream open, then stops on
/// SIGTERM with exit 0 and no socket left. Returns the custody columns it named. `link` is of the
/// network of `host`.
async fn one_run(host: &Host, link: &Link) -> Vec<u64> {
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    let hello = link.local();
    // Admitted by the ACL; no chain yet: UNAVAILABLE.
    let status = ReqRespServiceClient::new(channel.clone())
        .get_status(pb::GetStatusRequest {})
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    let (_validate_tx, mut validating) = validate_one(channel.clone(), hello.clone()).await;
    let mut stream = GossipServiceClient::new(channel)
        .watch_subscriptions(pb::WatchSubscriptionsRequest { hello: Some(hello) })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some(), "the hello");
    let columns = match stream.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::watch_subscriptions_response::Frame::Body(body)) => body.custody_columns,
        other => panic!("a body, got {other:?}"),
    };
    assert_eq!(columns.len(), 4);
    child.terminate();
    // The open streams end first, so they cannot hold the drain.
    let end = stream.message().await.unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    let end = validating.message().await.unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    let code = tokio::task::spawn_blocking(move || {
        let code = child.wait();
        (code, child.log())
    })
    .await
    .unwrap();
    assert_eq!(code.0, Some(0), "{}", code.1);
    assert!(
        std::fs::symlink_metadata(&host.socket).is_err(),
        "the socket is removed"
    );
    assert_json_lines(&code.1);
    assert!(code.1.contains(r#""message":"ready""#), "{}", code.1);
    assert!(code.1.contains(r#""message":"stopped""#), "{}", code.1);
    columns
}

/// A restart opens the same store, with the same custody.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_serves_and_stops_cleanly_on_sigterm() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let first = one_run(&host, &network.link()).await;
    assert_eq!(one_run(&host, &network.link()).await, first);
}

/// Two services with one UID: without the key that allows it, the start ends with 2. With
/// the key, the start goes on (here to its wait for cl-verify) and logs a warning.
#[tokio::test(flavor = "multi_thread")]
async fn one_uid_for_two_services_needs_the_key_and_is_logged() {
    for (allowed, want) in [(false, 2), (true, 69)] {
        let host = waiting_host(500, |text| {
            assert!(text.contains(SHARED_UID), "{text}");
            if allowed {
                text
            } else {
                text.replace(SHARED_UID, "")
            }
        });
        let mut child = host.start();
        let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
            .await
            .unwrap();
        assert_eq!(code, Some(want), "{log}");
        assert!(
            log.contains("allow_shared_uid_without_caller_separation"),
            "{log}"
        );
        let warned = log.lines().any(|line| {
            line.contains(r#""level":"WARN""#) && line.contains("cannot tell services apart")
        });
        assert_eq!(warned, allowed, "{log}");
    }
}

/// Without cl-verify the start ends with 69 (a restart may find it), after the bounded wait
/// (`verify_wait_ms`).
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_cl_verify_is_retried_by_systemd() {
    let host = waiting_host(500, |text| text);
    let mut child = host.start();
    let code = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code.0, Some(69), "{}", code.1);
    assert!(code.1.contains("cl-verify"), "{}", code.1);
}

/// A SIGTERM while the start still waits for cl-verify stops it at once, cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn a_sigterm_during_the_wait_for_cl_verify_is_a_clean_stop() {
    let host = waiting_host(600_000, |text| text);
    let mut child = host.start();
    let by = Instant::now() + WAIT;
    while !child.log().contains("cl-verify is not accepting yet") {
        assert!(Instant::now() < by, "never waited:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let signalled = Instant::now();
    child.terminate();
    let code = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code.0, Some(0), "{}", code.1);
    assert!(signalled.elapsed() < Duration::from_secs(10), "{}", code.1);
}

/// cl-verify's runtime directory is not there (after a reboot, or after systemd removed it with
/// cl-verify's stop): the start waits for it, then ends with 69, so systemd starts it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_cl_verify_directory_is_retried_by_systemd() {
    let host = waiting_host(500, |text| {
        text.replace("/verify/cl-verify.sock", "/absent/cl-verify.sock")
    });
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(69), "{log}");
    assert!(log.contains("cl-verify"), "{log}");
}

/// A cl-verify directory that others can write is a refusal that a restart cannot fix: 1.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_cl_verify_directory_is_a_failed_start() {
    let host = waiting_host(500, |text| text);
    let dir = host.verify.parent().unwrap().to_owned();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("verify socket directory"), "{log}");
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// The first start on an empty data directory makes the layout, with the modes that cl-store needs.
/// It serves, and it installs an anchor. After a `kill -9`, the next start has that anchor: it feeds
/// the keys to a cl-verify that holds none, it takes the same anchor again, and it refuses another.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_installs_an_anchor_and_restarts_on_it() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let validators = network.state.validators.len() as u64;

    let verify = node::ClVerify::start(&host.verify, &network);
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    let data = node::data_dir(&host);
    let store = data.join("store");
    for (path, want) in [
        (data.clone(), 0o700),
        (store.clone(), 0o750),
        (store.join("mdbx.dat"), 0o640),
        (store.join("mdbx.lck"), 0o660),
    ] {
        assert_eq!(mode(&path), want, "{}", path.display());
    }
    assert_eq!(node::map_size(&store), 6 << 40);
    assert_eq!(verify.validators(), 0);
    // No anchor: an import gets its IGNORE at once.
    let (block, _) = network.child(7);
    let import = node::import(&channel, &network, &block);
    let ignored = tokio::time::timeout(Duration::from_secs(10), import).await;
    let want = (0, Some(ErrorCode::ResourceUnavailable));
    assert_eq!(ignored.expect("an answer"), want);
    let (mut open, told) = node::subscriptions(&channel, &network).await;
    assert!(told.attnets.is_empty() && told.metadata_seq == 0);
    let attnets = || network.attnets(U256::from(7));
    let before = attnets();
    let status = node::bootstrap(&channel, &network, &network.anchor)
        .await
        .unwrap();
    let told = node::next_subscriptions(&mut open).await;
    // An epoch can begin meanwhile, and the node can rotate with it.
    assert!([before, attnets()].contains(&told.attnets), "{told:?}");
    assert_eq!(told.metadata_seq, 1);
    let root = network.anchor_root();
    assert_eq!((status.head_slot, &status.head_root), (0, &root.0.to_vec()));
    verify.holds(validators).await;
    // As cl-store reads it, beside the running writer.
    assert_eq!(node::stamped_head(&store), Some(root.0));
    child.kill();
    ended(&mut child).await;
    verify.stop(&host.verify).await;

    let verify = node::ClVerify::start(&host.verify, &network);
    assert_eq!(verify.validators(), 0);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    verify.holds(validators).await;
    // The number goes up only with other subnets.
    let (_open, kept) = node::subscriptions(&channel, &network).await;
    assert!([told.attnets.clone(), attnets()].contains(&kept.attnets));
    let rotated = kept.attnets != told.attnets;
    assert_eq!(kept.metadata_seq, 1 + u64::from(rotated));
    let again = node::bootstrap(&channel, &network, &network.anchor).await;
    assert_eq!(again.unwrap(), status);
    let refused = node::bootstrap(&channel, &network, &network.other_anchor()).await;
    let refused = refused.unwrap_err();
    assert!(refused.detail.contains(&root.to_string()), "{refused:?}");
    // The core asks cl-verify, with the keys of the feed: nobody signed this block.
    let unsigned = block;
    let mut answer = None;
    // The deadline of an import is the next slot start at the latest, so one try can be too late.
    for _ in 0..5 {
        answer = node::import(&channel, &network, &unsigned).await.1;
        if answer == Some(ErrorCode::Invalid) {
            break;
        }
    }
    assert_eq!(answer, Some(ErrorCode::Invalid));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
    assert_json_lines(&log);
    assert!(!host.socket.exists(), "{log}");
}

/// The imports of an earlier process are there after a start: the last one is the head, so its
/// payload goes to the EL, and the core knows its block.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_restarts_on_the_head_of_its_imports() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let engine = format!("socket = \"{}\"\n", el.socket().display());
    let host = node::host(&network, &engine);
    let block = node::import_before(&node::data_dir(&host), &network, &el, 7).await;
    assert!(
        el.forkchoice_updates().is_empty(),
        "the node sends the first"
    );

    let _verify = node::ClVerify::start(&host.verify, &network);
    let dir = tempfile::tempdir().unwrap();
    let manager = std::os::unix::net::UnixDatagram::bind(dir.path().join("notify")).unwrap();
    let child = host.start_notifying(&dir.path().join("notify"));
    let channel = connect(&host.socket, &child).await;
    // One at the load of the anchor, and one at the replay.
    manager.set_read_timeout(Some(WAIT)).unwrap();
    let mut states = (0..3).map(|_| {
        let mut state = [0; 512];
        let len = manager.recv(&mut state).unwrap();
        String::from_utf8(state[..len].to_vec()).unwrap()
    });
    for _ in 0..2 {
        assert_eq!(states.next().unwrap(), "EXTEND_TIMEOUT_USEC=120000000");
    }
    assert!(states.next().unwrap().starts_with("READY=1"));
    let by = Instant::now() + WAIT;
    while el.forkchoice_updates().last().map(|sent| sent[0]) != Some(el::hash(7)) {
        assert!(Instant::now() < by, "no head sent:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let columns = das::custody_columns(U256::from(7), das::CUSTODY_REQUIREMENT).unwrap();
    let custody = format!("0x{}", hex::encode(custody_column_bits(&columns)));
    assert_eq!(el.custody(), Some(custody));
    let answer = node::import(&channel, &network, &block).await;
    assert_eq!(answer, (1, None), "{}", child.log());
    let metrics = node::metrics(&child.log()).await;
    assert!(metrics.contains("chain_fc_restore_"), "{metrics}");
    for metric in [
        "da_anchor_payload_alerts_total 0",
        "da_envelopes_parked ",
        "chain_env_free_page_bytes{env=\"store\"} ",
        "chain_env_free_page_bytes{env=\"columns\"} ",
    ] {
        assert!(metrics.contains(metric), "{metrics}");
    }
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// `custody_groups` sets the custody of a store with blocks at the head of the start. The subscriptions, the
/// MetaData and the EL follow, and the Status claims nothing before that head. A later start with fewer
/// groups than a supernode is refused.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_raises_its_custody_and_keeps_it() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let engine = format!("socket = \"{}\"\n", el.socket().display());
    let host = node::host(&network, &engine);
    node::import_before(&node::data_dir(&host), &network, &el, 7).await;
    let _verify = node::ClVerify::start(&host.verify, &network);
    for (groups, want) in [("", 4), ("custody_groups = 128\n", 128)] {
        let table = "[chain]\n";
        host.edit(table, &format!("{table}{groups}"));
        let child = host.start();
        let channel = connect(&host.socket, &child).await;
        let (mut open, mut told) = node::subscriptions(&channel, &network).await;
        // Before the core runs, these are of the stored custody.
        while told.custody_columns.len() < want || told.metadata_seq == 0 {
            told = node::next_subscriptions(&mut open).await;
        }
        let columns = das::custody_columns(U256::from(7), want as u64).unwrap();
        assert_eq!(told.custody_columns, columns, "{groups}");
        let bits = format!("0x{}", hex::encode(custody_column_bits(&columns)));
        let by = Instant::now() + WAIT;
        while el.custody().as_ref() != Some(&bits) {
            assert!(Instant::now() < by, "{groups}:\n{}", child.log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Until the columns follow the head, the Status claims no slot.
        while node::p2p_status(&channel)
            .await
            .unwrap()
            .earliest_available_slot
            != 1
        {
            assert!(Instant::now() < by, "{groups}:\n{}", child.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(open);
        let (code, log) = stop(child).await;
        assert_eq!(code, Some(0), "{log}");
        if !groups.is_empty() {
            host.edit(&format!("{table}{groups}"), table);
        }
        let store = node::data_dir(&host).join("columns/env");
        let store = cl_chain_columns::ColumnReader::open(store).unwrap();
        let record = store.custody().unwrap().unwrap();
        assert_eq!(record.cgc, want as u64);
        assert_eq!(record.cgc_set_slot, 1, "{groups}");
        assert_eq!(
            log.contains("the custody group count went up"),
            groups.contains("128")
        );
    }
    host.edit("[chain]\n", "[chain]\ncustody_groups = 8\n");
    let mut child = host.start();
    let code = child.wait();
    let log = child.log();
    assert_ne!(code, Some(0), "{log}");
    assert!(
        log.contains("supernode is on") || log.contains("refused"),
        "{log}"
    );
}

/// An 8-core host refuses a supernode start. The error names the core count.
#[test]
fn an_eight_core_start_refuses_a_supernode() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    host.edit("[chain]\n", "[chain]\ncustody_groups = 128\n");
    let mut child = host.start_with_cores(8);
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    let log = child.log();
    assert!(
        log.contains("an 8-core host cannot run a supernode"),
        "{log}"
    );
}

/// The callers of node mode read the chain through the method ACL of `NODE_CALLERS`: no status
/// before the anchor, then the HEAD of the anchor on an open stream, and after a restart the head of
/// the imports, which the stamp has too.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_tells_its_head_to_its_callers() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let refused = node::status(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    // cl-sync fetches an anchor on this code.
    let why = ipc::ContractError::from_status(&refused);
    assert_eq!(why.code(), ErrorCode::NotFound, "{refused}");
    let refused = node::head_summary(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    let refused = node::p2p_status(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    let root = network.anchor_root();
    let head = tokio::time::timeout(WAIT, heads.message()).await.unwrap();
    match head.unwrap().unwrap().frame.unwrap() {
        Frame::Body(body) => {
            assert_eq!(body.kind(), EventKind::Head);
            assert_eq!(body.root, root.to_vec());
        }
        Frame::Hello(hello) => panic!("an event, got {hello:?}"),
    }
    let status = node::status(&channel).await.unwrap();
    assert_eq!(status.head_root, installed.unwrap().head_root);
    let want = |slot: u64, root: Root| pb::GetStatusResponse {
        fork_digest: network.link().local().current_fork_digest,
        // The genesis checkpoint has a zero root in a Status.
        finalized: Some(ethswarm_proto::common::Checkpoint {
            epoch: 0,
            root: vec![0; 32],
        }),
        head_root: root.to_vec(),
        head_slot: slot,
        // The store of each start gets its custody at the head.
        earliest_available_slot: slot,
    };
    let status = node::p2p_status(&channel).await.unwrap();
    assert_eq!(status, want(0, network.anchor_root()));
    // Not in the ACL.
    let refused = node::duties(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused}");
    assert_eq!(stop(child).await.0, Some(0));

    let el = el::El::start_on(network.link()).await;
    let host = node::host(&network, "");
    let data = node::data_dir(&host);
    let block = node::import_before(&data, &network, &el, 7).await;
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let root = el::root(&block);
    let status = node::status(&channel).await.unwrap();
    assert_eq!((status.head_slot, status.head_root), (1, root.to_vec()));
    let by = Instant::now() + WAIT;
    // Until the columns follow the head, the Status claims no slot up to the head.
    while node::p2p_status(&channel).await.unwrap() != want(1, root) {
        assert!(Instant::now() < by, "another Status:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let summary = node::head_summary(&channel).await.unwrap();
    assert_eq!(summary.block_root, root.to_vec());
    let fork = summary.fork.unwrap();
    let want = &network.state.fork;
    assert_eq!(fork.current_version, want.current_version.to_vec());
    assert_eq!(node::stamped_head(&data.join("store")), Some(root.0));
    assert_eq!(stop(child).await.0, Some(0));
}

/// The node has no new head, and its EL stops: `el_offline` of `GetChainStatus` becomes true. The EL
/// starts again: it becomes false. The node sees it one slot after its last call to cl-engine, so this
/// test waits for a slot of 6 s.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_tells_if_its_el_is_offline() {
    let network = node::Net::new();
    let mut el = el::El::start_on(network.link()).await;
    let engine = format!("socket = \"{}\"\n", el.socket().display());
    let host = node::host(&network, &engine);
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    // The answer is there, and not only the request: the call that fails is then the repeat.
    let answered = |metrics: String| {
        let mut counts = metrics
            .lines()
            .filter_map(|line| line.strip_prefix("chain_fcu_answers_total{status=\"valid\"} "));
        counts.any(|count| count != "0")
    };
    let by = Instant::now() + WAIT;
    while !answered(node::metrics(&child.log()).await) {
        assert!(Instant::now() < by, "no head answered:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let becomes = |offline: bool| {
        let (channel, child) = (&channel, &child);
        async move {
            let by = Instant::now() + WAIT;
            let is = |status: pb::SyncStatus| status.el_offline == offline;
            while !node::status(channel).await.is_ok_and(is) {
                let log = child.log();
                assert!(Instant::now() < by, "not el_offline = {offline}:\n{log}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    becomes(false).await;
    let address = el.stop_mock().await;
    becomes(true).await;
    el.start_mock(address);
    becomes(false).await;
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The node serves the blocks of its chain, and the payload envelope of the block that has one. Without
/// a chain, and for a column, the answer is that the resource is not available.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_serves_the_blocks_and_the_envelopes_of_its_chain() {
    let unavailable = || Err(ErrorCode::ResourceUnavailable);
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let none = node::served(&channel, &network, network.anchor_root()).await;
    assert_eq!(none, [(); 5].map(|()| unavailable()));
    assert_eq!(stop(child).await.0, Some(0));

    let el = el::El::start_on(network.link()).await;
    let host = node::host(&network, "");
    let block = node::import_before(&node::data_dir(&host), &network, &el, 7).await;
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let root = el::root(&block);
    let one = vec![(1, root.to_vec())];
    let both = vec![(0, network.anchor_root().to_vec()), (1, root.to_vec())];
    let served = node::served(&channel, &network, root).await;
    let want = [
        Ok(both),
        Ok(one.clone()),
        Ok(one.clone()),
        Ok(one),
        unavailable(),
    ];
    assert_eq!(served, want);
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The anchor is the checkpoint block of epoch 2, whose first slot has no block. The Status has that
/// epoch, as the peers have it. A range that starts below the anchor is not available.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_starts_on_a_checkpoint_block() {
    let network = node::Net::at_checkpoint(15);
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    let by = Instant::now() + WAIT;
    let status = loop {
        match node::p2p_status(&channel).await {
            Ok(status) => break status,
            Err(none) => assert!(Instant::now() < by, "{none}:\n{}", child.log()),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let root = network.anchor_root().to_vec();
    let finalized = status.finalized.unwrap();
    assert_eq!((finalized.epoch, &finalized.root), (2, &root));
    assert_eq!((status.head_slot, &status.head_root), (15, &root));
    let below = node::blocks_from(&channel, &network, 14).await;
    assert_eq!(below, Err(ErrorCode::ResourceUnavailable));
    let rows = node::blocks_from(&channel, &network, 15).await;
    assert_eq!(rows, Ok(vec![(15, root)]));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The row of the lowest stored block.
fn oldest(env: &WriterEnv) -> Option<u64> {
    backfill::oldest_slot(&env.begin_ro_txn().unwrap()).unwrap()
}

/// The blocks below a checkpoint anchor come in `backfill` batches. The real cl-verify finds the
/// signatures of their proposers VALID by index. The node serves what is stored, also after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_stores_the_blocks_below_its_anchor() {
    let network = node::Net::at_checkpoint(15);
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let blocks: Vec<_> = (9..=14).map(support::export_block).collect();
    let parent = |block: &el::Block| block.message.parent_root.to_vec();
    let progress = node::backfilled(&channel).await;
    let anchor = (15, parent(&network.anchor));
    assert_eq!((progress.oldest_slot, progress.oldest_parent_root), anchor);

    // A signature of another block: the roots are good, and cl-verify says INVALID.
    let mut forged = blocks.clone();
    forged[2].signature = blocks[0].signature;
    let mut broken = blocks.clone();
    broken[2].message.body.graffiti.0[0] ^= 1;
    let hole = blocks[..5].to_vec();
    let cases = [
        (forged, ErrorCode::Invalid, None),
        (broken, ErrorCode::Invalid, Some(Item::Block(2))),
        (hole, ErrorCode::NotFound, Some(Item::Block(4))),
    ];
    for (batch, code, item) in cases {
        let answer = node::import_batch(&channel, &network, &batch, true).await;
        assert_eq!(answer.imported, 0);
        assert_eq!(answer.error.unwrap().code(), code);
        assert_eq!(answer.failed_item.and_then(|failed| failed.item), item);
        assert_eq!(node::backfilled(&channel).await.oldest_slot, 15);
    }
    let by = Instant::now() + WAIT;
    while let Err(none) = node::p2p_status(&channel).await {
        assert!(Instant::now() < by, "{none}:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let earliest = async || {
        node::p2p_status(&channel)
            .await
            .unwrap()
            .earliest_available_slot
    };
    assert_eq!(earliest().await, 15);
    let answer = node::import_batch(&channel, &network, &blocks, true).await;
    assert_eq!((answer.imported, answer.error), (6, None));
    // It promises the sidecars too, and the batch has none.
    assert_eq!(earliest().await, 15);
    let rows = blocks[..2]
        .iter()
        .map(|block| (block.message.slot, el::root(block).to_vec()))
        .collect();
    assert_eq!(node::blocks_from(&channel, &network, 9).await, Ok(rows));
    let below = node::blocks_from(&channel, &network, 8).await;
    assert_eq!(below, Err(ErrorCode::ResourceUnavailable));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");

    // The store of a version before the row. The start writes it again.
    let store = node::data_dir(&host).join("store");
    {
        let env = open_writer(&store, WriterOptions::default()).unwrap();
        assert_eq!(oldest(&env), Some(9));
        let txn = env.raw_env().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META)).unwrap();
        txn.del(&meta, OLDEST_SLOT_KEY, None).unwrap();
        txn.commit().unwrap();
        assert_eq!(oldest(&env), None);
    }
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    assert_eq!(node::backfilled(&channel).await.oldest_slot, 9);
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
    let env = open_writer(&store, WriterOptions::default()).unwrap();
    assert_eq!(oldest(&env), Some(9));
    drop(env);

    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let progress = node::backfilled(&channel).await;
    let lowest = (9, parent(&blocks[0]));
    assert_eq!((progress.oldest_slot, progress.oldest_parent_root), lowest);
    // The window of now starts above the anchor, whose slots are years old.
    assert!(progress.window_complete);
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// cl-p2p gets the subscriptions and the verdicts of node mode. A block is IGNORE without a chain, and
/// ACCEPT with one, after the real cl-verify found its signature VALID. Then the block is the head. Its
/// envelope is IGNORE, because its slot is long ago. The stop is clean with each stream open.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_imports_the_blocks_that_gossip_accepts() {
    use ethswarm_proto::common::{PayloadType, Verdict};
    use ssz::Encode;
    let network = node::Net::new();
    // The free space of the host of the test is not the question.
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    // The least custody: a group for each column.
    assert_eq!(told.custody_columns.len(), 4);
    let digest = network.link().local().current_fork_digest;
    assert_eq!(told.fork_digests, vec![digest]);

    let (block, post) = network.signed_child(7);
    let mut gossip = node::Validate::open(&channel, &network).await;
    let kind = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
    let mut heads = node::subscribe(&channel, &network).await;
    let (verdict, why) = gossip.verdict(kind.0, kind.1, block.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let mut forged = block.clone();
    forged.signature = network.child(7).0.signature;
    let (verdict, why) = gossip.verdict(kind.0, kind.1, forged.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    let (verdict, why) = gossip.verdict(kind.0, kind.1, block.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
    for root in [network.anchor_root(), el::root(&block)] {
        let head = tokio::time::timeout(WAIT, heads.message()).await.unwrap();
        match head.unwrap().unwrap().frame.unwrap() {
            Frame::Body(body) => assert_eq!(body.root, root.to_vec()),
            Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    }

    let signed = network.signed_envelope(&block, &post);
    let kind = PayloadType::SignedExecutionPayloadEnvelope;
    let topic = pb::Topic::ExecutionPayload;
    let (verdict, why) = gossip.verdict(topic, kind, signed.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("NotCurrentSlot"), "{why}");
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The node asks the peers of cl-p2p, which starts after it, for what is missing. A block of cl-sync
/// without its parent is NOT_FOUND, and the node gets the parent. A gossip block without its parent is
/// IGNORE, and the node gets both and imports them.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_gets_the_blocks_that_are_missing() {
    use ethswarm_proto::common::{PayloadType, Verdict};
    use ssz::Encode;
    let network = node::Net::new();
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let mut reach = async |root: Root| loop {
        let head = tokio::time::timeout(WAIT, heads.message()).await;
        let head = head.unwrap_or_else(|_| panic!("no head {root}:\n{}", child.log()));
        match head.unwrap().unwrap().frame.unwrap() {
            Frame::Body(body) if body.root == root.to_vec() => break,
            Frame::Body(_) => {}
            Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    };

    let chain = network.signed_chain();
    let missing = node::import(&channel, &network, &chain[1]).await;
    assert_eq!(missing, (0, Some(ErrorCode::NotFound)));
    let by = Instant::now() + WAIT;
    while !child
        .log()
        .contains("cl-p2p does not take RequestBlocksByRoot")
    {
        assert!(Instant::now() < by, "no warning:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    node::OnePeer::start(&host, &network, chain.clone(), vec![]);
    reach(el::root(&chain[0])).await;
    let mut imported = 0;
    // The deadline of an import is the next slot start at the latest, so one try can be too late.
    for _ in 0..5 {
        imported = node::import(&channel, &network, &chain[1]).await.0;
        if imported == 1 {
            break;
        }
    }
    assert_eq!(imported, 1, "{}", child.log());

    let mut gossip = node::Validate::open(&channel, &network).await;
    let (topic, kind) = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
    let last = &chain[3];
    let verdict = gossip.verdict_at(last.message.slot, topic, kind, last.as_ssz_bytes());
    let (verdict, why) = verdict.await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("UnknownParent"), "{why}");
    reach(el::root(last)).await;
    let log = child.log();
    assert!(
        log.contains("cl-p2p takes RequestBlocksByRoot again"),
        "{log}"
    );
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The node gets the columns of a block, and stores the valid ones. A block on the payload of that block
/// then makes it get the envelope, and imports after the EL found the payload VALID.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_gets_the_columns_and_the_envelope_of_a_payload() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
    let host = node::host(&network, &extra);
    let verify = node::ClVerify::start(&host.verify, &network);
    let (parent, post) = network.signed_child_with_blob(7);
    let child = network.signed_on_payload(&parent, &post, 8);
    let envelope = network.signed_envelope(&parent, &post);
    let confirmed = node::OnePeer::start(&host, &network, vec![parent.clone()], vec![envelope]);
    let process = host.start();
    let channel = connect(&host.socket, &process).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let sampled = das::custody_columns(U256::from(7), 8).unwrap();
    for (block, what) in [(&parent, "the parent"), (&child, "its child")] {
        let by = Instant::now() + WAIT;
        while node::import(&channel, &network, block).await.0 != 1 {
            assert!(Instant::now() < by, "{what}:\n{}", process.log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        while confirmed.lock().unwrap().len() < sampled.len() {
            assert!(Instant::now() < by, "no columns:\n{}", process.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let mut confirmed = confirmed.lock().unwrap().clone();
    confirmed.sort_unstable();
    assert_eq!(confirmed, sampled);

    let custody = &told.custody_columns;
    let root = el::root(&parent);
    let rows = vec![(1, root.to_vec()); custody.len()];
    let by = Instant::now() + WAIT;
    // The chain of the columns follows the head.
    while node::columns_served(&channel, &network, root, custody).await
        != [Ok(rows.clone()), Ok(rows.clone())]
    {
        assert!(Instant::now() < by, "not served:\n{}", process.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let status = node::p2p_status(&channel).await.unwrap();
    let claim = (status.earliest_available_slot, status.head_slot);
    assert_eq!(claim, (0, 2));
    let (code, log) = stop(process).await;
    assert_eq!(code, Some(0), "{log}");

    let columns = node::data_dir(&host).join("columns");
    assert_eq!(mode(&columns), 0o700);
    let store = cl_chain_columns::ColumnReader::open(columns.join("env")).unwrap();
    let held = store.columns_for_root(&el::root(&parent).0).unwrap();
    let held: Vec<u64> = held.into_iter().map(|(index, _)| index).collect();
    assert_eq!(held, sampled);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.custody().unwrap().unwrap().cgc, 4);
    assert_eq!(snapshot.custody_columns().unwrap(), told.custody_columns);
}

/// A gossip block comes before the envelope of its parent. It is IGNORE. Then the node gets the envelope
/// by root, and the block becomes the head, with no child and no other copy from gossip.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_imports_a_gossip_block_after_the_payload_of_its_parent() {
    use ethswarm_proto::common::{PayloadType, Verdict};
    use ssz::Encode;
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
    let host = node::host(&network, &extra);
    let verify = node::ClVerify::start(&host.verify, &network);
    let (parent, post) = network.signed_child(7);
    let block = network.signed_on_payload(&parent, &post, 8);
    let envelope = network.signed_envelope(&parent, &post);
    let blocks = vec![parent.clone(), block.clone()];
    node::OnePeer::start(&host, &network, blocks, vec![envelope]);
    let process = host.start();
    let channel = connect(&host.socket, &process).await;
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let by = Instant::now() + WAIT;
    while node::import(&channel, &network, &parent).await.0 != 1 {
        assert!(Instant::now() < by, "the parent:\n{}", process.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut gossip = node::Validate::open(&channel, &network).await;
    let (topic, kind) = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
    let (by, mut is_late) = (Instant::now() + WAIT, false);
    loop {
        let verdict = gossip.verdict_at(2, topic, kind, block.as_ssz_bytes());
        let (verdict, why) = verdict.await;
        if why.contains("ParentPayloadNotVerified") {
            assert_eq!(verdict, Verdict::Ignore, "{why}");
            break;
        }
        // A commit whose answer came late can already bring the payload.
        if is_late && verdict == Verdict::Accept {
            break;
        }
        assert!(why.contains("deadline"), "{verdict:?}: {why}");
        assert!(
            Instant::now() < by,
            "no verdict in time:\n{}",
            process.log()
        );
        is_late = true;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    loop {
        let head = tokio::time::timeout(WAIT, heads.message()).await;
        let head = head.unwrap_or_else(|_| panic!("not the head:\n{}", process.log()));
        match head.unwrap().unwrap().frame.unwrap() {
            Frame::Body(body) if body.root == el::root(&block).to_vec() => break,
            Frame::Body(_) => {}
            Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    }
    let (code, log) = stop(process).await;
    assert_eq!(code, Some(0), "{log}");
}

/// A custody column from gossip is ACCEPT after the real cl-verify found its proofs VALID, and REJECT with
/// another cell. No peer is there to ask, and the node stores the column and serves it.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_stores_the_columns_that_gossip_accepts() {
    use ethswarm_proto::common::Verdict;
    let network = node::Net::new();
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let (block, _) = network.signed_child_with_blob(7);
    let by = Instant::now() + WAIT;
    while node::import(&channel, &network, &block).await.0 != 1 {
        assert!(Instant::now() < by, "no import:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut gossip = node::Validate::open(&channel, &network).await;
    let index = told.custody_columns[0];
    let mut forged = node::zero_column(&block, index);
    // Another field element, which is in range.
    forged.column[0][31] = 1;
    let (verdict, why) = gossip.column(&forged).await;
    assert_eq!(verdict, Verdict::Reject, "{why}\n{}", child.log());
    let column = node::zero_column(&block, index);
    let (verdict, why) = gossip.column(&column).await;
    assert_eq!(verdict, Verdict::Accept, "{why}\n{}", child.log());
    let root = el::root(&block);
    let by = Instant::now() + WAIT;
    loop {
        let [_, by_root] = node::columns_served(&channel, &network, root, &[index]).await;
        if by_root == Ok(vec![(1, root.to_vec())]) {
            break;
        }
        assert!(Instant::now() < by, "{by_root:?}:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// A SIGKILL from 0 to 4 ms after the ACCEPT of a column, so before, in or after its write. The next start has
/// each column whole or not at all, and has the ones that an earlier start had. The node takes the columns
/// again, and serves them.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_has_only_whole_columns_after_a_kill() {
    use ethswarm_proto::common::Verdict;
    use ssz::Encode as _;
    let network = node::Net::new();
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let _verify = node::ClVerify::start(&host.verify, &network);
    let (block, _) = network.signed_child_with_blob(7);
    let root = el::root(&block);
    let sampled = das::custody_columns(U256::from(7), 8).unwrap();
    let env = node::data_dir(&host).join("columns/env");
    let stored = || {
        let store = cl_chain_columns::ColumnReader::open(&env).unwrap();
        store.columns_for_root(&root.0).unwrap()
    };
    let mut random = support::Random(0x1503);
    let mut kept = Vec::new();
    for sent in 0..=sampled.len() {
        let mut child = host.start();
        let channel = connect(&host.socket, &child).await;
        let (_open, told) = node::subscriptions(&channel, &network).await;
        if sent == 0 {
            let installed = node::bootstrap(&channel, &network, &network.anchor).await;
            installed.unwrap();
        }
        let by = Instant::now() + WAIT;
        while node::import(&channel, &network, &block).await.0 != 1 {
            assert!(Instant::now() < by, "no import:\n{}", child.log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let columns = stored();
        for (index, ssz) in &columns {
            assert!(sampled[..sent].contains(index), "column {index} came");
            let valid = node::zero_column(&block, *index).as_ssz_bytes();
            assert_eq!(*ssz, valid, "column {index} after {sent} kills");
        }
        let now: Vec<u64> = columns.into_iter().map(|(index, _)| index).collect();
        assert!(kept.iter().all(|index| now.contains(index)), "{now:?}");
        kept = now;

        let mut gossip = node::Validate::open(&channel, &network).await;
        if let Some(&index) = sampled.get(sent) {
            let column = node::zero_column(&block, index);
            let (verdict, why) = gossip.column(&column).await;
            assert_eq!(verdict, Verdict::Accept, "{why}\n{}", child.log());
            std::thread::sleep(Duration::from_micros(random.below(4_000)));
            child.kill();
            continue;
        }

        for &index in &sampled {
            let (verdict, why) = gossip.column(&node::zero_column(&block, index)).await;
            assert_eq!(verdict, Verdict::Accept, "{why}\n{}", child.log());
        }
        let custody = &told.custody_columns;
        let rows = Ok(vec![(1, root.to_vec()); custody.len()]);
        let by = Instant::now() + WAIT;
        while stored().len() < sampled.len()
            || node::columns_served(&channel, &network, root, custody).await[1] != rows
        {
            assert!(Instant::now() < by, "not served:\n{}", child.log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (code, log) = stop(child).await;
        assert_eq!(code, Some(0), "{log}");
        return;
    }
}

/// An install that fails after its anchor is on disk ends the process with 70, so systemd starts it
/// again, and that start completes the install.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_ends_after_a_half_install() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    // A leftover that cannot be deleted: the install deletes these last, after CURRENT names the anchor.
    let durable = node::data_dir(&host).join("durable");
    let stuck = durable.join("stuck.tmp");
    mkdir(&stuck, 0o700);
    std::fs::write(stuck.join("file"), "").unwrap();
    let mode = |mode| std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    // The stop of the process can end the stream before the answer.
    let failed = node::try_bootstrap(&channel, &network, &network.anchor).await;
    assert!(!matches!(failed, Ok(Ok(_))), "{failed:?}");
    let (code, text) = ended(&mut child).await;
    assert_eq!(code, Some(70), "{text}");
    let current = std::fs::read_to_string(durable.join("CURRENT")).unwrap();
    assert!(current.starts_with("anchor-"), "half installed: {current}");

    mode(0o700).unwrap();
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let again = node::bootstrap(&channel, &network, &network.anchor).await;
    assert_eq!(again.unwrap().head_root, network.anchor_root().0);
    assert_eq!(stop(child).await.0, Some(0));
}

/// A chain that does not lead to the anchor of the operator ends the start with 1: a restart cannot fix it.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_a_chain_with_a_lost_block() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let host = node::host(&network, "");
    let data = node::data_dir(&host);
    let block = node::import_before(&data, &network, &el, 7).await;
    let lost = node::import_without_parent(&data, &network, &block);
    let _verify = node::ClVerify::start(&host.verify, &network);
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    let operator = network.anchor_root();
    let want = format!("block {lost} does not lead to the operator anchor {operator}");
    assert!(log.contains(&want), "{log}");
}

/// A second cl-chain on one data directory ends with 1, and it changes nothing of the files of the
/// first one: the store opens before the file set, whose open removes what a crash left.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_keeps_a_second_process_off() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let first = host.start();
    connect(&host.socket, &first).await;
    let written = node::data_dir(&host).join("durable/CURRENT.tmp");
    std::fs::write(&written, "the first one writes this").unwrap();
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("the store "), "{log}");
    assert!(written.exists(), "{log}");
    assert_eq!(stop(first).await.0, Some(0));
}

/// A column store with a custody record and no file of its node ID holds the columns of an unknown node
/// ID, so the start refuses it. It refuses the store of another node ID too. With the file it starts
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_a_column_store_that_is_not_of_its_node_id() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    assert_eq!(stop(child).await.0, Some(0));

    let columns = node::data_dir(&host).join("columns");
    let store = cl_chain_columns::ColumnReader::open(columns.join("env")).unwrap();
    assert!(store.custody().unwrap().is_some());
    drop(store);
    let (marker, aside) = (columns.join(NODE_ID_FILE), columns.join("aside"));
    std::fs::rename(&marker, &aside).unwrap();
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("clear the store"), "{log}");
    assert!(!marker.exists(), "{log}");

    let of_another = format!("0x{}09\n", "00".repeat(31));
    std::fs::write(&marker, &of_another).unwrap();
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("clear the store"), "{log}");
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), of_another);

    std::fs::rename(&aside, &marker).unwrap();
    let child = host.start();
    connect(&host.socket, &child).await;
    assert_eq!(stop(child).await.0, Some(0));
}

/// Below the reserved floor the node serves, installs nothing and says so in its metrics.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_installs_nothing_below_the_floor() {
    let network = node::Net::new();
    let host = node::host(
        &network,
        "\n[chain.disk_budget]\nfloor_min_mib = 1000000000000\n",
    );
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let refused = node::bootstrap(&channel, &network, &network.anchor).await;
    let refused = refused.unwrap_err();
    assert!(refused.detail.contains("reserved floor"), "{refused:?}");
    assert_eq!(
        node::stamped_head(&node::data_dir(&host).join("store")),
        None
    );
    let metrics = node::metrics(&child.log()).await;
    assert!(metrics.contains("chain_disk_floor_reached 1"), "{metrics}");
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// A network config with another value of a compiled constant ends the start with 2. It does not
/// wait for cl-verify, and it makes nothing in the data directory.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_another_compiled_config_before_the_store() {
    let mut network = node::Net::new();
    network.yaml = network
        .yaml
        .replace("SHARD_COMMITTEE_PERIOD: 64", "SHARD_COMMITTEE_PERIOD: 65");
    let host = node::host(&network, "");
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(2), "{log}");
    assert!(log.contains("SHARD_COMMITTEE_PERIOD"), "{log}");
    assert!(!log.contains("cl-verify is not accepting"), "{log}");
    assert!(!node::data_dir(&host).exists(), "{log}");
}

/// A data directory that others can write, and an anchor of another network, end the start with 1.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_a_data_directory_that_it_cannot_trust() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    mkdir(&node::data_dir(&host), 0o770);
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("data directory"), "{log}");
    assert!(!node::data_dir(&host).join("store").exists(), "{log}");
    // Each caller of the socket could pass it, and the store is in their group.
    let open = std::fs::Permissions::from_mode(0o750);
    std::fs::set_permissions(node::data_dir(&host), open).unwrap();
    // A new store gets the group of the process, or of the directory.
    let grant = |path: &Path| std::os::unix::fs::chown(path, None, Some(me().1)).unwrap();
    grant(&node::data_dir(&host));
    let store = node::data_dir(&host).join("store");
    let mut held = None;
    for held_by_a_caller in [false, true] {
        assert_eq!(store.exists(), held_by_a_caller);
        if held_by_a_caller {
            let options = store_schema::env::WriterOptions::default();
            held = Some(store_schema::env::open_writer(&store, options).unwrap());
        }
        let (code, log) = ended(&mut host.start()).await;
        assert_eq!(code, Some(1), "{log}");
        assert!(log.contains("its group is the one of the socket"), "{log}");
    }
    drop(held);

    let mut other = node::Net::new();
    other.genesis[0] ^= 1;
    let other_host = node::host(&other, "");
    let _verify = node::ClVerify::start(&other_host.verify, &other);
    let el = el::El::start_on(network.link()).await;
    node::import_before(&node::data_dir(&other_host), &network, &el, 7).await;
    let (code, log) = ended(&mut other_host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("another network"), "{log}");
}

//! The operator's weak-subjectivity checkpoint against the two providers.

use super::*;
use crate::checkpoint::config::DEFAULT_MAX_BODY_BYTES;

fn ws(root: Root, epoch: u64) -> WsCheckpoint {
    WsCheckpoint { root, epoch }
}

/// The anchor of [`anchor0`], at `slot`.
fn anchor_at(slot: u64) -> Anchor0 {
    let (block, state) = anchor::<Mainnet>(slot);
    Anchor0 {
        root: block.message.tree_hash_root(),
        state_root: state.tree_hash_root(),
        block,
        state,
    }
}

/// A node finalized at `epoch` on a later block, which still serves the anchor `a`.
fn ahead(a: &Anchor0, epoch: u64) -> Node {
    let mut node = Node::honest(a, epoch);
    node.finalized_root = Root::repeat_byte(0x66);
    node
}

/// No block or state was asked for.
fn assert_no_body_requested(net: &Net) {
    for server in [&net.a, &net.b] {
        let paths = server.paths();
        assert!(
            !paths.iter().any(|p| p.starts_with("/eth/v2/")),
            "{paths:?}"
        );
    }
}

#[tokio::test]
async fn ws_root_mismatch_aborts() {
    let a0 = anchor0();
    let other = Root::repeat_byte(0x22);
    // The two providers agree with each other: first on the operator's epoch as their finalized
    // one, then on a later one, where only their block at the operator's epoch tells.
    for (node, finalized) in [(Node::honest(&a0, 5), 5), (ahead(&a0, 7), 7)] {
        let mut net = Net::start(node.clone(), node).await;
        net.ws = ws(other, 5);
        let err = net
            .run()
            .await
            .expect_err("the operator names another block");
        assert!(
            matches!(
                err,
                AnchorError::WsRootMismatch { epoch: 5, expected, got, .. }
                    if expected == other && got == a0.root
            ),
            "finalized {finalized}: {err:?}"
        );
        assert_eq!(err.exit_code(), 1);
        net.assert_aborted(&err, "ws_root_mismatch");
        assert_no_body_requested(&net);
    }
}

#[tokio::test]
async fn a_finalized_root_that_is_not_the_operators_at_the_same_epoch_aborts() {
    // Both providers have the operator's block at the slot, but finalized another one at that
    // epoch: their two answers contradict each other.
    let a0 = anchor0();
    let mut net = Net::start(ahead(&a0, 5), ahead(&a0, 5)).await;
    net.ws = ws(a0.root, 5);
    let err = net.run().await.expect_err("another root is finalized");
    net.assert_aborted(&err, "ws_root_mismatch");
    assert_no_body_requested(&net);
}

#[tokio::test]
async fn ws_epoch_mismatch_aborts() {
    // The right root with the epoch after its own: the checkpoint block of epoch 6 is the one
    // at slot 192.
    let a0 = anchor0();
    let next = anchor_at(192);
    let mut node = ahead(&a0, 7);
    node.headers
        .push((next.root, header_json(&next.block, next.root, true)));
    let mut net = Net::start(node.clone(), node).await;
    net.ws = ws(a0.root, 6);
    let err = net.run().await.expect_err("the epoch is not the block's");
    assert!(
        matches!(err, AnchorError::WsRootMismatch { epoch: 6, got, .. } if got == next.root),
        "{err:?}"
    );
    net.assert_aborted(&err, "ws_root_mismatch");
    assert_no_body_requested(&net);
}

#[tokio::test]
async fn the_anchor_is_the_operators_checkpoint_and_not_a_later_finalized_one() {
    let a0 = anchor0();
    let mut net = Net::start(ahead(&a0, 7), ahead(&a0, 8)).await;
    net.ws = ws(a0.root, 5);
    let anchor = net.run().await.unwrap();
    assert_eq!(anchor.block_root, root_hex(&a0.root));
    assert_eq!((anchor.slot, anchor.finalized_epoch), (SLOT, 5));
}

#[tokio::test]
async fn an_empty_boundary_slot_takes_the_last_block_before_it() {
    // Slots 159 and 160 are empty, so the checkpoint block of epoch 5 is the one at slot 158.
    let a0 = anchor_at(158);
    let net = Net::start(Node::honest(&a0, 5), Node::honest(&a0, 5)).await;
    let anchor = net.run().await.unwrap();
    assert_eq!((anchor.slot, anchor.epoch), (158, 4));
    assert_eq!(anchor.ws_checkpoint, format!("{}:5", root_hex(&a0.root)));
    for server in [&net.a, &net.b] {
        let asked: Vec<_> = server
            .paths()
            .into_iter()
            .filter_map(|p| p.strip_prefix("/eth/v1/beacon/headers/").map(str::to_owned))
            .collect();
        assert_eq!(asked, ["160", "159", "158"]);
    }
}

#[tokio::test]
async fn an_epoch_of_empty_slots_before_the_boundary_aborts() {
    // Slots 129 to 160 are empty: the search stops after one epoch and never reaches 128.
    let a0 = anchor_at(128);
    let net = Net::start(Node::honest(&a0, 5), Node::honest(&a0, 5)).await;
    let err = net.run().await.expect_err("no block within one epoch");
    net.assert_aborted(&err, "bad_response");
    assert!(err.to_string().contains("slots 129..=160"), "{err}");
    assert_no_body_requested(&net);
}

#[tokio::test]
async fn a_ws_epoch_that_a_provider_has_not_finalized_aborts() {
    let a0 = anchor0();
    for (a, b, provider) in [(4, 6, "alpha"), (6, 4, "beta")] {
        let mut net = Net::start(ahead(&a0, a), ahead(&a0, b)).await;
        net.ws = ws(a0.root, 5);
        let err = net.run().await.expect_err("one provider cannot confirm");
        assert!(
            matches!(
                &err,
                AnchorError::WsNotFinalized { provider: p, epoch: 5, finalized: 4 } if p == provider
            ),
            "{err:?}"
        );
        net.assert_aborted(&err, "ws_not_finalized");
        assert_no_body_requested(&net);
    }
}

#[tokio::test]
async fn one_provider_with_another_block_at_the_ws_epoch_aborts() {
    let a0 = anchor0();
    let mut other = a0.block.clone();
    other.message.proposer_index += 1;
    let other_root = other.message.tree_hash_root();
    let mut b = ahead(&a0, 7);
    b.headers = vec![(other_root, header_json(&other, other_root, true))];
    let mut net = Net::start(ahead(&a0, 7), b).await;
    net.ws = ws(a0.root, 5);
    let err = net.run().await.expect_err("B has another block");
    net.assert_aborted(&err, "providers_disagree");
    assert_no_body_requested(&net);
}

#[tokio::test]
async fn a_header_of_another_slot_than_asked_aborts() {
    // Both nodes answer slot 192 with the block of slot 160, instead of 404 or the block there.
    let a0 = anchor0();
    let mut node = ahead(&a0, 7);
    node.headers_at = vec![(192, header_json(&a0.block, a0.root, true))];
    let mut net = Net::start(node.clone(), node).await;
    net.ws = ws(a0.root, 6);
    let err = net.run().await.expect_err("slot 160 was not asked for");
    net.assert_aborted(&err, "bad_response");
    assert_no_body_requested(&net);
}

#[tokio::test]
async fn signed_wrapper_root_is_mismatch() {
    // kat_exempt: refuses the root of the signed wrapper; asserts no container root value
    let a0 = anchor0();
    let wrapper = a0.block.tree_hash_root();
    assert_ne!(wrapper, a0.root);
    let mut wrong = Node::honest(&a0, 5);
    wrong.finalized_root = wrapper;
    wrong.headers = vec![(wrapper, header_json(&a0.block, wrapper, true))];
    wrong.block = Some((wrapper, Bytes::from(a0.block.as_ssz_bytes())));

    // One provider reports the wrapper's root, then both, against the operator's root of the
    // message; last, the operator took the wrapper's root too, and only the hash tells.
    for (a, b, operator, name) in [
        (
            Node::honest(&a0, 5),
            wrong.clone(),
            a0.root,
            "providers_disagree",
        ),
        (wrong.clone(), wrong.clone(), a0.root, "ws_root_mismatch"),
        (wrong.clone(), wrong.clone(), wrapper, "block_root_mismatch"),
    ] {
        let mut net = Net::start(a, b).await;
        net.ws = ws(operator, 5);
        let err = net.run().await.expect_err("the wrapper's root is no root");
        net.assert_aborted(&err, name);
        if let AnchorError::BlockRootMismatch { expected, got } = err {
            assert_eq!((expected, got), (wrapper, a0.root));
        }
    }
}

#[tokio::test]
async fn the_anchor_records_the_operator_input_and_both_root_pairs() {
    let a0 = anchor0();
    let honest = Node::honest(&a0, 5);
    let names = ("Operator A", "Operator B");
    let net = Net::start_full(honest.clone(), honest, names, "", "/tok3n-s3cret").await;
    net.run().await.unwrap();
    let text = std::fs::read_to_string(net.out.join(ANCHOR_FILE)).unwrap();
    let anchor: Value = serde_json::from_str(&text).unwrap();
    let given = format!("{}:5", root_hex(&a0.root));
    assert_eq!(anchor["ws_checkpoint"], given);
    for (i, url) in [
        format!("http://127.0.0.1:{}", net.a.addr.port()),
        format!("http://beta.test:{}/…", net.b.addr.port()),
    ]
    .iter()
    .enumerate()
    {
        let p = &anchor["providers"][i];
        assert_eq!(p["url"], *url);
        assert_eq!(p["block_root"], root_hex(&a0.root));
        assert_eq!(p["state_root"], root_hex(&a0.state_root));
    }
    let log = net.run_log();
    assert!(!text.contains("tok3n") && !log.contains("tok3n"), "{log}");
    // The run log has the input from its first line, so an aborted run has it too.
    let start: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(start["event"], "start");
    assert_eq!(start["ws_checkpoint"], given);
}

#[tokio::test]
async fn a_state_over_the_default_cap_is_refused_before_it_is_read() {
    let a0 = anchor0();
    let mut b = Node::honest(&a0, 5);
    b.state = Some((a0.state_root, Reply::Declared(DEFAULT_MAX_BODY_BYTES + 1)));
    let net = Net::start(Node::honest(&a0, 5), b).await;
    let err = net.run().await.unwrap_err();
    assert!(
        matches!(
            err,
            AnchorError::BodyTooLarge { limit: DEFAULT_MAX_BODY_BYTES, content_length: Some(n), .. }
                if n == DEFAULT_MAX_BODY_BYTES + 1
        ),
        "{err:?}"
    );
    net.assert_aborted(&err, "body_too_large");
}

/// An anchor at the first slot of Sepolia's first Gloas epoch, and the clock at that slot.
fn sepolia_anchor() -> (Anchor0, WsCheckpoint, SystemTime) {
    const GLOAS_FORK_EPOCH: u64 = 353_024;
    let genesis = network_config::Network::Sepolia.genesis().unwrap();
    let slot = GLOAS_FORK_EPOCH * 32;
    let (mut block, mut state) = anchor::<Mainnet>(slot);
    state.genesis_time = genesis.genesis_time;
    state.genesis_validators_root = genesis.genesis_validators_root.into();
    state.fork.current_version = [0x90, 0, 0, 0x76];
    block.message.state_root = state.tree_hash_root();
    let anchor = Anchor0 {
        root: block.message.tree_hash_root(),
        state_root: block.message.state_root,
        block,
        state,
    };
    let ws = ws(anchor.root, GLOAS_FORK_EPOCH);
    let start = std::time::Duration::from_secs(genesis.genesis_time + slot * 12);
    (anchor, ws, SystemTime::UNIX_EPOCH + start)
}

/// Without a network and a well-formed operator checkpoint the command line stops a fetch before
/// it makes a request or the output directory. With them, the anchor must be of that network.
#[test]
fn a_fetch_needs_a_network_and_a_well_formed_ws_checkpoint_before_any_request() {
    let (a0, ws, now) = sepolia_anchor();
    let node = Node::honest(&a0, ws.epoch);
    let fixture = CheckNet::start(node.clone(), node);
    let net = &fixture.net;
    let fetch = |extra: &[&str], now: SystemTime| {
        let (config, out) = (net.config.to_str().unwrap(), net.out.to_str().unwrap());
        let args: Vec<String> = ["--config", config, "--out", out, "--quiet"]
            .iter()
            .chain(extra)
            .map(|a| (*a).to_owned())
            .collect();
        crate::checkpoint::cli::main_with(&args, &apart(), &move || now)
    };
    let root = root_hex(&a0.root);
    let checkpoint = ws.to_string();
    for extra in [
        &["--network", "sepolia"][..],
        &["--network", "sepolia", "--ws-checkpoint"],
        &["--network", "sepolia", "--ws-checkpoint", ""],
        &["--network", "sepolia", "--ws-checkpoint", &root],
        &[
            "--network",
            "sepolia",
            "--ws-checkpoint",
            &format!("5:{root}"),
        ],
        &[
            "--network",
            "sepolia",
            "--ws-checkpoint",
            &format!("{root}:five"),
        ],
        &["--ws-checkpoint", &checkpoint],
        &["--ws-checkpoint", &checkpoint, "--network", "devnet"],
    ] {
        assert_eq!(
            fetch(extra, now),
            crate::checkpoint::cli::EXIT_USAGE,
            "{extra:?}"
        );
        assert!(net.a.paths().is_empty() && net.b.paths().is_empty());
        assert!(!net.out.exists(), "{extra:?} made the output directory");
    }
    let day = std::time::Duration::from_secs(86_400);
    for (network, now, refusal) in [
        ("hoodi", now, "wrong_network"),
        ("sepolia", now - day, "future_anchor"),
        ("sepolia", now + 30 * day, "stale"),
    ] {
        let args = ["--network", network, "--ws-checkpoint", &checkpoint];
        assert_eq!(fetch(&args, now), 1, "{refusal}");
        net.assert_nothing_published();
        let log = net.run_log();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(last["refusal"], refusal);
    }
    let args = ["--network", "sepolia", "--ws-checkpoint", &checkpoint];
    assert_eq!(fetch(&args, now), 0);
    assert!(net.out.join(ANCHOR_FILE).exists());
}

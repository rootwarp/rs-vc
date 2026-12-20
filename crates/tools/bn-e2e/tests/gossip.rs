//! The real cl-p2p with the real cl-verify and a cl-chain process in node mode, over their sockets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/node.rs"]
mod node;
#[path = "support/p2p.rs"]
mod p2p;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/mod.rs"]
mod support;

use consensus_types::das::custody_columns;
use ethswarm_proto::common::Verdict;
use host::{connect, stop, WAIT};
use libp2p::identity::Keypair;
use std::time::Duration;
use tokio::time::{sleep, Instant};

/// The program of a [`host::Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-chain");

/// The real cl-p2p with `validate_gossip` uses the verdicts of the node: a valid block and its envelope
/// go on to another peer, and so does a custody column, which the node then has in its store. A block with a
/// bad signature is a REJECT. While cl-chain is away, nothing goes on. After its restart, a block on the head
/// of before does.
///
/// This test waits on the wall clock, which AGENTS.md does not allow for other tests. The clock of cl-chain
/// is the one of another process, so paused tokio time does not reach it. A block is valid only in its slot,
/// and cl-p2p waits 500 ms for a verdict. No step needs one slot to be in time: a verdict that is late is
/// IGNORE, and the step goes on with a block of the next slot, [`p2p::TRIES`] times at most.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_judges_the_gossip_of_cl_p2p() {
    let network = node::Net::of_now();
    let el = el::El::start_on(network.link()).await;
    let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
    let key = Keypair::generate_secp256k1();
    let host = node::host_of(&network, cl_p2p::service::node_id(&key).unwrap(), &extra);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let p2p = p2p::ClP2p::start(&host, &key, &[]).await;
    let stream = |open: u8| format!("p2p_gossip_stream_open{{lane=\"blocks\"}} {open}");
    assert!(p2p.shows(&stream(1), WAIT).await);
    let (_, told) = node::subscriptions(&channel, &network).await;
    let mut gossip = p2p::Gossip::start(&network, p2p.addr(), told.custody_columns[0]);
    let anchor = (network.anchor.clone(), network.state.clone());
    let tip = gossip.stores_a_column(&channel, &anchor).await;
    let tip = gossip.forwards(&channel, &tip).await;

    let rejected = "p2p_gossip_verdicts_total{lane=\"blocks\",verdict=\"reject\"} 1";
    let mut shown = false;
    for _ in 0..p2p::TRIES {
        let (mut forged, _) = gossip.next_block(&tip);
        forged.signature = tip.0.signature;
        assert!(!gossip.passes_on(&forged).await, "a bad signature");
        shown = p2p.shows(rejected, Duration::from_secs(1)).await;
        if shown {
            break;
        }
    }
    assert!(shown, "no REJECT:\n{}", child.log());

    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
    assert!(p2p.shows(&stream(0), WAIT).await);
    let (unjudged, _) = gossip.next_block(&tip);
    assert!(!gossip.passes_on(&unjudged).await, "cl-chain is away");

    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    assert!(p2p.shows(&stream(1), WAIT).await);
    assert!(p2p::is_head(&channel, &tip.0, WAIT).await, "the same head");
    gossip.forwards(&channel, &tip).await;
    p2p.stop();
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The custody columns of the node whose cl-p2p has `key`.
fn custody_of(key: &Keypair) -> Vec<u64> {
    custody_columns(cl_p2p::service::node_id(key).unwrap(), 4).unwrap()
}

/// A node gets the columns that it misses from another node, by root: node B has its custody columns of a
/// block, and node A has the block and none of its columns. Once the cl-p2p of A dials the one of B, the
/// column fetch of A gets each column that both must have, its cl-verify finds the proofs VALID, and A
/// serves the columns. B is the only peer of A, and gossip brought A no column, so B served them.
///
/// It waits on the wall clock for the reason of [`node_mode_judges_the_gossip_of_cl_p2p`].
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_gets_its_missing_columns_from_another_node() {
    let network = node::Net::of_now();
    let (block, _) = network.signed_child_with_blob(7);
    let root = el::root(&block);
    let key_b = Keypair::generate_secp256k1();
    let of_b = custody_of(&key_b);
    let shares = |key: &Keypair| custody_of(key).iter().any(|index| of_b.contains(index));
    // One key in eight has a custody column of B.
    let mut keys = (0..10_000).map(|_| Keypair::generate_secp256k1());
    let key_a = keys.find(shares).expect("a key with a column of B");
    let mut shared = custody_of(&key_a);
    shared.retain(|index| of_b.contains(index));

    let el_a = el::El::start_on(network.link()).await;
    let el_b = el::El::start_on(network.link()).await;
    let mut nodes = Vec::new();
    for (key, el) in [(&key_a, &el_a), (&key_b, &el_b)] {
        let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
        let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
        let host = node::host_of(&network, cl_p2p::service::node_id(key).unwrap(), &extra);
        let verify = node::ClVerify::start(&host.verify, &network);
        let child = host.start();
        let channel = connect(&host.socket, &child).await;
        let installed = node::bootstrap(&channel, &network, &network.anchor).await;
        installed.unwrap();
        verify.holds(network.state.validators.len() as u64).await;
        let by = Instant::now() + WAIT;
        while node::import(&channel, &network, &block).await.0 != 1 {
            assert!(Instant::now() < by, "no import:\n{}", child.log());
            sleep(Duration::from_millis(100)).await;
        }
        nodes.push((host, child, channel, verify));
    }
    let (host_b, child_b, channel_b, _verify_b) = nodes.pop().unwrap();
    let (host_a, child_a, channel_a, _verify_a) = nodes.pop().unwrap();

    let mut gossip = node::Validate::open(&channel_b, &network).await;
    for &index in &of_b {
        let (verdict, why) = gossip.column(&node::zero_column(&block, index)).await;
        assert_eq!(verdict, Verdict::Accept, "{why}\n{}", child_b.log());
    }
    drop(gossip);
    let rows = |columns: &[u64]| Ok(vec![(1, root.to_vec()); columns.len()]);
    let by = Instant::now() + WAIT;
    while node::columns_served(&channel_b, &network, root, &of_b).await[1] != rows(&of_b) {
        assert!(Instant::now() < by, "B has none:\n{}", child_b.log());
        sleep(Duration::from_millis(50)).await;
    }
    let [_, none] = node::columns_served(&channel_a, &network, root, &shared).await;
    assert_eq!(none, rows(&[]), "A has no peer yet");

    let p2p_b = p2p::ClP2p::start(&host_b, &key_b, &[]).await;
    let answered = "rpc_column_sidecars_answered_total{protocol=\"data_column_sidecars_by_root\"}";
    assert_eq!(p2p_b.count(answered).await, 0);
    let p2p_a = p2p::ClP2p::start(&host_a, &key_a, &[p2p_b.addr()]).await;
    // The `p2p_socket` of cl-chain.
    let socket = host_a.verify.with_file_name("cl-p2p.sock");
    std::os::unix::fs::symlink(p2p_a.socket(), socket).unwrap();
    let by = Instant::now() + WAIT;
    while node::columns_served(&channel_a, &network, root, &shared).await[1] != rows(&shared) {
        assert!(Instant::now() < by, "A got none:\n{}", child_a.log());
        sleep(Duration::from_millis(50)).await;
    }
    assert!(p2p_b.count(answered).await >= shared.len() as u64);

    p2p_a.stop();
    p2p_b.stop();
    for child in [child_a, child_b] {
        let (code, log) = stop(child).await;
        assert_eq!(code, Some(0), "{log}");
    }
}

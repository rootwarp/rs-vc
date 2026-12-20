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

use host::{connect, stop, WAIT};
use std::time::Duration;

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
    let key = libp2p::identity::Keypair::generate_secp256k1();
    let host = node::host_of(&network, cl_p2p::service::node_id(&key).unwrap(), &extra);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let p2p = p2p::ClP2p::start(&host, &key).await;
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

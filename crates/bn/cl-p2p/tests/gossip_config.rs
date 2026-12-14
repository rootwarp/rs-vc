//! The gossip topics that cl-p2p subscribes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_p2p::custody::CustodySubscriptions;
use cl_p2p::gossip::TopicList;
use cl_p2p::service::digests::DigestTopics;
use ethswarm_proto::chain::WatchSubscriptionsResponseBody;
use p2p_wire::gossip::GossipKind;
use std::time::Duration;

/// The list of the Sepolia probe. It names the bid topic, to capture its messages.
const PROBE: &str = include_str!("../../../../ops/probe/gossip-topics.toml");

/// The kinds that cl-p2p subscribes with the topic list `list`, for a custody of each column and
/// three fork digests: at the start, and under each digest.
fn subscribed(list: &str) -> Vec<GossipKind> {
    let digests = [[1; 4], [2; 4], [3; 4]];
    let body = WatchSubscriptionsResponseBody {
        custody_columns: (0..128).collect(),
        fork_digests: digests.iter().map(|digest| digest.to_vec()).collect(),
        ..Default::default()
    };
    let body = CustodySubscriptions::from_chain(&body).unwrap();
    let list = TopicList::parse(list).unwrap();
    let mut topics = DigestTopics::new(list, Duration::ZERO, body);
    let mut all = topics.start_topics();
    for (index, digest) in digests.into_iter().enumerate() {
        all.extend(topics.topics_under(digest, index));
    }
    all.into_iter().map(|topic| topic.kind).collect()
}

/// v1 does not subscribe `execution_payload_bid`: cl-p2p adds only the subnets of the node to its
/// topic list, so it has the bid topic only if the list names it, as the list of the probe does.
#[test]
fn bid_topic_not_subscribed() {
    let kinds = subscribed("topics = [\"beacon_block\"]");
    assert_eq!(kinds.len(), 2 * 129 + 129 + 128);
    assert!(!kinds.contains(&GossipKind::ExecutionPayloadBid));
    assert!(subscribed(PROBE).contains(&GossipKind::ExecutionPayloadBid));
}

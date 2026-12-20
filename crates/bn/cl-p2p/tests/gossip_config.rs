//! The gossip topics that cl-p2p subscribes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::gossip::dispatch::has_validation;
use cl_p2p::custody::CustodySubscriptions;
use cl_p2p::gossip::TopicList;
use cl_p2p::service::digests::DigestTopics;
use ethswarm_proto::chain::{Topic, WatchSubscriptionsResponseBody};
use p2p_wire::gossip::GossipKind;
use std::collections::BTreeSet;
use std::time::Duration;

/// The list of the node, as shipped.
const SHIPPED: &str = include_str!("../gossip-topics.toml");

/// The kinds that cl-p2p subscribes with the topic list `list`, for two attestation subnets, a
/// custody of each column and three fork digests: at the start, and under each digest.
fn subscribed(list: &str) -> Vec<GossipKind> {
    let digests = [[1; 4], [2; 4], [3; 4]];
    let body = WatchSubscriptionsResponseBody {
        attnets: vec![5, 6],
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

/// With the shipped list the node subscribes each topic that cl-chain validates, and no other: a
/// missing one gets to nobody, and cl-chain says IGNORE to each message of an additional one.
#[test]
fn the_node_subscribes_the_topics_that_cl_chain_validates() {
    let subscribed: BTreeSet<String> = subscribed(SHIPPED)
        .into_iter()
        .map(|kind| match kind {
            GossipKind::BeaconAttestation { .. } => "beacon_attestation".to_owned(),
            GossipKind::DataColumnSidecar { .. } => "data_column_sidecar".to_owned(),
            other => other.to_string(),
        })
        .collect();
    let validated: BTreeSet<String> = (0..=64)
        .filter_map(|topic| Topic::try_from(topic).ok())
        .filter(|topic| has_validation(*topic))
        .map(|topic| {
            topic
                .as_str_name()
                .trim_start_matches("TOPIC_")
                .to_lowercase()
        })
        .collect();
    assert_eq!(subscribed, validated);
    assert_eq!(validated.len(), 9);
}

/// v1 does not subscribe `execution_payload_bid`: cl-p2p adds only the subnets of the node to its
/// topic list, so it has the bid topic only if the list names it.
#[test]
fn bid_topic_not_subscribed() {
    let kinds = subscribed("topics = [\"beacon_block\"]");
    assert_eq!(kinds.len(), 2 * 131 + 131 + 130);
    for kinds in [kinds, subscribed(SHIPPED)] {
        assert!(!kinds.contains(&GossipKind::ExecutionPayloadBid));
    }
}

//! Publish of a reconstructed column on a subscribed data-column subnet.
//!
//! [`publish`] sends the sidecar SSZ on `topic` only when this node is subscribed to that
//! topic. A topic that is not subscribed is refused. After reconstruction, cl-chain offers
//! each recovered column on `WatchPublish`, and the owner publishes the ones of subscribed
//! subnets.

use super::IgnoreAll;
use libp2p::gossipsub::MessageId;
use p2p_wire::gossip::GossipTopic;

/// Why a column was not published.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The node is not subscribed to `topic`.
    #[error("not subscribed to {0}")]
    NotSubscribed(String),
    /// gossipsub refused the publish.
    #[error("gossipsub publish: {0}")]
    Gossip(String),
}

/// Publishes `ssz` on `topic` when this node is subscribed to `topic`.
///
/// # Errors
///
/// [`PublishError::NotSubscribed`] when `topic` is not in the subscribed set.
/// [`PublishError::Gossip`] when gossipsub refuses the publish.
pub fn publish(
    gossip: &mut IgnoreAll,
    topic: &GossipTopic,
    ssz: &[u8],
) -> Result<MessageId, PublishError> {
    gossip.publish(topic, ssz)
}

/// Publishes one `WatchPublish` body when it names a subscribed data-column subnet.
///
/// A body of another topic, a missing envelope, or a subnet that is not subscribed is skipped.
///
/// # Errors
///
/// [`PublishError::Gossip`] when gossipsub refuses a subscribed publish.
pub fn publish_body(
    gossip: &mut IgnoreAll,
    body: &ethswarm_proto::chain::WatchPublishResponseBody,
) -> Result<(), PublishError> {
    use ethswarm_proto::chain::Topic;
    if body.topic != Topic::DataColumnSidecar as i32 {
        return Ok(());
    }
    let Some(payload) = body.payload.as_ref() else {
        return Ok(());
    };
    let Ok(digest) = <[u8; 4]>::try_from(payload.fork_digest.as_slice()) else {
        return Ok(());
    };
    let topic = GossipTopic::new(
        digest,
        p2p_wire::gossip::GossipKind::DataColumnSidecar {
            subnet_id: u64::from(body.subnet_id),
        },
    );
    match publish(gossip, &topic, &payload.ssz) {
        Ok(_) | Err(PublishError::NotSubscribed(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::gossip::config::GossipConfig;
    use crate::gossip::{Captured, Handled, IgnoreAllEvent};
    use consensus_types::caps::NetworkCaps;
    use consensus_types::Minimal;
    use futures::StreamExt as _;
    use libp2p::gossipsub::MessageAcceptance;
    use libp2p::identity::Keypair;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{Multiaddr, Swarm, SwarmBuilder};
    use p2p_wire::gossip::{GossipKind, TopicCaps};
    use prometheus_client::registry::Registry;
    use std::time::Duration;

    const DIGEST: [u8; 4] = [0xab, 0xcd, 0x00, 0x49];
    const HEARTBEAT: Duration = Duration::from_millis(100);
    const WAIT: Duration = Duration::from_secs(20);

    fn column(subnet_id: u64) -> GossipTopic {
        GossipTopic::new(DIGEST, GossipKind::DataColumnSidecar { subnet_id })
    }

    fn caps() -> TopicCaps {
        TopicCaps::gloas::<Minimal>(&NetworkCaps::from_blob_schedule(21, &[]))
    }

    fn config(subnet_id: u64) -> GossipConfig {
        let mut cfg = GossipConfig::new(vec![column(subnet_id)], caps(), Duration::from_secs(60));
        cfg.heartbeat_interval = HEARTBEAT;
        cfg.heartbeat_initial_delay = HEARTBEAT;
        cfg
    }

    fn gossip(subnet_id: u64) -> IgnoreAll {
        let mut registry = Registry::default();
        IgnoreAll::new(&config(subnet_id), &mut registry).unwrap()
    }

    fn swarm(subnet_id: u64) -> Swarm<IgnoreAll> {
        let key = Keypair::generate_secp256k1();
        let handler: crate::gossip::Handler = Box::new(|_: Captured| Handled::Later);
        let gossip = gossip(subnet_id).with_handler(handler);
        SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_other_transport(crate::m2a_session::memory_transport)
            .unwrap()
            .with_behaviour(|_| gossip)
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
            .build()
    }

    async fn listen(node: &mut Swarm<IgnoreAll>) -> Multiaddr {
        node.listen_on("/memory/0".parse().unwrap()).unwrap();
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                return address;
            }
        }
    }

    /// A publish on a subnet that this node does not subscribe is refused.
    #[test]
    fn publish_refuses_an_unsubscribed_subnet() {
        let mut gossip = gossip(0);
        let err = publish(&mut gossip, &column(1), b"sidecar").unwrap_err();
        assert!(
            matches!(err, PublishError::NotSubscribed(_)),
            "An unsubscribed subnet must not be published: {err}"
        );
    }

    /// A publish on a subscribed subnet is not refused as unsubscribed.
    #[test]
    fn publish_of_a_subscribed_subnet_is_not_refused_as_unsubscribed() {
        let mut gossip = gossip(0);
        let got = publish(&mut gossip, &column(0), b"sidecar");
        assert!(
            !matches!(got, Err(PublishError::NotSubscribed(_))),
            "A subscribed subnet must not be refused as unsubscribed: {got:?}"
        );
    }

    /// Three peers on one column subnet: the publisher sends a recovered column, and the
    /// other two peers take it and ACCEPT it.
    #[tokio::test]
    async fn recovered_column_is_published_and_accepted_by_the_other_peers() {
        let mut a = swarm(7);
        let mut b = swarm(7);
        let mut c = swarm(7);
        let addr_a = listen(&mut a).await;
        let addr_b = listen(&mut b).await;
        b.dial(addr_a.clone()).unwrap();
        c.dial(addr_a).unwrap();
        c.dial(addr_b).unwrap();

        let payload = b"recovered-column-7".to_vec();
        let mut published = false;
        let mut accepted = [false, false];
        let deadline = tokio::time::Instant::now() + WAIT;
        while !(accepted[0] && accepted[1]) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "The other peers did not accept the recovered column."
            );
            tokio::select! {
                event = a.select_next_some() => {
                    if !published && a.behaviour().mesh_len(&crate::gossip::config::topic_hash(&column(7))) >= 2 {
                        publish(a.behaviour_mut(), &column(7), &payload).expect("The subscribed subnet must publish.");
                        published = true;
                    }
                    let _ = event;
                }
                event = b.select_next_some() => {
                    if let SwarmEvent::Behaviour(IgnoreAllEvent::Handed { source, message_id, .. }) = event {
                        assert!(b.behaviour_mut().report(&message_id, &source, MessageAcceptance::Accept));
                        accepted[0] = true;
                    }
                }
                event = c.select_next_some() => {
                    if let SwarmEvent::Behaviour(IgnoreAllEvent::Handed { source, message_id, .. }) = event {
                        assert!(c.behaviour_mut().report(&message_id, &source, MessageAcceptance::Accept));
                        accepted[1] = true;
                    }
                }
            }
        }
        assert!(published, "The publisher must send the recovered column.");
        assert_eq!(
            accepted,
            [true, true],
            "Both other peers must ACCEPT the column."
        );
    }
}

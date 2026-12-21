//! The gossip hand-off to chain.v1, with the AC8 grace of [`crate::chain_link::Health`] and the
//! gossip prefilter of `p2p-wire`.
//!
//! The prefilter runs first. A message that it IGNOREs or REJECTs does not go to cl-chain. A
//! message that passes is not ACCEPT: cl-chain must validate it. While chain.v1 is down, each
//! message that passed the prefilter is IGNORE and Validate is not called. The inner handler
//! runs only while [`Health::may_validate`] is true.

use super::limiter::{Admit, CapHits, TopicLimiter};
use super::{Captured, Handled, Handler};
use crate::chain_link::Health;
use consensus_types::EthSpec;
use libp2p::gossipsub::TopicHash;
use p2p_wire::gossip::{PreVerdict, Prefilter};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Runs the rate limiter before `inner`. A message past the per-slot cap is IGNORE.
/// The sender is recorded on `hits` so the owner can apply the application-score
/// penalty. Validate does not run. The service runs the prefilter before this
/// limiter, so a message that the prefilter IGNOREs does not spend the cap.
pub fn with_rate_limit(
    limiter: Arc<Mutex<TopicLimiter>>,
    hits: CapHits,
    mut inner: Handler,
) -> Handler {
    Box::new(move |captured: Captured| {
        let topic = TopicHash::from_raw(captured.topic.clone());
        let (admit, slot) = {
            let mut limiter = limiter.lock().unwrap_or_else(PoisonError::into_inner);
            let slot = limiter.slot_at(captured.recv_wall);
            let admit = limiter.admit(captured.source, &topic, captured.recv_wall);
            (admit, slot)
        };
        match admit {
            Admit::Allow => inner(captured),
            Admit::OverCap => {
                hits.record(captured.source, slot);
                Handled::Ignore
            }
        }
    })
}

/// Wraps `inner` so that a down chain.v1 IGNOREs without a Validate call.
pub fn with_grace(health: Arc<Health>, mut inner: Handler) -> Handler {
    Box::new(move |captured: Captured| {
        if !health.may_validate() {
            return Handled::Ignore;
        }
        inner(captured)
    })
}

/// Runs the gossip prefilter on the decompressed SSZ of `captured` before `inner`. IGNORE and
/// REJECT stay here. A message that passes goes to `inner`. The prefilter never ACCEPTs.
pub fn with_prefilter<E: EthSpec>(prefilter: Prefilter<E>, mut inner: Handler) -> Handler {
    Box::new(move |captured: Captured| {
        let now_ms = unix_ms(captured.recv_wall);
        match prefilter.prefilter_ssz(&captured.topic, &captured.data, now_ms) {
            Ok(_) => inner(captured),
            Err(PreVerdict::Ignore(_)) => Handled::Ignore,
            Err(PreVerdict::Reject(_)) => Handled::Reject,
        }
    })
}

/// Unix milliseconds of `at`, 0 before the epoch.
fn unix_ms(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_link::Health;
    use consensus_types::Mainnet;
    use libp2p::PeerId;
    use network_config::{ChainConfig, Network};
    use p2p_wire::gossip::{GossipKind, GossipTopic};
    use p2p_wire::testkit;
    use prometheus_client::registry::Registry;
    use ssz::Encode;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    fn captured() -> Captured {
        Captured {
            recv_mono: Instant::now(),
            recv_wall: SystemTime::now(),
            topic: "/eth2/01020304/beacon_block/ssz_snappy".into(),
            message_id: vec![1, 2, 3],
            source: PeerId::random(),
            data: vec![0; 8],
        }
    }

    fn sepolia() -> (ChainConfig, Prefilter<Mainnet>, [u8; 4], u64) {
        let network = Network::Sepolia;
        let config = ChainConfig::load(network).unwrap();
        let genesis = network.genesis().unwrap();
        let prefilter = Prefilter::new(&config, &genesis);
        let slot_ms = config.slot_duration_ms();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let slot = now_ms.saturating_sub(genesis.genesis_time * 1000) / slot_ms;
        let digest = network_config::digest::compute_fork_digest(
            &config,
            &genesis.genesis_validators_root,
            Mainnet::epoch_at_slot(slot),
        )
        .unwrap();
        (config, prefilter, digest, slot)
    }

    fn block_captured(digest: [u8; 4], data: Vec<u8>) -> Captured {
        Captured {
            recv_mono: Instant::now(),
            recv_wall: SystemTime::now(),
            topic: GossipTopic::new(digest, GossipKind::BeaconBlock).to_string(),
            message_id: vec![1, 2, 3],
            source: PeerId::random(),
            data,
        }
    }

    fn counting_inner() -> (Handler, Arc<AtomicU64>) {
        let calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&calls);
        let inner: Handler = Box::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Handled::Later
        });
        (inner, calls)
    }

    /// While chain.v1 is down, the bridge IGNOREs and does not call the Validate handler.
    #[test]
    fn down_ignores_without_validate() {
        let health = Arc::new(Health::new(Duration::from_secs(12), 32));
        health.missed_deadline();
        let calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&calls);
        let inner: Handler = Box::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Handled::Later
        });
        let mut bridge = with_grace(Arc::clone(&health), inner);
        assert_eq!(
            bridge(captured()),
            Handled::Ignore,
            "A down chain.v1 must IGNORE the message."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "A down chain.v1 must not call Validate."
        );
    }

    /// Bytes that do not decode are REJECT. Validate does not run.
    #[test]
    fn invalid_ssz_is_reject_without_validate() {
        let (_, prefilter, digest, _) = sepolia();
        let (inner, calls) = counting_inner();
        let mut bridge = with_prefilter(prefilter, inner);
        let got = bridge(block_captured(digest, vec![0xff; 8]));
        assert_eq!(
            got,
            Handled::Reject,
            "SSZ that does not decode must be REJECT."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "REJECT of the prefilter must not call Validate."
        );
    }

    /// A block of a future slot is IGNORE. Validate does not run.
    #[test]
    fn future_slot_is_ignore_without_validate() {
        let (config, prefilter, _, slot) = sepolia();
        let future = slot + 32;
        let data = testkit::gloas_block::<Mainnet>(future).as_ssz_bytes();
        let digest = network_config::digest::compute_fork_digest(
            &config,
            &Network::Sepolia.genesis().unwrap().genesis_validators_root,
            Mainnet::epoch_at_slot(future),
        )
        .unwrap();
        let (inner, calls) = counting_inner();
        let mut bridge = with_prefilter(prefilter, inner);
        let got = bridge(block_captured(digest, data));
        assert_eq!(
            got,
            Handled::Ignore,
            "A block of a future slot must be IGNORE."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "IGNORE of the prefilter must not call Validate."
        );
    }

    /// A valid block is not ACCEPT. The inner handler still decides.
    #[test]
    fn a_valid_block_goes_to_the_inner_handler() {
        let (_, prefilter, digest, slot) = sepolia();
        let data = testkit::gloas_block::<Mainnet>(slot).as_ssz_bytes();
        let (inner, calls) = counting_inner();
        let mut bridge = with_prefilter(prefilter, inner);
        let got = bridge(block_captured(digest, data));
        assert_eq!(
            got,
            Handled::Later,
            "A message that passes the prefilter must wait for cl-chain. It is never ACCEPT here."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "A message that passes the prefilter must go to Validate."
        );
    }

    /// Future-slot junk must not spend the `beacon_block` cap. The valid block that
    /// follows still goes to Validate.
    #[test]
    fn future_slot_junk_does_not_spend_the_block_cap() {
        let (config, prefilter, _, slot) = sepolia();
        let future = slot + 32;
        let genesis = Network::Sepolia.genesis().unwrap();
        let current_digest = network_config::digest::compute_fork_digest(
            &config,
            &genesis.genesis_validators_root,
            Mainnet::epoch_at_slot(slot),
        )
        .unwrap();
        let future_digest = network_config::digest::compute_fork_digest(
            &config,
            &genesis.genesis_validators_root,
            Mainnet::epoch_at_slot(future),
        )
        .unwrap();
        let mut registry = Registry::default();
        let limiter = Arc::new(Mutex::new(TopicLimiter::new(
            crate::gossip::RateCaps::spec_derived::<Mainnet>(),
            config.slot_duration_ms(),
            genesis.genesis_time.saturating_mul(1000),
            &mut registry,
        )));
        let hits = CapHits::default();
        let (inner, calls) = counting_inner();
        // The same wrap order as the service. The prefilter runs before the
        // rate limiter, so junk that the prefilter IGNOREs does not spend the cap.
        let mut bridge = with_prefilter(prefilter, with_rate_limit(limiter, hits, inner));
        let peer = PeerId::random();
        for i in 0..2 {
            let mut junk = block_captured(
                future_digest,
                testkit::gloas_block::<Mainnet>(future).as_ssz_bytes(),
            );
            junk.source = peer;
            junk.message_id = vec![i, 9, 9];
            assert_eq!(
                bridge(junk),
                Handled::Ignore,
                "A future-slot block must be IGNORE."
            );
        }
        let mut valid = block_captured(
            current_digest,
            testkit::gloas_block::<Mainnet>(slot).as_ssz_bytes(),
        );
        valid.source = peer;
        valid.message_id = vec![3, 9, 9];
        assert_eq!(
            bridge(valid),
            Handled::Later,
            "The valid block after future-slot junk must still go to Validate."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "Validate must run for the valid block after future-slot junk."
        );
    }

    /// A second over-cap slot takes the peer to the graylist threshold.
    #[test]
    fn repeat_over_cap_across_slots_reaches_graylist() {
        use crate::peers::scoring::{
            global_params, PeerPenalties, CAP_PENALTY_POINTS, DEFAULT_GRAYLIST_THRESHOLD,
        };

        let hits = CapHits::default();
        let peer = PeerId::random();
        hits.record(peer, 1);
        let first = hits.drain();
        assert_eq!(first, vec![peer]);
        let mut penalties = PeerPenalties::new(&global_params(12_000, 32));
        let score = penalties.record(peer, hits.penalty_points(peer), None);
        assert_eq!(
            score, -CAP_PENALTY_POINTS,
            "The first over-cap slot must take the mesh-eviction penalty."
        );
        assert!(
            score > DEFAULT_GRAYLIST_THRESHOLD,
            "The first over-cap slot must stay above the graylist. Score: {score}."
        );

        hits.record(peer, 2);
        let second = hits.drain();
        assert_eq!(second, vec![peer]);
        let score = penalties.record(peer, hits.penalty_points(peer), None);
        assert!(
            score < DEFAULT_GRAYLIST_THRESHOLD,
            "A second over-cap slot must take the peer below the graylist. Score: {score}."
        );
    }

    /// Two over-cap slots more than one epoch apart keep the peer above the graylist.
    #[test]
    fn over_cap_slots_far_apart_do_not_graylist() {
        use crate::peers::scoring::{
            global_params, PeerPenalties, CAP_PENALTY_POINTS, DEFAULT_GRAYLIST_THRESHOLD,
        };

        const SLOTS_PER_EPOCH: u64 = 32;
        let hits = CapHits::default();
        let peer = PeerId::random();
        hits.record(peer, 1);
        let first = hits.drain();
        assert_eq!(first, vec![peer]);
        let mut penalties = PeerPenalties::new(&global_params(12_000, SLOTS_PER_EPOCH));
        let score = penalties.record(peer, hits.penalty_points(peer), None);
        assert_eq!(
            score, -CAP_PENALTY_POINTS,
            "The first over-cap slot must take the mesh-eviction penalty."
        );

        let later = 1 + SLOTS_PER_EPOCH + 1;
        hits.record(peer, later);
        let second = hits.drain();
        assert_eq!(second, vec![peer]);
        let points = hits.penalty_points(peer);
        assert_eq!(
            points, CAP_PENALTY_POINTS,
            "An over-cap slot more than one epoch after the first must take the first-slot penalty."
        );
        let score = penalties.record(peer, points, None);
        assert!(
            score > DEFAULT_GRAYLIST_THRESHOLD,
            "Two over-cap slots more than one epoch apart must stay above the graylist. Score: {score}."
        );
    }

    /// While chain.v1 is down, invalid SSZ is still REJECT. The prefilter runs first.
    #[test]
    fn down_still_rejects_invalid_ssz() {
        let health = Arc::new(Health::new(Duration::from_secs(12), 32));
        health.missed_deadline();
        let (_, prefilter, digest, _) = sepolia();
        let (inner, calls) = counting_inner();
        let mut bridge = with_prefilter(prefilter, with_grace(health, inner));
        let got = bridge(block_captured(digest, vec![0xff; 8]));
        assert_eq!(
            got,
            Handled::Reject,
            "Invalid SSZ must be REJECT while chain.v1 is down."
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

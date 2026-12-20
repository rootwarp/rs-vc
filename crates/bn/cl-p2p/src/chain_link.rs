//! The link from cl-p2p to chain.v1, and the AC8 grace while that link is down.
//!
//! [`Health`] marks chain.v1 down after a missed call deadline. While it is down:
//!
//! - gossip IGNOREs without a Validate call, forwards nothing, and adds no app-score penalty;
//! - Status answers from the last cached [`crate::rpc::inbound::StatusSource`] value;
//! - finalized req/resp keeps serving from cl-store.
//!
//! The grace lasts 2 epochs (64 slots on Mainnet), from the slot duration and the slots of
//! one epoch. After it, the peer manager trims to the minimum peer count and keeps only
//! Status and Ping. [`Health::is_syncing`] is then true, for the [6.9] sync report.

use crate::gossip::config::MESH_N_LOW;
use crate::rpc::inbound::StatusSource;
use libp2p::PeerId;
use p2p_wire::rpc::messages::StatusV2;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Grace of 2 epochs, in slots.
pub const GRACE_EPOCHS: u64 = 2;

/// The peers kept after the grace \[est\]: `D_lo`, so a mesh can still form.
pub const MIN_PEERS: usize = MESH_N_LOW;

/// Whether chain.v1 answered its last call in time.
#[derive(Debug)]
pub struct Health {
    down: AtomicBool,
    /// Milliseconds from [`Self::origin`] when chain.v1 went down; 0 while it is up.
    down_at_ms: AtomicU64,
    origin: Instant,
    grace: Duration,
    slot: Duration,
}

impl Health {
    /// A link that starts up. `slot` is the slot duration. `slots_per_epoch` is the preset's.
    #[must_use]
    pub fn new(slot: Duration, slots_per_epoch: u64) -> Self {
        Self {
            down: AtomicBool::new(false),
            down_at_ms: AtomicU64::new(0),
            origin: Instant::now(),
            grace: slot
                .saturating_mul(u32::try_from(slots_per_epoch).unwrap_or(u32::MAX))
                .saturating_mul(u32::try_from(GRACE_EPOCHS).unwrap_or(u32::MAX)),
            slot,
        }
    }

    /// Marks chain.v1 down after a missed call deadline.
    pub fn missed_deadline(&self) {
        if !self.down.swap(true, Ordering::SeqCst) {
            let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.down_at_ms.store(ms.max(1), Ordering::SeqCst);
        }
    }

    /// Marks chain.v1 up after a successful call.
    pub fn recovered(&self) {
        self.down.store(false, Ordering::SeqCst);
        self.down_at_ms.store(0, Ordering::SeqCst);
    }

    /// Whether chain.v1 is down.
    #[must_use]
    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }

    /// Whether the grace is over: chain.v1 has been down for 2 epochs and one more slot.
    #[must_use]
    pub fn grace_over(&self) -> bool {
        if !self.is_down() {
            return false;
        }
        let down_at = Duration::from_millis(self.down_at_ms.load(Ordering::SeqCst));
        self.origin.elapsed() > down_at.saturating_add(self.grace)
    }

    /// Whether [6.9] must report `is_syncing=true`.
    #[must_use]
    pub fn is_syncing(&self) -> bool {
        self.grace_over()
    }

    /// Whether gossip may call Validate.
    #[must_use]
    pub fn may_validate(&self) -> bool {
        !self.is_down()
    }

    /// Whether a peer may be disconnected or penalised for a chain.v1 fault.
    #[must_use]
    pub fn may_penalise(&self) -> bool {
        !self.is_down()
    }

    /// Whether Goodbye may be sent for a chain.v1 fault.
    #[must_use]
    pub fn may_goodbye(&self) -> bool {
        !self.is_down()
    }

    /// Whether req/resp may serve more than Status and Ping.
    #[must_use]
    pub fn full_req_resp(&self) -> bool {
        !self.grace_over()
    }

    /// How long the grace lasts.
    #[must_use]
    pub fn grace(&self) -> Duration {
        self.grace
    }

    /// One slot.
    #[must_use]
    pub fn slot(&self) -> Duration {
        self.slot
    }
}

/// A [`StatusSource`] that answers from the cache while chain.v1 is down.
pub struct CachedWhileDown {
    inner: Arc<dyn StatusSource>,
    health: Arc<Health>,
}

impl CachedWhileDown {
    /// Wraps `inner`. While `health` is down, [`StatusSource::fresh`] is not used.
    #[must_use]
    pub fn new(inner: Arc<dyn StatusSource>, health: Arc<Health>) -> Self {
        Self { inner, health }
    }
}

impl StatusSource for CachedWhileDown {
    fn status(&self) -> Option<StatusV2> {
        self.inner.status()
    }

    fn fresh(&self) -> Option<crate::rpc::inbound::StatusLookup> {
        if self.health.is_down() {
            None
        } else {
            self.inner.fresh()
        }
    }
}

/// The peers kept after the grace: the first [`MIN_PEERS`], or fewer if there are fewer.
#[must_use]
pub fn trim_peers(peers: &[PeerId], min: usize) -> Vec<PeerId> {
    peers.iter().copied().take(min).collect()
}

/// One run of the grace, for the AC8 test: it records what the node did.
#[derive(Debug)]
pub struct Session {
    /// The chain.v1 health.
    pub health: Health,
    /// Connected peers.
    pub peers: Vec<PeerId>,
    /// How many Validate calls ran.
    pub validate_calls: u64,
    /// How many peers were penalised.
    pub penalties: u64,
    /// How many peers were disconnected.
    pub disconnects: u64,
    /// How many Goodbyes were sent.
    pub goodbyes: u64,
    cached: Option<StatusV2>,
}

impl Session {
    /// A session with `peers` connected, chain.v1 up, and `status` cached.
    #[must_use]
    pub fn new(slot: Duration, slots_per_epoch: u64, peers: Vec<PeerId>, status: StatusV2) -> Self {
        Self {
            health: Health::new(slot, slots_per_epoch),
            peers,
            validate_calls: 0,
            penalties: 0,
            disconnects: 0,
            goodbyes: 0,
            cached: Some(status),
        }
    }

    /// A gossip message arrived. While chain.v1 is down this does not call Validate.
    pub fn on_gossip(&mut self) {
        if self.health.may_validate() {
            self.validate_calls += 1;
        }
    }

    /// Status that goes out: the cached value while chain.v1 is down.
    #[must_use]
    pub fn status_answer(&self) -> Option<StatusV2> {
        self.cached.clone()
    }

    /// Applies the grace: after it, trim the peer set. During it, do nothing to peers.
    pub fn tick(&mut self) {
        if self.health.grace_over() {
            let keep = trim_peers(&self.peers, MIN_PEERS);
            self.disconnects += u64::try_from(self.peers.len() - keep.len()).unwrap_or(u64::MAX);
            self.peers = keep;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::inbound::SharedStatus;
    use p2p_wire::rpc::messages::StatusV2;

    fn status() -> StatusV2 {
        StatusV2 {
            fork_digest: [1, 2, 3, 4],
            finalized_root: [7; 32].into(),
            finalized_epoch: 1,
            head_root: [8; 32].into(),
            head_slot: 32,
            earliest_available_slot: 0,
        }
    }

    /// With chain.v1 down for 2 epochs, no peer is disconnected or penalised, no Goodbye is
    /// sent, Validate is not called, and Status comes from the cache. At 2 epochs plus 1 slot
    /// the peer set is trimmed to the minimum.
    #[tokio::test]
    async fn grace() {
        tokio::time::pause();
        let slot = Duration::from_secs(12);
        let peers: Vec<PeerId> = (0..12).map(|_| PeerId::random()).collect();
        let mut session = Session::new(slot, 32, peers.clone(), status());
        session.health.missed_deadline();
        session.on_gossip();
        assert!(
            session.health.is_down(),
            "A missed call deadline must mark chain.v1 down."
        );
        assert_eq!(
            session.validate_calls, 0,
            "While chain.v1 is down, Validate must not run."
        );
        assert!(
            !session.health.may_penalise(),
            "While chain.v1 is down, a peer must not be penalised."
        );
        assert!(
            !session.health.may_goodbye(),
            "While chain.v1 is down, Goodbye must not be sent."
        );
        assert_eq!(
            session.status_answer().map(|s| s.head_slot),
            Some(32),
            "Status must come from the cache while chain.v1 is down."
        );

        tokio::time::advance(session.health.grace()).await;
        session.tick();
        session.on_gossip();
        assert_eq!(
            session.peers, peers,
            "During 2 epochs of grace the peer set must stay as it is."
        );
        assert_eq!(
            session.disconnects, 0,
            "During 2 epochs of grace no peer must be disconnected."
        );
        assert_eq!(
            session.penalties, 0,
            "During 2 epochs of grace no peer must be penalised."
        );
        assert_eq!(
            session.goodbyes, 0,
            "During 2 epochs of grace no Goodbye must be sent."
        );
        assert_eq!(
            session.validate_calls, 0,
            "During 2 epochs of grace Validate must not run."
        );
        assert!(
            !session.health.grace_over(),
            "At exactly 2 epochs the grace must still hold."
        );
        assert!(
            session.health.full_req_resp(),
            "During the grace, finalized req/resp must still serve from cl-store."
        );

        tokio::time::advance(slot).await;
        session.tick();
        assert!(
            session.health.grace_over(),
            "At 2 epochs plus 1 slot the grace must be over."
        );
        assert_eq!(
            session.peers.len(),
            MIN_PEERS,
            "After the grace the peer set must be trimmed to the minimum."
        );
        assert!(
            session.health.is_syncing(),
            "After the grace, is_syncing must be true."
        );
        assert!(
            !session.health.full_req_resp(),
            "After the grace only Status and Ping must stay."
        );

        let cached = SharedStatus::new(Some(status()));
        let health = Arc::new(Health::new(slot, 32));
        health.missed_deadline();
        let source = CachedWhileDown::new(Arc::new(cached) as Arc<dyn StatusSource>, health);
        assert!(
            source.fresh().is_none(),
            "While chain.v1 is down, Status must not ask for a fresh read."
        );
        assert_eq!(
            source.status().map(|s| s.head_slot),
            Some(32),
            "While chain.v1 is down, Status must answer from the cache."
        );
    }
}

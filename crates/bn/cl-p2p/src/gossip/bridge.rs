//! The gossip hand-off to chain.v1, with the AC8 grace of [`crate::chain_link::Health`].
//!
//! While chain.v1 is down, each message is IGNORE and Validate is not called. The inner
//! handler runs only while [`Health::may_validate`] is true.

use super::{Captured, Handler};
use crate::chain_link::Health;
use std::sync::Arc;

/// Wraps `inner` so that a down chain.v1 IGNOREs without a Validate call.
pub fn with_grace(health: Arc<Health>, mut inner: Handler) -> Handler {
    Box::new(move |captured: Captured| {
        if !health.may_validate() {
            return false;
        }
        inner(captured)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_link::Health;
    use libp2p::PeerId;
    use std::sync::atomic::{AtomicU64, Ordering};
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

    /// While chain.v1 is down, the bridge IGNOREs and does not call the Validate handler.
    #[test]
    fn down_ignores_without_validate() {
        let health = Arc::new(Health::new(Duration::from_secs(12), 32));
        health.missed_deadline();
        let calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&calls);
        let inner: Handler = Box::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            true
        });
        let mut bridge = with_grace(Arc::clone(&health), inner);
        assert!(
            !bridge(captured()),
            "A down chain.v1 must IGNORE the message."
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "A down chain.v1 must not call Validate."
        );
    }
}

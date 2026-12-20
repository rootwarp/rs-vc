//! When the fast confirmation rule runs
//! ([`FastConfirmation::on_slot`](fork_choice::fcr::FastConfirmation::on_slot)), and what it counts.
//!
//! The spec (`phase0/fast-confirmation.md`, `on_fast_confirmation`) asks for one update in each slot,
//! after the attestations of the past slots and before `get_attestation_due_ms`. The core runs it in a
//! turn of its own, after the tick of the slot start.
//!
//! # How long it holds the core
//!
//! The update runs on the core thread, so an import or a forkchoiceUpdated that comes during it waits.
//! The limits:
//!
//! - There is at most one update in each slot, also after an error. A slot that is too late, or that
//!   passed, is counted and not caught up.
//! - Each block, envelope and verdict that waits already goes first, and so does an import that waits for
//!   cl-verify. Only the gossip queue waits.
//! - The head must be of the current or the previous epoch, so `get_pulled_up_head_state` runs
//!   `process_slots` over at most one start of an epoch.
//! - An update that takes as long as the time that a slot has for it stops the updates until the last slot
//!   of the next epoch, which is one epoch or more.
//!
//! With 1,664,885 validators it takes about 0.1 s in most slots, and up to about 1.2 s in the first slots
//! of an epoch that have no block yet \[est\]: the benches `fast_confirmation` of `fork-choice` and
//! `hoodi` of `state-transition`, not on the reference host. `pulled_up_head_state` of `fork-choice`
//! measures the second part.
//!
//! # A slot without an update
//!
//! The last and the first slot of an epoch move the checkpoints of the rule. If one of them has no update,
//! for any of the reasons above, the rule starts again: the justified block is the safe one, and the disk
//! keeps its confirmed root, until later updates filled the checkpoints again: one in the last slot of an
//! epoch, and those in the first slots of the two epochs after it. A pause ends in time for the first of
//! them. A slot in the middle of an epoch moves no checkpoint, and the rule goes on after
//! it (`fork_choice::fcr::restart` says why that is safe).
//!
//! A missed proposal in the last slot of an epoch makes this rebuild start again, also on a live chain: at
//! the start of the next slot the newest block is two slots old, so that update is not a synced one and
//! does not count. The same is so for the slot before the last one. This costs two more epochs with the
//! justified block as the safe one. A rule that is ready already goes on.

use consensus_types::primitives::{Root, Slot};
use fork_choice::fcr::BalanceSources;
use fork_choice::ATTESTATION_DUE_BPS_GLOAS;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use state_transition::caches::TransitionCaches;
use state_transition::Preset;
use std::time::Duration;

/// The metrics of the updates of the fast confirmation rule.
#[derive(Clone, Debug)]
pub struct ConfirmMetrics {
    updates: Counter,
    errors: Counter,
    skipped: Family<[(&'static str, &'static str); 1], Counter>,
    seconds: Histogram,
}

impl Default for ConfirmMetrics {
    fn default() -> Self {
        Self {
            updates: Counter::default(),
            errors: Counter::default(),
            skipped: Family::default(),
            // 1 ms to 8 s.
            seconds: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
        }
    }
}

impl ConfirmMetrics {
    /// Registers `chain_fast_confirmation_updates_total`, `chain_fast_confirmation_errors_total`,
    /// `chain_fast_confirmation_skipped_total{reason}` and `chain_fast_confirmation_seconds` in
    /// `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_fast_confirmation_updates",
            "Updates of the fast confirmation rule, at most one in each slot, also those with an error",
            metrics.updates.clone(),
        );
        registry.register(
            "chain_fast_confirmation_errors",
            "Updates of the fast confirmation rule with an error: the confirmed block stays",
            metrics.errors.clone(),
        );
        registry.register(
            "chain_fast_confirmation_skipped",
            "Slots without an update of the fast confirmation rule, by reason",
            metrics.skipped.clone(),
        );
        registry.register(
            "chain_fast_confirmation_seconds",
            "Time of one update of the fast confirmation rule, on the core thread",
            metrics.seconds.clone(),
        );
        metrics
    }
}

/// Why a slot has no update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skip {
    /// The core did not get to the slot before the next one.
    Missed,
    /// The attestations of the slot are due.
    Late,
    /// The head is older than the previous epoch.
    OldHead,
    /// An update took too long.
    Paused,
}

impl Skip {
    fn label(self) -> &'static str {
        match self {
            Self::Missed => "missed",
            Self::Late => "late",
            Self::OldHead => "old_head",
            Self::Paused => "paused",
        }
    }
}

/// What the core sees when it asks whether the update is due.
#[derive(Clone, Copy, Debug)]
pub(super) struct Now {
    /// The slot of the wall clock, and the time since its start.
    pub(super) slot: Slot,
    pub(super) into_slot: Duration,
    /// The slot of the fork choice store.
    pub(super) store_slot: Slot,
    /// The slot of the head. `None` before the waiting votes are applied: they can move the head.
    pub(super) head_slot: Option<Slot>,
}

/// The update of the rule in each slot (see the module docs), and what it keeps for the next one.
pub(super) struct SlotUpdates<E: Preset> {
    metrics: ConfirmMetrics,
    /// The time that a slot has for its update.
    window: Duration,
    /// The last slot that had its update or was skipped.
    seen: Option<Slot>,
    /// The slot of the last update without an error.
    updated: Option<Slot>,
    /// No update before this slot.
    resumes_at: Slot,
    /// The highest slot of a block that this run imported.
    imported: Option<Slot>,
    pub(super) sources: BalanceSources<E>,
    /// For the `process_slots` of the update. The rule itself uses those of the imports.
    pub(super) caches: TransitionCaches,
    /// The confirmed root that this run stored last.
    pub(super) stored: Option<Root>,
}

impl<E: Preset> SlotUpdates<E> {
    pub(super) fn new(metrics: ConfirmMetrics, slot_ms: u64) -> Self {
        let window = slot_ms.saturating_mul(ATTESTATION_DUE_BPS_GLOAS) / 10_000;
        Self {
            metrics,
            window: Duration::from_millis(window),
            seen: None,
            updated: None,
            resumes_at: 0,
            imported: None,
            sources: BalanceSources::default(),
            caches: TransitionCaches::default(),
            stored: None,
        }
    }

    /// `true` if the slot of `now` needs its update. The store must have the tick of that slot. A slot
    /// that cannot have one is counted, one time.
    pub(super) fn is_due(&mut self, now: Now) -> bool {
        if self.seen.is_some_and(|seen| now.slot <= seen) || now.store_slot != now.slot {
            return false;
        }
        let skip = if now.into_slot >= self.window {
            Skip::Late
        } else if now.slot < self.resumes_at {
            Skip::Paused
        } else if (now.head_slot)
            .is_some_and(|head| E::epoch_at_slot(head) + 1 < E::epoch_at_slot(now.slot))
        {
            Skip::OldHead
        } else {
            return true;
        };
        self.pass(now.slot);
        self.skip(skip, 1);
        false
    }

    /// `slot` gets no other update. The slots between it and the last one that the core saw had none.
    fn pass(&mut self, slot: Slot) {
        if let Some(seen) = self.seen.replace(slot) {
            let missed = slot.saturating_sub(seen).saturating_sub(1);
            if missed > 0 {
                self.skip(Skip::Missed, missed);
            }
        }
    }

    fn skip(&self, why: Skip, slots: u64) {
        let reason = [("reason", why.label())];
        self.metrics.skipped.get_or_create(&reason).inc_by(slots);
    }

    /// The update of `slot` starts. Before the call of the rule, so an error cannot give a second one.
    pub(super) fn start(&mut self, slot: Slot) {
        self.pass(slot);
        self.metrics.updates.inc();
    }

    /// The update of `slot` ended, with or without an error.
    pub(super) fn end(&mut self, slot: Slot, is_ok: bool) {
        if is_ok {
            self.updated = Some(slot);
        } else {
            self.metrics.errors.inc();
        }
    }

    /// The update of `slot` held the core for `time`.
    pub(super) fn held(&mut self, slot: Slot, time: Duration) {
        self.metrics.seconds.observe(time.as_secs_f64());
        if time >= self.window {
            let epoch = E::epoch_at_slot(slot.saturating_add(E::slots_per_epoch()));
            self.resumes_at = E::start_slot_at_epoch(epoch + 1) - 1;
            tracing::warn!(
                slot,
                ms = time.as_millis(),
                resumes_at = self.resumes_at,
                "the fast confirmation took too long: no update until that slot"
            );
        }
    }

    /// The first slot from `slot`, the one of the store, that can still get an update.
    pub(super) fn next(&self, slot: Slot) -> Slot {
        let after = self.seen.map_or(0, |seen| seen.saturating_add(1));
        after.max(slot)
    }

    /// The core imported a block of `slot`.
    pub(super) fn imported(&mut self, slot: Slot) {
        self.imported = self.imported.max(Some(slot));
    }

    /// `true` if the node has the chain up to `slot`: the head, or a block that this run imported, is of
    /// that slot or of the one before. After empty slots of the network this is `false` too, and then a
    /// rule that starts waits for the next block.
    pub(super) fn is_synced(&self, head_slot: Slot, slot: Slot) -> bool {
        let newest = self.imported.max(Some(head_slot));
        newest.is_some_and(|newest| newest.saturating_add(1) >= slot)
    }

    /// `true` if the last update without an error is at most one epoch old in `slot`. The check of the
    /// confirmed chain runs one time in each epoch, so an older confirmed block can have lost it. Only
    /// errors make it so old: a slot without an update at the start of an epoch starts the rule again.
    pub(super) fn is_fresh(&self, slot: Slot) -> bool {
        self.updated
            .is_some_and(|updated| slot.saturating_sub(updated) <= E::slots_per_epoch())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;

    /// 1.5 s for an update, and 8 slots in an epoch.
    fn updates() -> SlotUpdates<Minimal> {
        SlotUpdates::new(ConfirmMetrics::default(), 6_000)
    }

    fn at(slot: Slot, into_ms: u64) -> Now {
        Now {
            slot,
            into_slot: Duration::from_millis(into_ms),
            store_slot: slot,
            head_slot: Some(slot),
        }
    }

    impl SlotUpdates<Minimal> {
        fn skipped(&self) -> [u64; 4] {
            [Skip::Missed, Skip::Late, Skip::OldHead, Skip::Paused].map(|why| {
                let reason = [("reason", why.label())];
                self.metrics.skipped.get_or_create(&reason).get()
            })
        }

        /// The update of `slot`, without an error.
        fn run(&mut self, slot: Slot, time: Duration) {
            assert!(self.is_due(at(slot, 0)), "{slot}");
            self.start(slot);
            self.end(slot, true);
            self.held(slot, time);
        }
    }

    #[test]
    fn a_slot_has_one_update_before_the_attestations_are_due() {
        let mut updates = updates();
        assert!(updates.is_due(at(5, 0)));
        assert!(updates.is_due(at(5, 1_499)), "it did not run yet");
        updates.start(5);
        assert!(!updates.is_due(at(5, 1_499)));
        assert!(!updates.is_due(at(4, 0)), "a slot of the past");
        assert_eq!(updates.skipped(), [0; 4]);
        assert!(!updates.is_due(at(6, 1_500)));
        assert!(!updates.is_due(at(6, 1_600)), "counted one time");
        assert_eq!(updates.skipped(), [0, 1, 0, 0]);
    }

    #[test]
    fn slots_that_passed_are_counted_and_not_caught_up() {
        let mut updates = updates();
        updates.run(5, Duration::ZERO);
        let not_ticked = Now {
            store_slot: 8,
            ..at(9, 0)
        };
        assert!(!updates.is_due(not_ticked));
        assert_eq!(updates.skipped(), [0; 4], "the tick can come in time");
        updates.run(9, Duration::ZERO);
        assert_eq!(updates.skipped(), [3, 0, 0, 0]);
        assert_eq!(updates.metrics.updates.get(), 2);
    }

    #[test]
    fn a_head_of_before_the_previous_epoch_gets_no_update() {
        let with_head = |head_slot| Now {
            head_slot,
            ..at(24, 0)
        };
        let mut updates = updates();
        assert!(updates.is_due(with_head(Some(16))));
        assert!(updates.is_due(with_head(None)), "not known yet");
        assert!(!updates.is_due(with_head(Some(15))));
        assert_eq!(updates.skipped(), [0, 0, 1, 0]);
    }

    #[test]
    fn an_update_that_takes_the_whole_time_stops_them_up_to_a_last_slot_of_an_epoch() {
        for slow in [8, 9, 14, 15] {
            let mut updates = updates();
            updates.run(slow - 1, Duration::from_millis(1_499));
            updates.run(slow, Duration::from_millis(1_500));
            for slot in slow + 1..23 {
                assert!(!updates.is_due(at(slot, 0)), "{slow}: {slot}");
            }
            assert_eq!(updates.skipped(), [0, 0, 0, 22 - slow]);
            updates.run(23, Duration::ZERO);
        }
    }

    #[test]
    fn a_confirmed_block_is_fresh_for_one_epoch_after_the_last_good_update() {
        let mut updates = updates();
        assert!(!updates.is_fresh(0), "no update yet");
        updates.run(5, Duration::ZERO);
        updates.start(6);
        updates.end(6, false);
        assert!(updates.is_fresh(13));
        assert!(!updates.is_fresh(14));
        assert_eq!(updates.metrics.errors.get(), 1);
    }

    #[test]
    fn a_head_or_an_imported_block_of_the_slot_before_is_synced() {
        let mut updates = updates();
        assert!(updates.is_synced(9, 10));
        assert!(!updates.is_synced(8, 10));
        updates.imported(8);
        assert!(!updates.is_synced(2, 10));
        updates.imported(9);
        updates.imported(3);
        assert!(updates.is_synced(2, 10));
        assert!(!updates.is_synced(2, 11));
    }
}

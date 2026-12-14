use super::*;
use proptest::prelude::*;

const SLOTS: u64 = 32;

fn status(finalized_epoch: u64, head_slot: Slot, earliest_available_slot: Slot) -> PeerStatus {
    PeerStatus {
        finalized_epoch,
        head_slot,
        earliest_available_slot,
    }
}

/// A peer that can serve each batch.
const ALL: PeerStatus = PeerStatus {
    finalized_epoch: u64::MAX,
    head_slot: u64::MAX,
    earliest_available_slot: 0,
};

fn view(peers: &[(&str, PeerStatus)]) -> PeerView {
    let peers = peers.iter().map(|(id, status)| (PeerId::new(*id), *status));
    peers.collect()
}

/// The first and the last slot of a batch.
type Slots = (Slot, Slot);

fn slots(batch: &Batch) -> Slots {
    (batch.start_slot(), batch.last_slot())
}

fn request(batch: &Batch) -> u64 {
    match batch.state() {
        BatchState::InFlight { request_id, .. } => *request_id,
        other => panic!("{other:?}"),
    }
}

/// Who gets which first slot, and by which request.
fn asked(scheduler: &mut Scheduler) -> Vec<(String, Slot, u64)> {
    let next = scheduler.next_batches().into_iter();
    next.map(|(peer, batch)| (peer.to_string(), batch.start_slot(), request(&batch)))
        .collect()
}

/// The batches of a range, with a peer that answers each one.
fn plan(anchor: Slot, target: Slot) -> Vec<Slots> {
    let mut scheduler = Scheduler::new(anchor, target, SLOTS);
    scheduler.set_peers(view(&[("a", ALL)]));
    let mut taken = Vec::new();
    while !scheduler.is_done() {
        for (_, batch) in scheduler.next_batches() {
            assert!(scheduler.downloaded(request(&batch)));
        }
        taken.push(slots(&scheduler.take_first().unwrap()));
    }
    taken
}

#[test]
fn batches_end_with_an_epoch_or_the_range() {
    const MAX: u64 = u64::MAX;
    let cases: [(&str, Slot, Slot, &[Slots]); 8] = [
        ("empty", 64, 64, &[]),
        ("a target before the anchor", 64, 10, &[]),
        ("one slot", 64, 65, &[(65, 65)]),
        ("from an edge", 127, 383, &[(128, 255), (256, 383)]),
        (
            "from within an epoch",
            70,
            260,
            &[(71, 127), (128, 255), (256, 260)],
        ),
        (
            "to the first slot of an epoch",
            0,
            128,
            &[(1, 127), (128, 128)],
        ),
        ("to the middle of an epoch", 127, 200, &[(128, 200)]),
        (
            "to the last slot",
            MAX - 129,
            MAX,
            &[(MAX - 128, MAX - 128), (MAX - 127, MAX)],
        ),
    ];
    for (what, anchor, target, want) in cases {
        assert_eq!(plan(anchor, target), want, "{what}");
    }
    // The minimal preset: 16 epochs of 8 slots.
    let batch = Batch::after(3, 1_000, 8).unwrap();
    assert_eq!(slots(&batch), (4, 127));
}

/// There is no state to keep: a new range from the last taken batch has the same batches.
#[test]
fn a_restart_plans_the_same_batches() {
    let whole = plan(70, 1_000);
    for (i, batch) in whole.iter().enumerate() {
        assert_eq!(plan(batch.1, 1_000), whole[i + 1..]);
    }
}

#[test]
fn a_target_far_away_plans_only_some_batches() {
    let mut scheduler = Scheduler::new(0, u64::MAX, SLOTS);
    scheduler.set_peers(view(&[("a", ALL)]));
    assert_eq!(scheduler.next_batches().len(), MAX_OPEN_REQUESTS);
    assert_eq!(scheduler.batches.len(), MAX_BATCHES);
}

/// The second batch is here, and the first one has no peer. What is downloaded ahead has a bound.
#[test]
fn a_first_batch_that_waits_bounds_the_rest() {
    let mut scheduler = Scheduler::new(127, 10_000, SLOTS);
    scheduler.set_peers(view(&[("late", status(1_000, 20_000, 129))]));
    let mut got = 0;
    loop {
        let next = scheduler.next_batches();
        if next.is_empty() {
            break;
        }
        for (_, batch) in next {
            assert!(scheduler.downloaded(request(&batch)));
            got += 1;
        }
    }
    assert_eq!(got, MAX_BATCHES - 1);
    assert!(scheduler.take_first().is_none());
    assert!(scheduler.is_parked());
}

#[test]
fn only_a_peer_that_can_serve_the_batch_is_selected() {
    // The batch has the slots 128 to 255, and the target is in epoch 7.
    let cases = [
        ("has each slot", status(7, 255, 128), true),
        ("one slot short", status(7, 255, 129), false),
        ("one epoch short", status(6, 255, 128), false),
        ("a head before the last slot", status(7, 254, 128), false),
        ("has nothing", status(7, 255, u64::MAX), false),
        ("claims all", ALL, true),
        (
            "claims all, and serves nothing",
            status(u64::MAX, u64::MAX, u64::MAX),
            false,
        ),
        ("at genesis", status(0, 0, 0), false),
    ];
    for (what, status, want) in cases {
        let mut scheduler = Scheduler::new(127, 255, SLOTS);
        scheduler.set_peers(view(&[("a", status)]));
        assert_eq!(scheduler.next_batches().len(), usize::from(want), "{what}");
        assert_eq!(scheduler.is_parked(), !want, "{what}");
    }
}

#[test]
fn a_peer_that_shows_no_status_is_not_in_the_view() {
    use ethswarm_proto::common::{Checkpoint, PeerId as Id};
    use ethswarm_proto::p2p as pb;
    let info = |id: Option<&str>, finalized: Option<u64>| pb::PeerInfo {
        peer: id.map(|id| Id { id: id.into() }),
        status: Some(pb::PeerStatus {
            finalized: finalized.map(|epoch| Checkpoint {
                epoch,
                ..Default::default()
            }),
            head_slot: 2,
            earliest_available_slot: 3,
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut bare = info(Some("b"), Some(1));
    bare.status = None;
    let peers = vec![
        info(Some("a"), Some(1)),
        bare,
        info(None, Some(1)),
        info(Some(""), Some(1)),
        info(Some("c"), None),
    ];
    let got = PeerView::from(pb::ListPeersResponse { peers });
    assert_eq!(got, view(&[("a", status(1, 2, 3))]));
}

/// Both limits are 2, so the total hides the one for each peer. With a higher total it shows.
#[test]
fn each_limit_holds_without_the_other() {
    let peers = |n: usize| -> PeerView {
        let ids = ["a", "b", "c", "d"];
        ids[..n].iter().map(|id| (PeerId::new(*id), ALL)).collect()
    };
    for (what, total, n, want) in [
        ("the total", MAX_OPEN_REQUESTS, 4, 2),
        ("one peer", 4, 1, 2),
        ("two peers", 4, 2, 4),
    ] {
        let mut scheduler = Scheduler::new(0, 10_000, SLOTS);
        scheduler.limits.total = total;
        scheduler.set_peers(peers(n));
        assert_eq!(scheduler.next_batches().len(), want, "{what}");
        assert_eq!(scheduler.next_batches(), [], "{what}: again");
    }
}

#[test]
fn a_failed_batch_goes_to_another_peer() {
    let mut scheduler = Scheduler::new(127, 255, SLOTS);
    let both = view(&[("a", ALL), ("b", ALL)]);
    scheduler.set_peers(both.clone());
    let [(_, _, first)] = asked(&mut scheduler)[..] else {
        panic!("one request");
    };
    let failed = scheduler.fail(first).unwrap();
    assert_eq!(failed.state(), &BatchState::Failed { attempts: 1 });
    assert_eq!(scheduler.fail(first), None, "it failed already");
    // A Status update does not give it back to `a`: `b` can serve it.
    scheduler.set_peers(both.clone());
    let next = asked(&mut scheduler);
    assert_eq!((next[0].0.as_str(), next[0].1), ("b", 128));

    // Each peer failed it now. It waits for an update, and then one of them gets it again.
    scheduler.fail(next[0].2);
    assert_eq!(asked(&mut scheduler), []);
    assert!(scheduler.is_parked());
    scheduler.set_peers(both);
    let next = asked(&mut scheduler);
    assert_eq!(next[0].0, "a");
    scheduler.fail(next[0].2);
    assert_eq!(asked(&mut scheduler), [], "once for each update");
}

/// `b` can serve the batch that `a` failed, and has no place now. The batch waits for it.
#[test]
fn a_failed_batch_waits_for_a_busy_peer() {
    let mut scheduler = Scheduler::new(0, 10_000, SLOTS);
    scheduler.limits = Limits {
        per_peer: 1,
        total: 4,
    };
    let both = view(&[("a", ALL), ("b", ALL)]);
    scheduler.set_peers(both.clone());
    let first = asked(&mut scheduler);
    assert_eq!((first[0].0.as_str(), first[1].0.as_str()), ("a", "b"));
    scheduler.fail(first[0].2);
    scheduler.set_peers(both);
    let next = asked(&mut scheduler);
    assert_eq!((next[0].0.as_str(), next[0].1), ("a", 256), "another batch");
    assert!(scheduler.downloaded(first[1].2));
    let next = asked(&mut scheduler);
    assert_eq!((next[0].0.as_str(), next[0].1), ("b", 1));
}

#[test]
fn a_peer_that_leaves_gives_its_batches_back() {
    let mut scheduler = Scheduler::new(0, 10_000, SLOTS);
    scheduler.set_peers(view(&[("a", ALL)]));
    let first = asked(&mut scheduler);
    assert_eq!(first.len(), 2);
    scheduler.set_peers(view(&[("b", ALL)]));
    assert_eq!(scheduler.first().unwrap().state(), &BatchState::Pending);
    assert!(!scheduler.is_open(first[0].2));
    let next = asked(&mut scheduler);
    let to_b: Vec<_> = next
        .iter()
        .map(|(peer, slot, _)| (peer.as_str(), *slot))
        .collect();
    assert_eq!(to_b, [("b", 1), ("b", 128)]);
    // The answer of `a` is late.
    assert!(!scheduler.downloaded(first[0].2));
    assert_eq!(scheduler.fail(first[1].2), None);
    assert_eq!(scheduler.open_requests(), 2);
}

/// New peers that fail each request do not keep the one honest peer from the batch.
#[test]
fn peers_that_come_and_go_do_not_keep_the_others_out() {
    let mut scheduler = Scheduler::new(127, 255, SLOTS);
    let names: Vec<String> = (0..4).map(|i| format!("a{i}")).collect();
    scheduler.set_peers(view(&[(&names[0], ALL), ("honest", ALL)]));
    for name in &names[1..] {
        let next = asked(&mut scheduler);
        if next[0].0 == "honest" {
            return;
        }
        scheduler.fail(next[0].2);
        scheduler.set_peers(view(&[(name, ALL), ("honest", ALL)]));
    }
    panic!("the honest peer was never asked");
}

/// A Status that goes back or jumps changes who can get the next batch, and not an open request.
#[test]
fn a_status_can_change_in_any_way() {
    let mut scheduler = Scheduler::new(127, 1_000, SLOTS);
    scheduler.set_peers(view(&[("a", ALL)]));
    let first = asked(&mut scheduler);
    for lie in [status(0, 0, u64::MAX), status(u64::MAX, 0, 0), ALL] {
        scheduler.set_peers(view(&[("a", lie)]));
        assert!(scheduler.is_open(first[0].2));
        assert_eq!(asked(&mut scheduler), []);
    }
    assert!(scheduler.downloaded(first[0].2));
    scheduler.set_peers(view(&[("a", status(0, 0, 0))]));
    assert_eq!(asked(&mut scheduler), []);
}

#[test]
fn a_target_that_moves_forward_adds_batches() {
    let mut scheduler = Scheduler::new(127, 200, SLOTS);
    let peers = |epoch| view(&[("a", status(epoch, 10_000, 0))]);
    scheduler.set_peers(peers(6));
    let first = asked(&mut scheduler);
    scheduler.set_target(300);
    scheduler.set_target(250);
    assert_eq!(scheduler.target(), 300, "it does not go back");
    assert_eq!(asked(&mut scheduler), [], "`a` did not finalize epoch 9");
    scheduler.set_peers(peers(9));
    let second = asked(&mut scheduler);
    assert!(scheduler.downloaded(second[0].2));
    assert_eq!(scheduler.take_first(), None, "the first one is still open");
    assert!(scheduler.downloaded(first[0].2));
    let third = asked(&mut scheduler);
    assert!(scheduler.downloaded(third[0].2));
    let mut taken = Vec::new();
    while let Some(batch) = scheduler.take_first() {
        taken.push(slots(&batch));
    }
    assert_eq!(taken, [(128, 200), (201, 255), (256, 300)]);
    assert!(scheduler.is_done());
    scheduler.set_target(301);
    assert!(!scheduler.is_done());
}

/// #1500 refuses a batch after its download.
#[test]
fn a_refused_answer_is_asked_again() {
    let mut scheduler = Scheduler::new(127, 255, SLOTS);
    scheduler.set_peers(view(&[("a", ALL), ("b", ALL)]));
    let first = asked(&mut scheduler);
    assert!(scheduler.downloaded(first[0].2));
    scheduler.fail(first[0].2);
    assert_eq!(scheduler.take_first(), None);
    assert_eq!(asked(&mut scheduler)[0].0, "b");
}

#[derive(Clone, Debug)]
enum Event {
    /// The oldest open request gets its answer.
    Answer,
    /// The newest open request fails.
    Fail,
    /// The first batch is taken.
    Take,
    Peers(Vec<(u8, PeerStatus)>),
    Forward(u64),
}

fn any_status() -> impl Strategy<Value = PeerStatus> {
    let edge = prop_oneof![Just(0), Just(u64::MAX), any::<u64>(), 0..5_000u64];
    (edge.clone(), edge.clone(), edge).prop_map(|(a, b, c)| status(a, b, c))
}

fn any_event() -> impl Strategy<Value = Event> {
    let peers = prop::collection::vec((0..6u8, prop_oneof![any_status(), Just(ALL)]), 0..6);
    prop_oneof![
        3 => Just(Event::Answer),
        2 => Just(Event::Fail),
        3 => Just(Event::Take),
        2 => peers.prop_map(Event::Peers),
        1 => (0..400u64).prop_map(Event::Forward),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000))]

    /// Any range, any peers and any order of events: the taken batches have each slot once, and each
    /// request is within the limits and at a peer that can serve it.
    #[test]
    fn prop_cover_no_gap_no_overlap(
        anchor in prop_oneof![0..5_000u64, any::<u64>(), u64::MAX - 2_000..=u64::MAX],
        length in 0..2_000u64,
        slots_per_epoch in prop_oneof![Just(8u64), Just(32)],
        total in 1..6usize,
        events in prop::collection::vec(any_event(), 0..60),
    ) {
        let mut target = anchor.saturating_add(length);
        let mut scheduler = Scheduler::new(anchor, target, slots_per_epoch);
        scheduler.limits.total = total;
        let mut now: BTreeMap<PeerId, PeerStatus> = BTreeMap::new();
        let mut open: Vec<u64> = Vec::new();
        let mut covered = anchor;
        let honest = [Event::Peers(vec![(9, ALL)])].into_iter();
        let finish = [Event::Answer, Event::Take].into_iter().cycle().take(2_000);
        for event in events.into_iter().chain(honest).chain(finish) {
            match event {
                Event::Answer if !open.is_empty() => prop_assert!(scheduler.downloaded(open.remove(0))),
                Event::Fail => {
                    if let Some(id) = open.pop() {
                        prop_assert!(scheduler.fail(id).is_some());
                    }
                }
                Event::Take => {
                    if let Some(batch) = scheduler.take_first() {
                        prop_assert_eq!(batch.start_slot(), covered + 1);
                        covered = batch.last_slot();
                    }
                }
                Event::Peers(peers) => {
                    let peers = peers.into_iter().map(|(id, s)| (PeerId::new(format!("p{id}")), s));
                    now = peers.collect();
                    scheduler.set_peers(now.clone().into_iter().collect());
                    open.retain(|id| scheduler.is_open(*id));
                }
                Event::Forward(by) => {
                    target = target.saturating_add(by);
                    scheduler.set_target(target);
                }
                Event::Answer => {}
            }
            for (peer, batch) in scheduler.next_batches() {
                prop_assert!((1..=128).contains(&batch.count()));
                prop_assert!(batch.last_slot() <= target);
                let status = now[&peer];
                prop_assert!(status.earliest_available_slot <= batch.start_slot());
                prop_assert!(status.finalized_epoch >= target / slots_per_epoch);
                open.push(request(&batch));
            }
            prop_assert_eq!(scheduler.open_requests(), open.len());
            prop_assert!(open.len() <= total);
            for peer in now.keys() {
                prop_assert!(scheduler.open_at(peer) <= MAX_CONCURRENT_REQUESTS);
            }
        }
        prop_assert!(scheduler.is_done());
        prop_assert_eq!(covered, target);
    }
}

//! The backfill of the service: the blocks below the anchor, while the state is SYNCED.

use super::*;

/// The first slot of the serve window at [`CLOCK`]: 69 epochs before it ([`config`]).
const WINDOW: u64 = START + SLOTS_PER_EPOCH;
/// The slot of [`CLOCK`]. cl-chain and the peers have their head there.
const HEAD: u64 = NOW * SLOTS_PER_EPOCH;

/// A peer at the head that finalized the anchor, `epochs` after the start.
fn peer(id: &str, epochs: u64) -> Peer {
    Peer {
        head: HEAD,
        ..finalized(id, EPOCH + epochs)
    }
}

/// A cl-chain at the head whose anchor is `epochs` after the start, and its lowest block `lowest` slots
/// after it.
fn anchored(script: &Script, epochs: u64, lowest: u64) {
    let mut state = script.state();
    (state.finalized, state.head) = (EPOCH + epochs, HEAD);
    state.anchor = START + epochs * SLOTS_PER_EPOCH;
    state.below = Below {
        oldest: START + lowest,
        window: WINDOW,
        ..Default::default()
    };
}

/// [`anchored`] with the anchor as the lowest block, and the next answers of cl-chain to a batch.
async fn start(
    peers: &[Peer],
    epochs: u64,
    waits: Waits,
    refusals: &[(ErrorCode, Option<u32>)],
) -> Sync {
    let setup = |script: &Script| {
        anchored(script, epochs, epochs * SLOTS_PER_EPOCH);
        let mut state = script.state();
        state.below.refusals = refusals.to_vec();
        state.reported_stay = true;
    };
    Sync::start_with(peers, &[], waits, setup).await
}

/// The slots of a batch, after the start.
fn batch(slots: std::ops::Range<u64>) -> Vec<u64> {
    slots.map(|slot| START + slot).collect()
}

impl Sync {
    /// Waits until cl-chain got `count` batches.
    async fn batches(&self, count: usize) {
        let all = async {
            while self.state().below.batches.len() < count {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let all = tokio::time::timeout(Duration::from_secs(5000), all).await;
        all.unwrap_or_else(|_| panic!("{:?}", self.state().below));
    }

    /// The first SYNCED report with the head `head` and no reason.
    async fn goes_on(&mut self, head: u64) {
        let wanted = |p: &GetSyncProgressResponse| p.head_slot == head && p.reason.is_empty();
        self.wait(SyncState::Synced, wanted).await;
    }

    /// The first SYNCED report with a reason that starts with `why`.
    async fn says(&mut self, why: &str) {
        let wanted = |p: &GetSyncProgressResponse| p.reason.starts_with(why);
        self.wait(SyncState::Synced, wanted).await;
    }
}

/// The blocks come down to the window, the newest first. A restart goes on at the lowest block of cl-chain.
/// With a complete window nothing more is asked, also in the next epoch.
#[tokio::test]
async fn the_blocks_below_the_anchor_come_newest_first() {
    let all = [(256, 320), (128, 256), (32, 128)];
    for (lowest, want) in [(320, &all[..]), (128, &all[2..])] {
        TIME.set(CLOCK);
        let setup = |script: &Script| anchored(script, 10, lowest);
        let mut sync = Sync::start_with(&[peer("a", 10)], &[], QUICK, setup).await;
        sync.batches(want.len() + 1).await;
        let filled = |p: &GetSyncProgressResponse| p.backfill_slot == WINDOW;
        let got = sync.wait(SyncState::Synced, filled).await;
        let anchor_slot = START + 320;
        let told = (got.head_slot, got.anchor_slot, got.reason.as_str());
        assert_eq!(told, (HEAD, anchor_slot, ""));

        let later = HEAD + SLOTS_PER_EPOCH;
        sync.state().head = later;
        sync.claim(later);
        TIME.set(CLOCK + SLOTS_PER_EPOCH * slot_seconds());
        sync.synced(later).await;
        sleep(Duration::from_millis(50)).await;
        let state = sync.state();
        let mut batches: Vec<_> = want.iter().map(|(from, to)| batch(*from..*to)).collect();
        // cl-chain looks at its window again.
        batches.push(Vec::new());
        assert_eq!(state.below.batches, batches);
        let asked = want.iter().map(|(from, to)| ask("a", *from, to - from));
        assert_eq!(state.asked, asked.collect::<Vec<_>>());
        assert!(state.reports.is_empty(), "{:?}", state.reports);
    }
}

/// Only a proof is a report, and its peer is not asked again while there is another one. With no verdict
/// the same batch goes again, and else the peers are asked again.
#[tokio::test]
async fn a_refused_batch_goes_again() {
    use ErrorCode::{
        ContractViolation, Invalid, NotFound, Overloaded, ResourceUnavailable, SszDecode,
    };
    for (code, item, asked, is_fault) in [
        (Invalid, None, &["a", "b"][..], true),
        (SszDecode, Some(3), &["a", "b"], true),
        (Invalid, Some(3), &["a", "a"], false),
        (NotFound, Some(31), &["a", "a"], false),
        (ContractViolation, None, &["a", "a"], false),
        (ResourceUnavailable, None, &["a"], false),
        (Overloaded, None, &["a"], false),
    ] {
        let peers = [peer("a", 2), peer("b", 2)];
        let sync = start(&peers, 2, QUICK, &[(code, item)]).await;
        sync.batches(3).await;
        let state = sync.state();
        let name = format!("{code:?} {item:?}");
        let batches = [batch(32..64), batch(32..64), Vec::new()];
        assert_eq!(state.below.batches, batches, "{name}");
        let want: Vec<_> = asked.iter().map(|peer| ask(peer, 32, 32)).collect();
        assert_eq!(state.asked, want, "{name}");
        let report = ("a".to_owned(), i32::MIN, "invalid_block".to_owned());
        let reports = if is_fault { vec![report] } else { Vec::new() };
        assert_eq!(state.reports, reports, "{name}");
    }
}

/// Two large blocks do not go in one request. After cl-chain took the first request, only the blocks of the
/// second one go again.
#[tokio::test]
async fn an_answer_above_the_byte_limit_goes_in_two_batches() {
    for (code, is_fault) in [(ErrorCode::Overloaded, false), (ErrorCode::Invalid, true)] {
        let setup = |script: &Script| {
            anchored(script, 2, 64);
            let mut chain = Blocks::new(START);
            for slot in 1..=64 {
                chain.stable(START + slot, [40, 50].contains(&slot));
            }
            script.branches.lock().unwrap().insert(0, chain);
            let mut state = script.state();
            (state.below.takes, state.below.refusals) = (1, vec![(code, None)]);
            state.reported_stay = true;
        };
        let peers = [peer("a", 2), peer("b", 2)];
        let sync = Sync::start_with(&peers, &[], QUICK, setup).await;
        sync.batches(4).await;
        let state = sync.state();
        let batches = [batch(41..64), batch(32..41), batch(32..41), Vec::new()];
        assert_eq!(state.below.batches, batches, "{code:?}");
        let mut asked = vec![ask("a", 32, 32)];
        if is_fault {
            asked.push(ask("b", 32, 9));
        }
        assert_eq!(state.asked, asked, "{code:?}");
        assert_eq!(state.reports.len(), usize::from(is_fault), "{code:?}");
    }
}

/// cl-chain names a block that it can never take. The backfill says so, and `StartBackfill` tries again: the
/// reason goes, and the waits start again at the first one.
#[tokio::test(start_paused = true)]
async fn a_batch_that_never_passes_stops_the_backfill() {
    for code in [
        ErrorCode::ResourceUnavailable,
        ErrorCode::ForkDigestMismatch,
    ] {
        let busy = (ErrorCode::Overloaded, None);
        let refusals = [busy, busy, (code, Some(0)), busy];
        let mut sync = start(&[peer("a", 2)], 2, SLOW, &refusals).await;
        sync.says("the backfill stopped: cl-chain: ").await;
        // The head is too far behind for the backfill, but not for SYNCED.
        sync.state().head = HEAD - 3;
        sleep(Duration::from_secs(500)).await;
        assert_eq!(sync.state().below.batches.len(), 3, "{code:?}");
        assert!(sync.state().reports.is_empty(), "{code:?}");

        sync.start_backfill.notify_one();
        sync.goes_on(HEAD - 3).await;
        assert_eq!(sync.state().below.batches.len(), 3, "{code:?}");
        sync.state().head = HEAD;
        sync.batches(4).await;
        let begin = Instant::now();
        sync.batches(5).await;
        let waited = begin.elapsed().as_secs();
        assert!((9..=11).contains(&waited), "{code:?}: {waited} s");
        sync.batches(6).await;
        assert!(sync.state().below.complete, "{code:?}");
    }
}

/// The waits double, the reason is in the report until the wait ends, and `StartBackfill` ends a wait.
#[tokio::test(start_paused = true)]
async fn a_batch_with_no_verdict_waits() {
    let refusals = [(ErrorCode::ResourceUnavailable, None); 5];
    let begin = Instant::now();
    let mut sync = start(&[peer("a", 2)], 2, SLOW, &refusals).await;
    let why = "the backfill waits: cl-chain: ERROR_CODE_RESOURCE_UNAVAILABLE: scripted";
    sync.says(why).await;
    sync.batches(4).await;
    // 10 s, 20 s and 40 s.
    assert_eq!(begin.elapsed().as_secs(), 70);
    sync.start_backfill.notify_one();
    sync.batches(5).await;
    assert_eq!(begin.elapsed().as_secs(), 70);
    sync.state().head = HEAD - 3;
    sleep(Duration::from_secs(200)).await;
    sync.goes_on(HEAD - 3).await;
    assert_eq!(sync.state().below.batches.len(), 5);
    sync.state().head = HEAD;
    sync.batches(6).await;
    assert_eq!(sync.state().asked, [ask("a", 32, 32)]);
}

/// While the loop is not SYNCED no batch goes to cl-chain and no peer is asked for old blocks.
#[tokio::test(start_paused = true)]
async fn the_backfill_gives_way() {
    let peers = [Peer {
        last: START + 255,
        ..peer("a", 8)
    }];
    let mut sync = start(&peers, 8, SLOW, &[(ErrorCode::Overloaded, None)]).await;
    sync.batches(1).await;
    sync.state().head = HEAD - 40;
    sync.wait(SyncState::Stalled, |_| true).await;
    let asked = sync.state().asked.len();
    sleep(Duration::from_secs(500)).await;
    {
        let state = sync.state();
        assert_eq!(state.below.batches.len(), 1);
        let old = |(_, slot, _): &&(String, u64, u64)| *slot < HEAD - 40;
        assert_eq!(state.asked[asked..].iter().filter(old).count(), 0);
    }
    sync.state().head = HEAD;
    // Slots 128 to 255, again, then those below them.
    sync.batches(4).await;
    let state = sync.state();
    let batches = [batch(128..256), batch(128..256), batch(32..128), Vec::new()];
    assert_eq!(state.below.batches, batches);
}

/// One peer alone left out the blocks at the start of the window. cl-chain looks at its window, and in the
/// next epoch each peer is asked for the rest of it.
#[tokio::test]
async fn slots_that_one_peer_calls_empty_are_asked_again() {
    TIME.set(CLOCK);
    let liar = Peer {
        first: START + 100,
        ..peer("a", 4)
    };
    let sync = start(&[liar], 4, QUICK, &[]).await;
    sync.batches(2).await;
    sync.state().peers.push(peer("b", 4));
    sleep(Duration::from_millis(50)).await;
    assert_eq!(sync.state().asked, [ask("a", 32, 96)]);
    assert_eq!(sync.state().below.batches, [batch(100..128), Vec::new()]);

    let later = HEAD + SLOTS_PER_EPOCH;
    sync.state().below.window = START + 64;
    sync.state().head = later;
    sync.claim(later);
    TIME.set(CLOCK + SLOTS_PER_EPOCH * slot_seconds());
    sync.batches(4).await;
    let state = sync.state();
    let asked = [ask("a", 32, 96), ask("a", 64, 36), ask("b", 64, 36)];
    assert_eq!(state.asked, asked);
    assert_eq!(state.below.batches[2..], [batch(64..100), Vec::new()]);
    let report = ("a".to_owned(), i32::MIN, "wrong_parent".to_owned());
    assert_eq!(state.reports, [report]);
}

/// A backfill batch of Gloas blocks carries the payload envelope of each of those slots.
#[tokio::test]
async fn a_backfill_batch_carries_the_envelopes_of_its_gloas_slots() {
    let sync = start(&[peer("a", 2)], 2, QUICK, &[]).await;
    sync.batches(2).await;
    let state = sync.state();
    assert_eq!(
        state.below.batches.first().map(Vec::as_slice),
        Some(batch(32..64).as_slice()),
        "the first backfill batch has the Gloas blocks below the anchor"
    );
    assert_eq!(
        state.below.envelopes.first().map(Vec::as_slice),
        Some(batch(32..64).as_slice()),
        "the first backfill batch carries the envelope of each Gloas slot"
    );
}

/// An envelope that does not match its Gloas block is a fault of the peer, and cl-chain gets no batch.
#[tokio::test]
async fn a_mismatched_envelope_is_a_fault_of_the_peer() {
    let setup = |script: &Script| {
        anchored(script, 2, 64);
        script.state().bad_envelope = true;
        script.state().reported_stay = true;
    };
    let sync = Sync::start_with(&[peer("a", 2), peer("b", 2)], &[], QUICK, setup).await;
    let reported = async {
        while sync.state().reports.is_empty() {
            sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), reported)
        .await
        .expect("the peer of a mismatched envelope is reported");
    let state = sync.state();
    assert!(
        state.below.batches.is_empty(),
        "a mismatched envelope is not sent to cl-chain: {:?}",
        state.below.batches
    );
    let report = ("a".to_owned(), i32::MIN, "invalid_block".to_owned());
    assert_eq!(
        state.reports,
        [report],
        "the peer of the envelope is at fault"
    );
}

/// The last slots of the window are empty. The window moves up, and a batch with no blocks completes it.
#[tokio::test]
async fn an_empty_batch_completes_the_window() {
    TIME.set(CLOCK);
    let peers = ["a", "b"].map(|id| Peer {
        first: START + 50,
        ..peer(id, 2)
    });
    let sync = start(&peers, 2, QUICK, &[]).await;
    sync.batches(2).await;
    assert!(!sync.state().below.complete);

    let later = HEAD + SLOTS_PER_EPOCH;
    sync.state().below.window = START + 64;
    sync.state().head = later;
    sync.claim(later);
    TIME.set(CLOCK + SLOTS_PER_EPOCH * slot_seconds());
    sync.batches(3).await;
    let state = sync.state();
    assert!(state.below.complete);
    let batches = [batch(50..64), Vec::new(), Vec::new()];
    assert_eq!(state.below.batches, batches);
    assert_eq!(state.asked, [ask("a", 32, 32), ask("b", 32, 18)]);
    assert!(state.reports.is_empty(), "{:?}", state.reports);
}

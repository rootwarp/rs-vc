//! Each range fault is refused, retried on another peer, and reported once.
include!("range_scheduler.rs");
use cl_sync::range::p2p::{DISCONNECT_DELTA, PENALTY_DELTA};
use consensus_types::primitives::B256;
use ipc::error::ANSWER_OVER_CAP;
fn peers(ids: &[&str]) -> Vec<pb::PeerInfo> {
    ids.iter().copied().map(full).collect()
}
fn blamed(peer: &str, delta: i32, reason: &str) -> Vec<(String, i32, String)> {
    vec![(peer.to_string(), delta, reason.to_string())]
}
/// Sends `blocks` and closes the stream. The client treats that close as the end of the answer.
async fn send_blocks(call: Call, blocks: Vec<Envelope>) {
    let peer = call.peer.clone();
    for (i, mut block) in blocks.into_iter().enumerate() {
        block.seq = i as u64 + 1;
        call.send(&peer, Item::Chunk(block)).await;
    }
}
async fn err(call: &Call) {
    let peer = call.peer.clone();
    let why = Item::Error(wire_error(ErrorCode::Invalid, "scripted"));
    call.send(&peer, why).await;
}
async fn pair(sync: &mut Sync) -> (Call, Call) {
    let a = sync.call().await;
    let b = sync.call().await;
    if a.start <= b.start {
        (a, b)
    } else {
        (b, a)
    }
}
async fn quiet(sync: &mut Sync) {
    sync.idle().await;
    assert!(sync.calls.try_recv().is_err(), "no request goes out");
}
async fn faulty(blocks: Vec<Envelope>, reason: &str, delta: i32) {
    let mut sync = Sync::start(START + 9).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    let asked = call.peer.clone();
    send_blocks(call, blocks).await;
    let retry = sync.call().await;
    assert_ne!(retry.peer, asked, "{reason}");
    assert_eq!((retry.start, retry.count), (START, 10), "{reason}");
    assert_eq!(sync.reports(), blamed(&asked, delta, reason), "{reason}");
    sync.answer(retry, 1).await;
    let got = sync.batches.recv().await.expect("the batch");
    assert_eq!(got.blocks.len(), 1, "{reason}");
    assert_eq!(got.batch.failures().len(), 1, "{reason}");
    assert_eq!(sync.reports().len(), 1, "{reason}");
    assert!(sync.run.await.unwrap().is_ok(), "{reason}");
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn out_of_range() {
    let (block, _) = Chain::new(START - 1).at(START + 20, ANCHOR);
    faulty(vec![block], "out_of_range", PENALTY_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn not_ascending() {
    let mut blocks = Chain::new(START - 1);
    let (high, _) = blocks.at(START + 2, ANCHOR);
    let (low, _) = blocks.at(START + 1, ANCHOR);
    faulty(vec![high, low], "not_ascending", PENALTY_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn wrong_parent() {
    let mut blocks = Chain::new(START - 1);
    let (first, _) = blocks.at(START, ANCHOR);
    let (second, _) = blocks.at(START + 1, ANCHOR);
    faulty(vec![first, second], "wrong_parent", DISCONNECT_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn excess() {
    let blocks = (1..=11).map(|seq| raw(START, seq)).collect();
    faulty(blocks, "excess", PENALTY_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn duplicate_slot() {
    let (block, _) = Chain::new(START - 1).at(START, ANCHOR);
    faulty(vec![block.clone(), block], "duplicate", DISCONNECT_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn wrong_context() {
    let (mut block, _) = Chain::new(START - 1).at(START, ANCHOR);
    block.slot = START - 32;
    block.fork_digest = v1_link().fork_digest_at_slot(START - 32).unwrap().to_vec();
    faulty(vec![block], "wrong_context", PENALTY_DELTA).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cross_batch_parent_checked() {
    let mut sync = Sync::start(START + 255).await;
    sync.update(peers(&["a", "b"])).await;
    let mut blocks = Chain::new(START - 1);
    let (first, root) = blocks.at(START, ANCHOR);
    let (last, tip) = blocks.at(START + 127, root);
    let (bad, _) = blocks.at(START + 128, ANCHOR);
    let (good, _) = blocks.at(START + 128, tip);
    let (early, late) = pair(&mut sync).await;
    let bad_peer = late.peer.clone();
    assert_eq!((early.start, late.start), (START, START + 128));
    send_blocks(early, vec![first, last]).await;
    send_blocks(late, vec![bad]).await;
    let retry = sync.call().await;
    assert_eq!((retry.peer.as_str(), retry.start), ("a", START + 128));
    assert_eq!(
        sync.reports(),
        blamed(&bad_peer, DISCONNECT_DELTA, "wrong_parent")
    );
    send_blocks(retry, vec![good]).await;
    let first_batch = sync.batches.recv().await.expect("batch 1");
    let second_batch = sync.batches.recv().await.expect("batch 2");
    let slots: Vec<_> = first_batch.blocks.iter().map(|block| block.slot).collect();
    assert_eq!(slots, vec![START, START + 127]);
    assert_eq!(second_batch.blocks[0].slot, START + 128);
    assert_eq!(sync.reports().len(), 1);
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_omitted_block_is_blamed_once_the_chain_links() {
    let mut sync = Sync::start(START + 255).await;
    sync.update(peers(&["a", "b"])).await;
    let mut blocks = Chain::new(START - 1);
    let (omitted, root) = blocks.at(START, ANCHOR);
    let (later, _) = blocks.at(START + 128, root);
    let (early, late) = pair(&mut sync).await;
    assert_eq!((early.peer.as_str(), late.peer.as_str()), ("a", "b"));
    drop(early);
    send_blocks(late, vec![later.clone()]).await;
    let (again, other) = pair(&mut sync).await;
    assert!(sync.reports().is_empty(), "a gap blames nobody");
    assert_eq!((again.peer.as_str(), again.start), ("b", START));
    assert_eq!((other.peer.as_str(), other.start), ("a", START + 128));
    send_blocks(again, vec![omitted]).await;
    send_blocks(other, vec![later]).await;
    let one = sync.batches.recv().await.expect("batch 1");
    let two = sync.batches.recv().await.expect("batch 2");
    assert_eq!(
        (one.batch.start_slot(), two.batch.start_slot()),
        (START, START + 128)
    );
    assert_eq!(
        sync.reports(),
        blamed("a", DISCONNECT_DELTA, "wrong_parent")
    );
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_honest_empty_is_not_blamed_for_a_bad_parent() {
    let mut sync = Sync::start(START + 255).await;
    sync.update(peers(&["a", "b"])).await;
    let (early, late) = pair(&mut sync).await;
    let (garbage, _) = Chain::new(START - 1).at(START + 128, B256::repeat_byte(0x5a));
    drop(early);
    send_blocks(late, vec![garbage]).await;
    let (again, other) = pair(&mut sync).await;
    assert!(sync.reports().is_empty(), "a gap blames nobody");
    assert_eq!((again.peer.as_str(), other.peer.as_str()), ("b", "a"));
    drop(again);
    let (good, _) = Chain::new(START - 1).at(START + 128, ANCHOR);
    send_blocks(other, vec![good]).await;
    let _ = sync.batches.recv().await.expect("batch 1");
    let _ = sync.batches.recv().await.expect("batch 2");
    assert_eq!(
        sync.reports(),
        blamed("b", DISCONNECT_DELTA, "wrong_parent")
    );
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn more_than_four_empty_batches_do_not_stall() {
    let mut sync = Sync::start(START + 767).await;
    sync.update(peers(&["a"])).await;
    let (block, _) = Chain::new(START - 1).at(START + 640, ANCHOR);
    let mut starts = Vec::new();
    for _ in 0..6 {
        let call = sync.call().await;
        starts.push(call.start);
        if call.start == START + 640 {
            send_blocks(call, vec![block.clone()]).await;
        }
    }
    starts.sort_unstable();
    let expect: Vec<_> = (0..6).map(|n| START + n * 128).collect();
    assert_eq!(starts, expect);
    for start in expect {
        let got = sync.batches.recv().await.expect("a batch");
        assert_eq!(got.batch.start_slot(), start);
    }
    assert!(sync.reports().is_empty());
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn five_failures_pause_until_a_new_peer() {
    let mut sync = Sync::start(START + 9).await;
    for _ in 0..5 {
        sync.update(peers(&["a"])).await;
        err(&sync.call().await).await;
    }
    quiet(&mut sync).await;
    sync.update(peers(&["a"])).await;
    quiet(&mut sync).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    assert_eq!((call.peer.as_str(), call.count), ("b", 10));
    sync.answer(call, 1).await;
    assert_eq!(
        sync.batches.recv().await.expect("the batch").blocks.len(),
        1
    );
    let reports = sync.reports();
    assert_eq!(reports.len(), 5, "each INVALID answer is one penalty");
    assert!(reports
        .iter()
        .all(|(_, delta, reason)| *delta == PENALTY_DELTA && reason == "invalid"));
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn one_hostile_peer_cannot_pause_the_batch() {
    let mut sync = Sync::start(START + 9).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    assert_eq!(call.peer, "a");
    err(&call).await;
    let call = sync.call().await;
    assert_eq!((call.peer.as_str(), call.count), ("b", 10));
    sync.answer(call, 1).await;
    let got = sync.batches.recv().await.expect("the batch");
    assert_eq!(got.batch.failures().len(), 1);
    assert_eq!(sync.reports(), blamed("a", PENALTY_DELTA, "invalid"));
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_overloaded_answer_is_not_a_fault() {
    let mut sync = Sync::start(START + 9).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    let status = ContractError::new(ErrorCode::Overloaded, "scripted").to_status();
    call.frames.send(Err(status)).await.unwrap();
    let retry = sync.call().await;
    assert_ne!(retry.peer.as_str(), "a");
    sync.answer(retry, 1).await;
    let _ = sync.batches.recv().await.expect("the batch");
    assert!(sync.reports().is_empty(), "overload is not a peer fault");
    assert!(sync.run.await.unwrap().is_ok());
}
async fn over_cap(call: &Call) {
    let why = format!("{ANSWER_OVER_CAP}: scripted");
    let why = wire_error(ErrorCode::ResourceUnavailable, why);
    call.send(&call.peer, Item::Error(why)).await;
}
/// cl-p2p had no room for the answer. The only peer has no failure, so it gets both halves.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_answer_over_the_cap_of_cl_p2p_is_cut() {
    let mut sync = Sync::start(START + 127).await;
    sync.update(peers(&["a"])).await;
    let call = sync.call().await;
    assert_eq!((call.start, call.count), (START, 128));
    over_cap(&call).await;
    let (low, high) = pair(&mut sync).await;
    assert_eq!((low.start, low.count), (START, 64));
    assert_eq!((high.start, high.count), (START + 64, 64));
    sync.answer(low, 1).await;
    sync.answer(high, 1).await;
    let got = sync.batches.recv().await.expect("the first half");
    assert!(got.batch.failures().is_empty());
    assert!(sync.batches.recv().await.is_some(), "the second half");
    assert!(sync.reports().is_empty(), "our limit is not a peer fault");
    assert!(sync.run.await.unwrap().is_ok());
}
/// The largest blocks of 6 slots fit in cl-p2p, so a smaller batch does not help: another peer is asked.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_batch_that_always_fits_is_not_cut() {
    let mut sync = Sync::start(START + 6).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    over_cap(&call).await;
    let (low, high) = pair(&mut sync).await;
    assert_eq!((low.count, high.count), (3, 4), "7 slots are cut");
    for half in [&low, &high] {
        assert_ne!(half.peer, call.peer, "another peer comes first");
    }

    let mut sync = Sync::start(START + 5).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    over_cap(&call).await;
    let next = sync.call().await;
    assert_ne!(next.peer, call.peer);
    assert_eq!((next.start, next.count), (START, 6));
    assert!(sync.reports().is_empty(), "our limit is not a peer fault");
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_block_that_does_not_decode_is_not_cut() {
    let mut sync = Sync::start(START + 127).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    assert_eq!(call.count, 128);
    let asked = call.peer.clone();
    let mut block = raw(START, 1);
    block.ssz = vec![7; MAX_PAYLOAD_SIZE];
    send_blocks(call, vec![block]).await;
    let retry = sync.call().await;
    assert_ne!(retry.peer, asked);
    assert_eq!(
        retry.count, 128,
        "bytes that do not decode are not our size limit"
    );
    assert!(sync.reports().is_empty());
    sync.answer(retry, 1).await;
    assert_eq!(
        sync.batches.recv().await.expect("the batch").blocks.len(),
        1
    );
    assert!(sync.run.await.unwrap().is_ok());
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_skipped_slot_with_a_bad_parent_is_reported() {
    let mut sync = Sync::start(START + 9).await;
    sync.update(peers(&["a", "b"])).await;
    let call = sync.call().await;
    let liar = call.peer.clone();
    let (block, _) = Chain::new(START - 1).at(START + 1, B256::repeat_byte(0x22));
    send_blocks(call, vec![block]).await;
    assert_ne!(sync.call().await.peer, liar);
    assert_eq!(
        sync.reports(),
        blamed(&liar, DISCONNECT_DELTA, "wrong_parent")
    );
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_hostile_peer_cannot_dispute_away_a_linked_batch() {
    let mut sync = Sync::start(START + 255).await;
    sync.update(peers(&["a", "b"])).await;
    let mut chain = Chain::new(START - 1);
    let (head, root) = chain.at(START, ANCHOR);
    let (tail, _) = chain.at(START + 127, root);
    let (bad, _) = chain.at(START + 129, B256::repeat_byte(0x22));
    let (early, late) = pair(&mut sync).await;
    let liar = late.peer.clone();
    send_blocks(early, vec![head, tail]).await;
    send_blocks(late, vec![bad]).await;
    let retry = sync.call().await;
    assert_eq!((retry.peer.as_str(), retry.start), ("a", START + 128));
    assert_eq!(
        sync.reports(),
        blamed(&liar, DISCONNECT_DELTA, "wrong_parent")
    );
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_wrong_parent_stays_proven_after_a_gap_is_disputed() {
    let mut sync = Sync::start(START + 383).await;
    sync.update(peers(&["a", "b"])).await;
    let mut chain = Chain::new(START - 1);
    let (head, root) = chain.at(START, ANCHOR);
    let (tail, tip) = chain.at(START + 127, root);
    let (link, _) = chain.at(START + 128, tip);
    let (gap, _) = chain.at(START + 300, B256::repeat_byte(0x22));
    let (early, late) = pair(&mut sync).await;
    send_blocks(early, vec![head, tail]).await;
    send_blocks(late, vec![link]).await;
    let third = sync.call().await;
    assert_eq!(third.start, START + 256);
    send_blocks(third, vec![gap]).await;
    let (retry, _later) = pair(&mut sync).await;
    assert_eq!(retry.start, START + 128);
    let liar = retry.peer.clone();
    let (bad, _) = chain.at(START + 128, B256::repeat_byte(0x33));
    send_blocks(retry, vec![bad]).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        sync.reports(),
        blamed(&liar, DISCONNECT_DELTA, "wrong_parent")
    );
}

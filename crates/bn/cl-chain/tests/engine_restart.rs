//! cl-chain's two engine.v1 clients and a real cl-engine, when one of them restarts alone. The
//! clients and the cl-engine are those of `support/el.rs`: the production ones, on one
//! `EngineSeq`, as in one cl-chain process. The mock EL outlives both. The tests run on real time.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::engine::client::{FcuErrorKind, FcuMetrics, FcuSender, NewPayloadClient};
use cl_chain::engine::fcu::{custody_column_bits, ForkchoiceArgs, ForkchoiceSink};
use cl_chain::engine::verdict::{ElVerdict, Reason};
use el::{hash, Block, El, Envelope};
use ethswarm_proto::engine as pb;
use std::time::Duration;
use testkit::mock_el;

/// How long a head may take to be served after a restart. cl-engine skips a gap in `seq` only
/// after 8 s, so a head that waits out a gap comes too late. It leaves time for one lost call:
/// the sender tries that again after 1 s.
const SERVED: Duration = Duration::from_secs(6);

/// The engine clients of one cl-chain process. Dropped, they end as the process does.
struct Chain {
    payloads: NewPayloadClient,
    fcu: FcuSender,
    /// What each newPayload is made from.
    block: Block,
    envelope: Envelope,
}

impl Chain {
    fn start(node: &El) -> Self {
        let fixture = support::fixture();
        Self {
            payloads: node.client(),
            fcu: node.fcu(),
            envelope: support::some_envelope(&fixture),
            block: fixture.block,
        }
    }

    /// The verdict on the payload `hash(n)`.
    async fn new_payload(&self, n: u8) -> ElVerdict {
        let mut envelope = self.envelope.message.clone();
        envelope.payload.block_hash = hash(n);
        let bid = &self.block.message.body.signed_execution_payload_bid.message;
        self.payloads.new_payload(&envelope, bid).await
    }

    /// Sends the head `hash(n)`, and waits until the EL has answered it.
    async fn head(&self, n: u8) -> Option<pb::PayloadStatusKind> {
        self.fcu.send(args(n));
        self.answer(n).await
    }

    /// Waits until the EL has answered the head `hash(n)`, which was sent.
    async fn answer(&self, n: u8) -> Option<pb::PayloadStatusKind> {
        let mut outcomes = self.fcu.outcomes();
        let answered =
            outcomes.wait_for(|o| o.as_ref().is_some_and(|outcome| outcome.args == args(n)));
        let outcome = tokio::time::timeout(SERVED, answered).await;
        assert!(outcome.is_ok(), "head {n} is not served in {SERVED:?}");
        let outcome = outcome.unwrap().unwrap().clone()?;
        assert_eq!(outcome.response.error, None, "head {n}");
        pb::PayloadStatusKind::try_from(outcome.response.status?.status).ok()
    }
}

/// Arguments told apart by their head hash.
fn args(n: u8) -> ForkchoiceArgs {
    ForkchoiceArgs {
        head_block_hash: hash(n),
        safe_block_hash: hash(0x5a),
        finalized_block_hash: hash(0xf0),
        custody_columns: custody_column_bits(&[0, 1, 2, 3]),
    }
}

/// The heads that reached the EL, in order.
fn heads(node: &El) -> Vec<consensus_types::primitives::Hash32> {
    let updates = node.forkchoice_updates();
    updates.iter().map(|[head, ..]| *head).collect()
}

const VALID: Option<pb::PayloadStatusKind> = Some(pb::PayloadStatusKind::Valid);

/// cl-chain makes three calls and restarts alone. The new process counts its calls from the
/// start again, and the same cl-engine serves each of them.
#[tokio::test]
async fn after_cl_chain_restarts_alone_its_calls_are_served() {
    let mut node = El::start().await;
    let old = Chain::start(&node);
    assert_eq!(old.new_payload(1).await, ElVerdict::Valid);
    assert_eq!(old.head(1).await, VALID);
    assert_eq!(old.new_payload(2).await, ElVerdict::Valid);
    drop(old);
    node.restart_cl_chain();

    let new = Chain::start(&node);
    assert_eq!(new.new_payload(3).await, ElVerdict::Valid);
    assert_eq!(new.head(3).await, VALID);
    assert_eq!(new.new_payload(4).await, ElVerdict::Valid);
    assert_eq!(node.new_payloads(), [1, 2, 3, 4].map(hash));
    assert_eq!(heads(&node), [1, 3].map(hash));
}

/// The same, when the new process's first call is a forkchoiceUpdated.
#[tokio::test]
async fn after_cl_chain_restarts_alone_its_first_head_is_served() {
    let mut node = El::start().await;
    let old = Chain::start(&node);
    assert_eq!(old.head(1).await, VALID);
    assert_eq!(old.head(2).await, VALID);
    drop(old);
    node.restart_cl_chain();

    let new = Chain::start(&node);
    assert_eq!(new.head(3).await, VALID);
    assert_eq!(heads(&node), [1, 2, 3].map(hash));
}

/// cl-engine restarts alone after three calls. cl-chain's next newPayload gets its verdict, and
/// so do the calls after it.
#[tokio::test]
async fn after_cl_engine_restarts_alone_the_next_payload_is_served() {
    let mut node = El::start().await;
    let chain = Chain::start(&node);
    assert_eq!(chain.new_payload(1).await, ElVerdict::Valid);
    assert_eq!(chain.head(1).await, VALID);
    assert_eq!(chain.new_payload(2).await, ElVerdict::Valid);
    node.restart_cl_engine().await;

    assert_eq!(chain.new_payload(3).await, ElVerdict::Valid);
    assert_eq!(chain.head(3).await, VALID);
    assert_eq!(chain.new_payload(4).await, ElVerdict::Valid);
    assert_eq!(node.new_payloads(), [1, 2, 3, 4].map(hash));
    assert_eq!(heads(&node), [1, 3].map(hash));
}

/// The same, when the next call is a forkchoiceUpdated. It goes to the EL once.
#[tokio::test]
async fn after_cl_engine_restarts_alone_the_next_head_is_served() {
    let mut node = El::start().await;
    let chain = Chain::start(&node);
    assert_eq!(chain.head(1).await, VALID);
    assert_eq!(chain.head(2).await, VALID);
    node.restart_cl_engine().await;

    assert_eq!(chain.head(3).await, VALID);
    assert_eq!(chain.new_payload(4).await, ElVerdict::Valid);
    assert_eq!(heads(&node), [1, 2, 3].map(hash));
}

/// cl-engine restarts, and cl-chain's two clients call it at the same time. They find their
/// session stale together, and share the new one: both calls are served.
#[tokio::test]
async fn after_cl_engine_restarts_alone_two_calls_at_once_are_served() {
    let mut node = El::start().await;
    let chain = Chain::start(&node);
    assert_eq!(chain.new_payload(1).await, ElVerdict::Valid);
    assert_eq!(chain.head(1).await, VALID);
    for n in [2, 4, 6] {
        node.restart_cl_engine().await;
        let (verdict, head) = tokio::join!(chain.new_payload(n), chain.head(n));
        assert_eq!((verdict, head), (ElVerdict::Valid, VALID), "restart {n}");
    }
    assert_eq!(node.new_payloads(), [1, 2, 4, 6].map(hash));
    assert_eq!(heads(&node), [1, 2, 4, 6].map(hash));
}

/// The EL answers INVALID to a head, and the chain core has not read it when cl-engine restarts.
/// The next head's call has the same `seq`, in the new session. The caller still takes both
/// answers, the INVALID first.
#[tokio::test]
async fn an_unread_invalid_from_before_a_restart_does_not_hide_the_next_answer() {
    let mut node = El::start().await;
    let invalid = mock_el::Reply::Invalid { lvh: Some([9; 32]) };
    node.mock.on_forkchoice_updated(hash(1).0, invalid);
    let chain = Chain::start(&node);
    assert_eq!(chain.head(1).await, Some(pb::PayloadStatusKind::Invalid));
    node.restart_cl_engine().await;
    assert_eq!(chain.head(2).await, VALID);

    let first = chain.fcu.take_outcome().expect("the INVALID");
    let second = chain.fcu.take_outcome().expect("the answer after it");
    assert_eq!((first.args, second.args), (args(1), args(2)));
    assert_eq!(first.seq, second.seq, "the case needs the same seq");
    assert_eq!(chain.fcu.take_outcome(), None, "each answer once");
}

/// A newPayload is lost between cl-chain and cl-engine, and both stay up. cl-engine never sees its
/// `seq`. The next head does not wait for that `seq`: it goes out in a new session.
#[tokio::test]
async fn a_lost_payload_does_not_hold_up_the_next_head() {
    let node = El::start().await;
    let wire = node.wire();
    let mut chain = Chain::start(&node);
    chain.payloads = node.client_at(wire.path());
    assert_eq!(chain.new_payload(1).await, ElVerdict::Valid);
    wire.lose_next();
    let lost = chain.new_payload(2).await;
    assert!(
        matches!(lost, ElVerdict::NotVerified(Reason::Rpc(_))),
        "{lost:?}"
    );
    assert!(wire.lost());

    assert_eq!(chain.head(3).await, VALID);
    assert_eq!(chain.new_payload(4).await, ElVerdict::Valid);
    assert_eq!(node.new_payloads(), [1, 4].map(hash));
    assert_eq!(heads(&node), [hash(3)]);
}

/// A forkchoiceUpdated is lost in the same way. The next newPayload gets its verdict inside its
/// own wait, and the sender tries the head again by itself.
#[tokio::test]
async fn a_lost_head_does_not_hold_up_the_next_payload() {
    let node = El::start().await;
    let wire = node.wire();
    let mut chain = Chain::start(&node);
    let metrics = FcuMetrics::default();
    chain.fcu = node.fcu_at(wire.path(), metrics.clone());
    assert_eq!(chain.head(1).await, VALID);
    wire.lose_next();
    chain.fcu.send(args(2));
    let lost = async {
        while metrics.errors(FcuErrorKind::Rpc) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(SERVED, lost)
        .await
        .expect("the sender sees that its call is lost");
    assert!(wire.lost());

    assert_eq!(chain.new_payload(3).await, ElVerdict::Valid);
    assert_eq!(chain.answer(2).await, VALID);
    assert_eq!(node.new_payloads(), [hash(3)]);
    assert_eq!(heads(&node), [1, 2].map(hash));
}

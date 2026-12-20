//! The head range: the blocks from the head of cl-chain to the head of the peers.
//!
//! These slots are not finalized, so two honest peers can have two branches there. One peer at a time
//! gives the blocks, at most 128 slots in one request, and each answer goes to cl-chain through
//! `ImportBatch` before the next request. An answer with too many bytes for us is asked again with half of
//! the slots.
//!
//! # The start
//!
//! It is the best slot of the walk: the head of cl-chain, or a later block that cl-chain took in this walk.
//! It never goes down. The branch of the peer can be another one. cl-chain then does not know the parent of
//! the first block (`NOT_FOUND`). That is no fault, and the same peer gives its branch from the finalized
//! checkpoint of cl-chain on. This changes the place of that peer only: each other one starts at the best
//! slot. A peer goes back once in a walk. If it fails before cl-chain has a block of its branch, its next turn
//! starts at the best slot too. A new finalized checkpoint starts a new walk. After a round in which no peer
//! helped, each one starts at the best slot again and can go back again.
//!
//! # The end
//!
//! A round is done when cl-chain has a block at most [`MAX_LAG`] slots before the target. Gossip and the
//! parent fetch of cl-chain bring the rest.
//!
//! # A peer that does not help
//!
//! The round goes on with the next peer after:
//!
//! - an answer that is bad or does not come;
//! - a block that cl-chain names and refuses as `INVALID` or `SSZ_DECODE`. It is one report of the peer;
//! - a block that cl-chain does not take in [`BLOCK_TIME`], with an error that can pass (the table of
//!   `range::finalized`), or at once with any other one;
//! - a block whose parent cl-chain does not know, from a peer that cannot go back;
//! - no block near the target, whose slot the peer claims to have.
//!
//! Only what `download::judge` proves and the second row are reported. Slots that a peer says are empty prove
//! nothing, so the next peer starts at the best slot.
//!
//! # The bounds
//!
//! A round asks no peer again that failed in it, and it has at most [`ROUND_REQUESTS`] requests and
//! [`ROUND_TIME`]. One answer has `ANSWER_TIMEOUT`, and one block has [`BLOCK_TIME`].
//!
//! A peer keeps its turn over the end of a round only if the best slot went up in that turn. Else the next
//! round starts with the next peer. This is so for empty slots, for blocks before the best slot, and for a
//! peer that used up the time. When the turn comes back to a peer that did not fail, it goes on from its own
//! place.
//!
//! So a walk has an end, also over blocks that cl-chain has: a peer that went back gives each slot once. For
//! `n` slots from the checkpoint to the target it needs at most `n / 1,920` rounds, rounded up: 16 requests
//! of 128 slots, less the one before it went back. Answers that are cut or late make that more, and a round
//! in which no peer helped starts the count again. With more peers on that branch, each one has its own
//! rounds until the first one is after the best slot.

use super::batch::Batch;
use super::budget::Budget;
use super::download::{judge, report, request, TokioClock, Verdict};
use super::finalized::{is_transient, of_chain, part, Stand, Taken};
use super::finalized::{CALL_TIMEOUT, IMPORT_WAIT, MAX_IMPORT_WAIT};
use super::p2p::P2p;
use super::peers::{PeerId, PeerStatus, PeerView};
use super::validate::RangeFault;
use crate::import::ImportStream;
use consensus_types::primitives::Slot;
use consensus_types::EthSpec;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode};
use p2p_wire::rpc::protocols::MAX_REQUEST_BLOCKS_DENEB;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::{sleep, timeout, Instant};
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// The most slots between the head of cl-chain and the one of the peers that need no range: the depth of
/// the parent fetch of cl-chain (`cl_chain::fetch::MAX_DEPTH`).
pub const MAX_LAG: u64 = 32;

/// The most requests of one round \[est\]: 2,048 slots, if no peer fails.
pub const ROUND_REQUESTS: usize = 16;

/// The longest time of one round \[est\].
pub const ROUND_TIME: Duration = Duration::from_secs(300);

/// How long cl-chain can refuse a block without a verdict before another peer is asked \[est\]. cl-chain can
/// need the time to get the payload of the parent.
pub const BLOCK_TIME: Duration = Duration::from_secs(60);

/// What a round leaves for the next one.
#[derive(Debug, Default)]
pub(crate) struct HeadWalk {
    /// The finalized checkpoint that it started with.
    checkpoint: Slot,
    /// The last slot of a block that cl-chain has: its head, or a later block of the walk.
    best: Slot,
    /// The places of the peers that are connected.
    cursors: BTreeMap<PeerId, Cursor>,
    /// The last peer whose turn ended.
    last: Option<PeerId>,
}

impl HeadWalk {
    /// The next walk starts at the head, with the peer after the last one.
    pub(crate) fn end(&mut self) {
        *self = Self {
            last: self.last.take(),
            ..Self::default()
        };
    }
}

/// The place of one peer in a walk.
#[derive(Clone, Copy, Debug)]
struct Cursor {
    /// The next request starts after this slot: the last one that the peer answered for.
    at: Slot,
    /// The last block of the peer that cl-chain has.
    imported: Slot,
    /// It gives its branch from the checkpoint on, so the best slot is not its place.
    own_branch: bool,
    /// It cannot go back to the checkpoint again.
    went_back: bool,
}

impl Cursor {
    fn new(at: Slot) -> Self {
        Self {
            at,
            imported: at,
            own_branch: false,
            went_back: false,
        }
    }
}

/// How a round ended that did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// cl-chain has a block near the target.
    Done,
    /// It reached a bound, and the next round goes on from there.
    Paused,
}

/// One round (see the module docs). `T` is the transport to both services.
pub(crate) struct HeadRange<'a, T> {
    pub(crate) chain: T,
    pub(crate) p2p: &'a P2p<T>,
    /// The slot of the head of cl-chain.
    pub(crate) head: Slot,
    /// The slot of the finalized checkpoint of cl-chain, or of its anchor.
    pub(crate) checkpoint: Slot,
    /// The last slot of the range.
    pub(crate) target: Slot,
    /// The slot of the clock.
    pub(crate) now: Slot,
    /// Gets the slot of the last block that cl-chain took.
    pub(crate) imported: &'a (dyn Fn(Slot) + Sync),
}

/// How the turn of a peer ended.
enum Turn {
    Done,
    Paused,
    /// It does not help, and why.
    Failed(String),
}

/// What cl-chain did with the blocks of an answer.
enum Import {
    Taken,
    /// It does not know the parent of the next one.
    NoParent,
    /// It does not take the next one, and why.
    Refused(String),
}

impl<T> HeadRange<'_, T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Runs one round with the peers of `view`. `walk` is what the round before left. The error says why
    /// the round got nowhere.
    pub(crate) async fn run<E: EthSpec>(
        &self,
        view: PeerView,
        walk: &mut HeadWalk,
    ) -> Result<Ended, String> {
        let open = ImportStream::open(self.chain.clone(), self.p2p.link());
        let imports = timeout(CALL_TIMEOUT, open)
            .await
            .map_err(|_| format!("cl-chain: no hello in {CALL_TIMEOUT:?}"))?
            .map_err(of_chain)?;
        if walk.checkpoint != self.checkpoint || self.is_near(walk.best) {
            walk.end();
            walk.checkpoint = self.checkpoint;
        }
        walk.best = walk.best.max(self.head);
        walk.cursors.retain(|peer, _| view.contains(peer));
        let peers = self.in_turn::<E>(view, walk.last.as_ref());
        let mut round = Round {
            range: self,
            imports,
            budget: Budget::new(),
            walk,
            requests: 0,
            asked: None,
            moved: false,
            rose: false,
            stand: Stand::new(),
        };
        let end = timeout(ROUND_TIME, round.turns::<E>(peers)).await;
        if !round.rose && round.asked.is_some() {
            round.walk.last = round.asked.take();
        }
        match end {
            Ok(Ok(Ended::Done)) => {
                round.walk.end();
                Ok(Ended::Done)
            }
            Ok(end) => end,
            Err(_) if round.moved => Ok(Ended::Paused),
            Err(_) => {
                let why = round.stand.why.take();
                let why = why.map(|why| format!(": {why}")).unwrap_or_default();
                Err(format!("no block of the head range in {ROUND_TIME:?}{why}"))
            }
        }
    }

    fn is_near(&self, slot: Slot) -> bool {
        self.target.saturating_sub(slot) <= MAX_LAG
    }

    /// The peers whose Status [counts](PeerStatus::counts) and that claim the target. The first one is the
    /// one after `last`.
    fn in_turn<E: EthSpec>(
        &self,
        view: PeerView,
        last: Option<&PeerId>,
    ) -> Vec<(PeerId, PeerStatus)> {
        let serves = |status: &PeerStatus| {
            status.counts(self.now, E::slots_per_epoch()) && status.head_slot >= self.target
        };
        let peers = view.into_peers().into_iter();
        let peers = peers.filter(|(_, status)| serves(status));
        let (after, before): (Vec<_>, Vec<_>) = peers.partition(|(peer, _)| Some(peer) > last);
        after.into_iter().chain(before).collect()
    }

    async fn report(&self, peer: &PeerId, slot: Slot, fault: RangeFault) -> Result<(), String> {
        tracing::warn!(%peer, slot, %fault, "head range: a peer is at fault");
        let report = report(self.p2p, peer, fault).await;
        report.map_err(|e| e.to_string())
    }
}

/// The state of a round.
struct Round<'r, 'a, T> {
    range: &'r HeadRange<'a, T>,
    imports: ImportStream,
    budget: Budget,
    walk: &'r mut HeadWalk,
    requests: usize,
    /// The peer whose turn it is, if it got a request.
    asked: Option<PeerId>,
    /// cl-chain took a block, or it had the block.
    moved: bool,
    /// [`HeadWalk::best`] went up in this turn.
    rose: bool,
    stand: Stand,
}

impl<T> Round<'_, '_, T>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    fn cursor(&mut self, peer: &PeerId) -> &mut Cursor {
        let best = self.walk.best;
        let cursor = self.walk.cursors.entry(peer.clone());
        cursor.or_insert_with(|| Cursor::new(best))
    }

    /// One turn for each of `peers`, until one gets near the target.
    async fn turns<E: EthSpec>(
        &mut self,
        peers: Vec<(PeerId, PeerStatus)>,
    ) -> Result<Ended, String> {
        let mut why = "no peer has the head that most peers claim".to_owned();
        for (peer, status) in peers {
            (self.asked, self.rose) = (None, false);
            match self.turn::<E>(&peer, status).await? {
                Turn::Done => {
                    self.walk.last = Some(peer);
                    return Ok(Ended::Done);
                }
                Turn::Paused if self.moved => return Ok(Ended::Paused),
                Turn::Paused => return Err(format!("no block in {ROUND_REQUESTS} requests")),
                Turn::Failed(reason) => {
                    let checkpoint = self.range.checkpoint;
                    let cursor = self.cursor(&peer);
                    tracing::info!(%peer, slot = cursor.at, reason, "head range: the next peer");
                    cursor.at = cursor.imported;
                    cursor.own_branch &= cursor.imported > checkpoint;
                    why = format!("peer {peer}: {reason}");
                    self.walk.last = Some(peer);
                }
            }
        }
        for cursor in self.walk.cursors.values_mut() {
            (cursor.own_branch, cursor.went_back) = (false, false);
        }
        Err(why)
    }

    async fn turn<E: EthSpec>(
        &mut self,
        peer: &PeerId,
        status: PeerStatus,
    ) -> Result<Turn, String> {
        let range = self.range;
        let mut slots = MAX_REQUEST_BLOCKS_DENEB;
        let best = self.walk.best;
        let cursor = self.cursor(peer);
        if !cursor.own_branch && cursor.imported < best {
            (cursor.at, cursor.imported) = (best, best);
        }
        loop {
            let cursor = *self.cursor(peer);
            if range.is_near(cursor.imported) {
                return Ok(Turn::Done);
            }
            let Some(batch) = Batch::span(cursor.at, range.target, slots) else {
                let why = format!("no block near slot {}, which it claims", range.target);
                return Ok(Turn::Failed(why));
            };
            let (start, count, end) = (batch.start_slot(), batch.count(), batch.last_slot());
            if status.earliest_available_slot > start {
                let first = status.earliest_available_slot;
                let why = format!("it has no block before slot {first}, and slot {start} is next");
                return Ok(Turn::Failed(why));
            }
            if self.requests == ROUND_REQUESTS {
                return Ok(Turn::Paused);
            }
            self.requests += 1;
            self.asked = Some(peer.clone());
            let share = self.budget.reserve(&batch, true);
            let share = share.map_err(|bytes| format!("no room for {bytes} bytes"))?;
            let answer = request(range.p2p, &TokioClock, peer.clone(), batch, share).await;
            let verdict = judge::<E>(range.p2p.link(), start, count, answer);
            match verdict.map_err(|e| e.to_string())? {
                Verdict::Good(blocks, _) => match self.import(peer, &blocks).await? {
                    Import::Taken => self.cursor(peer).at = end,
                    Import::NoParent => {
                        let cursor = self.cursor(peer);
                        if cursor.went_back || cursor.at <= range.checkpoint {
                            let why = "cl-chain does not know the parent of its blocks";
                            return Ok(Turn::Failed(why.into()));
                        }
                        *cursor = Cursor {
                            own_branch: true,
                            went_back: true,
                            ..Cursor::new(range.checkpoint)
                        };
                    }
                    Import::Refused(why) => return Ok(Turn::Failed(why)),
                },
                Verdict::TooLarge if count > 1 => slots = count / 2,
                Verdict::TooLarge => {
                    return Ok(Turn::Failed(format!("slot {start} has too many bytes")))
                }
                Verdict::Fault(fault) => {
                    range.report(peer, start, fault).await?;
                    return Ok(Turn::Failed(fault.to_string()));
                }
                Verdict::Failed(why) => return Ok(Turn::Failed(why)),
            }
        }
    }

    /// Gives `blocks` of `peer` to cl-chain. The error is about cl-chain, or about cl-p2p.
    async fn import(&mut self, peer: &PeerId, blocks: &[Envelope]) -> Result<Import, String> {
        let mut next = 0;
        let mut wait = IMPORT_WAIT;
        let mut by = Instant::now() + BLOCK_TIME;
        while next < blocks.len() {
            let part = part(&blocks[next..]);
            let batch = pb::ImportBatchRequestBody {
                blocks: part.to_vec(),
                ..Default::default()
            };
            let answer = self.imports.send(batch).await.map_err(of_chain)?;
            let taken = Taken::of(&answer, part.len()).map_err(of_chain)?;
            if taken.blocks > 0 {
                next += taken.blocks;
                let slot = blocks[next - 1].slot;
                let cursor = self.cursor(peer);
                (cursor.at, cursor.imported) = (slot, slot);
                self.moved = true;
                if slot > self.walk.best {
                    (self.walk.best, self.rose) = (slot, true);
                }
                (self.range.imported)(slot);
                wait = IMPORT_WAIT;
                by = Instant::now() + BLOCK_TIME;
            }
            let Some(why) = taken.error else { continue };
            let slot = blocks[next].slot;
            if why.code() == ErrorCode::NotFound {
                return Ok(Import::NoParent);
            }
            if taken.is_fault {
                let fault = RangeFault::InvalidBlock;
                self.range.report(peer, slot, fault).await?;
            }
            if !is_transient(&why) || Instant::now() + wait > by {
                let why = format!("cl-chain does not take its block at slot {slot}: {why}");
                return Ok(Import::Refused(why));
            }
            self.stand.waits(slot, &why);
            sleep(wait).await;
            wait = (wait * 2).min(MAX_IMPORT_WAIT);
        }
        Ok(Import::Taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With a larger lag the parent fetch of cl-chain would leave a gap that nobody fills.
    #[test]
    fn the_parent_fetch_of_cl_chain_covers_the_lag() {
        assert!(MAX_LAG <= u64::from(cl_chain::fetch::MAX_DEPTH));
    }
}

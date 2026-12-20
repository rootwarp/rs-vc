//! `ExecutionPayloadEnvelopesByRange` v1 answers (`gloas/p2p-interface.md` L1396, the rules of
//! BeaconBlocksByRange v2 with payload envelopes): [`EnvelopeRangeResponder`], over the
//! [`BlockSource`] of the block responders.
//!
//! # What a peer may conclude
//!
//! A peer reads a slot with no envelope, before one with an envelope, as a block with no payload.
//! So an answer never passes a block whose payload is on the chain and whose envelope we do not
//! have: it ends before that block. With no envelope sent before it, the answer is `3:
//! ResourceUnavailable` and not an empty success. An overload is never `3`: it is `2: ServerError`,
//! because a peer can ban a node that has no envelope it must have. So is any failure to read the
//! finalized slot, which says nothing about an envelope. cl-store and cl-chain decide which blocks
//! have a payload on the chain, and each of their answers ([`EnvelopePart`]) says how far it decided.
//!
//! As a second check, each envelope must build on the one before it: its `parent_hash` is the
//! `block_hash` of the last payload on the chain. An envelope that does not (cl-chain's head
//! changed between two calls, or a payload is missing) ends the answer. So does a part of cl-chain
//! that ends early with no envelope: after it, only another head could give one.
//!
//! # An answer
//!
//! 1. **The floor**: a `start_slot` below our Status's `earliest_available_slot` is `3`. The
//!    Status is not older than the last head.
//! 2. **A place**: at most [`MAX_ENVELOPE_ANSWERS`] answers at once, [`MAX_ENVELOPE_ANSWERS_PER_IP`]
//!    for the peers of one IP. Past either the answer waits [`PLACE_WAIT`], then it is `2`.
//! 3. **The window**: a start that is finalized and below the window's start is `3`. The window
//!    starts at `max(GLOAS_FORK_EPOCH, current_epoch - compute_min_epochs_for_block_requests())`.
//!    An unfinalized start is always served.
//! 4. **The parts**: cl-store from a start below its finalized slot, as long as it makes progress,
//!    then cl-chain. Each call goes on from where the one before it ended.
//!
//! A failure ends the answer with its code before the first chunk, and at the last whole chunk
//! after it. It counts in `rpc_block_lookup_failures_total{half, kind}`.
//!
//! # Slow peers and memory
//!
//! cl-store and cl-chain cut a stream that is not read for 2 s. So a part is read in full, under
//! [`BLOCK_LOOKUP_TIMEOUT`], and a slow peer holds back only the send. At most
//! [`MAX_ENVELOPE_CALLS`] calls run at once, one for the peers of one IP, because each server has 4
//! places for all of its callers. The answers by root ([`super::envelopes_root`]) take the same
//! places and calls.
//!
//! The sends of an answer may wait [`SEND_WAIT`] in all, and the time that the chunks sent need at
//! the pace of a column answer ([`RpcLimits::max_column_response_bytes`] in
//! [`RpcLimits::column_answer_window`]) and at the quota. The first send has at least the time of a
//! chunk of the largest size, because such a chunk of another answer can fill the budget of the peer.
//! Past that the answer ends and its place is free, so peers that do not read cannot hold the places.
//!
//! A part is at most [`MAX_PART_BYTES`]. An answer holds one part, and one more chunk of that size
//! can wait in the stream's queue: 20 MiB, so 160 MiB for 8 answers, and the copy that is encoded.

use super::blocks::{BlockSource, Failed, Half, Out, WindowStart, BLOCK_LOOKUP_TIMEOUT};
use super::blocks_head::StoreStreams;
use super::envelopes_root::EnvelopeRootResponder;
use super::inbound::{status_now, StatusSource};
use super::limits::RpcLimits;
use super::metrics::RpcMetrics;
use super::responder::{ChunkSink, Responder, Serving};
use consensus_types::{caps, EthSpec};
use libp2p::PeerId;
use p2p_wire::rpc::messages::{EnvelopeSsz, EnvelopesByRangeV1Request};
use p2p_wire::rpc::protocols::{Request, Response, ResultCode};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// The envelope answers at once, by range and by root together \[est\].
pub const MAX_ENVELOPE_ANSWERS: usize = 8;

/// The envelope answers at once for the peers of one IP \[est\].
pub const MAX_ENVELOPE_ANSWERS_PER_IP: usize = 2;

/// The envelope calls at once, to cl-store and cl-chain together \[est\].
pub const MAX_ENVELOPE_CALLS: usize = 2;

/// How long an answer waits for its place \[est\].
pub const PLACE_WAIT: Duration = Duration::from_secs(1);

/// How long the sends of an answer may wait besides the time that a reader at pace needs \[est\].
pub const SEND_WAIT: Duration = Duration::from_secs(2);

/// The most SSZ bytes of one part: an envelope of the largest size. The servers end a part at
/// 8 MiB, or after its first envelope.
pub const MAX_PART_BYTES: usize = caps::MAX_PAYLOAD_SIZE;

/// One stored envelope as a source hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedEnvelope {
    /// The slot of its block.
    pub slot: u64,
    /// The root of its block.
    pub root: [u8; 32],
    /// Its SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// One answer of cl-store or cl-chain for a range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvelopePart {
    /// The envelopes, in ascending slot order.
    pub envelopes: Vec<ServedEnvelope>,
    /// The first slot that the part does not decide. A slot of the range before it with no
    /// envelope here has no payload on the chain.
    pub next_slot: u64,
}

/// Serves ExecutionPayloadEnvelopesByRange v1 from a [`BlockSource`] (see the module docs).
#[derive(Clone)]
pub struct EnvelopeRangeResponder {
    pub(super) source: Arc<dyn BlockSource>,
    status: Arc<dyn StatusSource>,
    pub(super) window: WindowStart,
    pub(super) places: StoreStreams,
    pub(super) calls: StoreStreams,
    pace: Pace,
    metrics: Option<RpcMetrics>,
}

/// How fast a peer must read: `bytes` of SSZ in `window`, and one chunk in `period`.
#[derive(Clone, Copy)]
struct Pace {
    bytes: usize,
    window: Duration,
    period: Duration,
}

impl Pace {
    /// The time that a chunk of `ssz` bytes gives its reader.
    fn of(self, ssz: usize) -> Duration {
        let nanos = self.window.as_nanos().saturating_mul(ssz as u128) / self.bytes.max(1) as u128;
        let reading = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        self.period.saturating_add(reading)
    }
}

impl EnvelopeRangeResponder {
    /// Answers from `source`, its floor our Status's from `status`, and refuses finalized starts
    /// below the start of `window`. A peer must read at the pace of `limits`. Its failures count in
    /// `metrics`.
    #[must_use]
    pub fn new(
        source: Arc<dyn BlockSource>,
        status: Arc<dyn StatusSource>,
        window: WindowStart,
        limits: &RpcLimits,
        metrics: Option<RpcMetrics>,
    ) -> Self {
        let rate = &limits.rate;
        // The slower of the two, because both protocols have this pace.
        let period = rate
            .envelopes_by_range
            .period
            .max(rate.envelopes_by_root.period);
        Self {
            source,
            status,
            window,
            places: StoreStreams::new(MAX_ENVELOPE_ANSWERS, MAX_ENVELOPE_ANSWERS_PER_IP),
            calls: StoreStreams::new(MAX_ENVELOPE_CALLS, 1),
            pace: Pace {
                bytes: limits.max_column_response_bytes,
                window: limits.column_answer_window,
                period,
            },
            metrics,
        }
    }

    /// The ExecutionPayloadEnvelopesByRoot responder over the same source and window, under the same
    /// limits: an answer of either takes one of the same places.
    #[must_use]
    pub fn root_responder(&self) -> EnvelopeRootResponder {
        EnvelopeRootResponder::new(self.clone())
    }

    /// Sends `envelope` of `half` as the next chunk of `out`. The send may wait for `patience`, which
    /// becomes the time that the next one has.
    pub(super) async fn send<E: EthSpec>(
        &self,
        half: Half,
        envelope: EnvelopeSsz,
        patience: &mut Duration,
        out: &mut Out<E>,
    ) -> Result<(), Failed> {
        let (began, bytes) = (Instant::now(), envelope.as_bytes().len());
        let send = out.sink.send(Response::Envelope(envelope));
        let wait = if out.sent == 0 {
            (*patience).max(self.pace.of(MAX_PART_BYTES))
        } else {
            *patience
        };
        match tokio::time::timeout(wait, send).await {
            Ok(Ok(())) => out.sent += 1,
            Ok(Err(_)) => return Err(Failed::server_error("closed", "the answer has ended")),
            Err(_) => {
                let slow = Failed::server_error("slow", "the peer does not read");
                return Err(self.failed(half, slow));
            }
        }
        *patience = patience
            .saturating_sub(began.elapsed())
            .saturating_add(self.pace.of(bytes));
        Ok(())
    }

    /// Counts and logs `failed` of `half`, and hands it back.
    pub(super) fn failed(&self, half: Half, failed: Failed) -> Failed {
        tracing::debug!(half = half.label(), kind = failed.kind, why = %failed.why,
            "envelope lookup failed");
        if let Some(metrics) = &self.metrics {
            metrics.block_lookup_failed(half.label(), failed.kind);
        }
        failed
    }

    /// One part of `[start, end)` from `half`, which decides no slot past `end`, for a peer at `ip`.
    async fn part(
        &self,
        half: Half,
        (start, end): (u64, u64),
        ip: Option<IpAddr>,
    ) -> Result<EnvelopePart, Failed> {
        let _call = self.calls.take_within(ip, BLOCK_LOOKUP_TIMEOUT).await?;
        let part = self.source.envelopes(half, start, end - start).await?;
        if !(start..=end).contains(&part.next_slot) {
            let why = format!("next_slot {} outside [{start}, {end}]", part.next_slot);
            return Err(Failed::server_error("contract", why));
        }
        Ok(part)
    }

    /// The answer to `range` for a peer at `ip` into `out` (see the module docs).
    async fn answer<E: EthSpec>(
        &self,
        range: EnvelopesByRangeV1Request,
        ip: Option<IpAddr>,
        out: &mut Out<E>,
    ) -> Result<(), Failed> {
        let start = range.start_slot;
        let floor = status_now(self.status.as_ref())
            .await
            .ok_or_else(|| Failed::server_error("status", "no Status of ours"))?
            .earliest_available_slot;
        if start < floor {
            let why = format!("start_slot {start} below earliest_available_slot {floor}");
            return Err(unavailable("floor", why));
        }
        let place = self.places.take_within(ip, PLACE_WAIT).await;
        let _place = place.map_err(|f| self.failed(Half::Store, f))?;
        let finalized = self.source.finalized_slot().await;
        let finalized = finalized.map_err(|f| {
            let code = ResultCode::ServerError;
            self.failed(Half::Store, Failed { code, ..f })
        })?;
        if let Some(window) = (self.window)().filter(|w| start < *w && start <= finalized) {
            let why = format!("start_slot {start} is final and below the window's {window}");
            return Err(self.failed(Half::Store, unavailable("window", why)));
        }
        let end = start.saturating_add(range.count);
        let mut half = if start < finalized {
            Half::Store
        } else {
            Half::Chain
        };
        let (mut next, mut head, mut patience) = (start, None, SEND_WAIT);
        while next < end {
            let part = self.part(half, (next, end), ip).await;
            let part = part.map_err(|f| self.failed(half, f))?;
            let gap = half == Half::Chain && part.envelopes.is_empty() && part.next_slot < end;
            let mut from = next;
            for envelope in part.envelopes {
                let slot = envelope.slot;
                let checked = check::<E>(envelope, from..part.next_slot, &mut head);
                let envelope = checked.map_err(|f| self.failed(half, f))?;
                self.send(half, envelope, &mut patience, out).await?;
                from = slot + 1;
            }
            if part.next_slot > next && !gap {
                next = part.next_slot;
            } else if half == Half::Store && next >= finalized {
                // The finalized block: only cl-chain knows the block after it.
                half = Half::Chain;
            } else {
                let why = format!("the envelope at slot {} is not stored", part.next_slot);
                return Err(self.failed(half, unavailable("gap", why)));
            }
        }
        Ok(())
    }
}

/// `3: ResourceUnavailable` of `kind`.
fn unavailable(kind: &'static str, why: String) -> Failed {
    Failed {
        code: ResultCode::ResourceUnavailable,
        kind,
        why,
    }
}

/// The SSZ of `envelope`, if it is an envelope of the block that it was handed over for.
pub(super) fn of_its_block<E: EthSpec>(envelope: ServedEnvelope) -> Result<EnvelopeSsz, Failed> {
    let ServedEnvelope { slot, root, ssz } = envelope;
    let envelope = EnvelopeSsz::new::<E>(ssz)
        .map_err(|e| Failed::server_error("decode", format!("slot {slot}: {e:?}")))?;
    let key = envelope.key();
    if key.slot != slot || key.beacon_block_root.0 != root {
        let why = "an envelope of another block";
        return Err(Failed::server_error("decode", why));
    }
    Ok(envelope)
}

/// `envelope` as the next chunk, if it is: its slot in `slots`, its SSZ that of the block it was
/// handed over for, and its payload on the one of `head`, the `block_hash` before it. `head`
/// moves to it.
fn check<E: EthSpec>(
    envelope: ServedEnvelope,
    slots: std::ops::Range<u64>,
    head: &mut Option<[u8; 32]>,
) -> Result<EnvelopeSsz, Failed> {
    let slot = envelope.slot;
    if !slots.contains(&slot) {
        let why = format!("slot {slot} out of order or outside {slots:?}");
        return Err(Failed::server_error("order", why));
    }
    let envelope = of_its_block::<E>(envelope)?;
    let key = envelope.key();
    if head.is_some_and(|head| head != key.parent_hash.0) {
        let why = format!("slot {slot}: parent_hash is not the payload before");
        return Err(Failed::server_error("link", why));
    }
    *head = Some(key.block_hash.0);
    Ok(envelope)
}

impl<E: EthSpec> Responder<E> for EnvelopeRangeResponder {
    /// The answer to a peer whose IP is not known: not counted per IP.
    fn serve(&self, peer: PeerId, request: Request, sink: ChunkSink<E>) -> Serving {
        self.serve_from(peer, None, request, sink)
    }

    fn serve_from(
        &self,
        _: PeerId,
        ip: Option<IpAddr>,
        request: Request,
        sink: ChunkSink<E>,
    ) -> Serving {
        let this = self.clone();
        Box::pin(async move {
            let Request::EnvelopesByRange(range) = request else {
                return;
            };
            let mut out = Out::new(sink);
            if let Err(failed) = this.answer(range, ip, &mut out).await {
                out.end(failed).await;
            }
        })
    }
}

#[cfg(test)]
#[path = "envelopes_range_tests.rs"]
pub(super) mod tests;

//! `ExecutionPayloadEnvelopesByRoot` v1 answers (`gloas/p2p-interface.md` L1446):
//! [`EnvelopeRootResponder`], built from the by-range responder
//! ([`EnvelopeRangeResponder::root_responder`]). The two share the source, the places, the calls,
//! the pace of a peer and the metrics.
//!
//! # What a peer may conclude
//!
//! A root with no chunk is one whose envelope we do not serve: an unknown block, one whose payload
//! did not come, a finalized one from before the window, or one whose source failed. Such a root does
//! not end the answer, and an answer with no envelope is an empty success. It is `2: ServerError` if a
//! source failed, because then we do not know. It is never `3: ResourceUnavailable`: a peer can ban a node for that code.
//!
//! # An answer
//!
//! 1. **The roots**: each once, in the order of the request.
//! 2. **A place**, as for a range ([`super::envelopes_range`]).
//! 3. **cl-chain first**: the envelopes above finality, on any branch and of any age. The window
//!    does not apply to them.
//! 4. **cl-store for the roots that cl-chain did not have**: the finalized envelopes, from the start
//!    of the window on. cl-chain is asked first, so a block that becomes final between the two calls
//!    is in the second.
//! 5. **The order of the request**: an envelope goes out when each root before it is decided. A part
//!    that ends early is followed by the next one.
//!
//! A source that fails adds nothing, and the answer has what the other one found in time. The waits
//! come one after the other: for the place, for a call to cl-chain and for its part, and then the same
//! for cl-store. The stream's writer waits only to the first-byte deadline, less its slack. So a
//! cl-chain that stalls while we are busy can use that time, and the answer is then `2` without the
//! envelopes of cl-store. A failure counts in `rpc_block_lookup_failures_total{half, kind}`.
//!
//! An answer holds one part of each source, and one more chunk can wait in its queue: 30 MiB. The 8
//! places are for both protocols, so all envelope answers hold at most 240 MiB, and the copy that is
//! encoded.

use super::blocks::{Failed, Half, Out, BLOCK_LOOKUP_TIMEOUT};
use super::envelopes_range::{
    of_its_block, EnvelopeRangeResponder, ServedEnvelope, PLACE_WAIT, SEND_WAIT,
};
use super::responder::{ChunkSink, Responder, Serving};
use consensus_types::EthSpec;
use libp2p::PeerId;
use p2p_wire::rpc::messages::EnvelopeSsz;
use p2p_wire::rpc::protocols::{Request, ResultCode};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// One answer of cl-store or cl-chain for a list of roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvelopeRootPart {
    /// The envelopes, in the order of the roots.
    pub envelopes: Vec<ServedEnvelope>,
    /// The index of the first root that the part does not decide.
    pub next_index: usize,
}

/// The envelopes found, with their source, by the place of their root.
type Found = BTreeMap<usize, (Half, EnvelopeSsz)>;

/// Serves ExecutionPayloadEnvelopesByRoot v1 (see the module docs).
#[derive(Clone)]
pub struct EnvelopeRootResponder(EnvelopeRangeResponder);

impl EnvelopeRootResponder {
    /// Answers with the source and under the limits of `range`.
    pub(super) fn new(range: EnvelopeRangeResponder) -> Self {
        Self(range)
    }

    /// The envelopes that one call of `half` finds of `roots`, and how many of the roots it decides.
    async fn part<E: EthSpec>(
        &self,
        half: Half,
        roots: &[[u8; 32]],
        ip: Option<IpAddr>,
    ) -> Result<(Found, usize), Failed> {
        let _call = self.0.calls.take_within(ip, BLOCK_LOOKUP_TIMEOUT).await?;
        let part = self.0.source.envelopes_by_root(half, roots.to_vec());
        let EnvelopeRootPart {
            envelopes,
            next_index,
        } = part.await?;
        let early = next_index < roots.len();
        if next_index > roots.len() || (early && envelopes.is_empty()) {
            let why = format!("next_index {next_index} of {} roots", roots.len());
            return Err(Failed::server_error("contract", why));
        }
        let window = match half {
            Half::Store => (self.0.window)().unwrap_or(0),
            Half::Chain => 0,
        };
        let (mut found, mut from) = (Found::new(), 0);
        for envelope in envelopes {
            let place = roots.iter().position(|root| *root == envelope.root);
            let Some(at) = place.filter(|at| (from..next_index).contains(at)) else {
                let why = "a root that was not asked for, or out of order";
                return Err(Failed::server_error("order", why));
            };
            from = at + 1;
            let envelope = of_its_block::<E>(envelope)?;
            if envelope.key().slot >= window {
                found.insert(at, (half, envelope));
            }
        }
        Ok((found, next_index))
    }

    /// [`Self::part`]. A part that fails has none of the roots, and `failure` keeps the first one.
    async fn part_or_none<E: EthSpec>(
        &self,
        half: Half,
        roots: &[[u8; 32]],
        ip: Option<IpAddr>,
        failure: &mut Option<Failed>,
    ) -> (Found, usize) {
        match self.part::<E>(half, roots, ip).await {
            Ok(part) => part,
            Err(failed) => {
                let code = ResultCode::ServerError;
                let failed = self.0.failed(half, Failed { code, ..failed });
                if failure.is_none() {
                    *failure = Some(failed);
                }
                (Found::new(), roots.len())
            }
        }
    }

    /// The answer to `roots` for a peer at `ip` into `out` (see the module docs).
    async fn answer<E: EthSpec>(
        &self,
        roots: Vec<[u8; 32]>,
        ip: Option<IpAddr>,
        out: &mut Out<E>,
    ) -> Result<(), Failed> {
        let mut wanted: Vec<[u8; 32]> = Vec::with_capacity(roots.len());
        for root in roots {
            if !wanted.contains(&root) {
                wanted.push(root);
            }
        }
        let place = self.0.places.take_within(ip, PLACE_WAIT).await;
        let _place = place.map_err(|f| self.0.failed(Half::Chain, f))?;
        let (mut failure, mut patience) = (None, SEND_WAIT);
        let mut rest = &wanted[..];
        while !rest.is_empty() {
            let chain = self.part_or_none::<E>(Half::Chain, rest, ip, &mut failure);
            let (mut held, decided) = chain.await;
            let mut misses: Vec<usize> = (0..decided).filter(|at| !held.contains_key(at)).collect();
            loop {
                let mut later = Vec::new();
                if !misses.is_empty() {
                    let asked: Vec<[u8; 32]> = misses.iter().map(|at| rest[*at]).collect();
                    let store = self.part_or_none::<E>(Half::Store, &asked, ip, &mut failure);
                    let (found, next) = store.await;
                    later = misses.split_off(next);
                    held.extend(found.into_iter().map(|(i, envelope)| (misses[i], envelope)));
                }
                // Each root before this one is decided.
                let until = later.first().copied().unwrap_or(decided);
                while held.first_key_value().is_some_and(|(at, _)| *at < until) {
                    let Some((_, (half, envelope))) = held.pop_first() else {
                        break;
                    };
                    self.0.send(half, envelope, &mut patience, out).await?;
                }
                if later.is_empty() {
                    break;
                }
                misses = later;
            }
            rest = &rest[decided..];
        }
        failure.map_or(Ok(()), Err)
    }
}

impl<E: EthSpec> Responder<E> for EnvelopeRootResponder {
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
            let Request::EnvelopesByRoot(roots) = request else {
                return;
            };
            let roots = roots.0.iter().map(|root| root.0).collect();
            let mut out = Out::new(sink);
            if let Err(failed) = this.answer(roots, ip, &mut out).await {
                out.end(failed).await;
            }
        })
    }
}

#[cfg(test)]
#[path = "envelopes_root_tests.rs"]
mod tests;

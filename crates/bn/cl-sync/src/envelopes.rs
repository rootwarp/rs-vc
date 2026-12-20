//! Envelope range requests of one block batch (`gloas/p2p-interface.md` L1396).
//! A missing envelope is legal. FULL versus EMPTY is left to fork choice.

use crate::range::p2p::P2p;
use crate::range::peers::{PeerId, PeerStatus, PeerView};
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use p2p_wire::rpc::protocols::MAX_REQUEST_PAYLOADS;
use ssz::Decode;
use std::collections::{HashMap, HashSet};
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// The most missing envelopes kept for one batch. A longer list asks again with a smaller range.
const MISSING_BOUND: usize = MAX_REQUEST_PAYLOADS as usize;

/// One block of the batch that the envelopes must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchBlock {
    /// The slot of the block.
    pub slot: u64,
    /// `hash_tree_root` of the block.
    pub root: Root,
}

/// Why a range of envelopes was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeFault {
    /// `count` is 0 or above [`MAX_REQUEST_PAYLOADS`].
    #[error("an envelope range names 1 to 128 slots")]
    OverCount,
    /// No peer that can serve the range gave a valid answer.
    #[error("no peer gave the envelopes of this range")]
    NoAnswer,
}

/// The envelopes of `[start_slot, start_slot + count)` for the blocks of one batch.
///
/// # Errors
///
/// [`EnvelopeFault::OverCount`] before a peer is asked. [`EnvelopeFault::NoAnswer`] when every
/// peer that can serve the range failed or gave an answer that broke a rule.
pub async fn request_range<E, T>(
    p2p: &P2p<T>,
    peers: &PeerView,
    start_slot: u64,
    count: u64,
    blocks: &[BatchBlock],
    target_epoch: u64,
    digest_at: impl Fn(u64) -> Option<[u8; 4]> + Copy,
) -> Result<Vec<SignedExecutionPayloadEnvelope<E>>, EnvelopeFault>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    if count == 0 || count > MAX_REQUEST_PAYLOADS {
        return Err(EnvelopeFault::OverCount);
    }
    fetch(
        p2p,
        peers,
        start_slot,
        count,
        blocks,
        target_epoch,
        digest_at,
    )
    .await
}

async fn fetch<E, T>(
    p2p: &P2p<T>,
    peers: &PeerView,
    start_slot: u64,
    count: u64,
    blocks: &[BatchBlock],
    target_epoch: u64,
    digest_at: impl Fn(u64) -> Option<[u8; 4]> + Copy,
) -> Result<Vec<SignedExecutionPayloadEnvelope<E>>, EnvelopeFault>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let last = start_slot.saturating_add(count.saturating_sub(1));
    let asked: Vec<PeerId> = peers
        .clone()
        .into_peers()
        .into_iter()
        .filter(|(_, status)| serves(status, start_slot, last, target_epoch))
        .map(|(peer, _)| peer)
        .collect();
    if asked.is_empty() {
        return Err(EnvelopeFault::NoAnswer);
    }
    for peer in asked {
        let Ok(raw) = p2p.envelopes_by_range(&peer, start_slot, count).await else {
            continue;
        };
        let Ok(got) = accept::<E>(&raw, start_slot, count, blocks, digest_at) else {
            continue;
        };
        let missing = missing_slots(blocks, start_slot, count, &got);
        if missing.len() > MISSING_BOUND {
            return split(
                p2p,
                peers,
                start_slot,
                count,
                blocks,
                target_epoch,
                digest_at,
            )
            .await;
        }
        return Ok(got);
    }
    Err(EnvelopeFault::NoAnswer)
}

async fn split<E, T>(
    p2p: &P2p<T>,
    peers: &PeerView,
    start_slot: u64,
    count: u64,
    blocks: &[BatchBlock],
    target_epoch: u64,
    digest_at: impl Fn(u64) -> Option<[u8; 4]> + Copy,
) -> Result<Vec<SignedExecutionPayloadEnvelope<E>>, EnvelopeFault>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    if count <= 1 {
        return Err(EnvelopeFault::NoAnswer);
    }
    let left = count / 2;
    let right = count - left;
    let mut got = Box::pin(fetch(
        p2p,
        peers,
        start_slot,
        left,
        blocks,
        target_epoch,
        digest_at,
    ))
    .await?;
    got.extend(
        Box::pin(fetch(
            p2p,
            peers,
            start_slot + left,
            right,
            blocks,
            target_epoch,
            digest_at,
        ))
        .await?,
    );
    Ok(got)
}

fn serves(status: &PeerStatus, start: u64, last: u64, target_epoch: u64) -> bool {
    status.earliest_available_slot <= start
        && status.finalized_epoch >= target_epoch
        && status.head_slot >= last
}

fn accept<E: EthSpec>(
    raw: &[ethswarm_proto::common::Envelope],
    start: u64,
    count: u64,
    blocks: &[BatchBlock],
    digest_at: impl Fn(u64) -> Option<[u8; 4]>,
) -> Result<Vec<SignedExecutionPayloadEnvelope<E>>, EnvelopeFault> {
    if raw.len() as u64 > count || raw.len() as u64 > MAX_REQUEST_PAYLOADS {
        return Err(EnvelopeFault::NoAnswer);
    }
    let by_root: HashMap<Root, u64> = blocks
        .iter()
        .map(|block| (block.root, block.slot))
        .collect();
    let end = start.saturating_add(count);
    let mut previous = None;
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for envelope in raw {
        let signed = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&envelope.ssz)
            .map_err(|_| EnvelopeFault::NoAnswer)?;
        let slot = signed.message.payload.slot_number;
        let root = signed.message.beacon_block_root;
        if !(start..end).contains(&slot) {
            return Err(EnvelopeFault::NoAnswer);
        }
        if previous.is_some_and(|previous| slot <= previous) {
            return Err(EnvelopeFault::NoAnswer);
        }
        if by_root.get(&root) != Some(&slot) {
            return Err(EnvelopeFault::NoAnswer);
        }
        if !seen.insert(root) {
            return Err(EnvelopeFault::NoAnswer);
        }
        let want = digest_at(slot).ok_or(EnvelopeFault::NoAnswer)?;
        if envelope.fork_digest.as_slice() != want {
            return Err(EnvelopeFault::NoAnswer);
        }
        previous = Some(slot);
        out.push(signed);
    }
    Ok(out)
}

fn missing_slots<E: EthSpec>(
    blocks: &[BatchBlock],
    start: u64,
    count: u64,
    got: &[SignedExecutionPayloadEnvelope<E>],
) -> Vec<u64> {
    let have: HashSet<Root> = got
        .iter()
        .map(|envelope| envelope.message.beacon_block_root)
        .collect();
    let end = start.saturating_add(count);
    blocks
        .iter()
        .filter(|block| (start..end).contains(&block.slot) && !have.contains(&block.root))
        .map(|block| block.slot)
        .collect()
}

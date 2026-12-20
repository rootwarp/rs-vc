//! Req/resp over libp2p `request_response`.
//!
//! One [`request_response::Behaviour`] per protocol (and, on the probe, per direction:
//! [`inbound::Duplex`]): `request_response` offers every protocol of a behaviour on each
//! outbound stream and multistream-select picks the first the peer supports, so a behaviour
//! holding all of them would send a `Status` on whatever protocol came first. One protocol per
//! behaviour also makes `with_max_concurrent_streams(2)` the per-protocol limit
//! `MAX_CONCURRENT_REQUESTS` (`phase0/p2p-interface.md` L309) on each connection.
//!
//! - [`answer_bucket`]: the address block (IPv4 /24, IPv6 /48) a peer's column answer places
//!   are counted against.
//! - [`blocks`]: BeaconBlocksByRange v2 answers ([`blocks::ByRangeResponder`]) over a
//!   [`blocks::BlockSource`]: cl-store's finalized blocks, then cl-chain's.
//! - [`blocks_head`]: BeaconBlocksByHead v1 answers ([`blocks_head::ByHeadResponder`]) over the
//!   same source: cl-store's parent walk.
//! - [`blocks_root`]: BeaconBlocksByRoot v2 answers ([`blocks_root::ByRootResponder`]) over the
//!   same source: cl-chain's unfinalized blocks, then cl-store's finalized ones.
//! - [`blocks_ipc`]: that source in the service ([`blocks_ipc::IpcBlocks`]): store.v1 and
//!   chain.v1 clients held to the contract.
//! - [`chain_status`]: our Status from cl-chain's `ReqRespService/GetStatus`
//!   ([`chain_status::ChainStatus`]).
//! - [`codec`]: both halves of the `ssz_snappy` codec, with the deadlines inside it.
//! - [`columns`]: where column answers come from ([`columns::ColumnSource`]): cl-chain's
//!   `ReqRespService` ([`columns::ChainColumns`]).
//! - [`columns_range`]: our own `DataColumnSidecarsByRange` v1 requests.
//! - [`store_columns`]: that source in a service with a cl-store
//!   ([`store_columns::StoreColumns`]): cl-store's finalized columns, then cl-chain's.
//! - [`outbound`]: one exchange on a swarm, for the m2a session.
//! - [`inbound`]: the probe swarm's behaviour, answering and initiating Status, MetaData, Ping
//!   and Goodbye, serving the custody columns, and BlocksByRange, BlocksByHead and BlocksByRoot
//!   through responders ([`inbound::Control`]). [`inbound::Control::ask_blocks`] asks a peer for
//!   blocks by root. [`inbound::Control::ask_envelopes`] asks for execution payload envelopes
//!   by root. [`inbound::Control::ask_envelopes_range`] asks for them by range.
//!   [`inbound::Control::ask_columns_range`] asks for custody columns by range.
//! - [`by_root`]: the pool, the peer and the per-chunk checks of our column and block requests
//!   ([`by_root::BlocksAsk`]).
//! - [`envelopes`]: our own `ExecutionPayloadEnvelopesByRoot` v1 requests.
//! - [`envelopes_range_ask`]: our own `ExecutionPayloadEnvelopesByRange` v1 requests.
//! - [`envelopes_range`]: ExecutionPayloadEnvelopesByRange v1 answers
//!   ([`envelopes_range::EnvelopeRangeResponder`]) over the source of the blocks.
//! - [`envelopes_root`]: ExecutionPayloadEnvelopesByRoot v1 answers
//!   ([`envelopes_root::EnvelopeRootResponder`]) over the same source: cl-chain's unfinalized
//!   envelopes, then cl-store's finalized ones.
//! - [`by_range`]: the two-answer cap and the slot, order and fork-digest checks of our
//!   BeaconBlocksByRange requests ([`by_range::RangeAsk`]).
//! - [`limits`]: the per-peer rate limit, the outbound semaphore, the bounded IGNORE queues and
//!   the streamed answers' global cap and per-peer byte budget.
//! - [`metrics`]: `rpc_timeouts_total`, the Goodbye counters, `p2p_status_valid_peers` and the
//!   limit counters.
//! - [`responder`]: streamed answers: a [`responder::Responder`] produces one request's chunks
//!   on its own task through a [`responder::ChunkSink`], which makes each wire chunk itself
//!   and holds the producer back to the reader's pace.
//!
//! The streamed answers go through one `request_response` `ResponseChannel` per request
//! (architecture OQ 4): [`codec::Answer`] carries the responder's bounded queue, and the codec
//! writes its chunks as they come. Not `libp2p-stream`: an alpha that drops streams when the
//! application falls behind, and would need the per-connection stream cap, the exchange
//! backstop and the reset handling `request_response` already has, plus another crate in the
//! pinned rust-libp2p set.
//! - [`store_status`]: the result code of an answer that a failed cl-store call ends
//!   (`3: ResourceUnavailable` only for a range below what cl-store has).
//! - [`unsupported`]: the payload envelope protocols while a swarm has no responder for them,
//!   and the count of peers' proposals of them.

pub mod answer_bucket;
pub mod blocks;
pub mod blocks_head;
pub mod blocks_ipc;
pub mod blocks_root;
pub mod by_range;
pub mod by_root;
pub mod chain_status;
pub mod codec;
pub mod columns;
pub mod columns_range;
pub mod envelopes;
pub mod envelopes_range;
pub mod envelopes_range_ask;
pub mod envelopes_root;
pub mod inbound;
pub mod limits;
pub mod metrics;
pub mod outbound;
pub mod responder;
pub mod store_columns;
pub mod store_status;
#[cfg(test)]
mod tests;
pub mod unsupported;

use codec::RpcCodec;
use consensus_types::caps::NetworkCaps;
use consensus_types::EthSpec;
use libp2p::request_response::{self, ProtocolSupport};
use network_config::digest::digest_schedule;
use network_config::ChainConfig;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::protocols::Protocol;
use std::time::Duration;

/// `MAX_CONCURRENT_REQUESTS` (`phase0/p2p-interface.md` L309): open requests per protocol.
pub const MAX_CONCURRENT_REQUESTS: usize = 2;

/// `request_response`'s own deadline for one exchange: the same 10 s \[est\] as
/// [`codec::Deadlines::total`], as a backstop. It is the only deadline `request_response` has,
/// so the first-byte and per-chunk deadlines live in the codec.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Time to the first response byte.
///
/// Consensus-specs v1.7.0-beta.4 defines no `TTFB_TIMEOUT` and leaves the timeout to the
/// client. 5 s is this client's own policy, taken from the historical phase0 value.
pub const TTFB_TIMEOUT: Duration = Duration::from_secs(5);

/// Total-response ceiling.
///
/// Consensus-specs v1.7.0-beta.4 defines no `RESP_TIMEOUT` and leaves the timeout to the
/// client. Phase0 (<= v1.4) defined `RESP_TIMEOUT` as the time allowed per subsequent response
/// chunk, not for the whole response. 10 s is this client's own policy for the whole response,
/// the same span as [`REQUEST_TIMEOUT`], taken from that historical phase0 number.
pub const RESP_TIMEOUT: Duration = REQUEST_TIMEOUT;

/// Per-chunk ceiling. The pinned spec names no separate per-chunk timeout. 5 s is this
/// client's own policy, the same span as [`TTFB_TIMEOUT`], taken from the historical phase0
/// first-byte value.
pub const PER_CHUNK_TIMEOUT: Duration = TTFB_TIMEOUT;

/// The context table a swarm of `config`'s network reads and answers with: every fork digest of
/// its schedule from Fulu on (BPO digests included) to its fork, from the epoch it applies at
/// (the context bytes a [`responder::ChunkSink`] gives an object), and the network's caps
/// ([`NetworkCaps::from_config`]), without which every column sidecar chunk is refused and
/// every column answer is `2: ServerError`. Every table built for serving comes from here.
#[must_use]
pub fn network_context_table(
    config: &ChainConfig,
    genesis_validators_root: &[u8; 32],
) -> ContextTable {
    let mut table = ContextTable::new().with_network_caps(NetworkCaps::from_config(config));
    for entry in digest_schedule(config, genesis_validators_root) {
        table.insert_from(entry.epoch, entry.fork_digest, entry.fork);
        let blobs = entry.blob_parameters.max_blobs_per_block;
        table.limit_blobs(entry.fork_digest, blobs);
    }
    table
}

/// An outbound-only behaviour for `protocol`.
pub fn outbound_behaviour<E: EthSpec>(
    protocol: Protocol,
    codec: RpcCodec<E>,
) -> request_response::Behaviour<RpcCodec<E>> {
    request_response::Behaviour::with_codec(
        codec,
        [(protocol, ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(REQUEST_TIMEOUT)
            .with_max_concurrent_streams(MAX_CONCURRENT_REQUESTS),
    )
}

#[cfg(test)]
mod context_table_tests {
    use super::*;
    use network_config::Network;

    #[test]
    fn the_serving_table_has_every_digest_and_the_networks_caps() {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let gvr = Network::Sepolia.genesis().unwrap().genesis_validators_root;
        let table = network_context_table(&config, &gvr);
        assert_eq!(
            table.network_caps(),
            Some(&NetworkCaps::from_config(&config)),
            "a serving table without the network's caps refuses every column answer"
        );
        let schedule = digest_schedule(&config, &gvr);
        assert!(!schedule.is_empty());
        for entry in schedule {
            assert_eq!(table.fork(&entry.fork_digest), Some(entry.fork));
            // #234: a responder's context bytes are the digest of the object's own epoch.
            assert_eq!(
                table.at_epoch(entry.epoch),
                Some((entry.fork_digest, entry.fork)),
                "epoch {}",
                entry.epoch
            );
        }
    }
}

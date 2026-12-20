//! What a node serves: a peer of our own asks it for its custody columns by
//! `DataColumnSidecarsByRange` v1 and `DataColumnSidecarsByRoot` v1 (`fulu/p2p-interface.md`
//! L605–790) over libp2p ([`ColumnRequester`]), and each answer is compared with the column store that it
//! comes from ([`judge_answers`]). [`crate::answers`] is the check.

use super::devnet::Devnet;
use super::report::Check;
use cl_chain_columns::{ColumnReader, RangeBudget};
use cl_p2p::rpc::codec::{Deadlines, ReceivedChunk, RpcCodec, RpcRequest};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::EthSpec;
use futures::StreamExt;
use libp2p::request_response::{self, OutboundRequestId};
use libp2p::swarm::{dial_opts::DialOpts, NetworkBehaviour, SwarmEvent};
use libp2p::{noise, tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder};
use p2p_wire::rpc::messages::{
    DataColumnsByRangeV1Request, DataColumnsByRootIdentifier, DataColumnsByRootV1Request,
    ForkDigest, StatusV2,
};
use p2p_wire::rpc::protocols::{Protocol, Request, Response, ResponseChunk, ResultCode};
use ssz::Encode;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// How long one of our requests may take.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

/// The roots a by-root check names at most.
const BY_ROOT_BLOCKS: usize = 4;

/// The two column protocols and Status, ours to request on.
#[derive(NetworkBehaviour)]
pub struct Requests<E: EthSpec> {
    range: request_response::Behaviour<RpcCodec<E>>,
    root: request_response::Behaviour<RpcCodec<E>>,
    status: request_response::Behaviour<RpcCodec<E>>,
}

/// What one column request got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnAnswer {
    /// A success: each sidecar's context bytes and SSZ, in order.
    Sidecars(Vec<(ForkDigest, Vec<u8>)>),
    /// One error chunk with this code.
    Refused(ResultCode),
}

/// A peer of our own that asks a node for columns, as any peer would.
pub struct ColumnRequester<E: EthSpec> {
    swarm: Swarm<Requests<E>>,
}

impl<E: EthSpec> ColumnRequester<E> {
    /// A requester reading answers under `devnet`'s context table and caps.
    ///
    /// # Errors
    ///
    /// The swarm cannot be built.
    pub fn new(devnet: &Devnet) -> Result<Self, String> {
        let codec = RpcCodec::<E>::new(Arc::new(devnet.context_table()), Deadlines::default());
        let behaviour = Requests {
            range: cl_p2p::rpc::outbound_behaviour(Protocol::DataColumnsByRangeV1, codec.clone()),
            root: cl_p2p::rpc::outbound_behaviour(Protocol::DataColumnsByRootV1, codec.clone()),
            status: cl_p2p::rpc::outbound_behaviour(Protocol::StatusV2, codec),
        };
        let swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| format!("requester transport: {e}"))?
            .with_behaviour(|_| behaviour)
            .map_err(|e| format!("requester: {e}"))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(REQUEST_DEADLINE))
            .build();
        Ok(Self { swarm })
    }

    /// Connects to whichever peer listens at `addr` (its peer ID proved by Noise); returns it.
    ///
    /// # Errors
    ///
    /// The dial failed or took longer than the request deadline.
    pub async fn connect_any(&mut self, addr: Multiaddr) -> Result<PeerId, String> {
        let opts = DialOpts::unknown_peer_id().address(addr).build();
        self.swarm.dial(opts).map_err(|e| format!("dial: {e}"))?;
        let connected = async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => return Ok(peer_id),
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        return Err(format!("dial: {error}"));
                    }
                    _ => {}
                }
            }
        };
        tokio::time::timeout(REQUEST_DEADLINE, connected)
            .await
            .map_err(|_| "dial: no connection in time".to_owned())?
    }

    /// `DataColumnSidecarsByRange` v1 of `count` slots from `start_slot` for `columns`.
    ///
    /// # Errors
    ///
    /// The request is out of bounds, or the exchange failed.
    pub async fn by_range(
        &mut self,
        peer: PeerId,
        start_slot: u64,
        count: u64,
        columns: &[u64],
    ) -> Result<ColumnAnswer, String> {
        let columns = columns
            .to_vec()
            .try_into()
            .map_err(|_| "too many columns".to_owned())?;
        let request = Request::DataColumnsByRange(DataColumnsByRangeV1Request {
            start_slot,
            count,
            columns,
        });
        let id = self
            .swarm
            .behaviour_mut()
            .range
            .send_request(&peer, RpcRequest::from(request));
        self.answer(id).await
    }

    /// `DataColumnSidecarsByRoot` v1 of `ids`.
    ///
    /// # Errors
    ///
    /// The request is out of bounds, or the exchange failed.
    pub async fn by_root(
        &mut self,
        peer: PeerId,
        ids: &[([u8; 32], Vec<u64>)],
    ) -> Result<ColumnAnswer, String> {
        let ids = ids
            .iter()
            .map(|(root, columns)| {
                Ok(DataColumnsByRootIdentifier {
                    block_root: (*root).into(),
                    columns: columns
                        .clone()
                        .try_into()
                        .map_err(|_| "too many columns".to_owned())?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let request = Request::DataColumnsByRoot(DataColumnsByRootV1Request(
            ids.try_into()
                .map_err(|_| "too many identifiers".to_owned())?,
        ));
        let id = self
            .swarm
            .behaviour_mut()
            .root
            .send_request(&peer, RpcRequest::from(request));
        self.answer(id).await
    }

    /// The Status of `peer`, asked with a Status of our own on `fork_digest` that claims nothing
    /// (finalized epoch 0), so it is judged relevant.
    ///
    /// # Errors
    ///
    /// The exchange failed, or the answer is not one Status.
    pub async fn status(
        &mut self,
        peer: PeerId,
        fork_digest: ForkDigest,
    ) -> Result<StatusV2, String> {
        let ours = StatusV2 {
            fork_digest,
            finalized_root: [0; 32].into(),
            finalized_epoch: 0,
            head_root: [0; 32].into(),
            head_slot: 0,
            earliest_available_slot: 0,
        };
        let id = self
            .swarm
            .behaviour_mut()
            .status
            .send_request(&peer, RpcRequest::from(Request::Status(ours)));
        let chunks = self.response(id).await?;
        match chunks.as_slice() {
            [ReceivedChunk {
                chunk: ResponseChunk::Success(Response::Status(theirs)),
                ..
            }] => Ok(theirs.clone()),
            other => Err(format!("not one Status: {other:?}")),
        }
    }

    async fn answer(&mut self, id: OutboundRequestId) -> Result<ColumnAnswer, String> {
        answer_of(self.response(id).await?)
    }

    /// The chunks of our request `id`'s response.
    async fn response(&mut self, id: OutboundRequestId) -> Result<Vec<ReceivedChunk<E>>, String> {
        let wait = async {
            loop {
                let event = match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(
                        RequestsEvent::Range(e) | RequestsEvent::Root(e) | RequestsEvent::Status(e),
                    ) => e,
                    _ => continue,
                };
                match event {
                    request_response::Event::Message {
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    } if request_id == id => return Ok(response),
                    request_response::Event::OutboundFailure {
                        request_id, error, ..
                    } if request_id == id => return Err(format!("request failed: {error}")),
                    _ => {}
                }
            }
        };
        tokio::time::timeout(REQUEST_DEADLINE, wait)
            .await
            .map_err(|_| "no answer in time".to_owned())?
    }
}

/// The answer the chunks of one response make.
fn answer_of<E: EthSpec>(chunks: Vec<ReceivedChunk<E>>) -> Result<ColumnAnswer, String> {
    let mut sidecars = Vec::new();
    for (n, chunk) in chunks.into_iter().enumerate() {
        match chunk {
            ReceivedChunk {
                context: Some(context),
                chunk: ResponseChunk::Success(Response::DataColumn(sidecar)),
            } => sidecars.push((context, sidecar.as_ssz_bytes())),
            ReceivedChunk {
                chunk: ResponseChunk::Error { code, .. },
                ..
            } if sidecars.is_empty() => return Ok(ColumnAnswer::Refused(code)),
            other => return Err(format!("chunk {n} is not a column sidecar: {other:?}")),
        }
    }
    Ok(ColumnAnswer::Sidecars(sidecars))
}

/// One stored block of a range: its slot, its root and its `(column, SSZ)` in index order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlock {
    /// Its slot.
    pub slot: u64,
    /// Its root.
    pub root: [u8; 32],
    /// Its stored columns, in index order.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// The stored sidecars of `slots` (inclusive) for `columns`, block by block in slot order.
///
/// # Errors
///
/// The store failed.
pub fn stored_blocks(
    store: &ColumnReader,
    slots: (u64, u64),
    columns: &[u64],
) -> Result<Vec<StoredBlock>, String> {
    let read = store
        .columns_in_range(
            slots.0,
            slots.1.saturating_add(1),
            |i| columns.contains(&i),
            RangeBudget::unbounded(),
        )
        .map_err(|e| format!("the store: {e}"))?;
    let mut blocks: Vec<StoredBlock> = Vec::new();
    // The columns come in key order: slot, then root, then index.
    for column in read.columns {
        match blocks.last_mut() {
            Some(b) if (b.slot, b.root) == (column.slot, column.block_root) => {
                b.columns.push((column.index, column.ssz));
            }
            _ => blocks.push(StoredBlock {
                slot: column.slot,
                root: column.block_root,
                columns: vec![(column.index, column.ssz)],
            }),
        }
    }
    Ok(blocks)
}

/// What [`judge_answers`] asks for and judges against: the store, the custody columns, and the
/// slots of the range, inclusive.
pub struct Answers<'a> {
    /// The store the answers must come from.
    pub store: &'a ColumnReader,
    /// The custody columns of the node, sorted.
    pub custody: &'a [u64],
    /// The first slot of the range: the slot the columns are served from.
    pub earliest: u64,
    /// The last slot of the range.
    pub last_slot: u64,
}

/// Asks `peer` for `answers.custody` and judges each answer against `answers.store`, into
/// `check`:
///
/// - **by range**, from `earliest` to `last_slot`, every custody column: a non-empty answer of
///   stored sidecars only, each the stored bytes of its block and column, in `(slot,
///   column_index)` order, with the context bytes of its slot's epoch;
/// - **by root**, up to `BY_ROOT_BLOCKS` stored blocks' custody columns and a root nobody
///   stored: exactly the stored sidecars of the stored blocks, in request order, the unknown
///   root left out;
/// - **a column that the node does not custody**, by range: `3: ResourceUnavailable`, never an empty answer.
pub async fn judge_answers<E: EthSpec>(
    check: &mut Check,
    requester: &mut ColumnRequester<E>,
    devnet: &Devnet,
    peer: PeerId,
    answers: &Answers<'_>,
) {
    let (custody, earliest, last_slot) = (answers.custody, answers.earliest, answers.last_slot);
    let blocks = match stored_blocks(answers.store, (earliest, last_slot), custody) {
        Ok(blocks) => blocks,
        Err(e) => return check.fail(e),
    };
    // Every stored sidecar of the range in `(slot, column_index)` order: its place, slot and
    // root, by its bytes (each `(root, index)` has bytes of its own).
    let order: std::collections::HashMap<&[u8], (usize, u64, [u8; 32])> = blocks
        .iter()
        .flat_map(|b| b.columns.iter().map(move |(_, ssz)| (b.slot, b.root, ssz)))
        .enumerate()
        .map(|(n, (slot, root, ssz))| (ssz.as_slice(), (n, slot, root)))
        .collect();
    let epoch_digest = |slot: u64| devnet.digest_at(slot / devnet.slots_per_epoch().max(1));

    // By range: stored sidecars only, as stored, in order, whole blocks.
    let count = last_slot
        .saturating_sub(earliest)
        .saturating_add(1)
        .min(cl_chain::reqresp::MAX_REQUEST_DATA_COLUMN_SIDECARS / custody.len().max(1) as u64);
    match requester.by_range(peer, earliest, count, custody).await {
        Ok(ColumnAnswer::Sidecars(got)) => {
            let judged = judge_range(&got, &order, custody.len(), epoch_digest);
            check.record(
                !got.is_empty() && judged.is_ok(),
                format!(
                    "by range [{earliest}, {}] x {custody:?}: {} sidecars of {} stored blocks: {}",
                    earliest + count - 1,
                    got.len(),
                    blocks.len(),
                    judged
                        .err()
                        .unwrap_or_else(|| "each as stored, in order, whole blocks".into())
                ),
            );
        }
        Ok(ColumnAnswer::Refused(code)) => check.fail(format!(
            "by range [{earliest}, {last_slot}] x {custody:?}: refused {code:?} with {} blocks \
             stored",
            blocks.len()
        )),
        Err(e) => check.fail(format!("by range: {e}")),
    }

    // By root: exactly the stored sidecars, the unknown root left out.
    let named: Vec<_> = blocks.iter().rev().take(BY_ROOT_BLOCKS).rev().collect();
    let mut ids: Vec<([u8; 32], Vec<u64>)> =
        named.iter().map(|b| (b.root, custody.to_vec())).collect();
    let unknown = [0x5a; 32];
    ids.push((unknown, custody.to_vec()));
    let want: Vec<(Option<ForkDigest>, Vec<u8>)> = named
        .iter()
        .flat_map(|b| {
            b.columns
                .iter()
                .map(move |(_, ssz)| (epoch_digest(b.slot), ssz.clone()))
        })
        .collect();
    match requester.by_root(peer, &ids).await {
        Ok(ColumnAnswer::Sidecars(got)) => {
            let got: Vec<_> = got.into_iter().map(|(c, s)| (Some(c), s)).collect();
            check.record(
                got == want,
                format!(
                    "by root, {} stored blocks and an unknown root: {} sidecars, {} stored \
                     (equal: {})",
                    named.len(),
                    got.len(),
                    want.len(),
                    got == want
                ),
            );
        }
        Ok(ColumnAnswer::Refused(code)) => check.fail(format!("by root: refused {code:?}")),
        Err(e) => check.fail(format!("by root: {e}")),
    }

    // A column that it does not custody: unavailable, never an empty answer.
    let other = (0..NUMBER_OF_COLUMNS).find(|c| !custody.contains(c));
    if let Some(other) = other {
        let answer = requester.by_range(peer, earliest, 1, &[other]).await;
        check.record(
            answer == Ok(ColumnAnswer::Refused(ResultCode::ResourceUnavailable)),
            format!("by range of column {other}, not of the custody: {answer:?}"),
        );
    }
}

/// Whether a range answer `got` holds stored sidecars only (`order`: each stored sidecar's
/// place in `(slot, column_index)` order, slot and root), each with the context of its slot's
/// epoch, in that order, and only whole blocks of `per_block` sidecars.
fn judge_range(
    got: &[(ForkDigest, Vec<u8>)],
    order: &std::collections::HashMap<&[u8], (usize, u64, [u8; 32])>,
    per_block: usize,
    digest_of: impl Fn(u64) -> Option<ForkDigest>,
) -> Result<(), String> {
    let mut last = None;
    let mut per_root: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for (n, (context, ssz)) in got.iter().enumerate() {
        let Some(&(place, slot, root)) = order.get(ssz.as_slice()) else {
            return Err(format!("sidecar {n} is not one the store holds"));
        };
        if digest_of(slot) != Some(*context) {
            return Err(format!(
                "sidecar {n} (slot {slot}) has context {context:02x?}"
            ));
        }
        if last.is_some_and(|l| place <= l) {
            return Err(format!("sidecar {n} is out of order"));
        }
        last = Some(place);
        *per_root.entry(root).or_default() += 1;
    }
    match per_root.values().find(|&&n| n != per_block) {
        Some(n) => Err(format!("a block with {n} of its {per_block} sidecars")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::devnet;
    use consensus_types::{forked, Minimal};

    #[test]
    fn a_range_answer_is_judged_against_the_store() {
        let (a, b, c, d) = (vec![1u8], vec![2u8], vec![3u8], vec![4u8]);
        let order: std::collections::HashMap<&[u8], (usize, u64, [u8; 32])> = [
            (a.as_slice(), (0, 10, [1; 32])),
            (b.as_slice(), (1, 10, [1; 32])),
            (c.as_slice(), (2, 11, [2; 32])),
            (d.as_slice(), (3, 11, [2; 32])),
        ]
        .into();
        let digest = |slot: u64| Some([slot as u8; 4]);
        let ok = [([10; 4], a.clone()), ([10; 4], b.clone())];
        assert_eq!(judge_range(&ok, &order, 2, digest), Ok(()));
        let unknown = [([10; 4], vec![9u8])];
        assert!(judge_range(&unknown, &order, 2, digest)
            .unwrap_err()
            .contains("not one"));
        let context = [([0; 4], a.clone())];
        assert!(judge_range(&context, &order, 1, digest)
            .unwrap_err()
            .contains("context"));
        let backwards = [([10; 4], b.clone()), ([10; 4], a.clone())];
        assert!(judge_range(&backwards, &order, 2, digest)
            .unwrap_err()
            .contains("order"));
        let partial = [
            ([10; 4], a.clone()),
            ([10; 4], b.clone()),
            ([11; 4], c.clone()),
        ];
        assert!(judge_range(&partial, &order, 2, digest)
            .unwrap_err()
            .contains("1 of its 2"));
    }

    #[test]
    fn the_chunks_of_an_answer() {
        let error = ReceivedChunk::<Minimal> {
            context: None,
            chunk: ResponseChunk::Error {
                code: ResultCode::ResourceUnavailable,
                message: b"resource unavailable".to_vec().try_into().unwrap(),
            },
        };
        assert_eq!(
            answer_of(vec![error.clone()]),
            Ok(ColumnAnswer::Refused(ResultCode::ResourceUnavailable))
        );
        assert_eq!(
            answer_of::<Minimal>(Vec::new()),
            Ok(ColumnAnswer::Sidecars(Vec::new()))
        );
        let sidecar = p2p_wire::testkit::gloas_sidecar::<Minimal>(9, 1);
        let chunk = ReceivedChunk::<Minimal> {
            context: Some([1; 4]),
            chunk: ResponseChunk::Success(Response::DataColumn(Box::new(
                forked::DataColumnSidecar::Gloas(sidecar.clone()),
            ))),
        };
        assert_eq!(
            answer_of(vec![chunk.clone()]),
            Ok(ColumnAnswer::Sidecars(vec![(
                [1; 4],
                sidecar.as_ssz_bytes()
            )]))
        );
        assert!(answer_of(vec![chunk, error])
            .unwrap_err()
            .contains("chunk 1"));
    }

    #[tokio::test]
    async fn the_requester_reports_a_failed_dial() {
        let mut requester = ColumnRequester::<Minimal>::new(&devnet()).unwrap();
        let closed = cl_p2p::testkit::refused_tcp_addr(std::net::Ipv4Addr::LOCALHOST.into());
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", closed.port())
            .parse()
            .unwrap();
        let err = requester.connect_any(addr).await.unwrap_err();
        assert!(err.starts_with("dial"), "{err}");
    }
}

//! The column source of a service with a cl-store: [`StoreColumns`]. The finalized columns of a
//! `DataColumnSidecarsByRange` request come from cl-store (`GetDataColumnsByRange`) and the rest
//! from cl-chain, as the halves of a BeaconBlocksByRange answer do ([`super::blocks`]). By-root
//! requests go to cl-chain ([`ChainColumns`]).
//!
//! # No gap
//!
//! The two parts do not meet at the finalized slot. cl-store may end its part early (its answer
//! budget, a block that lacks a requested column, a column env behind its stamp) and does not
//! say so. Thus cl-chain is asked from the slot after the last block that cl-store served.
//! cl-chain reads the same column env, finalized blocks too, and refuses a range whose first
//! block it cannot serve whole. The answer then ends at cl-store's last block.
//!
//! - cl-store serves nothing (nothing finalized in the range, the call failed or ran past its
//!   time, no `columns_dir`, an answer that breaks the contract): cl-chain answers the whole range. An empty answer thus
//!   always comes from cl-chain, the one that knows that the range holds no blobs.
//! - cl-chain refuses, fails or runs past its time after cl-store served a block: the answer is cl-store's part, a
//!   shorter answer of whole blocks (`fulu/p2p-interface.md` L682).
//! - cl-store's part leaves no room for one more block in the answer: cl-chain is not asked. The
//!   room is judged by cl-store's last block. cl-chain sends its first block whole, so a larger
//!   one can pass the byte budget: its part is then dropped.
//!
//! # Time
//!
//! The lookup has one deadline, [`COLUMN_LOOKUP_TIMEOUT`], past which nothing of it goes out.
//! Each call has its own share of that time, so a server that stalls costs the answer only its
//! own part: cl-store has [`STORE_TIMEOUT`], and cl-chain what is left up to [`RANGE_TIMEOUT`].

use super::blocks_ipc::check_read_meta;
use super::columns::{
    read_answer, ChainColumns, ChunkBody, ColumnLookup, ColumnReply, ColumnSource, ServedColumn,
};
use super::inbound::COLUMN_LOOKUP_TIMEOUT;
use super::limits::RpcLimits;
use ethswarm_proto::chain as pb;
use ethswarm_proto::store;
use ipc::Link;
use p2p_wire::rpc::messages::{DataColumnsByRangeV1Request, DataColumnsByRootV1Request};
use p2p_wire::rpc::protocols::Protocol;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use store::store_service_client::StoreServiceClient;
use tokio::time::{timeout, timeout_at, Instant};
use tonic::transport::Channel;

/// How long cl-store has for its part of a range \[est\]: 800 ms. cl-chain then has 1 s at least.
pub const STORE_TIMEOUT: Duration = Duration::from_millis(800);

/// How long the two parts of a range take at most \[est\]: 1.8 s, under
/// [`COLUMN_LOOKUP_TIMEOUT`], so cl-store's part goes out when cl-chain stalls.
pub const RANGE_TIMEOUT: Duration = Duration::from_millis(1_800);

const _: () = assert!(RANGE_TIMEOUT.as_millis() < COLUMN_LOOKUP_TIMEOUT.as_millis());

/// The column source of the service: [`StoreColumns`] over `store`, or cl-chain alone without one,
/// under `limits`.
#[must_use]
pub fn column_source(
    store: Option<Channel>,
    chain: Channel,
    link: Link,
    limits: &RpcLimits,
) -> Arc<dyn ColumnSource> {
    let max_bytes = limits.max_column_response_bytes;
    match store {
        None => Arc::new(ChainColumns::new(chain, link, max_bytes)),
        Some(store) => {
            let max_sidecars = limits.column_answer_sidecars(Protocol::DataColumnsByRangeV1);
            Arc::new(StoreColumns::new(
                store,
                chain,
                link,
                max_bytes,
                max_sidecars,
            ))
        }
    }
}

/// The columns of an answer from cl-store and cl-chain (see the module docs).
#[derive(Clone, Debug)]
pub struct StoreColumns {
    store: StoreServiceClient<Channel>,
    chain: ChainColumns,
    link: Link,
    max_bytes: usize,
    max_sidecars: u64,
}

impl StoreColumns {
    /// Asks cl-store over `store` and cl-chain over `chain`, and holds their streams to `link`.
    /// An answer has room for `max_bytes` of SSZ ([`RpcLimits::max_column_response_bytes`]) and
    /// `max_sidecars` ([`RpcLimits::column_answer_sidecars`]).
    #[must_use]
    pub fn new(
        store: Channel,
        chain: Channel,
        link: Link,
        max_bytes: usize,
        max_sidecars: u64,
    ) -> Self {
        Self {
            store: StoreServiceClient::new(store),
            chain: ChainColumns::new(chain, link.clone(), max_bytes),
            link,
            max_bytes,
            max_sidecars,
        }
    }

    /// The whole blocks cl-store serves of `request`; none if it fails.
    async fn finalized(&self, request: &DataColumnsByRangeV1Request) -> Vec<ServedColumn> {
        // cl-store refuses a column named twice.
        let columns: BTreeSet<u64> = request.columns.iter().copied().collect();
        let request = store::GetDataColumnsByRangeRequest {
            start_slot: request.start_slot,
            count: request.count,
            columns: columns.into_iter().collect(),
            hello: Some(self.link.local()),
        };
        let reply = match self.store.clone().get_data_columns_by_range(request).await {
            Ok(stream) => read_answer(&self.link, stream.into_inner(), self.max_bytes).await,
            Err(status) => {
                tracing::debug!(code = ?status.code(), message = status.message(),
                    "no columns from cl-store: cl-chain is asked");
                return Vec::new();
            }
        };
        match reply {
            ColumnReply::Sidecars(sidecars) => sidecars,
            ColumnReply::Refused(code, why) => {
                tracing::debug!(?code, %why, "no columns from cl-store: cl-chain is asked");
                Vec::new()
            }
        }
    }

    /// cl-chain's answer to `request`, by `end`.
    async fn rest(
        chain: &ChainColumns,
        request: &DataColumnsByRangeV1Request,
        end: Instant,
    ) -> ColumnReply {
        timeout_at(end, chain.by_range(request))
            .await
            .unwrap_or_else(|_| ColumnReply::server_error("cl-chain ran past its time"))
    }

    async fn range(self, request: DataColumnsByRangeV1Request) -> ColumnReply {
        let by = Instant::now() + RANGE_TIMEOUT;
        let mut served = timeout(STORE_TIMEOUT, self.finalized(&request))
            .await
            .unwrap_or_else(|_| {
                tracing::debug!("cl-store ran past its time: cl-chain is asked");
                Vec::new()
            });
        let Some(last) = served.last().map(|column| column.slot) else {
            return Self::rest(&self.chain, &request, by).await;
        };
        let start_slot = last.saturating_add(1);
        let end = request.start_slot.saturating_add(request.count);
        let block = || served.iter().filter(|column| column.slot == last);
        let sidecars = (served.len() + block().count()) as u64;
        let bytes = ssz_bytes(&served);
        let next: usize = block().map(|column| column.ssz.len()).sum();
        if start_slot >= end
            || sidecars > self.max_sidecars
            || bytes.saturating_add(next) > self.max_bytes
        {
            return ColumnReply::Sidecars(served);
        }
        let rest = DataColumnsByRangeV1Request {
            start_slot,
            count: end - start_slot,
            columns: request.columns,
        };
        let chain = self.chain.within(self.max_bytes - bytes);
        match Self::rest(&chain, &rest, by).await {
            ColumnReply::Sidecars(rest)
                if bytes.saturating_add(ssz_bytes(&rest)) > self.max_bytes =>
            {
                tracing::debug!(
                    start_slot,
                    "cl-chain's first block has no room in the answer"
                );
            }
            ColumnReply::Sidecars(rest) => served.extend(rest),
            ColumnReply::Refused(code, why) => {
                tracing::debug!(?code, %why, start_slot, "the answer ends at cl-store's part");
            }
        }
        ColumnReply::Sidecars(served)
    }
}

/// The SSZ bytes of `columns`.
fn ssz_bytes(columns: &[ServedColumn]) -> usize {
    columns.iter().map(|column| column.ssz.len()).sum()
}

impl ColumnSource for StoreColumns {
    fn by_range(&self, request: &DataColumnsByRangeV1Request) -> ColumnLookup {
        Box::pin(self.clone().range(request.clone()))
    }

    fn by_root(&self, request: &DataColumnsByRootV1Request) -> ColumnLookup {
        self.chain.by_root(request)
    }
}

impl ChunkBody for store::GetDataColumnsByRangeResponseBody {
    /// A body without its full read stamp has no chunk, which breaks the contract.
    fn into_item(self) -> Option<pb::ResponseChunk> {
        check_read_meta(self.meta.as_ref()).ok()?;
        let result = match (self.error, self.column) {
            (Some(error), _) => pb::response_chunk::Result::Error(error),
            (None, column) => pb::response_chunk::Result::Chunk(column?),
        };
        Some(pb::ResponseChunk {
            result: Some(result),
        })
    }
}

#[cfg(test)]
#[path = "store_columns_testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
mod tests {
    use super::testing::{canonical, Plan, Servers, FINALIZED, FIRST, HEAD, LARGE};
    use super::*;
    use p2p_wire::rpc::protocols::ResultCode;

    fn request(start_slot: u64, count: u64, columns: &[u64]) -> DataColumnsByRangeV1Request {
        DataColumnsByRangeV1Request {
            start_slot,
            count,
            columns: columns.to_vec().try_into().unwrap(),
        }
    }

    async fn served(
        source: &dyn ColumnSource,
        request: &DataColumnsByRangeV1Request,
    ) -> Vec<Vec<u8>> {
        match source.by_range(request).await {
            ColumnReply::Sidecars(sidecars) => sidecars.into_iter().map(|s| s.ssz).collect(),
            ColumnReply::Refused(code, why) => panic!("{code:?}: {why}"),
        }
    }

    /// A finalized range is cl-store's alone, a duplicate column in the request too. cl-chain is
    /// asked only for what is left, and not at all when one more block has no room in the
    /// answer, in sidecars or in bytes. Its first block comes whole, so it may be larger than
    /// the room left: its part is then dropped, and no answer is past the byte budget.
    #[tokio::test]
    async fn cl_chain_is_asked_only_for_the_rest() {
        let servers = Servers::start(Plan::default()).await;
        let custody = servers.custody.clone();
        let source = servers.source(true);
        let finalized = request(FIRST, 11, &custody.repeat(2));
        let want = canonical(FIRST..FINALIZED + 1, &custody);
        assert!(served(source.as_ref(), &finalized).await == want);
        assert_eq!(servers.chain_reads(), 0, "a finalized range");
        assert!(served(servers.source(false).as_ref(), &finalized).await == want);
        assert_eq!(servers.chain_reads(), 1, "a service without a cl-store");

        let all = request(FIRST, 21, &custody);
        assert!(served(source.as_ref(), &all).await == canonical(FIRST..HEAD + 1, &custody));
        assert_eq!(servers.chain_reads(), 1);

        let (sidecars, bytes) = (want.len() as u64, want.iter().map(Vec::len).sum::<usize>());
        let size = |blocks: &[Vec<u8>]| blocks.iter().map(Vec::len).sum::<usize>();
        let (block, large) = (
            size(&want[..4]),
            size(&canonical(LARGE..LARGE + 1, &custody)),
        );
        assert!(block < large);
        for (max_bytes, max_sidecars, reads, last) in [
            (usize::MAX, sidecars + 3, 0, FINALIZED),
            (usize::MAX, sidecars + 4, 1, HEAD),
            (bytes + block - 1, u64::MAX, 0, FINALIZED),
            (bytes + block, u64::MAX, 1, FINALIZED),
            (bytes + large - 1, u64::MAX, 1, FINALIZED),
            (bytes + large, u64::MAX, 1, LARGE),
        ] {
            let source = servers.source_within(max_bytes, max_sidecars);
            let got = served(&source, &all).await;
            let name = format!("{max_bytes} bytes, {max_sidecars} sidecars");
            assert_eq!(servers.chain_reads(), reads, "{name}");
            assert!(got == canonical(FIRST..last + 1, &custody), "{name}");
        }
    }

    /// Without cl-store, cl-chain answers the whole range. Without cl-chain, the answer is
    /// cl-store's part, and a range with no such part is `2: ServerError`, never empty.
    #[tokio::test]
    async fn one_server_down_never_leaves_a_gap() {
        let mut servers = Servers::start(Plan::default()).await;
        let custody = servers.custody.clone();
        let source = servers.source(true);
        let all = request(FIRST, 21, &custody);
        servers.stop_store();
        assert!(served(source.as_ref(), &all).await == canonical(FIRST..HEAD + 1, &custody));

        let mut servers = Servers::start(Plan::default()).await;
        let source = servers.source(true);
        servers.stop_chain();
        assert!(served(source.as_ref(), &all).await == canonical(FIRST..FINALIZED + 1, &custody));
        let above = source.by_range(&request(FINALIZED + 1, 4, &custody)).await;
        assert!(
            matches!(above, ColumnReply::Refused(ResultCode::ServerError, _)),
            "{above:?}"
        );
    }

    /// A body of cl-store without its full read stamp, or with no column, breaks the contract.
    /// An error body keeps its code.
    #[test]
    fn a_store_body_is_held_to_its_stamp() {
        use ethswarm_proto::common::{Envelope, Error};
        let meta = store::ReadMeta {
            as_of_seq: 1,
            as_of_root: vec![1; 32],
            as_of_slot: 1,
            ..Default::default()
        };
        let body = store::GetDataColumnsByRangeResponseBody {
            column: Some(Envelope::default()),
            meta: Some(meta.clone()),
            error: None,
        };
        let result = |body: store::GetDataColumnsByRangeResponseBody| {
            body.into_item().and_then(|item| item.result)
        };
        assert!(matches!(
            result(body.clone()),
            Some(pb::response_chunk::Result::Chunk(_))
        ));
        let failed = store::GetDataColumnsByRangeResponseBody {
            error: Some(Error {
                code: 7,
                detail: String::new(),
            }),
            ..body.clone()
        };
        assert!(matches!(
            result(failed),
            Some(pb::response_chunk::Result::Error(Error { code: 7, .. }))
        ));
        let unstamped = store::ReadMeta {
            as_of_seq: 0,
            ..meta
        };
        for broken in [
            store::GetDataColumnsByRangeResponseBody {
                meta: None,
                ..body.clone()
            },
            store::GetDataColumnsByRangeResponseBody {
                meta: Some(unstamped),
                ..body.clone()
            },
            store::GetDataColumnsByRangeResponseBody {
                column: None,
                ..body
            },
        ] {
            assert_eq!(result(broken), None);
        }
    }
}

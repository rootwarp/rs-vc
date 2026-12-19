//! The validation of a `data_column_sidecar_{subnet_id}` message, for a [`Dispatch`] that has
//! [`Dispatch::with_columns`]. Without it each column is IGNORE, and its payload is not decoded.
//!
//! The chain core runs each check but the one of the KZG proofs, and gives the commitments of the bid.
//! cl-verify checks the proofs. After a VALID verdict the column goes to the store of the column fetch, and
//! the core adds its key to `Seen`. ACCEPT does not wait for the write.
//!
//! The fetch also gets a column with no verdict, with the peer that sent it: one whose block the core does
//! not know yet, and one that the core or cl-verify did not judge in time. The message is IGNORE, and gossip
//! does not bring it again. The fetch checks the column itself before it stores it, once it has the block. A
//! column whose deadline passed before this validation started does not go to the fetch: it comes by root.

use super::dispatch::{core_answer, ignore, peer_id, settled, Dispatch, Refusal, COMMIT_GRACE};
use crate::da::fetch::{kzg_rows, ColumnFetch, GossipColumn};
use crate::verify::client::{BlsVerifier, KzgOutcome, KzgVerifier};
use consensus_types::forked::fork_at_slot;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::KZGCommitment;
use consensus_types::ForkName;
use ethswarm_proto::chain::GossipMessage;
use ethswarm_proto::common::Envelope;
use ethswarm_proto::verify::KzgCellProof;
use gossip_validation::{IgnoreReason, RejectReason, Verdict};
use ssz::Decode as _;
use state_transition::Preset;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

type Checked = Pin<Box<dyn Future<Output = KzgOutcome> + Send>>;

/// What checks the proofs of a column, and where the column goes.
#[derive(Clone)]
pub(super) struct Columns {
    check: Arc<dyn Fn(Vec<KzgCellProof>, Duration) -> Checked + Send + Sync>,
    fetch: ColumnFetch,
}

impl Columns {
    pub(super) fn new<K: KzgVerifier + 'static>(kzg: Arc<K>, fetch: ColumnFetch) -> Self {
        let check = move |cells: Vec<KzgCellProof>, time: Duration| -> Checked {
            let kzg = Arc::clone(&kzg);
            Box::pin(async move { kzg.verify_cells(cells, time).await })
        };
        Self {
            check: Arc::new(check),
            fetch,
        }
    }
}

impl<E: Preset, V: BlsVerifier + 'static> Dispatch<E, V> {
    /// The validation of the column in `envelope`, which came in `message`. `Ok` is ACCEPT.
    pub(super) async fn data_column(
        &self,
        envelope: &Envelope,
        message: &GossipMessage,
        deadline: Instant,
    ) -> Result<(), Refusal> {
        let columns = self.columns.as_ref();
        let columns = columns.ok_or_else(|| ignore("no column store is set"))?;
        let sidecar = Arc::new(self.decode_column(envelope)?);
        let column = |source| GossipColumn {
            block_root: sidecar.beacon_block_root,
            index: sidecar.index,
            ssz: envelope.ssz.clone(),
            source,
        };
        let not_judged = || {
            columns
                .fetch
                .gossip(column(Some(peer_id(message).to_owned())))
        };

        let commitments: Arc<Mutex<Vec<KZGCommitment>>> = Arc::default();
        let subnet_id = u64::from(message.subnet_id);
        let checked = self.core.check_gossip_column(
            Arc::clone(&sidecar),
            subnet_id,
            Arc::clone(&commitments),
            deadline,
        );
        let seen_key = match core_answer(checked.await, deadline).await {
            Ok(Verdict::Pending { seen_key, .. }) => seen_key,
            Ok(Verdict::Ignore(why @ IgnoreReason::UnknownBlock(_))) => {
                not_judged();
                return settled(Verdict::Ignore(why));
            }
            Ok(verdict) => return settled(verdict),
            Err(refusal) => {
                not_judged();
                return Err(refusal);
            }
        };
        let rows = {
            let commitments = commitments.lock().unwrap_or_else(PoisonError::into_inner);
            kzg_rows(&commitments, &sidecar)
        };
        if rows.is_empty() {
            return Err(ignore("the column has no cell to check"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match (columns.check)(rows, left).await {
            KzgOutcome::Valid => {}
            KzgOutcome::Invalid => return settled(Verdict::Reject(RejectReason::InvalidKzgProofs)),
            KzgOutcome::NoVerdict(why) => {
                not_judged();
                return Err(ignore(why));
            }
        }
        columns.fetch.gossip(column(None));
        let added = self.core.commit_seen(seen_key, None, deadline).await;
        settled(core_answer(added, deadline + COMMIT_GRACE).await?)
    }

    /// The Gloas sidecar of `envelope`, decoded by the fork of its slot.
    fn decode_column(&self, envelope: &Envelope) -> Result<DataColumnSidecar<E>, Refusal> {
        let fork = fork_at_slot::<E>(&self.schedule, envelope.slot)?;
        if fork != ForkName::Gloas {
            return Err(ignore(format!("no validation for a column of {fork}")));
        }
        let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&envelope.ssz)
            .map_err(|e| Refusal::Reject(format!("{e:?}")))?;
        if sidecar.slot != envelope.slot {
            return Err(ignore(format!(
                "the slot {} of the column is not the slot of its envelope, {}",
                sidecar.slot, envelope.slot
            )));
        }
        Ok(sidecar)
    }
}

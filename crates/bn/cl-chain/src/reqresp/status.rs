//! `ReqRespService/GetStatus` of node mode: our Status v2 (`fulu/p2p-interface.md`) from the
//! [`ChainView`](crate::core::publish::ChainView) that the chain core published last.
//!
//! - `fork_digest`: of the epoch at the clock of the core (`core/clock.rs`), BPO epochs included.
//! - `finalized`: the finalized checkpoint of fork choice. At epoch 0 the root is zero: "this defaults
//!   to `Root(b'\x00' * 32)` for the genesis finalized checkpoint" (`phase0/p2p-interface.md`, Status).
//!   Fork choice has the root of the genesis block there. A peer that gets that one sees another chain.
//!   An anchor is the checkpoint block of the first epoch that starts at its slot or later. Fork choice
//!   starts with the epoch of its slot, which is one less if the first slot of that epoch has no
//!   block. Our peers finalized another block for the epoch before, so the Status has the epoch of the
//!   checkpoint until finality moves.
//! - `head_root`, `head_slot`: the head of fork choice, also while it is optimistic.
//! - `earliest_available_slot`: the first slot from which the node has the blocks and can serve each sidecar.
//!   It has the blocks from the anchor on. The slot of the columns is [`ServedColumns::status_floor`]. It is
//!   `head_slot + 1` at most, which claims no slot up to the head: the head lacks a custody column, the
//!   column store cannot be read, or it does not know the chain of the head. The blocks of a backfill
//!   ([`crate::import::backfill`]) do not lower it: their sidecars are not there.
//!
//! While the chain has no anchor, or before genesis, there is no Status: `UNAVAILABLE`.

use super::{ChainStatus, StatusLookup};
use crate::core::publish::ChainViews;
use crate::network::{ChainNetwork, WallMs};
use crate::query::last_view;
use consensus_types::primitives::{Root, Slot};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::Checkpoint;
use ipc::hello::NetworkHello;
use std::sync::Arc;
use tonic::Status;

/// The slot the node serves its custody columns from, for the Status.
pub trait ServedColumns: Send + Sync {
    /// The Status `earliest_available_slot`: never below the slot a range request is served
    /// from ([`crate::reqresp::ColumnServer::status_floor`]).
    ///
    /// # Errors
    ///
    /// The store cannot say: the Status then claims no slot up to its head, never a lower one.
    fn status_floor(&self) -> Result<u64, String>;
}

/// Our Status from the view of the chain core (see the module docs).
pub struct ViewStatus {
    network: Arc<NetworkHello>,
    views: ChainViews,
    clock: WallMs,
    columns: Arc<dyn ServedColumns>,
}

impl ViewStatus {
    /// The Status of the chain of `views` on `network`, at the time of `clock`, for a node that serves
    /// `columns`.
    #[must_use]
    pub fn new(
        network: &ChainNetwork,
        views: ChainViews,
        clock: WallMs,
        columns: Arc<dyn ServedColumns>,
    ) -> Self {
        Self {
            network: Arc::clone(network.hello()),
            views,
            clock,
            columns,
        }
    }

    async fn now(&self) -> Result<pb::GetStatusResponse, Status> {
        // Read before the claim of the columns, which is of this head or of a later one.
        let view = last_view(&self.views)?;
        let columns = Arc::clone(&self.columns);
        let floor = tokio::task::spawn_blocking(move || columns.status_floor()).await;
        let floor = floor.unwrap_or_else(|e| Err(e.to_string()));
        let floor = floor.unwrap_or_else(|error| {
            tracing::warn!(%error, "the column store gives no slot: our Status claims none up to the head");
            Slot::MAX
        });
        let after_head = view.head.slot.saturating_add(1);
        let hello = (self.network.at((self.clock)()))
            .map_err(|e| Status::unavailable(format!("no fork digest at the wall clock: {e}")))?;
        let anchor = view.anchor_slot.div_ceil(self.network.slots_per_epoch());
        // Each later checkpoint is of a later epoch than the one that fork choice starts with.
        let epoch = view.finalized.epoch.max(anchor);
        let finalized = match epoch {
            0 => Root::ZERO,
            _ => view.finalized.root,
        };
        Ok(pb::GetStatusResponse {
            fork_digest: hello.current_fork_digest,
            finalized: Some(Checkpoint {
                epoch,
                root: finalized.to_vec(),
            }),
            head_root: view.head.block_root.to_vec(),
            head_slot: view.head.slot,
            earliest_available_slot: floor.max(view.anchor_slot).min(after_head),
        })
    }
}

impl ChainStatus for ViewStatus {
    fn status(&self) -> StatusLookup<'_> {
        Box::pin(self.now())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod tests {
    use super::*;
    use crate::core::publish::ChainView;
    use crate::core::Head;
    use crate::persist::durable::PayloadStatus;
    use consensus_types::common::Fork;
    use consensus_types::gloas;
    use ipc::testkit::devnet::{DEVNET_CONFIG, DEVNET_GENESIS};
    use network_config::ChainConfig;
    use std::sync::Mutex;
    use tokio::sync::watch;
    use tonic::Code;

    pub(in crate::reqresp) const HEAD: u64 = 21;

    /// The slot that the column store gives, or `None` if it cannot be read.
    struct Floor(Mutex<Option<u64>>);

    impl ServedColumns for Floor {
        fn status_floor(&self) -> Result<u64, String> {
            self.0.lock().unwrap().ok_or_else(|| "no store".into())
        }
    }

    /// The view of a core on the anchor at `anchor_slot`, whose fork choice finalized `epoch`.
    pub(in crate::reqresp) fn view(anchor_slot: u64, epoch: u64) -> ChainView {
        let checkpoint = gloas::Checkpoint {
            epoch,
            root: [0xaa; 32].into(),
        };
        ChainView {
            head: Head {
                block_root: [0xbb; 32].into(),
                slot: HEAD,
                state_root: [0xcc; 32].into(),
                payload_status: PayloadStatus::Empty,
            },
            optimistic: true,
            anchor_slot,
            finalized: checkpoint.clone(),
            finalized_slot: anchor_slot,
            fork: Fork {
                previous_version: [0; 4],
                current_version: [0; 4],
                epoch: 0,
            },
            state_justified: checkpoint.clone(),
            // Not the checkpoint of fork choice.
            state_finalized: gloas::Checkpoint {
                epoch: epoch + 7,
                root: [0xdd; 32].into(),
            },
            seq: 1,
        }
    }

    /// The Status is of the last view and of the clock at the call. The digest of the devnet changes at
    /// epoch 1 and at epoch 2.
    #[tokio::test]
    async fn the_status_is_of_the_last_view_and_the_clock() {
        let yaml = format!("{DEVNET_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n");
        let config = ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap();
        let net = ChainNetwork::new("cl-chain/test", config, DEVNET_GENESIS).unwrap();
        let (tell, views) = watch::channel(None);
        let now = Arc::new(Mutex::new(net.epoch_start_ms(1)));
        let clock = Arc::clone(&now);
        let floor = Arc::new(Floor(Mutex::new(Some(HEAD))));
        let columns = Arc::clone(&floor) as Arc<dyn ServedColumns>;
        let clock = Arc::new(move || *clock.lock().unwrap());
        let source = ViewStatus::new(&net, views, clock, columns);

        let none = source.status().await.unwrap_err();
        assert_eq!(none.code(), Code::Unavailable, "no anchor: {none}");

        tell.send_replace(Some(view(0, 0)));
        let want = |epoch, root: [u8; 32], digest_of| pb::GetStatusResponse {
            fork_digest: net.digest_at(digest_of).unwrap().to_vec(),
            finalized: Some(Checkpoint {
                epoch,
                root: root.to_vec(),
            }),
            head_root: vec![0xbb; 32],
            head_slot: HEAD,
            earliest_available_slot: HEAD,
        };
        assert_eq!(source.status().await.unwrap(), want(0, [0; 32], 1));

        tell.send_replace(Some(view(0, 1)));
        *now.lock().unwrap() = net.epoch_start_ms(2);
        assert_ne!(net.digest_at(1), net.digest_at(2));
        assert_eq!(source.status().await.unwrap(), want(1, [0xaa; 32], 2));

        // The anchor at 7 is the checkpoint block of epoch 1, and those at 15 and 16 are of epoch 2. At
        // last, finality moves.
        for (anchor, epoch, told) in [(7, 0, 1), (15, 1, 2), (16, 2, 2), (15, 2, 2), (15, 3, 3)] {
            tell.send_replace(Some(view(anchor, epoch)));
            let got = source.status().await.unwrap();
            assert_eq!(got, want(told, [0xaa; 32], 2), "{anchor} {epoch}");
        }

        // The node has no block before its anchor. The slot after the head claims nothing up to the head.
        for (held_from, earliest) in [
            (Some(3), 15),
            (Some(18), 18),
            (Some(HEAD + 1), HEAD + 1),
            (Some(30), HEAD + 1),
            (None, HEAD + 1),
        ] {
            *floor.0.lock().unwrap() = held_from;
            let got = source.status().await.unwrap();
            assert_eq!(got.earliest_available_slot, earliest, "{held_from:?}");
        }

        *now.lock().unwrap() = net.epoch_start_ms(0) - 1;
        let none = source.status().await.unwrap_err();
        assert_eq!(none.code(), Code::Unavailable, "before genesis: {none}");
    }
}

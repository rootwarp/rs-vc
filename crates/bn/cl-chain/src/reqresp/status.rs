//! `ReqRespService/GetStatus` of node mode: our Status v2 (`fulu/p2p-interface.md`) from the
//! [`ChainView`](crate::core::publish::ChainView) that the chain core published last.
//!
//! - `fork_digest`: of the epoch at the clock of the core (`core/clock.rs`), BPO epochs included, as in
//!   probe mode.
//! - `finalized`: the finalized checkpoint of fork choice. At epoch 0 the root is zero: "this defaults
//!   to `Root(b'\x00' * 32)` for the genesis finalized checkpoint" (`phase0/p2p-interface.md`, Status).
//!   Fork choice has the root of the genesis block there. A peer that gets that one sees another chain.
//!   An anchor is the checkpoint block of the first epoch that starts at its slot or later. Fork choice
//!   starts with the epoch of its slot, which is one less if the first slot of that epoch has no
//!   block. Our peers finalized another block for the epoch before, so the Status has the epoch of the
//!   checkpoint until finality moves.
//! - `head_root`, `head_slot`: the head of fork choice, also while it is optimistic.
//! - `earliest_available_slot`: `head_slot`. The node stores no data column yet, and a node that cannot
//!   serve each sidecar of the retention period advertises the first slot from which it can. The blocks
//!   below are in the store, but a lower slot would also promise their columns. So no peer syncs a range
//!   from this node. The slot comes from the column store as soon as node mode has one (#1503).
//!
//! While the chain has no anchor, or before genesis, there is no Status: `UNAVAILABLE`.

use super::{ChainStatus, StatusLookup};
use crate::core::publish::ChainViews;
use crate::probe::service::{ProbeNetwork, WallMs};
use crate::query::last_view;
use consensus_types::primitives::Root;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::Checkpoint;
use ipc::hello::NetworkHello;
use std::sync::Arc;
use tonic::Status;

/// Our Status from the view of the chain core (see the module docs).
pub struct ViewStatus {
    network: Arc<NetworkHello>,
    views: ChainViews,
    clock: WallMs,
}

impl ViewStatus {
    /// The Status of the chain of `views` on `network`, at the time of `clock`.
    #[must_use]
    pub fn new(network: &ProbeNetwork, views: ChainViews, clock: WallMs) -> Self {
        Self {
            network: Arc::clone(network.hello()),
            views,
            clock,
        }
    }

    fn now(&self) -> Result<pb::GetStatusResponse, Status> {
        let view = last_view(&self.views)?;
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
            earliest_available_slot: view.head.slot,
        })
    }
}

impl ChainStatus for ViewStatus {
    fn status(&self) -> StatusLookup<'_> {
        Box::pin(std::future::ready(self.now()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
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

    const HEAD: u64 = 21;

    /// The view of a core on the anchor at `anchor_slot`, whose fork choice finalized `epoch`.
    fn view(anchor_slot: u64, epoch: u64) -> ChainView {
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
        let net = ProbeNetwork::new("cl-chain/test", config, DEVNET_GENESIS).unwrap();
        let (tell, views) = watch::channel(None);
        let now = Arc::new(Mutex::new(net.epoch_start_ms(1)));
        let clock = Arc::clone(&now);
        let source = ViewStatus::new(&net, views, Arc::new(move || *clock.lock().unwrap()));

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

        *now.lock().unwrap() = net.epoch_start_ms(0) - 1;
        let none = source.status().await.unwrap_err();
        assert_eq!(none.code(), Code::Unavailable, "before genesis: {none}");
    }
}

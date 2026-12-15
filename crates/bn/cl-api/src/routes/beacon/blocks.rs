//! False when finalized, or when a VALID head covers the block and the store flag is clear.

/// Whether a block response is execution-optimistic.
///
/// `covered` means a reachable VALID head is at or after the block slot and the read's
/// `as_of_slot`. An unfinalized block is optimistic when the store says so, or when nothing
/// covers it: no head yet, cl-chain unreachable, or the block is past that head.
#[must_use]
pub fn execution_optimistic(finalized: bool, store_flag: bool, covered: bool) -> bool {
    !finalized && (store_flag || !covered)
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use network_config::ForkName;

    use super::super::{hex, BeaconBlocks, Catalog, SignedHeader};
    use crate::node_state::{ChainHead, NodeState};
    use crate::server::ApiState;
    use crate::testing::{self, get, json, router};

    fn block(n: u64, finalized: bool, store_optimistic: bool) -> (SignedHeader, Catalog) {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&n.to_le_bytes());
        let header = SignedHeader {
            slot: 8_724_480 + n,
            proposer_index: 1,
            parent_root: [0x44; 32],
            state_root: [0x55; 32],
            body_root: [0x66; 32],
            signature: [0x77; 96],
            root,
            fork: ForkName::Fulu,
        };
        let catalog = Catalog::new();
        catalog.insert(header.clone(), finalized, store_optimistic, true);
        catalog.set_head(header.root);
        (header, catalog)
    }

    fn serve(node: NodeState, catalog: Catalog) -> axum::Router {
        router(ApiState {
            blocks: BeaconBlocks::Catalog(catalog),
            ..testing::api_state(node)
        })
    }

    fn flag(body: &serde_json::Value) -> (bool, bool) {
        (
            body["execution_optimistic"].as_bool().unwrap(),
            body["finalized"].as_bool().unwrap(),
        )
    }

    #[tokio::test]
    async fn execution_optimistic() {
        let node = NodeState::new(testing::clock());
        node.record_head(ChainHead {
            head_slot: 1,
            optimistic: true,
            el_offline: false,
        });
        let (header, catalog) = block(1, false, false);
        let app = serve(node.clone(), catalog);
        let root = hex(&header.root);
        let uris = [
            format!("/eth/v1/beacon/headers/{root}"),
            format!("/eth/v1/beacon/blocks/{root}/root"),
        ];
        for uri in &uris {
            let (status, _, body) = get(&app, uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(
                flag(&json(&body)),
                (true, false),
                "{uri} while the head is SYNCING"
            );
        }
        // A failed poll fails closed.
        node.record_unreachable();
        let (_, _, body) = get(&app, &uris[0]).await;
        assert!(flag(&json(&body)).0);

        node.record_head(ChainHead {
            head_slot: header.slot,
            optimistic: false,
            el_offline: false,
        });
        for uri in &uris {
            let (_, _, body) = get(&app, uri).await;
            assert_eq!(flag(&json(&body)), (false, false), "{uri} after VALID");
        }

        let (stored, catalog) = block(2, false, true);
        node.record_head(ChainHead {
            head_slot: stored.slot,
            optimistic: false,
            el_offline: false,
        });
        let app = serve(node.clone(), catalog);
        let (_, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/headers/{}", hex(&stored.root)),
        )
        .await;
        assert!(flag(&json(&body)).0, "the store flag alone");

        node.record_head(ChainHead {
            head_slot: 1,
            optimistic: true,
            el_offline: false,
        });
        let (done, catalog) = block(3, true, true);
        let app = serve(node, catalog);
        let (_, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/blocks/{}/root", hex(&done.root)),
        )
        .await;
        assert_eq!(
            flag(&json(&body)),
            (false, true),
            "finalized stays not optimistic"
        );
    }

    #[tokio::test]
    async fn unfinalized_fails_closed() {
        let (header, catalog) = block(1, false, false);
        let node = NodeState::new(testing::clock());
        let app = serve(node.clone(), catalog);
        let uri = format!("/eth/v1/beacon/headers/{}", hex(&header.root));
        let mut missed = Vec::new();
        let (_, _, body) = get(&app, &uri).await;
        if !flag(&json(&body)).0 {
            missed.push("no chain status yet");
        }
        let slot = header.slot;
        node.record_head(ChainHead {
            head_slot: slot,
            optimistic: false,
            el_offline: false,
        });
        node.record_unreachable();
        let (_, _, body) = get(&app, &uri).await;
        if !flag(&json(&body)).0 {
            missed.push("cl-chain unreachable");
        }
        node.record_head(ChainHead {
            head_slot: slot - 1,
            optimistic: false,
            el_offline: false,
        });
        let (_, _, body) = get(&app, &uri).await;
        if !flag(&json(&body)).0 {
            missed.push("block past the VALID head");
        }
        let (stamped, catalog) = block(4, false, false);
        catalog.set_as_of_slot(stamped.slot + 1);
        node.record_head(ChainHead {
            head_slot: stamped.slot,
            optimistic: false,
            el_offline: false,
        });
        let app = serve(node, catalog);
        let (_, _, body) = get(
            &app,
            &format!("/eth/v1/beacon/headers/{}", hex(&stamped.root)),
        )
        .await;
        if !flag(&json(&body)).0 {
            missed.push("read stamp past the VALID head");
        }
        assert!(missed.is_empty(), "{missed:?}");
    }
}

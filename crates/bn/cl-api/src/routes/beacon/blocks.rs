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
    use axum::body::Body;
    use http::header::ACCEPT;
    use http::{Request, StatusCode};
    use network_config::{
        ChainConfig, ForkName, ForkSchedule, Network, ScheduledFork, FAR_FUTURE_EPOCH,
    };
    use ssz::{Decode, Encode};

    use super::super::header::{decode_signed_header, fulu_block, gloas_block, Preset};
    use super::super::{hex, BeaconBlocks, Catalog, SignedHeader};
    use crate::node_state::{ChainHead, NodeState};
    use crate::openapi::check_response;
    use crate::server::{ApiState, CONSENSUS_VERSION};
    use crate::testing::{self, get, json, request, router};
    use beacon_api_types::Spec;
    use consensus_types::preset::EthSpec;
    use consensus_types::Minimal;
    use tree_hash::TreeHash;

    /// consensus-specs v1.7.0-beta.4 `aa16bb4c`, minimal `SignedBeaconBlock`
    /// `ssz_random/case_0`, decompressed from `serialized.ssz_snappy`.
    const FULU_SSZ: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/fulu_signed_beacon_block.ssz"
    ));
    const GLOAS_SSZ: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gloas_signed_beacon_block.ssz"
    ));
    /// `roots.yaml` `root` of that Fulu case: `hash_tree_root` of the signed block.
    const FULU_SIGNED_ROOT: &str =
        "0xbbdd8fc63b7d9a0b0d00695b6af401784f98ded118b55e7e69db68847cd6d422";
    /// `roots.yaml` `root` of that Gloas case.
    const GLOAS_SIGNED_ROOT: &str =
        "0x05a8d27cde057d7292b8a98329f773805171d6d1ab030fcbbdc6e16553f0d7f6";
    /// Beacon-API JSON of that Fulu `value.yaml`. Integers are decimal strings, `0x` hex is
    /// lowercase, and booleans stay booleans. Converted once from the YAML, not by `json.rs`.
    const FULU_JSON: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/fulu_signed_beacon_block.json"
    ));
    /// Beacon-API JSON of that Gloas `value.yaml`, converted the same way.
    const GLOAS_JSON: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gloas_signed_beacon_block.json"
    ));

    fn block(n: u64, finalized: bool, store_optimistic: bool) -> (SignedHeader, Catalog) {
        let slot = 8_724_480 + n;
        let signed = fulu_block::<consensus_types::Mainnet>(slot, [0x44; 32], n);
        let ssz = signed.as_ssz_bytes();
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let header = decode_signed_header(&ssz, Preset::Mainnet, config.fork_schedule())
            .expect("a fulu block decodes");
        let catalog = Catalog::new();
        catalog.insert(header.clone(), finalized, store_optimistic, true);
        catalog.set_ssz(header.root, ssz);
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
            format!("/eth/v2/beacon/blocks/{root}"),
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
        for uri in [&uris[0], &uris[2]] {
            let (_, _, body) = get(&app, uri).await;
            assert!(flag(&json(&body)).0, "{uri} while cl-chain is unreachable");
        }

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
        for uri in [
            format!("/eth/v1/beacon/headers/{}", hex(&stored.root)),
            format!("/eth/v2/beacon/blocks/{}", hex(&stored.root)),
        ] {
            let (_, _, body) = get(&app, &uri).await;
            assert!(flag(&json(&body)).0, "the store flag alone on {uri}");
        }

        node.record_head(ChainHead {
            head_slot: 1,
            optimistic: true,
            el_offline: false,
        });
        let (done, catalog) = block(3, true, true);
        let app = serve(node, catalog);
        for uri in [
            format!("/eth/v1/beacon/blocks/{}/root", hex(&done.root)),
            format!("/eth/v2/beacon/blocks/{}", hex(&done.root)),
        ] {
            let (_, _, body) = get(&app, &uri).await;
            assert_eq!(
                flag(&json(&body)),
                (false, true),
                "{uri}: finalized stays not optimistic"
            );
        }
    }

    fn fork_at(gloas_epoch: u64) -> ForkSchedule {
        ForkSchedule::new(
            ScheduledFork {
                version: [6, 0, 0, 1],
                epoch: 0,
            },
            ScheduledFork {
                version: [7, 0, 0, 1],
                epoch: gloas_epoch,
            },
        )
        .unwrap()
    }

    fn serve_ssz(ssz: &[u8], schedule: ForkSchedule) -> (axum::Router, SignedHeader) {
        let header = decode_signed_header(ssz, Preset::Minimal, &schedule).expect("fixture");
        let catalog = Catalog::new();
        catalog.insert(header.clone(), false, false, true);
        catalog.set_ssz(header.root, ssz.to_vec());
        catalog.set_head(header.root);
        let mut state = testing::api_state(NodeState::new(testing::clock()));
        state.blocks = BeaconBlocks::Catalog(catalog);
        state.preset = Preset::Minimal;
        state.schedule = schedule;
        (router(state), header)
    }

    #[tokio::test]
    async fn golden() {
        let spec = Spec::load();
        let fulu = consensus_types::fulu::SignedBeaconBlock::<Minimal>::from_ssz_bytes(FULU_SSZ)
            .expect("fulu fixture");
        let gloas = consensus_types::gloas::SignedBeaconBlock::<Minimal>::from_ssz_bytes(GLOAS_SSZ)
            .expect("gloas fixture");
        assert_eq!(hex(fulu.tree_hash_root().as_slice()), FULU_SIGNED_ROOT);
        assert_eq!(hex(gloas.tree_hash_root().as_slice()), GLOAS_SIGNED_ROOT);

        let (fulu_app, fulu_header) = serve_ssz(FULU_SSZ, fork_at(FAR_FUTURE_EPOCH));
        let (gloas_app, gloas_header) = serve_ssz(GLOAS_SSZ, fork_at(1));
        let fulu_uri = format!("/eth/v2/beacon/blocks/{}", hex(&fulu_header.root));
        let gloas_uri = format!("/eth/v2/beacon/blocks/{}", hex(&gloas_header.root));
        let mut seen = std::collections::BTreeSet::new();
        let status = check_response(
            &spec,
            &fulu_app,
            "/eth/v2/beacon/blocks/{block_id}",
            Request::get(&fulu_uri).body(Body::empty()).unwrap(),
            &mut seen,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        check_response(
            &spec,
            &gloas_app,
            "/eth/v2/beacon/blocks/{block_id}",
            Request::get(&gloas_uri).body(Body::empty()).unwrap(),
            &mut seen,
        )
        .await;

        let (status, headers, body) = get(&fulu_app, &fulu_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONSENSUS_VERSION], "fulu");
        let body = json(&body);
        assert_eq!(body["version"], "fulu");
        assert_eq!(body["execution_optimistic"], true);
        assert_eq!(body["finalized"], false);
        assert_eq!(
            body["data"],
            serde_json::from_str::<serde_json::Value>(FULU_JSON).expect("fulu golden json")
        );
        let ssz = Request::get(&fulu_uri)
            .header(ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = request(&fulu_app, ssz).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[http::header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(headers[CONSENSUS_VERSION], "fulu");
        assert_eq!(body, FULU_SSZ);

        let (status, headers, body) = get(&gloas_app, &gloas_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONSENSUS_VERSION], "gloas");
        let body = json(&body);
        assert_eq!(body["version"], "gloas");
        assert_eq!(
            body["data"],
            serde_json::from_str::<serde_json::Value>(GLOAS_JSON).expect("gloas golden json")
        );
        let ssz = Request::get(&gloas_uri)
            .header(ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = request(&gloas_app, ssz).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONSENSUS_VERSION], "gloas");
        assert_eq!(body, GLOAS_SSZ);

        let (status, _, body) = get(&fulu_app, "/eth/v2/beacon/blocks/current").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json(&body)["code"], 400);
        let (status, _, body) = get(
            &fulu_app,
            &format!("/eth/v2/beacon/blocks/{}", hex(&[0x99; 32])),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json(&body)["message"], super::super::BLOCK_NOT_FOUND);
        let plain = Request::get(&fulu_uri)
            .header(ACCEPT, "text/plain")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = request(&fulu_app, plain).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        let _ = seen;
    }

    /// One router, Gloas already active: the head and the wall clock are past `gloas_epoch`.
    /// The historical block is Fulu. The two `ssz_static` fixtures share one slot, so these
    /// blocks are constructed.
    #[tokio::test]
    async fn a_gloas_chain_serves_a_historical_fulu_block() {
        let slots = Minimal::slots_per_epoch();
        let gloas_epoch = 2;
        let schedule = fork_at(gloas_epoch);
        let fulu = fulu_block::<Minimal>(slots, [0x01; 32], 1);
        let gloas = gloas_block::<Minimal>(slots * (gloas_epoch + 1), [0x02; 32], 2);
        let fulu_ssz = fulu.as_ssz_bytes();
        let gloas_ssz = gloas.as_ssz_bytes();
        let fulu_header =
            decode_signed_header(&fulu_ssz, Preset::Minimal, &schedule).expect("fulu block");
        let gloas_header =
            decode_signed_header(&gloas_ssz, Preset::Minimal, &schedule).expect("gloas block");
        assert!(fulu_header.slot / slots < gloas_epoch);
        assert!(gloas_header.slot / slots >= gloas_epoch);
        assert!(testing::WALL_SLOT / slots >= gloas_epoch);
        assert_eq!(fulu_header.fork, ForkName::Fulu);
        assert_eq!(gloas_header.fork, ForkName::Gloas);

        let catalog = Catalog::new();
        catalog.insert(fulu_header.clone(), true, false, true);
        catalog.set_ssz(fulu_header.root, fulu_ssz);
        catalog.insert(gloas_header.clone(), false, false, true);
        catalog.set_ssz(gloas_header.root, gloas_ssz);
        catalog.set_head(gloas_header.root);
        let node = NodeState::new(testing::clock());
        node.record_head(ChainHead {
            head_slot: gloas_header.slot,
            optimistic: false,
            el_offline: false,
        });
        let mut state = testing::api_state(node);
        state.blocks = BeaconBlocks::Catalog(catalog);
        state.preset = Preset::Minimal;
        state.schedule = schedule;
        let app = router(state);

        let (status, headers, body) = get(
            &app,
            &format!("/eth/v2/beacon/blocks/{}", hex(&gloas_header.root)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONSENSUS_VERSION], "gloas");
        assert_eq!(json(&body)["version"], "gloas");

        let (status, headers, body) = get(
            &app,
            &format!("/eth/v2/beacon/blocks/{}", hex(&fulu_header.root)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONSENSUS_VERSION], "fulu");
        assert_eq!(json(&body)["version"], "fulu");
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

//! ADR layer rule for `crates/{common,bn,vc,tools}` and `bin/`.
//!
//! The rule covers normal dependencies and dev-dependencies.
//! A crate in `common` depends only on `common`.
//! A crate in `bn` does not depend on a crate in `vc`.
//! A crate in `vc` does not depend on a crate in `bn`.
//! A crate in `tools` or in `bin` may depend on any group.
//! Synthetic edges prove each forbidden direction.
//! `network-config` has no workspace path dependency. `crypto-bls` has no
//! outgoing workspace path dependency. `rvc-crypto` depends on `crypto-bls`.
//! `engine-api` is in `crates/bn` and depends on `consensus-types` in `common`.
//! `crypto-kzg` and `ethswarm-proto` are in `crates/bn` and have no workspace
//! path dependency.
//! `p2p-wire` is in `crates/bn` and depends on `consensus-types` and
//! `network-config` in `common`.
//! `store-schema` is in `crates/bn` and depends on `consensus-types` in `common`.
//! `cl-verify-cache` is in `crates/bn`. Its normal graph has no workspace path
//! dependency. Its dev-dependencies are `consensus-types`, `crypto-bls`, and
//! `state-transition`.
//! `node-key` is in `crates/bn` and has no workspace path dependency.
//! `ipc` is in `crates/bn`. It depends on `ethswarm-proto` in `bn` and on
//! `consensus-types` and `network-config` in `common`. Its testkit dev-dependency
//! is itself.
//! `fork-choice` is in `crates/bn`. It depends on `consensus-types` in `common`
//! and on `state-transition` in `bn`. It dev-depends on itself, on `state-transition`,
//! on `network-config` in `common`, and on `testkit` in `tools`.
//! `cl-verify` is in `crates/bn`. It depends on `cl-verify-cache`, `crypto-kzg`,
//! `ethswarm-proto`, and `ipc` in `bn`, and on `network-config` in `common`.
//! It dev-depends on itself and on `ipc`.
//! `testkit` is in `crates/tools`. It depends on `consensus-types`, `network-config`,
//! and `crypto-bls` in `common`, and on `p2p-wire`, `engine-api`, `ipc`,
//! `ethswarm-proto`, and `state-transition` in `bn`. It dev-depends on itself and
//! on `ipc` for `socket_tempdir`.
//! `cl-engine` is in `crates/bn`. It depends on `engine-api`, `ethswarm-proto`,
//! `ipc`, and `svc-runtime` in `bn`. It dev-depends on `cl-node`, `ipc`, and `svc-runtime` in
//! `bn`, on `testkit` in `tools`, and on itself.
//! `gossip-validation` is in `crates/bn`. It depends on `consensus-types` in
//! `common` and on `fork-choice` and `state-transition` in `bn`. It dev-depends
//! on `state-transition` for the testing feature.
//! `svc-runtime` is in `crates/bn`. It depends on `ethswarm-proto` and `ipc` in
//! `bn`, and on `network-config` in `common`. It dev-depends on `ipc` for the
//! testkit feature.
//! `cl-discv5` is in `crates/bn`. It depends on `ethswarm-proto`, `ipc`,
//! `p2p-wire`, `node-key`, and `svc-runtime` in `bn`, and on `consensus-types`
//! and `network-config` in `common`. It dev-depends on itself for `test-config`,
//! and on `ipc` and `svc-runtime` for the testkit feature.
//! `cl-sync` is in `crates/bn`. It depends on `ethswarm-proto` and `ipc` in
//! `bn`, and on `consensus-types` in `common`. It dev-depends on `ipc` for the
//! testkit feature.
//! `ci-checks` is in `crates/tools`. It has no workspace path dependency.
//! `cl-chain` is in `crates/bn`. It depends on `ethswarm-proto`, `ipc`,
//! `cl-chain-columns`, `store-schema`, `state-transition`, `engine-api`,
//! `fork-choice`, `gossip-validation`, and `svc-runtime` in `bn`, and on
//! `network-config`, `crypto-bls`, and `consensus-types` in `common`. It dev-depends on itself,
//! on `store-schema`, `cl-chain-columns`, `ipc`, `svc-runtime`, `cl-discv5`,
//! `p2p-wire`, `cl-verify`, `crypto-kzg`, `fork-choice`, and `cl-engine` in
//! `bn`, and on `testkit` in `tools`.
//! `cl-store` is in `crates/bn`. It depends on `ethswarm-proto`, `ipc`,
//! `store-schema`, `cl-chain-columns`, and `svc-runtime` in `bn`. It dev-depends
//! on `cl-chain`, `cl-chain-columns`, `ipc`, and `store-schema` in `bn`, and on
//! `network-config` and `consensus-types` in `common`.
//! `cl-api` is in `crates/bn`. It depends on `ethswarm-proto`, `ipc`, and
//! `svc-runtime` in `bn`, and on `beacon-api-types`, `consensus-types`, and
//! `network-config` in `common`. It dev-depends on `cl-chain` and `ipc` in
//! `bn`, and on `consensus-types` in `common`.
//! `cl-p2p` is in `crates/bn`. It depends on `ethswarm-proto`, `ipc`,
//! `p2p-wire`, `svc-runtime`, and `node-key` in `bn`, and on `consensus-types`
//! and `network-config` in `common`. It dev-depends on itself, on `cl-chain`,
//! `cl-chain-columns`, `cl-store`, `store-schema`, `ipc`, `p2p-wire`, and
//! `svc-runtime` in `bn`.

use std::path::PathBuf;

use rvc_architecture_tests::{
    group_deps_from_metadata, group_layer_violations, group_of_manifest_dir, DepKind, Group,
    GroupDep, Product,
};

fn dep(from: &str, from_group: Group, to: &str, to_group: Group, kind: DepKind) -> GroupDep {
    GroupDep { from: from.to_string(), from_group, to: to.to_string(), to_group, kind }
}

fn violation_text(edge: GroupDep) -> String {
    group_layer_violations(&[edge]).join("\n")
}

#[test]
fn bn_to_vc_normal_edge_is_forbidden() {
    let text = violation_text(dep("cl-node", Group::Bn, "rvc", Group::Vc, DepKind::Normal));
    assert!(text.contains("cl-node") && text.contains("rvc"), "{text}");
    assert!(text.contains("bn") && text.contains("vc"), "{text}");
    assert!(text.contains("normal"), "{text}");
}

#[test]
fn bn_to_vc_dev_edge_is_forbidden() {
    let text = violation_text(dep("cl-node", Group::Bn, "rvc", Group::Vc, DepKind::Dev));
    assert!(text.contains("cl-node") && text.contains("rvc"), "{text}");
    assert!(text.contains("dev"), "{text}");
    assert!(!text.contains("normal"), "{text}");
}

#[test]
fn vc_to_bn_normal_edge_is_forbidden() {
    let text = violation_text(dep("rvc", Group::Vc, "cl-node", Group::Bn, DepKind::Normal));
    assert!(text.contains("rvc") && text.contains("cl-node"), "{text}");
    assert!(text.contains("normal"), "{text}");
}

#[test]
fn vc_to_bn_dev_edge_is_forbidden() {
    let text = violation_text(dep("rvc", Group::Vc, "cl-node", Group::Bn, DepKind::Dev));
    assert!(text.contains("rvc") && text.contains("cl-node"), "{text}");
    assert!(text.contains("dev"), "{text}");
    assert!(!text.contains("normal"), "{text}");
}

#[test]
fn common_to_bn_and_vc_edges_are_forbidden() {
    for (to, to_group, kind) in [
        ("cl-node", Group::Bn, DepKind::Normal),
        ("cl-api", Group::Bn, DepKind::Dev),
        ("rvc", Group::Vc, DepKind::Normal),
        ("beacon", Group::Vc, DepKind::Dev),
    ] {
        let text = violation_text(dep("consensus-types", Group::Common, to, to_group, kind));
        assert!(text.contains("consensus-types") && text.contains(to), "{text}");
        assert!(text.contains("common"), "{text}");
        let kind_word = match kind {
            DepKind::Normal => "normal",
            DepKind::Dev => "dev",
        };
        assert!(text.contains(kind_word), "{text}");
    }
}

#[test]
fn common_depends_only_on_common() {
    for (to_group, to) in [(Group::Tools, "repo-root"), (Group::Bin, "rvc-bin")] {
        let text =
            violation_text(dep("network-config", Group::Common, to, to_group, DepKind::Normal));
        assert!(text.contains("network-config") && text.contains(to), "{text}");
        assert!(text.contains("common"), "{text}");
    }
    let ok = group_layer_violations(&[dep(
        "network-config",
        Group::Common,
        "crypto-bls",
        Group::Common,
        DepKind::Dev,
    )]);
    assert!(ok.is_empty(), "{ok:?}");
}

#[test]
fn bn_may_depend_on_common_bn_and_tools() {
    let edges = [
        dep("cl-node", Group::Bn, "consensus-types", Group::Common, DepKind::Normal),
        dep("cl-node", Group::Bn, "cl-api", Group::Bn, DepKind::Dev),
        dep("cl-node", Group::Bn, "testkit", Group::Tools, DepKind::Normal),
        dep("cl-node", Group::Bn, "rvc-bin", Group::Bin, DepKind::Dev),
    ];
    let violations = group_layer_violations(&edges);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn vc_may_depend_on_common_vc_tools_and_bin() {
    let edges = [
        dep("rvc", Group::Vc, "consensus-types", Group::Common, DepKind::Normal),
        dep("rvc", Group::Vc, "beacon", Group::Vc, DepKind::Normal),
        dep("rvc", Group::Vc, "repo-root", Group::Tools, DepKind::Dev),
        dep("rvc", Group::Vc, "rvc-bin", Group::Bin, DepKind::Dev),
    ];
    let violations = group_layer_violations(&edges);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn tools_and_bin_may_depend_on_any_group() {
    let mut edges = Vec::new();
    for from_group in [Group::Tools, Group::Bin] {
        for (to_group, to) in [
            (Group::Common, "consensus-types"),
            (Group::Bn, "cl-node"),
            (Group::Vc, "rvc"),
            (Group::Tools, "repo-root"),
            (Group::Bin, "rvc-bin"),
        ] {
            edges.push(dep("tool", from_group, to, to_group, DepKind::Dev));
            edges.push(dep("tool", from_group, to, to_group, DepKind::Normal));
        }
    }
    let violations = group_layer_violations(&edges);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn manifest_dir_selects_the_group() {
    let cases = [
        ("bin/rvc", Group::Bin),
        ("crates/common/consensus-types", Group::Common),
        ("crates/bn/cl-node", Group::Bn),
        ("crates/vc/beacon", Group::Vc),
        ("crates/tools/repo-root", Group::Tools),
    ];
    for (rel, group) in cases {
        assert_eq!(group_of_manifest_dir(rel).unwrap(), group, "{rel}");
        assert_eq!(group_of_manifest_dir(&format!("{rel}/Cargo.toml")).unwrap(), group, "{rel}");
    }
}

#[test]
fn a_crate_directly_under_crates_is_not_a_group() {
    let result = group_of_manifest_dir("crates/beacon");
    assert!(result.is_err(), "a flat crate path is not a group: {result:?}");
    let err = result.unwrap_err();
    assert!(err.contains("crates/beacon"), "{err}");
}

#[test]
fn metadata_keeps_normal_and_dev_edges_and_drops_build_edges() {
    let root = PathBuf::from("/ws");
    let packages = serde_json::json!([
        {
            "name": "cl-node",
            "manifest_path": "/ws/crates/bn/cl-node/Cargo.toml",
            "dependencies": [
                {"name": "rvc", "path": "/ws/crates/vc/rvc", "kind": null},
                {"name": "beacon", "path": "/ws/crates/vc/beacon", "kind": "dev"},
                {"name": "signer-proto", "path": "/ws/crates/vc/signer-proto", "kind": "build"},
                {"name": "serde", "kind": null}
            ]
        },
        {
            "name": "rvc",
            "manifest_path": "/ws/crates/vc/rvc/Cargo.toml",
            "dependencies": []
        }
    ]);
    let deps = group_deps_from_metadata(&root, packages.as_array().unwrap()).unwrap();
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert!(deps.iter().any(|dep| dep.to == "rvc" && dep.kind == DepKind::Normal));
    assert!(deps.iter().any(|dep| dep.to == "beacon" && dep.kind == DepKind::Dev));
    assert!(deps.iter().all(|dep| dep.to != "signer-proto"), "{deps:?}");
    let text = group_layer_violations(&deps).join("\n");
    assert!(text.contains("normal") && text.contains("dev"), "{text}");
}

#[test]
fn vc_layer_rules_apply_only_to_the_validator_client() {
    assert!(rvc_architecture_tests::vc_layer_rules_apply(Product::ValidatorClient));
    assert!(!rvc_architecture_tests::vc_layer_rules_apply(Product::BeaconNode));
    assert!(!rvc_architecture_tests::vc_layer_rules_apply(Product::Shared));
    assert!(!rvc_architecture_tests::vc_layer_rules_apply(Product::Tool));
}

#[test]
fn engine_api_depends_on_consensus_types_in_common() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    assert!(
        deps.iter().any(|dep| {
            dep.from == "engine-api"
                && dep.to == "consensus-types"
                && dep.from_group == Group::Bn
                && dep.to_group == Group::Common
                && dep.kind == DepKind::Normal
        }),
        "engine-api must depend on consensus-types in common: {deps:?}"
    );
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn p2p_wire_depends_on_common_crates_only() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    assert!(
        deps.iter().any(|dep| {
            dep.from == "p2p-wire"
                && dep.to == "consensus-types"
                && dep.from_group == Group::Bn
                && dep.to_group == Group::Common
                && dep.kind == DepKind::Normal
        }),
        "p2p-wire must depend on consensus-types in common: {deps:?}"
    );
    assert!(
        deps.iter().any(|dep| {
            dep.from == "p2p-wire"
                && dep.to == "network-config"
                && dep.from_group == Group::Bn
                && dep.to_group == Group::Common
                && dep.kind == DepKind::Normal
        }),
        "p2p-wire must depend on network-config in common: {deps:?}"
    );
    assert!(
        deps.iter().all(|dep| dep.from != "p2p-wire" || dep.to_group != Group::Vc),
        "p2p-wire must not depend on a vc crate: {deps:?}"
    );
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_chain_columns_depends_on_store_schema_in_bn() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    assert!(
        deps.iter().any(|dep| {
            dep.from == "cl-chain-columns"
                && dep.to == "store-schema"
                && dep.from_group == Group::Bn
                && dep.to_group == Group::Bn
                && dep.kind == DepKind::Normal
        }),
        "cl-chain-columns must depend on store-schema in bn: {deps:?}"
    );
    assert!(
        deps.iter().all(|dep| dep.from != "cl-chain-columns" || dep.to_group != Group::Vc),
        "cl-chain-columns must not depend on a vc crate: {deps:?}"
    );
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn store_schema_depends_on_consensus_types_in_common() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    assert!(
        deps.iter().any(|dep| {
            dep.from == "store-schema"
                && dep.to == "consensus-types"
                && dep.from_group == Group::Bn
                && dep.to_group == Group::Common
                && dep.kind == DepKind::Normal
        }),
        "store-schema must depend on consensus-types in common: {deps:?}"
    );
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_verify_cache_is_a_bn_leaf_with_dev_edges_in_common_and_bn() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-verify-cache").collect();
    assert!(
        mine.iter().all(|dep| dep.kind == DepKind::Dev),
        "cl-verify-cache normal dependencies must not be workspace crates: {mine:?}"
    );
    for (to, group) in [
        ("consensus-types", Group::Common),
        ("crypto-bls", Group::Common),
        ("state-transition", Group::Bn),
    ] {
        assert!(
            mine.iter()
                .any(|dep| { dep.to == to && dep.to_group == group && dep.kind == DepKind::Dev }),
            "cl-verify-cache must dev-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
}

#[test]
fn node_key_is_a_bn_leaf() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "node-key");
    assert!(node.is_some(), "node-key must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/node-key/Cargo.toml"),
        "node-key must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    assert!(
        deps.iter().all(|dep| dep.from != "node-key"),
        "node-key must not depend on a workspace crate: {deps:?}"
    );
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn ipc_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "ipc").collect();
    for (to, group) in [
        ("ethswarm-proto", Group::Bn),
        ("consensus-types", Group::Common),
        ("network-config", Group::Common),
    ] {
        assert!(
            mine.iter().any(|dep| {
                dep.to == to && dep.to_group == group && dep.kind == DepKind::Normal
            }),
            "ipc must depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "ipc" && dep.kind == DepKind::Dev),
        "ipc must dev-depend on itself for the testkit feature: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn fork_choice_depends_on_bn_common_and_tools_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "fork-choice").collect();
    for (to, group, kind) in [
        ("consensus-types", Group::Common, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Dev),
        ("network-config", Group::Common, DepKind::Dev),
        ("testkit", Group::Tools, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "fork-choice must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "fork-choice" && dep.kind == DepKind::Dev),
        "fork-choice must dev-depend on itself for the testing feature: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_verify_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-verify").collect();
    for (to, group) in [
        ("cl-verify-cache", Group::Bn),
        ("crypto-kzg", Group::Bn),
        ("ethswarm-proto", Group::Bn),
        ("ipc", Group::Bn),
        ("svc-runtime", Group::Bn),
        ("network-config", Group::Common),
    ] {
        assert!(
            mine.iter().any(|dep| {
                dep.to == to && dep.to_group == group && dep.kind == DepKind::Normal
            }),
            "cl-verify must depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "cl-verify" && dep.kind == DepKind::Dev),
        "cl-verify must dev-depend on itself for test-backends: {mine:?}"
    );
    assert!(
        mine.iter().any(|dep| dep.to == "ipc" && dep.kind == DepKind::Dev),
        "cl-verify must dev-depend on ipc for the testkit feature: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn testkit_is_tools_and_depends_on_bn_and_common() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "testkit");
    assert!(node.is_some(), "testkit must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/tools/testkit/Cargo.toml"),
        "testkit must live in crates/tools, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "testkit").collect();
    for (to, group) in [
        ("consensus-types", Group::Common),
        ("network-config", Group::Common),
        ("crypto-bls", Group::Common),
        ("p2p-wire", Group::Bn),
        ("engine-api", Group::Bn),
        ("ipc", Group::Bn),
        ("ethswarm-proto", Group::Bn),
        ("state-transition", Group::Bn),
    ] {
        assert!(
            mine.iter().any(|dep| {
                dep.to == to && dep.to_group == group && dep.kind == DepKind::Normal
            }),
            "testkit must depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "testkit" && dep.kind == DepKind::Dev),
        "testkit must dev-depend on itself: {mine:?}"
    );
    assert!(
        mine.iter().any(|dep| dep.to == "state-transition" && dep.kind == DepKind::Dev),
        "testkit must dev-depend on state-transition for the testing feature: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc || dep.to == "rvc-crypto"), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_engine_depends_on_bn_and_tools_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-engine");
    assert!(node.is_some(), "cl-engine must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-engine/Cargo.toml"),
        "cl-engine must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-engine").collect();
    for (to, group, kind) in [
        ("engine-api", Group::Bn, DepKind::Normal),
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("cl-node", Group::Bn, DepKind::Dev),
        ("testkit", Group::Tools, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-engine must depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "cl-engine" && dep.kind == DepKind::Dev),
        "cl-engine must dev-depend on itself for test-support: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

/// `cl-engine/test-support` has a session with no EL, so no release build may have it.
#[test]
fn only_a_dev_dependency_turns_on_the_test_support_of_cl_engine() {
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let has = |list: &serde_json::Value, wanted: &str| {
        list.as_array().expect("a list").iter().any(|item| item == wanted)
    };
    let (mut dev, mut faults) = (0, Vec::new());
    for package in packages {
        let name = package["name"].as_str().expect("name");
        let mut forwards = Vec::new();
        for dep in package["dependencies"].as_array().expect("dependencies") {
            if dep["name"] != "cl-engine" {
                continue;
            }
            if dep["kind"] == "dev" {
                dev += usize::from(has(&dep["features"], "test-support"));
                continue;
            }
            if has(&dep["features"], "test-support") {
                faults.push(format!("{name}: a dependency"));
            }
            let key = dep["rename"].as_str().unwrap_or("cl-engine");
            forwards.extend(["/", "?/"].map(|sep| format!("{key}{sep}test-support")));
        }
        if name == "cl-engine" {
            forwards.push("test-support".to_string());
        }
        for (feature, enables) in package["features"].as_object().expect("features") {
            if forwards.iter().any(|forward| has(enables, forward)) {
                faults.push(format!("{name}: the feature {feature}"));
            }
        }
    }
    assert!(faults.is_empty(), "{faults:?}");
    assert_ne!(dev, 0, "no test uses the feature, or it has another name");
}

#[test]
fn gossip_validation_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "gossip-validation").collect();
    for (to, group, kind) in [
        ("consensus-types", Group::Common, DepKind::Normal),
        ("fork-choice", Group::Bn, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "gossip-validation must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn spec_tests_is_tools_and_depends_on_bn_and_common() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "spec-tests");
    assert!(node.is_some(), "spec-tests must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/tools/spec-tests/Cargo.toml"),
        "spec-tests must live in crates/tools, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "spec-tests").collect();
    for (to, group, kind) in [
        ("consensus-types", Group::Common, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("crypto-bls", Group::Common, DepKind::Normal),
        ("crypto-kzg", Group::Bn, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Dev),
        ("fork-choice", Group::Bn, DepKind::Normal),
        ("gossip-validation", Group::Bn, DepKind::Normal),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "spec-tests must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn svc_runtime_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "svc-runtime");
    assert!(node.is_some(), "svc-runtime must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/svc-runtime/Cargo.toml"),
        "svc-runtime must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "svc-runtime").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "svc-runtime must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_discv5_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-discv5");
    assert!(node.is_some(), "cl-discv5 must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-discv5/Cargo.toml"),
        "cl-discv5 must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-discv5").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("p2p-wire", Group::Bn, DepKind::Normal),
        ("consensus-types", Group::Common, DepKind::Normal),
        ("node-key", Group::Bn, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Dev),
        ("svc-runtime", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-discv5 must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "cl-discv5" && dep.kind == DepKind::Dev),
        "cl-discv5 must dev-depend on itself for test-config: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_sync_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-sync");
    assert!(node.is_some(), "cl-sync must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-sync/Cargo.toml"),
        "cl-sync must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-sync").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("consensus-types", Group::Common, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-sync must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn ci_checks_is_tools_and_has_no_workspace_path_dependency() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "ci-checks");
    assert!(node.is_some(), "ci-checks must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/tools/ci-checks/Cargo.toml"),
        "ci-checks must live in crates/tools, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "ci-checks").collect();
    assert!(mine.is_empty(), "ci-checks must have no workspace path dependency: {mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_chain_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-chain");
    assert!(node.is_some(), "cl-chain must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-chain/Cargo.toml"),
        "cl-chain must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-chain").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("crypto-bls", Group::Common, DepKind::Normal),
        ("cl-chain-columns", Group::Bn, DepKind::Normal),
        ("store-schema", Group::Bn, DepKind::Normal),
        ("consensus-types", Group::Common, DepKind::Normal),
        ("state-transition", Group::Bn, DepKind::Normal),
        ("engine-api", Group::Bn, DepKind::Normal),
        ("fork-choice", Group::Bn, DepKind::Normal),
        ("gossip-validation", Group::Bn, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("store-schema", Group::Bn, DepKind::Dev),
        ("ipc", Group::Bn, DepKind::Dev),
        ("svc-runtime", Group::Bn, DepKind::Dev),
        ("cl-chain-columns", Group::Bn, DepKind::Dev),
        ("cl-discv5", Group::Bn, DepKind::Dev),
        ("p2p-wire", Group::Bn, DepKind::Dev),
        ("cl-verify", Group::Bn, DepKind::Dev),
        ("crypto-kzg", Group::Bn, DepKind::Dev),
        ("fork-choice", Group::Bn, DepKind::Dev),
        ("testkit", Group::Tools, DepKind::Dev),
        ("cl-engine", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-chain must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(
        mine.iter().any(|dep| dep.to == "cl-chain" && dep.kind == DepKind::Dev),
        "cl-chain must dev-depend on itself for test-config and test-hooks: {mine:?}"
    );
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_store_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-store");
    assert!(node.is_some(), "cl-store must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-store/Cargo.toml"),
        "cl-store must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-store").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("store-schema", Group::Bn, DepKind::Normal),
        ("cl-chain-columns", Group::Bn, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("cl-chain", Group::Bn, DepKind::Dev),
        ("ipc", Group::Bn, DepKind::Dev),
        ("store-schema", Group::Bn, DepKind::Dev),
        ("network-config", Group::Common, DepKind::Dev),
        ("consensus-types", Group::Common, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-store must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_api_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-api");
    assert!(node.is_some(), "cl-api must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-api/Cargo.toml"),
        "cl-api must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-api").collect();
    for (to, group, kind) in [
        ("beacon-api-types", Group::Common, DepKind::Normal),
        ("consensus-types", Group::Common, DepKind::Normal),
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("cl-chain", Group::Bn, DepKind::Dev),
        ("consensus-types", Group::Common, DepKind::Dev),
        ("ipc", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-api must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn cl_p2p_depends_on_bn_and_common_and_not_on_vc() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let node = packages.iter().find(|pkg| pkg["name"] == "cl-p2p");
    assert!(node.is_some(), "cl-p2p must be a workspace package");
    let manifest = node.unwrap()["manifest_path"].as_str().expect("manifest_path");
    let rel =
        manifest.strip_prefix(root.to_str().unwrap_or("")).unwrap_or(manifest).replace('\\', "/");
    assert!(
        rel.contains("crates/bn/cl-p2p/Cargo.toml"),
        "cl-p2p must live in crates/bn, got {manifest}"
    );
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let mine: Vec<_> = deps.iter().filter(|dep| dep.from == "cl-p2p").collect();
    for (to, group, kind) in [
        ("ethswarm-proto", Group::Bn, DepKind::Normal),
        ("ipc", Group::Bn, DepKind::Normal),
        ("p2p-wire", Group::Bn, DepKind::Normal),
        ("svc-runtime", Group::Bn, DepKind::Normal),
        ("node-key", Group::Bn, DepKind::Normal),
        ("consensus-types", Group::Common, DepKind::Normal),
        ("network-config", Group::Common, DepKind::Normal),
        ("cl-chain", Group::Bn, DepKind::Dev),
        ("cl-chain-columns", Group::Bn, DepKind::Dev),
        ("cl-store", Group::Bn, DepKind::Dev),
        ("store-schema", Group::Bn, DepKind::Dev),
        ("ipc", Group::Bn, DepKind::Dev),
        ("p2p-wire", Group::Bn, DepKind::Dev),
        ("svc-runtime", Group::Bn, DepKind::Dev),
    ] {
        assert!(
            mine.iter().any(|dep| dep.to == to && dep.to_group == group && dep.kind == kind),
            "cl-p2p must {kind:?}-depend on {to}: {mine:?}"
        );
    }
    assert!(mine.iter().all(|dep| dep.to_group != Group::Vc), "{mine:?}");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn the_workspace_obeys_the_group_layer_rule() {
    let root = rvc_architecture_tests::workspace_root();
    let metadata = rvc_architecture_tests::load_cargo_metadata();
    let packages = metadata["packages"].as_array().expect("packages");
    let deps = group_deps_from_metadata(&root, packages).expect("group edges");
    let violations = group_layer_violations(&deps);
    assert!(violations.is_empty(), "{violations:?}");
    assert!(deps.iter().any(|dep| dep.from_group == Group::Vc), "{deps:?}");
    assert!(deps.iter().any(|dep| dep.from_group == Group::Tools), "{deps:?}");
    assert!(deps.iter().any(|dep| dep.kind == DepKind::Dev), "{deps:?}");
    let err = group_of_manifest_dir("crates/beacon").unwrap_err();
    assert!(err.contains("crates/beacon"), "{err}");
}

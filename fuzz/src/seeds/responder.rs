//! The `responder` seeds: for each protocol, a request that the fixture chain answers, from each
//! kind of source, and its stream cut short and with a byte after it; and the requests that the
//! checks before a lookup refuse.

use super::{cat, Seed};
use crate::{responder_selector, BACKENDS};
use cl_p2p::testkit::serve::{block_root, column_root, FIRST_SLOT};
use consensus_types::primitives::Root;
use p2p_wire::rpc::codec::encode_request;
use p2p_wire::rpc::messages::{
    BlocksByHeadV1Request, BlocksByRangeV2Request, BlocksByRootV2Request,
    DataColumnsByRangeV1Request, DataColumnsByRootIdentifier, DataColumnsByRootV1Request,
    EnvelopesByRangeV1Request, EnvelopesByRootV1Request, Goodbye, Ping,
};
use p2p_wire::rpc::protocols::{Protocol, Request};
use p2p_wire::testkit;

pub fn all(seeds: &mut Vec<Seed>) {
    let mut done: Vec<Protocol> = Vec::new();
    for (name, request) in requests() {
        let protocol = request.protocol();
        let wire = encode_request(&request).expect("a request within its bound");
        let mut add = |name: String, backend: u8, wire: &[u8]| {
            seeds.push(Seed {
                target: "responder",
                slow: false,
                name,
                bytes: cat(&[&[responder_selector(protocol, backend)], wire]),
            });
        };
        add(name.to_owned(), 0, &wire);
        if done.contains(&protocol) {
            continue;
        }
        done.push(protocol);
        add(format!("{name}-trailing-byte"), 0, &cat(&[&wire, &[0]]));
        if let Some((_, cut)) = wire.split_last() {
            add(format!("{name}-truncated"), 0, cut);
        }
        if protocol.is_blocks() || protocol.is_columns() || protocol.is_envelopes() {
            for (backend, kind) in (1u8..).zip(&BACKENDS[1..]) {
                let kind = format!("{kind:?}").to_lowercase();
                add(format!("{name}-{kind}"), backend, &wire);
            }
        }
    }
}

/// The requests by name, the first of each protocol one with a whole answer.
fn requests() -> Vec<(&'static str, Request)> {
    let blocks = |start_slot, count, step| {
        Request::BlocksByRange(BlocksByRangeV2Request {
            start_slot,
            count,
            step,
        })
    };
    let blocks_by_root = |slots: &[u64]| {
        let roots: Vec<Root> = slots.iter().map(|s| block_root(*s).into()).collect();
        Request::BlocksByRoot(BlocksByRootV2Request(roots.try_into().expect("few roots")))
    };
    let envelope_roots: Vec<Root> = [70, 64, 63].map(|s| block_root(s).into()).to_vec();
    let columns = |start_slot, count, columns: &[u64]| {
        Request::DataColumnsByRange(DataColumnsByRangeV1Request {
            start_slot,
            count,
            columns: columns.to_vec().try_into().expect("few columns"),
        })
    };
    let ids: Vec<_> = [(62, vec![1]), (65, vec![2, 3])]
        .map(|(slot, columns)| DataColumnsByRootIdentifier {
            block_root: column_root(slot).into(),
            columns: columns.try_into().expect("few columns"),
        })
        .to_vec();
    vec![
        ("status", Request::Status(testkit::status())),
        ("metadata", Request::MetaData),
        ("ping", Request::Ping(Ping(9))),
        ("goodbye", Request::Goodbye(Goodbye(1))),
        ("blocks-range", blocks(62, 7, 1)),
        ("blocks-range-past-the-head", blocks(70, 128, 1)),
        ("blocks-range-step-0", blocks(62, 2, 0)),
        ("blocks-range-below-the-floor", blocks(FIRST_SLOT - 1, 2, 1)),
        (
            "blocks-head",
            Request::BlocksByHead(BlocksByHeadV1Request {
                beacon_root: block_root(66).into(),
                count: 4,
            }),
        ),
        ("blocks-root", blocks_by_root(&[70, 40, 90])),
        ("blocks-root-no-root", blocks_by_root(&[])),
        (
            "envelopes-range",
            Request::EnvelopesByRange(EnvelopesByRangeV1Request {
                start_slot: 60,
                count: 9,
            }),
        ),
        (
            "envelopes-root",
            Request::EnvelopesByRoot(EnvelopesByRootV1Request(
                envelope_roots.try_into().expect("few roots"),
            )),
        ),
        ("columns-range", columns(63, 2, &[0, 127])),
        ("columns-range-index-128", columns(64, 1, &[128])),
        (
            "columns-root",
            Request::DataColumnsByRoot(DataColumnsByRootV1Request(
                ids.try_into().expect("few identifiers"),
            )),
        ),
    ]
}

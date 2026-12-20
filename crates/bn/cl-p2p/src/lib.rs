//! `cl-p2p`: the node's libp2p side, and `ethswarm.p2p.v1` (outbound peer requests and peer
//! scoring).
//!
//! [`service`] is the `cl-p2p` process that `ethswarm-p2p.service` runs: the swarm,
//! cl-chain's Status, columns and custody subscriptions over its socket, cl-discv5's peers, the
//! Goodbye ledger's feed and `/metrics`. [`service::network::NetworkServer`] serves
//! `ethswarm.p2p.v1` on its socket: `RequestDataColumnsByRoot`, `RequestDataColumnsByRange`,
//! `RequestBlocksByRoot`,
//! `RequestBlocksByRange`, `RequestPayloadEnvelopesByRoot`, `RequestPayloadEnvelopesByRange`,
//! `ListPeers`, `ReportPeer`,
//! `ConfirmDataColumns`, `DisconnectPeer`, and for cl-api `GetNodeIdentity` and `ListNodePeers`. Every other RPC is a
//! stub that runs the `ipc` contract layer and then answers `UNIMPLEMENTED`. `RequestPayloadEnvelopesByRoot` dials
//! `execution_payload_envelopes_by_root/1`. `RequestPayloadEnvelopesByRange` dials
//! `execution_payload_envelopes_by_range/1`. `RequestDataColumnsByRange` dials
//! `data_column_sidecars_by_range/1`. The service listens for either envelope id
//! with a store, unless `serve_envelopes` is false.
//! `tests/contract.rs` runs the
//! contract suite against it, in process and over a Unix socket.
//!
//! [`rpc`] is req/resp over libp2p `request_response`: the codec (both halves, deadlines
//! inside) and the probe's control protocols ([`rpc::inbound::Control`]: Status, MetaData,
//! Ping, Goodbye, and the custody columns served by range and by root from cl-chain). [`m2a_session`] is the pinned-peer session the `m2a-session` binary runs,
//! [`transport`] the TCP muxers (yamux first, then mplex under its stream, buffer and
//! per-connection caps) and the probe swarm over them ([`transport::build_swarm`], with
//! [`behaviour`]), and [`identity`] the service's node key from its systemd credential.
//! [`gossip`] is the gossipsub, which forwards what cl-chain ACCEPTs, and nothing in
//! `devnet-probe`, which has no cl-chain; [`custody`] subscribes it to exactly the custody column subnets cl-chain names.
//! [`enr_text`] reads one field of a textual node record.
//! [`peers`] records what the probe learns of its peers: the Goodbye ledger
//! ([`peers::manager::GoodbyeLedger`]), reason-3 Goodbyes from Status-valid peers per hour,
//! and the DA candidate cooldown ([`peers::manager::DaCandidates`]). It
//! also sets how gossipsub scores them ([`peers::scoring`]), and holds the banned peers
//! ([`peers::bans`]), which [`persist`] keeps across a restart, with the peer DB.
//! [`chain_link`] is the AC8 grace while chain.v1 is down.

pub mod behaviour;
pub mod chain_link;
pub mod custody;
pub mod enr_text;
pub mod fetch;
pub mod gossip;
pub mod identity;
pub mod m2a_session;
pub mod peer_caps;
pub mod peers;
pub mod persist;
pub mod rpc;
pub mod service;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod transport;

// build.rs's checkout and environment rules, compiled here only to run their tests.
#[cfg(test)]
#[path = "../build_support.rs"]
mod build_support;

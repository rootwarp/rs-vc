//! `cl-api`: the Beacon API front end. It serves the beacon-APIs HTTP routes (beacon-APIs
//! `01e99a6`) and `ethswarm.api.v1` (health over gRPC).
//!
//! - [`server`]: the HTTP core. It holds the loopback-only bind, the beacon-APIs error body,
//!   content negotiation, `Eth-Consensus-Version` and the router.
//! - [`node_state`]: what `node/health` and `node/syncing` report. That is cl-chain's chain
//!   status, polled over chain.v1 `ImportService.GetChainStatus`, set against the wall clock.
//! - [`health`]: `ethswarm.api.v1`, `GetHealth`.
//! - [`network`]: what `node/{identity,peers,peer_count}` report: cl-p2p's node identity and peer
//!   list, checked against the contract, with one call for many requests.
//! - [`routes`]: `node/{health,syncing,version,identity,peers,peer_count}`, `config/{spec,fork_schedule,deposit_contract}`,
//!   `beacon/{genesis,headers,blocks/{block_id}/root,v2 blocks,states}`,
//!   `validator/{prepare_beacon_proposer,beacon_committee_subscriptions}`, and
//!   `debug/beacon/states/{state_id}` as SSZ. Every other debug route stays off.
//! - [`limits`]: global and per-client request concurrency (429) and the state/validator cost
//!   budgets. A refused request never returns a partial body.
//! - [`sse`]: `/eth/v1/events`, cl-chain's chain.v1 events as the beacon-APIs event stream, one
//!   subscription shared by every client.
//! - [`service`]: the process. It reads the config's `[api]` table, serves the gRPC service on
//!   its socket and the Beacon API on HTTP, and runs the poller and the events subscription.
//!
//! `tests/contract.rs` runs the contract suite of `ipc` against the gRPC service, in process and over
//! a Unix socket.

pub mod health;
pub mod limits;
pub mod network;
pub mod node_state;
pub mod routes;
pub mod server;
pub mod service;
pub mod sse;

#[cfg(test)]
mod openapi;
#[cfg(test)]
mod stored_state;
#[cfg(test)]
mod testing;

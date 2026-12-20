//! The ipc contract suite against `cl-api`: every rule in process and over a Unix socket.

use cl_api::health::ApiServer;
use cl_api::node_state::{NodeState, SlotClock};
use cl_api::sse::EventHub;
use ipc::testkit::{Server, Target};
use ipc::Link;

fn target(link: Link) -> Target {
    let node = NodeState::new(SlotClock::new(0, 12_000));
    let routes = ApiServer::new(node, EventHub::new(), None).routes();
    Target::new("ethswarm.api.v1", Server::new(routes), link)
}

ipc::contract_suite!(target);

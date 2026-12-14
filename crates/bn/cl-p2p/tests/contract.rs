//! The ipc contract suite against `cl-p2p`: every rule in process and over a Unix socket.

use cl_p2p::service::network::NetworkServer;
use consensus_types::Minimal;
use ipc::testkit::{probe, Server, Target};
use ipc::Link;

fn target(link: Link) -> Target {
    let (server, _) = NetworkServer::<Minimal>::new(link.clone());
    let routes = tonic::service::Routes::new(server.into_service());
    Target::new("ethswarm.p2p.v1", Server::new(routes), link)
        .with_probe(probe::p2p_request_blocks_by_range())
}

ipc::contract_suite!(target);

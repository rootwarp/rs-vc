//! The ipc contract suite against `cl-sync`: every rule in process and over a Unix socket.

use ipc::testkit::{Server, Target};
use ipc::Link;

fn target(link: Link) -> Target {
    let routes = cl_sync::server::SyncServer.routes();
    Target::new("ethswarm.sync.v1", Server::new(routes), link)
}

ipc::contract_suite!(target);

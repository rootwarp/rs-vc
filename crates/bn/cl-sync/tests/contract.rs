//! The ipc contract suite against `cl-sync`: every rule in process and over a Unix socket.

use cl_sync::server::SyncServer;
use cl_sync::sync_loop::not_started;
use ipc::testkit::{Server, Target};
use ipc::Link;
use std::sync::Arc;
use tokio::sync::watch;

fn target(link: Link) -> Target {
    let (_, progress) = watch::channel(not_started());
    let routes = SyncServer::new(progress, Arc::default()).routes();
    Target::new("ethswarm.sync.v1", Server::new(routes), link)
}

ipc::contract_suite!(target);

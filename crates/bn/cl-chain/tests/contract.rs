//! The ipc contract suite against `cl-chain`: every rule in process and over a Unix socket. Once
//! with each service a stub, and once with `ImportService` served by a chain core.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use ipc::testkit::{probe, Server, Target};
use ipc::Link;

fn target(link: Link) -> Target {
    let routes = cl_chain::ChainStub::new(link.clone()).routes();
    Target::new("ethswarm.chain.v1", Server::new(routes), link)
        .with_probe(probe::chain_import_batch())
        .with_unary_probe(probe::chain_submit())
}

ipc::contract_suite!(target);

mod import_service {
    use super::support::{fixture, Answer, FakeVerify, QUEUE};
    use super::{probe, Link, Server, Target};
    use cl_chain::core::queue;
    use cl_chain::import::service::ImportServer;
    use consensus_types::Minimal;
    use tokio::runtime::Handle;
    use tokio::sync::watch;

    fn target(link: Link) -> Target {
        let (core, items) = queue::<Minimal>(QUEUE);
        let verify = FakeVerify::new(Answer::Valid);
        // The thread ends with the server, which has the only sender.
        drop(
            fixture()
                .core
                .spawn(items, verify, Handle::current())
                .unwrap(),
        );
        let (stop, stopped) = watch::channel(false);
        let imports = ImportServer::new(link.clone(), core, stopped);
        let routes = cl_chain::ChainStub::new(link.clone()).routes_importing(imports);
        let metrics = link.clone();
        Target::new("ethswarm.chain.v1", Server::new(routes), link)
            .with_probe(probe::chain_import_batch())
            .with_unary_probe(probe::chain_submit())
            .with_violation_counter(move || {
                // The server stops once the sender is gone.
                let _keep = &stop;
                metrics.metrics().counts().contract_violations
            })
    }

    ipc::contract_suite!(target);
}

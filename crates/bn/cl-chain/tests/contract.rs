//! The ipc contract suite against `cl-chain`: every rule in process and over a Unix socket. Once
//! with each service a stub, once with `ImportService` served by a chain core, and for
//! `BootstrapStream` both as a stub and as the server that takes an anchor.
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

/// The same rules on `BootstrapStream`.
mod bootstrap {
    use super::{probe, Link, Server, Target};
    use cl_chain::core::queue;
    use cl_chain::import::bootstrap::{BootstrapError, InstallAnchor};
    use cl_chain::import::service::ImportServer;
    use consensus_types::Minimal;
    use ethswarm_proto::chain as pb;
    use std::sync::Arc;
    use tokio::sync::watch;

    /// No case of the suite is a whole anchor.
    struct Never;

    impl InstallAnchor for Never {
        fn install(&self, _: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError> {
            panic!("the suite sends no whole anchor");
        }
    }

    fn served(link: Link) -> Target {
        let (stop, stopped) = watch::channel(false);
        let (core, _) = queue::<Minimal>(1);
        let imports =
            ImportServer::new(link.clone(), core, stopped).with_anchor_install(Arc::new(Never));
        let routes = cl_chain::ChainStub::new(link.clone()).routes_importing(imports);
        let metrics = link.clone();
        target(link, routes).with_violation_counter(move || {
            // The server stops once the sender is gone.
            let _keep = &stop;
            metrics.metrics().counts().contract_violations
        })
    }

    fn stub(link: Link) -> Target {
        let routes = cl_chain::ChainStub::new(link.clone()).routes();
        target(link, routes)
    }

    fn target(link: Link, routes: tonic::service::Routes) -> Target {
        Target::new("ethswarm.chain.v1", Server::new(routes), link)
            .with_probe(probe::chain_bootstrap())
            .with_unary_probe(probe::chain_submit())
    }

    mod server {
        use super::served;
        ipc::contract_suite!(served);
    }

    mod stub_service {
        use super::stub;
        ipc::contract_suite!(stub);
    }
}

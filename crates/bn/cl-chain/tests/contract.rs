//! The ipc contract suite against `cl-chain`: every rule in process and over a Unix socket. Once
//! with each service a stub, once with `ImportService` and once with `QueryService` served by a chain
//! core, and for `BootstrapStream` both as a stub and as the server that takes an anchor.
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

mod query_service {
    use super::support::{anchored, fixture};
    use super::{probe, Link, Server, Target};
    use cl_chain::core::publish::Publisher;
    use cl_chain::events::ChainEvents;
    use cl_chain::persist::durable::PayloadStatus as Recorded;
    use cl_chain::query::QueryServer;
    use ethswarm_proto::chain::hot_state_id::Id;
    use ethswarm_proto::chain::query_service_client::QueryServiceClient;
    use ethswarm_proto::chain::{self as pb, HeadPayloadStatus};
    use fork_choice::PayloadStatus;
    use ipc::testkit::{fixture::v1_link, Mode};
    use tokio::sync::watch;
    use tonic::Code;

    fn target(link: Link) -> Target {
        let (publisher, views) = Publisher::new(ChainEvents::new(link.slots_per_epoch()));
        fixture().core.with_publisher(publisher).unwrap();
        let queries = QueryServer::new(link.clone(), views);
        let routes = cl_chain::ChainStub::new(link.clone())
            .serving_queries(queries)
            .routes();
        Target::new("ethswarm.chain.v1", Server::new(routes), link)
            .with_probe(probe::chain_import_batch())
            .with_unary_probe(probe::chain_submit())
    }

    ipc::contract_suite!(target);

    /// The summary of the head is the one of `get_head`, with the fork of its state. Another id is
    /// not served, no id is an invalid request, and a chain with no anchor gives no answer.
    #[tokio::test]
    async fn the_head_summary_equals_get_head() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [Mode::InProcess, Mode::over_uds(dir.path())] {
            let link = v1_link();
            let (publisher, views) = Publisher::new(ChainEvents::new(link.slots_per_epoch()));
            let core = anchored().core.with_publisher(publisher).unwrap();
            let store = core.fork_choice();
            let head = fork_choice::get_head(store).unwrap();
            let state = store.block_state(head.root).unwrap();
            assert_eq!(head.payload_status, PayloadStatus::Empty);

            let (tell, seen) = watch::channel(views.borrow().clone());
            let queries = QueryServer::new(link.clone(), seen);
            let chain = cl_chain::ChainStub::new(link).serving_queries(queries);
            let served = mode.connect(Server::new(chain.routes())).await;
            let mut client = QueryServiceClient::new(served.transport.clone());
            let mut ask = async |id: Option<Id>| {
                let state = Some(pb::HotStateId { id });
                let request = pb::GetStateSummaryRequest { state };
                client.get_state_summary(request).await
            };
            let named = |name: &str| Some(Id::Named(name.into()));
            let summary = ask(named("head")).await.unwrap().into_inner();
            assert_eq!(summary.block_root, head.root.to_vec(), "{}", mode.name());
            assert_eq!(summary.payload_status(), HeadPayloadStatus::Empty);
            assert_eq!(summary.slot, store.block(head.root).unwrap().slot);
            assert_eq!(
                summary.fork,
                Some(pb::StateFork {
                    previous_version: state.fork.previous_version.to_vec(),
                    current_version: state.fork.current_version.to_vec(),
                    epoch: state.fork.epoch,
                })
            );
            tell.send_modify(|view| {
                view.as_mut().unwrap().head.payload_status = Recorded::Full;
            });
            let summary = ask(named("head")).await.unwrap().into_inner();
            assert_eq!(summary.payload_status(), HeadPayloadStatus::Full);
            let refused = ask(named("justified")).await.unwrap_err();
            assert_eq!(refused.code(), Code::Unimplemented);
            let refused = ask(None).await.unwrap_err();
            assert_eq!(refused.code(), Code::InvalidArgument);

            tell.send_replace(None);
            let refused = ask(named("head")).await.unwrap_err();
            assert_eq!(refused.code(), Code::Unavailable);
        }
    }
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

        fn may_have_anchor(&self) -> bool {
            false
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

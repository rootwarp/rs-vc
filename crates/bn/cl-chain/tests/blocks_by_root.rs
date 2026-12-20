//! `P2pBlocks` against a scripted `p2p.v1` server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::fetch::{AnswerEnd, BlocksGot, BlocksQuery, P2pBlocks};
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::primitives::Root;
use ethswarm_proto::common::{Envelope, Error, ErrorCode, PayloadType};
use ethswarm_proto::p2p as pb;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::v1_link;
use ipc::testkit::{Mode, Server};
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use std::{future::Future, pin::Pin, time::Duration};
use tonic::service::Routes;
use tonic::{Request, Response, Status};
#[rustfmt::skip]
enum Script { Clean(Vec<u8>), Zero }
#[rustfmt::skip]
macro_rules! not_here {
    ($($rpc:ident($req:ident) -> $ans:ty;)*) => {$(
        fn $rpc<'a, 'b>(&'a self, _: Request<pb::$req>)
            -> Pin<Box<dyn Future<Output = Result<Response<$ans>, Status>> + Send + 'b>>
        where 'a: 'b, Self: 'b {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}
#[rustfmt::skip]
#[tonic::async_trait]
impl NetworkService for Script {
    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<pb::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream = StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream = StubStream<pb::RequestPayloadEnvelopesByRootResponse>;
    not_here! {
        list_peers(ListPeersRequest) -> pb::ListPeersResponse;
        request_blocks_by_range(RequestBlocksByRangeRequest) -> Self::RequestBlocksByRangeStream;
        request_data_columns_by_range(RequestDataColumnsByRangeRequest) -> Self::RequestDataColumnsByRangeStream;
        request_data_columns_by_root(RequestDataColumnsByRootRequest) -> Self::RequestDataColumnsByRootStream;
        request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest) -> Self::RequestPayloadEnvelopesByRangeStream;
        request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest) -> Self::RequestPayloadEnvelopesByRootStream;
        report_peer(ReportPeerRequest) -> pb::ReportPeerResponse;
        confirm_data_columns(ConfirmDataColumnsRequest) -> pb::ConfirmDataColumnsResponse;
        disconnect_peer(DisconnectPeerRequest) -> pb::DisconnectPeerResponse;
        get_node_identity(GetNodeIdentityRequest) -> pb::GetNodeIdentityResponse;
        list_node_peers(ListNodePeersRequest) -> pb::ListNodePeersResponse;
    }
    async fn request_blocks_by_root(
        &self, request: Request<pb::RequestBlocksByRootRequest>,
    ) -> Result<Response<Self::RequestBlocksByRootStream>, Status> {
        let link = v1_link();
        let request = request.into_inner();
        link.accept_hello_field(request.hello.as_ref()).map_err(|e| e.to_status())?;
        let (_, hello) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
        let slot = 272_640 * 32;
        let item = match self {
            Script::Clean(ssz) => Item::Chunk(Envelope {
                fork_digest: link.fork_digest_at_slot(slot).unwrap().to_vec(),
                slot, root: vec![1; 32], ssz: ssz.clone(), seq: 1,
                payload_type: PayloadType::SignedBeaconBlock as i32,
                ..Default::default()
            }),
            Script::Zero => Item::Error(Error {
                code: ErrorCode::Unspecified as i32, detail: String::new(),
            }),
        };
        let chunk = pb::ResponseChunk {
            peer: request.target.and_then(|target| target.peer), result: Some(item),
        };
        let body = pb::RequestBlocksByRootResponseBody { item: Some(chunk) };
        let frames = vec![
            Ok(pb::RequestBlocksByRootResponse::hello(hello)),
            Ok(pb::RequestBlocksByRootResponse::body(body)),
        ];
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }
}
#[rustfmt::skip]
async fn ask(script: Script) -> BlocksGot {
    let server = Mode::InProcess.connect(Server::new(Routes::new(
        NetworkServiceServer::new(script).max_encoding_message_size(16 << 20),
    ))).await;
    P2pBlocks::new(server.transport.clone(), v1_link()).by_roots(&BlocksQuery {
        roots: vec![Root::from([1u8; 32])], peer: Some("peer-a".into()), exclude: vec![], time: Duration::from_secs(1),
    }).await
}
#[tokio::test]
async fn a_clean_stream_is_done() {
    let ssz = vec![7, 7, 7, 7];
    let got = ask(Script::Clean(ssz.clone())).await;
    assert_eq!(got.end, AnswerEnd::Done);
    assert_eq!(got.peer.as_deref(), Some("peer-a"), "the peer of the query");
    assert_eq!(got.blocks.len(), 1);
    assert_eq!(got.blocks[0].ssz, ssz);
}
#[tokio::test]
async fn an_unspecified_error_is_a_contract_violation() {
    let got = ask(Script::Zero).await;
    assert_eq!(got.end, AnswerEnd::Invalid);
    assert!(got.blocks.is_empty());
}
#[tokio::test]
async fn a_block_over_4_mib_decodes() {
    let got = ask(Script::Clean(vec![9u8; MAX_PAYLOAD_SIZE])).await;
    assert_eq!(got.end, AnswerEnd::Done);
    assert_eq!(got.blocks.len(), 1);
    assert_eq!(got.blocks[0].ssz.len(), MAX_PAYLOAD_SIZE);
}

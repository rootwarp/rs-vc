//! `responder`: one raw request stream of a peer, answered by cl-p2p's responders over the fixture
//! chain of `cl_p2p::testkit::serve`.
//!
//! The first byte selects the protocol (its low four bits, an index into [`Protocol::ALL`] modulo
//! its length) and what the block and column sources do (the next two bits, [`BACKENDS`]). The rest
//! is the stream. The codec, the request checks, the rate limits, the responders and the response
//! writer are the production ones. The clock is paused, so a wait for a token takes no time.
//!
//! Each request gets an answer that a requester can read: at most as many chunks as the request
//! allows, or one error chunk. A malformed request gets `1: InvalidRequest`. The gate's
//! `-malloc_limit_mb` bounds each allocation.

use crate::E;
use cl_p2p::rpc::codec::read_response_chunks;
use cl_p2p::testkit::serve::{contexts, serve, Backend};
use futures::io::Cursor;
use p2p_wire::rpc::protocols::{Protocol, Request, ResponseChunk, ResultCode};

/// The source behaviours that the first byte selects.
pub const BACKENDS: [Backend; 3] = [Backend::Honest, Backend::Greedy, Backend::Failing];

/// The bits of the first byte that select the protocol.
const PROTOCOL_MASK: u8 = 0x0f;
const _: () = assert!(Protocol::ALL.len() <= PROTOCOL_MASK as usize + 1);

/// The first byte for `protocol` and the source behaviour `BACKENDS[backend]`.
pub fn responder_selector(protocol: Protocol, backend: u8) -> u8 {
    let index = Protocol::ALL.iter().position(|p| *p == protocol);
    let index = index.expect("a protocol of Protocol::ALL");
    u8::try_from(index).expect("under the mask") | (backend << 4)
}

/// `responder`: see the module docs. Returns the protocol, how many success chunks the answer has
/// and the code of its error chunk; `None` for an empty input.
pub fn responder(data: &[u8]) -> Option<(Protocol, usize, Option<ResultCode>)> {
    let (&selector, wire) = data.split_first()?;
    let protocol = Protocol::ALL[usize::from(selector & PROTOCOL_MASK) % Protocol::ALL.len()];
    let backend = BACKENDS[usize::from(selector >> 4) % BACKENDS.len()];
    // One runtime for each input: nothing of an answer stays for the next one.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a current-thread runtime with the time driver");
    let served = runtime
        .block_on(serve(protocol, wire, backend))
        .unwrap_or_else(|e| panic!("{protocol}: no whole answer: {e}"));
    let limit = served.request.as_ref().map(Request::max_response_chunks);
    // An error chunk can be the answer to a request that allows no chunk.
    let most = limit.unwrap_or(0).max(1);
    let mut response = Cursor::new(&served.response[..]);
    let chunks = runtime
        .block_on(read_response_chunks::<E, _>(
            &mut response,
            protocol,
            most,
            contexts(),
        ))
        .unwrap_or_else(|e| panic!("{protocol}: a requester cannot read the answer: {e}"));
    let error = chunks.iter().find_map(|chunk| match chunk {
        ResponseChunk::Error { code, .. } => Some(*code),
        ResponseChunk::Success(_) => None,
    });
    let successes = chunks.len() - usize::from(error.is_some());
    assert!(
        successes as u64 <= limit.unwrap_or(0),
        "{protocol}: {successes} chunks for a limit of {limit:?}"
    );
    if served.request.is_none() {
        let refused = Some(ResultCode::InvalidRequest);
        assert_eq!(error, refused, "{protocol}: a malformed request");
    }
    Some((protocol, successes, error))
}

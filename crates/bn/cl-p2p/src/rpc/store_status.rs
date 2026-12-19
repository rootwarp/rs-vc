//! The result code of a req/resp answer that a failed cl-store call (`ethswarm.store.v1`) ends.
//!
//! BeaconBlocksByRange's finalized half reads cl-store ([`super::blocks_ipc`], #146), and so
//! does the parent walk of `BeaconBlocksByHead` ([`super::blocks_head`], #230); a failed store
//! call is mapped through here. Only a range that starts below what cl-store has is
//! `3: ResourceUnavailable`: cl-store fails it `OUT_OF_RANGE`, with
//! `ERROR_CODE_RESOURCE_UNAVAILABLE` in the status details. A store with nothing stamped, or whose
//! env cannot be read now, is `UNAVAILABLE`. That says nothing about the blocks, and a peer can ban
//! a node for `3`, so it is `2: ServerError`.

use ethswarm_proto::common::ErrorCode;
use ipc::error::error_from_status;
use p2p_wire::rpc::protocols::ResultCode;
use tonic::{Code, Status};

/// The result code for a store call that failed with `status`: cl-store's own `OUT_OF_RANGE` (a
/// range below what it has) is `3: ResourceUnavailable`. Anything else is `2: ServerError`.
#[must_use]
pub fn store_result_code(status: &Status) -> ResultCode {
    let from_store = !status.details().is_empty();
    let error = error_from_status(status).code;
    if from_store
        && status.code() == Code::OutOfRange
        && error == ErrorCode::ResourceUnavailable as i32
    {
        ResultCode::ResourceUnavailable
    } else {
        ResultCode::ServerError
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethswarm_proto::common::ErrorCode;
    use ipc::error::{to_status, wire_error};
    use tonic::Code;

    /// A status as cl-store fails a call: `code`, with `error` in the details.
    fn store_status(code: Code, error: ErrorCode) -> Status {
        let details = to_status(&wire_error(error, "from cl-store"))
            .details()
            .to_vec();
        Status::with_details(code, "from cl-store", details.into())
    }

    /// cl-store's own `OUT_OF_RANGE` (a range below what it has) is `3: ResourceUnavailable`.
    /// Its other failures (`UNAVAILABLE` too: no stamp, or an env that cannot be read now), and a
    /// store call that failed without cl-store's answer, are `2: ServerError`.
    #[test]
    fn only_a_range_below_the_store_is_resource_unavailable() {
        assert_eq!(
            store_result_code(&store_status(
                Code::OutOfRange,
                ErrorCode::ResourceUnavailable
            )),
            ResultCode::ResourceUnavailable
        );
        for (code, error) in [
            (Code::Unavailable, ErrorCode::ResourceUnavailable),
            (Code::NotFound, ErrorCode::NotFound),
            (Code::DeadlineExceeded, ErrorCode::DeadlineExceeded),
            (Code::InvalidArgument, ErrorCode::Invalid),
            (Code::ResourceExhausted, ErrorCode::Overloaded),
        ] {
            assert_eq!(
                store_result_code(&store_status(code, error)),
                ResultCode::ServerError,
                "{code:?}"
            );
        }
        for status in [
            Status::unavailable("connection refused"),
            Status::out_of_range("not from cl-store"),
            Status::internal("store read failed"),
        ] {
            assert_eq!(
                store_result_code(&status),
                ResultCode::ServerError,
                "{status:?}"
            );
        }
    }
}

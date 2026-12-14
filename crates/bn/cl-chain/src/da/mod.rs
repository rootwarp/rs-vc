//! Data availability: what the node custodies ([`custody`]), and the fetch of those columns for
//! each block ([`fetch`]) from the peers of cl-p2p ([`source`]).

pub mod custody;
pub mod fetch;
pub mod source;

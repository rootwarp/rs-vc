//! cl-chain's side of `ethswarm.verify.v1`: cl-verify runs every BLS and KZG check, cl-chain
//! only calls it ([`client`]), asks it for the deposit verdicts of an import before the state
//! transition ([`deposits`]), and feeds it the keys of its finalized registries ([`key_feeds`], and
//! [`pubkey_feed`] for the frames of the builders).

pub mod client;
pub mod deposits;
pub mod key_feeds;
pub mod pubkey_feed;

//! Checkpoint sync anchor.
//!
//! [`fetch`] takes the operator's weak-subjectivity checkpoint, has two beacon API providers
//! run by different operators confirm it, then downloads the block and the post-block state by
//! root and refuses the anchor unless every root checks out (`gloas/fork-choice.md`, anchor rule:
//! `anchor_block.state_root == hash_tree_root(anchor_state)`).
//!
//! - [`cli`]: the `anchor-fetch` command line, fetch and `--check`.
//! - [`checks`]: the refusals of a bootstrap: network, fork digest, weak-subjectivity period.
//! - [`config`]: `anchor-fetch.toml`, two providers as `{name, operator, url}`.
//! - [`http`]: the hyper 1 + rustls client and the byte-capped quarantine download.
//! - [`outdir`]: the output directory and its quarantine, checked and held by descriptor.
//! - [`runlog`]: the JSON-lines run log and its verifier.
//! - [`ws`]: the operator's checkpoint, `block_root:epoch`.
//! - [`fetch`]: resolve, fetch, check, and write `anchor.json` (or, as [`fetch::check`], write
//!   nothing).

pub mod checks;
pub mod cli;
pub mod config;
pub mod fetch;
pub mod http;
pub mod outdir;
pub mod runlog;
pub mod ws;

#[cfg(test)]
mod refused;
#[cfg(test)]
mod testkit;

mod api;

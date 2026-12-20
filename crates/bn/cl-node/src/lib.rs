//! cl-node: the launcher of the eight services. It generates their systemd units ([`units`])
//! and, for containers without systemd, runs them as its children (`launch`, Linux). It holds
//! no state. It links no service crate (ADR-001) and no validator-client crate: everything it
//! knows about a service is in [`units::Service`]. It calls one service, cl-api (`GetHealth`), through
//! the contract crates. On request both run the validator client
//! (rvc, rvc-signer) too.

pub mod cli;
#[cfg(target_os = "linux")]
mod get_health;
#[cfg(target_os = "linux")]
pub mod launch;
pub mod log;
pub mod ready;
pub mod units;

//! Fulu and Gloas consensus containers on the pinned sigp SSZ crates.
//!
//! - [`preset`]: [`EthSpec`] with the [`Minimal`] and [`Mainnet`] presets.
//! - [`common`], [`fulu`], [`gloas`]: the containers, transcribed from consensus-specs
//!   v1.7.0-beta.4, including the data-column containers. Fulu is codec-only (no state
//!   transition).
//! - [`caps`] and [`codec`]: every untrusted decode is bounded by a per-type byte cap derived
//!   from the spec's `MAX_*` constants, checked before the SSZ decoder runs. The Gloas
//!   `DataColumnSidecar` cap also depends on the network's blob schedule ([`caps::NetworkCaps`]).
//! - [`das`]: the custody helpers (`get_custody_groups`, `compute_columns_for_custody_group`,
//!   `compute_subnet_for_data_column_sidecar`, `get_validators_custody_requirement`).
//! - [`forked`]: fork-dispatched enums; the fork comes from the object's slot.
//! - [`signing`]: `compute_domain`, `compute_signing_root`, `proposer_domain_at` and
//!   signature-set descriptions.

mod macros;

pub mod caps;
pub mod codec;
pub mod common;
pub mod das;
pub mod envelope;
pub mod forked;
pub mod fulu;
pub mod gloas;
pub mod preset;
pub mod primitives;
pub mod shuffling;
pub mod signing;

pub use network_config::{ForkName, ForkSchedule};
pub use preset::{EthSpec, Mainnet, Minimal};

//! rvc-block-service - Block proposal lifecycle orchestration.
//!
//! Orchestrates RANDAO reveal signing, block production, block signing,
//! and block publication through the beacon node API.

mod error;
mod metrics;
mod service;
mod traits;
mod types;
mod validation;

pub use beacon::{BuilderConfig, ProduceBlockResponse, RankedBlock, WireBody};
pub use error::BlockServiceError;
pub use metrics::{proposal_outcome, BlockServiceMetrics};
pub use service::{BlockProposalResult, BlockService};
pub use traits::{BeaconBlockClient, BuilderConfigProvider, ProduceDuty, ShapeConstraint};
pub use types::{BlockSelectionMode, CandidateShape, ProposalDeadlines};
pub use validation::ExpectedParents;

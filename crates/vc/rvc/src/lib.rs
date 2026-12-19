//! rvc - Rust Validator Client

#[cfg(all(feature = "test-utils", not(debug_assertions)))]
compile_error!(
    "The rvc test-utils feature is for test builds. Do not enable it in a build without debug \
     assertions."
);

pub mod background_tasks;
pub mod beacon_adapter;
pub mod bootstrap;
pub mod config;
pub mod deletion_denylist;
pub mod detection_marker;
#[cfg(unix)]
pub(crate) mod dir_handle;
pub mod index_resolver;
pub(crate) mod join_failure;
pub mod key_admission;
pub mod keymanager_adapters;
pub mod liveness_loop;

#[cfg(test)]
mod detection_stop;
pub mod metrics;
pub mod orchestrator;
pub mod pubkey_index;
pub mod quiesce;
pub mod slashing_monitor;
pub mod startup;
pub mod web3signer_keys;
pub(crate) mod window_record;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_metrics;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_net;

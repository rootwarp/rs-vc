//! consensus-spec-tests `tests/<preset>/gloas/fork/fork/pyspec_tests/<case>/`, run through
//! `state_transition::fork::upgrade_to_gloas`.
//!
//! Each case holds a Fulu `pre.ssz_snappy`, a Gloas `post.ssz_snappy`, `meta.yaml` and
//! `manifest.yaml`. The pre-state is already at the fork slot. The runner applies
//! `upgrade_to_gloas` and compares `hash_tree_root` with the post-state. Deposit verdicts
//! come from `crypto-bls` through [`StateKeys::inline_only`], because each deposit set
//! carries its key inline. A case can set `bls_setting: 2` to turn BLS off.
//!
//! The Gloas `transition` vectors start from a Fulu state before the fork epoch. They need
//! Fulu slot and epoch processing, and some also need Fulu blocks. This crate has no Fulu
//! state transition, so those cases stay skipped.

use crate::bls_backend::{backend_for, bls_context, bls_setting, StateKeys};
use crate::check::state_field_diff;
use crate::coverage::Reads;
use crate::fixture;
use crate::plan::Case;
use consensus_types::fulu::BeaconState as FuluBeaconState;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::Version;
use consensus_types::{Mainnet, Minimal};
use ssz::Decode;
use state_transition::fork::upgrade_to_gloas;
use state_transition::{state_root, Preset};
use std::path::Path;
use tree_hash::TreeHash;

/// Whether this runner takes `handler` of `fork` and `preset`.
pub fn supported(fork: &str, preset: &str, handler: &str) -> bool {
    fork == "gloas" && handler == "fork" && matches!(preset, "minimal" | "mainnet")
}

/// `GLOAS_FORK_VERSION` of `configs/minimal.yaml` and `configs/mainnet.yaml` at
/// v1.7.0-beta.4.
fn gloas_fork_version(preset: &str) -> Result<Version, String> {
    match preset {
        "minimal" => Ok([0x07, 0x00, 0x00, 0x01]),
        "mainnet" => Ok([0x07, 0x00, 0x00, 0x00]),
        other => Err(format!("no GLOAS_FORK_VERSION for preset {other}")),
    }
}

/// Runs one case. `Err` describes a failure.
pub fn run(reads: &Reads, case: &Case) -> Result<(), String> {
    match case.key.preset.as_str() {
        "minimal" => run_case::<Minimal>(reads, case),
        "mainnet" => run_case::<Mainnet>(reads, case),
        other => Err(format!("no fork runner for preset {other}")),
    }
}

fn run_case<E: Preset>(reads: &Reads, case: &Case) -> Result<(), String> {
    let file = |name: &str| case.file(name).ok_or_else(|| format!("case has no {name}"));
    let pre = decode_fulu::<E>(reads, file("pre.ssz_snappy")?)?;
    let post = decode_gloas::<E>(reads, file("post.ssz_snappy")?)?;
    let setting = bls_setting(reads, case)?;
    let keys = StateKeys::inline_only();
    let bls = bls_context(&case.key.preset, backend_for(setting, &keys))?;
    let version = gloas_fork_version(&case.key.preset)?;
    let mut state = upgrade_to_gloas(pre, version, bls.genesis_fork_version, bls.backend)
        .map_err(|e| format!("upgrade_to_gloas failed: {e}"))?;
    let got = state_root(&mut state).map_err(|e| format!("post-state root: {e}"))?;
    let want = post.tree_hash_root();
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "post-state root mismatch: got {got:x}, want {want:x}; fields that differ: {}",
            state_field_diff(&state, &post).join(", ")
        ))
    }
}

fn decode_fulu<E: Preset>(reads: &Reads, path: &Path) -> Result<FuluBeaconState<E>, String> {
    let bytes = fixture::ssz_snappy(reads, path)?;
    FuluBeaconState::<E>::from_ssz_bytes(&bytes).map_err(|e| format!("{}: {e:?}", path.display()))
}

fn decode_gloas<E: Preset>(reads: &Reads, path: &Path) -> Result<BeaconState<E>, String> {
    let bytes = fixture::ssz_snappy(reads, path)?;
    BeaconState::<E>::from_ssz_bytes(&bytes).map_err(|e| format!("{}: {e:?}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_selection() {
        assert!(supported("gloas", "minimal", "fork"));
        assert!(supported("gloas", "mainnet", "fork"));
        assert!(!supported("fulu", "minimal", "fork"));
        assert!(!supported("gloas", "general", "fork"));
        assert!(!supported("gloas", "minimal", "core"));
    }
}

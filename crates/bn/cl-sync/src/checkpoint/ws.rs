//! The operator's weak-subjectivity checkpoint, as `block_root:epoch_number`
//! (`phase0/weak-subjectivity.md`, "Weak Subjectivity Sync Procedure").
//!
//! It is the operator's trusted input: [`crate::checkpoint::fetch::run`] takes the anchor at
//! this checkpoint, and the two providers only confirm it. They never supply or replace it.

use crate::checkpoint::api::parse_root;
use consensus_types::primitives::{Epoch, Root};
use std::fmt;
use std::str::FromStr;

/// A checkpoint the operator trusts.
///
/// ```
/// use cl_sync::checkpoint::ws::WsCheckpoint;
///
/// let text = "0x8584188b86a9296932785cc2827b925f9deebacce6d72ad8d53171fa046b43d9:9544";
/// let ws: WsCheckpoint = text.parse().unwrap();
/// assert_eq!(ws.epoch, 9544);
/// assert_eq!(ws.to_string(), text);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsCheckpoint {
    /// `hash_tree_root` of the checkpoint block's message.
    pub root: Root,
    /// The checkpoint epoch: the block is the last one at or before this epoch's first slot.
    pub epoch: Epoch,
}

/// Why a text is not a [`WsCheckpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("want BLOCK_ROOT:EPOCH, 0x and 64 hex digits, a colon and a decimal epoch: {0}")]
pub struct WsCheckpointError(&'static str);

impl FromStr for WsCheckpoint {
    type Err = WsCheckpointError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (root, epoch) = text
            .split_once(':')
            .ok_or(WsCheckpointError("there is no colon"))?;
        let root = parse_root(root).ok_or(WsCheckpointError("the block root is malformed"))?;
        if root == Root::ZERO {
            return Err(WsCheckpointError("the block root is zero"));
        }
        // `u64::from_str` alone would take a leading `+`.
        if !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return Err(WsCheckpointError("the epoch is not a decimal number"));
        }
        let epoch = epoch
            .parse()
            .map_err(|_| WsCheckpointError("the epoch is empty or over 64 bits"))?;
        Ok(Self { root, epoch })
    }
}

impl fmt::Display for WsCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}",
            crate::checkpoint::fetch::root_hex(&self.root),
            self.epoch
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of `phase0/weak-subjectivity.md`.
    const SPEC_EXAMPLE: &str =
        "0x8584188b86a9296932785cc2827b925f9deebacce6d72ad8d53171fa046b43d9:9544";

    #[test]
    fn parses_the_spec_example() {
        let ws: WsCheckpoint = SPEC_EXAMPLE.parse().unwrap();
        assert_eq!(ws.epoch, 9544);
        assert_eq!((ws.root.0[0], ws.root.0[31]), (0x85, 0xd9));
        assert_eq!(ws.to_string(), SPEC_EXAMPLE);
    }

    #[test]
    fn refuses_a_malformed_checkpoint() {
        let (root, epoch) = SPEC_EXAMPLE.split_once(':').unwrap();
        for bad in [
            String::new(),
            ":".into(),
            root.into(),
            format!("{root}:"),
            format!(":{epoch}"),
            format!("{epoch}:{root}"),
            format!("{SPEC_EXAMPLE}:1"),
            format!("{}:{epoch}", &root[2..]),
            format!("{}:{epoch}", &root[..65]),
            format!("{root}0:{epoch}"),
            format!("0x{}:{epoch}", "g".repeat(64)),
            format!("0x{}:{epoch}", "0".repeat(64)),
            format!("{root}:+1"),
            format!("{root}:-1"),
            format!("{root}:0x10"),
            format!("{root}:1.5"),
            format!("{root}: 1"),
            format!(" {SPEC_EXAMPLE}"),
            format!("{SPEC_EXAMPLE}\n"),
            format!("{root}:18446744073709551616"),
        ] {
            let got = bad.parse::<WsCheckpoint>();
            assert!(got.is_err(), "{bad:?}: {got:?}");
        }
    }
}

//! Choice of the next peer for custody columns.
//!
//! The fetch asks one peer after the other. After the first request of a block, the next
//! peer should come from an IPv4 /24 or IPv6 /48 that has not yet served that block, when
//! such a peer is available ([`next_column_peer`]). ASN spread is a separate cap.

use crate::rpc::answer_bucket::{AnswerBucket, AnswerPrefixes};
use std::collections::HashSet;
use std::net::IpAddr;

/// One peer that can serve columns of a block.
#[derive(Clone, Debug)]
pub struct ColumnPeer {
    /// Peer id as a small integer, for tests.
    pub id: u64,
    /// Remote address.
    pub ip: IpAddr,
    /// Column indexes this peer holds.
    pub columns: HashSet<u64>,
}

/// The next peer that is not in `exclude`.
///
/// A peer whose subnet is not in `used` goes first. If every remaining peer shares a used
/// subnet, the first remaining peer is chosen.
#[must_use]
pub fn next_column_peer<'a>(
    peers: &'a [ColumnPeer],
    exclude: &HashSet<u64>,
    used: &HashSet<AnswerBucket>,
) -> Option<&'a ColumnPeer> {
    let open: Vec<_> = peers
        .iter()
        .filter(|peer| !exclude.contains(&peer.id))
        .collect();
    open.iter()
        .copied()
        .find(|peer| !used.contains(&subnet_of(peer.ip)))
        .or_else(|| open.first().copied())
}

/// The /24 or /48 of `ip`.
#[must_use]
pub fn subnet_of(ip: IpAddr) -> AnswerBucket {
    AnswerPrefixes::default().bucket(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    fn peer(id: u64, a: u8, b: u8, c: u8, d: u8, columns: &[u64]) -> ColumnPeer {
        ColumnPeer {
            id,
            ip: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            columns: columns.iter().copied().collect(),
        }
    }

    /// When two /24s can serve a block, the fetch must take columns from both.
    ///
    /// One /24 holds columns 1 and 2. Another /24 holds columns 3 and 4. A second peer of
    /// the first /24 also holds columns 1 and 2. The fetch must not take every column from
    /// the first /24.
    #[test]
    fn column_source_diversity() {
        let peers = [
            peer(1, 203, 0, 113, 1, &[1, 2]),
            peer(2, 203, 0, 113, 2, &[1, 2]),
            peer(3, 198, 51, 100, 1, &[3, 4]),
        ];
        let want: BTreeSet<u64> = [1, 2, 3, 4].into();
        let mut have = BTreeSet::new();
        let mut exclude = HashSet::new();
        let mut used = HashSet::new();
        let mut sources = HashSet::new();
        // Two requests: a pick that stays in the first /24 cannot finish the block.
        for _ in 0..2 {
            if have == want {
                break;
            }
            let Some(chosen) = next_column_peer(&peers, &exclude, &used) else {
                break;
            };
            exclude.insert(chosen.id);
            used.insert(subnet_of(chosen.ip));
            let brought: BTreeSet<_> = chosen
                .columns
                .iter()
                .copied()
                .filter(|column| want.contains(column))
                .collect();
            if !brought.is_empty() {
                sources.insert(subnet_of(chosen.ip));
                have.extend(brought);
            }
        }
        assert_eq!(
            have, want,
            "The fetch must collect every custody column of the block."
        );
        assert!(
            sources.len() >= 2,
            "When two /24s can serve the block, custody columns must come from at least two /24s. Got {}.",
            sources.len()
        );
    }
}

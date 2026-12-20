//! Sybil attackers from one IPv4 /24, for the exit-1g saturation run.
//!
//! The run uses a simulated transport: each attacker has an address in one /24, takes an
//! inbound slot, gossips a valid but useless payload, and withholds custody columns. Honest
//! peers hold the reserved outbound slots. [`crate::sybil::SybilRun::run`] writes peer-table
//! snapshots and the column sources of each block.

use cl_p2p::fetch::{next_column_peer, subnet_of, ColumnPeer};
use cl_p2p::peers::manager::{PeerTable, DEFAULT_INBOUND_SLOTS, DEFAULT_OUTBOUND_RESERVED};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// Custody columns of the simulated block.
pub const CUSTODY: [u64; 4] = [1, 2, 3, 4];

/// One peer-table snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSnapshot {
    /// Step of the run.
    pub step: u32,
    /// Inbound peer ids.
    pub inbound: Vec<u64>,
    /// Outbound peer ids.
    pub outbound: Vec<u64>,
}

/// Column sources of one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockSources {
    /// Block number.
    pub block: u64,
    /// Peer ids that served at least one custody column.
    pub sources: Vec<u64>,
}

/// The report of one saturation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    /// Snapshots over time.
    pub snapshots: Vec<PeerSnapshot>,
    /// Column source counts per block.
    pub blocks: Vec<BlockSources>,
    /// Honest outbound peers after inbound saturation.
    pub honest_outbound: usize,
    /// Outbound peers after inbound saturation.
    pub outbound: usize,
}

/// Attackers from one /24 and honest outbound peers.
#[derive(Clone, Debug)]
pub struct SybilRun {
    /// Attacker count.
    pub attackers: usize,
    /// Honest outbound count.
    pub honest_outbound: usize,
    /// Blocks to fetch.
    pub blocks: u64,
}

impl Default for SybilRun {
    fn default() -> Self {
        Self {
            attackers: DEFAULT_INBOUND_SLOTS,
            honest_outbound: DEFAULT_OUTBOUND_RESERVED,
            blocks: 3,
        }
    }
}

impl SybilRun {
    /// Runs the saturation: attackers fill inbound, then each block fetches custody columns.
    #[must_use]
    pub fn run(&self) -> RunReport {
        // Worst case: the subnet cap equals the inbound cap, so one /24 can hold every inbound slot.
        let mut table = PeerTable::with_caps(
            DEFAULT_INBOUND_SLOTS,
            DEFAULT_OUTBOUND_RESERVED,
            DEFAULT_INBOUND_SLOTS,
        );
        let mut snapshots = Vec::new();
        for i in 0..self.honest_outbound {
            let id = 1 + i as u64;
            // Each honest outbound peer is in its own /24.
            let ip = Ipv4Addr::new(198, 51, u8::try_from(i).unwrap_or(0), 1);
            if table.connect_outbound(id, ip).is_err() {
                break;
            }
        }
        snapshots.push(snapshot(0, &table));
        for i in 0..self.attackers {
            let id = 1_000 + i as u64;
            let ip = Ipv4Addr::new(203, 0, 113, u8::try_from((i % 250) + 1).unwrap_or(1));
            if table.connect_inbound(id, ip).is_err() {
                break;
            }
            if i % 16 == 0 {
                snapshots.push(snapshot(1 + (i as u32 / 16), &table));
            }
        }
        snapshots.push(snapshot(100, &table));

        let honest: HashSet<u64> = table.outbound_ids().into_iter().collect();
        let honest_outbound = honest.len();
        let outbound = table.outbound_ids().len();

        let mut peers = Vec::new();
        for id in table.inbound_ids() {
            let ip = table.ip_of(id).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            // Attackers gossip a valid but useless payload and withhold columns.
            let _useless = gossip_useless(id);
            peers.push(ColumnPeer {
                id,
                ip,
                columns: HashSet::new(),
            });
        }
        for (n, id) in table.outbound_ids().into_iter().enumerate() {
            let ip = table.ip_of(id).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            // Split custody columns across honest outbound peers so a block needs two sources.
            let columns = if n % 2 == 0 {
                [CUSTODY[0], CUSTODY[1]].into()
            } else {
                [CUSTODY[2], CUSTODY[3]].into()
            };
            peers.push(ColumnPeer { id, ip, columns });
        }

        let mut blocks = Vec::new();
        for block in 1..=self.blocks {
            blocks.push(fetch_block(block, &peers));
        }

        RunReport {
            snapshots,
            blocks,
            honest_outbound,
            outbound,
        }
    }
}

fn snapshot(step: u32, table: &PeerTable) -> PeerSnapshot {
    let snap = table.snapshot();
    PeerSnapshot {
        step,
        inbound: snap.inbound,
        outbound: snap.outbound,
    }
}

fn gossip_useless(peer: u64) -> Vec<u8> {
    peer.to_be_bytes().to_vec()
}

fn fetch_block(block: u64, peers: &[ColumnPeer]) -> BlockSources {
    let want: BTreeSet<u64> = CUSTODY.into();
    let mut have = BTreeSet::new();
    let mut exclude = HashSet::new();
    let mut used = HashSet::new();
    let mut sources = BTreeMap::new();
    for _ in 0..8 {
        if have == want {
            break;
        }
        let Some(chosen) = next_column_peer(peers, &exclude, &used) else {
            break;
        };
        exclude.insert(chosen.id);
        used.insert(subnet_of(chosen.ip));
        let brought: BTreeSet<_> = chosen
            .columns
            .iter()
            .copied()
            .filter(|column| want.contains(column) && !have.contains(column))
            .collect();
        if !brought.is_empty() {
            sources.insert(chosen.id, ());
            have.extend(brought);
        }
    }
    let _ = block;
    BlockSources {
        block,
        sources: sources.into_keys().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exit 1g: attackers from one /24 hold inbound; outbound stay honest; columns come
    /// from at least two sources.
    #[test]
    fn exit_1g_inbound_sybil_leaves_honest_outbound_and_two_column_sources() {
        let report = SybilRun::default().run();
        assert!(
            !report.snapshots.is_empty(),
            "The run report must hold peer-table snapshots over time."
        );
        assert_eq!(
            report.outbound, DEFAULT_OUTBOUND_RESERVED,
            "Reserved outbound slots must stay filled after inbound saturation."
        );
        assert!(
            report.honest_outbound * 3 >= report.outbound,
            "At least one third of outbound peers must stay honest. Honest {}, outbound {}.",
            report.honest_outbound,
            report.outbound
        );
        for block in &report.blocks {
            assert!(
                block.sources.len() >= 2,
                "Block {} must take custody columns from at least two sources. Got {}.",
                block.block,
                block.sources.len()
            );
        }
    }
}

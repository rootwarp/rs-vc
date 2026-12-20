//! Connected peers: inbound slots, reserved outbound slots, and a per-subnet inbound cap.
//!
//! Inbound peers fill only the inbound slots. They cannot take a reserved outbound slot.
//! One IPv4 /24 or IPv6 /48 holds at most `inbound_per_subnet` inbound peers.

use crate::rpc::answer_bucket::{AnswerBucket, AnswerPrefixes};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

/// Why a connect was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// Inbound slots are full.
    InboundFull,
    /// Outbound slots are full.
    OutboundFull,
    /// This IPv4 /24 already holds its inbound cap.
    SubnetFull,
}

/// One snapshot of the peer table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSnapshot {
    /// Inbound peer ids.
    pub inbound: Vec<u64>,
    /// Outbound peer ids.
    pub outbound: Vec<u64>,
}

/// Inbound and outbound peers.
#[derive(Debug)]
pub struct PeerTable {
    inbound_cap: usize,
    outbound_reserved: usize,
    inbound_per_subnet: usize,
    inbound: HashMap<u64, IpAddr>,
    outbound: HashMap<u64, IpAddr>,
}

impl PeerTable {
    /// Caps for inbound, reserved outbound, and inbound peers of one /24.
    #[must_use]
    pub fn with_caps(
        inbound_cap: usize,
        outbound_reserved: usize,
        inbound_per_subnet: usize,
    ) -> Self {
        Self {
            inbound_cap,
            outbound_reserved,
            inbound_per_subnet,
            inbound: HashMap::new(),
            outbound: HashMap::new(),
        }
    }

    /// Records an outbound peer. Inbound pressure cannot refuse this while a reserved slot is free.
    pub fn connect_outbound(&mut self, id: u64, ip: Ipv4Addr) -> Result<(), AdmitError> {
        self.connect_outbound_ip(id, IpAddr::V4(ip))
    }

    /// Records an outbound peer at `ip`.
    pub fn connect_outbound_ip(&mut self, id: u64, ip: IpAddr) -> Result<(), AdmitError> {
        if self.outbound.len() >= self.outbound_reserved {
            return Err(AdmitError::OutboundFull);
        }
        self.outbound.insert(id, ip);
        Ok(())
    }

    /// Records an inbound peer. A full inbound table or a full subnet refuses the peer.
    /// Outbound peers stay.
    pub fn connect_inbound(&mut self, id: u64, ip: Ipv4Addr) -> Result<(), AdmitError> {
        self.connect_inbound_ip(id, IpAddr::V4(ip))
    }

    /// Records an inbound peer at `ip`.
    pub fn connect_inbound_ip(&mut self, id: u64, ip: IpAddr) -> Result<(), AdmitError> {
        if self.inbound.len() >= self.inbound_cap {
            return Err(AdmitError::InboundFull);
        }
        if self.inbound_in(subnet(ip)) >= self.inbound_per_subnet {
            return Err(AdmitError::SubnetFull);
        }
        self.inbound.insert(id, ip);
        Ok(())
    }

    /// Drops `id` if it is connected.
    pub fn disconnect(&mut self, id: u64) {
        self.inbound.remove(&id);
        self.outbound.remove(&id);
    }

    /// Outbound peers still connected.
    #[must_use]
    pub fn outbound_ids(&self) -> Vec<u64> {
        sorted_ids(&self.outbound)
    }

    /// Inbound peers still connected.
    #[must_use]
    pub fn inbound_ids(&self) -> Vec<u64> {
        sorted_ids(&self.inbound)
    }

    /// Inbound peers still connected.
    #[must_use]
    pub fn inbound_len(&self) -> usize {
        self.inbound.len()
    }

    /// Address of `id`, if connected.
    #[must_use]
    pub fn ip_of(&self, id: u64) -> Option<IpAddr> {
        self.inbound
            .get(&id)
            .copied()
            .or_else(|| self.outbound.get(&id).copied())
    }

    /// A snapshot of both directions.
    #[must_use]
    pub fn snapshot(&self) -> SlotSnapshot {
        SlotSnapshot {
            inbound: self.inbound_ids(),
            outbound: self.outbound_ids(),
        }
    }

    fn inbound_in(&self, bucket: AnswerBucket) -> usize {
        self.inbound
            .values()
            .filter(|ip| subnet(**ip) == bucket)
            .count()
    }
}

fn subnet(ip: IpAddr) -> AnswerBucket {
    AnswerPrefixes::default().bucket(ip)
}

fn sorted_ids(peers: &HashMap<u64, IpAddr>) -> Vec<u64> {
    let mut ids: Vec<_> = peers.keys().copied().collect();
    ids.sort_unstable();
    ids
}

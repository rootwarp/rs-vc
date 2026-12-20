//! The local node record (EIP-778) and the consensus fields of a remote one.
//!
//! Spec: consensus-specs v1.7.0-beta.4, `phase0/p2p-interface.md` "ENR structure" and
//! `fulu/p2p-interface.md` "The discovery domain: discv5". The record carries `eth2` (the SSZ
//! `ENRForkID`), `cgc` (the custody group count) and `nfd` (the next fork digest), and a remote
//! one may carry `attnets` and `syncnets` (its subnet bitfields); their byte
//! encodings live in [`p2p_wire::enr`], which has no `enr` dependency, so this module only
//! moves them in and out of the record's RLP string values.
//!
//! - [`signing_key`]: the node key from `node-key` (the systemd credential) as the record's key.
//! - [`build_local_enr`]: the signed local record, from the BPO-aware [`ForkFields`].
//! - [`EnrFields::read`]: the fields of a decoded record. [`parse_enr_fields`] is the same from
//!   untrusted RLP bytes (signature checked by `enr`, at most 300 bytes, no trailing bytes), the
//!   entry point of the ENR fuzz target.

use alloy_rlp::{Bytes, Decodable};
use p2p_wire::enr::{
    decode_attnets, decode_cgc, decode_eth2, decode_nfd, decode_syncnets, encode_cgc,
    EnrFieldError, EnrForkId, ForkFields, ATTNETS_KEY, CGC_KEY, ETH2_KEY, NFD_KEY, SYNCNETS_KEY,
};
use p2p_wire::rpc::messages::ForkDigest;
use std::net::Ipv4Addr;

pub use discv5::Enr;
pub use enr::{CombinedKey, CombinedPublicKey, NodeId};

/// The default TCP and UDP port (`phase0/p2p-interface.md` uses 9000 in its examples, and every
/// client defaults to it).
pub const DEFAULT_PORT: u16 = 9000;

/// The ENR key of the IPv4 QUIC port (`phase0/p2p-interface.md`).
pub const QUIC_KEY: &str = "quic";

/// The ENR key of the IPv6 QUIC port. Read from a remote record. The local record is IPv4, so
/// it is never written.
pub const QUIC6_KEY: &str = "quic6";

/// The default QUIC port: UDP 9001, beside TCP [`DEFAULT_PORT`].
pub const DEFAULT_QUIC_PORT: u16 = 9001;

/// The addresses the local record advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAddr {
    /// The IPv4 address peers reach this node at. `0.0.0.0` leaves `ip` out, so discv5 fills
    /// it in from the addresses peers observe.
    pub ip: Ipv4Addr,
    /// The libp2p TCP port (`tcp`).
    pub tcp_port: u16,
    /// The discv5 UDP port (`udp`).
    pub udp_port: u16,
    /// The QUIC port (`quic`), carried on UDP.
    pub quic_port: u16,
}

impl LocalAddr {
    /// `ip` on [`DEFAULT_PORT`] for TCP and UDP, and [`DEFAULT_QUIC_PORT`] for QUIC.
    pub const fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            tcp_port: DEFAULT_PORT,
            udp_port: DEFAULT_PORT,
            quic_port: DEFAULT_QUIC_PORT,
        }
    }
}

/// Why the local record could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// `enr` refused the record (over 300 bytes, or signing failed).
    #[error("cannot build the local ENR: {0}")]
    Enr(String),
    /// The key is not the one the record is signed with: re-signing would make it another
    /// node's record.
    #[error("the key did not sign this record")]
    WrongKey,
}

/// Why the node key cannot sign the local record. It carries no key bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// `enr` refused the secret as a secp256k1 key.
    #[error("the node key is not a secp256k1 secret key")]
    NotSecp256k1,
}

/// The node key, loaded by `node-key` from the systemd credential `nodekey`, as the key the
/// local record is signed with and `Discv5::new` takes. The secret is consumed: its buffer is
/// wiped on drop, and `CombinedKey` has no `Debug`, so the key cannot be printed.
pub fn signing_key(mut secret: node_key::NodeKeySecret) -> Result<CombinedKey, KeyError> {
    CombinedKey::secp256k1_from_bytes(secret.expose_secret_mut())
        .map_err(|_| KeyError::NotSecp256k1)
}

/// The signed local record: `ip` (unless unspecified), `tcp`, `udp`, `quic`, `eth2`, `cgc` and
/// `nfd`.
pub fn build_local_enr(
    key: &CombinedKey,
    fork: &ForkFields,
    custody_group_count: u64,
    addr: &LocalAddr,
) -> Result<Enr, BuildError> {
    let mut builder = Enr::builder();
    if !addr.ip.is_unspecified() {
        builder.ip4(addr.ip);
    }
    builder
        .tcp4(addr.tcp_port)
        .udp4(addr.udp_port)
        .add_value(QUIC_KEY, &addr.quic_port)
        .add_value(ETH2_KEY, &Bytes::from(fork.eth2.to_bytes().to_vec()))
        .add_value(CGC_KEY, &Bytes::from(encode_cgc(custody_group_count)))
        .add_value(NFD_KEY, &Bytes::from(fork.nfd.to_vec()))
        .build(key)
        .map_err(|e| BuildError::Enr(e.to_string()))
}

/// Sets the local record's `cgc` to `custody_group_count`, re-signed with `key`, which bumps
/// its `seq` by one. The same value again leaves the record (and its `seq`) as it is, so each
/// change is exactly one bump. Returns whether the record changed.
///
/// # Errors
///
/// [`BuildError::WrongKey`] unless `key` signed `enr`, [`BuildError::Enr`] if `enr` refuses the
/// re-signed record; in both cases `enr` is unchanged.
pub fn set_cgc(
    enr: &mut Enr,
    key: &CombinedKey,
    custody_group_count: u64,
) -> Result<bool, BuildError> {
    set_values(enr, key, &[(CGC_KEY, encode_cgc(custody_group_count))])
}

/// Sets the local record's `attnets` to `attnets` (bit `i` is subnet `i`), with the rules of
/// [`set_cgc`]. No subnet at all changes nothing in a record without the key
/// (`attnets_change`).
///
/// # Errors
///
/// As [`set_cgc`].
pub fn set_attnets(enr: &mut Enr, key: &CombinedKey, attnets: u64) -> Result<bool, BuildError> {
    set_attnets_and_cgc(enr, key, attnets, None)
}

/// [`set_attnets`] and, if there is a `custody_group_count`, [`set_cgc`] in one step: a change of both
/// bumps `seq` by one, and an error changes neither.
///
/// # Errors
///
/// As [`set_cgc`].
pub fn set_attnets_and_cgc(
    enr: &mut Enr,
    key: &CombinedKey,
    attnets: u64,
    custody_group_count: Option<u64>,
) -> Result<bool, BuildError> {
    let attnets = attnets_change(enr, attnets).map(|value| (ATTNETS_KEY, value.to_vec()));
    let cgc = custody_group_count.map(|count| (CGC_KEY, encode_cgc(count)));
    let values: Vec<_> = attnets.into_iter().chain(cgc).collect();
    set_values(enr, key, &values)
}

/// The `attnets` value that `enr` must take to advertise the subnets `attnets`; `None` if peers
/// read them from it already. `phase0/p2p-interface.md`: the ENR MUST hold the `attnets` of the
/// MetaData when they are not all zero, and MAY leave them out when they are.
fn attnets_change(enr: &Enr, attnets: u64) -> Option<[u8; 8]> {
    let wanted = attnets.to_le_bytes();
    match value(enr, ATTNETS_KEY) {
        Ok(Some(current)) if *current == wanted => None,
        Ok(None) if attnets == 0 => None,
        _ => Some(wanted),
    }
}

/// Sets those of `values` that differ, with one `seq` bump for all of them.
fn set_values(
    enr: &mut Enr,
    key: &CombinedKey,
    values: &[(&'static str, Vec<u8>)],
) -> Result<bool, BuildError> {
    use enr::EnrKey as _;
    if key.public() != enr.public_key() {
        return Err(BuildError::WrongKey);
    }
    let changed: Vec<_> = values
        .iter()
        .filter(|(name, value)| !value_eq(enr, name, &Bytes::copy_from_slice(value)))
        .map(|(name, value)| (*name, value.as_slice()))
        .collect();
    if changed.is_empty() {
        return Ok(false);
    }
    // It changes a copy, which takes the place of `enr` only once it is signed and has at most 300 bytes.
    enr.remove_insert(std::iter::empty::<&str>(), changed.into_iter(), key)
        .map_err(|e| BuildError::Enr(e.to_string()))?;
    Ok(true)
}

/// The IPv4 QUIC port of `enr`, if the `quic` key decodes as a port.
#[must_use]
pub fn quic4(enr: &Enr) -> Option<u16> {
    enr.get_decodable(QUIC_KEY).and_then(Result::ok)
}

/// The IPv6 QUIC port of `enr`, if the `quic6` key decodes as a port.
#[must_use]
pub fn quic6(enr: &Enr) -> Option<u16> {
    enr.get_decodable(QUIC6_KEY).and_then(Result::ok)
}

/// Whether the record holds exactly `want` under `key`.
pub(crate) fn value_eq(enr: &Enr, key: &'static str, want: &Bytes) -> bool {
    matches!(value(enr, key), Ok(Some(current)) if current == *want)
}

/// Why a record's consensus fields were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldError {
    /// The bytes are not one valid signed record of at most 300 bytes.
    #[error("not a valid node record: {0}")]
    Record(String),
    /// The record is not signed with a secp256k1 key (`phase0/p2p-interface.md`: the record
    /// MUST carry the `secp256k1` public key).
    #[error("the record is not signed with a secp256k1 key")]
    NotSecp256k1,
    /// The record has no `eth2` value.
    #[error("no eth2 field")]
    NoEth2,
    /// A value is not an RLP byte string.
    #[error("{key} is not an RLP byte string")]
    Rlp {
        /// The record key.
        key: &'static str,
    },
    /// A value has the wrong length or form.
    #[error(transparent)]
    Value(#[from] EnrFieldError),
}

/// The consensus fields of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrFields {
    /// `eth2`, which every consensus record MUST carry.
    pub eth2: EnrForkId,
    /// `cgc`, absent on a record from before Fulu was scheduled.
    pub cgc: Option<u64>,
    /// `nfd`, absent on a record from before Fulu was scheduled.
    pub nfd: Option<ForkDigest>,
    /// `attnets`: bit `i` is attestation subnet `i`; 0 when absent (an all-zero `attnets` may be
    /// left out).
    pub attnets: u64,
    /// `syncnets`: bit `i` is sync-committee subnet `i`; 0 when absent.
    pub syncnets: u8,
}

impl EnrFields {
    /// Reads `eth2`, `cgc`, `nfd`, `attnets` and `syncnets`. A present field that does not
    /// decode is an error, never a default, and that is so for `attnets` and `syncnets` too: a
    /// record with one malformed field is refused as a whole. It leaves the routing table, it is
    /// in no `WatchPeers` or `FindPeers` answer, and it is no boot node. Only the node that signs
    /// the record can put such a field in it.
    pub fn read(enr: &Enr) -> Result<Self, FieldError> {
        if !matches!(enr.public_key(), CombinedPublicKey::Secp256k1(_)) {
            return Err(FieldError::NotSecp256k1);
        }
        let eth2 = fork_id(enr)?;
        let cgc = value(enr, CGC_KEY)?.map(|b| decode_cgc(&b)).transpose()?;
        let nfd = value(enr, NFD_KEY)?.map(|b| decode_nfd(&b)).transpose()?;
        let attnets = value(enr, ATTNETS_KEY)?.map(|b| decode_attnets(&b));
        let syncnets = value(enr, SYNCNETS_KEY)?.map(|b| decode_syncnets(&b));
        Ok(Self {
            eth2,
            cgc,
            nfd,
            attnets: attnets.transpose()?.unwrap_or(0),
            syncnets: syncnets.transpose()?.unwrap_or(0),
        })
    }
}

/// The `eth2` value of a record.
pub fn fork_id(enr: &Enr) -> Result<EnrForkId, FieldError> {
    let bytes = value(enr, ETH2_KEY)?.ok_or(FieldError::NoEth2)?;
    Ok(decode_eth2(&bytes)?)
}

/// Decodes one record from untrusted RLP bytes and reads its consensus fields.
pub fn parse_enr_fields(rlp: &[u8]) -> Result<EnrFields, FieldError> {
    let mut buf = rlp;
    let enr = Enr::decode(&mut buf).map_err(|e| FieldError::Record(e.to_string()))?;
    if !buf.is_empty() {
        return Err(FieldError::Record(format!(
            "{} bytes after the record",
            buf.len()
        )));
    }
    EnrFields::read(&enr)
}

/// The RLP byte-string value under `key`, if the record has one.
fn value(enr: &Enr, key: &'static str) -> Result<Option<Bytes>, FieldError> {
    enr.get_decodable::<Bytes>(key)
        .transpose()
        .map_err(|_| FieldError::Rlp { key })
}

#[cfg(test)]
mod tests {
    use super::*;
    use enr::EnrKey;
    use network_config::{ChainConfig, Network};
    use p2p_wire::enr::ForkFields;
    use std::net::Ipv4Addr;

    /// The node key as `node-key` hands it over: an owner-only credential in a credentials
    /// directory, loaded for the UID that owns it.
    fn node_key_secret(bytes: &[u8; 32]) -> node_key::NodeKeySecret {
        use std::io::Write as _;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(node_key::CREDENTIAL);
        std::fs::File::create(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();
        node_key::load(
            Some(dir.path().as_os_str()),
            owner,
            "ethswarm-discv5.service",
        )
        .unwrap()
    }

    #[test]
    fn the_node_key_signs_the_local_record() {
        let key = signing_key(node_key_secret(&[7; 32])).unwrap();
        let want = CombinedKey::secp256k1_from_bytes(&mut [7; 32]).unwrap();
        assert_eq!(key.public(), want.public());
        assert_eq!(key.encode(), want.encode());
        let enr = build_local_enr(
            &key,
            &sepolia_fields(274_175),
            4,
            &LocalAddr::new(Ipv4Addr::UNSPECIFIED),
        )
        .unwrap();
        assert_eq!(enr.public_key(), want.public());
    }

    fn sepolia_fields(epoch: u64) -> ForkFields {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let gvr = Network::Sepolia.genesis().unwrap().genesis_validators_root;
        ForkFields::from_schedule(&config, &gvr, epoch).unwrap()
    }

    #[test]
    fn local_enr_round_trips() {
        let key = CombinedKey::generate_secp256k1();
        let fields = sepolia_fields(274_175);
        let addr = LocalAddr {
            ip: Ipv4Addr::new(192, 0, 2, 7),
            tcp_port: 9000,
            udp_port: 9001,
            quic_port: 9100,
        };
        let enr = build_local_enr(&key, &fields, 4, &addr).unwrap();
        assert_eq!(enr.ip4(), Some(addr.ip));
        assert_eq!(enr.tcp4(), Some(9000));
        assert_eq!(enr.udp4(), Some(9001));
        assert_eq!(quic4(&enr), Some(9100));

        let want = EnrFields {
            eth2: fields.eth2,
            cgc: Some(4),
            nfd: Some(fields.nfd),
            attnets: 0,
            syncnets: 0,
        };
        assert_eq!(EnrFields::read(&enr), Ok(want));
        // Text form and RLP form decode to the same record and fields.
        let text = enr.to_base64();
        let parsed: Enr = text.parse().unwrap();
        assert_eq!(parsed, enr);
        assert_eq!(EnrFields::read(&parsed), Ok(want));
        let rlp = alloy_rlp::encode(&enr);
        assert_eq!(parse_enr_fields(&rlp), Ok(want));
        // The raw values are the spec encodings.
        assert_eq!(raw(&enr, "eth2"), fields.eth2.to_bytes().to_vec());
        assert_eq!(raw(&enr, "cgc"), vec![0x04]);
        assert_eq!(raw(&enr, "nfd"), fields.nfd.to_vec());
    }

    /// The local record advertises `quic`, and the enr crate encodes that port as it encodes `tcp`.
    #[test]
    fn quic_port_advertised() {
        let key = CombinedKey::generate_secp256k1();
        let fields = sepolia_fields(274_175);
        let same = LocalAddr {
            ip: Ipv4Addr::new(192, 0, 2, 7),
            tcp_port: 9001,
            udp_port: 9000,
            quic_port: 9001,
        };
        let enr = build_local_enr(&key, &fields, 4, &same).unwrap();
        assert_eq!(quic4(&enr), Some(DEFAULT_QUIC_PORT));
        assert_eq!(raw(&enr, QUIC_KEY), raw(&enr, "tcp"));
        let other = LocalAddr {
            quic_port: 9002,
            ..same
        };
        let enr = build_local_enr(&key, &fields, 4, &other).unwrap();
        assert_eq!(quic4(&enr), Some(9002));
        assert_ne!(raw(&enr, QUIC_KEY), raw(&enr, "tcp"));
    }

    fn raw(enr: &Enr, key: &str) -> Vec<u8> {
        enr.get_decodable::<alloy_rlp::Bytes>(key)
            .unwrap()
            .unwrap()
            .to_vec()
    }

    /// A secp256k1 record with `eth2` = `eth2` and the given extra raw values.
    fn record(eth2: Option<&[u8]>, extra: &[(&str, &[u8])]) -> Enr {
        let key = CombinedKey::generate_secp256k1();
        let mut b = Enr::builder();
        b.ip4(Ipv4Addr::LOCALHOST).udp4(9000);
        if let Some(eth2) = eth2 {
            b.add_value(ETH2_KEY, &Bytes::copy_from_slice(eth2));
        }
        for (k, v) in extra {
            b.add_value(*k, &Bytes::copy_from_slice(v));
        }
        b.build(&key).unwrap()
    }

    #[test]
    fn field_refusals() {
        let eth2 = sepolia_fields(300_000).eth2.to_bytes();
        let read = |enr: &Enr| EnrFields::read(enr);
        assert_eq!(read(&record(None, &[])), Err(FieldError::NoEth2));
        assert_eq!(
            read(&record(Some(&eth2[..15]), &[])),
            Err(FieldError::Value(EnrFieldError::Eth2Len(15)))
        );
        assert_eq!(
            read(&record(Some(&eth2), &[("cgc", &[0, 4])])),
            Err(FieldError::Value(EnrFieldError::CgcLeadingZero))
        );
        assert_eq!(
            read(&record(Some(&eth2), &[("nfd", &[1, 2, 3])])),
            Err(FieldError::Value(EnrFieldError::NfdLen(3)))
        );
        // Without cgc and nfd (a record from before Fulu): eth2 only.
        let fields = read(&record(Some(&eth2), &[])).unwrap();
        assert_eq!((fields.cgc, fields.nfd), (None, None));
        // A cgc of 0 is the empty string.
        let fields = read(&record(Some(&eth2), &[("cgc", &[])])).unwrap();
        assert_eq!(fields.cgc, Some(0));

        // A value that is an RLP list, not a byte string.
        let key = CombinedKey::generate_secp256k1();
        let list = Enr::builder()
            .add_value(ETH2_KEY, &Bytes::copy_from_slice(&eth2))
            .add_value(CGC_KEY, &vec![1u64, 2])
            .build(&key)
            .unwrap();
        assert_eq!(read(&list), Err(FieldError::Rlp { key: "cgc" }));

        // An ed25519 record is not a consensus record.
        let ed = CombinedKey::generate_ed25519();
        let ed = Enr::builder()
            .add_value(ETH2_KEY, &Bytes::copy_from_slice(&eth2))
            .build(&ed)
            .unwrap();
        assert_eq!(read(&ed), Err(FieldError::NotSecp256k1));
    }

    /// `attnets` and `syncnets` read as integers whose bit `i` is subnet `i`; absent is all zero
    /// (`phase0/p2p-interface.md` lets an all-zero `attnets` be left out); a present value of the
    /// wrong length, or a `syncnets` with a bit past subnet 3, refuses the record.
    #[test]
    fn subnet_bitfields() {
        let eth2 = sepolia_fields(300_000).eth2.to_bytes();
        let read = |extra: &[(&str, &[u8])]| EnrFields::read(&record(Some(&eth2), extra));
        let fields = read(&[]).unwrap();
        assert_eq!((fields.attnets, fields.syncnets), (0, 0));
        let attnets = [0b0000_0010, 0, 0, 0, 0, 0, 0, 0b1000_0000];
        let fields = read(&[("attnets", &attnets), ("syncnets", &[0b0000_1001])]).unwrap();
        assert_eq!(fields.attnets, 1 << 1 | 1 << 63);
        assert_eq!(fields.syncnets, 0b1001);
        assert_eq!(
            read(&[("attnets", &[0xff; 7])]),
            Err(FieldError::Value(EnrFieldError::AttnetsLen(7)))
        );
        assert_eq!(
            read(&[("attnets", &[])]),
            Err(FieldError::Value(EnrFieldError::AttnetsLen(0)))
        );
        assert_eq!(
            read(&[("syncnets", &[0x10])]),
            Err(FieldError::Value(EnrFieldError::SyncnetsHighBits(0x10)))
        );
        assert_eq!(
            read(&[("syncnets", &[1, 0])]),
            Err(FieldError::Value(EnrFieldError::SyncnetsLen(2)))
        );
    }

    #[test]
    fn parse_refuses_bad_bytes() {
        let eth2 = sepolia_fields(300_000).eth2.to_bytes();
        let enr = record(Some(&eth2), &[]);
        let rlp = alloy_rlp::encode(&enr);
        assert!(parse_enr_fields(&rlp).is_ok());

        let mut trailing = rlp.clone();
        trailing.push(0);
        assert_eq!(
            parse_enr_fields(&trailing),
            Err(FieldError::Record("1 bytes after the record".into()))
        );
        for bad in [
            &[][..],
            &[0xc0][..],
            &[0xff; 8][..],
            &rlp[..rlp.len() - 1],
            &[0; 301][..],
        ] {
            assert!(
                matches!(parse_enr_fields(bad), Err(FieldError::Record(_))),
                "{bad:?}"
            );
        }
        // A flipped signature byte: the signature no longer verifies.
        let mut forged = rlp.clone();
        forged[5] ^= 1;
        assert!(matches!(
            parse_enr_fields(&forged),
            Err(FieldError::Record(_))
        ));
    }

    /// A new `cgc` re-signs the record once (seq + 1); the same `cgc` again changes nothing.
    #[test]
    fn set_cgc_re_signs_once_per_change() {
        let key = CombinedKey::generate_secp256k1();
        let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
        let mut enr = build_local_enr(&key, &sepolia_fields(274_175), 0, &addr).unwrap();
        let seq = enr.seq();
        assert_eq!(set_cgc(&mut enr, &key, 4), Ok(true));
        assert_eq!(enr.seq(), seq + 1);
        assert!(enr.verify());
        assert_eq!(raw(&enr, "cgc"), vec![0x04]);
        assert_eq!(EnrFields::read(&enr).unwrap().cgc, Some(4));
        assert_eq!(set_cgc(&mut enr, &key, 4), Ok(false));
        assert_eq!(enr.seq(), seq + 1);

        // Another key would re-sign the record as another node: refused, record unchanged.
        let other = CombinedKey::generate_secp256k1();
        assert_eq!(set_cgc(&mut enr, &other, 8), Err(BuildError::WrongKey));
        assert_eq!(
            (enr.seq(), EnrFields::read(&enr).unwrap().cgc),
            (seq + 1, Some(4))
        );
    }

    /// New subnets and a new count are one `seq` bump. An error takes neither, not only the one that fails.
    #[test]
    fn attnets_and_cgc_are_one_change() {
        let key = CombinedKey::generate_secp256k1();
        let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
        let mut enr = build_local_enr(&key, &sepolia_fields(274_175), 4, &addr).unwrap();
        let seq = enr.seq();
        for (attnets, cgc, changed, held, bumps) in [
            (0b11 << 62, Some(128), true, 128, 1),
            (0b11 << 62, Some(128), false, 128, 1),
            (0b11, None, true, 128, 2),
        ] {
            assert_eq!(
                set_attnets_and_cgc(&mut enr, &key, attnets, cgc),
                Ok(changed)
            );
            let read = EnrFields::read(&enr).unwrap();
            assert_eq!((read.attnets, read.cgc), (attnets, Some(held)));
            assert_eq!(enr.seq(), seq + bumps);
            assert!(enr.verify());
        }

        let mut full = record_at_the_seq_boundary(&key);
        let before = full.clone();
        let refused = set_attnets_and_cgc(&mut full, &key, 1, Some(8));
        assert!(matches!(refused, Err(BuildError::Enr(_))), "{refused:?}");
        assert_eq!(full, before);
    }

    /// A 300-byte record at `seq` 127 whose `cgc` is 4: re-signing it at `seq` 128 (two RLP
    /// bytes, not one) makes it 301 bytes, over the limit, although the record with the new
    /// `cgc` and the old `seq` fits.
    fn record_at_the_seq_boundary(key: &CombinedKey) -> Enr {
        // The builder keeps a margin under 300 bytes, so the last bytes go in by `insert`,
        // which takes `seq` from 126 to 127.
        let base = Enr::builder()
            .seq(126)
            .add_value(CGC_KEY, &Bytes::from(encode_cgc(4)))
            .build(key)
            .unwrap();
        for pad in 0..300 {
            let mut enr = base.clone();
            if enr
                .insert("pad", &Bytes::from(vec![0x5a; pad]), key)
                .is_ok()
                && enr.size() == 300
            {
                return enr;
            }
        }
        panic!("no padding gives a 300-byte record");
    }

    /// A re-signed record that no longer fits is refused, and the record is left exactly as it
    /// was: same `seq`, same `cgc`, still verifying. A retry sees the change again rather than
    /// reading it as already made.
    #[test]
    fn set_cgc_past_the_size_limit_leaves_the_record_unchanged() {
        let key = CombinedKey::generate_secp256k1();
        let mut enr = record_at_the_seq_boundary(&key);
        let before = enr.clone();
        assert_eq!(enr.seq(), 127);

        assert!(matches!(
            set_cgc(&mut enr, &key, 8),
            Err(BuildError::Enr(_))
        ));
        assert_eq!(enr, before);
        assert_eq!(enr.size(), 300);
        assert!(enr.verify());
        assert_eq!(raw(&enr, "cgc"), vec![0x04]);

        assert!(matches!(
            set_cgc(&mut enr, &key, 8),
            Err(BuildError::Enr(_))
        ));
        assert_eq!(enr, before);
    }

    #[test]
    fn an_unspecified_ip_is_left_out() {
        let key = CombinedKey::generate_secp256k1();
        let addr = LocalAddr::new(Ipv4Addr::UNSPECIFIED);
        let enr = build_local_enr(&key, &sepolia_fields(300_000), 0, &addr).unwrap();
        assert_eq!(enr.ip4(), None);
        assert_eq!((enr.tcp4(), enr.udp4()), (Some(9000), Some(9000)));
        assert_eq!(raw(&enr, "cgc"), Vec::<u8>::new());
        assert_eq!(EnrFields::read(&enr).unwrap().cgc, Some(0));
    }
}

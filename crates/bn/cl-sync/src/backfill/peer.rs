//! Custody of a peer, from the secp256k1 key inside its libp2p peer id.

use consensus_types::das::custody_columns;
use consensus_types::primitives::{keccak256, U256};

pub(crate) fn custody(peer: &str, custody_group_count: u64) -> Option<Vec<u64>> {
    let node = U256::from_be_bytes(node_id(peer)?);
    custody_columns(node, custody_group_count).ok()
}

fn node_id(peer: &str) -> Option<[u8; 32]> {
    let key = secp256k1_key(peer)?;
    let uncompressed = decompress(&key)?;
    Some(keccak256(&uncompressed[1..]).0)
}

fn secp256k1_key(peer: &str) -> Option<[u8; 33]> {
    let raw = bs58::decode(peer).into_vec().ok()?;
    let digest = identity_digest(&raw)?;
    protobuf_secp256k1(digest)
}

fn identity_digest(raw: &[u8]) -> Option<&[u8]> {
    let (&code, rest) = raw.split_first()?;
    if code != 0x00 {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    let len = usize::from(len);
    (rest.len() == len).then_some(rest)
}

fn protobuf_secp256k1(bytes: &[u8]) -> Option<[u8; 33]> {
    let mut i = 0;
    let mut kind = None;
    let mut data = None;
    while i < bytes.len() {
        let key = bytes[i];
        i += 1;
        let field = key >> 3;
        let wire = key & 7;
        match (field, wire) {
            (1, 0) => {
                kind = Some(*bytes.get(i)?);
                i += 1;
            }
            (2, 2) => {
                let len = usize::from(*bytes.get(i)?);
                i += 1;
                data = bytes.get(i..i + len);
                i += len;
            }
            _ => return None,
        }
    }
    if kind != Some(2) {
        return None;
    }
    data?.try_into().ok()
}

fn decompress(key: &[u8; 33]) -> Option<[u8; 65]> {
    let prefix = key[0];
    if prefix != 0x02 && prefix != 0x03 {
        return None;
    }
    let x = U256::from_be_slice(&key[1..]);
    let p = U256::from_be_slice(&SECP256K1_P);
    if x >= p {
        return None;
    }
    let y2 = x.mul_mod(x.mul_mod(x, p), p).add_mod(U256::from(7u64), p);
    let exp = (p + U256::from(1u64)) >> 2;
    let mut y = y2.pow_mod(exp, p);
    if y.mul_mod(y, p) != y2 {
        return None;
    }
    let odd = y.bit(0);
    if odd != (prefix == 0x03) {
        y = p - y;
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&x.to_be_bytes::<32>());
    out[33..].copy_from_slice(&y.to_be_bytes::<32>());
    Some(out)
}

const SECP256K1_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secp256k1_peer_id_names_its_custody_columns() {
        assert_eq!(custody("a", 4), None);
        assert_eq!(custody("b", 4), None);
        const PEER: &str = "16Uiu2HAmM4ogcyFq6ZCF57ogXvpvafNC5w44F3z7GGi9C7tUCEcB";
        let node = node_id(PEER).expect("the peer id holds a node id");
        assert_eq!(
            alloy_primitives::hex::encode(node),
            "6e228f656e99d5266a8073bd21e6fc060c4d0319c6dc43ea4a2bb23ff4d0755e"
        );
        let want = custody_columns(U256::from_be_bytes(node), 4).unwrap();
        assert_eq!(custody(PEER, 4), Some(want));
    }
}

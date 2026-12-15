//! `head`, `genesis`, `finalized`, `justified`, a slot, or `0x` plus 64 hex digits.
//! The schema omits `justified`. This server accepts it and does not send it to the store.

use http::StatusCode;

use crate::server::ApiError;

/// A block id after it has parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockId {
    Head,
    Genesis,
    Finalized,
    Justified,
    Slot(u64),
    Root([u8; 32]),
}

/// Parses `raw`. Anything else is 400 `Invalid block ID: <raw>`.
pub fn parse_block_id(raw: &str) -> Result<BlockId, ApiError> {
    match raw {
        "head" => return Ok(BlockId::Head),
        "genesis" => return Ok(BlockId::Genesis),
        "finalized" => return Ok(BlockId::Finalized),
        "justified" => return Ok(BlockId::Justified),
        _ => {}
    }
    if raw.starts_with("0x") {
        return parse_root(raw)
            .map(BlockId::Root)
            .ok_or_else(|| invalid(raw));
    }
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw
            .parse::<u64>()
            .map(BlockId::Slot)
            .map_err(|_| invalid(raw));
    }
    Err(invalid(raw))
}

/// `0x` and 64 hex digits. The prefix is lowercase, the digits are not.
pub(crate) fn parse_root(raw: &str) -> Option<[u8; 32]> {
    let digits = raw.strip_prefix("0x")?;
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn invalid(raw: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, format!("Invalid block ID: {raw}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ids_parse() {
        assert_eq!(parse_block_id("head").unwrap(), BlockId::Head);
        assert_eq!(parse_block_id("genesis").unwrap(), BlockId::Genesis);
        assert_eq!(parse_block_id("finalized").unwrap(), BlockId::Finalized);
        assert_eq!(parse_block_id("justified").unwrap(), BlockId::Justified);
        assert_eq!(parse_block_id("0").unwrap(), BlockId::Slot(0));
        assert_eq!(parse_block_id("00").unwrap(), BlockId::Slot(0));
        assert_eq!(
            parse_block_id(&u64::MAX.to_string()).unwrap(),
            BlockId::Slot(u64::MAX)
        );
        let root = format!("0x{}", "ab".repeat(32));
        assert_eq!(parse_block_id(&root).unwrap(), BlockId::Root([0xab; 32]));
        let upper = format!("0x{}", "CD".repeat(32));
        assert_eq!(parse_block_id(&upper).unwrap(), BlockId::Root([0xcd; 32]));

        let overflow = "18446744073709551616";
        for bad in [
            "", "current", "Head", "0x", "0xab", "0X", "+1", "-1", "1.2", " 1", overflow,
        ] {
            let err = parse_block_id(bad).unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(err.message.as_ref(), format!("Invalid block ID: {bad}"));
        }
    }
}

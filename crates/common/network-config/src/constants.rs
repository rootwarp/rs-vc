//! The constants of the spec documents, as `/eth/v1/config/spec` serves them.

/// `(name, value)` of each constant in the "Constants" sections of the phase0 to Gloas documents
/// at [`SPEC_PIN`](crate::SPEC_PIN), grouped by document. An integer is in decimal, and bytes are
/// `0x` and lowercase hex.
///
/// The table leaves out the light-client, fast-confirmation, weak-subjectivity and
/// optimistic-sync documents. It also leaves out a constant that is not one integer or a byte
/// literal (`ENDIANNESS`, `PARTICIPATION_FLAG_WEIGHTS`, `EMPTY_BLOCK_HASH`,
/// `G2_POINT_AT_INFINITY`) and the two thresholds that the preset's `PTC_SIZE` gives.
#[rustfmt::skip]
pub const SPEC_CONSTANTS: &[(&str, &str)] = &[
    // specs/phase0/beacon-chain.md
    ("UINT64_MAX", "18446744073709551615"),
    ("UINT64_MAX_SQRT", "4294967295"),
    ("GENESIS_SLOT", "0"),
    ("GENESIS_EPOCH", "0"),
    ("FAR_FUTURE_EPOCH", "18446744073709551615"),
    ("BASE_REWARDS_PER_EPOCH", "4"),
    ("JUSTIFICATION_BITS_LENGTH", "4"),
    ("BLS_WITHDRAWAL_PREFIX", "0x00"),
    ("ETH1_ADDRESS_WITHDRAWAL_PREFIX", "0x01"),
    ("DOMAIN_BEACON_PROPOSER", "0x00000000"),
    ("DOMAIN_BEACON_ATTESTER", "0x01000000"),
    ("DOMAIN_RANDAO", "0x02000000"),
    ("DOMAIN_DEPOSIT", "0x03000000"),
    ("DOMAIN_VOLUNTARY_EXIT", "0x04000000"),
    ("DOMAIN_SELECTION_PROOF", "0x05000000"),
    ("DOMAIN_AGGREGATE_AND_PROOF", "0x06000000"),
    ("DOMAIN_APPLICATION_MASK", "0x00000001"),
    // specs/phase0/deposit-contract.md
    ("DEPOSIT_CONTRACT_TREE_DEPTH", "32"),
    // specs/phase0/fork-choice.md
    ("BASIS_POINTS", "10000"),
    // specs/phase0/p2p-interface.md
    ("NODE_ID_BITS", "256"),
    // specs/phase0/validator.md
    ("TARGET_AGGREGATORS_PER_COMMITTEE", "16"),
    // specs/altair/beacon-chain.md
    ("TIMELY_SOURCE_FLAG_INDEX", "0"),
    ("TIMELY_TARGET_FLAG_INDEX", "1"),
    ("TIMELY_HEAD_FLAG_INDEX", "2"),
    ("TIMELY_SOURCE_WEIGHT", "14"),
    ("TIMELY_TARGET_WEIGHT", "26"),
    ("TIMELY_HEAD_WEIGHT", "14"),
    ("SYNC_REWARD_WEIGHT", "2"),
    ("PROPOSER_WEIGHT", "8"),
    ("WEIGHT_DENOMINATOR", "64"),
    ("DOMAIN_SYNC_COMMITTEE", "0x07000000"),
    ("DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF", "0x08000000"),
    ("DOMAIN_CONTRIBUTION_AND_PROOF", "0x09000000"),
    // specs/altair/validator.md
    ("TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE", "16"),
    ("SYNC_COMMITTEE_SUBNET_COUNT", "4"),
    // specs/bellatrix/p2p-interface.md
    ("PAYLOAD_STATUS_VALID", "0"),
    ("PAYLOAD_STATUS_INVALIDATED", "1"),
    ("PAYLOAD_STATUS_NOT_VALIDATED", "2"),
    // specs/capella/beacon-chain.md
    ("DOMAIN_BLS_TO_EXECUTION_CHANGE", "0x0a000000"),
    // specs/deneb/beacon-chain.md
    ("VERSIONED_HASH_VERSION_KZG", "0x01"),
    ("BYTES_PER_FIELD_ELEMENT", "32"),
    // specs/electra/beacon-chain.md
    ("UNSET_DEPOSIT_REQUESTS_START_INDEX", "18446744073709551615"),
    ("FULL_EXIT_REQUEST_AMOUNT", "0"),
    ("COMPOUNDING_WITHDRAWAL_PREFIX", "0x02"),
    ("DEPOSIT_REQUEST_TYPE", "0x00"),
    ("WITHDRAWAL_REQUEST_TYPE", "0x01"),
    ("CONSOLIDATION_REQUEST_TYPE", "0x02"),
    // specs/fulu/das-core.md
    ("UINT256_MAX", "115792089237316195423570985008687907853269984665640564039457584007913129639935"),
    // specs/gloas/beacon-chain.md
    ("BUILDER_INDEX_FLAG", "1099511627776"),
    ("DOMAIN_BEACON_BUILDER", "0x0b000000"),
    ("DOMAIN_PTC_ATTESTER", "0x0c000000"),
    ("DOMAIN_PROPOSER_PREFERENCES", "0x0d000000"),
    ("DOMAIN_BUILDER_DEPOSIT", "0x0e000000"),
    ("BUILDER_INDEX_SELF_BUILD", "18446744073709551615"),
    ("BUILDER_PAYMENT_THRESHOLD_NUMERATOR", "6"),
    ("BUILDER_PAYMENT_THRESHOLD_DENOMINATOR", "10"),
    ("BUILDER_WITHDRAWAL_PREFIX", "0xb0"),
    ("PAYLOAD_BUILDER_VERSION", "0"),
    ("BUILDER_DEPOSIT_REQUEST_TYPE", "0x03"),
    ("BUILDER_EXIT_REQUEST_TYPE", "0x04"),
    // specs/gloas/fork-choice.md
    ("PAYLOAD_STATUS_EMPTY", "0"),
    ("PAYLOAD_STATUS_FULL", "1"),
    ("PAYLOAD_STATUS_PENDING", "2"),
    ("ATTESTATION_TIMELINESS_INDEX", "0"),
    ("PTC_TIMELINESS_INDEX", "1"),
    ("NUM_BLOCK_TIMELINESS_DEADLINES", "2"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    /// sha256 of the table as `name: value` lines, for consensus-specs
    /// `aa16bb4c156184e9548a997d53efaf2a228a6304` (the v1.7.0-beta.4 tag).
    const SHA256: &str = "fdb35ffce6671a4dfdd4b4219bc7435e50a54b49a7d0c19ec534dfcf9058ca63";

    /// With a new [`SPEC_PIN`](crate::SPEC_PIN), read the "Constants" sections of the new
    /// documents again, then change the tag and the digest here.
    #[test]
    fn constants_match_the_pinned_spec() {
        assert_eq!(crate::SPEC_PIN.consensus_specs, "v1.7.0-beta.4");
        let text: String = SPEC_CONSTANTS.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, SHA256);
    }

    #[test]
    fn constants_are_unique_and_in_one_form() {
        let names: BTreeSet<&str> = SPEC_CONSTANTS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names.len(), SPEC_CONSTANTS.len());
        for (name, value) in SPEC_CONSTANTS {
            let digits = value.strip_prefix("0x");
            let well_formed = match digits {
                Some(d) => d.len() % 2 == 0 && d.bytes().all(|b| b"0123456789abcdef".contains(&b)),
                None => value.bytes().all(|b| b.is_ascii_digit()),
            };
            assert!(well_formed && digits != Some("") && !value.is_empty(), "{name}: {value}");
        }
    }
}

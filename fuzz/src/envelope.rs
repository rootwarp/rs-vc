//! `open_envelope`: a `common.v1.Envelope` through [`ipc::envelope::open_envelope`], on the fixture
//! schedule of the contract suite (Sepolia's epochs: Fulu, two BPO digests, Gloas).
//!
//! Input: the payload type, a byte that picks the digest and the slot, a byte that edits them, then the
//! SSZ.
//!
//! - The type is signed. The lowest and the highest value stand for those of an `int32`.
//! - The pick: bits 0-2 name the digest epoch whose digest the envelope has (past the last one:
//!   zeros), bits 3-5 the digest epoch whose first slot it has, and bit 6 takes the slot before that
//!   one.
//! - The edit: bits 0-2 set the length of the digest (0: the 4 bytes; 1 to 4: so many bytes less; 5 to
//!   7: 1 to 3 zero bytes more), and bits 3-4 the slot (1: slot 0; 2: the last slot that there is).
//!
//! What holds: type 0 is a contract violation; an unknown type is ignored; an envelope whose digest
//! is not the one of its slot is dropped without a decode; and an object that opens has the kind of
//! its type and encodes to the same bytes.

use crate::E;
use consensus_types::codec::Object;
use ethswarm_proto::common::{Envelope, PayloadType};
use ipc::envelope::{object_kind, DigestTable, EnvelopeError};
use ipc::testkit::fixture::{
    digest_epochs, fixture_digests, sepolia_schedule, DigestEpoch, SLOTS_PER_EPOCH,
};
use network_config::ForkSchedule;
use ssz::Encode;
use std::sync::OnceLock;

struct Fixture {
    schedule: ForkSchedule,
    digests: DigestTable,
    epochs: Vec<DigestEpoch>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| Fixture {
        schedule: sepolia_schedule(),
        digests: fixture_digests(),
        epochs: digest_epochs(),
    })
}

/// `open_envelope`: see the module docs. `None` for an input of less than three bytes.
pub fn open_envelope(data: &[u8]) -> Option<Result<Object<E>, EnvelopeError>> {
    let (&[payload_type, at, edit], ssz) = data.split_first_chunk::<3>()?;
    let Fixture {
        schedule,
        digests,
        epochs,
    } = fixture();
    let claimed = epochs.get(usize::from(at & 7));
    let mut fork_digest = claimed.map_or([0; 4], |e| e.digest).to_vec();
    let len = match usize::from(edit & 7) {
        less @ 0..=4 => 4 - less,
        more => more,
    };
    fork_digest.resize(len, 0);
    let first = epochs[usize::from((at >> 3) & 7) % epochs.len()].epoch * SLOTS_PER_EPOCH;
    let slot = match (edit >> 3) & 3 {
        1 => 0,
        2 => u64::MAX,
        _ => first - u64::from((at >> 6) & 1),
    };
    let payload_type = match payload_type as i8 {
        i8::MIN => i32::MIN,
        i8::MAX => i32::MAX,
        other => other.into(),
    };
    let envelope = Envelope {
        fork_digest,
        slot,
        ssz: ssz.to_vec(),
        payload_type,
        ..Default::default()
    };

    let result = ipc::envelope::open_envelope::<E>(&envelope, schedule, digests);
    let mut started = epochs.iter().rev();
    let ours = started.find(|e| e.epoch <= slot / SLOTS_PER_EPOCH);
    let same_digest = ours.is_some_and(|e| e.digest[..] == envelope.fork_digest[..]);
    match (&result, PayloadType::try_from(envelope.payload_type)) {
        (Err(EnvelopeError::UnspecifiedType), Ok(PayloadType::Unspecified))
        | (Err(EnvelopeError::UnknownType(_)), Err(_)) => {}
        (Err(EnvelopeError::DigestMismatch { .. }), Ok(kind)) => {
            assert!(!same_digest && kind != PayloadType::Unspecified);
        }
        (Err(EnvelopeError::NoDecoder(_)), Ok(kind)) => {
            assert!(same_digest && object_kind(kind).is_none());
        }
        (Err(EnvelopeError::Decode(_)), Ok(kind)) => {
            assert!(same_digest && object_kind(kind).is_some());
        }
        (Ok(object), Ok(kind)) => {
            assert!(same_digest, "opened under the digest of another epoch");
            assert_eq!(Some(object.kind()), object_kind(kind));
            assert!(encoded(object) == ssz, "{kind:?} encodes to other bytes");
        }
        (result, kind) => panic!("{kind:?}: {result:?}"),
    }
    Some(result)
}

fn encoded(object: &Object<E>) -> Vec<u8> {
    match object {
        Object::SignedBeaconBlock(o) => o.as_ssz_bytes(),
        Object::BeaconState(o) => o.as_ssz_bytes(),
        Object::SignedAggregateAndProof(o) => o.as_ssz_bytes(),
        Object::SingleAttestation(o) => o.as_ssz_bytes(),
        Object::AttesterSlashing(o) => o.as_ssz_bytes(),
        Object::ProposerSlashing(o) => o.as_ssz_bytes(),
        Object::SignedVoluntaryExit(o) => o.as_ssz_bytes(),
        Object::SignedBlsToExecutionChange(o) => o.as_ssz_bytes(),
        Object::SyncCommitteeMessage(o) => o.as_ssz_bytes(),
        Object::SignedContributionAndProof(o) => o.as_ssz_bytes(),
        Object::SignedExecutionPayloadBid(o) => o.as_ssz_bytes(),
        Object::SignedExecutionPayloadEnvelope(o) => o.as_ssz_bytes(),
        Object::PayloadAttestationMessage(o) => o.as_ssz_bytes(),
        Object::SignedProposerPreferences(o) => o.as_ssz_bytes(),
        Object::DataColumnSidecar(o) => o.as_ssz_bytes(),
    }
}

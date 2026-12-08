//! Verus formal proofs for `challenge.rs`:
//! - Exact literal-byte recognition for `b"login"`, `b"enroll"`, `b"web_token"`.
//! - `stored_tag_from_bytes` preserves length, copies exact `min(len, 9)` prefix,
//!   and accepts iff the raw slice equals the expected literal.
//! - `purpose_tag_bytes` classifies as its own purpose and no other.
//! - `classify_taken_challenge` matches the independent literal-byte spec over
//!   `Option<Vec<u8>>` (retaining length so long prefix-aliasing values reject).

use vstd::prelude::*;

use super::{
    purpose_stored_tag, same_purpose, ChallengeConsumption, ChallengePurpose, StoredTag, TagClass,
};

verus! {

pub open spec fn purpose_literal(purpose: ChallengePurpose) -> Seq<u8> {
    match purpose {
        ChallengePurpose::Login => seq![b'l', b'o', b'g', b'i', b'n'],
        ChallengePurpose::Enroll => seq![b'e', b'n', b'r', b'o', b'l', b'l'],
        ChallengePurpose::WebToken => seq![b'w', b'e', b'b', b'_', b't', b'o', b'k', b'e', b'n'],
    }
}

pub open spec fn spec_stored_tag_copies_prefix(tag: StoredTag, bytes: Seq<u8>) -> bool {
    tag.len as int == bytes.len()
        && tag.bytes[0] == (if bytes.len() > 0 { bytes[0] } else { 0u8 })
        && tag.bytes[1] == (if bytes.len() > 1 { bytes[1] } else { 0u8 })
        && tag.bytes[2] == (if bytes.len() > 2 { bytes[2] } else { 0u8 })
        && tag.bytes[3] == (if bytes.len() > 3 { bytes[3] } else { 0u8 })
        && tag.bytes[4] == (if bytes.len() > 4 { bytes[4] } else { 0u8 })
        && tag.bytes[5] == (if bytes.len() > 5 { bytes[5] } else { 0u8 })
        && tag.bytes[6] == (if bytes.len() > 6 { bytes[6] } else { 0u8 })
        && tag.bytes[7] == (if bytes.len() > 7 { bytes[7] } else { 0u8 })
        && tag.bytes[8] == (if bytes.len() > 8 { bytes[8] } else { 0u8 })
}

pub open spec fn spec_same_stored_tag(a: StoredTag, b: StoredTag) -> bool {
    a.len == b.len
        && (a.len != 5
            || (a.bytes[0] == b.bytes[0]
                && a.bytes[1] == b.bytes[1]
                && a.bytes[2] == b.bytes[2]
                && a.bytes[3] == b.bytes[3]
                && a.bytes[4] == b.bytes[4]))
        && (a.len != 6
            || (a.bytes[0] == b.bytes[0]
                && a.bytes[1] == b.bytes[1]
                && a.bytes[2] == b.bytes[2]
                && a.bytes[3] == b.bytes[3]
                && a.bytes[4] == b.bytes[4]
                && a.bytes[5] == b.bytes[5]))
        && (a.len != 9
            || (a.bytes[0] == b.bytes[0]
                && a.bytes[1] == b.bytes[1]
                && a.bytes[2] == b.bytes[2]
                && a.bytes[3] == b.bytes[3]
                && a.bytes[4] == b.bytes[4]
                && a.bytes[5] == b.bytes[5]
                && a.bytes[6] == b.bytes[6]
                && a.bytes[7] == b.bytes[7]
                && a.bytes[8] == b.bytes[8]))
}

pub open spec fn spec_stored_tag_matches_purpose(tag: StoredTag, purpose: ChallengePurpose) -> bool {
    spec_same_stored_tag(tag, purpose_stored_tag(purpose))
}

pub open spec fn spec_classification_matches(tag: StoredTag, class: TagClass) -> bool {
    match class {
        TagClass::Recognized(purpose) => spec_stored_tag_matches_purpose(tag, purpose),
        TagClass::Unknown => {
            !spec_stored_tag_matches_purpose(tag, ChallengePurpose::Login)
                && !spec_stored_tag_matches_purpose(tag, ChallengePurpose::Enroll)
                && !spec_stored_tag_matches_purpose(tag, ChallengePurpose::WebToken)
        }
    }
}

pub open spec fn spec_classify_stored_tag(tag: StoredTag) -> TagClass {
    if spec_same_stored_tag(tag, purpose_stored_tag(ChallengePurpose::Login)) {
        TagClass::Recognized(ChallengePurpose::Login)
    } else if spec_same_stored_tag(tag, purpose_stored_tag(ChallengePurpose::Enroll)) {
        TagClass::Recognized(ChallengePurpose::Enroll)
    } else if spec_same_stored_tag(tag, purpose_stored_tag(ChallengePurpose::WebToken)) {
        TagClass::Recognized(ChallengePurpose::WebToken)
    } else {
        TagClass::Unknown
    }
}

pub open spec fn spec_consumption_matches(
    stored: Option<StoredTag>,
    expected: ChallengePurpose,
    decision: ChallengeConsumption,
) -> bool {
    match decision {
        ChallengeConsumption::Accepted => match stored {
            Some(tag) => match spec_classify_stored_tag(tag) {
                TagClass::Recognized(actual) => same_purpose(actual, expected),
                TagClass::Unknown => false,
            },
            None => false,
        },
        ChallengeConsumption::Missing => matches!(stored, None),
        ChallengeConsumption::WrongPurpose => match stored {
            None => false,
            Some(tag) => match spec_classify_stored_tag(tag) {
                TagClass::Recognized(actual) => !same_purpose(actual, expected),
                TagClass::Unknown => true,
            },
        },
    }
}

pub open spec fn spec_classify_consumption(
    stored: Option<StoredTag>,
    expected: ChallengePurpose,
) -> ChallengeConsumption {
    match stored {
        None => ChallengeConsumption::Missing,
        Some(tag) => match spec_classify_stored_tag(tag) {
            TagClass::Recognized(actual) => {
                if same_purpose(actual, expected) {
                    ChallengeConsumption::Accepted
                } else {
                    ChallengeConsumption::WrongPurpose
                }
            }
            TagClass::Unknown => ChallengeConsumption::WrongPurpose,
        },
    }
}

/// Independent literal-byte classification over an arbitrary `Option<Seq<u8>>`.
pub open spec fn spec_classify_taken(
    consumed: Option<Seq<u8>>,
    expected: ChallengePurpose,
) -> ChallengeConsumption {
    match consumed {
        None => ChallengeConsumption::Missing,
        Some(bytes) => {
            if bytes =~= purpose_literal(expected) {
                ChallengeConsumption::Accepted
            } else {
                ChallengeConsumption::WrongPurpose
            }
        }
    }
}

pub proof fn literal_tags_are_distinct(a: ChallengePurpose, b: ChallengePurpose)
    ensures
        (purpose_literal(a) =~= purpose_literal(b)) <==> same_purpose(a, b),
{
}

pub proof fn copied_tag_matches_literal(tag: StoredTag, bytes: Seq<u8>, expected: ChallengePurpose)
    requires
        spec_stored_tag_copies_prefix(tag, bytes),
    ensures
        spec_classify_consumption(Some(tag), expected)
            == spec_classify_taken(Some(bytes), expected),
{
    let lit = purpose_literal(expected);
    if bytes =~= lit {
        assert(bytes.len() == lit.len());
    }
    if matches!(
        spec_classify_consumption(Some(tag), expected),
        ChallengeConsumption::Accepted
    ) {
        assert(bytes =~= lit);
    }
}

pub proof fn purpose_tag_self_recognition(issued: ChallengePurpose, consumer: ChallengePurpose)
    ensures
        matches!(
            spec_classify_consumption(Some(purpose_stored_tag(issued)), consumer),
            ChallengeConsumption::Accepted
        ) <==> same_purpose(issued, consumer),
{
}

pub proof fn long_value_never_accepted(tag: StoredTag, bytes: Seq<u8>, expected: ChallengePurpose)
    requires
        spec_stored_tag_copies_prefix(tag, bytes),
        bytes.len() > 9,
    ensures
        matches!(
            spec_classify_consumption(Some(tag), expected),
            ChallengeConsumption::WrongPurpose
        ),
{
}

} // verus!

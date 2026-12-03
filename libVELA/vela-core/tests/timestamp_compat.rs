//! Vaults written by chrono-based clients must still open after the move to
//! jiff, and older chrono clients must read what jiff writes. chrono
//! serialized `DateTime<Utc>` as RFC 3339 with `Z` and 0, 3, 6 or 9
//! fractional digits; mobile clients may also send a numeric offset.

use jiff::Timestamp;
use vela_core::vault::Tombstone;

fn decode(at: &str) -> Timestamp {
    let json = format!(r#"{{"id":"t","deleted_at":"{at}"}}"#);
    serde_json::from_str::<Tombstone>(&json)
        .unwrap_or_else(|e| panic!("{at}: {e}"))
        .deleted_at
}

#[test]
fn reads_every_form_chrono_wrote() {
    let whole: Timestamp = "2026-10-20T10:00:00Z".parse().unwrap();
    assert_eq!(whole.as_second(), 1_792_490_400);
    for (text, nanos) in [
        ("2026-10-20T10:00:00Z", 0),
        ("2026-10-20T10:00:00.120Z", 120_000_000),
        ("2026-10-20T10:00:00.123456Z", 123_456_000),
        ("2026-10-20T10:00:00.123456789Z", 123_456_789),
        ("2026-10-20T10:00:00+00:00", 0),
        ("2026-10-20T12:00:00+02:00", 0),
        ("2026-10-20T05:00:00-05:00", 0),
    ] {
        let at = decode(text);
        assert_eq!(at.as_second(), whole.as_second(), "{text}");
        assert_eq!(at.subsec_nanosecond(), nanos, "{text}");
    }
}

#[test]
fn writes_rfc3339_utc_that_round_trips() {
    for text in [
        "2026-10-20T10:00:00Z",
        "2026-10-20T10:00:00.120Z",
        "2026-10-20T10:00:00.123456789Z",
    ] {
        let tomb = Tombstone { id: "t".into(), deleted_at: decode(text), deleted_by: None };
        let json = serde_json::to_value(&tomb).unwrap();
        let written = json["deleted_at"].as_str().unwrap();
        // RFC 3339 in UTC with a `Z`, which chrono's parser accepts.
        assert!(written.starts_with("2026-10-20T10:00:00") && written.ends_with('Z'), "{written}");
        assert_eq!(decode(written), tomb.deleted_at, "{written}");
    }
}

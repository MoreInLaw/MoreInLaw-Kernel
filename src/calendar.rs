//! Calendar availability rules shared by both sides (the Host website and the phone app):
//! NIP-52 busy blocks (`kind:31922` date-based and `kind:31923` time-based) and the slot
//! rules that decide which times are free.
//!
//! A lawyer's website can publish anonymized `Busy` / `Cancelled` kind-31923 blocks to relays
//! (no client identity or case details) for Nostr-aware readers. The website and the phone app's
//! booking screens decide availability from the office's
//! `/db_api/lawyer_unavailable_slots/{lawyer_id}` endpoint, not from relays. Blocks imported
//! from a firm's outside calendar use the `moreinlaw-ext-` d-tag prefix, and MoreInLaw's own
//! events carry an origin marker (see `build_origin_marker`) so they are never imported back. If
//! either side disagrees on tags, slot length or overlap math, a client sees a free time the
//! office refuses or a taken time that is actually open.

use nostr::prelude::*;

pub use crate::params::{CALENDAR_DATE_KIND, CALENDAR_TIME_KIND};

/// Consultation length in minutes, starting at the top of each bookable hour.
pub const SLOT_DURATION_MINUTES: u16 = 50;
/// Bookable morning start hours (local time), shared by the website and the phone app.
pub const MORNING_HOURS: &[u8] = &[8, 9, 10, 11];

pub const SLOT_STATUS_UNAVAILABLE: &str = "unavailable";
pub const SLOT_STATUS_BOOKED: &str = "booked";
pub const SLOT_STATUS_PENDING: &str = "pending";

/// Prefix for replaceable `d` tags on DB-backed busy blocks mirrored to relays.
pub const BUSY_SLOT_D_PREFIX: &str = "autodrafter-slot-";

/// Prefix for replaceable `d` tags on busy blocks imported from a firm's outside calendar:
/// `moreinlaw-ext-{source}-{id}`.
pub const EXTERNAL_BLOCK_D_PREFIX: &str = "moreinlaw-ext-";

/// Suffix of the origin marker on events MoreInLaw wrote itself:
/// `{booking-id}.{instance-host}@moreinlaw`.
pub const ORIGIN_MARKER_SUFFIX: &str = "@moreinlaw";

const MAX_SOURCE_LEN: usize = 32;
const MAX_EXTERNAL_ID_LEN: usize = 128;

/// When a calendar block applies: either a whole calendar day (`YYYY-MM-DD`, kind 31922) or a
/// half-open unix-second range `[start_secs, end_secs)` (kind 31923).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarRange {
    /// Whole day in `YYYY-MM-DD` form (NIP-52 kind 31922).
    Date(String),
    /// Half-open unix-second interval `[start_secs, end_secs)` (NIP-52 kind 31923).
    Time { start_secs: u64, end_secs: u64 },
}

/// A verified NIP-52 calendar block signed by a lawyer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarBlock {
    pub lawyer: PublicKey,
    pub d: Option<String>,
    pub title: Option<String>,
    pub range: CalendarRange,
    pub cancelled: bool,
    pub created_at: u64,
}

/// True when two half-open intervals `[s1, e1)` and `[s2, e2)` overlap.
/// Touching endpoints (`e1 == s2` or `e2 == s1`) do not overlap.
pub fn slots_overlap(s1: i64, e1: i64, s2: i64, e2: i64) -> bool {
    s1 < e2 && e1 > s2
}

/// True when `[start, end)` is a non-empty time window.
pub fn valid_window(start: i64, end: i64) -> bool {
    end > start
}

/// Strict `YYYY-MM-DD` date check for kind-31922 `start` tags.
pub fn is_iso_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !digits(0..4) || !digits(5..7) || !digits(8..10) {
        return false;
    }
    let month: u8 = raw[5..7].parse().unwrap_or(0);
    let day: u8 = raw[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Builds an anonymized NIP-52 kind-31923 busy (or cancelled) block for `slot_id`, stamped now.
/// Carries no client identity or case text.
pub fn build_busy_block(
    lawyer: &Keys,
    slot_id: i64,
    start_secs: u64,
    end_secs: u64,
    cancelled: bool,
) -> Result<Event, String> {
    build_busy_block_at(
        lawyer,
        slot_id,
        start_secs,
        end_secs,
        cancelled,
        Timestamp::now(),
    )
}

/// Same as `build_busy_block` with an explicit timestamp for deterministic callers and vectors.
pub fn build_busy_block_at(
    lawyer: &Keys,
    slot_id: i64,
    start_secs: u64,
    end_secs: u64,
    cancelled: bool,
    created_at: Timestamp,
) -> Result<Event, String> {
    if slot_id <= 0 {
        return Err("slot_id must be positive".to_string());
    }
    let d = format!("{BUSY_SLOT_D_PREFIX}{slot_id}");
    build_time_block(lawyer, d, start_secs, end_secs, cancelled, created_at)
}

/// Builds an anonymized kind-31923 block for an event imported from a firm's outside calendar,
/// stamped now. `source` is a short lowercase id for the calendar (`[a-z0-9]`, no hyphen) and
/// `id` is the event's id in that calendar. Carries no title, link or client identity.
pub fn build_external_block(
    lawyer: &Keys,
    source: &str,
    id: &str,
    start_secs: u64,
    end_secs: u64,
    cancelled: bool,
) -> Result<Event, String> {
    build_external_block_at(
        lawyer,
        source,
        id,
        start_secs,
        end_secs,
        cancelled,
        Timestamp::now(),
    )
}

/// Same as `build_external_block` with an explicit timestamp for deterministic callers and vectors.
pub fn build_external_block_at(
    lawyer: &Keys,
    source: &str,
    id: &str,
    start_secs: u64,
    end_secs: u64,
    cancelled: bool,
    created_at: Timestamp,
) -> Result<Event, String> {
    let d = external_block_d(source, id)?;
    build_time_block(lawyer, d, start_secs, end_secs, cancelled, created_at)
}

fn build_time_block(
    lawyer: &Keys,
    d: String,
    start_secs: u64,
    end_secs: u64,
    cancelled: bool,
    created_at: Timestamp,
) -> Result<Event, String> {
    if end_secs <= start_secs {
        return Err("calendar block end must be after start".to_string());
    }
    let tag = |parts: &[&str]| Tag::parse(parts.iter().copied()).map_err(|e| format!("could not build tag: {e}"));
    let title = if cancelled { "Cancelled" } else { "Busy" };
    let content = if cancelled { "cancelled" } else { "" };
    let tags = vec![
        Tag::identifier(d),
        tag(&["title", title])?,
        tag(&["start", &start_secs.to_string()])?,
        tag(&["end", &end_secs.to_string()])?,
    ];
    EventBuilder::new(Kind::Custom(CALENDAR_TIME_KIND), content).tags(tags)
        .allow_self_tagging()
        .custom_created_at(created_at)
        .sign_with_keys(lawyer)
        .map_err(|e| format!("could not sign the calendar block: {e}"))
}

fn valid_source(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SOURCE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn valid_external_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_EXTERNAL_ID_LEN && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The replaceable `d` tag for an external block: `moreinlaw-ext-{source}-{id}`.
pub fn external_block_d(source: &str, id: &str) -> Result<String, String> {
    if !valid_source(source) {
        return Err("source must be 1-32 characters of a-z and 0-9".to_string());
    }
    if !valid_external_id(id) {
        return Err("id must be 1-128 printable characters without spaces".to_string());
    }
    Ok(format!("{EXTERNAL_BLOCK_D_PREFIX}{source}-{id}"))
}

/// Splits an external block `d` tag back into `(source, id)`. `None` for any other `d` tag.
pub fn parse_external_block_d(d: &str) -> Option<(&str, &str)> {
    let (source, id) = d.strip_prefix(EXTERNAL_BLOCK_D_PREFIX)?.split_once('-')?;
    (valid_source(source) && valid_external_id(id)).then_some((source, id))
}

fn valid_booking_id(s: &str) -> bool {
    !s.is_empty() && !s.contains(['.', '@']) && s.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_host(s: &str) -> bool {
    !s.is_empty() && !s.contains(['@']) && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The origin marker for an event MoreInLaw wrote itself: `{booking-id}.{instance-host}@moreinlaw`.
/// The booking id may not contain `.` or `@`, so the marker splits back unambiguously.
pub fn build_origin_marker(booking_id: &str, host: &str) -> Result<String, String> {
    if !valid_booking_id(booking_id) {
        return Err("booking id must be printable and contain no '.' or '@'".to_string());
    }
    if !valid_host(host) {
        return Err("instance host must be printable and contain no '@'".to_string());
    }
    Ok(format!("{booking_id}.{host}{ORIGIN_MARKER_SUFFIX}"))
}

/// Splits an origin marker into `(booking_id, host)`. `None` if `uid` is not one of ours.
pub fn parse_origin_marker(uid: &str) -> Option<(&str, &str)> {
    let cut = uid.len().checked_sub(ORIGIN_MARKER_SUFFIX.len())?;
    if !uid.is_char_boundary(cut) || !uid[cut..].eq_ignore_ascii_case(ORIGIN_MARKER_SUFFIX) {
        return None;
    }
    let (booking_id, host) = uid[..cut].split_once('.')?;
    (valid_booking_id(booking_id) && valid_host(host)).then_some((booking_id, host))
}

/// True when `uid` carries MoreInLaw's origin marker, so it must never be imported as a busy block.
pub fn is_moreinlaw_origin(uid: &str) -> bool {
    parse_origin_marker(uid).is_some()
}

/// Verifies a NIP-52 kind-31922 or kind-31923 calendar event signed by `lawyer`.
/// First occurrence of each tag wins so appended duplicate tags cannot shift the blocked window.
pub fn parse_calendar_event(event: &Event, lawyer: &PublicKey) -> Result<CalendarBlock, String> {
    let is_date = event.kind == Kind::Custom(CALENDAR_DATE_KIND);
    let is_time = event.kind == Kind::Custom(CALENDAR_TIME_KIND);
    if !is_date && !is_time {
        return Err("not a calendar event".to_string());
    }
    event
        .verify()
        .map_err(|_| "the calendar event's signature does not verify".to_string())?;
    if &event.pubkey != lawyer {
        return Err("the calendar event was signed by a different key".to_string());
    }

    let (mut d, mut title, mut start, mut end) = (None, None, None, None);
    for t in event.tags.iter() {
        let parts = t.as_slice();
        match (
            parts.first().map(String::as_str),
            parts.get(1).map(String::as_str),
        ) {
            (Some("d"), Some(v)) if d.is_none() => d = Some(v.to_string()),
            (Some("title"), Some(v)) if title.is_none() => title = Some(v.to_string()),
            (Some("start"), Some(v)) if start.is_none() => start = Some(v.to_string()),
            (Some("end"), Some(v)) if end.is_none() => end = Some(v.to_string()),
            _ => {}
        }
    }

    let range = if is_date {
        let date =
            start.ok_or_else(|| "date-based calendar event missing start tag".to_string())?;
        if !is_iso_date(&date) {
            return Err("date-based calendar event start must be YYYY-MM-DD".to_string());
        }
        CalendarRange::Date(date)
    } else {
        let start_secs = start
            .ok_or_else(|| "time-based calendar event missing start tag".to_string())?
            .parse::<u64>()
            .map_err(|_| "time-based calendar event start is not a unix timestamp".to_string())?;
        let end_secs = end
            .ok_or_else(|| "time-based calendar event missing end tag".to_string())?
            .parse::<u64>()
            .map_err(|_| "time-based calendar event end is not a unix timestamp".to_string())?;
        if end_secs <= start_secs {
            return Err("time-based calendar event end must be after start".to_string());
        }
        CalendarRange::Time {
            start_secs,
            end_secs,
        }
    };

    let cancelled = event.content.trim().eq_ignore_ascii_case("cancelled")
        || title
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("cancelled"));

    Ok(CalendarBlock {
        lawyer: *lawyer,
        d,
        title,
        range,
        cancelled,
        created_at: event.created_at.as_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    fn values(ev: &Event) -> Vec<Vec<String>> {
        ev.tags.iter().map(|t| t.as_slice().to_vec()).collect()
    }

    #[test]
    fn busy_block_has_anonymized_wire_shape_and_roundtrips() {
        let lawyer = Keys::generate();
        let ev =
            build_busy_block_at(&lawyer, 42, T0, T0 + 3000, false, Timestamp::from(T0)).unwrap();
        assert_eq!(ev.kind, Kind::Custom(31923));
        assert_eq!(ev.content, "");
        assert_eq!(
            values(&ev),
            vec![
                vec!["d", "autodrafter-slot-42"],
                vec!["title", "Busy"],
                vec!["start", &T0.to_string()],
                vec!["end", &(T0 + 3000).to_string()],
            ]
        );
        let parsed = parse_calendar_event(&ev, &lawyer.public_key()).unwrap();
        assert_eq!(
            parsed,
            CalendarBlock {
                lawyer: lawyer.public_key(),
                d: Some("autodrafter-slot-42".into()),
                title: Some("Busy".into()),
                range: CalendarRange::Time {
                    start_secs: T0,
                    end_secs: T0 + 3000,
                },
                cancelled: false,
                created_at: T0,
            }
        );
    }

    #[test]
    fn cancelled_block_roundtrips_with_cancelled_flag() {
        let lawyer = Keys::generate();
        let ev = build_busy_block(&lawyer, 7, T0, T0 + 3000, true).unwrap();
        assert_eq!(ev.content, "cancelled");
        let parsed = parse_calendar_event(&ev, &lawyer.public_key()).unwrap();
        assert!(parsed.cancelled);
        assert_eq!(parsed.title.as_deref(), Some("Cancelled"));
    }

    #[test]
    fn date_based_event_parses_and_rejects_bad_dates() {
        let lawyer = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(CALENDAR_DATE_KIND), "Court hearing").tags(vec![
                Tag::identifier("day-off-1"),
                Tag::parse(<[&str]>::to_vec(&["start", "2026-12-10"])).unwrap(),
            ])
        .sign_with_keys(&lawyer)
        .unwrap();
        let parsed = parse_calendar_event(&ev, &lawyer.public_key()).unwrap();
        assert_eq!(parsed.range, CalendarRange::Date("2026-12-10".into()));
        assert!(!parsed.cancelled);

        let bad = EventBuilder::new(Kind::Custom(CALENDAR_DATE_KIND), "").tags(vec![Tag::parse(<[&str]>::to_vec(&["start", "2026-13-40"])).unwrap()])
        .sign_with_keys(&lawyer)
        .unwrap();
        assert!(parse_calendar_event(&bad, &lawyer.public_key()).is_err());
    }

    #[test]
    fn parse_refuses_wrong_signer_kind_bad_window_and_duplicate_tag_override() {
        let lawyer = Keys::generate();
        let ev = build_busy_block(&lawyer, 1, T0, T0 + 3000, false).unwrap();
        assert!(parse_calendar_event(&ev, &Keys::generate().public_key()).is_err());

        // Builder refuses inverted window and non-positive slot id.
        assert!(build_busy_block(&lawyer, 0, T0, T0 + 60, false).is_err());
        assert!(build_busy_block(&lawyer, 1, T0, T0, false).is_err());
        assert!(build_busy_block(&lawyer, 1, T0 + 60, T0, false).is_err());

        // First tag wins on duplicate start/end tags.
        let dup = EventBuilder::new(Kind::Custom(CALENDAR_TIME_KIND), "").tags(vec![
                Tag::identifier("autodrafter-slot-9"),
                Tag::parse(<[&str]>::to_vec(&["start", &T0.to_string()])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["end", &(T0 + 3000).to_string()])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["start", &(T0 + 9000).to_string()])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["end", &(T0 + 12000).to_string()])).unwrap(),
            ])
        .sign_with_keys(&lawyer)
        .unwrap();
        let parsed = parse_calendar_event(&dup, &lawyer.public_key()).unwrap();
        assert_eq!(
            parsed.range,
            CalendarRange::Time {
                start_secs: T0,
                end_secs: T0 + 3000,
            }
        );
    }

    #[test]
    fn overlap_and_window_rules_match_half_open_intervals() {
        assert!(valid_window(10, 20));
        assert!(!valid_window(10, 10));
        assert!(!valid_window(20, 10));

        assert!(slots_overlap(10, 20, 15, 25));
        assert!(slots_overlap(10, 20, 10, 20));
        assert!(!slots_overlap(10, 20, 20, 30));
        assert!(!slots_overlap(20, 30, 10, 20));
        assert_eq!(SLOT_DURATION_MINUTES, 50);
        assert_eq!(MORNING_HOURS, &[8, 9, 10, 11]);
    }

    #[test]
    fn external_block_has_anonymized_wire_shape_and_roundtrips() {
        let lawyer = Keys::generate();
        let ev = build_external_block_at(
            &lawyer,
            "gcal",
            "abc123@google.com",
            T0,
            T0 + 3000,
            false,
            Timestamp::from(T0),
        )
        .unwrap();
        assert_eq!(ev.kind, Kind::Custom(31923));
        assert_eq!(ev.content, "");
        assert_eq!(
            values(&ev),
            vec![
                vec!["d", "moreinlaw-ext-gcal-abc123@google.com"],
                vec!["title", "Busy"],
                vec!["start", &T0.to_string()],
                vec!["end", &(T0 + 3000).to_string()],
            ]
        );
        let parsed = parse_calendar_event(&ev, &lawyer.public_key()).unwrap();
        let d = parsed.d.unwrap();
        assert_eq!(
            parse_external_block_d(&d),
            Some(("gcal", "abc123@google.com"))
        );
        assert!(!parsed.cancelled);
    }

    #[test]
    fn external_block_refuses_bad_source_id_and_window() {
        let lawyer = Keys::generate();
        let at = Timestamp::from(T0);
        for (source, id) in [
            ("", "a"),
            ("Google-Cal", "a"),
            ("gcal", ""),
            ("gcal", "has space"),
        ] {
            assert!(
                build_external_block_at(&lawyer, source, id, T0, T0 + 60, false, at).is_err(),
                "{source:?} {id:?}"
            );
        }
        assert!(build_external_block_at(&lawyer, "gcal", "a", T0, T0, false, at).is_err());
        assert!(
            build_external_block_at(&lawyer, "gcal", &"x".repeat(129), T0, T0 + 60, false, at)
                .is_err()
        );
        assert_eq!(parse_external_block_d("autodrafter-slot-42"), None);
        assert_eq!(parse_external_block_d("moreinlaw-ext-gcal-"), None);
    }

    #[test]
    fn origin_marker_roundtrips_and_rejects_foreign_uids() {
        let marker = build_origin_marker("b42", "online.example.com").unwrap();
        assert_eq!(marker, "b42.online.example.com@moreinlaw");
        assert_eq!(
            parse_origin_marker(&marker),
            Some(("b42", "online.example.com"))
        );
        assert!(is_moreinlaw_origin(&marker));
        assert!(is_moreinlaw_origin("b42.online.example.com@MoreInLaw"));

        assert!(!is_moreinlaw_origin("abc123@google.com"));
        assert!(!is_moreinlaw_origin("@moreinlaw"));
        assert!(!is_moreinlaw_origin("nodot@moreinlaw"));
        assert!(build_origin_marker("a.b", "host").is_err());
        assert!(build_origin_marker("a@b", "host").is_err());
        assert!(build_origin_marker("", "host").is_err());
        assert!(build_origin_marker("b42", "").is_err());
    }
}

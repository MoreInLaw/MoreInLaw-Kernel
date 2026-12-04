//! Calendar availability rules shared by both sides (the Host website and the phone app):
//! NIP-52 busy blocks (`kind:31922` date-based and `kind:31923` time-based) and the slot
//! rules that decide which times are free.
//!
//! A lawyer's website publishes anonymized `Busy` / `Cancelled` kind-31923 blocks to relays
//! (no client identity or case details) and both the website and phone app read them alongside
//! the office's `/db_api/lawyer_unavailable_slots/{lawyer_id}` endpoint. If either side
//! disagrees on tags, slot length or overlap math, a client sees a free time the office refuses
//! or a taken time that is actually open.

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
    if end_secs <= start_secs {
        return Err("calendar block end must be after start".to_string());
    }
    let tag = |parts: &[&str]| Tag::parse(parts).map_err(|e| format!("could not build tag: {e}"));
    let title = if cancelled { "Cancelled" } else { "Busy" };
    let content = if cancelled { "cancelled" } else { "" };
    let d = format!("{BUSY_SLOT_D_PREFIX}{slot_id}");
    let tags = vec![
        Tag::identifier(d),
        tag(&["title", title])?,
        tag(&["start", &start_secs.to_string()])?,
        tag(&["end", &end_secs.to_string()])?,
    ];
    EventBuilder::new(Kind::Custom(CALENDAR_TIME_KIND), content, tags)
        .custom_created_at(created_at)
        .to_event(lawyer)
        .map_err(|e| format!("could not sign the calendar block: {e}"))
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
    for t in event.tags() {
        let parts = t.as_vec();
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
        created_at: event.created_at.as_u64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    fn values(ev: &Event) -> Vec<Vec<String>> {
        ev.tags().iter().map(|t| t.as_vec().to_vec()).collect()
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
        let ev = EventBuilder::new(
            Kind::Custom(CALENDAR_DATE_KIND),
            "Court hearing",
            vec![
                Tag::identifier("day-off-1"),
                Tag::parse(&["start", "2026-12-10"]).unwrap(),
            ],
        )
        .to_event(&lawyer)
        .unwrap();
        let parsed = parse_calendar_event(&ev, &lawyer.public_key()).unwrap();
        assert_eq!(parsed.range, CalendarRange::Date("2026-12-10".into()));
        assert!(!parsed.cancelled);

        let bad = EventBuilder::new(
            Kind::Custom(CALENDAR_DATE_KIND),
            "",
            vec![Tag::parse(&["start", "2026-13-40"]).unwrap()],
        )
        .to_event(&lawyer)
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
        let dup = EventBuilder::new(
            Kind::Custom(CALENDAR_TIME_KIND),
            "",
            vec![
                Tag::identifier("autodrafter-slot-9"),
                Tag::parse(&["start", &T0.to_string()]).unwrap(),
                Tag::parse(&["end", &(T0 + 3000).to_string()]).unwrap(),
                Tag::parse(&["start", &(T0 + 9000).to_string()]).unwrap(),
                Tag::parse(&["end", &(T0 + 12000).to_string()]).unwrap(),
            ],
        )
        .to_event(&lawyer)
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
}

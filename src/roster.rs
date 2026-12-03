//! The kind-30000 host-group roster (NIP-51 Follow Set): a Host's signed, publicly-readable
//! list of its staff and lawyers (`lawyer`, `paralegal` or `host`; clients excluded). Every
//! instance and client that reads a Host's roster must agree on its kind, `d` tag and `p` tags.
//!
//! The Host builds and republishes this whenever staff or lawyer membership changes; readers
//! check it with `parse_roster`.

use std::collections::BTreeSet;

use nostr::prelude::*;

pub use crate::params::{ROSTER_D, ROSTER_KIND};

/// Maximum number of member `p` tags accepted or emitted in a single roster event.
pub const MAX_ROSTER_MEMBERS: usize = 10_000;

/// The host-group roster for `members`, stamped now.
pub fn build_roster(host: &Keys, members: &[PublicKey]) -> Result<Event, String> {
    build_roster_at(host, members, Timestamp::now())
}

/// Same as `build_roster` with an explicit time, so a caller with its own clock (and the
/// frozen test vectors) need not read the system one.
pub fn build_roster_at(
    host: &Keys,
    members: &[PublicKey],
    created_at: Timestamp,
) -> Result<Event, String> {
    let sorted: BTreeSet<PublicKey> = members.iter().copied().collect();
    let mut tags = Vec::with_capacity(1 + sorted.len().min(MAX_ROSTER_MEMBERS));
    tags.push(Tag::identifier(ROSTER_D));
    for pk in sorted.into_iter().take(MAX_ROSTER_MEMBERS) {
        tags.push(Tag::public_key(pk));
    }
    EventBuilder::new(Kind::Custom(ROSTER_KIND), "", tags)
        .custom_created_at(created_at)
        .to_event(host)
        .map_err(|e| format!("could not sign the roster: {e}"))
}

/// Checks a kind-30000 host-group roster signed by `host` and returns its valid member keys
/// (sorted, deduped, capped).
pub fn parse_roster(event: &Event, host: &PublicKey) -> Result<Vec<PublicKey>, String> {
    if event.kind != Kind::Custom(ROSTER_KIND) {
        return Err("not a roster event".to_string());
    }
    event
        .verify()
        .map_err(|_| "the roster's signature does not verify".to_string())?;
    if &event.pubkey != host {
        return Err("the roster was signed by a different key".to_string());
    }
    let mut d = None;
    let mut members = BTreeSet::new();
    for tag in event.tags() {
        let parts = tag.as_vec();
        match (
            parts.first().map(String::as_str),
            parts.get(1).map(String::as_str),
        ) {
            // The first `d` tag wins, matching NIP-01 addressable-event rules and `lists`.
            (Some("d"), Some(v)) if d.is_none() => d = Some(v.to_string()),
            (Some("p"), Some(v)) => {
                if let Ok(pk) = PublicKey::from_hex(v) {
                    members.insert(pk);
                }
            }
            _ => {}
        }
    }
    if d.as_deref() != Some(ROSTER_D) {
        return Err("the roster has an unexpected 'd' tag".to_string());
    }
    Ok(members.into_iter().take(MAX_ROSTER_MEMBERS).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_n(n: u32) -> PublicKey {
        let mut bytes = [0u8; 32];
        bytes[28..32].copy_from_slice(&n.to_be_bytes());
        Keys::new(SecretKey::from_slice(&bytes).unwrap()).public_key()
    }

    fn values(ev: &Event) -> Vec<Vec<String>> {
        ev.tags().iter().map(|t| t.as_vec().to_vec()).collect()
    }

    #[test]
    fn roster_is_sorted_deduped_and_roundtrips() {
        let host = Keys::generate();
        let k1 = key_n(1);
        let k2 = key_n(2);
        let k3 = key_n(3);
        let mut expected = vec![k1, k2, k3];
        expected.sort();

        // Pass unsorted and with a duplicate.
        let ev = build_roster(&host, &[k3, k1, k2, k1]).unwrap();
        assert_eq!(ev.kind, Kind::Custom(30000));
        assert_eq!(ev.content, "");

        let mut expected_tags = vec![vec!["d".to_string(), "host-group".to_string()]];
        for pk in &expected {
            expected_tags.push(vec!["p".to_string(), pk.to_hex()]);
        }
        assert_eq!(values(&ev), expected_tags);
        assert_eq!(parse_roster(&ev, &host.public_key()).unwrap(), expected);
    }

    #[test]
    fn empty_roster_builds_and_parses() {
        let host = Keys::generate();
        let ev = build_roster(&host, &[]).unwrap();
        assert_eq!(values(&ev), vec![vec!["d".to_string(), "host-group".to_string()]]);
        assert!(parse_roster(&ev, &host.public_key()).unwrap().is_empty());
    }

    #[test]
    fn parse_roster_rejects_wrong_signer_kind_d_and_tampering() {
        let host = Keys::generate();
        let k1 = key_n(1);
        let ev = build_roster(&host, &[k1]).unwrap();

        // Wrong signer.
        assert!(parse_roster(&ev, &Keys::generate().public_key()).is_err());

        // Wrong kind.
        let other_kind = EventBuilder::new(
            Kind::Custom(30001),
            "",
            vec![Tag::identifier(ROSTER_D), Tag::public_key(k1)],
        )
        .to_event(&host)
        .unwrap();
        assert!(parse_roster(&other_kind, &host.public_key()).is_err());

        // Missing d tag.
        let no_d = EventBuilder::new(Kind::Custom(ROSTER_KIND), "", vec![Tag::public_key(k1)])
            .to_event(&host)
            .unwrap();
        assert!(parse_roster(&no_d, &host.public_key()).is_err());

        // Wrong d tag.
        let wrong_d = EventBuilder::new(
            Kind::Custom(ROSTER_KIND),
            "",
            vec![Tag::identifier("other-group"), Tag::public_key(k1)],
        )
        .to_event(&host)
        .unwrap();
        assert!(parse_roster(&wrong_d, &host.public_key()).is_err());

        // Duplicate d tag: first d wins.
        let bad_first_d = EventBuilder::new(
            Kind::Custom(ROSTER_KIND),
            "",
            vec![
                Tag::identifier("other-group"),
                Tag::identifier(ROSTER_D),
                Tag::public_key(k1),
            ],
        )
        .to_event(&host)
        .unwrap();
        assert!(parse_roster(&bad_first_d, &host.public_key()).is_err());

        let good_first_d = EventBuilder::new(
            Kind::Custom(ROSTER_KIND),
            "",
            vec![
                Tag::identifier(ROSTER_D),
                Tag::identifier("other-group"),
                Tag::public_key(k1),
            ],
        )
        .to_event(&host)
        .unwrap();
        assert_eq!(
            parse_roster(&good_first_d, &host.public_key()).unwrap(),
            vec![k1]
        );

        // Tampered event.
        let k2 = key_n(2);
        let tampered_json = ev.as_json().replace(&k1.to_hex(), &k2.to_hex());
        if let Ok(t) = Event::from_json(&tampered_json) {
            assert!(parse_roster(&t, &host.public_key()).is_err());
        }
    }

    #[test]
    fn parse_roster_ignores_malformed_p_tags_and_unknown_tags() {
        let host = Keys::generate();
        let k1 = key_n(1);
        let ev = EventBuilder::new(
            Kind::Custom(ROSTER_KIND),
            "",
            vec![
                Tag::identifier(ROSTER_D),
                Tag::public_key(k1),
                Tag::parse(&["p", "not-a-hex-key"]).unwrap(),
                Tag::parse(&["title", "ignored"]).unwrap(),
            ],
        )
        .to_event(&host)
        .unwrap();
        assert_eq!(parse_roster(&ev, &host.public_key()).unwrap(), vec![k1]);
    }

    #[test]
    fn roster_caps_the_number_of_members() {
        let host = Keys::generate();
        let many: Vec<PublicKey> = (1..=(MAX_ROSTER_MEMBERS as u32 + 50))
            .map(key_n)
            .collect();

        // Builder caps emitted p tags.
        let built = build_roster(&host, &many).unwrap();
        let p_count = built.tags().iter().filter(|t| t.as_vec()[0] == "p").count();
        assert_eq!(p_count, MAX_ROSTER_MEMBERS);

        // Parser caps oversized incoming events too.
        let tags: Vec<Tag> = std::iter::once(Tag::identifier(ROSTER_D))
            .chain(many.iter().copied().map(Tag::public_key))
            .collect();
        let oversized = EventBuilder::new(Kind::Custom(ROSTER_KIND), "", tags)
            .to_event(&host)
            .unwrap();
        assert_eq!(
            parse_roster(&oversized, &host.public_key()).unwrap().len(),
            MAX_ROSTER_MEMBERS
        );
    }
}

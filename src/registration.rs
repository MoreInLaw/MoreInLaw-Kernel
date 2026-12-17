//! How an organization announces itself to the others: the signed registration naming its
//! address, and the checks every instance runs before believing one. A registration that fails
//! a check is ignored, so the organization never appears on other instances.
//!
//! This runs when a Host publishes its organization and whenever an instance reads
//! registrations from relays. Look here first for a bad slug, an address with a path or a
//! trailing slash, a relay that is not `wss://`, or a signature that does not verify.

use ::url::Url;
use nostr::prelude::*;

use crate::params::routes;
use crate::params::{DEFAULT_RELAYS, MAX_NAME_CHARS, MAX_RELAYS, MAX_URL_CHARS};
pub use crate::params::{DISCOVERY_TAG, REGISTRATION_KIND, SCHEMA_VERSION};

const GEOHASH_ALPHABET: &str = "0123456789bcdefghjkmnpqrstuvwxyz";

/// What a Host says about itself, before it is signed.
#[derive(Debug, Clone, PartialEq)]
pub struct RegistrationInput {
    pub slug: String,
    pub name: String,
    pub portal_url: String,
    pub api_url: Option<String>,
    pub relays: Vec<String>,
    pub geohash: Option<String>,
    /// Logo URL; when unset the builder points at this Host's Branding logo endpoint.
    pub picture: Option<String>,
}

/// A registration that passed every check, with the facts the signature proves.
#[derive(Debug, Clone, PartialEq)]
pub struct HostRegistration {
    pub slug: String,
    pub name: String,
    pub portal_url: String,
    pub api_url: Option<String>,
    pub operator_npub: String,
    pub relays: Vec<String>,
    pub geohash: Option<String>,
    pub picture: Option<String>,
    pub event_id: String,
    pub created_at: i64,
}

pub fn valid_slug(slug: &str) -> bool {
    (2..=63).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The one spelling of a URL we accept: lowercase origin, default port dropped, no trailing
/// slash. The phone app compares the portal origin byte for byte against the `server` tag it
/// signs into a login, so a second spelling of the same site would break sign-in.
pub fn check_https_url(label: &str, raw: &str, allow_path: bool) -> Result<(), String> {
    if raw.is_empty() || raw.chars().count() > MAX_URL_CHARS {
        return Err(format!("{label} must be 1 to {MAX_URL_CHARS} characters"));
    }
    let url = Url::parse(raw).map_err(|_| format!("{label} is not a valid URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(format!("{label} must be an https:// address"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{label} must not contain a username or password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!("{label} must not contain a query or fragment"));
    }
    if !allow_path && url.path() != "/" {
        return Err(format!(
            "{label} must be the site address only, with no path"
        ));
    }
    if raw.ends_with('/') {
        return Err(format!("{label} must not end with a slash"));
    }
    let origin = url.origin().ascii_serialization();
    let canonical = if url.path() == "/" {
        origin
    } else {
        format!("{origin}{}", url.path())
    };
    if canonical != raw {
        return Err(format!("{label} must be written as {canonical}"));
    }
    Ok(())
}

pub fn check_relay(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| format!("relay {raw:?} is not a valid URL"))?;
    let bad = url.scheme() != "wss"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || raw.chars().count() > MAX_URL_CHARS;
    if bad {
        return Err(format!("relay {raw:?} must be a wss:// address"));
    }
    Ok(())
}

pub fn validate_input(input: &RegistrationInput) -> Result<(), String> {
    if !valid_slug(&input.slug) {
        return Err("slug must be 2 to 63 characters of a-z, 0-9 and '-'".to_string());
    }
    let name_len = input.name.chars().count();
    if input.name.trim().is_empty()
        || name_len > MAX_NAME_CHARS
        || input.name.chars().any(char::is_control)
    {
        return Err(format!("name must be 1 to {MAX_NAME_CHARS} characters"));
    }
    check_https_url("url", &input.portal_url, false)?;
    if let Some(api) = &input.api_url {
        check_https_url("api", api, true)?;
    }
    if input.relays.is_empty() || input.relays.len() > MAX_RELAYS {
        return Err(format!("list 1 to {MAX_RELAYS} relays"));
    }
    for relay in &input.relays {
        check_relay(relay)?;
    }
    // Peers only look for registrations on the default relays, so one that lists none of them
    // is never found.
    if !input
        .relays
        .iter()
        .any(|r| DEFAULT_RELAYS.contains(&r.as_str()))
    {
        return Err("list at least one of the default relays".to_string());
    }
    if let Some(p) = &input.picture {
        check_https_url("picture", p, true)?;
    }
    if let Some(g) = &input.geohash {
        let ok = (1..=12).contains(&g.len()) && g.chars().all(|c| GEOHASH_ALPHABET.contains(c));
        if !ok {
            return Err("geohash must be 1 to 12 characters of the geohash alphabet".to_string());
        }
    }
    Ok(())
}

pub fn build_registration_event(keys: &Keys, input: &RegistrationInput) -> Result<Event, String> {
    build_registration_event_at(keys, input, Timestamp::now())
}

/// Same as `build_registration_event` with an explicit time. Ingest keeps the newest event per
/// Host, so tests need to sign an older and a newer one.
pub fn build_registration_event_at(
    keys: &Keys,
    input: &RegistrationInput,
    created_at: Timestamp,
) -> Result<Event, String> {
    validate_input(input)?;
    let tag = |parts: &[&str]| Tag::parse(parts.iter().copied()).map_err(|e| format!("could not build tag: {e}"));

    let mut tags = vec![
        Tag::identifier(input.slug.clone()),
        tag(&["name", &input.name])?,
        tag(&["url", &input.portal_url])?,
    ];
    if let Some(api) = &input.api_url {
        tags.push(tag(&["api", api])?);
    }
    if let Some(g) = &input.geohash {
        tags.push(tag(&["g", g])?);
    }
    let picture = match &input.picture {
        Some(p) => p.clone(),
        None => format!(
            "{}{}",
            effective_api_base(&input.portal_url, input.api_url.as_deref()),
            routes::HOST_BRANDING_LOGO
        ),
    };
    tags.push(tag(&["picture", &picture])?);
    for relay in &input.relays {
        tags.push(tag(&["relay", relay])?);
    }
    tags.push(tag(&["t", DISCOVERY_TAG])?);
    tags.push(tag(&["v", SCHEMA_VERSION])?);

    EventBuilder::new(Kind::Custom(REGISTRATION_KIND), "{}").tags(tags)
        .allow_self_tagging()
        .custom_created_at(created_at)
        .sign_with_keys(keys)
        .map_err(|e| format!("could not sign the registration: {e}"))
}

fn set_once(slot: &mut Option<String>, key: &str, value: String) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("registration repeats the '{key}' tag"));
    }
    *slot = Some(value);
    Ok(())
}

/// Checks a kind-30779 event from a relay. Anything that is not exactly what
/// `build_registration_event` makes is refused, because the signature only proves who sent it,
/// not that what they claim is safe to list.
pub fn parse_registration(event: &Event) -> Result<HostRegistration, String> {
    if event.kind != Kind::Custom(REGISTRATION_KIND) {
        return Err("not a registration event".to_string());
    }
    event
        .verify()
        .map_err(|_| "the registration's signature does not verify".to_string())?;

    let (mut slug, mut name, mut url, mut api, mut geohash, mut version, mut picture) =
        (None, None, None, None, None, None, None);
    let mut relays = Vec::new();
    for tag in event.tags.iter() {
        let parts = tag.as_slice();
        let (Some(key), Some(value)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        let value = value.clone();
        match key.as_str() {
            "d" => set_once(&mut slug, "d", value)?,
            "name" => set_once(&mut name, "name", value)?,
            "url" => set_once(&mut url, "url", value)?,
            "api" => set_once(&mut api, "api", value)?,
            "g" => set_once(&mut geohash, "g", value)?,
            "picture" => set_once(&mut picture, "picture", value)?,
            "v" => set_once(&mut version, "v", value)?,
            "relay" => relays.push(value),
            _ => {}
        }
    }

    if version.as_deref() != Some(SCHEMA_VERSION) {
        return Err("registration has a missing or unsupported version".to_string());
    }
    let input = RegistrationInput {
        slug: slug.ok_or("registration has no 'd' tag")?,
        name: name.ok_or("registration has no 'name' tag")?,
        portal_url: url.ok_or("registration has no 'url' tag")?,
        api_url: api,
        relays,
        geohash,
        picture,
    };
    validate_input(&input)?;

    Ok(HostRegistration {
        slug: input.slug,
        name: input.name,
        portal_url: input.portal_url,
        api_url: input.api_url,
        operator_npub: event
            .pubkey
            .to_bech32()
            .map_err(|e| format!("could not encode the operator key: {e}"))?,
        relays: input.relays,
        geohash: input.geohash,
        picture: input.picture,
        event_id: event.id.to_hex(),
        created_at: event.created_at.as_secs() as i64,
    })
}

/// Where an organization publishes and reads org-to-org events: every default relay, then its
/// own. Own relays are added, never a replacement.
pub fn with_default_relays(own: &[String]) -> Vec<String> {
    let mut all: Vec<String> = DEFAULT_RELAYS.iter().map(|r| r.to_string()).collect();
    for relay in own {
        if !all.contains(relay) {
            all.push(relay.clone());
        }
    }
    all
}

/// The relays a registration lists: the organization's own first, so peers learn them, then
/// default relays up to `MAX_RELAYS`. At most `MAX_RELAYS - 1` own relays are kept, so at least
/// one default is always listed.
pub fn registration_relays(own: &[String]) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    for relay in own {
        if list.len() < MAX_RELAYS - 1 && !list.contains(relay) {
            list.push(relay.clone());
        }
    }
    for relay in DEFAULT_RELAYS {
        if list.len() < MAX_RELAYS && !list.iter().any(|r| r == relay) {
            list.push(relay.to_string());
        }
    }
    list
}

/// Where a client reaches this organization's API: the explicit `api` value, or the portal with
/// `/backend` (how the shipped Caddy config routes the backend).
pub fn effective_api_base(portal_url: &str, api_url: Option<&str>) -> String {
    match api_url {
        Some(api) => api.to_string(),
        None => format!("{portal_url}{}", routes::DEFAULT_API_SUFFIX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> RegistrationInput {
        RegistrationInput {
            slug: "main-org".into(),
            name: "main-org".into(),
            portal_url: "https://main-org.example".into(),
            api_url: None,
            relays: vec!["wss://relay.damus.io".into(), "wss://nos.lol".into()],
            geohash: Some("wdw4f".into()),
            picture: None,
        }
    }

    fn built(keys: &Keys, i: &RegistrationInput) -> Event {
        build_registration_event(keys, i).expect("valid input builds")
    }

    #[test]
    fn registration_roundtrip_builds_and_parses() {
        let keys = Keys::generate();
        let mut i = input();
        i.api_url = Some("https://main-org.example/backend".into());
        let reg = parse_registration(&built(&keys, &i)).unwrap();
        assert_eq!(reg.slug, i.slug);
        assert_eq!(reg.name, i.name);
        assert_eq!(reg.portal_url, i.portal_url);
        assert_eq!(reg.api_url, i.api_url);
        assert_eq!(reg.relays, i.relays);
        assert_eq!(reg.geohash, i.geohash);
        assert_eq!(reg.operator_npub, keys.public_key().to_bech32().unwrap());
    }

    #[test]
    fn picture_defaults_to_branding_logo_and_roundtrips() {
        let keys = Keys::generate();
        let reg = parse_registration(&built(&keys, &input())).unwrap();
        assert_eq!(
            reg.picture.as_deref(),
            Some("https://main-org.example/backend/api/host_branding/logo")
        );
        let mut i = input();
        i.picture = Some("https://cdn.example/logo.png".into());
        let reg = parse_registration(&built(&keys, &i)).unwrap();
        assert_eq!(reg.picture, i.picture);
    }

    #[test]
    fn picture_must_be_https_and_is_validated_on_parse() {
        let mut i = input();
        i.picture = Some("http://cdn.example/logo.png".into());
        assert!(validate_input(&i).is_err());
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(REGISTRATION_KIND), "{}").tags(vec![
                Tag::identifier("main-org"),
                Tag::parse(<[&str]>::to_vec(&["name", "main-org"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["url", "https://main-org.example"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["picture", "javascript:alert(1)"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["relay", "wss://nos.lol"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["v", "1"])).unwrap(),
            ])
        .sign_with_keys(&keys)
        .unwrap();
        assert!(parse_registration(&ev).is_err());
    }

    #[test]
    fn built_registration_carries_the_discovery_tag() {
        let ev = built(&Keys::generate(), &input());
        let has_t = ev.tags.iter().any(|t| {
            let v = t.as_slice();
            v.first().map(String::as_str) == Some("t")
                && v.get(1).map(String::as_str) == Some("moreinlaw")
        });
        assert!(has_t);
    }

    #[test]
    fn registration_without_optional_fields_roundtrips() {
        let keys = Keys::generate();
        let mut i = input();
        i.geohash = None;
        let reg = parse_registration(&built(&keys, &i)).unwrap();
        assert_eq!(reg.api_url, None);
        assert_eq!(reg.geohash, None);
    }

    #[test]
    fn registration_rejects_wrong_kind() {
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(30778), "{}").tags(vec![Tag::identifier("x-org")])
            .sign_with_keys(&keys)
            .unwrap();
        assert!(parse_registration(&ev).is_err());
    }

    #[test]
    fn registration_rejects_bad_slug() {
        for bad in [
            "A-org",
            "a",
            "has_underscore",
            "has space",
            &"a".repeat(64),
            "",
        ] {
            let mut i = input();
            i.slug = bad.into();
            assert!(
                validate_input(&i).is_err(),
                "slug {bad:?} should be rejected"
            );
        }
        for good in ["ab", "main-org", "a1-b2", &"a".repeat(63)] {
            let mut i = input();
            i.slug = good.into();
            assert!(validate_input(&i).is_ok(), "slug {good:?} should pass");
        }
    }

    #[test]
    fn registration_rejects_empty_or_long_name() {
        let mut i = input();
        i.name = "  ".into();
        assert!(validate_input(&i).is_err());
        i.name = "x".repeat(121);
        assert!(validate_input(&i).is_err());
        i.name = "x".repeat(120);
        assert!(validate_input(&i).is_ok());
    }

    #[test]
    fn registration_rejects_http_url() {
        let mut i = input();
        i.portal_url = "http://main-org.example".into();
        assert!(validate_input(&i).is_err());
    }

    #[test]
    fn registration_rejects_url_with_path_slash_query_or_credentials() {
        for bad in [
            "https://main-org.example/",
            "https://main-org.example/app",
            "https://main-org.example?x=1",
            "https://main-org.example#frag",
            "https://user:pw@main-org.example",
            "https://Main-Org.example",
            "https://main-org.example:443",
            "main-org.example",
            "",
        ] {
            let mut i = input();
            i.portal_url = bad.into();
            assert!(
                validate_input(&i).is_err(),
                "portal {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn registration_accepts_url_with_explicit_port() {
        let mut i = input();
        i.portal_url = "https://morein.example:8443".into();
        assert!(validate_input(&i).is_ok());
    }

    #[test]
    fn api_url_accepts_a_path_but_not_a_trailing_slash() {
        let mut i = input();
        i.api_url = Some("https://morein.ph/backend".into());
        assert!(validate_input(&i).is_ok());
        i.api_url = Some("https://morein.ph".into());
        assert!(validate_input(&i).is_ok());
        for bad in [
            "https://morein.ph/backend/",
            "https://morein.ph/",
            "http://morein.ph/backend",
            "https://morein.ph/backend?x=1",
            "https://u:p@morein.ph/backend",
        ] {
            i.api_url = Some(bad.into());
            assert!(
                validate_input(&i).is_err(),
                "api {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn registration_rejects_no_relays_too_many_or_insecure_relays() {
        let mut i = input();
        i.relays = vec![];
        assert!(validate_input(&i).is_err());
        i.relays = (0..11).map(|n| format!("wss://r{n}.example")).collect();
        assert!(validate_input(&i).is_err());
        i.relays = (0..10).map(|n| format!("wss://r{n}.example")).collect();
        assert!(validate_input(&i).is_err(), "none of them is a default");
        i.relays = (0..9).map(|n| format!("wss://r{n}.example")).collect();
        i.relays.push("wss://nostr.mom".into());
        assert!(validate_input(&i).is_ok());
        i.relays = vec!["ws://relay.example".into()];
        assert!(validate_input(&i).is_err());
        i.relays = vec!["https://relay.example".into()];
        assert!(validate_input(&i).is_err());
    }

    #[test]
    fn own_relays_are_added_to_the_defaults_never_replace_them() {
        let own = |v: &[&str]| v.iter().map(|r| r.to_string()).collect::<Vec<_>>();
        let all = with_default_relays(&own(&["wss://own.example", "wss://nos.lol"]));
        assert_eq!(&all[..DEFAULT_RELAYS.len()], DEFAULT_RELAYS);
        assert_eq!(all[DEFAULT_RELAYS.len()..], ["wss://own.example"]);

        let listed = registration_relays(&own(&["wss://own.example"]));
        assert_eq!(listed.len(), MAX_RELAYS);
        assert_eq!(listed[0], "wss://own.example");
        let many: Vec<String> = (0..20).map(|n| format!("wss://r{n}.example")).collect();
        let listed = registration_relays(&many);
        assert_eq!(listed.len(), MAX_RELAYS);
        assert_eq!(listed[MAX_RELAYS - 1], DEFAULT_RELAYS[0]);
        for own in [vec![], many, own(&["wss://nos.lol", "wss://nos.lol"])] {
            let mut i = input();
            i.relays = registration_relays(&own);
            assert!(validate_input(&i).is_ok(), "{:?}", i.relays);
        }
    }

    #[test]
    fn registration_rejects_bad_geohash() {
        for bad in ["WDW4F", "wdwa4", "", &"w".repeat(13), "wdw 4"] {
            let mut i = input();
            i.geohash = Some(bad.into());
            assert!(
                validate_input(&i).is_err(),
                "geohash {bad:?} should be rejected"
            );
        }
        let mut i = input();
        i.geohash = Some("wdw4f8k2m9pq".into());
        assert!(validate_input(&i).is_ok());
    }

    #[test]
    fn registration_rejects_tampered_event() {
        let keys = Keys::generate();
        let json = built(&keys, &input()).as_json();
        let tampered = json.replace("main-org", "Evil Law Firm");
        assert_ne!(json, tampered);
        // A tampered event may be refused when decoded or by parse_registration; either is a rejection.
        if let Ok(ev) = Event::from_json(&tampered) {
            assert!(parse_registration(&ev).is_err());
        }
    }

    #[test]
    fn registration_rejects_missing_or_unknown_version() {
        let keys = Keys::generate();
        let tags = |v: Option<&str>| {
            let mut t = vec![
                Tag::identifier("main-org"),
                Tag::parse(<[&str]>::to_vec(&["name", "main-org"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["url", "https://main-org.example"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["relay", "wss://nos.lol"])).unwrap(),
            ];
            if let Some(v) = v {
                t.push(Tag::parse(<[&str]>::to_vec(&["v", v])).unwrap());
            }
            t
        };
        for v in [None, Some("2")] {
            let ev = EventBuilder::new(Kind::Custom(REGISTRATION_KIND), "{}").tags(tags(v))
                .sign_with_keys(&keys)
                .unwrap();
            assert!(
                parse_registration(&ev).is_err(),
                "version {v:?} should be rejected"
            );
        }
        let ok = EventBuilder::new(Kind::Custom(REGISTRATION_KIND), "{}").tags(tags(Some("1")))
            .sign_with_keys(&keys)
            .unwrap();
        assert!(parse_registration(&ok).is_ok());
    }

    #[test]
    fn registration_rejects_duplicate_identity_tags() {
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(REGISTRATION_KIND), "{}").tags(vec![
                Tag::identifier("main-org"),
                Tag::identifier("other-org"),
                Tag::parse(<[&str]>::to_vec(&["name", "main-org"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["url", "https://main-org.example"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["relay", "wss://nos.lol"])).unwrap(),
                Tag::parse(<[&str]>::to_vec(&["v", "1"])).unwrap(),
            ])
        .sign_with_keys(&keys)
        .unwrap();
        assert!(parse_registration(&ev).is_err());
    }

    #[test]
    fn effective_api_base_defaults_to_portal_backend() {
        assert_eq!(
            effective_api_base("https://morein.ph", None),
            "https://morein.ph/backend"
        );
        assert_eq!(
            effective_api_base("https://morein.ph", Some("https://api.morein.ph")),
            "https://api.morein.ph"
        );
    }
}

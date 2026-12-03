//! The calls the phone app makes on an organization's API: the paths, the JSON on each side,
//! and the checks behind them. The app is built once and talks to every organization, so a copy
//! that renames a path, reshapes a body or loosens a check breaks the app for its own users and
//! for anyone the app sends there.
//!
//! This runs on every sign-in, every lawyer-verification step and every organization listing.
//! Look here first for a sign-in refused as a mismatch, a lawyer shown the wrong state, or an
//! app screen that stops reading a field.

use serde::{Deserialize, Serialize};

/// Paths under an organization's API base that the phone app calls.
pub mod paths {
    pub const LOGIN_CHALLENGE: &str = "/api/login/challenge";
    pub const LOGIN_VERIFY_UNIFIED: &str = "/api/login/verify_unified";
    pub const LOGIN_VERIFY: &str = "/api/login/verify";
    pub const LOGIN_VERIFY_LAWYER: &str = "/api/login/verify_lawyer";
    pub const LOGIN_REFRESH: &str = "/api/login/refresh";
    pub const LOGOUT: &str = "/api/logout";
    pub const LAWYER_VERIFICATION_STATUS: &str = "/api/lawyer_verification/status";
    pub const LAWYER_VERIFICATION_SERVICE_KEY: &str = "/api/lawyer_verification/service_key";
    pub const LAWYER_VERIFICATION_UPLOAD_URLS: &str = "/api/lawyer_verification/upload_urls";
    pub const LAWYER_VERIFICATION_SUBMISSIONS: &str = "/api/lawyer_verification/submissions";
    pub const LAWYER_VERIFICATION_WATERMARKED_COPY: &str =
        "/api/lawyer_verification/watermarked_copy";
    pub const LAWYER_VERIFICATION_WITHDRAW: &str = "/api/lawyer_verification/withdraw";
    pub const LAWYER_APPROVAL_STATUS: &str = "/api/lawyers/approval-status";
    pub const ACCOUNT_BADGE: &str = "/api/account/badge";
    pub const HOST_ORGANIZATIONS: &str = "/api/host_organizations";
    pub const HOST_BRANDING: &str = "/api/host_branding";
}

/// Sign-in: the app fetches a challenge, signs it as a Nostr event and posts it back.
pub mod auth {
    use std::str::FromStr;

    use nostr::hashes::{sha256, Hash};
    use nostr::secp256k1::{schnorr::Signature, Message, XOnlyPublicKey};
    use nostr::{PublicKey, ToBech32, SECP256K1};
    use serde::{Deserialize, Serialize};

    /// Characters in a challenge, all ASCII letters and digits.
    pub const CHALLENGE_LEN: usize = 32;
    /// How long an unclaimed challenge may be kept before it is purged.
    pub const CHALLENGE_TTL_SECS: i64 = 300;

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ChallengeQuery {
        pub npub: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ChallengeResponse {
        pub challenge: String,
    }

    /// Who is signing in. Anything else is refused, so a typo in the app fails loudly instead of
    /// quietly getting the web (cookie-only) behaviour.
    #[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "lowercase")]
    pub enum LoginClient {
        #[default]
        Web,
        /// The phone app, which has no cookie jar and gets the refresh token in the body.
        Native,
    }

    /// The signed login event as the app sends it; `id` and `sig` travel outside it.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct NostrEventPayload {
        pub kind: u32,
        pub created_at: u64,
        pub tags: Vec<Vec<String>>,
        /// The challenge, exactly as issued.
        pub content: String,
        /// Hex public key of the signer.
        pub pubkey: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct VerifyLoginRequest {
        pub npub: String,
        /// Hex Schnorr signature over the event's NIP-01 hash.
        pub signature: String,
        pub event: NostrEventPayload,
        #[serde(default)]
        pub client: LoginClient,
        /// The user chose to register an unknown key. Absent means an unknown key is refused,
        /// so a mistyped key never creates an account by itself.
        #[serde(default)]
        pub register_if_new: bool,
    }

    #[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum LoginStatus {
        Ok,
        PendingApproval,
        Rejected,
        NeedsVerification,
    }

    /// `POST /api/login/verify_unified`. Every key is always present, `null` where it does not
    /// apply, so the app branches on `(status, role)` alone.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct UnifiedLoginResponse {
        pub status: LoginStatus,
        pub role: String,
        pub message: String,
        pub npub: String,
        pub token: String,
        pub approval_status: String,
        pub rejection_feedback: Option<String>,
        pub verification_revoked: bool,
        /// Only for `LoginClient::Native`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh_token: Option<String>,
    }

    /// `POST /api/login/verify`, which signs in (or creates) a client.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ClientLoginResponse {
        pub message: String,
        pub npub: String,
        pub token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh_token: Option<String>,
    }

    /// `POST /api/login/verify_lawyer`.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct LawyerLoginResponse {
        pub status: LoginStatus,
        pub message: String,
        /// Set only with `NeedsVerification`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_to: Option<String>,
        pub npub: String,
        pub token: String,
        /// Present (possibly `null`) only with `Rejected`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub feedback: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh_token: Option<String>,
    }

    /// Body of `POST /api/login/refresh` for a caller that cannot send the refresh cookie.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct RefreshBody {
        #[serde(default)]
        pub refresh_token: Option<String>,
    }

    /// The rotated refresh token is in the body only when it came in the body.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct RefreshResponse {
        pub token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh_token: Option<String>,
    }

    /// `POST /api/logout` and other bodies that carry only a message.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct MessageResponse {
        pub message: String,
    }

    /// Why a signed login was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LoginRejection {
        /// The event does not carry the challenge that was issued.
        ChallengeMismatch,
        /// The signer is not the claimed npub, or the signature does not verify.
        InvalidSignature,
        /// The event names a different organization in its `server` tag.
        ServerMismatch,
    }

    /// The lowercase bech32 npub for a key written as hex, uppercase or `nostr:` text, so one
    /// key never gets a second account under another spelling. Unparsable text is returned as is.
    pub fn canonical_npub(raw: &str) -> String {
        PublicKey::parse(raw)
            .ok()
            .and_then(|key| key.to_bech32().ok())
            .unwrap_or_else(|| raw.to_string())
    }

    /// Whether `sig_hex` is the event's signer's Schnorr signature over its NIP-01 hash.
    pub fn signature_valid(event: &NostrEventPayload, sig_hex: &str) -> bool {
        let serialized = serde_json::json!([
            0,
            event.pubkey,
            event.created_at,
            event.kind,
            event.tags,
            event.content
        ])
        .to_string();
        let hash = sha256::Hash::hash(serialized.as_bytes());
        let Ok(message) = Message::from_digest_slice(hash.as_byte_array()) else {
            return false;
        };
        let Ok(pubkey) = PublicKey::from_str(&event.pubkey) else {
            return false;
        };
        let Ok(xonly) = XOnlyPublicKey::from_slice(&pubkey.to_bytes()) else {
            return false;
        };
        let Ok(signature) = Signature::from_str(sig_hex) else {
            return false;
        };
        SECP256K1
            .verify_schnorr(&signature, &message, &xonly)
            .is_ok()
    }

    /// Scheme, host and port of an http(s) URL; `None` for anything else.
    pub fn origin_of(raw: &str) -> Option<String> {
        let url = ::url::Url::parse(raw.trim()).ok()?;
        matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
    }

    /// Refuses a login signed for a different organization, only while `required` is on (older
    /// app builds sign no `server` tag). The signature covers the tags, so a rogue organization
    /// that fetched a user's challenge here cannot move the signed event elsewhere. Origins are
    /// compared, never whole URLs, so a trailing slash or path is not a mismatch. With no usable
    /// `expected_origin` nothing is compared; the caller must refuse to start in that state.
    pub fn check_server_tag(
        event: &NostrEventPayload,
        expected_origin: Option<&str>,
        required: bool,
    ) -> Result<(), LoginRejection> {
        if !required {
            return Ok(());
        }
        let Some(expected) = expected_origin.and_then(origin_of) else {
            return Ok(());
        };
        let claimed: Vec<&str> = event
            .tags
            .iter()
            .filter(|t| t.first().map(String::as_str) == Some("server"))
            .map(|t| t.get(1).map(String::as_str).unwrap_or(""))
            .collect();
        if !claimed.is_empty()
            && claimed
                .iter()
                .all(|c| origin_of(c).as_deref() == Some(expected.as_str()))
        {
            return Ok(());
        }
        Err(LoginRejection::ServerMismatch)
    }

    /// Every check on a signed login once the caller has taken (and so consumed) the challenge
    /// it issued for `req.npub`. The signature proves who signed, not who the caller says they
    /// are, so the signer must be the claimed npub. Signature before the tag comparison, so a
    /// forged event never reaches it.
    pub fn verify_login(
        req: &VerifyLoginRequest,
        challenge: &str,
        expected_origin: Option<&str>,
        require_server_tag: bool,
    ) -> Result<(), LoginRejection> {
        if req.event.content != challenge {
            return Err(LoginRejection::ChallengeMismatch);
        }
        let claimed = PublicKey::parse(&req.npub).ok();
        let signer = PublicKey::from_str(&req.event.pubkey).ok();
        if claimed.is_none() || claimed != signer {
            return Err(LoginRejection::InvalidSignature);
        }
        if !signature_valid(&req.event, &req.signature) {
            return Err(LoginRejection::InvalidSignature);
        }
        check_server_tag(&req.event, expected_origin, require_server_tag)
    }
}

/// A lawyer's verification: uploads, the signed manifest (see `crate::manifest`), its review and
/// the stamped copy handed back.
pub mod lawyer_verification {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    pub struct SubmissionBody {
        /// The kind-4777 manifest, checked with `crate::manifest::verify_manifest`.
        pub event: serde_json::Value,
        pub wrapped_file_key: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct SubmissionCreated {
        pub id: i64,
        pub status: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ServiceKeyResponse {
        pub npub: String,
        pub key_version: i64,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct UploadUrl {
        /// One of `crate::manifest::KINDS`.
        pub kind: String,
        pub key: String,
        pub url: String,
        /// RFC 3339, whole seconds, UTC.
        pub expires_at: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct UploadUrlsResponse {
        pub uploads: Vec<UploadUrl>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct CopyFile {
        pub kind: String,
        pub mime: String,
        pub url: String,
        pub sha256: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct WatermarkedCopy {
        pub wrapped_file_key: String,
        pub service_npub: String,
        pub files: Vec<CopyFile>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct WithdrawResponse {
        pub role: String,
    }

    /// Why a revoked verification ended. Only a revoked status carries it, so a lawyer back in
    /// review or approved again is never shown an old reason.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct Revocation {
        pub revoked_reason: Option<String>,
        pub revoked_note: Option<String>,
        /// RFC 3339, whole seconds, UTC.
        pub revoked_at: Option<String>,
        /// Set only when the reason is `inactive`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub inactive_days: Option<i64>,
    }

    /// `GET /api/lawyer_verification/status`.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct VerificationStatus {
        /// One word from `verification_state`.
        pub status: String,
        pub expires_at: Option<String>,
        pub rejection_feedback: Option<String>,
        pub resubmit_parts: Option<Vec<String>>,
        pub attempts_left: Option<i64>,
        /// One word from `watermarked_copy_state`.
        pub watermarked_copy: Option<String>,
        pub watermarked_copy_fetched_at: Option<String>,
        #[serde(flatten)]
        pub revocation: Option<Revocation>,
    }

    /// The caller's verification state folded to one word: `revoked`, `pending`, `active`,
    /// `expired`, `rejected` or `none`. A lost (compromised) key stays revoked even with a stray
    /// pending submission.
    pub fn verification_state(
        approval: &str,
        verification: &str,
        has_pending_submission: bool,
        submission_count: i64,
        within_window: bool,
    ) -> &'static str {
        match (approval, verification) {
            (_, "compromised") => "revoked",
            (_, "revoked") if has_pending_submission => "pending",
            (_, "revoked") => "revoked",
            ("approved", _) if within_window => "active",
            ("approved", _) => "expired",
            ("rejected", _) => "rejected",
            _ if submission_count > 0 => "pending",
            _ => "none",
        }
    }

    /// Where the approved lawyer's watermarked copy stands: `ready`, `destroyed` or `preparing`.
    pub fn watermarked_copy_state(has_hash: bool, keys_present: bool) -> &'static str {
        match (has_hash, keys_present) {
            (true, true) => "ready",
            (true, false) => "destroyed",
            (false, _) => "preparing",
        }
    }

    /// The revocation fields for `status`, or `None` unless it is `revoked`.
    pub fn revocation(
        status: &str,
        reason: Option<&str>,
        note: Option<&str>,
        at_rfc3339: Option<&str>,
        inactive_days: i64,
    ) -> Option<Revocation> {
        (status == "revoked").then(|| Revocation {
            revoked_reason: reason.map(str::to_string),
            revoked_note: note.map(str::to_string),
            revoked_at: at_rfc3339.map(str::to_string),
            inactive_days: (reason == Some("inactive")).then_some(inactive_days),
        })
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ApprovalStatusQuery {
        pub npub: String,
    }

    /// `GET /api/lawyers/approval-status`: public and npub-keyed, so bare status only.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ApprovalStatusResponse {
        pub approval_status: String,
    }

    /// What the public check says for an account. Anyone who is not a lawyer reads `rejected`:
    /// a removed lawyer is re-created as a client by the app's next sign-in, and must not read as
    /// approved and unlock the app as a verified lawyer.
    pub fn public_approval_status<'a>(role: &str, approval: &'a str) -> &'a str {
        if role == "lawyer" {
            approval
        } else {
            "rejected"
        }
    }
}

/// The caller's own badge and the organizations the app lists.
pub mod account {
    use serde::{Deserialize, Serialize};

    /// `GET /api/account/badge`: the caller's own active badge; 404 until one is issued.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct AccountBadgeResponse {
        pub badge_image: String,
        pub badge_type: String,
        /// RFC 3339.
        pub issued_at: String,
        pub badge_version: i16,
        /// `null` until the NIP-58 award is published; the app must not treat that as an error.
        pub nip58_award_event_id: Option<String>,
        pub nip58_badge_coordinate: Option<String>,
    }

    /// One entry of `GET /api/host_organizations`: enough to list an active organization and
    /// reach it, nothing more.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct PublicHostOrganization {
        pub slug: String,
        pub name: String,
        pub portal_url: String,
        pub api_url: String,
        pub geohash: Option<String>,
    }

    /// One mode's colours, each a `#rrggbb` or `rgba(...)`.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct OrgPalette {
        pub surface: String,
        pub card: String,
        pub border: String,
        pub text: String,
        pub muted: String,
        pub disabled: String,
        pub accent: String,
        pub on_accent: String,
        pub bar: String,
        pub on_bar: String,
        pub highlight: String,
        pub mark_ink: String,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct OrgPalettes {
        pub light: OrgPalette,
        pub dark: OrgPalette,
    }

    /// `GET /api/host_branding`. The app sanitises every value before use; the shape is fixed here.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct HostBrandingResponse {
        pub product_name: Option<String>,
        pub welcome_line: Option<String>,
        pub accent_color: Option<String>,
        pub sidebar_color: Option<String>,
        pub highlight_color: Option<String>,
        pub icon_key: Option<String>,
        pub logo_data_url: Option<String>,
        pub banner_headline: Option<String>,
        pub banner_image_data_url: Option<String>,
        pub privacy_org_name: Option<String>,
        pub privacy_org_address: Option<String>,
        pub privacy_contact_name: Option<String>,
        pub privacy_contact_email: Option<String>,
        pub logo_kind: String,
        pub icon_tile_bg: Option<String>,
        pub icon_tile_ink: Option<String>,
        pub icon_ink_light: Option<String>,
        pub icon_ink_dark: Option<String>,
        pub palettes: OrgPalettes,
        pub org_icon_data_url: Option<String>,
        pub org_icon_everywhere: bool,
    }
}

/// An error body: `{error, code}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
    pub code: String,
}

#[cfg(test)]
mod tests {
    use super::account::*;
    use super::auth::*;
    use super::lawyer_verification::*;
    use super::paths;
    use nostr::prelude::*;
    use serde_json::json;

    const ORG: &str = "https://morein.ph";
    const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyz012345";

    fn signed(keys: &Keys, content: &str, tags: &[&[&str]]) -> VerifyLoginRequest {
        let tags = tags
            .iter()
            .map(|t| Tag::parse(t).unwrap())
            .collect::<Vec<_>>();
        let ev = EventBuilder::new(Kind::Custom(22242), content, tags)
            .to_event(keys)
            .unwrap();
        VerifyLoginRequest {
            npub: keys.public_key().to_bech32().unwrap(),
            signature: ev.sig.to_string(),
            event: NostrEventPayload {
                kind: ev.kind.as_u64() as u32,
                created_at: ev.created_at.as_u64(),
                tags: ev.tags().iter().map(|t| t.as_vec().to_vec()).collect(),
                content: ev.content.clone(),
                pubkey: ev.pubkey.to_hex(),
            },
            client: LoginClient::Native,
            register_if_new: false,
        }
    }

    #[test]
    fn paths_are_frozen() {
        assert_eq!(
            [
                paths::LOGIN_CHALLENGE,
                paths::LOGIN_VERIFY_UNIFIED,
                paths::LOGIN_VERIFY,
                paths::LOGIN_VERIFY_LAWYER,
                paths::LOGIN_REFRESH,
                paths::LOGOUT,
                paths::LAWYER_VERIFICATION_STATUS,
                paths::LAWYER_VERIFICATION_SERVICE_KEY,
                paths::LAWYER_VERIFICATION_UPLOAD_URLS,
                paths::LAWYER_VERIFICATION_SUBMISSIONS,
                paths::LAWYER_VERIFICATION_WATERMARKED_COPY,
                paths::LAWYER_VERIFICATION_WITHDRAW,
                paths::LAWYER_APPROVAL_STATUS,
                paths::ACCOUNT_BADGE,
                paths::HOST_ORGANIZATIONS,
                paths::HOST_BRANDING,
            ],
            [
                "/api/login/challenge",
                "/api/login/verify_unified",
                "/api/login/verify",
                "/api/login/verify_lawyer",
                "/api/login/refresh",
                "/api/logout",
                "/api/lawyer_verification/status",
                "/api/lawyer_verification/service_key",
                "/api/lawyer_verification/upload_urls",
                "/api/lawyer_verification/submissions",
                "/api/lawyer_verification/watermarked_copy",
                "/api/lawyer_verification/withdraw",
                "/api/lawyers/approval-status",
                "/api/account/badge",
                "/api/host_organizations",
                "/api/host_branding",
            ]
        );
        assert_eq!((CHALLENGE_LEN, CHALLENGE_TTL_SECS), (32, 300));
    }

    #[test]
    fn a_signed_login_verifies() {
        let keys = Keys::generate();
        let req = signed(&keys, CHALLENGE, &[&["server", ORG]]);
        assert_eq!(verify_login(&req, CHALLENGE, Some(ORG), true), Ok(()));
        assert_eq!(verify_login(&req, CHALLENGE, None, false), Ok(()));
    }

    #[test]
    fn login_rejects_each_mismatch() {
        let keys = Keys::generate();
        let req = signed(&keys, CHALLENGE, &[]);
        assert_eq!(
            verify_login(&req, "another-challenge", None, false),
            Err(LoginRejection::ChallengeMismatch)
        );

        let mut other = req.clone();
        other.npub = Keys::generate().public_key().to_bech32().unwrap();
        assert_eq!(
            verify_login(&other, CHALLENGE, None, false),
            Err(LoginRejection::InvalidSignature),
            "signer is not the claimed npub"
        );
        other.npub = "not a key".into();
        assert_eq!(
            verify_login(&other, CHALLENGE, None, false),
            Err(LoginRejection::InvalidSignature)
        );

        for tamper in [
            |r: &mut VerifyLoginRequest| r.event.created_at += 1,
            |r: &mut VerifyLoginRequest| r.event.kind = 1,
            |r: &mut VerifyLoginRequest| r.event.tags.push(vec!["server".into(), ORG.into()]),
            |r: &mut VerifyLoginRequest| r.signature = "00".repeat(64),
            |r: &mut VerifyLoginRequest| r.signature = "zz".into(),
        ] {
            let mut bad = req.clone();
            tamper(&mut bad);
            assert_eq!(
                verify_login(&bad, CHALLENGE, None, false),
                Err(LoginRejection::InvalidSignature)
            );
        }
    }

    #[test]
    fn server_tag_is_enforced_only_when_required() {
        let keys = Keys::generate();
        let none = signed(&keys, CHALLENGE, &[]);
        let other = signed(&keys, CHALLENGE, &[&["server", "https://evil.example"]]);
        let mixed = signed(
            &keys,
            CHALLENGE,
            &[&["server", ORG], &["server", "https://evil.example"]],
        );
        let empty = signed(&keys, CHALLENGE, &[&["server"]]);
        for req in [&none, &other, &mixed, &empty] {
            assert_eq!(
                verify_login(req, CHALLENGE, Some(ORG), true),
                Err(LoginRejection::ServerMismatch)
            );
            assert_eq!(verify_login(req, CHALLENGE, Some(ORG), false), Ok(()));
        }
        for same in [
            "https://morein.ph/",
            "https://morein.ph/backend",
            "https://MOREIN.ph:443",
        ] {
            let req = signed(&keys, CHALLENGE, &[&["server", same]]);
            assert_eq!(
                verify_login(&req, CHALLENGE, Some(ORG), true),
                Ok(()),
                "{same}"
            );
        }
        let http = signed(&keys, CHALLENGE, &[&["server", "http://morein.ph"]]);
        assert_eq!(
            verify_login(&http, CHALLENGE, Some(ORG), true),
            Err(LoginRejection::ServerMismatch)
        );
    }

    #[test]
    fn canonical_npub_folds_spellings() {
        let keys = Keys::generate();
        let npub = keys.public_key().to_bech32().unwrap();
        assert_eq!(canonical_npub(&keys.public_key().to_hex()), npub);
        assert_eq!(canonical_npub(&npub), npub);
        assert_eq!(canonical_npub("not a key"), "not a key");
    }

    #[test]
    fn login_request_wire_shape() {
        let req: VerifyLoginRequest = serde_json::from_value(json!({
            "npub": "n", "signature": "s",
            "event": {"kind": 1, "created_at": 0, "tags": [], "content": "c", "pubkey": "p"}
        }))
        .unwrap();
        assert_eq!((req.client, req.register_if_new), (LoginClient::Web, false));
        let parse = |v| serde_json::from_value::<LoginClient>(v);
        assert_eq!(parse(json!("native")).unwrap(), LoginClient::Native);
        for bad in [json!("Native"), json!("ios"), json!(""), json!(1)] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn login_response_wire_shapes() {
        let unified = UnifiedLoginResponse {
            status: LoginStatus::PendingApproval,
            role: "lawyer".into(),
            message: "m".into(),
            npub: "n".into(),
            token: "t".into(),
            approval_status: "pending".into(),
            rejection_feedback: None,
            verification_revoked: false,
            refresh_token: None,
        };
        assert_eq!(
            serde_json::to_value(&unified).unwrap(),
            json!({"status": "pending_approval", "role": "lawyer", "message": "m", "npub": "n",
                   "token": "t", "approval_status": "pending", "rejection_feedback": null,
                   "verification_revoked": false})
        );
        let lawyer = |feedback| LawyerLoginResponse {
            status: LoginStatus::Rejected,
            message: "m".into(),
            redirect_to: None,
            npub: "n".into(),
            token: "t".into(),
            feedback,
            refresh_token: Some("r".into()),
        };
        assert_eq!(
            serde_json::to_value(lawyer(Some(None))).unwrap(),
            json!({"status": "rejected", "message": "m", "npub": "n", "token": "t",
                   "feedback": null, "refresh_token": "r"})
        );
        assert!(serde_json::to_value(lawyer(None))
            .unwrap()
            .get("feedback")
            .is_none());
        assert_eq!(
            serde_json::to_value(LoginStatus::NeedsVerification).unwrap(),
            json!("needs_verification")
        );
    }

    #[test]
    fn verification_state_precedence() {
        assert_eq!(
            verification_state("approved", "compromised", true, 2, true),
            "revoked"
        );
        assert_eq!(
            verification_state("pending", "revoked", true, 2, true),
            "pending"
        );
        assert_eq!(
            verification_state("pending", "revoked", false, 2, true),
            "revoked"
        );
        assert_eq!(
            verification_state("approved", "active", false, 1, true),
            "active"
        );
        assert_eq!(
            verification_state("approved", "active", false, 1, false),
            "expired"
        );
        assert_eq!(
            verification_state("rejected", "active", false, 1, true),
            "rejected"
        );
        assert_eq!(
            verification_state("pending", "active", true, 1, true),
            "pending"
        );
        assert_eq!(
            verification_state("pending", "active", false, 0, true),
            "none"
        );
        assert_eq!(watermarked_copy_state(true, true), "ready");
        assert_eq!(watermarked_copy_state(true, false), "destroyed");
        assert_eq!(watermarked_copy_state(false, false), "preparing");
        assert_eq!(watermarked_copy_state(false, true), "preparing");
    }

    #[test]
    fn revocation_fields_only_for_revoked() {
        let status = |revocation| VerificationStatus {
            status: "revoked".into(),
            expires_at: None,
            rejection_feedback: None,
            resubmit_parts: None,
            attempts_left: None,
            watermarked_copy: None,
            watermarked_copy_fetched_at: None,
            revocation,
        };
        assert_eq!(revocation("active", Some("inactive"), None, None, 90), None);
        let r = revocation(
            "revoked",
            Some("inactive"),
            None,
            Some("2026-01-01T00:00:00Z"),
            90,
        );
        let v = serde_json::to_value(status(r)).unwrap();
        assert_eq!(v["revoked_reason"], "inactive");
        assert_eq!(v["revoked_note"], json!(null));
        assert_eq!(v["revoked_at"], "2026-01-01T00:00:00Z");
        assert_eq!(v["inactive_days"], 90);
        let v = serde_json::to_value(status(revocation("revoked", Some("fraud"), None, None, 90)))
            .unwrap();
        assert!(v.get("inactive_days").is_none());
        assert_eq!(v["revoked_at"], json!(null));
        let v = serde_json::to_value(status(None)).unwrap();
        assert!(v.get("revoked_reason").is_none());
    }

    #[test]
    fn a_non_lawyer_reads_rejected() {
        for role in ["client", "host", "guest", "paralegal"] {
            assert_eq!(
                public_approval_status(role, "approved"),
                "rejected",
                "{role}"
            );
        }
        assert_eq!(public_approval_status("lawyer", "approved"), "approved");
        assert_eq!(public_approval_status("lawyer", "pending"), "pending");
    }

    #[test]
    fn listing_and_branding_shapes_roundtrip() {
        let org: PublicHostOrganization = serde_json::from_value(json!({
            "slug": "main-org", "name": "Main", "portal_url": "https://main-org.example",
            "api_url": "https://main-org.example/backend", "geohash": null
        }))
        .unwrap();
        assert_eq!(org.geohash, None);
        let branding = HostBrandingResponse {
            logo_kind: "wordmark".into(),
            ..Default::default()
        };
        let v = serde_json::to_value(&branding).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 21);
        assert_eq!(v["palettes"]["light"].as_object().unwrap().len(), 12);
        assert_eq!(
            serde_json::from_value::<HostBrandingResponse>(v).unwrap(),
            branding
        );
    }
}

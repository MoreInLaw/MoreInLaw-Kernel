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
    /// Public directory of approved lawyers (`GET`, optional query filters or paging).
    pub const LAWYERS_LIST: &str = "/db_api/lawyers";
    /// Public practice-area vocabulary (`GET`).
    pub const PRACTICE_AREAS: &str = "/db_api/practice_areas";
    /// Lawyer availability: `GET /{lawyer_id}` (public) or `GET` (authenticated lawyer's own).
    pub const LAWYER_UNAVAILABLE_SLOTS: &str = "/db_api/lawyer_unavailable_slots";
    /// Create a paid or pro-bono booking (`POST`, authenticated).
    pub const BOOKING_ADD: &str = "/db_api/add_booked_slot";
    /// Hold a time slot while payment completes (`POST`, authenticated).
    pub const BOOKING_RESERVE: &str = "/db_api/reserve_slot";
    /// Release an unpaid slot hold (`POST`, authenticated).
    pub const BOOKING_RELEASE: &str = "/db_api/release_slot";
    /// Signed-in client's own bookings across all lawyers (`GET`, authenticated).
    pub const BOOKING_CLIENT_LIST: &str = "/db_api/my_client_bookings";
    /// Signed-in lawyer's own bookings (`GET`, authenticated).
    pub const BOOKING_LAWYER_LIST: &str = "/db_api/lawyer_bookings";
    /// Signed-in client's bookings with one lawyer: `GET /{lawyer_id}` (authenticated).
    pub const BOOKING_CLIENT_FOR_LAWYER: &str = "/db_api/get_my_bookings";
    /// Portal deep-link prefix for booking a lawyer in the web portal: `{portal_url}/book/{lawyer_id}`.
    pub const BOOKING_PORTAL_PREFIX: &str = "/book";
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
    /// Maximum tags accepted on a login event before hashing, preventing tag-flood DoS.
    pub const MAX_LOGIN_TAGS: usize = 32;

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
        // Reject oversized tag lists before serializing/hashing to prevent CPU/memory DoS.
        if event.tags.len() > MAX_LOGIN_TAGS {
            return false;
        }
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
    /// compared, never whole URLs, so a trailing slash or path is not a mismatch. Fails closed
    /// when `required` is on and `expected_origin` is missing or unparseable, so a misconfigured
    /// server cannot silently disable replay protection.
    pub fn check_server_tag(
        event: &NostrEventPayload,
        expected_origin: Option<&str>,
        required: bool,
    ) -> Result<(), LoginRejection> {
        if !required {
            return Ok(());
        }
        let Some(expected) = expected_origin.and_then(origin_of) else {
            return Err(LoginRejection::ServerMismatch);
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

/// Calendar availability read by both the Host website and the phone app.
pub mod calendar {
    use serde::{Deserialize, Serialize};

    /// Wrapper for a lawyer's Nostr public key in availability responses.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct LawyerNpub {
        pub npub: String,
    }

    /// One busy, booked, or held time slot returned by
    /// `GET /db_api/lawyer_unavailable_slots/{lawyer_id}` and `GET /db_api/lawyer_unavailable_slots`.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct BusySlot {
        pub id: i64,
        pub lawyer_id: i64,
        #[serde(default)]
        pub client_id: Option<i64>,
        /// RFC 3339 start timestamp.
        pub start_time: String,
        /// RFC 3339 end timestamp.
        pub end_time: String,
        /// `"unavailable"`, `"booked"`, or `"pending"`.
        pub status: String,
        #[serde(default)]
        pub reason: Option<String>,
        #[serde(default)]
        pub attorney_confirmed: bool,
        #[serde(default)]
        pub event_type: Option<String>,
        #[serde(default)]
        pub title: Option<String>,
        #[serde(default)]
        pub description: Option<String>,
    }

    /// `GET /db_api/lawyer_unavailable_slots/{lawyer_id}`: public availability for one lawyer.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct LawyerAvailabilityResponse {
        pub npub: LawyerNpub,
        pub slots: Vec<BusySlot>,
    }
}

/// Booking requests, slot holds, and portal booking redirects shared by the phone app and website.
pub mod bookings {
    use serde::{Deserialize, Serialize};

    use crate::api::paths::BOOKING_PORTAL_PREFIX;
    use crate::registration::check_https_url;

    pub const PAYMENT_METHOD_LIGHTNING: &str = "lightning";
    pub const PAYMENT_METHOD_ONCHAIN: &str = "onchain";

    /// `POST /db_api/reserve_slot`: short-lived hold while payment settles.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ReserveSlotRequest {
        pub lawyer_id: i64,
        /// RFC 3339 start timestamp.
        pub start_time: String,
        /// RFC 3339 end timestamp.
        pub end_time: String,
        /// `"lightning"` or `"onchain"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payment_method: Option<String>,
    }

    /// `POST /db_api/release_slot`: releases an unpaid hold.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ReleaseSlotRequest {
        pub lawyer_id: i64,
        /// RFC 3339 start timestamp.
        pub start_time: String,
        /// RFC 3339 end timestamp.
        pub end_time: String,
    }

    /// `POST /db_api/add_booked_slot`: commits a paid or pro-bono consultation booking.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct BookingRequest {
        /// RFC 3339 start timestamp.
        pub start_time: String,
        /// RFC 3339 end timestamp.
        pub end_time: String,
        pub lawyer_id: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payment_tier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lightning_payment_hash: Option<String>,
        /// Always refused when set: screenshot proof was retired in favour of server-verified payment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payment_proof_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payment_method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub invoice_id: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub onchain_payment_id: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub probono_code: Option<String>,
    }

    /// One consultation returned by `/db_api/my_client_bookings`, `/db_api/lawyer_bookings`,
    /// or `/db_api/get_my_bookings/{lawyer_id}`.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct BookingSummary {
        pub id: i64,
        #[serde(default)]
        pub lawyer_id: Option<i64>,
        #[serde(default)]
        pub lawyer_npub: Option<String>,
        #[serde(default)]
        pub client_npub: Option<String>,
        pub start_time: String,
        pub end_time: String,
        #[serde(default)]
        pub status: String,
        #[serde(default)]
        pub reason: Option<String>,
        #[serde(default)]
        pub attorney_confirmed: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BookingRejection {
        InvalidLawyerId,
        MissingWindow,
        ScreenshotProofRetired,
        UnknownPaymentMethod,
    }

    /// Pure request checks both the phone app and the backend agree on before touching storage.
    pub fn validate_booking_request(req: &BookingRequest) -> Result<(), BookingRejection> {
        if req.lawyer_id <= 0 {
            return Err(BookingRejection::InvalidLawyerId);
        }
        if req.start_time.trim().is_empty() || req.end_time.trim().is_empty() {
            return Err(BookingRejection::MissingWindow);
        }
        if req.payment_proof_key.is_some() {
            return Err(BookingRejection::ScreenshotProofRetired);
        }
        if let Some(method) = req.payment_method.as_deref() {
            if method != PAYMENT_METHOD_LIGHTNING && method != PAYMENT_METHOD_ONCHAIN {
                return Err(BookingRejection::UnknownPaymentMethod);
            }
        }
        Ok(())
    }

    /// Who may book a consultation: any client, or an approved lawyer booking a colleague.
    pub fn may_book_role(role: &str, approved_lawyer: bool) -> bool {
        role == "client" || (role == "lawyer" && approved_lawyer)
    }

    /// Builds the canonical portal booking redirect URL `{portal_url}/book/{lawyer_id}`.
    /// Refuses non-HTTPS portal URLs and non-positive lawyer IDs so redirects stay on-site.
    pub fn booking_redirect_url(portal_url: &str, lawyer_id: i64) -> Result<String, String> {
        if lawyer_id <= 0 {
            return Err("lawyer_id must be positive".to_string());
        }
        let trimmed = portal_url.trim();
        check_https_url("portal_url", trimmed, false)?;
        let base = trimmed.trim_end_matches('/');
        Ok(format!("{base}{BOOKING_PORTAL_PREFIX}/{lawyer_id}"))
    }
}

/// Public lawyer directory (`GET /db_api/lawyers`) and practice-area filtering.
pub mod lawyers {
    use serde::{Deserialize, Serialize};

    pub const LAWYER_PAGE_DEFAULT: i64 = 9;
    pub const LAWYER_PAGE_MAX: i64 = 50;
    pub const LAWYER_PAGE_OFFSET_MAX: i64 = 100_000;
    pub const LAWYER_SEARCH_MAX: usize = 100;

    /// One approved lawyer in `GET /db_api/lawyers`. Fields a lawyer has not filled in are `None`,
    /// and the lawyer stays listed; city and avatar photo live on the lawyer's `kind:0` profile.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct PublicLawyer {
        pub id: i64,
        pub npub: String,
        #[serde(default)]
        pub specialization: Vec<String>,
        #[serde(default)]
        pub has_badge: bool,
        #[serde(default)]
        pub verified_name: Option<String>,
        #[serde(default)]
        pub nostr_display_name: Option<String>,
        #[serde(default)]
        pub geohash: Option<String>,
        #[serde(default)]
        pub years_of_practice: Option<i32>,
    }

    /// Query parameters for `GET /db_api/lawyers`. Any of `limit`, `offset`, `q` or `exclude`
    /// switches the response from a flat `Vec<PublicLawyer>` to `LawyerDirectoryPage`.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct LawyersFilterQuery {
        #[serde(default)]
        pub specialization: Option<String>,
        #[serde(default)]
        pub limit: Option<String>,
        #[serde(default)]
        pub offset: Option<String>,
        #[serde(default)]
        pub q: Option<String>,
        #[serde(default)]
        pub exclude: Option<String>,
    }

    /// Normalized paging parameters produced by `parse_lawyer_page`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LawyerPageParams {
        pub limit: i64,
        pub offset: i64,
        pub query: Option<String>,
        pub exclude: Option<String>,
    }

    /// One page of `GET /db_api/lawyers` when paging parameters are present.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct LawyerDirectoryPage {
        pub items: Vec<PublicLawyer>,
        pub total: i64,
        pub areas: Vec<String>,
    }

    /// Splits a comma-separated `specialization` query param into trimmed, non-empty area names.
    pub fn parse_specialization_filter(raw: Option<&str>) -> Vec<String> {
        raw.unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }

    /// Returns `None` when no paging option is present (callers expect the full flat array).
    /// Otherwise clamps `limit`, `offset`, and `q` to the shared bounds.
    pub fn parse_lawyer_page(query: &LawyersFilterQuery) -> Option<LawyerPageParams> {
        if query.limit.is_none()
            && query.offset.is_none()
            && query.q.is_none()
            && query.exclude.is_none()
        {
            return None;
        }
        let number = |v: &Option<String>| v.as_deref().and_then(|s| s.trim().parse::<i64>().ok());
        Some(LawyerPageParams {
            limit: number(&query.limit)
                .unwrap_or(LAWYER_PAGE_DEFAULT)
                .clamp(1, LAWYER_PAGE_MAX),
            offset: number(&query.offset)
                .unwrap_or(0)
                .clamp(0, LAWYER_PAGE_OFFSET_MAX),
            query: query
                .q
                .as_deref()
                .map(|q| q.trim().chars().take(LAWYER_SEARCH_MAX).collect::<String>())
                .filter(|q| !q.is_empty()),
            exclude: query
                .exclude
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
        })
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
    use super::bookings::*;
    use super::calendar::*;
    use super::lawyer_verification::*;
    use super::lawyers::*;
    use super::paths;
    use nostr::prelude::*;
    use serde_json::json;

    const ORG: &str = "https://morein.ph";
    const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyz012345";

    fn signed(keys: &Keys, content: &str, tags: &[&[&str]]) -> VerifyLoginRequest {
        let tags = tags
            .iter()
            .map(|t| Tag::parse(t.iter().copied()).unwrap())
            .collect::<Vec<_>>();
        let ev = EventBuilder::new(Kind::Custom(22242), content).tags(tags)
            .sign_with_keys(keys)
            .unwrap();
        VerifyLoginRequest {
            npub: keys.public_key().to_bech32().unwrap(),
            signature: ev.sig.to_string(),
            event: NostrEventPayload {
                kind: ev.kind.as_u16() as u64 as u32,
                created_at: ev.created_at.as_secs(),
                tags: ev.tags.iter().map(|t| t.as_slice().to_vec()).collect(),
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
                paths::LAWYERS_LIST,
                paths::PRACTICE_AREAS,
                paths::LAWYER_UNAVAILABLE_SLOTS,
                paths::BOOKING_ADD,
                paths::BOOKING_RESERVE,
                paths::BOOKING_RELEASE,
                paths::BOOKING_CLIENT_LIST,
                paths::BOOKING_LAWYER_LIST,
                paths::BOOKING_CLIENT_FOR_LAWYER,
                paths::BOOKING_PORTAL_PREFIX,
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
                "/db_api/lawyers",
                "/db_api/practice_areas",
                "/db_api/lawyer_unavailable_slots",
                "/db_api/add_booked_slot",
                "/db_api/reserve_slot",
                "/db_api/release_slot",
                "/db_api/my_client_bookings",
                "/db_api/lawyer_bookings",
                "/db_api/get_my_bookings",
                "/book",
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
        // Fail closed when `required` is true but the server's expected origin is missing/invalid.
        let valid = signed(&keys, CHALLENGE, &[&["server", ORG]]);
        assert_eq!(
            verify_login(&valid, CHALLENGE, None, true),
            Err(LoginRejection::ServerMismatch)
        );
        assert_eq!(
            verify_login(&valid, CHALLENGE, Some("not-a-url"), true),
            Err(LoginRejection::ServerMismatch)
        );
        // Reject login events with excessive tags before hashing.
        let mut flood = valid.clone();
        flood.event.tags = vec![vec!["t".into(), "x".into()]; MAX_LOGIN_TAGS + 1];
        assert!(!signature_valid(&flood.event, &flood.signature));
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

    #[test]
    fn calendar_availability_shape_roundtrips() {
        let resp: LawyerAvailabilityResponse = serde_json::from_value(json!({
            "npub": { "npub": "npub1example" },
            "slots": [
                {
                    "id": 11,
                    "lawyer_id": 4,
                    "client_id": null,
                    "start_time": "2026-12-05T08:00:00Z",
                    "end_time": "2026-12-05T08:50:00Z",
                    "status": "unavailable",
                    "reason": "Court",
                    "attorney_confirmed": false,
                    "event_type": "unavailable",
                    "title": "Court",
                    "description": null
                }
            ]
        }))
        .unwrap();
        assert_eq!(resp.npub.npub, "npub1example");
        assert_eq!(resp.slots.len(), 1);
        assert_eq!(resp.slots[0].status, "unavailable");
    }

    #[test]
    fn booking_request_validation_and_redirect_url() {
        let valid = BookingRequest {
            start_time: "2026-12-05T08:00:00Z".into(),
            end_time: "2026-12-05T08:50:00Z".into(),
            lawyer_id: 4,
            payment_tier: None,
            lightning_payment_hash: None,
            payment_proof_key: None,
            payment_method: Some(PAYMENT_METHOD_ONCHAIN.into()),
            invoice_id: None,
            onchain_payment_id: Some(9),
            probono_code: None,
        };
        assert_eq!(validate_booking_request(&valid), Ok(()));

        let mut with_screenshot = valid.clone();
        with_screenshot.payment_proof_key = Some("s3/proof.png".into());
        assert_eq!(
            validate_booking_request(&with_screenshot),
            Err(BookingRejection::ScreenshotProofRetired)
        );

        let mut bad_method = valid.clone();
        bad_method.payment_method = Some("wire".into());
        assert_eq!(
            validate_booking_request(&bad_method),
            Err(BookingRejection::UnknownPaymentMethod)
        );

        let mut bad_id = valid.clone();
        bad_id.lawyer_id = 0;
        assert_eq!(
            validate_booking_request(&bad_id),
            Err(BookingRejection::InvalidLawyerId)
        );

        assert!(may_book_role("client", false));
        assert!(may_book_role("lawyer", true));
        assert!(!may_book_role("lawyer", false));
        assert!(!may_book_role("paralegal", false));

        assert_eq!(
            booking_redirect_url("https://morein.ph", 42).unwrap(),
            "https://morein.ph/book/42"
        );
        assert!(booking_redirect_url("http://morein.ph", 42).is_err());
        assert!(booking_redirect_url("https://morein.ph", 0).is_err());
    }

    #[test]
    fn lawyer_list_roundtrips_and_clamps_paging() {
        let lawyer: PublicLawyer = serde_json::from_value(json!({
            "id": 7,
            "npub": "npub1lawyer",
            "specialization": ["Family Law", "Labor"],
            "has_badge": true,
            "verified_name": "Atty. Reyes",
            "nostr_display_name": null,
            "geohash": "wdw4dg",
            "years_of_practice": 12
        }))
        .unwrap();
        let page = LawyerDirectoryPage {
            items: vec![lawyer],
            total: 1,
            areas: vec!["Family Law".into(), "Labor".into()],
        };
        let v = serde_json::to_value(&page).unwrap();
        assert_eq!(
            serde_json::from_value::<LawyerDirectoryPage>(v).unwrap(),
            page
        );

        assert_eq!(
            parse_specialization_filter(Some(" Family Law , , Labor ")),
            vec!["Family Law", "Labor"]
        );
        assert_eq!(parse_lawyer_page(&LawyersFilterQuery::default()), None);

        let clamped = parse_lawyer_page(&LawyersFilterQuery {
            specialization: None,
            limit: Some("999".into()),
            offset: Some("-5".into()),
            q: Some("  reyes  ".into()),
            exclude: Some(" npub1self ".into()),
        })
        .unwrap();
        assert_eq!(
            clamped,
            LawyerPageParams {
                limit: LAWYER_PAGE_MAX,
                offset: 0,
                query: Some("reyes".into()),
                exclude: Some("npub1self".into()),
            }
        );
    }
}

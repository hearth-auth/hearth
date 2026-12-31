use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::core::{IdpId, RealmId, SessionId, Timestamp, UserId};
use crate::identity::federation::fresh::FreshSignIn;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdpKind {
    #[serde(rename = "oidc")]
    Oidc,
    #[serde(rename = "github")]
    GitHub,
    #[serde(rename = "apple")]
    Apple,
    #[serde(rename = "saml")]
    Saml,
}

impl IdpKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::GitHub => "github",
            Self::Apple => "apple",
            Self::Saml => "saml",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppleConfig {
    pub team_id: String,
    pub key_id: String,
    pub private_key_pem: FederationSecret,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    Disabled,
    #[default]
    Confirm,
    Auto,
}

#[derive(Clone, Zeroize, Serialize, Deserialize)]
#[zeroize(drop)]
#[serde(transparent)]
pub struct FederationSecret {
    inner: String,
}

impl FederationSecret {
    pub fn new(s: String) -> Self {
        Self { inner: s }
    }

    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for FederationSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FederationSecret(***)")
    }
}

impl PartialEq for FederationSecret {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for FederationSecret {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdpConfig {
    pub id: IdpId,
    pub realm_id: RealmId,
    pub name: String,
    pub kind: IdpKind,
    pub display_name: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub scopes: Vec<String>,
    pub client_id: String,
    pub client_secret: FederationSecret,
    #[serde(default)]
    pub claim_mappings: BTreeMap<String, String>,
    #[serde(default = "IdpConfig::default_leeway_seconds")]
    pub leeway_seconds: u32,
    #[serde(default)]
    pub sign_authn_requests: bool,
    #[serde(default)]
    pub portal_sign_in: bool,
    #[serde(default)]
    pub want_assertions_signed: bool,
    #[serde(default)]
    pub trust_asserted_email: bool,
    #[serde(default)]
    pub allow_new_users: bool,
    #[serde(default)]
    pub apple: Option<AppleConfig>,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl IdpConfig {
    pub fn default_leeway_seconds() -> u32 {
        60
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FederatedAddress {
    Verified,
    Unverified,
    Placeholder,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalIdentity {
    pub idp_id: IdpId,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub session_until: Option<Timestamp>,
    #[serde(default)]
    pub authenticated_at: Option<Timestamp>,
    pub external_sub: String,
    pub email: String,
    pub email_verified: bool,
    pub display_name: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    pub picture_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateBag {
    pub state_token: String,
    pub realm_id: RealmId,
    pub idp_id: IdpId,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_user_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<FreshSignIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<(SessionId, RealmId)>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfirmLinkTicket {
    pub ticket: String,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub identity: ExternalIdentity,
    pub return_to: String,
    pub expires_at: Timestamp,
    #[serde(default)]
    pub offered_under: uuid::Uuid,
}

const CONFIRM_LINK_TTL_MICROS: i64 = 10 * 60 * 1_000_000;

impl ConfirmLinkTicket {
    pub fn issue(
        realm_id: RealmId,
        user_id: UserId,
        identity: ExternalIdentity,
        return_to: String,
        now: Timestamp,
    ) -> Self {
        Self {
            ticket: crate::core::random_secret_hex(),
            realm_id,
            user_id,
            identity,
            return_to,
            expires_at: Timestamp::from_micros(now.as_micros() + CONFIRM_LINK_TTL_MICROS),
            offered_under: uuid::Uuid::nil(),
        }
    }

    pub fn issued_at(&self) -> Timestamp {
        Timestamp::from_micros(self.expires_at.as_micros() - CONFIRM_LINK_TTL_MICROS)
    }
}

impl ExternalIdentity {
    pub fn is_linkable_by_email(&self) -> bool {
        self.email_verified && !self.email.is_empty()
    }

    #[must_use]
    pub fn vouches_for(&self, email: &str) -> bool {
        self.is_linkable_by_email() && self.email.eq_ignore_ascii_case(email)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn sample_identity(verified: bool, email: &str) -> ExternalIdentity {
        ExternalIdentity {
            idp_id: IdpId::generate(),
            issuer: "https://idp.example".to_string(),
            session_until: None,
            authenticated_at: None,
            external_sub: "sub-123".to_string(),
            email: email.to_string(),
            email_verified: verified,
            display_name: "Alice".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            picture_url: None,
        }
    }

    #[test]
    fn idp_kind_label_is_stable() {
        assert_eq!(IdpKind::Oidc.label(), "oidc");
        assert_eq!(IdpKind::GitHub.label(), "github");
    }

    #[test]
    fn idp_kind_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&IdpKind::Oidc).expect("ser"),
            r#""oidc""#
        );
        assert_eq!(
            serde_json::to_string(&IdpKind::GitHub).expect("ser"),
            r#""github""#
        );
    }

    #[test]
    fn link_mode_default_is_confirm() {
        let m: LinkMode = LinkMode::default();
        assert_eq!(m, LinkMode::Confirm);
    }

    #[test]
    fn link_mode_round_trips_snake_case() {
        for mode in [LinkMode::Disabled, LinkMode::Confirm, LinkMode::Auto] {
            let j = serde_json::to_string(&mode).expect("ser");
            let back: LinkMode = serde_json::from_str(&j).expect("deser");
            assert_eq!(mode, back);
        }
        assert_eq!(
            serde_json::to_string(&LinkMode::Disabled).expect("ser"),
            r#""disabled""#
        );
        assert_eq!(
            serde_json::to_string(&LinkMode::Confirm).expect("ser"),
            r#""confirm""#
        );
        assert_eq!(
            serde_json::to_string(&LinkMode::Auto).expect("ser"),
            r#""auto""#
        );
    }

    #[test]
    fn federation_secret_debug_is_redacted() {
        let s = FederationSecret::new("super-secret".to_string());
        let dbg = format!("{s:?}");
        assert_eq!(dbg, "FederationSecret(***)");
        assert!(!dbg.contains("super-secret"));
    }

    #[test]
    fn federation_secret_exposes_value_on_request() {
        let s = FederationSecret::new("abc".to_string());
        assert_eq!(s.expose_secret(), "abc");
    }

    #[test]
    fn federation_secret_is_empty_reports_empty() {
        assert!(FederationSecret::new(String::new()).is_empty());
        assert!(!FederationSecret::new("x".to_string()).is_empty());
    }

    #[test]
    fn federation_secret_round_trips_through_json() {
        let s = FederationSecret::new("my-secret".to_string());
        let j = serde_json::to_string(&s).expect("ser");
        assert_eq!(j, r#""my-secret""#);
        let back: FederationSecret = serde_json::from_str(&j).expect("deser");
        assert_eq!(back.expose_secret(), "my-secret");
    }

    #[test]
    fn external_identity_linkable_by_email_requires_verified_and_nonempty() {
        assert!(sample_identity(true, "alice@example.com").is_linkable_by_email());
        assert!(!sample_identity(false, "alice@example.com").is_linkable_by_email());
        assert!(!sample_identity(true, "").is_linkable_by_email());
        assert!(!sample_identity(false, "").is_linkable_by_email());
    }

    #[test]
    fn idp_config_round_trips_through_json() {
        let cfg = IdpConfig {
            id: IdpId::new(Uuid::nil()),
            realm_id: RealmId::new(Uuid::nil()),
            name: "google".to_string(),
            kind: IdpKind::Oidc,
            display_name: "Google".to_string(),
            issuer: "https://accounts.google.com".to_string(),
            authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_string(),
            userinfo_endpoint: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
            jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs".to_string()),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            client_id: "client-xyz".to_string(),
            client_secret: FederationSecret::new("sekret".to_string()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: IdpConfig::default_leeway_seconds(),
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            disabled: false,
            allow_new_users: false,
            apple: None,
            created_at: Timestamp::from_micros(1),
            updated_at: Timestamp::from_micros(2),
        };
        let j = serde_json::to_string(&cfg).expect("ser");
        assert!(j.contains("sekret"));
        let back: IdpConfig = serde_json::from_str(&j).expect("deser");
        assert_eq!(cfg, back);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sekret"), "Debug must redact secret: {dbg}");
        assert!(dbg.contains("FederationSecret(***)"));
    }

    #[test]
    fn state_bag_round_trips() {
        let bag = StateBag {
            state_token: "abc".to_string(),
            realm_id: RealmId::new(Uuid::nil()),
            idp_id: IdpId::new(Uuid::nil()),
            nonce: "nonce".to_string(),
            pkce_verifier: "verifier".to_string(),
            return_to: "/ui/account".to_string(),
            expires_at: Timestamp::from_micros(1),
            apple_user_json: None,
            fresh: None,
            replaces: None,
        };
        let j = serde_json::to_string(&bag).expect("ser");
        let back: StateBag = serde_json::from_str(&j).expect("deser");
        assert_eq!(bag, back);
        assert!(!j.contains("apple_user_json"));
    }

    #[test]
    fn state_bag_apple_user_json_not_persisted() {
        let bag = StateBag {
            state_token: "tok".to_string(),
            realm_id: RealmId::new(Uuid::nil()),
            idp_id: IdpId::new(Uuid::nil()),
            nonce: "n".to_string(),
            pkce_verifier: "v".to_string(),
            return_to: "/".to_string(),
            expires_at: Timestamp::from_micros(0),
            apple_user_json: Some(r#"{"name":{"firstName":"Alice"}}"#.to_string()),
            fresh: None,
            replaces: None,
        };
        let j = serde_json::to_string(&bag).expect("ser");
        let back: StateBag = serde_json::from_str(&j).expect("deser");
        assert_eq!(
            back.apple_user_json.as_deref(),
            Some(r#"{"name":{"firstName":"Alice"}}"#)
        );
    }

    #[test]
    fn confirm_link_ticket_round_trips() {
        let t = ConfirmLinkTicket {
            ticket: "t1".to_string(),
            realm_id: RealmId::new(Uuid::nil()),
            user_id: UserId::new(Uuid::nil()),
            identity: sample_identity(true, "alice@example.com"),
            return_to: "/ui/account".to_string(),
            expires_at: Timestamp::from_micros(1),
            offered_under: uuid::Uuid::nil(),
        };
        let j = serde_json::to_string(&t).expect("ser");
        let back: ConfirmLinkTicket = serde_json::from_str(&j).expect("deser");
        assert_eq!(t, back);
    }

    #[test]
    fn external_identity_round_trips() {
        let id = sample_identity(true, "a@b.c");
        let j = serde_json::to_string(&id).expect("ser");
        let back: ExternalIdentity = serde_json::from_str(&j).expect("deser");
        assert_eq!(id, back);
    }
}

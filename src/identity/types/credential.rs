use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::core::{RealmId, Timestamp, UserId};

use super::user::{RequiredAction, UserStatus};
use crate::identity::totp::StoredMfaState;
use crate::identity::webauthn::StoredWebAuthnCredential;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialExport {
    pub user_id: UserId,
    pub phc_string: String,
    pub created_at_micros: i64,
    pub pepper_version: Option<u32>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MfaFactorExport {
    Totp {
        user_id: UserId,
        state: StoredMfaState,
    },
    Passkey {
        user_id: UserId,
        credential: StoredWebAuthnCredential,
    },
}

impl MfaFactorExport {
    pub fn user_id(&self) -> &UserId {
        match self {
            Self::Totp { user_id, .. } | Self::Passkey { user_id, .. } => user_id,
        }
    }
}

impl std::fmt::Debug for MfaFactorExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Totp { user_id, .. } => f
                .debug_struct("MfaFactorExport::Totp")
                .field("user_id", user_id)
                .field("state", &"[REDACTED]")
                .finish(),
            Self::Passkey { user_id, .. } => f
                .debug_struct("MfaFactorExport::Passkey")
                .field("user_id", user_id)
                .field("credential", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RawCredential {
    pub phc_string: String,
    pub created_at_micros: Option<i64>,
    pub pepper_version: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct ImportUserRequest {
    pub id: Option<UserId>,
    pub email: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub status: UserStatus,
    pub credential: Option<RawCredential>,
    pub attributes: BTreeMap<String, String>,
    pub restored: Option<RestoredUserState>,
}

#[derive(Clone, Debug)]
pub struct RestoredUserState {
    pub required_actions: Vec<RequiredAction>,
    pub email_verified: bool,
    pub email_otp_enabled: bool,
    pub email_codes_off: bool,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Default)]
pub struct ImportClientRequest {
    pub id: Option<crate::core::ClientId>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub client_secret: Option<String>,
    pub grant_types: Vec<String>,
    pub slug: Option<String>,
    pub trust_level: crate::identity::ClientTrustLevel,
    pub declared_scopes: Vec<String>,
    pub consent_spans_orgs: bool,
    pub id_token_signed_response_alg: Option<String>,
    pub client_secret_hash: Option<String>,
    pub require_consent: Option<bool>,
    pub client_logo_url: Option<String>,
    pub status: crate::identity::ApplicationStatus,
    pub backchannel_logout_uri: Option<String>,
    pub frontchannel_logout_uri: Option<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub token_exchange_clients: Vec<crate::core::ClientId>,
    pub cors_origins: Vec<String>,
    pub assertion_public_key: Option<String>,
    pub access_token_authorization: crate::identity::AccessTokenAuthorization,
    pub jwks: Option<String>,
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: bool,
    pub mfa_required: Option<bool>,
    pub created_at: Option<Timestamp>,
    pub require_pkce: Option<bool>,
    pub agent: bool,
    pub yaml_managed: bool,
}

#[derive(Clone, Debug)]
pub struct DemoSeedSpec {
    pub target_count: u64,
    pub email_domain: String,
    pub display_name_prefix: String,
    pub email_verified: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DemoSeedOutcome {
    pub created: u64,
    pub total: u64,
    pub skipped: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedApplication {
    pub name: String,
    pub source_client_id: String,
    pub client_id: crate::core::ClientId,
}

#[derive(Clone, Debug, Default)]
pub struct MigrationReport {
    pub realm_id: Option<RealmId>,
    pub users_imported: usize,
    pub users_with_skipped_credentials: usize,
    pub clients_imported: usize,
    pub role_assignments_written: usize,
    pub applications: Vec<ImportedApplication>,
    pub failures: usize,
    pub warnings: Vec<String>,
}

impl MigrationReport {
    pub(crate) fn fail(&mut self, reason: String) {
        self.failures += 1;
        self.warnings.push(reason);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordEmailKind {
    Setup,
    Reset,
}

pub struct PasswordEmail {
    pub kind: PasswordEmailKind,
    pub email: String,
    pub token: String,
    pub signs_in: bool,
}

impl std::fmt::Debug for PasswordEmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordEmail")
            .field("kind", &self.kind)
            .field("email", &"<redacted>")
            .field("token", &"<redacted>")
            .field("signs_in", &self.signs_in)
            .finish()
    }
}

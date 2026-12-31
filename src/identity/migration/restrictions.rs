use serde::Deserialize;

use crate::identity::migration::credentials::KeycloakCredential;
use crate::identity::migration::keycloak::KeycloakUser;
use crate::identity::totp::StoredMfaState;
use crate::identity::validation::validate_redirect_uri;
use crate::identity::{
    ClientTrustLevel, ImportedApplication, OAuthClient, RealmConfig, RequiredAction,
};

pub(super) fn imported_realm_config() -> RealmConfig {
    RealmConfig {
        mfa_required: Some(true).into(),
        ..RealmConfig::default()
    }
}

pub(super) fn realm_mfa_note(realm: &str) -> String {
    format!(
        "realm '{realm}' requires MFA, like a realm in hearth.yaml: a user without a second factor \
         sets one up at the first sign-in; set auth.mfa_required to change it"
    )
}

pub(super) fn third_party_note(client_names: &[String]) -> Option<String> {
    (!client_names.is_empty()).then(|| {
        format!(
            "imported as third party applications: {}; their tokens carry no roles and no \
             permissions, whatever scopes they request; change the trust level of your own applications to first party",
            client_names.join(", ")
        )
    })
}

pub(super) fn exact_redirect_uris(root: &str, uris: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut kept, mut refused) = (Vec::new(), Vec::new());
    for uri in uris {
        let full = if uri.starts_with('/') && !root.is_empty() {
            format!("{}{uri}", root.trim_end_matches('/'))
        } else {
            uri.clone()
        };
        match validate_redirect_uri(&full) {
            Ok(()) => kept.push(full),
            Err(reason) => refused.push(format!("the redirect URI '{uri}' ({reason})")),
        }
    }
    (kept, refused)
}

pub(super) fn redirect_uri_notes(client: &OAuthClient, refused: &[String]) -> Vec<String> {
    let name = client.client_name();
    let mut notes: Vec<String> = refused
        .iter()
        .map(|uri| format!("application '{name}': not imported: {uri}"))
        .collect();
    let signs_people_in = client
        .grant_types()
        .iter()
        .any(|grant| grant == "authorization_code");
    if signs_people_in && client.redirect_uris().is_empty() {
        notes.push(format!(
            "application '{name}' has no redirect URI, so nobody can sign in to it: add its \
             exact address in Hearth"
        ));
    }
    notes
}

pub(super) fn service_note(clients: &[OAuthClient]) -> Option<String> {
    let services: Vec<&str> = clients
        .iter()
        .filter(|client| {
            client.trust_level() == ClientTrustLevel::ThirdParty
                && client
                    .grant_types()
                    .iter()
                    .any(|grant| grant == "client_credentials")
        })
        .map(OAuthClient::client_name)
        .collect();
    (!services.is_empty()).then(|| {
        format!(
            "these applications ask for tokens in their own name (client credentials): {}; Hearth \
             answers invalid_scope to a request without a scope: add a scope to the token request \
             of each one, for example scope=openid, or change its trust level to first party",
            services.join(", ")
        )
    })
}

pub(super) fn pkce_note(applications: &[ImportedApplication]) -> Option<String> {
    (!applications.is_empty()).then(|| {
        "imported applications must use PKCE; for an application that cannot, set require_pkce to \
         false after the import"
            .to_string()
    })
}

pub(super) fn client_settings_note(client_name: &str, left_out: &[&str]) -> Option<String> {
    (!left_out.is_empty()).then(|| {
        format!(
            "application '{client_name}': not imported: {}",
            left_out.join(", ")
        )
    })
}

pub(super) fn consent_page_note(client_names: &[String]) -> Option<String> {
    (!client_names.is_empty()).then(|| {
        format!(
            "these applications had no consent page in Keycloak (consentRequired: false): {}; in \
             Hearth their users see one, because a third party application always asks",
            client_names.join(", ")
        )
    })
}

pub(super) fn first_party_note(client_names: &[String]) -> Option<String> {
    (!client_names.is_empty()).then(|| {
        format!(
            "imported as first party applications, as the bundle says (is_first_party): {}; they \
             show no consent page and their tokens carry every permission of the user",
            client_names.join(", ")
        )
    })
}

#[derive(Default)]
pub(super) struct KeptRestrictions {
    pub(super) required_actions: Vec<RequiredAction>,
    pub(super) totp: Option<StoredMfaState>,
    pub(super) left_out: Vec<String>,
}

impl KeptRestrictions {
    pub(super) fn read(user: &KeycloakUser) -> Self {
        let mut kept = Self::default();
        if !user.email_verified {
            kept.require(RequiredAction::VerifyEmail);
        }
        for action in &user.required_actions {
            match action.to_ascii_uppercase().as_str() {
                "VERIFY_EMAIL" => kept.require(RequiredAction::VerifyEmail),
                "UPDATE_PASSWORD" => kept.require(RequiredAction::UpdatePassword),
                "CONFIGURE_TOTP" | "WEBAUTHN-REGISTER" => kept.require(RequiredAction::EnrollMfa),
                _ => kept.left_out.push(format!(
                    "required action '{action}' has no equivalent in Hearth"
                )),
            }
        }
        let mut second_factor_left_out = false;
        for credential in user.credentials.iter().filter(|c| c.kind != "password") {
            if kept.totp.is_none() {
                kept.totp = portable_totp(credential);
                if kept.totp.is_some() {
                    continue;
                }
            }
            second_factor_left_out |= credential.kind != "password-history";
            kept.left_out
                .push(format!("credential '{}' was not imported", credential.kind));
        }
        if second_factor_left_out && kept.totp.is_none() {
            kept.require(RequiredAction::EnrollMfa);
        }
        kept
    }

    fn require(&mut self, action: RequiredAction) {
        if !self.required_actions.contains(&action) {
            self.required_actions.push(action);
        }
    }
}

const TOTP_SECRET_BYTES: usize = 20;

#[derive(Deserialize)]
struct OtpData {
    #[serde(rename = "subType")]
    sub_type: String,
    digits: u32,
    period: u32,
    algorithm: String,
    #[serde(default, rename = "secretEncoding")]
    secret_encoding: Option<String>,
}

#[derive(Deserialize)]
struct OtpSecret {
    value: String,
}

fn portable_totp(credential: &KeycloakCredential) -> Option<StoredMfaState> {
    if credential.kind != "otp" {
        return None;
    }
    let data: OtpData = serde_json::from_str(credential.credential_data.as_deref()?).ok()?;
    if (data.sub_type.as_str(), data.digits, data.period) != ("totp", 6, 30)
        || data.algorithm != "HmacSHA1"
    {
        return None;
    }
    let secret: OtpSecret = serde_json::from_str(credential.secret_data.as_deref()?).ok()?;
    let secret = match data.secret_encoding.as_deref() {
        None => secret.value.into_bytes(),
        Some("BASE32") => data_encoding::BASE32_NOPAD
            .decode(secret.value.trim_end_matches('=').as_bytes())
            .ok()?,
        Some(_) => return None,
    };
    (secret.len() == TOTP_SECRET_BYTES).then(|| StoredMfaState {
        secret_base32: data_encoding::BASE32_NOPAD.encode(&secret),
        enabled: true,
        recovery_code_hashes: Vec::new(),
        last_used_step: None,
        enabled_at: credential.created_date.map(|ms| ms.saturating_mul(1_000)),
        pending_recovery_codes: None,
        pending_session: None,
        started_under: uuid::Uuid::nil(),
        replacement: None,
    })
}

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde::Deserialize;

use crate::core::{ClientId, OrganizationId, RealmId, UserId};
use crate::identity::migration::auth0_credentials::{
    parse_auth0_credential, ParsedAuth0Credential,
};
use crate::identity::migration::error::MigrationError;
use crate::identity::migration::left_out::{left_out_notes, Entries};
use crate::identity::migration::restrictions::{
    client_settings_note, exact_redirect_uris, first_party_note, pkce_note, realm_mfa_note,
    redirect_uri_notes, service_note, third_party_note,
};
use crate::identity::migration::target::{
    finish_realm, renamed_role_notes, role_names, start_realm,
};
use crate::identity::oidc::{GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN};
use crate::identity::{
    ClientTrustLevel, CreateOrganizationRequest, IdentityEngine, IdentityError,
    ImportClientRequest, ImportUserRequest, ImportedApplication, MigrationReport, OAuthClient,
    OrganizationRole, RawCredential, RequiredAction, RestoredUserState, UserStatus,
};
use crate::rbac::{AssignRoleRequest, CreateRoleRequest, RbacEngine, RoleId, Scope, Subject};

#[derive(Debug, Deserialize)]
pub struct Auth0Bundle {
    pub tenant: Auth0Tenant,
    #[serde(default)]
    pub users: Vec<Auth0User>,
    #[serde(default)]
    pub clients: Vec<Auth0Client>,
    #[serde(default)]
    pub organizations: Vec<Auth0Organization>,
    #[serde(default)]
    pub roles: Vec<Auth0Role>,
    #[serde(default)]
    pub connections: Entries,
}

#[derive(Debug, Deserialize)]
pub struct Auth0Tenant {
    pub name: String,
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Auth0User {
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub custom_password_hash: Option<Auth0PasswordHash>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub user_metadata: Entries,
    #[serde(default)]
    pub app_metadata: Entries,
    #[serde(default)]
    pub multifactor: Entries,
    #[serde(default)]
    pub identities: Entries,
}

#[derive(Debug, Deserialize)]
pub struct Auth0PasswordHash {
    pub algorithm: String,
    pub hash: Auth0PasswordHashValue,
}

#[derive(Debug, Deserialize)]
pub struct Auth0PasswordHashValue {
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct Auth0Client {
    pub client_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub callbacks: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub app_type: Option<String>,
    #[serde(default)]
    pub is_first_party: bool,
    #[serde(default)]
    pub web_origins: Entries,
    #[serde(default)]
    pub allowed_origins: Entries,
    #[serde(default)]
    pub allowed_logout_urls: Entries,
}

#[derive(Debug, Deserialize)]
pub struct Auth0Organization {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub members: Vec<Auth0OrganizationMember>,
}

#[derive(Debug, Deserialize)]
pub struct Auth0OrganizationMember {
    pub user_id: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Auth0Role {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub assignments: Vec<String>,
}

pub struct Auth0Importer {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
}

impl Auth0Importer {
    pub fn new(identity: Arc<dyn IdentityEngine>, rbac: Arc<dyn RbacEngine>) -> Self {
        Self { identity, rbac }
    }

    pub fn parse(bytes: &[u8]) -> Result<Auth0Bundle, MigrationError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn import_bundle(
        &self,
        bundle: &Auth0Bundle,
        requested_realm: Option<RealmId>,
    ) -> Result<MigrationReport, MigrationError> {
        let mut report = MigrationReport::default();

        let realm_id_hint = requested_realm.or_else(|| {
            bundle
                .tenant
                .id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(RealmId::new)
        });

        let names = role_names(bundle.roles.iter().map(|role| role.name.as_str()))?;
        let realm_id = start_realm(self.identity.as_ref(), &bundle.tenant.name, realm_id_hint)?;
        report.realm_id = Some(realm_id.clone());
        report.warnings.push(realm_mfa_note(&bundle.tenant.name));

        let mut user_map: HashMap<String, UserId> = HashMap::new();
        for (idx, au) in bundle.users.iter().enumerate() {
            match self.import_single_user(&realm_id, au) {
                Ok(outcome) => {
                    report.users_imported += 1;
                    if outcome.credential_skipped {
                        report.users_with_skipped_credentials += 1;
                    }
                    for w in outcome.warnings {
                        report.warnings.push(w);
                    }
                    user_map.insert(au.user_id.clone(), outcome.user_id);
                }
                Err(e) => {
                    report.fail(format!(
                        "failed to import user #{idx} ({}): {e}",
                        au.user_id
                    ));
                }
            }
        }

        let (mut first_party, mut third_party) = (Vec::new(), Vec::new());
        let mut clients = Vec::new();
        for (idx, ac) in bundle.clients.iter().enumerate() {
            let (callbacks, refused) = exact_redirect_uris("", &ac.callbacks);
            match self.import_single_client(&realm_id, ac, callbacks) {
                Ok(client) => {
                    report.clients_imported += 1;
                    let listed = match client.trust_level() {
                        ClientTrustLevel::FirstParty => &mut first_party,
                        ClientTrustLevel::ThirdParty => &mut third_party,
                    };
                    listed.push(client.client_name().to_string());
                    report.warnings.extend(client_settings_note(
                        client.client_name(),
                        &settings_left_out(ac),
                    ));
                    report
                        .warnings
                        .extend(redirect_uri_notes(&client, &refused));
                    report.applications.push(ImportedApplication {
                        name: client.client_name().to_string(),
                        source_client_id: ac.client_id.clone(),
                        client_id: client.client_id().clone(),
                    });
                    clients.push(client);
                }
                Err(e) => {
                    report.fail(format!(
                        "failed to import client #{idx} ('{}'): {e}",
                        ac.client_id
                    ));
                }
            }
        }

        report.warnings.extend(third_party_note(&third_party));
        report.warnings.extend(first_party_note(&first_party));
        report.warnings.extend(service_note(&clients));
        report.warnings.extend(pkce_note(&report.applications));

        for (idx, ao) in bundle.organizations.iter().enumerate() {
            if let Err(e) = self.import_single_organization(&realm_id, ao, &user_map, &mut report) {
                report.fail(format!(
                    "failed to import organization #{idx} ({}): {e}",
                    ao.name
                ));
            }
        }

        self.emit_role_assignments(&realm_id, &bundle.roles, &names, &user_map, &mut report);
        report.warnings.extend(renamed_role_notes(&names));
        report.warnings.extend(left_out_notes(&families(bundle)));
        finish_realm(self.identity.as_ref(), &realm_id)?;

        Ok(report)
    }

    fn importable_credential(
        &self,
        realm_id: &RealmId,
        credential: &Auth0PasswordHash,
    ) -> Result<ParsedAuth0Credential, MigrationError> {
        let parsed = parse_auth0_credential(credential)?;
        self.identity
            .check_importable_hash(realm_id, &parsed.phc_string)?;
        Ok(parsed)
    }

    fn import_single_user(
        &self,
        realm_id: &RealmId,
        au: &Auth0User,
    ) -> Result<UserOutcome, MigrationError> {
        let email = au
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MigrationError::ParseError {
                reason: format!("user {} has no email address", au.user_id),
            })?
            .to_string();

        let (first_name, last_name, display_name) = resolve_names(au, &email);

        let id = parse_user_uuid(&au.user_id);
        let status = if au.blocked {
            UserStatus::Disabled
        } else {
            UserStatus::Active
        };

        let mut warnings = Vec::new();
        let mut credential_skipped = false;
        let credential = match au.custom_password_hash.as_ref() {
            Some(raw) => match self.importable_credential(realm_id, raw) {
                Ok(parsed) => Some(RawCredential {
                    phc_string: parsed.phc_string,
                    created_at_micros: None,
                    pepper_version: None,
                }),
                Err(MigrationError::UnsupportedAlgorithm { algorithm }) => {
                    credential_skipped = true;
                    warnings.push(format!(
                        "user {email}: credential skipped (unsupported algorithm '{algorithm}')"
                    ));
                    None
                }
                Err(MigrationError::ParseError { reason }) => {
                    credential_skipped = true;
                    warnings.push(format!(
                        "user {email}: credential skipped (parse error: {reason})"
                    ));
                    None
                }
                Err(MigrationError::Identity(IdentityError::InvalidInput { reason })) => {
                    credential_skipped = true;
                    warnings.push(format!("user {email}: credential skipped ({reason})"));
                    None
                }
                Err(e) => return Err(e),
            },
            None => None,
        };

        let request = ImportUserRequest {
            id,
            email,
            display_name,
            first_name,
            last_name,
            status,
            credential,
            attributes: BTreeMap::new(),
            restored: Some(RestoredUserState {
                required_actions: if au.email_verified {
                    Vec::new()
                } else {
                    vec![RequiredAction::VerifyEmail]
                },
                email_verified: au.email_verified,
                email_otp_enabled: false,
                email_codes_off: false,
                created_at: None,
                updated_at: None,
            }),
        };

        let user = self.identity.import_user(realm_id, &request)?;
        Ok(UserOutcome {
            user_id: user.id().clone(),
            credential_skipped,
            warnings,
        })
    }

    fn import_single_client(
        &self,
        realm_id: &RealmId,
        ac: &Auth0Client,
        redirect_uris: Vec<String>,
    ) -> Result<OAuthClient, MigrationError> {
        let id: Option<ClientId> = None;

        let client_name = ac
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ac.client_id.clone());

        let is_public = matches!(ac.app_type.as_deref(), Some("spa" | "native"));
        let client_secret = if is_public {
            None
        } else {
            ac.client_secret.clone().filter(|s| !s.is_empty())
        };
        if !is_public && client_secret.is_none() {
            return Err(MigrationError::Identity(
                crate::identity::IdentityError::InvalidInput {
                    reason: "confidential application has no client secret in the export; \
                         importing it without one would make it a public client — \
                         register it in Hearth instead"
                        .to_string(),
                },
            ));
        }

        let grant_types = if ac.grant_types.is_empty() {
            crate::identity::oidc::default_grant_types()
        } else {
            let imported = |grant: &&String| IMPORTED_GRANTS.contains(&grant.as_str());
            ac.grant_types.iter().filter(imported).cloned().collect()
        };
        if grant_types.is_empty() {
            return Err(MigrationError::Identity(IdentityError::InvalidInput {
                reason: "Hearth has none of its grant types".to_string(),
            }));
        }

        let request = ImportClientRequest {
            id,
            client_name,
            redirect_uris,
            client_secret,
            grant_types,
            slug: None,
            trust_level: if ac.is_first_party {
                ClientTrustLevel::FirstParty
            } else {
                ClientTrustLevel::ThirdParty
            },
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            id_token_signed_response_alg: None,
            ..Default::default()
        };
        Ok(self.identity.import_client(realm_id, &request)?)
    }

    fn import_single_organization(
        &self,
        realm_id: &RealmId,
        ao: &Auth0Organization,
        user_map: &HashMap<String, UserId>,
        report: &mut MigrationReport,
    ) -> Result<(), MigrationError> {
        let slug = slugify(&ao.name);
        let org_name = ao
            .display_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ao.name.clone());

        if slug != ao.name {
            report.warnings.push(format!(
                "organization '{}': slug rewritten to '{slug}'",
                ao.name
            ));
        }

        let request = CreateOrganizationRequest {
            name: org_name,
            slug: slug.clone(),
            description: None,
            config: None,
            attributes: std::collections::BTreeMap::new(),
        };
        let org = self.identity.create_organization(realm_id, &request)?;
        let org_id: OrganizationId = org.id().clone();

        for m in &ao.members {
            let Some(user_id) = user_map.get(&m.user_id) else {
                report.fail(format!(
                    "organization '{slug}': member {} not found in user map; skipped",
                    m.user_id
                ));
                continue;
            };
            if !m.roles.is_empty() {
                report.warnings.push(format!(
                    "organization '{slug}': user {} is a member without the role(s) {} of the \
                     source; give the roles again in Hearth",
                    m.user_id,
                    m.roles.join(", ")
                ));
            }
            let role = OrganizationRole::Member;
            if let Err(e) = self.identity.add_member(realm_id, &org_id, user_id, role) {
                report.fail(format!(
                    "organization '{slug}': failed to add member {}: {e}",
                    m.user_id
                ));
            }
        }

        Ok(())
    }

    fn emit_role_assignments(
        &self,
        realm_id: &RealmId,
        roles: &[Auth0Role],
        names: &BTreeMap<String, String>,
        user_map: &HashMap<String, UserId>,
        report: &mut MigrationReport,
    ) {
        let mut role_ids: HashMap<&str, RoleId> = HashMap::new();
        for (source, name) in names {
            let declared = roles.iter().find(|role| &role.name == source);
            let request = CreateRoleRequest {
                name: name.clone(),
                description: declared.and_then(|role| role.description.clone()),
                ..CreateRoleRequest::default()
            };
            match self.rbac.create_role(realm_id, &request) {
                Ok(role) => {
                    role_ids.insert(source, role.id);
                }
                Err(e) => report.fail(format!("failed to import role '{source}': {e}")),
            }
        }

        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut written = 0usize;

        for role in roles {
            let Some(role_id) = role_ids.get(role.name.as_str()) else {
                continue;
            };
            for assignment in &role.assignments {
                let Some(user_id) = user_map.get(assignment) else {
                    report.fail(format!(
                        "role '{}': assignment for unknown user {assignment} skipped",
                        role.name
                    ));
                    continue;
                };
                let dedup = (role.name.clone(), user_id.as_uuid().to_string());
                if !seen.insert(dedup) {
                    continue;
                }
                match self.rbac.assign_role(
                    realm_id,
                    &AssignRoleRequest {
                        subject: Subject::User(user_id.clone()),
                        role_id: role_id.clone(),
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                ) {
                    Ok(_) => written += 1,
                    Err(e) => {
                        report.fail(format!(
                            "failed to assign role '{}' to user {user_id}: {e}",
                            role.name
                        ));
                    }
                }
            }
        }
        report.role_assignments_written = written;
    }
}

struct UserOutcome {
    user_id: UserId,
    credential_skipped: bool,
    warnings: Vec<String>,
}

fn strip_auth0_prefix(raw: &str) -> &str {
    match raw.split_once('|') {
        Some((_, rest)) => rest,
        None => raw,
    }
}

fn parse_user_uuid(raw: &str) -> Option<UserId> {
    let suffix = strip_auth0_prefix(raw);
    uuid::Uuid::parse_str(suffix).ok().map(UserId::new)
}

fn resolve_names(au: &Auth0User, email: &str) -> (String, String, String) {
    let given = au.given_name.clone().unwrap_or_default();
    let family = au.family_name.clone().unwrap_or_default();

    let (first_name, last_name) = match (!given.is_empty(), !family.is_empty()) {
        (true, _) | (_, true) => (given.clone(), family.clone()),
        _ => split_name_fallback(au.name.as_deref()),
    };

    let display_name = au
        .name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| match (first_name.is_empty(), last_name.is_empty()) {
            (false, false) => Some(format!("{first_name} {last_name}")),
            (false, true) => Some(first_name.clone()),
            (true, false) => Some(last_name.clone()),
            _ => None,
        })
        .or_else(|| au.nickname.clone())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());

    (first_name, last_name, display_name)
}

fn split_name_fallback(name: Option<&str>) -> (String, String) {
    let Some(name) = name.map(str::trim).filter(|s| !s.is_empty()) else {
        return (String::new(), String::new());
    };
    match name.rsplit_once(' ') {
        Some((first, last)) => (first.trim().to_string(), last.trim().to_string()),
        None => (name.to_string(), String::new()),
    }
}

fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_was_hyphen = true;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_was_hyphen = false;
        } else if !last_was_hyphen {
            out.push('-');
            last_was_hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() < 3 {
        let mut padded = out;
        while padded.len() < 3 {
            padded.push('x');
        }
        padded
    } else if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
        out
    } else {
        out
    }
}

fn settings_left_out(ac: &Auth0Client) -> Vec<&str> {
    let mut left_out: Vec<&str> = ac
        .grant_types
        .iter()
        .map(String::as_str)
        .filter(|grant| !IMPORTED_GRANTS.contains(grant))
        .collect();
    if ac.web_origins.0 + ac.allowed_origins.0 > 0 {
        left_out.push("web origins (CORS)");
    }
    if ac.allowed_logout_urls.0 > 0 {
        left_out.push("logout addresses");
    }
    left_out
}

const IMPORTED_GRANTS: [&str; 4] = [
    GRANT_AUTHORIZATION_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_DEVICE_CODE,
    "client_credentials",
];

fn families(bundle: &Auth0Bundle) -> [(&'static str, usize); 5] {
    let users = |has: fn(&&Auth0User) -> bool| bundle.users.iter().filter(has).count();
    [
        ("users with user_metadata", users(|u| u.user_metadata.0 > 0)),
        ("users with app_metadata", users(|u| u.app_metadata.0 > 0)),
        ("users with a second factor", users(|u| u.multifactor.0 > 0)),
        (
            "users with a second linked identity",
            users(|u| u.identities.0 > 1),
        ),
        ("connections", bundle.connections.0),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_bundle() {
        let json = br#"{
            "tenant": { "name": "acme" },
            "users": [{"user_id": "auth0|abc", "email": "a@b.test"}]
        }"#;
        let bundle = Auth0Importer::parse(json).expect("parse");
        assert_eq!(bundle.tenant.name, "acme");
        assert_eq!(bundle.users.len(), 1);
        assert!(bundle.clients.is_empty());
        assert!(bundle.organizations.is_empty());
        assert!(bundle.roles.is_empty());
    }

    #[test]
    fn parses_bundle_with_all_top_level_keys() {
        let json = br#"{
            "tenant": { "name": "acme", "id": "550e8400-e29b-41d4-a716-446655440000" },
            "users": [],
            "clients": [],
            "organizations": [],
            "roles": []
        }"#;
        let bundle = Auth0Importer::parse(json).expect("parse");
        assert_eq!(
            bundle.tenant.id.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
    }

    #[test]
    fn ignores_unknown_fields() {
        let json = br#"{
            "tenant": { "name": "acme", "unknown": 42 },
            "extra_top_level": ["ignored"]
        }"#;
        let bundle = Auth0Importer::parse(json).expect("parse");
        assert_eq!(bundle.tenant.name, "acme");
    }

    #[test]
    fn strip_prefix_handles_bare_and_prefixed() {
        assert_eq!(strip_auth0_prefix("auth0|abc123"), "abc123");
        assert_eq!(strip_auth0_prefix("google-oauth2|117xxx"), "117xxx");
        assert_eq!(strip_auth0_prefix("samlp|azure|foo"), "azure|foo");
        assert_eq!(strip_auth0_prefix("no-separator"), "no-separator");
    }

    #[test]
    fn parse_user_uuid_preserves_uuid_suffix() {
        let id = parse_user_uuid("auth0|a1111111-1111-4111-8111-111111111111");
        assert!(id.is_some());
    }

    #[test]
    fn parse_user_uuid_returns_none_for_opaque_suffix() {
        assert!(parse_user_uuid("auth0|abc123").is_none());
        assert!(parse_user_uuid("google-oauth2|117123456789").is_none());
    }

    #[test]
    fn slugify_normalises_common_org_names() {
        assert_eq!(slugify("Acme Engineering"), "acme-engineering");
        assert_eq!(slugify("acme-eng"), "acme-eng");
        assert_eq!(slugify("  Leading and Trailing  "), "leading-and-trailing");
        assert_eq!(slugify("ACME_CORP!!!"), "acme-corp");
        assert_eq!(slugify("ACME"), "acme");
    }

    #[test]
    fn slugify_pads_short_slugs() {
        assert!(slugify("A").len() >= 3);
        assert_eq!(slugify("").len(), 3);
    }

    #[test]
    fn slugify_truncates_overlong_slugs() {
        let long = "a".repeat(200);
        assert!(slugify(&long).len() <= 63);
    }

    #[test]
    fn resolve_names_uses_given_and_family_when_present() {
        let au = Auth0User {
            user_id: "auth0|a".to_string(),
            email: None,
            email_verified: false,
            blocked: false,
            given_name: Some("Alice".to_string()),
            family_name: Some("Anderson".to_string()),
            name: None,
            nickname: None,
            custom_password_hash: None,
            created_at: None,
            user_metadata: Entries::default(),
            app_metadata: Entries::default(),
            multifactor: Entries::default(),
            identities: Entries::default(),
        };
        let (f, l, d) = resolve_names(&au, "alice@x");
        assert_eq!(f, "Alice");
        assert_eq!(l, "Anderson");
        assert_eq!(d, "Alice Anderson");
    }

    #[test]
    fn resolve_names_splits_full_name_when_given_family_absent() {
        let au = Auth0User {
            user_id: "auth0|a".to_string(),
            email: None,
            email_verified: false,
            blocked: false,
            given_name: None,
            family_name: None,
            name: Some("Grace Hopper".to_string()),
            nickname: None,
            custom_password_hash: None,
            created_at: None,
            user_metadata: Entries::default(),
            app_metadata: Entries::default(),
            multifactor: Entries::default(),
            identities: Entries::default(),
        };
        let (f, l, d) = resolve_names(&au, "gh@x");
        assert_eq!(f, "Grace");
        assert_eq!(l, "Hopper");
        assert_eq!(d, "Grace Hopper");
    }

    #[test]
    fn resolve_names_falls_back_to_email_local_part() {
        let au = Auth0User {
            user_id: "auth0|a".to_string(),
            email: None,
            email_verified: false,
            blocked: false,
            given_name: None,
            family_name: None,
            name: None,
            nickname: None,
            custom_password_hash: None,
            created_at: None,
            user_metadata: Entries::default(),
            app_metadata: Entries::default(),
            multifactor: Entries::default(),
            identities: Entries::default(),
        };
        let (f, l, d) = resolve_names(&au, "alice@acme.test");
        assert_eq!(f, "");
        assert_eq!(l, "");
        assert_eq!(d, "alice");
    }
}

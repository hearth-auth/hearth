use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Deserialize;

use crate::core::{ClientId, RealmId, UserId};
use crate::identity::migration::credentials::{parse_keycloak_credential, KeycloakCredential};
use crate::identity::migration::error::MigrationError;
use crate::identity::migration::left_out::{left_out_notes, total, Entries};
use crate::identity::migration::restrictions::{
    client_settings_note, no_consent_note, pkce_note, realm_mfa_note, service_note,
    third_party_note, KeptRestrictions,
};
use crate::identity::migration::target::{
    finish_realm, renamed_role_notes, role_names, start_realm,
};
use crate::identity::totp::StoredMfaState;
use crate::identity::validation::validate_redirect_uri;
use crate::identity::{
    IdentityEngine, IdentityError, ImportClientRequest, ImportUserRequest, ImportedApplication,
    MfaFactorExport, MigrationReport, OAuthClient, RawCredential, RequiredAction,
    RestoredUserState, UpdateUserRequest, UserStatus,
};
use crate::rbac::{AssignRoleRequest, CreateRoleRequest, RbacEngine, RoleId, Scope, Subject};

#[derive(Debug, Deserialize)]
pub struct KeycloakRealmExport {
    pub id: Option<String>,
    pub realm: String,
    #[serde(default)]
    pub users: Vec<KeycloakUser>,
    #[serde(default)]
    pub clients: Vec<KeycloakClient>,
    #[serde(default)]
    pub roles: KeycloakRoles,
    #[serde(default)]
    pub groups: Entries,
    #[serde(default, rename = "identityProviders")]
    pub identity_providers: Entries,
    #[serde(default)]
    pub organizations: Entries,
    #[serde(default)]
    pub components: BTreeMap<String, Entries>,
}

#[derive(Debug, Deserialize)]
pub struct KeycloakUser {
    pub id: Option<String>,
    pub email: Option<String>,
    #[serde(default, rename = "firstName")]
    pub first_name: Option<String>,
    #[serde(default, rename = "lastName")]
    pub last_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, rename = "serviceAccountClientId")]
    pub service_account_client_id: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub credentials: Vec<KeycloakCredential>,
    #[serde(default, rename = "realmRoles")]
    pub realm_roles: Vec<String>,
    #[serde(default, rename = "emailVerified")]
    pub email_verified: bool,
    #[serde(default, rename = "requiredActions")]
    pub required_actions: Vec<String>,
    #[serde(default)]
    pub groups: Entries,
    #[serde(default, rename = "clientRoles")]
    pub client_roles: Entries,
    #[serde(default)]
    pub attributes: Entries,
    #[serde(default, rename = "federatedIdentities")]
    pub federated_identities: Entries,
}

impl KeycloakUser {
    fn is_service_account(&self) -> bool {
        let named = |name: &String| name.starts_with("service-account-");
        self.service_account_client_id.is_some()
            || (self.email.is_none() && self.username.as_ref().is_some_and(named))
    }

    fn named(&self) -> String {
        let name = self.email.as_deref().or(self.username.as_deref());
        format!(
            "'{}' (Keycloak ID {})",
            name.unwrap_or("without a name"),
            self.id.as_deref().unwrap_or("unknown")
        )
    }

    fn signs_in_with_another_name(&self) -> bool {
        let username = self.username.as_deref().unwrap_or_default();
        let email = self.email.as_deref().unwrap_or_default();
        !username.is_empty() && !username.eq_ignore_ascii_case(email)
    }
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct KeycloakClient {
    pub id: Option<String>,
    #[serde(rename = "clientId")]
    pub client_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default, rename = "rootUrl")]
    pub root_url: Option<String>,
    #[serde(default, rename = "redirectUris")]
    pub redirect_uris: Vec<String>,
    #[serde(default, rename = "publicClient")]
    pub public_client: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default, rename = "consentRequired")]
    pub consent_required: Option<bool>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default = "default_enabled", rename = "standardFlowEnabled")]
    pub standard_flow_enabled: bool,
    #[serde(default, rename = "serviceAccountsEnabled")]
    pub service_accounts_enabled: bool,
    #[serde(default, rename = "implicitFlowEnabled")]
    pub implicit_flow_enabled: bool,
    #[serde(default, rename = "directAccessGrantsEnabled")]
    pub direct_access_grants_enabled: bool,
    #[serde(default, rename = "webOrigins")]
    pub web_origins: Entries,
    #[serde(default)]
    pub attributes: BTreeMap<String, Entries>,
}

#[derive(Debug, Default, Deserialize)]
pub struct KeycloakRoles {
    #[serde(default)]
    pub realm: Vec<KeycloakRole>,
    #[serde(default)]
    pub client: BTreeMap<String, Entries>,
}

#[derive(Debug, Deserialize)]
pub struct KeycloakRole {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub composites: Entries,
}

pub struct KeycloakImporter {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
}

impl KeycloakImporter {
    pub fn new(identity: Arc<dyn IdentityEngine>, rbac: Arc<dyn RbacEngine>) -> Self {
        Self { identity, rbac }
    }

    pub fn parse(bytes: &[u8]) -> Result<KeycloakRealmExport, MigrationError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn import_realm(
        &self,
        export: &KeycloakRealmExport,
        requested_realm: Option<RealmId>,
    ) -> Result<MigrationReport, MigrationError> {
        let mut report = MigrationReport::default();

        let realm_id_hint = requested_realm.or_else(|| {
            export
                .id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(RealmId::new)
        });

        let names = role_names(
            export.roles.realm.iter().map(|r| r.name.as_str()).chain(
                export
                    .users
                    .iter()
                    .flat_map(|u| u.realm_roles.iter().map(String::as_str)),
            ),
        )?;
        let realm_id = start_realm(self.identity.as_ref(), &export.realm, realm_id_hint)?;
        report.realm_id = Some(realm_id.clone());
        report.warnings.push(realm_mfa_note(&export.realm));

        let user_ids_by_keycloak_key = self.import_users(&realm_id, export, &mut report);
        self.import_clients(&realm_id, export, &mut report);
        self.emit_role_assignments(
            &realm_id,
            export,
            &names,
            &user_ids_by_keycloak_key,
            &mut report,
        );
        warn_undeclared_roles(export, &mut report);
        report.warnings.extend(renamed_role_notes(&names));
        report.warnings.extend(left_out_notes(&families(export)));
        finish_realm(self.identity.as_ref(), &realm_id)?;

        Ok(report)
    }

    fn import_users(
        &self,
        realm_id: &RealmId,
        export: &KeycloakRealmExport,
        report: &mut MigrationReport,
    ) -> HashMap<String, UserId> {
        let mut user_ids_by_keycloak_key: HashMap<String, UserId> = HashMap::new();

        let (mut service_accounts, mut renamed) = (0, 0);
        for (idx, ku) in export.users.iter().enumerate() {
            if ku.is_service_account() {
                service_accounts += 1;
                continue;
            }
            match self.import_single_user(realm_id, ku) {
                Ok(outcome) => {
                    report.users_imported += 1;
                    renamed += usize::from(ku.signs_in_with_another_name());
                    if outcome.credential_skipped {
                        report.users_with_skipped_credentials += 1;
                    }
                    for w in outcome.warnings {
                        report.warnings.push(w);
                    }
                    let key = ku.id.clone().unwrap_or_else(|| format!("__idx:{idx}"));
                    user_ids_by_keycloak_key.insert(key, outcome.user_id);
                }
                Err(e) => {
                    report.fail(format!("failed to import user {}: {e}", ku.named()));
                }
            }
        }
        report.warnings.extend(username_note(renamed));
        report
            .warnings
            .extend(service_account_note(service_accounts));
        user_ids_by_keycloak_key
    }

    fn import_clients(
        &self,
        realm_id: &RealmId,
        export: &KeycloakRealmExport,
        report: &mut MigrationReport,
    ) {
        let mut third_party = Vec::new();
        let mut without_consent = Vec::new();
        let mut clients = Vec::new();
        for (idx, kc) in export.clients.iter().enumerate() {
            if BUILT_IN_CLIENTS.contains(&kc.client_id.as_str()) {
                continue;
            }
            if !kc.enabled {
                report
                    .warnings
                    .push(format!("skipped disabled client '{}'", kc.client_id));
                continue;
            }
            let (redirect_uris, refused) = redirect_uris(kc);
            let nowhere_to_return = kc.standard_flow_enabled && redirect_uris.is_empty();
            match self.import_single_client(realm_id, kc, redirect_uris) {
                Ok(client) => {
                    report.clients_imported += 1;
                    let client_name = client.client_name().to_string();
                    report
                        .warnings
                        .extend(client_settings_note(&client_name, &settings_left_out(kc)));
                    for (uri, reason) in refused {
                        report.warnings.push(format!(
                            "application '{client_name}': not imported: the redirect URI '{uri}' \
                             ({reason})"
                        ));
                    }
                    if nowhere_to_return {
                        report.warnings.push(format!(
                            "application '{client_name}' has no redirect URI, so nobody can sign \
                             in to it: add its exact address in Hearth"
                        ));
                    }
                    report.applications.push(ImportedApplication {
                        name: client_name.clone(),
                        source_client_id: kc.client_id.clone(),
                        client_id: client.client_id().clone(),
                    });
                    if kc.consent_required == Some(false) {
                        without_consent.push(client_name.clone());
                    }
                    third_party.push(client_name);
                    clients.push(client);
                }
                Err(e) => {
                    report.fail(format!(
                        "failed to import client #{idx} ('{}'): {e}",
                        kc.client_id
                    ));
                }
            }
        }

        report.warnings.extend(third_party_note(&third_party));
        report.warnings.extend(no_consent_note(&without_consent));
        report.warnings.extend(service_note(&clients));

        report.warnings.extend(pkce_note(&report.applications));
    }

    fn emit_role_assignments(
        &self,
        realm_id: &RealmId,
        export: &KeycloakRealmExport,
        names: &BTreeMap<String, String>,
        user_ids_by_keycloak_key: &HashMap<String, UserId>,
        report: &mut MigrationReport,
    ) {
        let mut role_ids: HashMap<&str, RoleId> = HashMap::new();
        for (source, name) in names {
            let declared = export.roles.realm.iter().find(|r| &r.name == source);
            let request = CreateRoleRequest {
                name: name.clone(),
                description: declared.and_then(|r| r.description.clone()),
                ..CreateRoleRequest::default()
            };
            match self.rbac.create_role(realm_id, &request) {
                Ok(role) => {
                    role_ids.insert(source, role.id);
                }
                Err(e) => report.fail(format!("failed to import role '{source}': {e}")),
            }
        }

        let mut written = 0usize;
        for (idx, ku) in export.users.iter().enumerate() {
            let key = ku.id.clone().unwrap_or_else(|| format!("__idx:{idx}"));
            let Some(user_id) = user_ids_by_keycloak_key.get(&key) else {
                continue;
            };

            for role_name in &ku.realm_roles {
                let Some(role_id) = role_ids.get(role_name.as_str()) else {
                    report.fail(format!(
                        "missing role '{role_name}' for user {}",
                        ku.named()
                    ));
                    continue;
                };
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
                            "failed to assign role '{role_name}' to user {}: {e}",
                            ku.named()
                        ));
                    }
                }
            }
        }
        report.role_assignments_written = written;
    }

    fn import_single_user(
        &self,
        realm_id: &RealmId,
        ku: &KeycloakUser,
    ) -> Result<UserOutcome, MigrationError> {
        let email = ku
            .email
            .as_deref()
            .ok_or_else(|| MigrationError::ParseError {
                reason: format!(
                    "user {} has no email address",
                    ku.id.as_deref().unwrap_or("<unknown>")
                ),
            })?
            .to_string();

        let display_name = match (ku.first_name.as_deref(), ku.last_name.as_deref()) {
            (Some(f), Some(l)) if !f.is_empty() && !l.is_empty() => format!("{f} {l}"),
            (Some(f), _) if !f.is_empty() => f.to_string(),
            (_, Some(l)) if !l.is_empty() => l.to_string(),
            _ => ku
                .username
                .clone()
                .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string()),
        };

        let id = ku
            .id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .map(UserId::new);

        let status = if ku.enabled {
            UserStatus::Active
        } else {
            UserStatus::Disabled
        };

        let mut warnings = Vec::new();
        let mut credential_skipped = false;
        let credential = match ku.credentials.iter().find(|c| c.kind == "password") {
            Some(password_cred) => match parse_keycloak_credential(password_cred) {
                Ok(parsed) => Some(RawCredential {
                    pepper_version: None,
                    phc_string: parsed.phc_string,
                    created_at_micros: password_cred
                        .created_date
                        .and_then(|ms| ms.checked_mul(1_000)),
                }),
                Err(MigrationError::UnsupportedAlgorithm { algorithm }) => {
                    credential_skipped = true;
                    warnings.push(format!(
                        "user {email}: credential skipped (unsupported algorithm '{algorithm}')"
                    ));
                    None
                }
                Err(e) => return Err(e),
            },
            None => None,
        };

        let kept = KeptRestrictions::read(ku);
        for what in &kept.left_out {
            warnings.push(format!("user {email}: {what}"));
        }
        let mut required_actions = kept.required_actions;
        let enroll_again = required_actions.contains(&RequiredAction::EnrollMfa);
        if kept.totp.is_some() && !enroll_again {
            required_actions.push(RequiredAction::EnrollMfa);
        }

        let first_name = ku.first_name.clone().unwrap_or_default();
        let last_name = ku.last_name.clone().unwrap_or_default();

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
                required_actions,
                email_verified: ku.email_verified,
                email_otp_enabled: false,
                created_at: None,
                updated_at: None,
            }),
        };

        let user = self.identity.import_user(realm_id, &request)?;
        if let Some(state) = kept.totp {
            if let Err(e) = self.import_totp(realm_id, user.id(), state, enroll_again) {
                warnings.push(format!(
                    "user {}: the authenticator app was not imported and must be set up again: {e}",
                    request.email
                ));
            }
        }
        Ok(UserOutcome {
            user_id: user.id().clone(),
            credential_skipped,
            warnings,
        })
    }

    fn import_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        state: StoredMfaState,
        enroll_again: bool,
    ) -> Result<(), IdentityError> {
        let factor = MfaFactorExport::Totp {
            user_id: user_id.clone(),
            state,
        };
        self.identity.import_mfa_factor(realm_id, &factor, false)?;
        if !enroll_again {
            let done = UpdateUserRequest {
                remove_required_actions: vec![RequiredAction::EnrollMfa],
                ..UpdateUserRequest::default()
            };
            self.identity.update_user(realm_id, user_id, &done)?;
        }
        Ok(())
    }

    fn import_single_client(
        &self,
        realm_id: &RealmId,
        kc: &KeycloakClient,
        redirect_uris: Vec<String>,
    ) -> Result<OAuthClient, MigrationError> {
        if kc
            .protocol
            .as_deref()
            .is_some_and(|p| p != "openid-connect")
        {
            return Err(IdentityError::InvalidInput {
                reason: "it is a SAML application; set it up in Hearth".to_string(),
            }
            .into());
        }
        let grant_types = grant_types(kc);
        if grant_types.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "Hearth has none of its sign-in flows".to_string(),
            }
            .into());
        }
        let id = kc
            .id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .map(ClientId::new);

        let client_name = kc.name.clone().unwrap_or_else(|| kc.client_id.clone());

        let client_secret = if kc.public_client {
            None
        } else {
            let usable = kc
                .secret
                .clone()
                .filter(|s| !s.is_empty() && !s.chars().all(|c| c == '*'));
            if usable.is_none() {
                return Err(MigrationError::Identity(
                    crate::identity::IdentityError::InvalidInput {
                        reason: "confidential client has no usable client secret in the export \
                             (missing or masked); importing it without one would make it a \
                             public client — re-export with secrets or register it in Hearth"
                            .to_string(),
                    },
                ));
            }
            usable
        };

        let request = ImportClientRequest {
            id,
            client_name,
            redirect_uris,
            client_secret,
            grant_types,
            slug: None,
            trust_level: crate::identity::ClientTrustLevel::ThirdParty,
            require_consent: kc.consent_required,
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            id_token_signed_response_alg: None,
            ..Default::default()
        };

        Ok(self.identity.import_client(realm_id, &request)?)
    }
}

const BUILT_IN_CLIENTS: [&str; 6] = [
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
];

fn redirect_uris(kc: &KeycloakClient) -> (Vec<String>, Vec<(&str, IdentityError)>) {
    let root = kc.root_url.as_deref().unwrap_or_default();
    let (mut kept, mut refused) = (Vec::new(), Vec::new());
    for uri in &kc.redirect_uris {
        let full = if uri.starts_with('/') && !root.is_empty() {
            format!("{}{uri}", root.trim_end_matches('/'))
        } else {
            uri.clone()
        };
        match validate_redirect_uri(&full) {
            Ok(()) => kept.push(full),
            Err(reason) => refused.push((uri.as_str(), reason)),
        }
    }
    (kept, refused)
}

fn username_note(users: usize) -> Option<String> {
    (users > 0).then(|| {
        format!(
            "{users} user(s) have a username that is not their email address: Hearth has no \
             usernames, so they sign in with the email address; tell them before the switch"
        )
    })
}

fn service_account_note(accounts: usize) -> Option<String> {
    (accounts > 0).then(|| {
        format!(
            "{accounts} service account(s) of applications are not imported as users: Hearth has \
             no such users, and a token that an application asks for in its own name carries no \
             realm roles"
        )
    })
}

fn grant_types(kc: &KeycloakClient) -> Vec<String> {
    let mut grant_types = Vec::new();
    if kc.standard_flow_enabled {
        grant_types.extend(crate::identity::oidc::default_grant_types());
    }
    if kc.service_accounts_enabled && !kc.public_client {
        grant_types.push("client_credentials".to_string());
    }
    grant_types
}

fn settings_left_out(kc: &KeycloakClient) -> Vec<&'static str> {
    let logout = [
        "post.logout.redirect.uris",
        "backchannel.logout.url",
        "frontchannel.logout.url",
    ];
    let set = |name: &&str| kc.attributes.get(*name).is_some_and(|value| value.0 > 0);
    [
        (kc.implicit_flow_enabled, "the implicit flow"),
        (
            kc.direct_access_grants_enabled,
            "sign-in with the password grant",
        ),
        (kc.web_origins.0 > 0, "web origins (CORS)"),
        (logout.iter().any(set), "logout addresses"),
    ]
    .into_iter()
    .filter_map(|(is_set, what)| is_set.then_some(what))
    .collect()
}

fn families(export: &KeycloakRealmExport) -> [(&'static str, usize); 10] {
    let of_users = |entries: fn(&KeycloakUser) -> &Entries| total(export.users.iter().map(entries));
    let directories = ["org.keycloak.storage.UserStorageProvider"];
    [
        ("groups", export.groups.0),
        ("group memberships of users", of_users(|u| &u.groups)),
        ("client roles", total(export.roles.client.values())),
        ("client roles of users", of_users(|u| &u.client_roles)),
        ("realm roles that contain other roles", {
            let composite = |r: &&KeycloakRole| r.composites.0 > 0;
            export.roles.realm.iter().filter(composite).count()
        }),
        ("users with attributes", {
            export.users.iter().filter(|u| u.attributes.0 > 0).count()
        }),
        (
            "links of users to identity providers",
            of_users(|u| &u.federated_identities),
        ),
        ("identity providers", export.identity_providers.0),
        ("organizations", export.organizations.0),
        ("user directories", {
            total(
                directories
                    .iter()
                    .filter_map(|name| export.components.get(*name)),
            )
        }),
    ]
}

struct UserOutcome {
    user_id: UserId,
    credential_skipped: bool,
    warnings: Vec<String>,
}

fn warn_undeclared_roles(export: &KeycloakRealmExport, report: &mut MigrationReport) {
    let known: std::collections::HashSet<&str> =
        export.roles.realm.iter().map(|r| r.name.as_str()).collect();
    let used: std::collections::HashSet<&str> = export
        .users
        .iter()
        .flat_map(|u| u.realm_roles.iter().map(String::as_str))
        .collect();
    for undeclared in used.difference(&known) {
        report.warnings.push(format!(
            "role '{undeclared}' is used but not declared in realm.roles.realm"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_realm_export() {
        let json = br#"{
            "id": "b0000000-0000-0000-0000-000000000001",
            "realm": "acme",
            "users": [
                {
                    "id": "a1111111-1111-1111-1111-111111111111",
                    "email": "alice@example.com",
                    "firstName": "Alice",
                    "lastName": "Smith",
                    "enabled": true,
                    "credentials": [],
                    "realmRoles": ["admin"]
                }
            ],
            "clients": [
                {
                    "clientId": "my-app",
                    "enabled": true,
                    "redirectUris": ["https://example.com/callback"],
                    "publicClient": false,
                    "secret": "s3cret"
                }
            ],
            "roles": {
                "realm": [
                    {"name": "admin"}
                ]
            }
        }"#;

        let export = KeycloakImporter::parse(json).expect("parse");
        assert_eq!(export.realm, "acme");
        assert_eq!(export.users.len(), 1);
        assert_eq!(export.users[0].email.as_deref(), Some("alice@example.com"));
        assert_eq!(export.users[0].realm_roles, vec!["admin".to_string()]);
        assert_eq!(export.clients.len(), 1);
        assert_eq!(export.clients[0].client_id, "my-app");
        assert_eq!(export.clients[0].secret.as_deref(), Some("s3cret"));
        assert_eq!(export.roles.realm.len(), 1);
    }

    #[test]
    fn ignores_unknown_top_level_fields() {
        let json = br#"{
            "realm": "acme",
            "somethingElse": {"deeply": "nested"},
            "requiredActions": ["VERIFY_EMAIL"]
        }"#;

        let export = KeycloakImporter::parse(json).expect("parse");
        assert_eq!(export.realm, "acme");
        assert!(export.users.is_empty());
    }
}

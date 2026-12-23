use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Deserialize;

use crate::core::{ClientId, RealmId, UserId};
use crate::identity::migration::credentials::{parse_keycloak_credential, KeycloakCredential};
use crate::identity::migration::error::MigrationError;
use crate::identity::migration::restrictions::{
    imported_realm_config, realm_mfa_note, third_party_note, KeptRestrictions,
};
use crate::identity::totp::StoredMfaState;
use crate::identity::{
    CreateRealmRequest, IdentityEngine, IdentityError, ImportClientRequest, ImportUserRequest,
    MfaFactorExport, MigrationReport, RawCredential, RequiredAction, RestoredUserState,
    UpdateUserRequest, UserStatus,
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
    #[serde(default, rename = "redirectUris")]
    pub redirect_uris: Vec<String>,
    #[serde(default, rename = "publicClient")]
    pub public_client: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default, rename = "consentRequired")]
    pub consent_required: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct KeycloakRoles {
    #[serde(default)]
    pub realm: Vec<KeycloakRole>,
}

#[derive(Debug, Deserialize)]
pub struct KeycloakRole {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    pub dry_run: bool,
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
        options: &ImportOptions,
    ) -> Result<MigrationReport, MigrationError> {
        let mut report = MigrationReport::default();

        let realm_id_hint = requested_realm.or_else(|| {
            export
                .id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(RealmId::new)
        });

        if options.dry_run {
            report.realm_id = realm_id_hint;
            report.users_imported = export.users.len();
            report.clients_imported = export.clients.iter().filter(|c| c.enabled).count();
            report.role_assignments_written =
                export.users.iter().map(|u| u.realm_roles.len()).sum();
            report.warnings.push(format!(
                "dry-run: no changes written to storage (realm='{}')",
                export.realm
            ));
            return Ok(report);
        }

        let realm_request = CreateRealmRequest {
            name: export.realm.clone(),
            config: Some(imported_realm_config()),
        };
        let realm = self
            .identity
            .import_realm(&realm_request, realm_id_hint, None)?;
        let realm_id = realm.id().clone();
        report.realm_id = Some(realm_id.clone());
        report.warnings.push(realm_mfa_note(&export.realm));

        let mut user_ids_by_keycloak_key: std::collections::HashMap<String, UserId> =
            std::collections::HashMap::new();

        for (idx, ku) in export.users.iter().enumerate() {
            match self.import_single_user(&realm_id, ku) {
                Ok(outcome) => {
                    report.users_imported += 1;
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
                    report
                        .warnings
                        .push(format!("failed to import user #{idx}: {e}"));
                }
            }
        }

        let mut third_party = Vec::new();
        for (idx, kc) in export.clients.iter().enumerate() {
            if !kc.enabled {
                report
                    .warnings
                    .push(format!("skipped disabled client '{}'", kc.client_id));
                continue;
            }
            match self.import_single_client(&realm_id, kc) {
                Ok(client_name) => {
                    report.clients_imported += 1;
                    third_party.push(client_name);
                }
                Err(e) => {
                    report.warnings.push(format!(
                        "failed to import client #{idx} ('{}'): {e}",
                        kc.client_id
                    ));
                }
            }
        }

        report.warnings.extend(third_party_note(&third_party));

        self.emit_role_assignments(&realm_id, export, &user_ids_by_keycloak_key, &mut report)?;
        warn_undeclared_roles(export, &mut report);

        Ok(report)
    }

    fn emit_role_assignments(
        &self,
        realm_id: &RealmId,
        export: &KeycloakRealmExport,
        user_ids_by_keycloak_key: &HashMap<String, UserId>,
        report: &mut MigrationReport,
    ) -> Result<(), MigrationError> {
        let mut role_ids: HashMap<String, RoleId> = HashMap::new();
        let mut role_names: std::collections::HashSet<String> =
            export.roles.realm.iter().map(|r| r.name.clone()).collect();
        for u in &export.users {
            for r in &u.realm_roles {
                role_names.insert(r.clone());
            }
        }
        for name in role_names {
            let role_id = if let Some(role) = self.rbac.get_role_by_name(realm_id, &name)? {
                role.id
            } else {
                let description = export
                    .roles
                    .realm
                    .iter()
                    .find(|r| r.name == name)
                    .and_then(|r| r.description.clone());
                let created = self.rbac.create_role(
                    realm_id,
                    &CreateRoleRequest {
                        name: name.clone(),
                        description,
                        permissions: Vec::new(),
                        parent_roles: Vec::new(),
                        scope_kind: crate::rbac::RoleScopeKind::Realm,
                    },
                )?;
                created.id
            };
            role_ids.insert(name, role_id);
        }

        let mut written = 0usize;
        for (idx, ku) in export.users.iter().enumerate() {
            let key = ku.id.clone().unwrap_or_else(|| format!("__idx:{idx}"));
            let Some(user_id) = user_ids_by_keycloak_key.get(&key) else {
                continue;
            };

            for role_name in &ku.realm_roles {
                let Some(role_id) = role_ids.get(role_name) else {
                    report
                        .warnings
                        .push(format!("missing role '{role_name}' for user {user_id}"));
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
                        report.warnings.push(format!(
                            "failed to assign role '{role_name}' to user {user_id}: {e}"
                        ));
                    }
                }
            }
        }
        report.role_assignments_written = written;
        Ok(())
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
                    phc_string: parsed.phc_string,
                    created_at_micros: password_cred.created_date.map(|ms| ms * 1_000),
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
    ) -> Result<String, MigrationError> {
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

        let grant_types = crate::identity::oidc::default_grant_types();

        let request = ImportClientRequest {
            id,
            client_name,
            redirect_uris: kc.redirect_uris.clone(),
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

        let client = self.identity.import_client(realm_id, &request)?;
        Ok(client.client_name().to_string())
    }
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

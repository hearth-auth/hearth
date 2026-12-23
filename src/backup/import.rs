use std::io::{BufRead, Read};
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde::Deserialize;
use tracing::{debug, warn};

use crate::audit::{AuditEngine, AuditEvent, AuditImportPlan, ChainVerifier};
use crate::core::{ClientId, ImportOutcome, RealmId};
use crate::identity::federation::IdpConfig;
use crate::identity::{
    AccessTokenAuthorization, AgentExport, ApplicationStatus, ClientTrustLevel, ConsentExport,
    CreateRealmRequest, FederationLinkExport, IdentityEngine, IdentityError, ImportClientRequest,
    ImportUserRequest, MfaFactorExport, Organization, OrganizationInvitation,
    OrganizationMembership, RawCredential, Realm, RestoredUserState, RetiringSigningKeyExport,
    RevocationExport, ScimMappingExport, User,
};
use crate::rbac::{
    Group, GroupMembershipEdge, OrganizationRoleGrant, PermissionRecord, RbacEngine, Role,
    RoleAssignment, ScopeExport, UserPermissionGrant,
};
use crate::webhook::{WebhookEngine, WebhookSubscription};

use zeroize::{Zeroize, Zeroizing};

use super::progress::{RestoreProgress, RESTORE_PROGRESS_INTERVAL};
use super::types::{ORGANIZATION_ROLES_MEMBER, USER_PERMISSIONS_MEMBER};
use super::{decrypt_member, unwrap_dek, ArchiveReader, BackupError, DecryptReader};

mod members;

pub(crate) const RECOGNIZED_MEMBERS: &[&str] = &[
    "realm.json",
    "users.ndjson",
    "mfa_factors.ndjson",
    "clients.ndjson",
    "roles.ndjson",
    "permissions.ndjson",
    "groups.ndjson",
    "group_memberships.ndjson",
    "assignments.ndjson",
    "scopes.ndjson",
    "organizations.ndjson",
    "organization_memberships.ndjson",
    USER_PERMISSIONS_MEMBER,
    ORGANIZATION_ROLES_MEMBER,
    "consents.ndjson",
    "agents.ndjson",
    "identity_providers.ndjson",
    "federation_links.ndjson",
    "webhooks.ndjson",
    "webhook_subscriptions.ndjson",
    "saml_signing_key.json",
    "scim_mappings.ndjson",
    "invitations.ndjson",
    "revocations.ndjson",
    "retiring_signing_keys.json",
    "signing_key.json",
    "id_token_signing_key.json",
    "retiring_id_token_signing_keys.json",
    "audit.ndjson",
    "audit_chain.json",
];

const RESTORE_ORDER: &[&str] = &[
    "audit.ndjson",
    "users.ndjson",
    "mfa_factors.ndjson",
    "clients.ndjson",
    "permissions.ndjson",
    "roles.ndjson",
    "groups.ndjson",
    "organizations.ndjson",
    "assignments.ndjson",
    "group_memberships.ndjson",
    "organization_memberships.ndjson",
    USER_PERMISSIONS_MEMBER,
    ORGANIZATION_ROLES_MEMBER,
    "consents.ndjson",
    "agents.ndjson",
    "identity_providers.ndjson",
    "federation_links.ndjson",
    "webhooks.ndjson",
    "webhook_subscriptions.ndjson",
    "saml_signing_key.json",
    "scim_mappings.ndjson",
    "invitations.ndjson",
    "revocations.ndjson",
    "retiring_signing_keys.json",
    "retiring_id_token_signing_keys.json",
    "scopes.ndjson",
];

#[cfg(test)]
const CHECKED_MEMBERS: &[&str] = &[
    "realm.json",
    "signing_key.json",
    "id_token_signing_key.json",
    "audit_chain.json",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RestoreMode {
    #[default]
    Skip,
    Overwrite,
    Merge,
}

#[derive(Clone, Debug, Default)]
pub struct ImportOptions {
    pub mode: RestoreMode,
    pub dry_run: bool,
    pub realm_target: Option<String>,
    pub dek_passphrase: Option<SecretString>,
    pub allow_missing_signing_key: bool,
    pub allowed_realm: Option<RealmId>,
    pub replace_live_system_signing_key: bool,
}

#[derive(Clone, Debug, Default)]
pub struct EntityCounts {
    pub created: u64,
    pub skipped: u64,
    pub overwritten: u64,
    pub errored: u64,
}

#[derive(Clone, Debug)]
pub struct Conflict {
    pub entity_type: String,
    pub identifier: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ImportReport {
    pub realms: EntityCounts,
    pub users: EntityCounts,
    pub mfa_factors: EntityCounts,
    pub clients: EntityCounts,
    pub roles: EntityCounts,
    pub permissions: EntityCounts,
    pub groups: EntityCounts,
    pub group_memberships: EntityCounts,
    pub assignments: EntityCounts,
    pub user_permissions: EntityCounts,
    pub organization_roles: EntityCounts,
    pub scopes: EntityCounts,
    pub organizations: EntityCounts,
    pub organization_memberships: EntityCounts,
    pub consents: EntityCounts,
    pub agents: EntityCounts,
    pub identity_providers: EntityCounts,
    pub federation_links: EntityCounts,
    pub webhooks: EntityCounts,
    pub webhook_subscriptions: EntityCounts,
    pub scim_mappings: EntityCounts,
    pub invitations: EntityCounts,
    pub revocations: EntityCounts,
    pub retiring_signing_keys: EntityCounts,
    pub id_token_signing_key: EntityCounts,
    pub retiring_id_token_signing_keys: EntityCounts,
    pub audit_events: EntityCounts,
    pub audit_chain_verified: bool,
    pub conflicts: Vec<Conflict>,
}

fn tally(counts: &mut EntityCounts, outcome: ImportOutcome) {
    match outcome {
        ImportOutcome::Created => counts.created += 1,
        ImportOutcome::Skipped => counts.skipped += 1,
        ImportOutcome::Overwritten => counts.overwritten += 1,
    }
}

#[derive(Deserialize)]
struct BackupUserLine {
    #[serde(flatten)]
    user: User,
    #[serde(default)]
    credential: Option<BackupCredential>,
}

impl BackupUserLine {
    fn into_request(self) -> Result<ImportUserRequest, BackupError> {
        let BackupUserLine { user, credential } = self;
        let credential = credential.map(|c| c.into_raw(&user)).transpose()?;
        Ok(ImportUserRequest {
            id: Some(user.id().clone()),
            email: user.email().to_string(),
            display_name: user.display_name().to_string(),
            first_name: user.first_name().to_string(),
            last_name: user.last_name().to_string(),
            status: user.status(),
            credential,
            attributes: user.attributes().clone(),
            restored: Some(RestoredUserState {
                required_actions: user.required_actions().to_vec(),
                email_verified: user.email_verified(),
                email_otp_enabled: user.email_otp_enabled(),
                created_at: user.created_at(),
                updated_at: user.updated_at(),
            }),
        })
    }
}

const RESTORE_USER_BATCH: usize = 512;

#[derive(Deserialize)]
struct BackupCredential {
    user_id: String,
    phc_string: String,
    #[serde(default)]
    created_at_micros: Option<i64>,
    #[serde(default)]
    pepper_version: Option<u32>,
}

impl BackupCredential {
    fn check_owner(&self, user: &User) -> Result<(), BackupError> {
        let owner = self.user_id.strip_prefix("user_").unwrap_or(&self.user_id);
        if owner != user.id().as_uuid().to_string() {
            return Err(BackupError::Engine(
                "a line of users.ndjson carries the credential of another user".to_string(),
            ));
        }
        Ok(())
    }

    fn into_raw(self, user: &User) -> Result<RawCredential, BackupError> {
        self.check_owner(user)?;
        Ok(RawCredential {
            phc_string: self.phc_string,
            created_at_micros: self.created_at_micros,
            pepper_version: self.pepper_version,
        })
    }
}

#[derive(Deserialize)]
struct BackupClient {
    client_id: String,
    client_name: String,
    #[serde(default)]
    slug: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    grant_types_enforced: bool,
    #[serde(default)]
    trust_level: ClientTrustLevel,
    #[serde(default)]
    declared_scopes: Vec<String>,
    #[serde(default)]
    consent_spans_orgs: bool,
    #[serde(default)]
    id_token_signed_response_alg: Option<String>,
    #[serde(default)]
    client_secret_hash: Option<String>,
    #[serde(default = "default_true")]
    require_consent: bool,
    #[serde(default)]
    client_logo_url: Option<String>,
    #[serde(default)]
    status: ApplicationStatus,
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    #[serde(default)]
    frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    cors_origins: Vec<String>,
    #[serde(default)]
    assertion_public_key: Option<String>,
    #[serde(default)]
    access_token_authorization: AccessTokenAuthorization,
    #[serde(default)]
    jwks: Option<String>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    dpop_bound_access_tokens: bool,
    #[serde(default)]
    mfa_required: Option<bool>,
    #[serde(default)]
    created_at: Option<crate::core::Timestamp>,
    #[serde(default = "default_true")]
    require_pkce: bool,
}

fn default_true() -> bool {
    true
}

const AUTHENTICATED_ONLY_GRANTS: [&str; 2] = [
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
];

impl BackupClient {
    fn holds_a_credential(&self) -> bool {
        self.client_secret_hash.is_some()
            || self.assertion_public_key.is_some()
            || self.jwks.is_some()
            || self.jwks_uri.is_some()
    }

    fn missing_credential(&self) -> Option<String> {
        if self.holds_a_credential() {
            return None;
        }
        let grant = self
            .grant_types
            .iter()
            .find(|g| AUTHENTICATED_ONLY_GRANTS.contains(&g.as_str()))?;
        Some(format!(
            "the archived client record carries no credential (no client_secret_hash, \
             assertion key or JWKS), yet its '{grant}' grant is only issued to a client that \
             authenticates; restoring it would create a public client. Register the client \
             again (or restore from an archive that carries its credential)"
        ))
    }

    fn into_import_request(self) -> ImportClientRequest {
        let parsed_id: Option<ClientId> = self.client_id.parse().ok();

        ImportClientRequest {
            id: parsed_id,
            client_name: self.client_name,
            redirect_uris: self.redirect_uris,
            client_secret: None,
            client_secret_hash: self.client_secret_hash,
            grant_types: {
                let mut grants = self.grant_types;
                let minted_refresh = grants.iter().any(|g| {
                    g == crate::identity::oidc::GRANT_AUTHORIZATION_CODE
                        || g == crate::identity::oidc::GRANT_DEVICE_CODE
                });
                if !self.grant_types_enforced
                    && minted_refresh
                    && !grants
                        .iter()
                        .any(|g| g == crate::identity::oidc::GRANT_REFRESH_TOKEN)
                {
                    grants.push(crate::identity::oidc::GRANT_REFRESH_TOKEN.to_string());
                }
                grants
            },
            slug: if self.slug.is_empty() {
                None
            } else {
                Some(self.slug)
            },
            trust_level: self.trust_level,
            declared_scopes: self.declared_scopes,
            consent_spans_orgs: self.consent_spans_orgs,
            id_token_signed_response_alg: self.id_token_signed_response_alg,
            require_consent: Some(self.require_consent),
            client_logo_url: self.client_logo_url,
            status: self.status,
            backchannel_logout_uri: self.backchannel_logout_uri,
            frontchannel_logout_uri: self.frontchannel_logout_uri,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            cors_origins: self.cors_origins,
            assertion_public_key: self.assertion_public_key,
            access_token_authorization: self.access_token_authorization,
            jwks: self.jwks,
            jwks_uri: self.jwks_uri,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            mfa_required: self.mfa_required,
            created_at: self.created_at,
            require_pkce: Some(self.require_pkce),
        }
    }
}

pub struct BackupImporter {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    audit: Arc<dyn AuditEngine>,
    webhooks: Arc<dyn WebhookEngine>,
    progress_interval: Duration,
}

impl BackupImporter {
    pub fn new(
        identity: Arc<dyn IdentityEngine>,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        webhooks: Arc<dyn WebhookEngine>,
    ) -> Self {
        Self {
            identity,
            rbac,
            audit,
            webhooks,
            progress_interval: RESTORE_PROGRESS_INTERVAL,
        }
    }

    #[cfg(test)]
    fn with_progress_interval(mut self, interval: Duration) -> Self {
        self.progress_interval = interval;
        self
    }

    pub fn authorize_realms(
        &self,
        slugs: &[String],
        reader: &ArchiveReader,
        opts: &ImportOptions,
    ) -> Result<(), BackupError> {
        let Some(allowed) = &opts.allowed_realm else {
            return Ok(());
        };
        let dek = Self::archive_dek(reader, opts)?;
        for slug in slugs {
            let member = format!("realms/{slug}/realm.json");
            let raw = reader.read_file(&member)?.ok_or_else(|| {
                BackupError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("realm.json not found for slug '{slug}'"),
                ))
            })?;
            let bytes = match &dek {
                Some(d) => decrypt_member(&member, &raw, d)?,
                None => Zeroizing::new(raw),
            };
            let realm: Realm = serde_json::from_slice(&bytes)?;
            if realm.id() != allowed {
                return Err(BackupError::RealmNotPermitted { slug: slug.clone() });
            }
        }
        Ok(())
    }

    fn archive_dek(
        reader: &ArchiveReader,
        opts: &ImportOptions,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, BackupError> {
        if !reader.manifest.sections_encrypted {
            return Ok(None);
        }
        let passphrase = opts.dek_passphrase.as_ref().ok_or_else(|| {
            BackupError::Crypto(
                "archive has sections_encrypted=true but no dek_passphrase was provided".into(),
            )
        })?;
        let wrapped_b64 = reader.manifest.wrapped_dek_b64.as_deref().ok_or_else(|| {
            BackupError::Crypto("sections_encrypted=true but wrapped_dek_b64 is absent".into())
        })?;
        let params = reader
            .manifest
            .dek_wrapping_params
            .as_ref()
            .ok_or_else(|| {
                BackupError::Crypto(
                    "sections_encrypted=true but dek_wrapping_params is absent".into(),
                )
            })?;
        Ok(Some(unwrap_dek(wrapped_b64, params, passphrase)?))
    }

    pub fn import_realm(
        &self,
        realm_slug: &str,
        reader: &ArchiveReader,
        opts: &ImportOptions,
    ) -> Result<ImportReport, BackupError> {
        let mut report = ImportReport::default();

        let dek = Self::archive_dek(reader, opts)?;
        let dek = dek.as_deref();

        let chain_declared = reader
            .realms()
            .iter()
            .find(|r| r.slug == realm_slug)
            .is_some_and(|r| r.audit_chain_included);
        let checked = Self::check_realm(
            realm_slug,
            reader,
            dek,
            chain_declared,
            self.progress_interval,
        )?;

        Self::check_archived_signing_keys(realm_slug, &checked, opts)?;
        let signing_key_pkcs8 = checked.signing_key.as_ref();
        let id_token_rsa_pkcs8 = checked.id_token_key.as_ref();
        let realm = self.archived_realm(realm_slug, &checked, opts)?;

        if realm.id().as_uuid().is_nil() {
            self.restore_system_realm_key(
                signing_key_pkcs8.map(|z| z.as_slice()),
                opts,
                &mut report,
            )?;
        }

        if let Some(audit) = &checked.audit {
            report.audit_chain_verified = audit.chain_verified;
            if opts.dry_run {
                report.audit_events.created += audit.events;
            }
        }

        let target_name = opts.realm_target.as_deref().unwrap_or_else(|| realm.name());
        let mut restore = RealmRestore {
            importer: self,
            opts,
            dek,
            realm_slug,
            realm: &realm,
            create_req: CreateRealmRequest {
                name: target_name.to_string(),
                config: Some(realm.config().clone()),
            },
            signing_key_pkcs8: signing_key_pkcs8.map(|z| z.as_slice()),
            id_token_rsa_pkcs8: id_token_rsa_pkcs8.map(|z| z.as_slice()),
            audit: checked.audit,
            restored_realm_id: None,
            report,
            progress: RestoreProgress::new("import", self.progress_interval),
        };
        self.warn_about_an_older_archive(realm_slug, reader, &checked);
        let prefix = format!("realms/{realm_slug}/");
        let paths: Vec<String> = RESTORE_ORDER
            .iter()
            .filter(|member| checked.present.contains(*member))
            .filter(|member| !(opts.dry_run && **member == "audit.ndjson"))
            .map(|member| format!("{prefix}{member}"))
            .collect();
        reader.visit_members_in_order(&paths, &mut |path, raw| {
            let name = path.strip_prefix(&prefix).unwrap_or(path);
            restore.member(name, path, raw)
        })?;
        restore.restored_realm()?;
        restore.progress.finish();
        Ok(restore.report)
    }

    fn warn_about_an_older_archive(
        &self,
        realm_slug: &str,
        reader: &ArchiveReader,
        checked: &CheckedRealm,
    ) {
        if checked.present.contains(USER_PERMISSIONS_MEMBER) {
            return;
        }
        warn!(
            realm = realm_slug,
            "an older Hearth wrote this archive and left out the permissions granted directly \
             to a user and the additional roles of organization members; compare the users' \
             permissions with the original realm and grant what is missing"
        );
        if self.identity.has_password_pepper() {
            let users = reader
                .realms()
                .iter()
                .find(|r| r.slug == realm_slug)
                .map_or(0, |r| r.record_counts.credentials);
            warn!(
                realm = realm_slug,
                users,
                "an older Hearth wrote this archive and did not record which passwords use the \
                 pepper; the users in this count whose password was hashed with it must reset it"
            );
        }
    }

    fn check_archived_signing_keys(
        realm_slug: &str,
        checked: &CheckedRealm,
        opts: &ImportOptions,
    ) -> Result<(), BackupError> {
        let signing_key_pkcs8 = checked.signing_key.as_ref();
        if signing_key_pkcs8.is_none() && !opts.allow_missing_signing_key {
            return Err(BackupError::SigningKeyMissing {
                slug: realm_slug.to_string(),
            });
        }
        if signing_key_pkcs8.is_none() {
            warn!(
                slug = realm_slug,
                "signing_key not restored — archive missing signing_key.json or wrapped_dek_b64; \
                 proceeding under allow_missing_signing_key: pre-restore JWTs will fail to \
                 validate against the freshly generated key"
            );
        } else {
            debug!(slug = realm_slug, "signing_key restored from archive");
        }

        let id_token_rsa_pkcs8 = checked.id_token_key.as_ref();
        if id_token_rsa_pkcs8.is_none() && checked.has_rs256_clients {
            if !opts.allow_missing_signing_key {
                return Err(BackupError::IdTokenSigningKeyMissing {
                    slug: realm_slug.to_string(),
                });
            }
            warn!(
                slug = realm_slug,
                "RS256 ID-token key not restored — proceeding under allow_missing_signing_key: \
                 ID tokens issued before the backup will not verify against the freshly \
                 generated key"
            );
        }
        Ok(())
    }

    fn archived_realm(
        &self,
        realm_slug: &str,
        checked: &CheckedRealm,
        opts: &ImportOptions,
    ) -> Result<Realm, BackupError> {
        let signing_key_pkcs8 = checked.signing_key.as_ref();
        let id_token_rsa_pkcs8 = checked.id_token_key.as_ref();
        let realm_bytes = checked.realm_json.as_ref().ok_or_else(|| {
            BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("realm.json not found for slug '{realm_slug}'"),
            ))
        })?;
        let realm: Realm = serde_json::from_slice(realm_bytes)?;

        if let Some(allowed) = &opts.allowed_realm {
            if realm.id() != allowed {
                return Err(BackupError::RealmNotPermitted {
                    slug: realm_slug.to_string(),
                });
            }
        }

        if !realm.id().as_uuid().is_nil()
            && self
                .identity
                .get_realm(realm.id())
                .map_err(|e| identity_to_backup_err(&e))?
                .is_none()
        {
            self.identity
                .check_archived_realm_keys(
                    realm.id(),
                    signing_key_pkcs8.map(|z| z.as_slice()),
                    id_token_rsa_pkcs8.map(|z| z.as_slice()),
                )
                .map_err(|e| identity_to_backup_err(&e))?;
        }
        Ok(realm)
    }

    fn check_realm(
        realm_slug: &str,
        reader: &ArchiveReader,
        dek: Option<&[u8; 32]>,
        chain_declared: bool,
        progress_interval: Duration,
    ) -> Result<CheckedRealm, BackupError> {
        let prefix = format!("realms/{realm_slug}/");
        let mut checked = CheckedRealm::default();
        let mut progress = RestoreProgress::new("check", progress_interval);
        let mut chain: Option<AuditChainCheck> = None;
        let mut recheck_audit = false;
        reader.visit_realm_members(realm_slug, &mut |path, raw| {
            let name = path.strip_prefix(&prefix).unwrap_or(path);
            let Some(name) = RECOGNIZED_MEMBERS.iter().copied().find(|m| *m == name) else {
                return Err(BackupError::UnrecognizedMember {
                    path: path.to_string(),
                });
            };
            progress.member(name);
            if !checked.present.insert(name) {
                return Err(BackupError::Engine(format!(
                    "archive member {path} is in the archive twice; refusing to restore an \
                     archive that was changed after it was written"
                )));
            }
            let mut member = open_member(path, raw, dek)?;
            match name {
                "realm.json" => checked.realm_json = Some(read_small(&mut *member, path)?),
                "signing_key.json" => {
                    let key = read_small(&mut *member, path)?;
                    checked.signing_key = dek.map(|_| key);
                }
                "id_token_signing_key.json" => {
                    let key = read_small(&mut *member, path)?;
                    checked.id_token_key = dek.map(|_| key);
                }
                "audit_chain.json" => {
                    let material: crate::audit::AuditChainMaterial =
                        serde_json::from_slice(&read_small(&mut *member, path)?)?;
                    chain = Some(AuditChainCheck::new(&material)?);
                    recheck_audit = checked.audit.is_some();
                }
                "clients.ndjson" => {
                    for client in NdjsonRecords::<BackupClient>::new(&mut *member) {
                        if client?.id_token_signed_response_alg.as_deref() == Some("RS256") {
                            checked.has_rs256_clients = true;
                        }
                        progress.add(1);
                    }
                }
                "audit.ndjson" => {
                    let mut verifier = chain.as_ref().map(AuditChainCheck::verifier);
                    let audit = check_audit_events(&mut *member, verifier.as_mut(), &mut progress)?;
                    checked.audit = Some(CheckedAudit {
                        chain_verified: verifier.is_some(),
                        ..audit
                    });
                }
                _ => check_records(name, &mut *member, &mut progress)?,
            }
            Ok(())
        })?;

        if let Some(audit) = checked.audit.as_mut() {
            match &chain {
                Some(chain) if recheck_audit => {
                    let path = format!("{prefix}audit.ndjson");
                    reader.visit_members_in_order(
                        std::slice::from_ref(&path),
                        &mut |path, raw| {
                            let mut member = open_member(path, raw, dek)?;
                            check_audit_events(
                                &mut *member,
                                Some(&mut chain.verifier()),
                                &mut progress,
                            )?;
                            Ok(())
                        },
                    )?;
                    audit.chain_verified = true;
                }
                Some(_) => {}
                None if chain_declared => {
                    return Err(BackupError::Engine(format!(
                        "manifest declares audit chain material for realm '{realm_slug}' but \
                         audit_chain.json is missing from the archive"
                    )));
                }
                None => {
                    warn!(
                        realm = %realm_slug,
                        events = audit.events,
                        "archive carries audit events with no chain material; their source \
                         hashes cannot be checked. Re-export with a current Hearth to get a \
                         verifiable audit section."
                    );
                }
            }
        }
        progress.finish();
        Ok(checked)
    }

    fn restore_system_realm_key(
        &self,
        pkcs8: Option<&[u8]>,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        let Some(pkcs8) = pkcs8 else {
            report.realms.skipped += 1;
            report.conflicts.push(Conflict {
                entity_type: "realm".to_string(),
                identifier: crate::identity::keys::SYSTEM_REALM_NAME.to_string(),
                reason: "the archive carries no system signing key; the target's system \
                         signing key was kept (allow_missing_signing_key)"
                    .to_string(),
            });
            return Ok(());
        };
        let replace_live =
            opts.mode == RestoreMode::Overwrite && opts.replace_live_system_signing_key;
        let outcome = if opts.dry_run {
            self.identity
                .preview_system_realm_signing_key(pkcs8, replace_live)
        } else {
            self.identity
                .import_system_realm_signing_key(pkcs8, replace_live)
        };
        match outcome {
            Ok(ImportOutcome::Skipped) => {
                report.realms.skipped += 1;
                report.conflicts.push(Conflict {
                    entity_type: "realm".to_string(),
                    identifier: crate::identity::keys::SYSTEM_REALM_NAME.to_string(),
                    reason: "the target's system signing key was kept: it is already the \
                             archived key, or the system realm holds operator accounts (to \
                             replace a live key, restore from the CLI in overwrite mode with \
                             --replace-system-signing-key)"
                        .to_string(),
                });
                Ok(())
            }
            Ok(outcome) => {
                tally(&mut report.realms, outcome);
                Ok(())
            }
            Err(e) => {
                report.realms.errored += 1;
                Err(BackupError::Engine(format!(
                    "system realm signing key not restored: {e}"
                )))
            }
        }
    }

    fn import_realm_record(
        &self,
        req: &CreateRealmRequest,
        realm_id: RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) -> Result<RealmId, BackupError> {
        match self
            .identity
            .import_realm(req, Some(realm_id.clone()), signing_key_pkcs8)
        {
            Ok(r) => {
                report.realms.created += 1;
                Ok(r.id().clone())
            }
            Err(IdentityError::DuplicateRealmName) => match opts.mode {
                RestoreMode::Skip | RestoreMode::Merge => {
                    report.realms.skipped += 1;
                    report.conflicts.push(Conflict {
                        entity_type: "realm".to_string(),
                        identifier: req.name.clone(),
                        reason: "realm with this id already exists".to_string(),
                    });
                    Ok(realm_id)
                }
                RestoreMode::Overwrite => Err(BackupError::RealmExists {
                    slug: req.name.clone(),
                }),
            },
            Err(e) => {
                report.realms.errored += 1;
                Err(identity_to_backup_err(&e))
            }
        }
    }

    fn import_user_batch(
        &self,
        requests: &[ImportUserRequest],
        realm_id: &RealmId,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        if opts.dry_run {
            report.users.created += requests.len() as u64;
            return Ok(());
        }
        if realm_id.as_uuid().is_nil() {
            for req in requests {
                let result = self.identity.import_admin_user(req);
                self.settle_user_import(req, result, realm_id, opts, report)?;
            }
            return Ok(());
        }
        if requests.is_empty() {
            return Ok(());
        }
        let results = self.identity.restore_users(realm_id, requests);
        if results.len() != requests.len() {
            return Err(BackupError::Engine(format!(
                "the identity engine returned {} results for {} imported users",
                results.len(),
                requests.len()
            )));
        }
        for (req, result) in requests.iter().zip(results) {
            self.settle_user_import(req, result, realm_id, opts, report)?;
        }
        Ok(())
    }

    fn settle_user_import(
        &self,
        req: &ImportUserRequest,
        result: Result<User, IdentityError>,
        realm_id: &RealmId,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        match result {
            Ok(_) => report.users.created += 1,
            Err(IdentityError::DuplicateEmail) => match opts.mode {
                RestoreMode::Skip | RestoreMode::Merge => {
                    report.users.skipped += 1;
                    report.conflicts.push(Conflict {
                        entity_type: "user".to_string(),
                        identifier: req.email.clone(),
                        reason: "email already exists".to_string(),
                    });
                }
                RestoreMode::Overwrite => {
                    match self.identity.get_user_by_email(realm_id, &req.email) {
                        Ok(Some(existing)) => {
                            self.identity
                                .delete_user(realm_id, existing.id())
                                .map_err(|e| identity_to_backup_err(&e))?;
                            let again = if realm_id.as_uuid().is_nil() {
                                self.identity.import_admin_user(req)
                            } else {
                                self.identity.import_user(realm_id, req)
                            };
                            again.map_err(|e| identity_to_backup_err(&e))?;
                            report.users.overwritten += 1;
                        }
                        Ok(None) => {
                            warn!(email = %crate::identity::email::mask_email_address(&req.email), "overwrite: user not found by email after DuplicateEmail");
                            report.users.errored += 1;
                        }
                        Err(e) => {
                            warn!(email = %crate::identity::email::mask_email_address(&req.email), err = %e, "overwrite: could not look up existing user");
                            report.users.errored += 1;
                        }
                    }
                }
            },
            Err(e) => {
                warn!(email = %crate::identity::email::mask_email_address(&req.email), err = %e, "import_user failed");
                report.users.errored += 1;
            }
        }
        Ok(())
    }

    fn import_client_line(
        &self,
        client: BackupClient,
        realm_id: &RealmId,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) {
        let client_id_str = client.client_id.clone();

        if let Some(reason) = client.missing_credential() {
            warn!(client_id = %client_id_str, "refusing to restore client: {reason}");
            report.clients.errored += 1;
            report.conflicts.push(Conflict {
                entity_type: "client".to_string(),
                identifier: client_id_str,
                reason,
            });
            return;
        }

        let req = client.into_import_request();

        if let Err(e) = self.identity.validate_import_client(realm_id, &req) {
            warn!(client_id = %client_id_str, err = %e, "refusing to restore client");
            report.clients.errored += 1;
            report.conflicts.push(Conflict {
                entity_type: "client".to_string(),
                identifier: client_id_str,
                reason: format!("client not restored: {e}"),
            });
            return;
        }

        if opts.dry_run {
            report.clients.created += 1;
            return;
        }

        match self.identity.import_client(realm_id, &req) {
            Ok(_) => report.clients.created += 1,
            Err(IdentityError::InvalidInput { reason }) if reason.contains("already exists") => {
                match opts.mode {
                    RestoreMode::Skip | RestoreMode::Merge => {
                        report.clients.skipped += 1;
                        report.conflicts.push(Conflict {
                            entity_type: "client".to_string(),
                            identifier: client_id_str,
                            reason,
                        });
                    }
                    RestoreMode::Overwrite => {
                        self.overwrite_client(realm_id, &req, client_id_str, report);
                    }
                }
            }
            Err(e) => {
                warn!(client_id = %client_id_str, err = %e, "import_client failed");
                report.clients.errored += 1;
                report.conflicts.push(Conflict {
                    entity_type: "client".to_string(),
                    identifier: client_id_str,
                    reason: format!("client not restored: {e}"),
                });
            }
        }
    }

    fn overwrite_client(
        &self,
        realm_id: &RealmId,
        req: &ImportClientRequest,
        client_id_str: String,
        report: &mut ImportReport,
    ) {
        if let Some(ref cid) = req.id {
            if let Ok(()) = self.identity.delete_client(realm_id, cid) {
                match self.identity.import_client(realm_id, req) {
                    Ok(_) => report.clients.overwritten += 1,
                    Err(e) => {
                        warn!(client_id = %client_id_str, err = %e, "import_client retry failed");
                        report.clients.errored += 1;
                        report.conflicts.push(Conflict {
                            entity_type: "client".to_string(),
                            identifier: client_id_str,
                            reason: format!("client not restored: {e}"),
                        });
                    }
                }
            } else {
                report.clients.errored += 1;
            }
        } else {
            report.clients.errored += 1;
        }
    }
}

#[derive(Default)]
struct CheckedRealm {
    present: std::collections::HashSet<&'static str>,
    realm_json: Option<Zeroizing<Vec<u8>>>,
    signing_key: Option<Zeroizing<Vec<u8>>>,
    id_token_key: Option<Zeroizing<Vec<u8>>>,
    has_rs256_clients: bool,
    audit: Option<CheckedAudit>,
}

#[derive(Clone, Copy, Default)]
struct CheckedAudit {
    events: u64,
    plan: AuditImportPlan,
    chain_verified: bool,
}

struct AuditChainCheck {
    key: Zeroizing<Vec<u8>>,
    anchor: String,
}

impl AuditChainCheck {
    fn new(material: &crate::audit::AuditChainMaterial) -> Result<Self, BackupError> {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(&material.chain_key_b64)
            .map_err(|e| BackupError::Crypto(format!("audit chain key is not base64: {e}")))?;
        Ok(Self {
            key: Zeroizing::new(key),
            anchor: material.anchor.clone(),
        })
    }

    fn verifier(&self) -> ChainVerifier {
        ChainVerifier::new(&self.key, &self.anchor)
    }
}

fn check_audit_events(
    member: &mut dyn BufRead,
    mut verifier: Option<&mut ChainVerifier>,
    progress: &mut RestoreProgress,
) -> Result<CheckedAudit, BackupError> {
    let mut audit = CheckedAudit::default();
    for event in NdjsonRecords::<AuditEvent>::new(member) {
        let event = event?;
        audit.events += 1;
        progress.add(1);
        if let Some(verifier) = verifier.as_deref_mut() {
            if !verifier.check(&event) {
                return Err(BackupError::Engine(format!(
                    "audit chain in archive is broken at event {}; refusing to restore an \
                     audit log that does not match its own hashes",
                    audit.events
                )));
            }
        }
        audit.plan.observe(&event);
    }
    Ok(audit)
}

struct RealmRestore<'a> {
    importer: &'a BackupImporter,
    opts: &'a ImportOptions,
    dek: Option<&'a [u8; 32]>,
    realm_slug: &'a str,
    realm: &'a Realm,
    create_req: CreateRealmRequest,
    signing_key_pkcs8: Option<&'a [u8]>,
    id_token_rsa_pkcs8: Option<&'a [u8]>,
    audit: Option<CheckedAudit>,
    restored_realm_id: Option<RealmId>,
    report: ImportReport,
    progress: RestoreProgress,
}

impl RealmRestore<'_> {
    fn restored_realm(&mut self) -> Result<RealmId, BackupError> {
        if let Some(id) = &self.restored_realm_id {
            return Ok(id.clone());
        }
        let importer = self.importer;
        let opts = self.opts;
        let realm_id = self.realm.id().clone();
        let restored_realm_id = if realm_id.as_uuid().is_nil() {
            realm_id
        } else if opts.dry_run {
            if matches!(opts.mode, RestoreMode::Overwrite)
                && importer
                    .identity
                    .get_realm(&realm_id)
                    .map_err(|e| identity_to_backup_err(&e))?
                    .is_some()
            {
                return Err(BackupError::RealmExists {
                    slug: self.create_req.name.clone(),
                });
            }
            self.report.realms.created += 1;
            realm_id
        } else {
            importer.import_realm_record(
                &self.create_req,
                realm_id,
                self.signing_key_pkcs8,
                opts,
                &mut self.report,
            )?
        };

        if let Some(pkcs8) = self.id_token_rsa_pkcs8 {
            if opts.dry_run {
                self.report.id_token_signing_key.created += 1;
            } else {
                match importer.identity.import_realm_id_token_rsa_key(
                    &restored_realm_id,
                    pkcs8,
                    opts.mode == RestoreMode::Overwrite,
                ) {
                    Ok(outcome) => tally(&mut self.report.id_token_signing_key, outcome),
                    Err(e @ IdentityError::SystemRealmProtected { .. }) => {
                        warn!(realm = %self.realm_slug, err = %e, "RS256 ID-token key refused");
                        self.report.id_token_signing_key.errored += 1;
                        self.report.conflicts.push(Conflict {
                            entity_type: "id_token_signing_key".to_string(),
                            identifier: self.realm_slug.to_string(),
                            reason: e.to_string(),
                        });
                    }
                    Err(e) => return Err(BackupError::Engine(e.to_string())),
                }
            }
        }
        self.restored_realm_id = Some(restored_realm_id.clone());
        Ok(restored_realm_id)
    }

    fn member(&mut self, name: &str, path: &str, raw: &mut dyn Read) -> Result<(), BackupError> {
        self.progress.member(name);
        let mut member = open_member(path, raw, self.dek)?;
        let member = &mut *member;
        if name == "audit.ndjson" {
            return self.audit_events(member);
        }
        let realm_id = self.restored_realm()?;
        let handled = self.restore_principal_member(name, path, member, &realm_id)?
            || self.restore_rbac_model_member(name, path, member, &realm_id)?
            || self.restore_rbac_grant_member(name, path, member, &realm_id)?
            || self.restore_organization_member(name, path, member, &realm_id)?
            || self.restore_federation_member(name, path, member, &realm_id)?
            || self.restore_webhook_and_key_member(name, path, member, &realm_id)?;
        if !handled {
            return Err(BackupError::UnrecognizedMember {
                path: format!("realms/{}/{name}", self.realm_slug),
            });
        }
        Ok(())
    }

    fn audit_events(&mut self, member: &mut dyn BufRead) -> Result<(), BackupError> {
        let Some(audit) = self.audit else {
            return Ok(());
        };
        let mut failure = None;
        let progress = &mut self.progress;
        let mut events = NdjsonRecords::<AuditEvent>::new(member).map_while(|event| match event {
            Ok(event) => {
                progress.add(1);
                Some(event)
            }
            Err(e) => {
                failure = Some(e);
                None
            }
        });
        let outcome =
            self.importer
                .audit
                .import_event_stream(self.realm.id(), &audit.plan, &mut events);
        drop(events);
        match (outcome, failure) {
            (Ok(outcome), None) => {
                self.report.audit_events.created += outcome.imported;
                self.report.audit_events.skipped += outcome.duplicates;
                Ok(())
            }
            (_, Some(e)) => Err(e),
            (Err(e), None) => {
                warn!(err = %e, "import audit events failed");
                self.report.audit_events.errored += audit.events;
                Ok(())
            }
        }
    }
}

fn check_records(
    name: &str,
    member: &mut dyn BufRead,
    progress: &mut RestoreProgress,
) -> Result<(), BackupError> {
    fn parse_all<T: serde::de::DeserializeOwned>(
        member: &mut dyn BufRead,
        progress: &mut RestoreProgress,
    ) -> Result<(), BackupError> {
        for record in NdjsonRecords::<T>::new(member) {
            record?;
            progress.add(1);
        }
        Ok(())
    }
    match name {
        "users.ndjson" => {
            for line in NdjsonRecords::<BackupUserLine>::new(member) {
                let line = line?;
                if let Some(credential) = &line.credential {
                    credential.check_owner(&line.user)?;
                }
                progress.add(1);
            }
            Ok(())
        }
        "mfa_factors.ndjson" => parse_all::<MfaFactorExport>(member, progress),
        "permissions.ndjson" => parse_all::<PermissionRecord>(member, progress),
        "roles.ndjson" => parse_all::<Role>(member, progress),
        "groups.ndjson" => parse_all::<Group>(member, progress),
        "organizations.ndjson" => parse_all::<Organization>(member, progress),
        "assignments.ndjson" => parse_all::<RoleAssignment>(member, progress),
        "group_memberships.ndjson" => parse_all::<GroupMembershipEdge>(member, progress),
        "organization_memberships.ndjson" => parse_all::<OrganizationMembership>(member, progress),
        USER_PERMISSIONS_MEMBER => parse_all::<UserPermissionGrant>(member, progress),
        ORGANIZATION_ROLES_MEMBER => parse_all::<OrganizationRoleGrant>(member, progress),
        "consents.ndjson" => parse_all::<ConsentExport>(member, progress),
        "agents.ndjson" => parse_all::<AgentExport>(member, progress),
        "identity_providers.ndjson" => parse_all::<IdpConfig>(member, progress),
        "federation_links.ndjson" => parse_all::<FederationLinkExport>(member, progress),
        "webhooks.ndjson" => parse_all::<serde::de::IgnoredAny>(member, progress),
        "webhook_subscriptions.ndjson" => parse_all::<WebhookSubscription>(member, progress),
        "scim_mappings.ndjson" => parse_all::<ScimMappingExport>(member, progress),
        "invitations.ndjson" => parse_all::<OrganizationInvitation>(member, progress),
        "revocations.ndjson" => parse_all::<RevocationExport>(member, progress),
        "retiring_signing_keys.json" | "retiring_id_token_signing_keys.json" => {
            parse_all::<RetiringSigningKeyExport>(member, progress)
        }
        "scopes.ndjson" => parse_all::<ScopeExport>(member, progress),
        _ => drain(member),
    }
}

const RESTORE_RECORD_BATCH: usize = 512;

fn restore_records<T, F>(
    member: &mut dyn BufRead,
    path: &str,
    opts: &ImportOptions,
    progress: &mut RestoreProgress,
    counts: &mut EntityCounts,
    mut import_batch: F,
) -> Result<(), BackupError>
where
    T: serde::de::DeserializeOwned,
    F: FnMut(&[T]) -> BatchResults,
{
    let mut batch = Vec::new();
    for record in NdjsonRecords::<T>::new(member) {
        let record = match record {
            Ok(record) => record,
            Err(e) => {
                import_record_batch(&batch, path, counts, progress, &mut import_batch)?;
                return Err(e);
            }
        };
        if opts.dry_run {
            counts.created += 1;
            progress.add(1);
            continue;
        }
        batch.push(record);
        if batch.len() == RESTORE_RECORD_BATCH {
            import_record_batch(&batch, path, counts, progress, &mut import_batch)?;
            batch.clear();
        }
    }
    import_record_batch(&batch, path, counts, progress, &mut import_batch)
}

type BatchResults = Vec<Result<ImportOutcome, BackupError>>;

fn import_record_batch<T>(
    batch: &[T],
    path: &str,
    counts: &mut EntityCounts,
    progress: &mut RestoreProgress,
    import_batch: &mut dyn FnMut(&[T]) -> BatchResults,
) -> Result<(), BackupError> {
    if batch.is_empty() {
        return Ok(());
    }
    let results = import_batch(batch);
    progress.add(batch.len() as u64);
    if results.len() != batch.len() {
        return Err(BackupError::Engine(format!(
            "the engine returned {} results for {} records of {path}",
            results.len(),
            batch.len()
        )));
    }
    for result in results {
        match result {
            Ok(outcome) => tally(counts, outcome),
            Err(e) => {
                warn!(member = path, err = %e, "import record failed");
                counts.errored += 1;
            }
        }
    }
    Ok(())
}

fn each<T>(
    import_one: impl Fn(&T) -> Result<ImportOutcome, BackupError>,
) -> impl FnMut(&[T]) -> BatchResults {
    move |batch| batch.iter().map(&import_one).collect()
}

fn engine_results<E: std::fmt::Display>(results: Vec<Result<ImportOutcome, E>>) -> BatchResults {
    results
        .into_iter()
        .map(|result| result.map_err(|e| BackupError::Engine(e.to_string())))
        .collect()
}

struct NdjsonRecords<'a, T> {
    member: &'a mut dyn BufRead,
    line: Zeroizing<Vec<u8>>,
    done: bool,
    _record: std::marker::PhantomData<fn() -> T>,
}

impl<'a, T> NdjsonRecords<'a, T> {
    fn new(member: &'a mut dyn BufRead) -> Self {
        Self {
            member,
            line: Zeroizing::new(Vec::new()),
            done: false,
            _record: std::marker::PhantomData,
        }
    }
}

impl<T: serde::de::DeserializeOwned> Iterator for NdjsonRecords<'_, T> {
    type Item = Result<T, BackupError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            self.line.zeroize();
            match self.member.read_until(b'\n', &mut self.line) {
                Ok(0) => self.done = true,
                Ok(_) => {
                    let line = trim_bytes(&self.line);
                    if line.is_empty() {
                        continue;
                    }
                    let record = serde_json::from_slice(line).map_err(BackupError::from);
                    self.done = record.is_err();
                    return Some(record);
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(BackupError::from_read(e)));
                }
            }
        }
        None
    }
}

const SMALL_MEMBER_LIMIT: u64 = 16 * 1024 * 1024;

fn open_member<'r>(
    path: &str,
    raw: &'r mut dyn Read,
    dek: Option<&[u8; 32]>,
) -> Result<Box<dyn BufRead + 'r>, BackupError> {
    match dek {
        Some(dek) => Ok(Box::new(DecryptReader::new(raw, dek, path)?)),
        None => Ok(Box::new(std::io::BufReader::new(raw))),
    }
}

fn read_small(member: &mut dyn BufRead, path: &str) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    let mut out = Zeroizing::new(Vec::new());
    member
        .take(SMALL_MEMBER_LIMIT + 1)
        .read_to_end(&mut out)
        .map_err(BackupError::from_read)?;
    if out.len() as u64 > SMALL_MEMBER_LIMIT {
        return Err(BackupError::Engine(format!(
            "archive member {path} is larger than {SMALL_MEMBER_LIMIT} bytes"
        )));
    }
    Ok(out)
}

fn drain(member: &mut dyn BufRead) -> Result<(), BackupError> {
    loop {
        let n = member.fill_buf().map_err(BackupError::from_read)?.len();
        if n == 0 {
            return Ok(());
        }
        member.consume(n);
    }
}

fn identity_to_backup_err(e: &IdentityError) -> BackupError {
    BackupError::Io(std::io::Error::other(e.to_string()))
}

fn trim_bytes(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map_or(0, |i| i + 1);
    if start >= end {
        &[]
    } else {
        &s[start..end]
    }
}

#[cfg(test)]
mod tests;

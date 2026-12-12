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
    ImportRecords, ImportUserRequest, MfaFactorExport, Organization, OrganizationInvitation,
    OrganizationMembership, RawCredential, Realm, RestoredUserState, RetiringSigningKeyExport,
    RevocationExport, ScimMappingExport, User,
};
use crate::rbac::{
    Group, GroupMembershipEdge, PermissionRecord, RbacEngine, RbacImportRecords, Role,
    RoleAssignment, ScopeExport,
};
use crate::webhook::{WebhookEngine, WebhookSubscription};

use zeroize::{Zeroize, Zeroizing};

use super::progress::{RestoreProgress, RESTORE_PROGRESS_INTERVAL};
use super::{decrypt_member, unwrap_dek, ArchiveReader, BackupError, DecryptReader};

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

    #[allow(clippy::too_many_lines)]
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
                .map_err(identity_to_backup_err)?
                .is_none()
        {
            self.identity
                .check_archived_realm_keys(
                    realm.id(),
                    signing_key_pkcs8.map(|z| z.as_slice()),
                    id_token_rsa_pkcs8.map(|z| z.as_slice()),
                )
                .map_err(identity_to_backup_err)?;
        }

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
                Err(identity_to_backup_err(e))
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
                                .map_err(identity_to_backup_err)?;
                            let again = if realm_id.as_uuid().is_nil() {
                                self.identity.import_admin_user(req)
                            } else {
                                self.identity.import_user(realm_id, req)
                            };
                            again.map_err(identity_to_backup_err)?;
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

    #[allow(clippy::too_many_lines)]
    fn import_client_line(
        &self,
        client: BackupClient,
        realm_id: &RealmId,
        opts: &ImportOptions,
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        let client_id_str = client.client_id.clone();

        if let Some(reason) = client.missing_credential() {
            warn!(client_id = %client_id_str, "refusing to restore client: {reason}");
            report.clients.errored += 1;
            report.conflicts.push(Conflict {
                entity_type: "client".to_string(),
                identifier: client_id_str,
                reason,
            });
            return Ok(());
        }

        let parsed_id: Option<ClientId> = client.client_id.parse().ok();

        let req = ImportClientRequest {
            id: parsed_id,
            client_name: client.client_name.clone(),
            redirect_uris: client.redirect_uris,
            client_secret: None,
            client_secret_hash: client.client_secret_hash,
            grant_types: {
                let mut grants = client.grant_types;
                let minted_refresh = grants.iter().any(|g| {
                    g == crate::identity::oidc::GRANT_AUTHORIZATION_CODE
                        || g == crate::identity::oidc::GRANT_DEVICE_CODE
                });
                if !client.grant_types_enforced
                    && minted_refresh
                    && !grants
                        .iter()
                        .any(|g| g == crate::identity::oidc::GRANT_REFRESH_TOKEN)
                {
                    grants.push(crate::identity::oidc::GRANT_REFRESH_TOKEN.to_string());
                }
                grants
            },
            slug: if client.slug.is_empty() {
                None
            } else {
                Some(client.slug)
            },
            trust_level: client.trust_level,
            declared_scopes: client.declared_scopes,
            consent_spans_orgs: client.consent_spans_orgs,
            id_token_signed_response_alg: client.id_token_signed_response_alg,
            require_consent: Some(client.require_consent),
            client_logo_url: client.client_logo_url,
            status: client.status,
            backchannel_logout_uri: client.backchannel_logout_uri,
            frontchannel_logout_uri: client.frontchannel_logout_uri,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
            cors_origins: client.cors_origins,
            assertion_public_key: client.assertion_public_key,
            access_token_authorization: client.access_token_authorization,
            jwks: client.jwks,
            jwks_uri: client.jwks_uri,
            dpop_bound_access_tokens: client.dpop_bound_access_tokens,
            mfa_required: client.mfa_required,
            created_at: client.created_at,
            require_pkce: Some(client.require_pkce),
        };

        if let Err(e) = self.identity.validate_import_client(realm_id, &req) {
            warn!(client_id = %client_id_str, err = %e, "refusing to restore client");
            report.clients.errored += 1;
            report.conflicts.push(Conflict {
                entity_type: "client".to_string(),
                identifier: client_id_str,
                reason: format!("client not restored: {e}"),
            });
            return Ok(());
        }

        if opts.dry_run {
            report.clients.created += 1;
            return Ok(());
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
                        if let Some(ref cid) = req.id {
                            if let Ok(()) = self.identity.delete_client(realm_id, cid) {
                                match self.identity.import_client(realm_id, &req) {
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
        Ok(())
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
                    .map_err(identity_to_backup_err)?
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

    #[allow(clippy::too_many_lines)]
    fn member(&mut self, name: &str, path: &str, raw: &mut dyn Read) -> Result<(), BackupError> {
        self.progress.member(name);
        let mut member = open_member(path, raw, self.dek)?;
        let member = &mut *member;
        if name == "audit.ndjson" {
            return self.audit_events(member);
        }
        let realm_id = self.restored_realm()?;
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        match name {
            "users.ndjson" => {
                let mut batch = Vec::new();
                for line in NdjsonRecords::<BackupUserLine>::new(member) {
                    batch.push(line?.into_request()?);
                    if batch.len() == RESTORE_USER_BATCH {
                        importer.import_user_batch(&batch, &realm_id, opts, report)?;
                        progress.add(batch.len() as u64);
                        batch.clear();
                    }
                }
                importer.import_user_batch(&batch, &realm_id, opts, report)?;
                progress.add(batch.len() as u64);
            }
            "mfa_factors.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.mfa_factors,
                |batch: &[MfaFactorExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::MfaFactors(batch),
                        overwrite,
                    ))
                },
            )?,
            "clients.ndjson" => {
                for client in NdjsonRecords::<BackupClient>::new(member) {
                    importer.import_client_line(client?, &realm_id, opts, report)?;
                    progress.add(1);
                }
            }
            "permissions.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.permissions,
                each(|record: &PermissionRecord| {
                    importer
                        .rbac
                        .import_permission(&realm_id, record, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "roles.ndjson" => {
                restore_records(
                    member,
                    path,
                    opts,
                    progress,
                    &mut report.roles,
                    each(|role: &Role| {
                        importer
                            .rbac
                            .import_role(&realm_id, role, overwrite)
                            .map_err(|e| BackupError::Engine(e.to_string()))
                    }),
                )?;
            }
            "groups.ndjson" => {
                restore_records(
                    member,
                    path,
                    opts,
                    progress,
                    &mut report.groups,
                    |batch: &[Group]| {
                        engine_results(importer.rbac.import_records(
                            &realm_id,
                            RbacImportRecords::Groups(batch),
                            overwrite,
                        ))
                    },
                )?;
            }
            "organizations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.organizations,
                |batch: &[Organization]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::Organizations(batch),
                        overwrite,
                    ))
                },
            )?,
            "assignments.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.assignments,
                |batch: &[RoleAssignment]| {
                    engine_results(importer.rbac.import_records(
                        &realm_id,
                        RbacImportRecords::Assignments(batch),
                        overwrite,
                    ))
                },
            )?,
            "group_memberships.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.group_memberships,
                |batch: &[GroupMembershipEdge]| {
                    engine_results(importer.rbac.import_records(
                        &realm_id,
                        RbacImportRecords::GroupMemberships(batch),
                        overwrite,
                    ))
                },
            )?,
            "organization_memberships.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.organization_memberships,
                |batch: &[OrganizationMembership]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::OrganizationMemberships(batch),
                        overwrite,
                    ))
                },
            )?,
            "consents.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.consents,
                |batch: &[ConsentExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::Consents(batch),
                        overwrite,
                    ))
                },
            )?,
            "agents.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.agents,
                |batch: &[AgentExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::Agents(batch),
                        overwrite,
                    ))
                },
            )?,
            "identity_providers.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.identity_providers,
                each(|idp: &IdpConfig| {
                    importer
                        .identity
                        .import_identity_provider(&realm_id, idp, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "federation_links.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.federation_links,
                |batch: &[FederationLinkExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::FederationLinks(batch),
                        overwrite,
                    ))
                },
            )?,
            "webhooks.ndjson" => {
                let mut skipped = 0u64;
                for record in NdjsonRecords::<serde::de::IgnoredAny>::new(member) {
                    record?;
                    skipped += 1;
                    progress.add(1);
                }
                report.webhooks.skipped += skipped;
                if skipped > 0 {
                    warn!(
                        realm = self.realm_slug,
                        count = skipped,
                        "archive webhooks from the old identity store never delivered and are \
                         not restored; create them again under /admin/webhooks"
                    );
                }
            }
            "webhook_subscriptions.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.webhook_subscriptions,
                each(|sub: &WebhookSubscription| {
                    importer
                        .webhooks
                        .import(&realm_id, sub, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "saml_signing_key.json" => {
                let plaintext = read_small(member, path)?;
                if !opts.dry_run {
                    match importer
                        .identity
                        .import_realm_saml_key(&realm_id, &plaintext)
                    {
                        Ok(()) => {}
                        Err(e @ IdentityError::SystemRealmProtected { .. }) => {
                            warn!(member = %path, err = %e, "record refused");
                            report.conflicts.push(Conflict {
                                entity_type: "saml_signing_key".to_string(),
                                identifier: path.to_string(),
                                reason: e.to_string(),
                            });
                        }
                        Err(e) => return Err(BackupError::Engine(e.to_string())),
                    }
                }
            }
            "scim_mappings.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.scim_mappings,
                |batch: &[ScimMappingExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::ScimMappings(batch),
                        overwrite,
                    ))
                },
            )?,
            "invitations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.invitations,
                |batch: &[OrganizationInvitation]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::Invitations(batch),
                        overwrite,
                    ))
                },
            )?,
            "revocations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.revocations,
                |batch: &[RevocationExport]| {
                    engine_results(importer.identity.import_records(
                        &realm_id,
                        ImportRecords::Revocations(batch),
                        overwrite,
                    ))
                },
            )?,
            "retiring_signing_keys.json" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.retiring_signing_keys,
                each(|key: &RetiringSigningKeyExport| {
                    importer
                        .identity
                        .import_retiring_signing_key(&realm_id, key, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "retiring_id_token_signing_keys.json" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.retiring_id_token_signing_keys,
                each(|key: &RetiringSigningKeyExport| {
                    importer
                        .identity
                        .import_retiring_id_token_rsa_key(&realm_id, key, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "scopes.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                &mut report.scopes,
                each(|scope: &ScopeExport| {
                    importer
                        .rbac
                        .import_scope(&realm_id, scope, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            other => {
                return Err(BackupError::UnrecognizedMember {
                    path: format!("realms/{}/{other}", self.realm_slug),
                })
            }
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

fn identity_to_backup_err(e: IdentityError) -> BackupError {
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
        .map(|i| i + 1)
        .unwrap_or(0);
    if start >= end {
        &[]
    } else {
        &s[start..end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    use crate::audit::EmbeddedAuditEngine;
    use crate::backup::encrypt_member;
    use crate::backup::{
        wrap_dek, BackupArchive, BackupExporter, BackupManifest, RealmManifest, RecordCounts,
    };
    use crate::core::{Clock, FakeClock, SystemClock, Timestamp};
    use crate::identity::{EmbeddedIdentityEngine, IdentityConfig};
    use crate::rbac::EmbeddedRbacEngine;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    struct TestRig {
        identity: Arc<dyn IdentityEngine>,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        webhooks: Arc<dyn WebhookEngine>,
        storage: Arc<EmbeddedStorageEngine>,
        _dir: TempDir,
    }

    fn make_rig() -> TestRig {
        make_rig_with(crate::storage::wal::SyncMode::None)
    }

    fn make_durable_rig() -> TestRig {
        make_rig_with(crate::storage::wal::SyncMode::EveryWrite)
    }

    fn make_rig_with(sync_mode: crate::storage::wal::SyncMode) -> TestRig {
        let dir = TempDir::new().expect("tmpdir");
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.wal_config.sync_mode = sync_mode;
        let embedded = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let storage = Arc::clone(&embedded) as Arc<dyn StorageEngine>;
        let clock =
            Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        let identity = Arc::new(
            EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock),
                IdentityConfig::default(),
                Arc::clone(&audit),
            )
            .expect("identity engine"),
        ) as Arc<dyn IdentityEngine>;
        let rbac = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn RbacEngine>;
        let webhooks = Arc::new(crate::webhook::EmbeddedWebhookEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn WebhookEngine>;
        TestRig {
            identity,
            rbac,
            audit,
            webhooks,
            storage: embedded,
            _dir: dir,
        }
    }

    fn test_passphrase() -> SecretString {
        SecretString::new("hearth-import-test-passphrase".into())
    }

    fn opts_with_passphrase() -> ImportOptions {
        ImportOptions {
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        }
    }

    fn make_test_archive(tmp: &TempDir, slug: &str, realm_uuid: &str) -> std::path::PathBuf {
        make_test_archive_with(tmp, slug, realm_uuid, &[])
    }

    fn make_test_archive_with(
        tmp: &TempDir,
        slug: &str,
        realm_uuid: &str,
        extra: &[(&str, &str)],
    ) -> std::path::PathBuf {
        make_test_archive_raw(tmp, slug, realm_uuid, extra, &[])
    }

    fn make_test_archive_raw(
        tmp: &TempDir,
        slug: &str,
        realm_uuid: &str,
        extra: &[(&str, &str)],
        raw: &[(&str, &[u8])],
    ) -> std::path::PathBuf {
        let user1_json = serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "email": "alice@example.com",
            "display_name": "Alice",
            "first_name": "Alice",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0
        });
        let user2_json = serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000002",
            "email": "bob@example.com",
            "display_name": "Bob",
            "first_name": "Bob",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0
        });
        let users_ndjson = format!(
            "{}\n{}\n",
            serde_json::to_string(&user1_json).expect("serialize user1"),
            serde_json::to_string(&user2_json).expect("serialize user2")
        );
        make_archive(tmp, slug, realm_uuid, &users_ndjson, extra, raw)
    }

    fn numbered_user_line(i: u32) -> String {
        let user = serde_json::json!({
            "id": format!("00000000-0000-0000-0001-{i:012}"),
            "email": format!("user{i:05}@example.com"),
            "display_name": format!("User {i}"),
            "first_name": "User",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0
        });
        serde_json::to_string(&user).expect("serialize user")
    }

    fn make_archive(
        tmp: &TempDir,
        slug: &str,
        realm_uuid: &str,
        users_ndjson: &str,
        extra: &[(&str, &str)],
        raw: &[(&str, &[u8])],
    ) -> std::path::PathBuf {
        let archive_path = tmp.path().join("test.hearth-backup");

        let realm_json = serde_json::json!({
            "id": realm_uuid,
            "name": slug,
            "status": "Active",
            "config": {},
            "created_at": 0,
            "updated_at": 0
        });

        let realm_bytes = serde_json::to_vec(&realm_json).expect("serialize realm");
        let users_bytes = users_ndjson.as_bytes();

        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let passphrase = test_passphrase();
        let (wrapped_dek_b64, dek_wrapping_params) = wrap_dek(&dek, &passphrase).expect("wrap DEK");

        let realm_encrypted =
            encrypt_member(&format!("realms/{slug}/realm.json"), &realm_bytes, &dek)
                .expect("encrypt realm");
        let users_encrypted =
            encrypt_member(&format!("realms/{slug}/users.ndjson"), users_bytes, &dek)
                .expect("encrypt users");

        let realm_id_str = format!("realm_{realm_uuid}");
        let mut manifest = BackupManifest {
            format_version: crate::backup::MANIFEST_VERSION,
            hearth_version: "0.0.0-test".to_string(),
            created_at: Timestamp::from_micros(0),
            realms: vec![RealmManifest {
                realm_id: realm_id_str,
                slug: slug.to_string(),
                record_counts: RecordCounts {
                    users: users_ndjson
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count() as u64,
                    ..Default::default()
                },
                audit_chain_included: false,
            }],
            checksums: std::collections::BTreeMap::new(),
            sections_encrypted: true,
            wrapped_dek_b64: Some(wrapped_dek_b64),
            signing_key_dek_b64: None,
            dek_wrapping_params: Some(dek_wrapping_params),
            detached_signature_b64: None,
        };

        let mut writer = BackupArchive::create(&archive_path).expect("create archive");
        writer
            .add_file(&format!("realms/{slug}/realm.json"), &realm_encrypted)
            .expect("add realm.json");
        writer
            .add_file(&format!("realms/{slug}/users.ndjson"), &users_encrypted)
            .expect("add users.ndjson");
        for (member, plaintext) in extra {
            let path = format!("realms/{slug}/{member}");
            let encrypted =
                encrypt_member(&path, plaintext.as_bytes(), &dek).expect("encrypt member");
            writer.add_file(&path, &encrypted).expect("add member");
        }
        for (member, bytes) in raw {
            writer
                .add_file(&format!("realms/{slug}/{member}"), bytes)
                .expect("add raw member");
        }
        manifest.checksums = std::collections::BTreeMap::new();
        writer.finish(manifest).expect("finish archive");
        archive_path
    }

    #[test]
    fn roundtrip_import_creates_realm_and_users() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000010";
        let slug = "test-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let report = importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect("import");

        assert_eq!(report.realms.created, 1, "realm should be created");
        assert_eq!(report.users.created, 2, "two users should be created");
        assert_eq!(report.realms.errored, 0);
        assert_eq!(report.users.errored, 0);
        assert!(report.conflicts.is_empty());
    }

    fn restore_users(
        rig: &TestRig,
        users_ndjson: &str,
        mode: RestoreMode,
    ) -> (ImportReport, RealmId, u64) {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let realm_uuid = "00000000-0000-0000-0000-000000000887";
        let slug = "batched-restore";
        let archive_path = make_archive(&archive_dir, slug, realm_uuid, users_ndjson, &[], &[]);
        let reader = BackupArchive::open(&archive_path).expect("open");
        let opts = ImportOptions {
            mode,
            ..opts_with_passphrase()
        };
        let before = rig.storage.wal_sync_count();
        let report = importer(rig)
            .import_realm(slug, &reader, &opts)
            .expect("import");
        let syncs = rig.storage.wal_sync_count() - before;
        let realm = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
        (report, realm, syncs)
    }

    #[test]
    fn a_restore_shares_each_durable_write_among_many_users() {
        let rig = make_durable_rig();
        let batch = RESTORE_USER_BATCH as u32;
        let n: u32 = 3 * batch + 100;
        let users: String = (0..n).map(|i| numbered_user_line(i) + "\n").collect();

        let (report, realm, syncs) = restore_users(&rig, &users, RestoreMode::Skip);

        assert_eq!(report.users.created, u64::from(n), "every user is restored");
        assert_eq!(report.users.errored, 0);
        assert_eq!(report.users.skipped, 0);
        for i in 0..n {
            let email = format!("user{i:05}@example.com");
            let user = rig
                .identity
                .get_user_by_email(&realm, &email)
                .expect("get")
                .unwrap_or_else(|| panic!("{email} is not restored"));
            assert_eq!(
                user.id().as_uuid().to_string(),
                format!("00000000-0000-0000-0001-{i:012}"),
                "{email} keeps its archived id"
            );
        }
        let (_, _, one_user) = restore_users(
            &make_durable_rig(),
            &(numbered_user_line(0) + "\n"),
            RestoreMode::Skip,
        );
        let user_syncs = syncs - (one_user - 1);
        let batches = u64::from(n.div_ceil(batch));
        assert!(
            user_syncs <= batches,
            "{user_syncs} durable writes to restore {n} users in {batches} batches"
        );
    }

    fn capture_info_logs(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("capture mutex").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let writer = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = writer.0.lock().expect("capture mutex").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn a_restore_logs_its_progress_at_a_fixed_interval() {
        let rig = make_rig();
        let n: u32 = 2 * RESTORE_USER_BATCH as u32 + 7;
        let users: String = (0..n).map(|i| numbered_user_line(i) + "\n").collect();
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let slug = "progress-restore";
        let archive_path = make_archive(
            &archive_dir,
            slug,
            "00000000-0000-0000-0000-000000000912",
            &users,
            &[],
            &[],
        );
        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = importer(&rig).with_progress_interval(std::time::Duration::ZERO);

        let logs = capture_info_logs(|| {
            let report = importer
                .import_realm(slug, &reader, &opts_with_passphrase())
                .expect("import");
            assert_eq!(report.users.created, u64::from(n));
        });

        let progress: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("restore progress"))
            .collect();
        let import_lines: Vec<&&str> = progress
            .iter()
            .filter(|l| l.contains("pass=\"import\"") && l.contains("member=\"users.ndjson\""))
            .collect();
        assert_eq!(
            import_lines.len(),
            3,
            "one import line per batch of users:\n{logs}"
        );
        let batch = RESTORE_USER_BATCH;
        for (line, records) in import_lines.iter().zip([batch, 2 * batch, 2 * batch + 7]) {
            assert!(line.contains(&format!("records={records}")), "{line}");
            assert!(line.contains("rate_per_s="), "{line}");
            assert!(line.contains("elapsed_s="), "{line}");
        }
        assert!(
            progress.iter().any(|l| l.contains("pass=\"check\"")),
            "the check pass logs its progress too:\n{logs}"
        );
        for pass in ["check", "import"] {
            assert!(
                logs.lines().any(|l| l.contains("restore pass done")
                    && l.contains(&format!("pass=\"{pass}\""))
                    && l.contains(&format!("records={n}"))),
                "the {pass} pass logs its totals:\n{logs}"
            );
        }
        assert!(
            !logs.contains("@example.com"),
            "a progress line names no user:\n{logs}"
        );
    }

    #[test]
    fn a_repeated_email_in_the_archive_is_skipped_and_reported() {
        let rig = make_rig();
        let mut lines: Vec<String> = (0..5).map(numbered_user_line).collect();
        let mut repeat: serde_json::Value =
            serde_json::from_str(&numbered_user_line(9)).expect("json");
        repeat["email"] = serde_json::json!("user00002@example.com");
        lines.insert(3, repeat.to_string());
        let users: String = lines.iter().map(|l| format!("{l}\n")).collect();

        let (report, realm, _) = restore_users(&rig, &users, RestoreMode::Skip);

        assert_eq!(report.users.created, 5);
        assert_eq!(report.users.skipped, 1);
        assert_eq!(report.users.errored, 0);
        assert_eq!(report.conflicts.len(), 1, "{:?}", report.conflicts);
        assert_eq!(report.conflicts[0].entity_type, "user");
        assert_eq!(report.conflicts[0].identifier, "user00002@example.com");
        assert_eq!(report.conflicts[0].reason, "email already exists");
        let kept = rig
            .identity
            .get_user_by_email(&realm, "user00002@example.com")
            .expect("get")
            .expect("stored");
        assert_eq!(
            kept.id().as_uuid().to_string(),
            "00000000-0000-0000-0001-000000000002",
            "the first line with the email is kept"
        );
    }

    #[test]
    fn a_repeated_email_in_the_archive_is_overwritten_in_overwrite_mode() {
        let rig = make_rig();
        let mut lines: Vec<String> = (0..5).map(numbered_user_line).collect();
        for later in [9, 10] {
            let mut repeat: serde_json::Value =
                serde_json::from_str(&numbered_user_line(later)).expect("json");
            repeat["email"] = serde_json::json!("user00002@example.com");
            lines.push(repeat.to_string());
        }
        let users: String = lines.iter().map(|l| format!("{l}\n")).collect();

        let (report, realm, _) = restore_users(&rig, &users, RestoreMode::Overwrite);

        assert_eq!(report.users.created, 5);
        assert_eq!(report.users.overwritten, 2);
        assert_eq!(report.users.errored, 0);
        let kept = rig
            .identity
            .get_user_by_email(&realm, "user00002@example.com")
            .expect("get")
            .expect("stored");
        assert_eq!(
            kept.id().as_uuid().to_string(),
            "00000000-0000-0000-0001-000000000010",
            "the last line with the email wins"
        );
        let replaced = crate::core::UserId::new(
            uuid::Uuid::parse_str("00000000-0000-0000-0001-000000000002").expect("uuid"),
        );
        assert!(
            rig.identity
                .get_user(&realm, &replaced)
                .expect("get")
                .is_none(),
            "the overwritten user is gone"
        );
    }

    #[test]
    fn an_invalid_user_line_is_counted_and_the_rest_of_its_batch_restored() {
        let rig = make_rig();
        let mut lines: Vec<String> = (0..4).map(numbered_user_line).collect();
        let mut invalid: serde_json::Value =
            serde_json::from_str(&numbered_user_line(7)).expect("json");
        invalid["email"] = serde_json::json!("not-an-email");
        lines.insert(2, invalid.to_string());
        let users: String = lines.iter().map(|l| format!("{l}\n")).collect();

        let (report, realm, _) = restore_users(&rig, &users, RestoreMode::Skip);

        assert_eq!(report.users.created, 4);
        assert_eq!(report.users.errored, 1);
        for i in 0..4 {
            let email = format!("user{i:05}@example.com");
            assert!(
                rig.identity
                    .get_user_by_email(&realm, &email)
                    .expect("get")
                    .is_some(),
                "{email} is restored"
            );
        }
    }

    #[test]
    fn identity_store_webhooks_from_an_older_archive_are_skipped_and_counted() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();
        let realm_uuid = "00000000-0000-0000-0000-000000000654";
        let slug = "legacy-webhooks";
        let webhook = serde_json::json!({
            "id": "00000000-0000-0000-0000-0000000006a1",
            "realm_id": realm_uuid,
            "url": "https://ops.example/hearth-events",
            "secret": "hmac-signing-secret-value",
            "events": ["user.created"],
            "enabled": true,
            "created_at": 0,
            "updated_at": 0
        });
        let member = format!("{webhook}\n");
        let archive_path = make_test_archive_with(
            &archive_dir,
            slug,
            realm_uuid,
            &[("webhooks.ndjson", member.as_str())],
        );

        let reader = BackupArchive::open(&archive_path).expect("open");
        let report = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        )
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect("import");

        assert_eq!(report.webhooks.skipped, 1, "the old webhook is counted");
        assert_eq!(report.webhooks.created, 0);
        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
        let listed = rig
            .identity
            .list_webhooks(&realm_id, &crate::core::PageRequest::default())
            .expect("list");
        assert!(listed.items.is_empty(), "the old webhook is not restored");
    }

    #[test]
    fn skip_mode_is_idempotent() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000020";
        let slug = "idempotent-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );
        let opts = ImportOptions {
            mode: RestoreMode::Skip,
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        };

        let r1 = importer
            .import_realm(slug, &reader, &opts)
            .expect("first import");
        assert_eq!(r1.realms.created, 1);
        assert_eq!(r1.users.created, 2);

        let r2 = importer
            .import_realm(slug, &reader, &opts)
            .expect("second import");
        assert_eq!(r2.realms.skipped, 1, "realm should be skipped");
        assert_eq!(r2.users.skipped, 2, "users should be skipped on second run");
        assert_eq!(r2.conflicts.len(), 3, "1 realm + 2 user conflicts");
    }

    #[test]
    fn overwrite_mode_refuses_over_a_live_realm() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000030";
        let slug = "overwrite-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect("first import");

        let opts = ImportOptions {
            mode: RestoreMode::Overwrite,
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        };
        let err = importer
            .import_realm(slug, &reader, &opts)
            .expect_err("overwrite over a live realm must be refused");
        assert!(
            matches!(err, BackupError::RealmExists { slug: ref s } if s == slug),
            "expected RealmExists, got: {err:?}"
        );

        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
        assert!(
            rig.identity
                .get_realm(&realm_id)
                .expect("get realm")
                .is_some(),
            "a refused overwrite must leave the realm in place"
        );
    }

    #[test]
    fn dry_run_overwrite_over_a_live_realm_predicts_the_refusal() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000031";
        let slug = "dry-run-overwrite-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect("first import");

        let opts = ImportOptions {
            mode: RestoreMode::Overwrite,
            dry_run: true,
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        };
        let err = importer
            .import_realm(slug, &reader, &opts)
            .expect_err("a dry-run overwrite over a live realm must predict the refusal");
        assert!(
            matches!(err, BackupError::RealmExists { .. }),
            "expected RealmExists, got: {err:?}"
        );
    }

    #[test]
    fn dry_run_writes_nothing() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000040";
        let slug = "dry-run-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );
        let opts = ImportOptions {
            dry_run: true,
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        };

        let report = importer
            .import_realm(slug, &reader, &opts)
            .expect("dry run");
        assert_eq!(report.realms.created, 1);
        assert_eq!(report.users.created, 2);

        let r2 = importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect("real import after dry run");
        assert_eq!(
            r2.realms.created, 1,
            "dry run must not have written the realm"
        );
        assert_eq!(r2.users.created, 2, "dry run must not have written users");
    }

    #[test]
    fn missing_passphrase_for_encrypted_archive_returns_error() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000050";
        let slug = "encrypted-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let result = importer.import_realm(slug, &reader, &ImportOptions::default());
        result.expect_err("import of encrypted archive without passphrase must fail");
    }

    #[test]
    fn wrong_passphrase_returns_error() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-000000000060";
        let slug = "wrong-pass-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let wrong_opts = ImportOptions {
            dek_passphrase: Some(SecretString::new("definitely-wrong-passphrase".into())),
            ..Default::default()
        };
        let result = importer.import_realm(slug, &reader, &wrong_opts);
        result.expect_err("import with wrong passphrase must fail");
    }

    #[test]
    fn unrecognized_member_is_hard_error() {
        let dir = TempDir::new().expect("tmpdir");
        let archive_path = dir.path().join("surprise.hearth-backup");
        let slug = "surprise-realm";
        let realm_uuid = "00000000-0000-0000-0000-0000000000aa";

        let realm_json = serde_json::json!({
            "id": realm_uuid,
            "name": slug,
            "status": "Active",
            "config": {},
            "created_at": 0,
            "updated_at": 0
        });

        let dek = BackupExporter::generate_dek().expect("dek");
        let (wrapped_dek_b64, dek_wrapping_params) =
            wrap_dek(&dek, &test_passphrase()).expect("wrap dek");
        let realm_enc = encrypt_member(
            &format!("realms/{slug}/realm.json"),
            &serde_json::to_vec(&realm_json).expect("ser"),
            &dek,
        )
        .expect("enc realm");
        let surprise_enc = encrypt_member(
            &format!("realms/{slug}/future_feature.ndjson"),
            b"{}\n",
            &dek,
        )
        .expect("enc surprise");

        let manifest = BackupManifest {
            format_version: crate::backup::MANIFEST_VERSION,
            hearth_version: "0.0.0-test".to_string(),
            created_at: Timestamp::from_micros(0),
            realms: vec![RealmManifest {
                realm_id: format!("realm_{realm_uuid}"),
                slug: slug.to_string(),
                record_counts: RecordCounts::default(),
                audit_chain_included: false,
            }],
            checksums: std::collections::BTreeMap::new(),
            sections_encrypted: true,
            wrapped_dek_b64: Some(wrapped_dek_b64),
            signing_key_dek_b64: None,
            dek_wrapping_params: Some(dek_wrapping_params),
            detached_signature_b64: None,
        };

        let mut writer = BackupArchive::create(&archive_path).expect("create archive");
        writer
            .add_file(&format!("realms/{slug}/realm.json"), &realm_enc)
            .expect("add realm.json");
        writer
            .add_file(
                &format!("realms/{slug}/future_feature.ndjson"),
                &surprise_enc,
            )
            .expect("add unknown member");
        writer.finish(manifest).expect("finish");

        let rig = make_rig();
        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let err = importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect_err("restore must fail closed on an unrecognized member");
        assert!(
            matches!(err, BackupError::UnrecognizedMember { ref path } if path.contains("future_feature.ndjson")),
            "expected UnrecognizedMember, got: {err:?}"
        );

        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
        assert!(
            rig.identity
                .get_realm(&realm_id)
                .expect("get realm")
                .is_none(),
            "no realm must be created when the restore fails closed"
        );
    }

    fn make_archive_with_signing_key(
        tmp: &TempDir,
        slug: &str,
        realm_uuid: &str,
        signing_key_pkcs8: &[u8],
    ) -> std::path::PathBuf {
        let archive_path = tmp.path().join("with-key.hearth-backup");

        let realm_json = serde_json::json!({
            "id": realm_uuid,
            "name": slug,
            "status": "Active",
            "config": {},
            "created_at": 0,
            "updated_at": 0
        });

        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let passphrase = test_passphrase();
        let (wrapped_dek_b64, dek_wrapping_params) = wrap_dek(&dek, &passphrase).expect("wrap DEK");

        let realm_encrypted = encrypt_member(
            &format!("realms/{slug}/realm.json"),
            &serde_json::to_vec(&realm_json).expect("ser realm"),
            &dek,
        )
        .expect("encrypt realm");
        let sk_encrypted = encrypt_member(
            &format!("realms/{slug}/signing_key.json"),
            signing_key_pkcs8,
            &dek,
        )
        .expect("encrypt signing key");

        let manifest = BackupManifest {
            format_version: crate::backup::MANIFEST_VERSION,
            hearth_version: "0.0.0-test".to_string(),
            created_at: Timestamp::from_micros(0),
            realms: vec![RealmManifest {
                realm_id: format!("realm_{realm_uuid}"),
                slug: slug.to_string(),
                record_counts: RecordCounts::default(),
                audit_chain_included: false,
            }],
            checksums: std::collections::BTreeMap::new(),
            sections_encrypted: true,
            wrapped_dek_b64: Some(wrapped_dek_b64),
            signing_key_dek_b64: None,
            dek_wrapping_params: Some(dek_wrapping_params),
            detached_signature_b64: None,
        };

        let mut writer = BackupArchive::create(&archive_path).expect("create archive");
        writer
            .add_file(&format!("realms/{slug}/realm.json"), &realm_encrypted)
            .expect("add realm.json");
        writer
            .add_file(&format!("realms/{slug}/signing_key.json"), &sk_encrypted)
            .expect("add signing_key.json");
        writer.finish(manifest).expect("finish archive");
        archive_path
    }

    #[test]
    fn missing_signing_key_refused_by_default() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-0000000000b1";
        let slug = "no-key-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let opts = ImportOptions {
            dek_passphrase: Some(test_passphrase()),
            ..Default::default()
        };

        let err = importer
            .import_realm(slug, &reader, &opts)
            .expect_err("restore must refuse an archive with no restorable signing key");
        assert!(
            matches!(err, BackupError::SigningKeyMissing { slug: ref s } if s == slug),
            "expected SigningKeyMissing, got: {err:?}"
        );

        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
        assert!(
            rig.identity
                .get_realm(&realm_id)
                .expect("get realm")
                .is_none(),
            "no realm must be created when restore refuses on a missing signing key"
        );
    }

    #[test]
    fn missing_signing_key_allowed_with_override() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();

        let realm_uuid = "00000000-0000-0000-0000-0000000000b2";
        let slug = "override-realm";
        let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );

        let opts = ImportOptions {
            dek_passphrase: Some(test_passphrase()),
            allow_missing_signing_key: true,
            ..Default::default()
        };

        let report = importer
            .import_realm(slug, &reader, &opts)
            .expect("override restore must succeed");
        assert_eq!(report.realms.created, 1, "realm should be created");
        assert_eq!(report.users.created, 2, "two users should be created");
    }

    #[test]
    fn signing_key_round_trips_when_present() {
        let realm_uuid = "00000000-0000-0000-0000-0000000000c3";
        let slug = "key-roundtrip-realm";
        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));

        let source = make_rig();
        let create_req = CreateRealmRequest {
            name: slug.to_string(),
            config: None,
        };
        source
            .identity
            .import_realm(&create_req, Some(realm_id.clone()), None)
            .expect("source realm");
        let original_pkcs8 = source
            .identity
            .export_realm_signing_key_pkcs8(&realm_id)
            .expect("export source signing key");

        let archive_dir = TempDir::new().expect("archive tmpdir");
        let archive_path =
            make_archive_with_signing_key(&archive_dir, slug, realm_uuid, &original_pkcs8);

        let dest = make_rig();
        let reader = BackupArchive::open(&archive_path).expect("open");
        let importer = BackupImporter::new(
            Arc::clone(&dest.identity),
            Arc::clone(&dest.rbac),
            Arc::clone(&dest.audit),
            Arc::clone(&dest.webhooks),
        );

        let opts = ImportOptions {
            dek_passphrase: Some(test_passphrase()),
            ..Default::default()
        };
        let report = importer
            .import_realm(slug, &reader, &opts)
            .expect("restore with signing key present must succeed");
        assert_eq!(report.realms.created, 1, "realm should be created");

        let restored_pkcs8 = dest
            .identity
            .export_realm_signing_key_pkcs8(&realm_id)
            .expect("export restored signing key");
        assert_eq!(
            restored_pkcs8, original_pkcs8,
            "restored signing key must byte-for-byte equal the original"
        );
    }

    fn restore_client_line(line: &serde_json::Value) -> (TestRig, RealmId, ClientId, ImportReport) {
        let rig = make_rig();
        let realm = rig
            .identity
            .create_realm(&crate::identity::CreateRealmRequest {
                name: format!("client-restore-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        let cid: ClientId = serde_json::from_value(line["client_id"].clone()).expect("client id");
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );
        let mut report = ImportReport::default();
        let client = serde_json::from_value(line.clone()).expect("parse client line");
        importer
            .import_client_line(client, &realm, &opts_with_passphrase(), &mut report)
            .expect("import_client_line");
        (rig, realm, cid, report)
    }

    fn client_line(extra: &serde_json::Value) -> serde_json::Value {
        let mut line = serde_json::json!({
            "client_id": ClientId::generate(),
            "client_name": "Nightly M2M",
            "redirect_uris": [],
            "created_at": 0,
            "grant_types": ["client_credentials"],
        });
        for (k, v) in extra.as_object().expect("object") {
            line[k] = v.clone();
        }
        line
    }

    #[test]
    fn a_client_record_missing_the_credential_its_grants_need_is_refused() {
        let (rig, realm, cid, report) = restore_client_line(&client_line(&serde_json::json!({})));
        assert!(
            rig.identity
                .get_client(&realm, &cid)
                .expect("get")
                .is_none(),
            "the client must not be restored as a public client"
        );
        assert_eq!(report.clients.errored, 1);
        assert_eq!(report.clients.created, 0);
        let conflict = report
            .conflicts
            .iter()
            .find(|c| c.entity_type == "client")
            .expect("the refusal must be reported");
        assert!(
            conflict.reason.contains("credential"),
            "the report must say the credential is missing: {}",
            conflict.reason
        );
    }

    #[test]
    fn a_client_record_with_an_unknown_secret_hash_format_is_refused() {
        for bad in [
            "plaintext-secret",
            "$pbkdf2-sha256$i=1000$c2FsdA$aGFzaA",
            "$hearth-sha256$v=1$tooshort",
            "$hearth-sha256$v=2$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2i$v=19$m=256,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
        ] {
            let (rig, realm, cid, report) = restore_client_line(&client_line(
                &serde_json::json!({"client_secret_hash": bad}),
            ));
            assert!(
                rig.identity
                    .get_client(&realm, &cid)
                    .expect("get")
                    .is_none(),
                "{bad}: must not be restored"
            );
            assert_eq!(report.clients.errored, 1, "{bad}");
            assert!(
                report.conflicts.iter().any(|c| c.entity_type == "client"),
                "{bad}: the refusal must be reported"
            );
        }
    }

    #[test]
    fn a_client_record_with_an_extreme_argon2_cost_is_refused() {
        let hash = "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
                    $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ";
        let (rig, realm, cid, report) = restore_client_line(&client_line(
            &serde_json::json!({"client_secret_hash": hash}),
        ));
        assert!(
            rig.identity
                .get_client(&realm, &cid)
                .expect("get")
                .is_none(),
            "a client whose hash sets an extreme cost must not be restored"
        );
        assert_eq!(report.clients.errored, 1);
        let conflict = report
            .conflicts
            .iter()
            .find(|c| c.entity_type == "client")
            .expect("the refusal must be reported");
        assert!(
            conflict.reason.contains("argon2 parameter"),
            "the report must name the cost parameter: {}",
            conflict.reason
        );
    }

    fn restore_client_line_into(
        rig: &TestRig,
        realm: &RealmId,
        line: &serde_json::Value,
        opts: &ImportOptions,
    ) -> ImportReport {
        let importer = BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        );
        let mut report = ImportReport::default();
        let client = serde_json::from_value(line.clone()).expect("parse client line");
        importer
            .import_client_line(client, realm, opts, &mut report)
            .expect("import_client_line");
        report
    }

    fn realm_with_live_client() -> (TestRig, RealmId, ClientId) {
        let rig = make_rig();
        let realm = rig
            .identity
            .create_realm(&crate::identity::CreateRealmRequest {
                name: format!("client-overwrite-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        let cid = ClientId::generate();
        rig.identity
            .import_client(
                &realm,
                &crate::identity::ImportClientRequest {
                    id: Some(cid.clone()),
                    client_name: "Live M2M".to_string(),
                    client_secret: Some("live-secret".to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    ..Default::default()
                },
            )
            .expect("live client");
        rig.identity
            .authenticate_confidential_client(&realm, &cid, Some("live-secret"))
            .expect("control: the live client authenticates before the restore");
        (rig, realm, cid)
    }

    fn invalid_jwks_line(cid: &ClientId) -> serde_json::Value {
        let mut line = client_line(&serde_json::json!({
            "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "jwks": "this is not a JWK set",
        }));
        line["client_id"] = serde_json::to_value(cid).expect("client id");
        line
    }

    #[test]
    fn overwrite_keeps_the_live_client_when_the_archived_record_is_refused() {
        let (rig, realm, cid) = realm_with_live_client();
        let opts = ImportOptions {
            mode: RestoreMode::Overwrite,
            ..opts_with_passphrase()
        };
        let report = restore_client_line_into(&rig, &realm, &invalid_jwks_line(&cid), &opts);

        let live = rig
            .identity
            .get_client(&realm, &cid)
            .expect("get")
            .expect("the live client must survive a refused overwrite");
        assert_eq!(live.client_name(), "Live M2M", "and stay the live record");
        rig.identity
            .authenticate_confidential_client(&realm, &cid, Some("live-secret"))
            .expect("the live client must still authenticate with its own secret");
        assert_eq!(report.clients.overwritten, 0);
        assert_eq!(report.clients.errored, 1);
        let conflict = report
            .conflicts
            .iter()
            .find(|c| c.entity_type == "client")
            .expect("the refusal must be reported");
        assert!(
            conflict.reason.contains("not restored") && conflict.reason.contains("jwks"),
            "the report must say why: {}",
            conflict.reason
        );
    }

    #[test]
    fn overwrite_replaces_the_live_client_with_a_valid_archived_record() {
        let (rig, realm, cid) = realm_with_live_client();
        let mut line = client_line(&serde_json::json!({
            "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        }));
        line["client_id"] = serde_json::to_value(&cid).expect("client id");
        let opts = ImportOptions {
            mode: RestoreMode::Overwrite,
            ..opts_with_passphrase()
        };
        let report = restore_client_line_into(&rig, &realm, &line, &opts);
        assert_eq!(report.clients.overwritten, 1, "{:?}", report.conflicts);
        let restored = rig
            .identity
            .get_client(&realm, &cid)
            .expect("get")
            .expect("restored");
        assert_eq!(restored.client_name(), "Nightly M2M");
    }

    #[test]
    fn dry_run_reports_a_client_the_real_restore_would_refuse() {
        let rig = make_rig();
        let realm = rig
            .identity
            .create_realm(&crate::identity::CreateRealmRequest {
                name: format!("client-dry-run-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        let opts = ImportOptions {
            dry_run: true,
            ..opts_with_passphrase()
        };

        let bad_id = ClientId::generate();
        let report = restore_client_line_into(&rig, &realm, &invalid_jwks_line(&bad_id), &opts);
        assert_eq!(
            report.clients.created, 0,
            "a refused client is not 'created'"
        );
        assert_eq!(report.clients.errored, 1);
        assert!(
            report
                .conflicts
                .iter()
                .any(|c| c.entity_type == "client" && c.reason.contains("jwks")),
            "the dry run must report the refusal: {:?}",
            report.conflicts
        );

        let good = client_line(&serde_json::json!({
            "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        }));
        let good_id: ClientId = serde_json::from_value(good["client_id"].clone()).expect("id");
        let report = restore_client_line_into(&rig, &realm, &good, &opts);
        assert_eq!(report.clients.created, 1, "{:?}", report.conflicts);
        for cid in [&bad_id, &good_id] {
            assert!(
                rig.identity.get_client(&realm, cid).expect("get").is_none(),
                "a dry run writes nothing"
            );
        }
    }

    #[test]
    fn a_client_record_with_a_supported_hash_is_restored_verbatim() {
        for hash in [
            "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=256,t=1,p=1$48W7IQncfP/IRd+UEMNchQ$RVK0enJVqYZ2Ro4u93PK5B9jFWPeS0jq9iTiOAaI1uI",
        ] {
            let (rig, realm, cid, report) = restore_client_line(&client_line(
                &serde_json::json!({"client_secret_hash": hash}),
            ));
            assert_eq!(report.clients.created, 1, "{hash}: {:?}", report.conflicts);
            let client = rig
                .identity
                .get_client(&realm, &cid)
                .expect("get")
                .expect("restored");
            assert_eq!(client.client_secret_hash(), Some(hash));
            assert!(!client.is_public());
        }
    }

    #[test]
    fn an_archived_client_record_is_restored_archived() {
        let (rig, realm, cid, _report) = restore_client_line(&client_line(&serde_json::json!({
            "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "status": "archived",
        })));
        let client = rig
            .identity
            .get_client(&realm, &cid)
            .expect("get")
            .expect("restored");
        assert_eq!(
            client.status(),
            crate::identity::ApplicationStatus::Archived
        );
    }

    #[test]
    fn every_recognized_member_is_kept_or_imported_once() {
        let mut covered: Vec<&str> = RESTORE_ORDER
            .iter()
            .chain(CHECKED_MEMBERS.iter())
            .copied()
            .collect();
        covered.sort_unstable();
        let before = covered.len();
        covered.dedup();
        assert_eq!(covered.len(), before, "a member is in both lists");
        let mut recognized = RECOGNIZED_MEMBERS.to_vec();
        recognized.sort_unstable();
        assert_eq!(covered, recognized);
    }

    fn importer(rig: &TestRig) -> BackupImporter {
        BackupImporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.webhooks),
        )
    }

    #[test]
    fn a_member_that_does_not_authenticate_is_refused_before_any_write() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();
        let realm_uuid = "00000000-0000-0000-0000-000000000867";
        let slug = "cut-scopes";
        let archive_path = make_test_archive_raw(
            &archive_dir,
            slug,
            realm_uuid,
            &[],
            &[("scopes.ndjson", b"not a sealed member".as_slice())],
        );
        let reader = BackupArchive::open(&archive_path).expect("open");

        let err = importer(&rig)
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect_err("a member that does not authenticate must be refused");

        assert!(matches!(err, BackupError::Crypto(_)), "got {err:?}");
        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
        assert!(
            rig.identity
                .get_realm(&realm_id)
                .expect("get realm")
                .is_none(),
            "nothing may be written before the whole archive authenticated"
        );
    }

    #[test]
    fn a_member_in_the_archive_twice_is_refused_before_any_write() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();
        let realm_uuid = "00000000-0000-0000-0000-000000000868";
        let slug = "twice";
        let mallory = serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000003",
            "email": "mallory@example.com",
            "display_name": "Mallory",
            "first_name": "Mallory",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0
        });
        let member = format!("{mallory}\n");
        let archive_path = make_test_archive_with(
            &archive_dir,
            slug,
            realm_uuid,
            &[("users.ndjson", member.as_str())],
        );
        let reader = BackupArchive::open(&archive_path).expect("open");

        let err = importer(&rig)
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect_err("a member in the archive twice must be refused");

        assert!(err.to_string().contains("twice"), "got {err}");
        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
        assert!(rig
            .identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_none());
    }

    #[test]
    fn the_check_pass_parses_every_record_member() {
        let own_arm = ["audit.ndjson", "clients.ndjson"];
        let not_records = ["saml_signing_key.json"];
        for name in RESTORE_ORDER {
            if own_arm.contains(name) || not_records.contains(name) {
                continue;
            }
            let mut line: &[u8] = b"{\"id\": [\n";
            assert!(
                check_records(
                    name,
                    &mut line,
                    &mut RestoreProgress::new("check", RESTORE_PROGRESS_INTERVAL)
                )
                .is_err(),
                "the check pass accepts a broken line in {name}"
            );
        }
    }

    #[test]
    fn a_malformed_record_line_is_refused_before_any_write() {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let rig = make_rig();
        let realm_uuid = "00000000-0000-0000-0000-000000000869";
        let slug = "bad-scope-line";
        let archive_path = make_test_archive_with(
            &archive_dir,
            slug,
            realm_uuid,
            &[("scopes.ndjson", "{\"bogus\": true}\n")],
        );
        let reader = BackupArchive::open(&archive_path).expect("open");

        let err = importer(&rig)
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect_err("a malformed record line must be refused");

        assert!(matches!(err, BackupError::Serialization(_)), "got {err:?}");
        let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
        assert!(
            rig.identity
                .get_realm(&realm_id)
                .expect("get realm")
                .is_none(),
            "nothing may be written before every record line parsed"
        );
    }

    #[test]
    fn a_user_line_with_the_credential_of_another_user_is_refused() {
        let line: BackupUserLine = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "email": "alice@example.com",
            "display_name": "Alice",
            "first_name": "Alice",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0,
            "credential": {
                "user_id": "user_00000000-0000-0000-0000-000000000002",
                "phc_string": "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
            }
        }))
        .expect("parse line");
        let credential = line.credential.expect("credential parsed");

        let err = credential
            .into_raw(&line.user)
            .expect_err("the credential of another user must be refused");

        assert!(err.to_string().contains("another user"), "got {err}");
    }

    #[test]
    fn a_user_line_keeps_its_own_credential() {
        for owner in [
            "00000000-0000-0000-0000-000000000001",
            "user_00000000-0000-0000-0000-000000000001",
        ] {
            let line: BackupUserLine = serde_json::from_value(serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000001",
                "email": "alice@example.com",
                "display_name": "Alice",
                "first_name": "Alice",
                "last_name": "",
                "status": "Active",
                "created_at": 0,
                "updated_at": 0,
                "credential": { "user_id": owner, "phc_string": "$argon2id$x", "created_at_micros": 7 }
            }))
            .expect("parse line");
            let credential = line.credential.expect("credential parsed");

            let raw = credential.into_raw(&line.user).expect("own credential");

            assert_eq!(raw.phc_string, "$argon2id$x");
            assert_eq!(raw.created_at_micros, Some(7));
        }
    }

    const BATCH_REALM: &str = "00000000-0000-0000-0000-000000000896";

    const LARGE_MEMBERS: &[&str] = &[
        "mfa_factors.ndjson",
        "groups.ndjson",
        "organizations.ndjson",
        "assignments.ndjson",
        "group_memberships.ndjson",
        "organization_memberships.ndjson",
        "consents.ndjson",
        "agents.ndjson",
        "federation_links.ndjson",
        "scim_mappings.ndjson",
        "invitations.ndjson",
        "revocations.ndjson",
    ];

    fn test_uuid(kind: u16, i: u32) -> String {
        format!("00000000-0000-0000-{kind:04x}-{i:012}")
    }

    fn test_digest(i: u32) -> String {
        format!("{i:064x}")
    }

    #[allow(clippy::too_many_lines)]
    fn large_member_record(member: &str, i: u32) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use serde_json::json;
        let user = test_uuid(0x0001, i);
        match member {
            "mfa_factors.ndjson" if i.is_multiple_of(2) => json!({
                "kind": "totp",
                "user_id": user,
                "state": {
                    "secret_base32": "JBSWY3DPEHPK3PXP",
                    "enabled": true,
                    "recovery_code_hashes": [],
                    "last_used_step": null,
                    "enabled_at": 1
                }
            }),
            "mfa_factors.ndjson" => json!({
                "kind": "passkey",
                "user_id": user,
                "credential": {
                    "credential_id_b64": URL_SAFE_NO_PAD.encode(format!("credential-{i}")),
                    "cose_public_key_b64": "AQID",
                    "algorithm": -7,
                    "sign_count": 0,
                    "discoverable": i % 4 == 1,
                    "rp_id": "example.com",
                    "created_at": 1
                }
            }),
            "groups.ndjson" => json!({
                "id": test_uuid(0x0002, i),
                "realm_id": BATCH_REALM,
                "name": format!("Group {i}"),
                "slug": format!("group-{i}"),
                "description": null,
                "created_at": 1,
                "updated_at": 1,
                "yaml_managed": false
            }),
            "organizations.ndjson" => json!({
                "id": test_uuid(0x0003, i),
                "name": format!("Org {i}"),
                "slug": format!("org-{i}"),
                "description": "",
                "status": "Active",
                "config": { "max_members": null, "mfa_required": false },
                "created_at": 1,
                "updated_at": 1
            }),
            "assignments.ndjson" => json!({
                "id": test_uuid(0x0004, i),
                "realm_id": BATCH_REALM,
                "subject": { "type": "user", "id": user },
                "role_id": test_uuid(0x0005, i % 3),
                "scope": { "type": "realm" },
                "assigned_at": 1,
                "assigned_by": null
            }),
            "group_memberships.ndjson" => json!({
                "group_id": test_uuid(0x0002, i % 7),
                "member": { "type": "user", "id": user }
            }),
            "organization_memberships.ndjson" => json!({
                "org_id": test_uuid(0x0003, i % 5),
                "user_id": user,
                "role": "Member",
                "joined_at": 1,
                "invited_by": null
            }),
            "consents.ndjson" => {
                let client = test_uuid(0x0006, i % 3);
                json!({
                    "storage_key": format!("oauth:consent:{user}:{client}"),
                    "record": {
                        "user_id": user,
                        "client_id": client,
                        "granted_scopes": ["openid"],
                        "disclosure": { "permissions": [], "oidc_scopes": ["openid"], "claims": [] },
                        "granted_at": 1,
                        "updated_at": 1,
                        "granted_by": user,
                        "granted_via": "web"
                    }
                })
            }
            "agents.ndjson" => {
                let agent = test_uuid(0x0007, i);
                json!({
                    "agent": {
                        "id": agent,
                        "realm_id": BATCH_REALM,
                        "owner": { "type": "user", "id": user },
                        "display_name": format!("Agent {i}"),
                        "description": "",
                        "capabilities": [],
                        "status": "active",
                        "max_delegation_depth": 1,
                        "created_at": 1,
                        "updated_at": 1
                    },
                    "credentials": [{
                        "id": test_uuid(0x0008, i),
                        "agent_id": agent,
                        "kind": "api_key",
                        "label": "key",
                        "credential_hash": test_digest(i),
                        "created_at": 1,
                        "revoked_at": null
                    }]
                })
            }
            "federation_links.ndjson" => json!({
                "user_id": user,
                "idp_id": test_uuid(0x0009, i % 2),
                "external_sub": format!("subject-{i}")
            }),
            "scim_mappings.ndjson" => json!({
                "kind": if i.is_multiple_of(2) { "user" } else { "group" },
                "external_id": format!("external-{i}"),
                "subject_id": user
            }),
            "invitations.ndjson" => json!({
                "id": test_uuid(0x000a, i),
                "org_id": test_uuid(0x0003, i % 5),
                "email": format!("invitee{i}@example.com"),
                "role": "Member",
                "token_hash": test_digest(i),
                "status": "Pending",
                "expires_at": 4_000_000_000_000_000_i64,
                "invited_by": test_uuid(0x0001, 0),
                "created_at": 1
            }),
            "revocations.ndjson" => match i % 5 {
                0 => json!({ "kind": "jti", "jti": format!("jti-{i}"), "exp": 10_000 }),
                1 => json!({ "kind": "dpop_jkt", "jkt": format!("jkt-{i}") }),
                2 => json!({ "kind": "aat_jti", "jti": format!("aat-{i}") }),
                3 => json!({ "kind": "ra_generation", "user_id": user, "generation": 3 }),
                _ => json!({
                    "kind": "ra_consumed",
                    "marker": "ra-flow",
                    "hash": test_digest(i),
                    "expires_at": 10_000
                }),
            },
            other => panic!("no test records for {other}"),
        }
    }

    fn large_member_lines(member: &str, n: u32) -> String {
        (0..n)
            .map(|i| large_member_record(member, i).to_string() + "\n")
            .collect()
    }

    fn member_counts<'r>(report: &'r ImportReport, member: &str) -> &'r EntityCounts {
        match member {
            "mfa_factors.ndjson" => &report.mfa_factors,
            "groups.ndjson" => &report.groups,
            "organizations.ndjson" => &report.organizations,
            "assignments.ndjson" => &report.assignments,
            "group_memberships.ndjson" => &report.group_memberships,
            "organization_memberships.ndjson" => &report.organization_memberships,
            "consents.ndjson" => &report.consents,
            "agents.ndjson" => &report.agents,
            "federation_links.ndjson" => &report.federation_links,
            "scim_mappings.ndjson" => &report.scim_mappings,
            "invitations.ndjson" => &report.invitations,
            "revocations.ndjson" => &report.revocations,
            other => panic!("no counts for {other}"),
        }
    }

    fn restore_members(
        rig: &TestRig,
        extra: &[(&str, &str)],
        mode: RestoreMode,
    ) -> (ImportReport, u64) {
        let archive_dir = TempDir::new().expect("archive tmpdir");
        let slug = "batched-members";
        let archive_path = make_archive(&archive_dir, slug, BATCH_REALM, "", extra, &[]);
        let reader = BackupArchive::open(&archive_path).expect("open");
        let opts = ImportOptions {
            mode,
            ..opts_with_passphrase()
        };
        let before = rig.storage.wal_sync_count();
        let report = importer(rig)
            .import_realm(slug, &reader, &opts)
            .expect("import");
        (report, rig.storage.wal_sync_count() - before)
    }

    #[test]
    fn a_restore_shares_each_durable_write_among_many_records_of_every_large_member() {
        let n: u32 = 600;
        let mut failures = Vec::new();
        for member in LARGE_MEMBERS {
            let rig = make_durable_rig();
            let lines = large_member_lines(member, n);

            let (report, syncs) = restore_members(&rig, &[(member, &lines)], RestoreMode::Skip);

            let counts = member_counts(&report, member);
            assert_eq!(
                (counts.created, counts.skipped, counts.errored),
                (u64::from(n), 0, 0),
                "{member}: every record is restored"
            );
            if syncs > u64::from(n) / 10 {
                failures.push(format!("{member}: {syncs} durable writes for {n} records"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn a_repeated_record_in_the_archive_is_overwritten_in_overwrite_mode() {
        let n: u32 = 20;
        for member in LARGE_MEMBERS {
            let rig = make_rig();
            let lines = large_member_lines(member, n).repeat(2);

            let (report, _) = restore_members(&rig, &[(member, &lines)], RestoreMode::Overwrite);

            let counts = member_counts(&report, member);
            let expected = if *member == "revocations.ndjson" {
                (u64::from(n), u64::from(n) * 2 / 5, u64::from(n) * 3 / 5, 0)
            } else {
                (u64::from(n), 0, u64::from(n), 0)
            };
            assert_eq!(
                (
                    counts.created,
                    counts.skipped,
                    counts.overwritten,
                    counts.errored
                ),
                expected,
                "{member}: created, skipped, overwritten, errored"
            );
        }
    }

    #[test]
    fn a_refused_record_is_counted_and_the_rest_of_its_batch_restored() {
        let rig = make_rig();
        let mut lines = large_member_lines("consents.ndjson", 10);
        lines.push_str(
            &serde_json::json!({
                "storage_key": "user:elsewhere",
                "record": large_member_record("consents.ndjson", 10)["record"]
            })
            .to_string(),
        );
        lines.push('\n');
        lines.push_str(&large_member_lines("consents.ndjson", 12)[..]);

        let (report, _) = restore_members(&rig, &[("consents.ndjson", &lines)], RestoreMode::Skip);

        assert_eq!(
            (
                report.consents.created,
                report.consents.skipped,
                report.consents.errored
            ),
            (12, 10, 1)
        );
    }

    #[test]
    fn a_second_restore_skips_every_record_of_every_large_member() {
        let n: u32 = 40;
        let members: Vec<(&str, String)> = LARGE_MEMBERS
            .iter()
            .map(|m| (*m, large_member_lines(m, n)))
            .collect();
        let extra: Vec<(&str, &str)> = members.iter().map(|(m, l)| (*m, l.as_str())).collect();
        let rig = make_rig();
        restore_members(&rig, &extra, RestoreMode::Skip);

        let (skipped, _) = restore_members(&rig, &extra, RestoreMode::Skip);
        let (merged, _) = restore_members(&rig, &extra, RestoreMode::Merge);

        for member in LARGE_MEMBERS {
            for report in [&skipped, &merged] {
                let counts = member_counts(report, member);
                assert_eq!(
                    (counts.created, counts.skipped, counts.errored),
                    (0, u64::from(n), 0),
                    "{member}: every record is already there"
                );
            }
        }
    }

    #[test]
    fn every_large_member_round_trips_through_a_restore() {
        let n: u32 = 600;
        let members: Vec<(&str, String)> = LARGE_MEMBERS
            .iter()
            .map(|m| (*m, large_member_lines(m, n)))
            .collect();
        let extra: Vec<(&str, &str)> = members.iter().map(|(m, l)| (*m, l.as_str())).collect();
        let rig = make_rig();

        let (report, _) = restore_members(&rig, &extra, RestoreMode::Skip);
        for member in LARGE_MEMBERS {
            assert_eq!(
                member_counts(&report, member).created,
                u64::from(n),
                "{member}: every record is restored"
            );
        }

        let realm = RealmId::new(uuid::Uuid::parse_str(BATCH_REALM).expect("uuid"));
        let out_dir = TempDir::new().expect("export tmpdir");
        let out_path = out_dir.path().join("export.hearth-backup");
        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let mut writer = BackupArchive::create(&out_path).expect("create archive");
        let realm_manifest = BackupExporter::new(
            Arc::clone(&rig.identity),
            Arc::clone(&rig.audit),
            Arc::clone(&rig.rbac),
            Arc::clone(&rig.webhooks),
        )
        .snapshot()
        .expect("snapshot")
        .export_realm(
            &realm,
            &mut writer,
            &crate::backup::ExportOptions::default(),
            &dek,
        )
        .expect("export");
        let slug = realm_manifest.slug.clone();
        let mut manifest = BackupManifest::new(vec![realm_manifest], SystemClock.now());
        manifest.sections_encrypted = true;
        let (wrapped, params) = wrap_dek(&dek, &test_passphrase()).expect("wrap DEK");
        manifest.wrapped_dek_b64 = Some(wrapped);
        manifest.dek_wrapping_params = Some(params);
        writer.finish(manifest).expect("finish export");

        let reader = BackupArchive::open(&out_path).expect("open export");
        let paths: Vec<String> = LARGE_MEMBERS
            .iter()
            .map(|m| format!("realms/{slug}/{m}"))
            .collect();
        let mut exported: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        reader
            .visit_members_in_order(&paths, &mut |path, raw| {
                let mut member = open_member(path, raw, Some(&dek))?;
                let mut lines = Vec::new();
                for record in NdjsonRecords::<serde_json::Value>::new(&mut *member) {
                    lines.push(record?.to_string());
                }
                let name = path.rsplit('/').next().unwrap_or(path).to_string();
                exported.insert(name, lines);
                Ok(())
            })
            .expect("read export");

        for member in LARGE_MEMBERS {
            let mut archived: Vec<String> = (0..n)
                .map(|i| large_member_record(member, i).to_string())
                .collect();
            archived.sort();
            let mut restored = exported.remove(*member).unwrap_or_default();
            restored.sort();
            assert_eq!(restored.len(), archived.len(), "{member}: record count");
            assert!(
                restored == archived,
                "{member}: the export of the restored realm differs from the archive"
            );
        }
    }
}

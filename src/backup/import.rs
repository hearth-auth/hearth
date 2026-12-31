use std::collections::HashSet;
use std::io::{BufRead, Read};
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::audit::{AuditEngine, AuditEvent, ChainBreaks, ChainVerifier};
use crate::core::{ClientId, ImportOutcome, RealmId, UserId};
use crate::identity::federation::IdpConfig;
use crate::identity::{
    AccessTokenAuthorization, AgentExport, ApplicationStatus, ClientTrustLevel, ConsentExport,
    CreateRealmRequest, FederationLinkExport, IdentityEngine, IdentityError, ImportClientRequest,
    ImportUserRequest, MfaFactorExport, Organization, OrganizationInvitation,
    OrganizationMembership, RawCredential, Realm, RealmConfig, RealmRestoreStart, RealmStatus,
    RestoreRunId, RestoredUserState, RetiringSigningKeyExport, RevocationExport, ScimMappingExport,
    User,
};
use crate::rbac::{
    Group, GroupMembershipEdge, OrganizationRoleGrant, PermissionRecord, RbacEngine, Role,
    RoleAssignment, ScopeExport, UserPermissionGrant,
};
use crate::webhook::{WebhookEngine, WebhookSubscription};

use zeroize::{Zeroize, Zeroizing};

use super::progress::{RestoreProgress, RESTORE_PROGRESS_INTERVAL};
use super::types::{ORGANIZATION_ROLES_MEMBER, USER_PERMISSIONS_MEMBER};
use super::{unwrap_dek, ArchiveReader, BackupError, DecryptReader};
pub use check::CheckedArchive;
use check::{CheckedAudit, CheckedRealm};
use realm_restore::{archive_fingerprint, Target};
use record_names::RecordName;
use taken_names::TakenNames;

mod check;
mod members;
mod realm_restore;
mod record_names;
mod running;
mod taken_names;
mod warnings;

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

const SECOND_FACTORS_MEMBER: &str = "mfa_factors.ndjson";

const RESTORE_ORDER: &[&str] = &[
    SECOND_FACTORS_MEMBER,
    "audit.ndjson",
    "revocations.ndjson",
    "users.ndjson",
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
    pub accept_broken_audit_chain: bool,
    pub allowed_realm: Option<RealmId>,
    pub replace_live_system_signing_key: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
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
    pub returned: Option<Vec<ReturnedRecord>>,
    pub outcome: RealmOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReturnedRecord {
    pub entity_type: &'static str,
    pub identifier: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RealmOutcome {
    #[default]
    Restored,
    SystemRealm,
    AlreadyRestored(String),
}

impl ImportReport {
    pub fn refuse_already_restored<'a>(
        reports: impl IntoIterator<Item = &'a ImportReport>,
    ) -> Result<(), BackupError> {
        let mut names = Vec::new();
        let mut system = "";
        for report in reports {
            match &report.outcome {
                RealmOutcome::Restored => return Ok(()),
                RealmOutcome::SystemRealm => {
                    system = " The system realm of the archive was restored.";
                }
                RealmOutcome::AlreadyRestored(name) => names.push(format!("'{name}'")),
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        names.sort();
        Err(BackupError::AlreadyRestored {
            names: names.join(", "),
            system,
        })
    }

    pub fn families(&self) -> [(&'static str, &EntityCounts); 27] {
        [
            ("realms", &self.realms),
            ("users", &self.users),
            ("mfa_factors", &self.mfa_factors),
            ("clients", &self.clients),
            ("roles", &self.roles),
            ("permissions", &self.permissions),
            ("groups", &self.groups),
            ("group_memberships", &self.group_memberships),
            ("assignments", &self.assignments),
            ("user_permissions", &self.user_permissions),
            ("organization_roles", &self.organization_roles),
            ("scopes", &self.scopes),
            ("organizations", &self.organizations),
            ("organization_memberships", &self.organization_memberships),
            ("consents", &self.consents),
            ("agents", &self.agents),
            ("identity_providers", &self.identity_providers),
            ("federation_links", &self.federation_links),
            ("webhooks", &self.webhooks),
            ("webhook_subscriptions", &self.webhook_subscriptions),
            ("scim_mappings", &self.scim_mappings),
            ("invitations", &self.invitations),
            ("revocations", &self.revocations),
            ("retiring_signing_keys", &self.retiring_signing_keys),
            ("id_token_signing_key", &self.id_token_signing_key),
            (
                "retiring_id_token_signing_keys",
                &self.retiring_id_token_signing_keys,
            ),
            ("audit_events", &self.audit_events),
        ]
    }

    pub fn errored(&self) -> u64 {
        self.families()
            .iter()
            .map(|(_, counts)| counts.errored)
            .sum()
    }

    fn already_restored(&mut self, name: &str) {
        self.outcome = RealmOutcome::AlreadyRestored(name.to_string());
        self.realms.skipped += 1;
        self.conflicts.push(Conflict {
            entity_type: "realm".to_string(),
            identifier: name.to_string(),
            reason: "this archive already restored the realm completely; it is left as it is"
                .to_string(),
        });
    }

    fn changed_password_costs(&mut self, name: &str, archived: &RealmConfig, now: &RealmConfig) {
        if archived == now {
            return;
        }
        self.conflicts.push(Conflict {
            entity_type: "realm".to_string(),
            identifier: name.to_string(),
            reason: format!(
                "the cost of new password hashes was below the limit of this Hearth and is now {} \
                 KiB with time cost {}; stored passwords keep working",
                now.password_memory_cost.unwrap_or_default(),
                now.password_time_cost.unwrap_or_default()
            ),
        });
    }

    fn not_restored(
        &mut self,
        entity_type: &str,
        identifier: &str,
        reason: impl std::fmt::Display,
    ) {
        self.conflicts.push(Conflict {
            entity_type: entity_type.to_string(),
            identifier: identifier.to_string(),
            reason: format!("not restored: {reason}"),
        });
    }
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
                created_at: Some(user.created_at()),
                updated_at: Some(user.updated_at()),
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
    token_exchange_clients: Vec<ClientId>,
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
    #[serde(default)]
    agent: bool,
    #[serde(default)]
    yaml_managed: bool,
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
            token_exchange_clients: self.token_exchange_clients,
            cors_origins: self.cors_origins,
            assertion_public_key: self.assertion_public_key,
            access_token_authorization: self.access_token_authorization,
            jwks: self.jwks,
            jwks_uri: self.jwks_uri,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            mfa_required: self.mfa_required,
            created_at: self.created_at,
            require_pkce: Some(self.require_pkce),
            agent: self.agent,
            yaml_managed: self.yaml_managed,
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
        let slugs = [realm_slug.to_string()];
        let checked = Self::check_archive_every(&slugs, reader, opts, self.progress_interval)?;
        self.import_checked(realm_slug, reader, &checked, opts)
    }

    pub fn check_target(
        &self,
        checked: &CheckedArchive,
        opts: &ImportOptions,
    ) -> Result<(), BackupError> {
        for archived in &checked.realms {
            self.target_of(archived, &checked.fingerprint, opts)?;
        }
        Ok(())
    }

    fn settings_to_restore(&self, realm: &Realm) -> Result<RealmConfig, BackupError> {
        self.identity
            .restorable_realm_settings(realm.config())
            .map_err(|e| BackupError::RealmSettings {
                name: realm.name().to_string(),
                reason: e.to_string(),
            })
    }

    fn new_realm_settings(
        &self,
        realm: &Realm,
        target: Target,
        name: &str,
        report: &mut ImportReport,
    ) -> Result<RealmConfig, BackupError> {
        if !matches!(target, Target::New | Target::StartOver) {
            return Ok(realm.config().clone());
        }
        let config = self.settings_to_restore(realm)?;
        report.changed_password_costs(name, realm.config(), &config);
        Ok(config)
    }

    fn target_of(
        &self,
        archived: &CheckedRealm,
        archive: &str,
        opts: &ImportOptions,
    ) -> Result<Target, BackupError> {
        let realm = &archived.realm;
        let name = opts.realm_target.as_deref().unwrap_or_else(|| realm.name());
        let target = self.check_target_realm(realm.id(), name, archive, opts)?;
        if matches!(target, Target::New | Target::Unfinished | Target::StartOver) {
            self.settings_to_restore(realm)?;
        }
        if target == Target::New {
            self.identity
                .check_archived_realm_keys(
                    realm.id(),
                    archived.members.signing_key.as_ref().map(|z| z.as_slice()),
                    archived.members.id_token_key.as_ref().map(|z| z.as_slice()),
                )
                .map_err(|e| identity_to_backup_err(&e))?;
        }
        Ok(target)
    }

    pub fn import_checked(
        &self,
        realm_slug: &str,
        reader: &ArchiveReader,
        checked: &CheckedArchive,
        opts: &ImportOptions,
    ) -> Result<ImportReport, BackupError> {
        let mut report = ImportReport::default();
        let archived = checked
            .realms
            .iter()
            .find(|realm| realm.slug == realm_slug)
            .ok_or_else(|| {
                BackupError::Engine(format!(
                    "realm '{realm_slug}' of the archive was not checked"
                ))
            })?;
        let CheckedRealm { realm, members, .. } = archived;
        let dek = checked.dek.as_deref();
        let signing_key_pkcs8 = members.signing_key.as_ref();
        let id_token_rsa_pkcs8 = members.id_token_key.as_ref();
        for shortfall in &archived.shortfalls {
            warn!(slug = realm_slug, member = %shortfall.identifier, "{}", shortfall.reason);
        }
        report.conflicts.clone_from(&archived.shortfalls);
        let target = self.target_of(archived, &checked.fingerprint, opts)?;

        if realm.id().as_uuid().is_nil() {
            self.restore_system_realm_key(
                signing_key_pkcs8.map(|z| z.as_slice()),
                opts,
                &mut report,
            )?;
        }

        if let Some(audit) = &members.audit {
            report.audit_chain_verified = audit.chain_verified && audit.breaks.is_empty();
            if opts.dry_run {
                report.audit_events.created += audit.events;
            }
        }

        let target_name = opts.realm_target.as_deref().unwrap_or_else(|| realm.name());
        if realm.id().as_uuid().is_nil() {
            report.outcome = RealmOutcome::SystemRealm;
        }
        if target == Target::Done {
            report.already_restored(target_name);
            return Ok(report);
        }
        report.returned = (target == Target::Live && !opts.dry_run).then(Vec::new);
        let filling_in = ImportOptions {
            mode: RestoreMode::Skip,
            ..opts.clone()
        };
        let opts = if target == Target::Live {
            opts
        } else {
            &filling_in
        };
        let mut restore = RealmRestore {
            importer: self,
            opts,
            dek,
            realm_slug,
            realm,
            create_req: CreateRealmRequest {
                name: target_name.to_string(),
                config: Some(self.new_realm_settings(realm, target, target_name, &mut report)?),
            },
            signing_key_pkcs8: signing_key_pkcs8.map(|z| z.as_slice()),
            id_token_rsa_pkcs8: id_token_rsa_pkcs8.map(|z| z.as_slice()),
            audit: members.audit.as_ref(),
            target,
            start: RealmRestoreStart {
                run: RestoreRunId::generate(),
                archive: checked.fingerprint.clone(),
                status: match realm.status() {
                    RealmStatus::DeletingInProgress => RealmStatus::Archived,
                    status => status,
                },
                suspended_before_archive: realm.suspended_before_archive(),
                created_at: Some(realm.created_at()),
            },
            taken: TakenNames::default(),
            refused_factors: HashSet::new(),
            operator_factors: Vec::new(),
            unknown_peppers: 0,
            report,
            progress: RestoreProgress::new("import", self.progress_interval),
        };
        restore.warn_about_an_older_archive(reader);
        let prefix = format!("realms/{realm_slug}/");
        let paths: Vec<String> = RESTORE_ORDER
            .iter()
            .filter(|member| members.present.contains_key(**member))
            .filter(|member| !(opts.dry_run && **member == "audit.ndjson"))
            .map(|member| format!("{prefix}{member}"))
            .collect();
        restore.find_taken_names(reader, |member| members.present.contains_key(member))?;
        restore.while_holding_the_realm(|restore, held| {
            reader.visit_members_in_order(&paths, &mut |path, raw| {
                let name = path.strip_prefix(&prefix).unwrap_or(path);
                restore.member(name, path, &mut held.reader(raw))
            })?;
            restore.warn_about_unknown_peppers();
            restore.open_the_realm()
        })?;
        restore.progress.finish();
        Ok(restore.report)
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

    fn import_user_batch(
        &self,
        requests: &[ImportUserRequest],
        realm_id: &RealmId,
        opts: &ImportOptions,
        operator_factors: &[MfaFactorExport],
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        if opts.dry_run {
            report.users.created += requests.len() as u64;
            return Ok(());
        }
        if realm_id.as_uuid().is_nil() {
            for req in requests {
                let result = self.identity.import_admin_user(req);
                self.settle_user_import(req, result, realm_id, opts, operator_factors, report)?;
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
            self.settle_user_import(req, result, realm_id, opts, operator_factors, report)?;
        }
        Ok(())
    }

    fn settle_user_import(
        &self,
        req: &ImportUserRequest,
        result: Result<User, IdentityError>,
        realm_id: &RealmId,
        opts: &ImportOptions,
        operator_factors: &[MfaFactorExport],
        report: &mut ImportReport,
    ) -> Result<(), BackupError> {
        match result {
            Ok(_) => {
                report.users.created += 1;
                if let Some(returned) = &mut report.returned {
                    returned.push(ReturnedRecord {
                        entity_type: "user",
                        identifier: req.email.clone(),
                    });
                }
            }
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
                            let removed = self.identity.delete_user(realm_id, existing.id());
                            IdentityError::unless_done(removed)
                                .map_err(|e| identity_to_backup_err(&e))?;
                            self.import_factors_of(req, operator_factors)?;
                            self.identity
                                .import_admin_user(req)
                                .map_err(|e| identity_to_backup_err(&e))?;
                            report.users.overwritten += 1;
                        }
                        Ok(None) => {
                            warn!(email = %crate::identity::email::mask_email_address(&req.email), "overwrite: user not found by email after DuplicateEmail");
                            report.users.errored += 1;
                            report.not_restored("user", &req.email, "the address is taken");
                        }
                        Err(e) => {
                            warn!(email = %crate::identity::email::mask_email_address(&req.email), err = %e, "overwrite: could not look up existing user");
                            report.users.errored += 1;
                            report.not_restored("user", &req.email, e);
                        }
                    }
                }
            },
            Err(e) => {
                warn!(email = %crate::identity::email::mask_email_address(&req.email), err = %e, "import_user failed");
                report.users.errored += 1;
                report.not_restored("user", &req.email, e);
            }
        }
        Ok(())
    }

    fn import_factors_of(
        &self,
        user: &ImportUserRequest,
        operator_factors: &[MfaFactorExport],
    ) -> Result<(), BackupError> {
        for factor in operator_factors {
            if Some(factor.user_id()) == user.id.as_ref() {
                self.identity
                    .import_mfa_factor(&RealmId::new(uuid::Uuid::nil()), factor, true)
                    .map_err(|e| identity_to_backup_err(&e))?;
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
            let removed = self.identity.remove_client_for_import(realm_id, cid);
            if IdentityError::unless_done(removed).is_ok() {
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
                report.not_restored(
                    "client",
                    &client_id_str,
                    "the stored client was not replaced",
                );
            }
        } else {
            report.clients.errored += 1;
            report.not_restored(
                "client",
                &client_id_str,
                "the archived client has no valid id",
            );
        }
    }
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
    audit: Option<&'a CheckedAudit>,
    target: Target,
    start: RealmRestoreStart,
    taken: TakenNames,
    refused_factors: HashSet<UserId>,
    operator_factors: Vec<MfaFactorExport>,
    unknown_peppers: u64,
    report: ImportReport,
    progress: RestoreProgress,
}

const RESTORE_RECORD_BATCH: usize = 512;

fn restore_records<T, F>(
    member: &mut dyn BufRead,
    path: &str,
    opts: &ImportOptions,
    progress: &mut RestoreProgress,
    (report, family): (&mut ImportReport, Family),
    mut import_batch: F,
) -> Result<(), BackupError>
where
    T: serde::de::DeserializeOwned + RecordName,
    F: FnMut(&[T]) -> BatchResults,
{
    let mut batch = Vec::new();
    for record in NdjsonRecords::<T>::new(member) {
        let record = match record {
            Ok(record) => record,
            Err(e) => {
                import_record_batch(
                    &batch,
                    path,
                    (&mut *report, family),
                    progress,
                    &mut import_batch,
                )?;
                return Err(e);
            }
        };
        if opts.dry_run {
            family(report).created += 1;
            progress.add(1);
            continue;
        }
        batch.push(record);
        if batch.len() == RESTORE_RECORD_BATCH {
            import_record_batch(
                &batch,
                path,
                (&mut *report, family),
                progress,
                &mut import_batch,
            )?;
            batch.clear();
        }
    }
    import_record_batch(
        &batch,
        path,
        (&mut *report, family),
        progress,
        &mut import_batch,
    )
}

type Family = fn(&mut ImportReport) -> &mut EntityCounts;

const RIGHTS: [&str; 5] = [
    "assignment",
    "group_membership",
    "user_permission",
    "organization_role",
    "organization_membership",
];

type BatchResults = Vec<Result<ImportOutcome, BackupError>>;

fn import_record_batch<T: RecordName>(
    batch: &[T],
    path: &str,
    (report, family): (&mut ImportReport, Family),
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
    for (record, result) in batch.iter().zip(results) {
        match result {
            Ok(outcome) => {
                if let (ImportOutcome::Created, Some(returned)) =
                    (outcome, report.returned.as_mut())
                {
                    if RIGHTS.contains(&T::KIND) {
                        returned.push(ReturnedRecord {
                            entity_type: T::KIND,
                            identifier: record.record_name(),
                        });
                    }
                }
                tally(family(report), outcome);
            }
            Err(e) => {
                warn!(member = path, err = %e, "import record failed");
                family(report).errored += 1;
                report.conflicts.push(Conflict {
                    entity_type: T::KIND.to_string(),
                    identifier: record.record_name(),
                    reason: format!("not restored: {e}"),
                });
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
            let mut limited = (&mut *self.member).take(SMALL_MEMBER_LIMIT + 1);
            match limited.read_until(b'\n', &mut self.line) {
                Ok(_) if self.line.len() as u64 > SMALL_MEMBER_LIMIT => {
                    self.done = true;
                    return Some(Err(BackupError::Engine(format!(
                        "a record of the archive is longer than {SMALL_MEMBER_LIMIT} bytes"
                    ))));
                }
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

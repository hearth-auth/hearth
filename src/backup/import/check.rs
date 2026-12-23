use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use super::{
    archive_fingerprint, debug, drain, open_member, read_small, warn, AgentExport, ArchiveReader,
    AuditEvent, BackupClient, BackupError, BackupImporter, BackupUserLine, BufRead, ChainBreaks,
    ChainVerifier, Conflict, ConsentExport, Duration, FederationLinkExport, Group,
    GroupMembershipEdge, IdpConfig, ImportOptions, MfaFactorExport, NdjsonRecords, Organization,
    OrganizationInvitation, OrganizationMembership, OrganizationRoleGrant, PermissionRecord, Realm,
    RealmId, RestoreProgress, RetiringSigningKeyExport, RevocationExport, Role, RoleAssignment,
    ScimMappingExport, ScopeExport, UserPermissionGrant, WebhookSubscription, Zeroizing,
    ORGANIZATION_ROLES_MEMBER, RECOGNIZED_MEMBERS, RESTORE_PROGRESS_INTERVAL,
    SECOND_FACTORS_MEMBER, USER_PERMISSIONS_MEMBER,
};
use crate::backup::RecordCounts;

pub struct CheckedArchive {
    pub(super) dek: Option<Zeroizing<[u8; 32]>>,
    pub(super) fingerprint: String,
    pub(super) realms: Vec<CheckedRealm>,
}

pub(super) struct CheckedRealm {
    pub(super) slug: String,
    pub(super) realm: Realm,
    pub(super) members: CheckedMembers,
    pub(super) shortfalls: Vec<Conflict>,
}

impl CheckedArchive {
    pub fn check_room(&self, data_dir: &Path) -> std::io::Result<()> {
        let records = self.realms.iter().map(|realm| realm.members.bytes).sum();
        crate::backup::room::check_data_room(data_dir, records)
    }
}

struct CountingReader<'r> {
    inner: &'r mut dyn Read,
    count: &'r mut u64,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        *self.count += read as u64;
        Ok(read)
    }
}

impl BackupImporter {
    pub fn check_archive(
        slugs: &[String],
        reader: &ArchiveReader,
        opts: &ImportOptions,
    ) -> Result<CheckedArchive, BackupError> {
        Self::check_archive_every(slugs, reader, opts, RESTORE_PROGRESS_INTERVAL)
    }

    pub(super) fn check_archive_every(
        slugs: &[String],
        reader: &ArchiveReader,
        opts: &ImportOptions,
        progress_interval: Duration,
    ) -> Result<CheckedArchive, BackupError> {
        let dek = Self::archive_dek(reader, opts)?;
        let realms = slugs
            .iter()
            .map(|slug| {
                Self::check_archived_realm(slug, reader, dek.as_deref(), opts, progress_interval)
            })
            .collect::<Result<_, _>>()?;
        Ok(CheckedArchive {
            dek,
            fingerprint: archive_fingerprint(reader),
            realms,
        })
    }

    pub fn audit_chain_breaks(
        reader: &ArchiveReader,
        dek_passphrase: Option<secrecy::SecretString>,
    ) -> Result<Vec<(String, ChainBreaks)>, BackupError> {
        let opts = ImportOptions {
            dek_passphrase,
            ..ImportOptions::default()
        };
        let dek = Self::archive_dek(reader, &opts)?;
        let mut found = Vec::new();
        for realm in reader.realms() {
            let chain_declared = realm.audit_chain_included;
            let members = Self::check_members(
                &realm.slug,
                reader,
                dek.as_deref(),
                chain_declared,
                RESTORE_PROGRESS_INTERVAL,
            )?;
            if let Some(audit) = members.audit.filter(|audit| !audit.breaks.is_empty()) {
                found.push((realm.slug.clone(), audit.breaks));
            }
        }
        Ok(found)
    }

    fn check_archived_realm(
        slug: &str,
        reader: &ArchiveReader,
        dek: Option<&[u8; 32]>,
        opts: &ImportOptions,
        progress_interval: Duration,
    ) -> Result<CheckedRealm, BackupError> {
        let declared = reader.realms().iter().find(|r| r.slug == slug);
        let chain_declared = declared.is_some_and(|r| r.audit_chain_included);
        let members = Self::check_members(slug, reader, dek, chain_declared, progress_interval)?;
        if let Some(audit) = &members.audit {
            if !audit.breaks.is_empty() && !opts.accept_broken_audit_chain {
                return Err(BackupError::BrokenAuditChain {
                    slug: slug.to_string(),
                    breaks: audit.breaks.clone(),
                });
            }
        }
        let realm_json = members.realm_json.as_ref().ok_or_else(|| {
            BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("realm.json not found for slug '{slug}'"),
            ))
        })?;
        let realm: Realm = serde_json::from_slice(realm_json)?;
        if opts
            .allowed_realm
            .as_ref()
            .is_some_and(|id| id != realm.id())
        {
            return Err(BackupError::RealmNotPermitted {
                slug: slug.to_string(),
            });
        }
        if let Some(declared) = declared {
            if declared.realm_id.parse::<RealmId>().ok().as_ref() != Some(realm.id()) {
                return Err(BackupError::Engine(format!(
                    "realms/{slug}/realm.json holds another realm id than manifest.json names \
                     for '{slug}'; refusing to restore an archive that was changed after it was \
                     written"
                )));
            }
        }
        Self::check_archived_signing_keys(slug, &members, opts)?;
        let shortfalls = declared
            .map(|declared| members.shortfalls(&declared.record_counts))
            .unwrap_or_default();
        Ok(CheckedRealm {
            slug: slug.to_string(),
            realm,
            members,
            shortfalls,
        })
    }

    fn check_archived_signing_keys(
        realm_slug: &str,
        checked: &CheckedMembers,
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

    fn check_members(
        realm_slug: &str,
        reader: &ArchiveReader,
        dek: Option<&[u8; 32]>,
        chain_declared: bool,
        progress_interval: Duration,
    ) -> Result<CheckedMembers, BackupError> {
        let prefix = format!("realms/{realm_slug}/");
        let mut checked = CheckedMembers::default();
        let mut progress = RestoreProgress::new("check", progress_interval);
        let mut chain: Option<crate::audit::AuditChainMaterial> = None;
        let mut recheck_audit = false;
        let mut bytes = 0;
        reader.visit_realm_members(realm_slug, &mut |path, raw| {
            let name = path.strip_prefix(&prefix).unwrap_or(path);
            let Some(name) = RECOGNIZED_MEMBERS.iter().copied().find(|m| *m == name) else {
                return Err(BackupError::UnrecognizedMember {
                    path: path.to_string(),
                });
            };
            progress.member(name);
            if checked.present.insert(name, 0).is_some() {
                return Err(BackupError::DuplicateMember {
                    path: path.to_string(),
                });
            }
            let mut records = 0;
            let mut raw = CountingReader {
                inner: raw,
                count: &mut bytes,
            };
            let mut member = open_member(path, &mut raw, dek)?;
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
                    chain = Some(serde_json::from_slice(&read_small(&mut *member, path)?)?);
                    recheck_audit = checked.audit.is_some();
                }
                "clients.ndjson" => {
                    for client in NdjsonRecords::<BackupClient>::new(&mut *member) {
                        if client?.id_token_signed_response_alg.as_deref() == Some("RS256") {
                            checked.has_rs256_clients = true;
                        }
                        records += 1;
                        progress.add(1);
                    }
                }
                "audit.ndjson" => {
                    let mut verifier = verifier_of(chain.as_ref())?;
                    let audit = check_audit_events(&mut *member, verifier.as_mut(), &mut progress)?;
                    records = audit.events;
                    checked.audit = Some(CheckedAudit {
                        chain_verified: verifier.is_some(),
                        ..audit
                    });
                }
                _ => records = check_records(name, &mut *member, &mut progress)?,
            }
            checked.present.insert(name, records);
            Ok(())
        })?;
        checked.bytes = bytes;

        if let Some(audit) = checked.audit.as_mut() {
            match &chain {
                Some(_) if recheck_audit => {
                    let path = format!("{prefix}audit.ndjson");
                    reader.visit_members_in_order(
                        std::slice::from_ref(&path),
                        &mut |path, raw| {
                            let mut member = open_member(path, raw, dek)?;
                            let mut verifier = verifier_of(chain.as_ref())?;
                            let checked =
                                check_audit_events(&mut *member, verifier.as_mut(), &mut progress)?;
                            audit.breaks = checked.breaks;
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
}

#[derive(Default)]
pub(super) struct CheckedMembers {
    pub(super) bytes: u64,
    pub(super) present: BTreeMap<&'static str, u64>,
    pub(super) realm_json: Option<Zeroizing<Vec<u8>>>,
    pub(super) signing_key: Option<Zeroizing<Vec<u8>>>,
    pub(super) id_token_key: Option<Zeroizing<Vec<u8>>>,
    pub(super) has_rs256_clients: bool,
    pub(super) audit: Option<CheckedAudit>,
}

impl CheckedMembers {
    fn shortfalls(&self, declared: &RecordCounts) -> Vec<Conflict> {
        let families = [
            ("users.ndjson", declared.users),
            (SECOND_FACTORS_MEMBER, declared.mfa_factors),
            ("clients.ndjson", declared.clients),
            ("roles.ndjson", declared.roles),
            ("permissions.ndjson", declared.permissions),
            ("groups.ndjson", declared.groups),
            ("group_memberships.ndjson", declared.group_memberships),
            ("assignments.ndjson", declared.assignments),
            ("organizations.ndjson", declared.organizations),
            (
                "organization_memberships.ndjson",
                declared.organization_memberships,
            ),
            (USER_PERMISSIONS_MEMBER, declared.user_permissions),
            (ORGANIZATION_ROLES_MEMBER, declared.organization_roles),
            ("consents.ndjson", declared.consents),
            ("agents.ndjson", declared.agents),
            ("identity_providers.ndjson", declared.identity_providers),
            ("federation_links.ndjson", declared.federation_links),
            ("webhooks.ndjson", declared.webhooks),
            (
                "webhook_subscriptions.ndjson",
                declared.webhook_subscriptions,
            ),
            ("scim_mappings.ndjson", declared.scim_mappings),
            ("invitations.ndjson", declared.invitations),
            ("revocations.ndjson", declared.revocations),
            ("retiring_signing_keys.json", declared.retiring_signing_keys),
            (
                "retiring_id_token_signing_keys.json",
                declared.retiring_id_token_signing_keys,
            ),
            ("scopes.ndjson", declared.scopes),
            ("audit.ndjson", declared.audit_events),
        ];
        families
            .into_iter()
            .filter_map(|(member, declared)| {
                let found = self.present.get(member).copied().unwrap_or(0);
                (found < declared).then(|| Conflict {
                    entity_type: "archive".to_string(),
                    identifier: member.to_string(),
                    reason: format!(
                        "the archive holds {found} of the {declared} records its manifest names"
                    ),
                })
            })
            .collect()
    }
}

#[derive(Clone, Default)]
pub(super) struct CheckedAudit {
    pub(super) events: u64,
    pub(super) chain_verified: bool,
    pub(super) breaks: ChainBreaks,
}

fn verifier_of(
    chain: Option<&crate::audit::AuditChainMaterial>,
) -> Result<Option<ChainVerifier>, BackupError> {
    chain
        .map(crate::audit::AuditChainMaterial::verifier)
        .transpose()
        .map_err(|e| BackupError::Crypto(e.to_string()))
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
            audit.breaks.observe(verifier, &event);
        }
    }
    Ok(audit)
}

pub(super) fn check_records(
    name: &str,
    member: &mut dyn BufRead,
    progress: &mut RestoreProgress,
) -> Result<u64, BackupError> {
    fn parse_all<T: serde::de::DeserializeOwned>(
        member: &mut dyn BufRead,
        progress: &mut RestoreProgress,
    ) -> Result<u64, BackupError> {
        let mut records = 0;
        for record in NdjsonRecords::<T>::new(member) {
            record?;
            records += 1;
            progress.add(1);
        }
        Ok(records)
    }
    match name {
        "users.ndjson" => {
            let mut records = 0;
            for line in NdjsonRecords::<BackupUserLine>::new(member) {
                let line = line?;
                if let Some(credential) = &line.credential {
                    credential.check_owner(&line.user)?;
                }
                records += 1;
                progress.add(1);
            }
            Ok(records)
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
        _ => drain(member).map(|()| 0),
    }
}

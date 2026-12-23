use std::io::BufRead;

use crate::core::{ImportOutcome, RealmId};
use crate::identity::federation::IdpConfig;
use crate::identity::{
    AgentExport, ConsentExport, FederationLinkExport, IdentityError, ImportRecords,
    MfaFactorExport, Organization, OrganizationInvitation, OrganizationMembership,
    RetiringSigningKeyExport, RevocationExport, ScimMappingExport,
};
use crate::rbac::{
    Group, GroupMembershipEdge, OrganizationRoleGrant, PermissionRecord, RbacError,
    RbacImportRecords, Role, RoleAssignment, ScopeExport, UserPermissionGrant,
};
use crate::webhook::WebhookSubscription;
use tracing::warn;

use super::{
    each, engine_results, read_small, restore_records, BackupClient, BackupError, BackupUserLine,
    Conflict, NdjsonRecords, RealmRestore, RestoreMode, ORGANIZATION_ROLES_MEMBER,
    RESTORE_USER_BATCH, USER_PERMISSIONS_MEMBER,
};

fn moved_role(grant: &OrganizationRoleGrant) -> Conflict {
    Conflict {
        entity_type: "organization_role".to_string(),
        identifier: format!(
            "{} of user {} in organization {}",
            grant.role_name,
            grant.user_id.as_uuid(),
            grant.org_id.as_uuid()
        ),
        reason: "not restored: in this realm the name does not belong to the archived role"
            .to_string(),
    }
}

impl RealmRestore<'_> {
    pub(super) fn restore_principal_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        match name {
            "users.ndjson" => {
                let factors = &self.operator_factors;
                let mut batch = Vec::new();
                let peppers = importer.identity.password_pepper_versions();
                for line in NdjsonRecords::<BackupUserLine>::new(member) {
                    let user = line?.into_request()?;
                    let pepper = user.credential.as_ref().and_then(|c| c.pepper_version);
                    if pepper.is_some_and(|version| !peppers.contains(&version)) {
                        self.unknown_peppers += 1;
                    }
                    if user
                        .id
                        .as_ref()
                        .is_some_and(|id| self.refused_factors.contains(id))
                    {
                        report.users.errored += 1;
                        report.not_restored("user", &user.email, "a second factor was refused");
                        continue;
                    }
                    batch.push(user);
                    if batch.len() == RESTORE_USER_BATCH {
                        importer.import_user_batch(&batch, realm_id, opts, factors, report)?;
                        progress.add(batch.len() as u64);
                        batch.clear();
                    }
                }
                importer.import_user_batch(&batch, realm_id, opts, factors, report)?;
                progress.add(batch.len() as u64);
            }
            "mfa_factors.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.mfa_factors),
                |batch: &[MfaFactorExport]| {
                    let results = importer.identity.import_records(
                        realm_id,
                        ImportRecords::MfaFactors(batch),
                        overwrite,
                    );
                    for (result, factor) in results.iter().zip(batch) {
                        if result.is_err() {
                            self.refused_factors.insert(factor.user_id().clone());
                        } else if overwrite && realm_id.as_uuid().is_nil() {
                            self.operator_factors.push(factor.clone());
                        }
                    }
                    engine_results(results)
                },
            )?,
            "clients.ndjson" => {
                for client in NdjsonRecords::<BackupClient>::new(member) {
                    importer.import_client_line(client?, realm_id, opts, report);
                    progress.add(1);
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn restore_rbac_model_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        let taken = &self.taken;
        match name {
            "permissions.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.permissions),
                each(|record: &PermissionRecord| {
                    importer
                        .rbac
                        .import_permission(realm_id, record, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "roles.ndjson" => {
                restore_records(
                    member,
                    path,
                    opts,
                    progress,
                    (&mut *report, |r| &mut r.roles),
                    |batch: &[Role]| {
                        taken.import(
                            batch,
                            each(|role: &Role| {
                                importer
                                    .rbac
                                    .import_role(realm_id, role, overwrite)
                                    .map_err(|e| BackupError::Engine(e.to_string()))
                            }),
                        )
                    },
                )?;
            }
            "scopes.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.scopes),
                each(|scope: &ScopeExport| {
                    importer
                        .rbac
                        .import_scope(realm_id, scope, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn restore_rbac_grant_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        let taken = &self.taken;
        match name {
            "groups.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.groups),
                |batch: &[Group]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.rbac.import_records(
                            realm_id,
                            RbacImportRecords::Groups(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            "assignments.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.assignments),
                |batch: &[RoleAssignment]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.rbac.import_records(
                            realm_id,
                            RbacImportRecords::Assignments(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            "group_memberships.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.group_memberships),
                |batch: &[GroupMembershipEdge]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.rbac.import_records(
                            realm_id,
                            RbacImportRecords::GroupMemberships(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            USER_PERMISSIONS_MEMBER => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.user_permissions),
                |batch: &[UserPermissionGrant]| {
                    engine_results(importer.rbac.import_records(
                        realm_id,
                        RbacImportRecords::UserPermissions(batch),
                        overwrite,
                    ))
                },
            )?,
            ORGANIZATION_ROLES_MEMBER => {
                let mut moved = Vec::new();
                restore_records(
                    member,
                    path,
                    opts,
                    progress,
                    (&mut *report, |r| &mut r.organization_roles),
                    |batch: &[OrganizationRoleGrant]| {
                        taken.import(batch, |batch| {
                            let mut results = importer.rbac.import_records(
                                realm_id,
                                RbacImportRecords::OrganizationRoles(batch),
                                overwrite,
                            );
                            for (result, grant) in results.iter_mut().zip(batch) {
                                if matches!(result, Err(RbacError::RoleNotFound)) {
                                    moved.push(moved_role(grant));
                                    *result = Ok(ImportOutcome::Skipped);
                                }
                            }
                            engine_results(results)
                        })
                    },
                )?;
                report.conflicts.append(&mut moved);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn restore_organization_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        let taken = &self.taken;
        match name {
            "organizations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.organizations),
                |batch: &[Organization]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.identity.import_records(
                            realm_id,
                            ImportRecords::Organizations(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            "organization_memberships.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.organization_memberships),
                |batch: &[OrganizationMembership]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.identity.import_records(
                            realm_id,
                            ImportRecords::OrganizationMemberships(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            "consents.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.consents),
                |batch: &[ConsentExport]| {
                    engine_results(importer.identity.import_records(
                        realm_id,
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
                (&mut *report, |r| &mut r.agents),
                |batch: &[AgentExport]| {
                    engine_results(importer.identity.import_records(
                        realm_id,
                        ImportRecords::Agents(batch),
                        overwrite,
                    ))
                },
            )?,
            "invitations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.invitations),
                |batch: &[OrganizationInvitation]| {
                    taken.import(batch, |batch| {
                        engine_results(importer.identity.import_records(
                            realm_id,
                            ImportRecords::Invitations(batch),
                            overwrite,
                        ))
                    })
                },
            )?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn restore_federation_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        match name {
            "identity_providers.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.identity_providers),
                each(|idp: &IdpConfig| {
                    importer
                        .identity
                        .import_identity_provider(realm_id, idp, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "federation_links.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.federation_links),
                |batch: &[FederationLinkExport]| {
                    engine_results(importer.identity.import_records(
                        realm_id,
                        ImportRecords::FederationLinks(batch),
                        overwrite,
                    ))
                },
            )?,
            "scim_mappings.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.scim_mappings),
                |batch: &[ScimMappingExport]| {
                    engine_results(importer.identity.import_records(
                        realm_id,
                        ImportRecords::ScimMappings(batch),
                        overwrite,
                    ))
                },
            )?,
            "saml_signing_key.json" => {
                let plaintext = read_small(member, path)?;
                if !opts.dry_run {
                    match importer
                        .identity
                        .import_realm_saml_key(realm_id, &plaintext)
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
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn restore_webhook_and_key_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
        realm_id: &RealmId,
    ) -> Result<bool, BackupError> {
        let importer = self.importer;
        let opts = self.opts;
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let report = &mut self.report;
        let progress = &mut self.progress;
        match name {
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
                (&mut *report, |r| &mut r.webhook_subscriptions),
                each(|sub: &WebhookSubscription| {
                    importer
                        .webhooks
                        .import(realm_id, sub, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "revocations.ndjson" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.revocations),
                |batch: &[RevocationExport]| {
                    engine_results(importer.identity.import_records(
                        realm_id,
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
                (&mut *report, |r| &mut r.retiring_signing_keys),
                each(|key: &RetiringSigningKeyExport| {
                    importer
                        .identity
                        .import_retiring_signing_key(realm_id, key, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            "retiring_id_token_signing_keys.json" => restore_records(
                member,
                path,
                opts,
                progress,
                (&mut *report, |r| &mut r.retiring_id_token_signing_keys),
                each(|key: &RetiringSigningKeyExport| {
                    importer
                        .identity
                        .import_retiring_id_token_rsa_key(realm_id, key, overwrite)
                        .map_err(|e| BackupError::Engine(e.to_string()))
                }),
            )?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

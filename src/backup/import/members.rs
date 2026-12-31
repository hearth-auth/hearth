use std::io::BufRead;

use tracing::warn;

use crate::core::ImportOutcome;
use crate::identity::{IdentityError, ImportRecords, MfaFactorExport};
use crate::rbac::{OrganizationRoleGrant, RbacError, RbacImportRecords};
use crate::webhook::{WebhookError, WebhookSubscription};

use super::record_names::RecordName;
use super::taken_names::PlaceRecord;
use super::{
    engine_results, preview, read_small, restore_records, tally, BackupClient, BackupError,
    Conflict, Conflicts, Family, NdjsonRecords, RealmRestore, RestoreMode, Target,
    ORGANIZATION_ROLES_MEMBER, USER_PERMISSIONS_MEMBER,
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
    pub(super) fn restore_member(
        &mut self,
        name: &str,
        path: &str,
        member: &mut dyn BufRead,
    ) -> Result<(), BackupError> {
        use ImportRecords as I;
        use RbacImportRecords as R;
        match name {
            "users.ndjson" => self.restore_users(member),
            "clients.ndjson" => self.restore_clients(member),
            "mfa_factors.ndjson" => self.restore_second_factors(member, path),
            "organizations.ndjson" => self.identity_records(
                member,
                path,
                |r| &mut r.organizations,
                |b| I::Organizations(b),
            ),
            "organization_memberships.ndjson" => self.identity_records(
                member,
                path,
                |r| &mut r.organization_memberships,
                |b| I::OrganizationMemberships(b),
            ),
            "consents.ndjson" => {
                self.identity_records(member, path, |r| &mut r.consents, |b| I::Consents(b))
            }
            "agents.ndjson" => {
                self.identity_records(member, path, |r| &mut r.agents, |b| I::Agents(b))
            }
            "invitations.ndjson" => {
                self.identity_records(member, path, |r| &mut r.invitations, |b| I::Invitations(b))
            }
            "identity_providers.ndjson" => self.identity_records(
                member,
                path,
                |r| &mut r.identity_providers,
                |b| I::IdentityProviders(b),
            ),
            "federation_links.ndjson" => self.identity_records(
                member,
                path,
                |r| &mut r.federation_links,
                |b| I::FederationLinks(b),
            ),
            "scim_mappings.ndjson" => self.identity_records(
                member,
                path,
                |r| &mut r.scim_mappings,
                |b| I::ScimMappings(b),
            ),
            "revocations.ndjson" => {
                self.identity_records(member, path, |r| &mut r.revocations, |b| I::Revocations(b))
            }
            "retiring_signing_keys.json" => self.identity_records(
                member,
                path,
                |r| &mut r.retiring_signing_keys,
                |b| I::RetiringSigningKeys(b),
            ),
            "retiring_id_token_signing_keys.json" => self.identity_records(
                member,
                path,
                |r| &mut r.retiring_id_token_signing_keys,
                |b| I::RetiringIdTokenKeys(b),
            ),
            "saml_signing_key.json" => self.restore_saml_key(member, path),
            "webhooks.ndjson" => self.skip_old_webhooks(member),
            "webhook_subscriptions.ndjson" => self.restore_webhooks(member, path),
            "permissions.ndjson" => {
                self.rbac_records(member, path, |r| &mut r.permissions, |b| R::Permissions(b))
            }
            "roles.ndjson" => self.rbac_records(member, path, |r| &mut r.roles, |b| R::Roles(b)),
            "scopes.ndjson" => self.rbac_records(member, path, |r| &mut r.scopes, |b| R::Scopes(b)),
            "groups.ndjson" => self.rbac_records(member, path, |r| &mut r.groups, |b| R::Groups(b)),
            "assignments.ndjson" => {
                self.rbac_records(member, path, |r| &mut r.assignments, |b| R::Assignments(b))
            }
            "group_memberships.ndjson" => self.rbac_records(
                member,
                path,
                |r| &mut r.group_memberships,
                |b| R::GroupMemberships(b),
            ),
            USER_PERMISSIONS_MEMBER => self.rbac_records(
                member,
                path,
                |r| &mut r.user_permissions,
                |b| R::UserPermissions(b),
            ),
            ORGANIZATION_ROLES_MEMBER => self.restore_organization_roles(member, path),
            _ => Err(BackupError::UnrecognizedMember {
                path: format!("realms/{}/{name}", self.realm_slug),
            }),
        }
    }

    fn overwrites(&self) -> bool {
        self.opts.mode == RestoreMode::Overwrite
    }

    pub(super) fn only_counts(&self) -> bool {
        self.opts.dry_run && matches!(self.target, Target::New | Target::StartOver)
    }

    fn identity_records<T>(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
        family: Family,
        records: impl for<'b> Fn(&'b [T]) -> ImportRecords<'b>,
    ) -> Result<(), BackupError>
    where
        T: serde::de::DeserializeOwned + RecordName + PlaceRecord,
    {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let (dry_run, overwrite) = (self.opts.dry_run, self.overwrites());
        let only_counts = self.only_counts();
        restore_records(
            member,
            path,
            only_counts,
            &mut self.progress,
            (&mut self.report, family),
            |batch: &[T]| {
                self.taken.import(batch, |batch| {
                    engine_results(if dry_run {
                        identity.preview_records(realm_id, records(batch), overwrite)
                    } else {
                        identity.import_records(realm_id, records(batch), overwrite)
                    })
                })
            },
        )
    }

    fn rbac_records<T>(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
        family: Family,
        records: impl for<'b> Fn(&'b [T]) -> RbacImportRecords<'b>,
    ) -> Result<(), BackupError>
    where
        T: serde::de::DeserializeOwned + RecordName + PlaceRecord,
    {
        let rbac = &self.importer.rbac;
        let realm_id = self.realm.id();
        let (dry_run, overwrite) = (self.opts.dry_run, self.overwrites());
        let only_counts = self.only_counts();
        restore_records(
            member,
            path,
            only_counts,
            &mut self.progress,
            (&mut self.report, family),
            |batch: &[T]| {
                self.taken.import(batch, |batch| {
                    engine_results(if dry_run {
                        rbac.preview_records(realm_id, records(batch), overwrite)
                    } else {
                        rbac.import_records(realm_id, records(batch), overwrite)
                    })
                })
            },
        )
    }

    fn restore_clients(&mut self, member: &mut dyn BufRead) -> Result<(), BackupError> {
        let only_counts = self.only_counts();
        for client in NdjsonRecords::<BackupClient>::new(member) {
            self.importer.import_client_line(
                client?,
                self.realm.id(),
                self.opts,
                only_counts,
                &mut self.report,
            );
            self.progress.add(1);
        }
        Ok(())
    }

    fn restore_second_factors(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
    ) -> Result<(), BackupError> {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let (dry_run, overwrite) = (self.opts.dry_run, self.overwrites());
        let only_counts = self.only_counts();
        restore_records(
            member,
            path,
            only_counts,
            &mut self.progress,
            (&mut self.report, |r| &mut r.mfa_factors),
            |batch: &[MfaFactorExport]| {
                let records = ImportRecords::MfaFactors(batch);
                if dry_run {
                    return engine_results(identity.preview_records(realm_id, records, overwrite));
                }
                let results = identity.import_records(realm_id, records, overwrite);
                for (result, factor) in results.iter().zip(batch) {
                    if result.is_err() {
                        self.refused_factors.insert(factor.user_id().clone());
                    } else if overwrite && realm_id.as_uuid().is_nil() {
                        self.operator_factors.push(factor.clone());
                    }
                }
                engine_results(results)
            },
        )
    }

    fn restore_organization_roles(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
    ) -> Result<(), BackupError> {
        let rbac = &self.importer.rbac;
        let realm_id = self.realm.id();
        let (dry_run, overwrite) = (self.opts.dry_run, self.overwrites());
        let only_counts = self.only_counts();
        let mut moved = Conflicts::default();
        restore_records(
            member,
            path,
            only_counts,
            &mut self.progress,
            (&mut self.report, |r| &mut r.organization_roles),
            |batch: &[OrganizationRoleGrant]| {
                self.taken.import(batch, |batch| {
                    let records = RbacImportRecords::OrganizationRoles(batch);
                    let mut results = if dry_run {
                        rbac.preview_records(realm_id, records, overwrite)
                    } else {
                        rbac.import_records(realm_id, records, overwrite)
                    };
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
        self.report.conflicts.append(moved);
        Ok(())
    }

    fn restore_saml_key(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
    ) -> Result<(), BackupError> {
        let plaintext = read_small(member, path)?;
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let overwrite = self.overwrites() || !matches!(self.target, Target::Live | Target::Done);
        let outcome = if self.only_counts() {
            Ok(ImportOutcome::Created)
        } else if self.opts.dry_run {
            identity
                .export_realm_saml_key(realm_id)
                .map(|key| preview(key.is_some(), overwrite))
        } else {
            identity.import_realm_saml_key(realm_id, &plaintext, overwrite)
        };
        match outcome {
            Ok(outcome) => tally(&mut self.report.saml_signing_key, outcome),
            Err(e @ IdentityError::SystemRealmProtected { .. }) => {
                warn!(member = %path, err = %e, "record refused");
                self.report.saml_signing_key.errored += 1;
                self.report.not_restored("saml_signing_key", path, e);
            }
            Err(e) => return Err(BackupError::Engine(e.to_string())),
        }
        Ok(())
    }

    fn skip_old_webhooks(&mut self, member: &mut dyn BufRead) -> Result<(), BackupError> {
        let mut skipped = 0u64;
        for record in NdjsonRecords::<serde::de::IgnoredAny>::new(member) {
            record?;
            skipped += 1;
            self.progress.add(1);
        }
        self.report.webhooks.skipped += skipped;
        if skipped > 0 {
            warn!(
                realm = self.realm_slug,
                count = skipped,
                "archive webhooks from the old identity store never delivered and are not \
                 restored; create them again under /admin/webhooks"
            );
        }
        Ok(())
    }

    fn restore_webhooks(
        &mut self,
        member: &mut dyn BufRead,
        path: &str,
    ) -> Result<(), BackupError> {
        let webhooks = &self.importer.webhooks;
        let realm_id = self.realm.id();
        let (dry_run, overwrite) = (self.opts.dry_run, self.overwrites());
        let only_counts = self.only_counts();
        restore_records(
            member,
            path,
            only_counts,
            &mut self.progress,
            (&mut self.report, |r| &mut r.webhook_subscriptions),
            |batch: &[WebhookSubscription]| {
                let import_one = |sub: &WebhookSubscription| {
                    if !dry_run {
                        return webhooks.import(realm_id, sub, overwrite);
                    }
                    match webhooks.get(realm_id, &sub.id) {
                        Ok(_) => Ok(preview(true, overwrite)),
                        Err(WebhookError::NotFound { .. }) => Ok(ImportOutcome::Created),
                        Err(e) => Err(e),
                    }
                };
                engine_results(batch.iter().map(import_one).collect())
            },
        )
    }
}

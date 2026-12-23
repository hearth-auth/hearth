use std::io::{BufRead, Read};

use tracing::warn;

use crate::audit::AuditEvent;
use crate::core::RealmId;
use crate::identity::{IdentityError, RealmStatus};

use super::{
    identity_to_backup_err, open_member, tally, BackupError, BackupImporter, Conflict,
    ImportOptions, NdjsonRecords, RealmRestore, RestoreMode,
};

impl BackupImporter {
    pub(super) fn check_target_realm(
        &self,
        realm_id: &RealmId,
        name: &str,
        opts: &ImportOptions,
    ) -> Result<(), BackupError> {
        if realm_id.as_uuid().is_nil() {
            return Ok(());
        }
        let existing = self
            .identity
            .get_realm(realm_id)
            .map_err(|e| identity_to_backup_err(&e))?;
        let Some(existing) = existing else {
            let taken = self
                .identity
                .get_realm_by_name(name)
                .map_err(|e| identity_to_backup_err(&e))?;
            return match taken {
                Some(other) => Err(BackupError::RealmNameTaken {
                    name: name.to_string(),
                    realm_id: other.id().as_uuid().to_string(),
                }),
                None => Ok(()),
            };
        };
        if existing.status() == RealmStatus::DeletingInProgress {
            return Err(BackupError::RealmBeingDeleted {
                name: name.to_string(),
            });
        }
        if opts.mode == RestoreMode::Overwrite && !existing.restore_unfinished() {
            return Err(BackupError::RealmExists {
                slug: name.to_string(),
            });
        }
        Ok(())
    }
}

impl RealmRestore<'_> {
    fn create_realm_record(&mut self, realm_id: &RealmId) -> Result<(), BackupError> {
        if realm_id.as_uuid().is_nil() {
            return Ok(());
        }
        let identity = &self.importer.identity;
        let existing = identity
            .get_realm(realm_id)
            .map_err(|e| identity_to_backup_err(&e))?;
        if let Some(existing) = existing {
            let reason = if existing.restore_unfinished() {
                "an earlier restore of this realm did not finish; this restore continues it"
            } else {
                "realm with this id already exists"
            };
            self.report.realms.skipped += 1;
            self.report.conflicts.push(Conflict {
                entity_type: "realm".to_string(),
                identifier: self.create_req.name.clone(),
                reason: reason.to_string(),
            });
            return Ok(());
        }
        if !self.opts.dry_run {
            let status = match self.realm.status() {
                RealmStatus::DeletingInProgress => RealmStatus::Archived,
                status => status,
            };
            if let Err(e) = identity.import_realm(
                &self.create_req,
                Some(realm_id.clone()),
                self.signing_key_pkcs8,
                Some(status),
            ) {
                self.report.realms.errored += 1;
                return Err(identity_to_backup_err(&e));
            }
        }
        self.report.realms.created += 1;
        Ok(())
    }

    pub(super) fn open_the_realm(&mut self) -> Result<(), BackupError> {
        let realm_id = self.restored_realm()?;
        if self.opts.dry_run || realm_id.as_uuid().is_nil() {
            return Ok(());
        }
        let refused = self.report.mfa_factors.errored + self.report.revocations.errored;
        if refused == 0 {
            return self
                .importer
                .identity
                .finish_realm_restore(&realm_id)
                .map_err(|e| identity_to_backup_err(&e));
        }
        let unfinished = self
            .importer
            .identity
            .get_realm(&realm_id)
            .map_err(|e| identity_to_backup_err(&e))?
            .is_some_and(|realm| realm.restore_unfinished());
        if unfinished {
            warn!(
                realm = %self.realm_slug,
                refused,
                "second factors or revocations of this realm were not restored, so the realm \
                 stays suspended: restore it again, or unsuspend it to open it without them"
            );
            self.report.conflicts.push(Conflict {
                entity_type: "realm".to_string(),
                identifier: self.create_req.name.clone(),
                reason: format!(
                    "{refused} second factors or revocations were not restored; the realm stays \
                     suspended until you restore it again or unsuspend it"
                ),
            });
        }
        Ok(())
    }

    fn restored_realm(&mut self) -> Result<RealmId, BackupError> {
        if let Some(id) = &self.restored_realm_id {
            return Ok(id.clone());
        }
        let importer = self.importer;
        let opts = self.opts;
        let realm_id = self.realm.id().clone();
        self.create_realm_record(&realm_id)?;

        if let Some(pkcs8) = self.id_token_rsa_pkcs8 {
            if opts.dry_run {
                self.report.id_token_signing_key.created += 1;
            } else {
                match importer.identity.import_realm_id_token_rsa_key(
                    &realm_id,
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
        self.restored_realm_id = Some(realm_id.clone());
        Ok(realm_id)
    }

    pub(super) fn member(
        &mut self,
        name: &str,
        path: &str,
        raw: &mut dyn Read,
    ) -> Result<(), BackupError> {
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

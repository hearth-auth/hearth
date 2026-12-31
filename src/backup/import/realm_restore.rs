use std::io::{BufRead, Read};

use tracing::warn;

use crate::audit::{Actor, AuditAction, AuditEvent, AuditMetadata, ChainBreaks, CreateAuditEvent};
use crate::core::RealmId;
use crate::identity::{CrossRealmTrustPolicy, IdentityError, RealmStatus};

use super::{
    identity_to_backup_err, open_member, tally, ArchiveReader, BackupError, BackupImporter,
    Conflict, ImportOptions, NdjsonRecords, RealmRestore, RestoreMode,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    New,
    Live,
    Unfinished,
    StartOver,
    Done,
}

pub(super) fn archive_fingerprint(reader: &ArchiveReader) -> String {
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    digest.update(&reader.manifest.created_at.as_micros().to_le_bytes());
    for (path, checksum) in &reader.manifest.checksums {
        digest.update(path.as_bytes());
        digest.update(b"\0");
        digest.update(checksum.as_bytes());
        digest.update(b"\0");
    }
    hex::encode(digest.finish())
}

impl BackupImporter {
    pub(super) fn check_target_realm(
        &self,
        realm_id: &RealmId,
        name: &str,
        archive: &str,
        opts: &ImportOptions,
    ) -> Result<Target, BackupError> {
        if realm_id.as_uuid().is_nil() {
            return Ok(Target::Live);
        }
        let overwrite = opts.mode == RestoreMode::Overwrite;
        let existing = self
            .identity
            .get_realm(realm_id)
            .map_err(|e| identity_to_backup_err(&e))?;
        let target = match existing {
            None => Target::New,
            Some(realm) if realm.status() == RealmStatus::DeletingInProgress => {
                return Err(BackupError::RealmBeingDeleted {
                    name: name.to_string(),
                });
            }
            Some(realm) => match realm.unfinished_restore() {
                Some(restore) if restore.archive.as_deref() == Some(archive) => Target::Unfinished,
                Some(_) if overwrite => Target::StartOver,
                Some(_) => {
                    return Err(BackupError::UnfinishedRestoreOfAnotherArchive {
                        name: name.to_string(),
                    });
                }
                None if realm.restored_from() == Some(archive) && overwrite => Target::Done,
                None if overwrite => {
                    return Err(BackupError::RealmExists {
                        slug: name.to_string(),
                    });
                }
                None => Target::Live,
            },
        };
        if matches!(target, Target::New | Target::StartOver) {
            self.check_realm_name(realm_id, name)?;
        }
        if target == Target::Live && opts.obey_operator_limits {
            let policies = self
                .identity
                .list_cross_realm_policies(realm_id)
                .map_err(|e| identity_to_backup_err(&e))?;
            if policies.iter().any(CrossRealmTrustPolicy::is_of_operators) {
                return Err(BackupError::RealmLimitsOperators {
                    name: name.to_string(),
                });
            }
        }
        Ok(target)
    }

    fn check_realm_name(&self, realm_id: &RealmId, name: &str) -> Result<(), BackupError> {
        let holder = self
            .identity
            .get_realm_by_name(name)
            .map_err(|e| identity_to_backup_err(&e))?;
        match holder {
            Some(other) if other.id() != realm_id => Err(BackupError::RealmNameTaken {
                name: name.to_string(),
                realm_id: other.id().as_uuid().to_string(),
            }),
            _ => Ok(()),
        }
    }
}

impl RealmRestore<'_> {
    pub(super) fn claims_the_realm(&self) -> bool {
        !self.opts.dry_run
            && matches!(
                self.target,
                Target::New | Target::Unfinished | Target::StartOver
            )
    }

    pub(super) fn claim_the_realm(&mut self) -> Result<(), BackupError> {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let claimed = match self.target {
            _ if self.opts.dry_run => Ok(()),
            Target::New => identity
                .import_realm(
                    &self.create_req,
                    Some(realm_id.clone()),
                    self.signing_key_pkcs8,
                    Some(&self.start),
                )
                .map(|_| ()),
            Target::Unfinished => identity.continue_realm_restore(realm_id, &self.start),
            Target::StartOver => identity.restart_realm_restore(
                realm_id,
                &self.create_req,
                self.signing_key_pkcs8,
                &self.start,
            ),
            Target::Live | Target::Done => Ok(()),
        };
        if let Err(e) = claimed {
            self.report.realms.errored += 1;
            return Err(self.lost_or(&e));
        }
        if !realm_id.as_uuid().is_nil() {
            self.report_the_target();
        }
        self.restore_id_token_key()
    }

    pub(super) fn lost_or(&self, e: &IdentityError) -> BackupError {
        let name = self.create_req.name.clone();
        match e {
            IdentityError::RealmRestoreRunning | IdentityError::DuplicateRealmName => {
                BackupError::RestoreRunning { name }
            }
            IdentityError::RealmRestoreLost | IdentityError::RealmNotFound => {
                BackupError::RestoreLost { name }
            }
            e => identity_to_backup_err(e),
        }
    }

    fn report_the_target(&mut self) {
        let reason = match self.target {
            Target::New => {
                self.report.realms.created += 1;
                return;
            }
            Target::StartOver => {
                self.report.realms.overwritten += 1;
                "a restore of another archive did not finish; what it wrote is cleared first"
            }
            Target::Unfinished => {
                self.report.realms.skipped += 1;
                "an earlier restore of this realm did not finish; this restore continues it"
            }
            Target::Live | Target::Done => {
                self.report.realms.skipped += 1;
                "realm with this id already exists"
            }
        };
        self.report.conflicts.push(Conflict {
            entity_type: "realm".to_string(),
            identifier: self.create_req.name.clone(),
            reason: reason.to_string(),
        });
    }

    pub(super) fn open_the_realm(&mut self) -> Result<(), BackupError> {
        if !self.claims_the_realm() {
            return Ok(());
        }
        let missing = self.report.errored();
        if missing == 0 {
            return self
                .importer
                .identity
                .finish_realm_restore(self.realm.id(), self.start.run)
                .map_err(|e| self.lost_or(&e));
        }
        warn!(
            realm = %self.realm_slug,
            missing,
            "not every record of this realm was restored, so the realm stays suspended: restore \
             the same archive again, or unsuspend the realm to open it without them"
        );
        self.report.conflicts.push(Conflict {
            entity_type: "realm".to_string(),
            identifier: self.create_req.name.clone(),
            reason: format!(
                "{missing} records were not restored (listed here); the realm stays suspended \
                 until you restore the same archive again or unsuspend it"
            ),
        });
        self.stop_holding_the_realm();
        Ok(())
    }

    fn restore_id_token_key(&mut self) -> Result<(), BackupError> {
        let Some(pkcs8) = self.id_token_rsa_pkcs8 else {
            return Ok(());
        };
        if self.opts.dry_run {
            self.report.id_token_signing_key.created += 1;
            return Ok(());
        }
        match self.importer.identity.import_realm_id_token_rsa_key(
            self.realm.id(),
            pkcs8,
            self.opts.mode == RestoreMode::Overwrite,
        ) {
            Ok(outcome) => {
                tally(&mut self.report.id_token_signing_key, outcome);
                Ok(())
            }
            Err(e @ IdentityError::SystemRealmProtected { .. }) => {
                warn!(realm = %self.realm_slug, err = %e, "RS256 ID-token key refused");
                self.report.id_token_signing_key.errored += 1;
                self.report.conflicts.push(Conflict {
                    entity_type: "id_token_signing_key".to_string(),
                    identifier: self.realm_slug.to_string(),
                    reason: e.to_string(),
                });
                Ok(())
            }
            Err(e) => Err(BackupError::Engine(e.to_string())),
        }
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
        let realm_id = self.realm.id().clone();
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
        let outcome = self
            .importer
            .audit
            .import_event_stream(self.realm.id(), &mut events);
        drop(events);
        match (outcome, failure) {
            (Ok(outcome), None) => {
                self.report.audit_events.created += outcome.imported;
                self.report.audit_events.skipped += outcome.duplicates;
                if !audit.breaks.is_empty() {
                    self.record_accepted_breaks(&audit.breaks)?;
                }
                Ok(())
            }
            (_, Some(e)) => Err(e),
            (Err(e), None) => {
                warn!(err = %e, "import audit events failed");
                self.report.audit_events.errored += audit.events;
                self.report.not_restored("audit_events", self.realm_slug, e);
                Ok(())
            }
        }
    }

    fn record_accepted_breaks(&mut self, breaks: &ChainBreaks) -> Result<(), BackupError> {
        for place in breaks.listed() {
            self.report.conflicts.push(Conflict {
                entity_type: "audit_chain".to_string(),
                identifier: place.clone(),
                reason: "the chain of the archive is broken here; the event was restored as it is"
                    .to_string(),
            });
        }
        self.importer
            .audit
            .append(&CreateAuditEvent {
                realm_id: self.realm.id().clone(),
                actor: Actor::System.label(),
                action: AuditAction::BackupRestored,
                resource_type: "backup".to_string(),
                resource_id: "restore".to_string(),
                metadata: Some(AuditMetadata::of(&AcceptedBreaks {
                    outcome: "broken_audit_chain_accepted",
                    breaks: breaks.count(),
                    first_breaks: breaks.listed(),
                })),
            })
            .map(|_| ())
            .map_err(|e| BackupError::Engine(format!("record the broken audit chain: {e}")))
    }
}

#[derive(serde::Serialize)]
struct AcceptedBreaks<'a> {
    outcome: &'static str,
    breaks: u64,
    first_breaks: &'a [String],
}

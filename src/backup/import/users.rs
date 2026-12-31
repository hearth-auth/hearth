use std::io::BufRead;

use tracing::warn;

use crate::identity::credentials::check_hash_can_sign_in;
use crate::identity::email::mask_email_address;
use crate::identity::{IdentityError, ImportUserRequest};

use super::{
    identity_to_backup_err, BackupError, BackupUserLine, Conflict, NdjsonRecords, RealmRestore,
    RestoreMode, ReturnedRecord, RESTORE_USER_BATCH,
};

impl RealmRestore<'_> {
    pub(super) fn restore_users(&mut self, member: &mut dyn BufRead) -> Result<(), BackupError> {
        let mut batch = Vec::new();
        let peppers = self.importer.identity.password_pepper_versions();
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
                self.report.users.errored += 1;
                self.report
                    .not_restored("user", &user.email, "a second factor was refused");
                continue;
            }
            batch.push(user);
            if batch.len() == RESTORE_USER_BATCH {
                self.restore_user_batch(&batch)?;
                batch.clear();
            }
        }
        self.restore_user_batch(&batch)
    }

    fn restore_user_batch(&mut self, requests: &[ImportUserRequest]) -> Result<(), BackupError> {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let results: Vec<Result<(), IdentityError>> = if self.only_counts() {
            requests.iter().map(|_| Ok(())).collect()
        } else if self.opts.dry_run {
            requests.iter().map(|req| self.preview_user(req)).collect()
        } else if realm_id.as_uuid().is_nil() {
            for req in requests {
                let result = identity.import_admin_user(req).map(|_| ());
                self.settle_user(req, result)?;
            }
            self.progress.add(requests.len() as u64);
            return Ok(());
        } else if requests.is_empty() {
            return Ok(());
        } else {
            let results = identity.restore_users(realm_id, requests);
            results.into_iter().map(|user| user.map(|_| ())).collect()
        };
        if results.len() != requests.len() {
            return Err(BackupError::Engine(format!(
                "the identity engine returned {} results for {} imported users",
                results.len(),
                requests.len()
            )));
        }
        for (req, result) in requests.iter().zip(results) {
            self.settle_user(req, result)?;
        }
        self.progress.add(requests.len() as u64);
        Ok(())
    }

    fn preview_user(&self, req: &ImportUserRequest) -> Result<(), IdentityError> {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        if identity.get_user_by_email(realm_id, &req.email)?.is_some() {
            return Err(IdentityError::DuplicateEmail);
        }
        match &req.id {
            Some(id) if identity.get_user(realm_id, id)?.is_some() => {
                Err(IdentityError::InvalidInput {
                    reason: "a user with this id already exists".to_string(),
                })
            }
            _ => Ok(()),
        }
    }

    fn settle_user(
        &mut self,
        req: &ImportUserRequest,
        result: Result<(), IdentityError>,
    ) -> Result<(), BackupError> {
        match (result, &self.opts.mode) {
            (Ok(()), _) => {
                self.report.users.created += 1;
                if let Some(returned) = &mut self.report.returned {
                    returned.push(ReturnedRecord {
                        entity_type: "user",
                        identifier: req.email.clone(),
                    });
                }
                self.report_a_password_nobody_can_use(req);
            }
            (Err(IdentityError::DuplicateEmail), RestoreMode::Skip | RestoreMode::Merge) => {
                self.report.users.skipped += 1;
                self.report.conflicts.push_kept(Conflict {
                    entity_type: "user".to_string(),
                    identifier: req.email.clone(),
                    reason: "email already exists".to_string(),
                });
            }
            (Err(IdentityError::DuplicateEmail), RestoreMode::Overwrite) => {
                if self.opts.dry_run || self.overwrite_user(req)? {
                    self.report.users.overwritten += 1;
                    self.report_a_password_nobody_can_use(req);
                }
            }
            (Err(e), _) => {
                warn!(email = %mask_email_address(&req.email), err = %e, "import_user failed");
                self.report.users.errored += 1;
                self.report.not_restored("user", &req.email, e);
            }
        }
        Ok(())
    }

    fn overwrite_user(&mut self, req: &ImportUserRequest) -> Result<bool, BackupError> {
        let identity = &self.importer.identity;
        let realm_id = self.realm.id();
        let refusal = match identity.get_user_by_email(realm_id, &req.email) {
            Ok(Some(existing)) => {
                let removed = identity.delete_user(realm_id, existing.id());
                IdentityError::unless_done(removed).map_err(|e| identity_to_backup_err(&e))?;
                for factor in &self.operator_factors {
                    if Some(factor.user_id()) == req.id.as_ref() {
                        identity
                            .import_mfa_factor(realm_id, factor, true)
                            .map_err(|e| identity_to_backup_err(&e))?;
                    }
                }
                identity
                    .import_admin_user(req)
                    .map_err(|e| identity_to_backup_err(&e))?;
                return Ok(true);
            }
            Ok(None) => "the address is taken".to_string(),
            Err(e) => e.to_string(),
        };
        warn!(
            email = %mask_email_address(&req.email),
            reason = %refusal,
            "overwrite: the existing user was not replaced"
        );
        self.report.users.errored += 1;
        self.report.not_restored("user", &req.email, refusal);
        Ok(false)
    }

    fn report_a_password_nobody_can_use(&mut self, req: &ImportUserRequest) {
        let Some(credential) = &req.credential else {
            return;
        };
        if let Err(e) = check_hash_can_sign_in(&credential.phc_string) {
            self.report.conflicts.push(Conflict {
                entity_type: "password".to_string(),
                identifier: req.email.clone(),
                reason: format!(
                    "the user is restored, but cannot sign in with this password and must reset \
                     it: {e}"
                ),
            });
        }
    }
}

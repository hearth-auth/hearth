use std::collections::HashSet;
use std::sync::MutexGuard;

use zeroize::Zeroizing;

use crate::core::{LockUnpoisoned, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::tokens::SigningKey;
use crate::identity::types::{
    CreateRealmRequest, Realm, RealmRestoreStart, RealmStatus, RestoreRunId, RunningRestore,
    UnfinishedRestore, RESTORE_LEASE_MICROS,
};

use super::retired_keys::KeyFamily;
use super::{control, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    fn local_restores(&self) -> MutexGuard<'_, HashSet<RestoreRunId>> {
        self.running_realm_restores.lock_unpoisoned()
    }

    pub(super) fn claimed_restore(&self, start: &RealmRestoreStart) -> UnfinishedRestore {
        self.local_restores().insert(start.run);
        UnfinishedRestore {
            status: start.status,
            suspended_before_archive: start.suspended_before_archive,
            archive: Some(start.archive.clone()),
            running: Some(RunningRestore {
                run: start.run,
                node: self.config.cluster_node_id,
                renewed_at: self.clock.now(),
            }),
        }
    }

    fn may_claim(
        &self,
        realm: &Realm,
        run: RestoreRunId,
    ) -> Result<UnfinishedRestore, IdentityError> {
        if realm.status() == RealmStatus::DeletingInProgress {
            return Err(IdentityError::RealmSuspended);
        }
        let Some(restore) = realm.unfinished_restore() else {
            return Err(IdentityError::RealmRestoreLost);
        };
        match &restore.running {
            Some(running) if running.run != run && self.still_runs(running) => {
                Err(IdentityError::RealmRestoreRunning)
            }
            _ => Ok(restore.clone()),
        }
    }

    fn still_runs(&self, running: &RunningRestore) -> bool {
        let age = self
            .clock
            .now()
            .as_micros()
            .saturating_sub(running.renewed_at.as_micros());
        let stopped_here = running.node == self.config.cluster_node_id
            && !self.local_restores().contains(&running.run);
        !stopped_here && age < RESTORE_LEASE_MICROS
    }

    pub(super) fn refuse_during_a_restore(&self, realm: &Realm) -> Result<(), IdentityError> {
        let running = realm
            .unfinished_restore()
            .and_then(|restore| restore.running.as_ref());
        if running.is_some_and(|running| self.still_runs(running)) {
            return Err(IdentityError::RealmRestoreRunning);
        }
        Ok(())
    }

    pub(super) fn wrapped_signing_key(&self, key: &SigningKey) -> Result<Vec<u8>, IdentityError> {
        let plaintext = Zeroizing::new(key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        crate::identity::key_encryption::wrap_key(&plaintext, kek).map_err(Into::into)
    }

    pub(super) fn continue_restore(
        &self,
        realm_id: &RealmId,
        start: &RealmRestoreStart,
    ) -> Result<(), IdentityError> {
        let claimed = self.claimed_restore(start);
        let result = self.modify_realm(realm_id, |realm| {
            let stopped = self.may_claim(realm, start.run)?;
            if stopped.archive != claimed.archive {
                return Err(IdentityError::RealmRestoreLost);
            }
            realm.begin_restore(UnfinishedRestore {
                suspended_before_archive: stopped.was_suspended(),
                status: match realm.status() {
                    RealmStatus::Archived => RealmStatus::Archived,
                    _ => stopped.status,
                },
                ..claimed.clone()
            });
            Ok(())
        });
        self.claim_written(start.run, result)
    }

    fn claim_written(
        &self,
        run: RestoreRunId,
        result: Result<Option<(Realm, Realm)>, IdentityError>,
    ) -> Result<(), IdentityError> {
        let result = result.and_then(|realm| realm.ok_or(IdentityError::RealmNotFound));
        if result.is_err() {
            self.local_restores().remove(&run);
        }
        result.map(|_| ())
    }

    pub(super) fn restart_restore(
        &self,
        realm_id: &RealmId,
        request: &CreateRealmRequest,
        signing_key_pkcs8: Option<&[u8]>,
        start: &RealmRestoreStart,
    ) -> Result<(), IdentityError> {
        let signing_key = match signing_key_pkcs8 {
            Some(bytes) => SigningKey::from_pkcs8(bytes)?,
            None => SigningKey::generate()?,
        };
        let wrapped_key = self.wrapped_signing_key(&signing_key)?;
        let claimed = self.claimed_restore(start);
        let claim = self.modify_realm(realm_id, |realm| {
            let stopped = self.may_claim(realm, start.run)?;
            let was_archived = realm.status() == RealmStatus::Archived
                || (stopped.archive.is_none() && stopped.status == RealmStatus::Archived);
            let mut cleared_for_no_archive = UnfinishedRestore {
                archive: None,
                ..claimed.clone()
            };
            if was_archived {
                cleared_for_no_archive.suspended_before_archive = claimed.was_suspended();
                cleared_for_no_archive.status = RealmStatus::Archived;
            }
            realm.begin_restore(cleared_for_no_archive);
            Ok(())
        });
        self.claim_written(start.run, claim)?;

        let (epoch, epoch_row) = self.realm_key_epoch_bump_locked(realm_id);
        Self::sweep_realm_key_space(
            self.storage.as_ref(),
            realm_id,
            self.config.cascade_chunk_size,
            Some(&keys::mfa_dek_key()),
        )
        .map_err(Self::storage_err)?;
        Self::clear_realm_system_rows(&self.storage, realm_id)?;
        self.purge_realm_caches(realm_id);
        self.audit.forget_realm(realm_id);
        self.refuse_rotated_away_active_key(realm_id, KeyFamily::Ed25519, signing_key.key_id())?;
        self.storage
            .write_batch(
                &keys::system_realm_id(),
                &[
                    (keys::encode_realm_signing_key(realm_id), wrapped_key),
                    epoch_row,
                ],
                &[],
            )
            .map_err(Self::storage_err)?;
        self.evict_realm_key_caches_locked(realm_id, epoch);

        self.modify_realm(realm_id, |realm| {
            Self::holds_restore(realm, start.run)?;
            realm.set_name(request.name.clone());
            realm.set_config(request.config.clone().unwrap_or_default());
            if let Some(created_at) = start.created_at {
                realm.set_created_at(created_at);
            }
            let mut restore = self.claimed_restore(start);
            if let Some(cleared) = realm.unfinished_restore() {
                restore.status = cleared.status;
                restore.suspended_before_archive = cleared.suspended_before_archive;
            }
            realm.begin_restore(restore);
            Ok(())
        })?
        .ok_or(IdentityError::RealmNotFound)?;
        self.publish_control(Some(control::ControlOp::SetRealmStatus(
            realm_id.clone(),
            RealmStatus::Suspended,
        )));
        Ok(())
    }

    fn holds_restore(realm: &Realm, run: RestoreRunId) -> Result<(), IdentityError> {
        if realm.status() == RealmStatus::DeletingInProgress {
            return Err(IdentityError::RealmRestoreLost);
        }
        let holder = realm
            .unfinished_restore()
            .and_then(|restore| restore.running.as_ref());
        if holder.is_some_and(|running| running.run == run) {
            Ok(())
        } else {
            Err(IdentityError::RealmRestoreLost)
        }
    }

    pub(super) fn renew_restore(
        &self,
        realm_id: &RealmId,
        run: RestoreRunId,
    ) -> Result<(), IdentityError> {
        self.modify_realm(realm_id, |realm| {
            if realm.unfinished_restore().is_none() {
                return Ok(());
            }
            Self::holds_restore(realm, run)?;
            let now = self.clock.now();
            if let Some(running) = realm
                .unfinished_restore_mut()
                .and_then(|restore| restore.running.as_mut())
            {
                running.renewed_at = now;
            }
            Ok(())
        })?
        .map(|_| ())
        .ok_or(IdentityError::RealmNotFound)
    }

    pub(super) fn stop_restore(
        &self,
        realm_id: &RealmId,
        run: RestoreRunId,
    ) -> Result<(), IdentityError> {
        self.local_restores().remove(&run);
        self.modify_realm(realm_id, |realm| {
            if Self::holds_restore(realm, run).is_ok() {
                if let Some(restore) = realm.unfinished_restore_mut() {
                    restore.running = None;
                }
            }
            Ok(())
        })
        .map(|_| ())
    }

    pub(super) fn finish_restore(
        &self,
        realm_id: &RealmId,
        run: RestoreRunId,
    ) -> Result<(), IdentityError> {
        let (_, realm) = self
            .modify_realm(realm_id, |realm| {
                if realm.status() == RealmStatus::DeletingInProgress {
                    return Err(IdentityError::RealmSuspended);
                }
                if realm.unfinished_restore().is_some() {
                    Self::holds_restore(realm, run)?;
                    realm.finish_restore();
                }
                Ok(())
            })?
            .ok_or(IdentityError::RealmNotFound)?;
        self.local_restores().remove(&run);
        self.publish_control(Some(control::ControlOp::SetRealmStatus(
            realm_id.clone(),
            realm.status(),
        )));
        Ok(())
    }
}

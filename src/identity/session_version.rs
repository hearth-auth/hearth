use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::core::{Clock, RealmId, SessionId, Timestamp, UserId};
use crate::identity::keys;
use crate::storage::StorageEngine;

use super::error::IdentityError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvDeltaEntry {
    pub seq: u64,
    pub session_id: String,
    pub min_sv: u64,
    pub bumped_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvDeltaResponse {
    pub realm: String,
    pub next_seq: u64,
    pub deltas: Vec<SvDeltaEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvSnapshotResponse {
    pub realm: String,
    pub current_seq: u64,
    pub versions: HashMap<String, u64>,
}

pub struct SessionVersionStore {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
}

impl SessionVersionStore {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self { storage, clock }
    }

    pub fn get_version(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError> {
        let key = keys::encode_ssv_session(session_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) if bytes.len() == 8 => Ok(u64::from_le_bytes(
                bytes[..8].try_into().unwrap_or([0u8; 8]),
            )),
            _ => Ok(1),
        }
    }

    pub fn bump(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        retention_secs: u64,
    ) -> Result<u64, IdentityError> {
        let now: Timestamp = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;

        let old_version = self.get_version(realm_id, session_id)?;
        let new_version = old_version + 1;

        let seq = self.next_seq(realm_id)?;

        self.expire_old_deltas(realm_id, now_secs, retention_secs)?;

        let delta = SvDeltaEntry {
            seq,
            session_id: session_id.as_uuid().to_string(),
            min_sv: new_version,
            bumped_at: now_secs,
        };
        let delta_bytes = serde_json::to_vec(&delta).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        self.storage
            .put_batch(
                realm_id,
                &[
                    (
                        keys::encode_ssv_session(session_id),
                        new_version.to_le_bytes().to_vec(),
                    ),
                    (keys::encode_ssv_delta(seq), delta_bytes),
                    (keys::ssv_seq_key(), seq.to_le_bytes().to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;

        Ok(new_version)
    }

    pub fn bump_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        retention_secs: u64,
    ) -> Result<usize, IdentityError> {
        let prefix = keys::encode_user_sessions_prefix(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut bumped = 0usize;
        for entry in &entries {
            if let Some(suffix) = entry.key.strip_prefix(prefix.as_slice()) {
                let session_uuid_str = std::str::from_utf8(suffix).unwrap_or("");
                if let Ok(uuid) = uuid::Uuid::parse_str(session_uuid_str) {
                    let sid = SessionId::new(uuid);
                    if let Err(e) = self.bump(realm_id, &sid, retention_secs) {
                        tracing::warn!(
                            realm = %realm_id,
                            session = %sid.as_uuid(),
                            error = %e,
                            "sv bump failed for session"
                        );
                    } else {
                        bumped += 1;
                    }
                }
            }
        }
        Ok(bumped)
    }

    pub fn list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<SvDeltaResponse>, IdentityError> {
        let current_seq = self.current_seq(realm_id)?;

        if since >= current_seq {
            return Ok(Some(SvDeltaResponse {
                realm: realm_id.as_uuid().to_string(),
                next_seq: current_seq,
                deltas: Vec::new(),
            }));
        }

        let all_prefix = keys::ssv_delta_scan_prefix();
        let all_end = keys::prefix_end(&all_prefix);
        let first_entries = self
            .storage
            .scan(realm_id, &all_prefix, &all_end)
            .map_err(Self::storage_err)?;
        if !first_entries.is_empty() {
            if let Ok(first_delta) = serde_json::from_slice::<SvDeltaEntry>(&first_entries[0].value)
            {
                if first_delta.seq > since + 1 {
                    return Ok(None);
                }
            }
        }

        let start_key = keys::encode_ssv_delta(since + 1);
        let end_key = keys::prefix_end(&keys::ssv_delta_scan_prefix());
        let entries = self
            .storage
            .scan(realm_id, &start_key, &end_key)
            .map_err(Self::storage_err)?;

        let mut deltas = Vec::new();
        let mut next_seq = current_seq;
        for entry in entries.iter().take(limit) {
            match serde_json::from_slice::<SvDeltaEntry>(&entry.value) {
                Ok(d) => {
                    next_seq = d.seq;
                    deltas.push(d);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to decode sv delta entry");
                }
            }
        }

        Ok(Some(SvDeltaResponse {
            realm: realm_id.as_uuid().to_string(),
            next_seq,
            deltas,
        }))
    }

    pub fn snapshot(&self, realm_id: &RealmId) -> Result<SvSnapshotResponse, IdentityError> {
        let current_seq = self.current_seq(realm_id)?;

        let prefix = keys::encode_ssv_session_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut versions = HashMap::new();
        for entry in &entries {
            if let Some(suffix) = entry.key.strip_prefix(prefix.as_slice()) {
                let session_uuid_str = std::str::from_utf8(suffix).unwrap_or("");
                if !session_uuid_str.is_empty() {
                    if entry.value.len() == 8 {
                        let v = u64::from_le_bytes(entry.value[..8].try_into().unwrap_or([0u8; 8]));
                        versions.insert(session_uuid_str.to_string(), v);
                    }
                }
            }
        }

        Ok(SvSnapshotResponse {
            realm: realm_id.as_uuid().to_string(),
            current_seq,
            versions,
        })
    }

    pub fn bump_all(
        &self,
        realm_id: &RealmId,
        retention_secs: u64,
    ) -> Result<usize, IdentityError> {
        let prefix = keys::encode_ssv_session_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut bumped = 0usize;
        for entry in &entries {
            if let Some(suffix) = entry.key.strip_prefix(prefix.as_slice()) {
                let session_uuid_str = std::str::from_utf8(suffix).unwrap_or("");
                if let Ok(uuid) = uuid::Uuid::parse_str(session_uuid_str) {
                    let sid = SessionId::new(uuid);
                    if let Err(e) = self.bump(realm_id, &sid, retention_secs) {
                        tracing::warn!(
                            realm = %realm_id,
                            session = %sid.as_uuid(),
                            error = %e,
                            "sv bump_all: failed"
                        );
                    } else {
                        bumped += 1;
                    }
                }
            }
        }
        Ok(bumped)
    }

    fn current_seq(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        match self
            .storage
            .get(realm_id, &keys::ssv_seq_key())
            .map_err(Self::storage_err)?
        {
            Some(bytes) if bytes.len() == 8 => Ok(u64::from_le_bytes(
                bytes[..8].try_into().unwrap_or([0u8; 8]),
            )),
            _ => Ok(0),
        }
    }

    fn next_seq(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        Ok(self.current_seq(realm_id)? + 1)
    }

    fn expire_old_deltas(
        &self,
        realm_id: &RealmId,
        now_secs: i64,
        retention_secs: u64,
    ) -> Result<(), IdentityError> {
        let cutoff = now_secs.saturating_sub(retention_secs as i64);
        let prefix = keys::ssv_delta_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        for entry in &entries {
            if let Ok(delta) = serde_json::from_slice::<SvDeltaEntry>(&entry.value) {
                if delta.bumped_at < cutoff {
                    let _ = self.storage.delete(realm_id, &entry.key);
                } else {
                    break;
                }
            }
        }
        Ok(())
    }

    fn storage_err(e: crate::storage::StorageError) -> IdentityError {
        IdentityError::Storage(Box::new(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::FakeClock;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    fn store() -> (
        tempfile::TempDir,
        Arc<dyn StorageEngine>,
        SessionVersionStore,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let sv = SessionVersionStore::new(Arc::clone(&storage), clock as Arc<dyn Clock>);
        (dir, storage, sv)
    }

    #[test]
    fn a_malformed_version_row_reads_as_untracked() {
        let (_dir, storage, sv) = store();
        let realm = RealmId::generate();
        let session = SessionId::generate();
        storage
            .put(&realm, &keys::encode_ssv_session(&session), &[7, 0, 0, 0])
            .expect("put");

        assert_eq!(sv.get_version(&realm, &session).expect("get"), 1);
        assert_eq!(sv.bump(&realm, &session, 3600).expect("bump"), 2);
    }

    #[test]
    fn a_malformed_sequence_row_reads_as_zero() {
        let (_dir, storage, sv) = store();
        let realm = RealmId::generate();
        storage
            .put(&realm, &keys::ssv_seq_key(), &[9, 0, 0, 0])
            .expect("put");

        sv.bump(&realm, &SessionId::generate(), 3600).expect("bump");
        assert_eq!(sv.current_seq(&realm).expect("seq"), 1);
    }
}

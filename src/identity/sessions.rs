use std::sync::Arc;

use crate::core::{RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::{Page, Session};
use crate::storage::StorageEngine;

pub trait SessionStore: Send + Sync + 'static {
    fn load_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError>;

    fn save_session(&self, realm_id: &RealmId, session: &Session) -> Result<(), IdentityError>;

    fn list_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Session>, IdentityError>;

    fn list_by_realm(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Session>, IdentityError>;
}

pub struct EmbeddedSessionStore {
    storage: Arc<dyn StorageEngine>,
}

impl EmbeddedSessionStore {
    pub fn new(storage: Arc<dyn StorageEngine>) -> Self {
        Self { storage }
    }
}

impl SessionStore for EmbeddedSessionStore {
    fn load_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        let key = keys::encode_session_id(session_id);
        match self.storage.get(realm_id, &key) {
            Ok(Some(data)) => {
                let session = crate::identity::types::session::decode_session_record(&data)
                    .map(Session::from_storage_record)
                    .map_err(|reason| IdentityError::Serialization { reason })?;
                Ok(Some(session))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(IdentityError::Storage(Box::new(e))),
        }
    }

    fn save_session(&self, realm_id: &RealmId, session: &Session) -> Result<(), IdentityError> {
        let key = keys::encode_session_id(session.id());
        let bytes = crate::codec::encode(&session.to_storage_record())
            .map_err(|reason| IdentityError::Serialization { reason })?;
        let live_key = keys::encode_live_session(session.id());
        let [ascending, descending] =
            keys::session_created_keys(session.id(), session.created_at());
        let result = if session.is_revoked() {
            self.storage.write_batch(
                realm_id,
                &[(key, bytes)],
                &[live_key, ascending, descending],
            )
        } else {
            self.storage.put_batch(
                realm_id,
                &[
                    (key, bytes),
                    (live_key, Vec::new()),
                    (ascending, Vec::new()),
                    (descending, Vec::new()),
                ],
            )
        };
        result.map_err(|e| IdentityError::Storage(Box::new(e)))
    }

    fn list_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Session>, IdentityError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let prefix = keys::encode_user_sessions_prefix(user_id);
        let start = if let Some(cursor_str) = cursor {
            let uuid_str = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = format!("ses:user:{}:{uuid_str}", user_id.as_uuid()).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let index_entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        let mut items = Vec::new();
        for entry in index_entries.iter().take(limit + 1) {
            let key_str = String::from_utf8_lossy(&entry.key);
            let Some(session_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(session_uuid) = session_uuid_str.parse::<uuid::Uuid>() else {
                continue;
            };
            let session_id = SessionId::new(session_uuid);
            let session_key = keys::encode_session_id(&session_id);
            if let Some(data) = self
                .storage
                .get(realm_id, &session_key)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?
            {
                let session: Session =
                    crate::identity::types::session::decode_session_record(&data)
                        .map(Session::from_storage_record)
                        .map_err(|reason| IdentityError::Serialization { reason })?;
                items.push(session);
            }
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            items
                .last()
                .map(|s| URL_SAFE_NO_PAD.encode(s.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn list_by_realm(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Session>, IdentityError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let prefix = keys::session_id_scan_prefix();
        let start = if let Some(cursor_str) = cursor {
            let uuid_str = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = format!("ses:id:{uuid_str}").into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        let mut items = Vec::new();
        for entry in &entries {
            if items.len() > limit {
                break;
            }
            let session: Session =
                crate::identity::types::session::decode_session_record(&entry.value)
                    .map(Session::from_storage_record)
                    .map_err(|reason| IdentityError::Serialization { reason })?;
            items.push(session);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            items
                .last()
                .map(|s| URL_SAFE_NO_PAD.encode(s.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Timestamp;
    use crate::identity::types::{SessionContext, SessionLimits, SessionOrigin};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    #[test]
    fn embedded_session_store_round_trips_a_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let store = EmbeddedSessionStore::new(storage);
        let realm = RealmId::generate();
        let session = Session::new(
            SessionId::generate(),
            UserId::generate(),
            Timestamp::from_micros(1_000_000),
            Timestamp::from_micros(2_000_000),
            &SessionContext::default(),
            SessionLimits::default(),
            SessionOrigin::SignIn,
        );

        assert!(store
            .load_session(&realm, session.id())
            .expect("load")
            .is_none());
        store.save_session(&realm, &session).expect("save");
        let loaded = store
            .load_session(&realm, session.id())
            .expect("load")
            .expect("the saved session must load");
        assert_eq!(loaded, session);
    }
}

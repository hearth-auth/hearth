use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::identity::engine::refresh_commit::RotationCommit;
use crate::identity::oidc::{StoredGrantFamily, TokenRevocationRequest};
use crate::storage::{Precondition, ScanEntry, StorageDurabilityHandle, StorageError};

const RACE_ATTEMPTS: usize = 64;

pub(super) fn load_family(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    fid: &str,
) -> Option<StoredGrantFamily> {
    let bytes = engine
        .storage
        .get(realm_id, &keys::encode_grant_family(fid))
        .expect("family read")?;
    Some(serde_json::from_slice(&bytes).expect("family decode"))
}

fn fid_of(refresh_token: &str) -> String {
    crate::identity::tokens::decode_claims_unverified(refresh_token)
        .expect("decode refresh")
        .fid
        .expect("refresh token must carry a grant family")
}

pub(super) fn seed_family(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
) -> (UserId, SessionId, String, String) {
    let user = create_test_user(engine, realm_id);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("issue tokens");
    let refresh = pair.refresh_token().to_string();
    let fid = fid_of(&refresh);
    (user.id().clone(), session.id().clone(), refresh, fid)
}

fn race_revoker_against_rotation<R>(
    engine: &Arc<EmbeddedIdentityEngine>,
    realm_id: &RealmId,
    refresh_token: &str,
    fid: &str,
    revoker: R,
) -> bool
where
    R: FnOnce(),
{
    let rotation_done = Arc::new(AtomicBool::new(false));
    let handle = {
        let engine = Arc::clone(engine);
        let realm_id = realm_id.clone();
        let token = refresh_token.to_string();
        let done = Arc::clone(&rotation_done);
        std::thread::spawn(move || {
            let result = engine.refresh_tokens(&realm_id, &token, None, None);
            done.store(true, Ordering::Release);
            result
        })
    };

    let mut caught = false;
    loop {
        let probe = engine.grant_family_lock(realm_id, fid);
        if probe.try_hold().is_none() {
            caught = true;
            break;
        }
        drop(probe);
        if rotation_done.load(Ordering::Acquire) {
            break;
        }
        std::hint::spin_loop();
    }

    if caught {
        revoker();
    }
    let _ = handle.join().expect("rotation thread");
    caught
}

#[test]
fn refresh_token_without_a_grant_family_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (_user, _session, refresh, _fid) = seed_family(&engine, &realm_id);

    let mut claims = crate::identity::tokens::decode_claims_unverified(&refresh).expect("decode");
    claims.fid = None;
    claims.jti = Some(uuid::Uuid::new_v4().to_string());
    let legacy = engine
        .issuing_key(&realm_id)
        .expect("signing key")
        .issue_token(&claims)
        .expect("sign legacy refresh");

    let first = engine.refresh_tokens(&realm_id, &legacy, None, None);
    assert!(
        first.is_err(),
        "a refresh token with no grant family has neither rotation nor reuse \
         detection; it must be refused, not honoured"
    );

    let second = engine.refresh_tokens(&realm_id, &legacy, None, None);
    assert!(
        second.is_err(),
        "a family-less refresh token must never be replayable"
    );
}

#[test]
fn session_revocation_survives_a_concurrent_rotation() {
    let (_dir, engine, _clock) = setup_engine();
    let engine = Arc::new(engine);
    let realm_id = create_test_realm(&engine);

    let mut observed = false;
    for _ in 0..RACE_ATTEMPTS {
        let (_user, session_id, refresh, fid) = seed_family(&engine, &realm_id);

        let revoked_ok = Arc::new(AtomicBool::new(false));
        let caught = {
            let engine = Arc::clone(&engine);
            let realm = realm_id.clone();
            let sid = session_id.clone();
            let flag = Arc::clone(&revoked_ok);
            race_revoker_against_rotation(&engine.clone(), &realm_id, &refresh, &fid, move || {
                if engine.revoke_session(&realm, &sid).is_ok() {
                    flag.store(true, Ordering::Release);
                }
            })
        };
        if !caught {
            continue;
        }
        observed = true;

        assert!(
            revoked_ok.load(Ordering::Acquire),
            "revoke_session must succeed even while a rotation is in flight"
        );
        let family = load_family(&engine, &realm_id, &fid).expect("family still stored");
        assert!(
            family.revoked,
            "revoke_session cascaded revoked=true onto grant family {fid}, but a \
             rotation that was mid-window wrote the family back un-revoked; the \
             revocation was lost and the grant is still live"
        );
        break;
    }

    assert!(
        observed,
        "never observed a rotation inside its locked window in {RACE_ATTEMPTS} \
         attempts; the test proved nothing"
    );
}

#[test]
fn rfc7009_revocation_survives_a_concurrent_rotation() {
    let (_dir, engine, _clock) = setup_engine();
    let engine = Arc::new(engine);
    let realm_id = create_test_realm(&engine);

    let mut observed = false;
    for _ in 0..RACE_ATTEMPTS {
        let (_user, _session_id, refresh, fid) = seed_family(&engine, &realm_id);

        let revoked_ok = Arc::new(AtomicBool::new(false));
        let caught = {
            let engine = Arc::clone(&engine);
            let realm = realm_id.clone();
            let token = refresh.clone();
            let flag = Arc::clone(&revoked_ok);
            race_revoker_against_rotation(&engine.clone(), &realm_id, &refresh, &fid, move || {
                let request = TokenRevocationRequest {
                    token,
                    token_type_hint: Some("refresh_token".to_string()),
                    revoking_client_id: None,
                };
                if engine.revoke_token(&realm, &request).is_ok() {
                    flag.store(true, Ordering::Release);
                }
            })
        };
        if !caught {
            continue;
        }
        observed = true;

        assert!(
            revoked_ok.load(Ordering::Acquire),
            "RFC 7009 revocation must report success"
        );
        let family = load_family(&engine, &realm_id, &fid).expect("family still stored");
        assert!(
            family.revoked,
            "POST /revoke returned 200 for grant family {fid} but a concurrent \
             rotation wrote the family back un-revoked; the grant survived the \
             revocation the client was told had succeeded"
        );
        break;
    }

    assert!(
        observed,
        "never observed a rotation inside its locked window in {RACE_ATTEMPTS} \
         attempts; the test proved nothing"
    );
}

#[test]
fn revoking_consent_kills_the_applications_refresh_chain() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);

    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "Consent App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    engine
        .grant_consent(
            &realm_id,
            &crate::identity::ConsentGrant {
                key: crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: crate::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");

    let auth = engine
        .authorize(
            &realm_id,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                state: "csrf-state".to_string(),
                response_type: "code".to_string(),
                scope: "openid".to_string(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                user_id: user.id().clone(),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let tokens = engine
        .exchange_authorization_code(
            &realm_id,
            &crate::identity::oidc::TokenExchangeRequest {
                code: auth.code().to_string(),
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange");

    let rotated = engine
        .refresh_tokens(&realm_id, tokens.refresh_token(), None, None)
        .expect("refresh before consent revocation must work");

    engine
        .revoke_consent(
            &realm_id,
            user.id(),
            client.client_id(),
            &crate::audit::Actor::User(user.id().clone()),
        )
        .expect("revoke consent");

    let after = engine.refresh_tokens(&realm_id, rotated.refresh_token(), None, None);
    assert!(
        after.is_err(),
        "the user revoked this application's consent; its refresh chain must be \
         dead, but the grant kept rotating"
    );
}

struct SessionWriteFailStorage {
    inner: Arc<dyn StorageEngine>,
    armed: AtomicBool,
    refused: Mutex<Vec<Vec<u8>>>,
}

impl SessionWriteFailStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            armed: AtomicBool::new(false),
            refused: Mutex::new(Vec::new()),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
    }

    fn refuses(&self, key: &[u8]) -> bool {
        self.armed.load(Ordering::Acquire) && key.starts_with(b"ses:id:")
    }

    fn refuse(&self, key: &[u8]) -> StorageError {
        self.refused.lock().unwrap().push(key.to_vec());
        StorageError::Io(std::io::Error::other("injected session write failure"))
    }

    fn refused_count(&self) -> usize {
        self.refused.lock().unwrap().len()
    }
}

impl StorageEngine for SessionWriteFailStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        if self.refuses(key) {
            return Err(self.refuse(key));
        }
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        if let Some((key, _)) = entries.iter().find(|(k, _)| self.refuses(k)) {
            return Err(self.refuse(key));
        }
        self.inner.put_batch(realm_id, entries)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        if let Some((key, _)) = puts.iter().find(|(k, _)| self.refuses(k)) {
            return Err(self.refuse(key));
        }
        self.inner
            .enqueue_write_batch_if(realm_id, conditions, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn revoking_an_access_token_fails_when_the_session_write_fails() {
    use crate::identity::oidc::TokenRevocationRequest;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let real =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let failing = Arc::new(SessionWriteFailStorage::new(real));
    let storage = Arc::clone(&failing) as Arc<dyn StorageEngine>;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    engine
        .revoke_presented_token(
            &realm_id,
            &TokenRevocationRequest {
                token: tokens.access_token().to_string(),
                token_type_hint: None,
                revoking_client_id: None,
            },
        )
        .expect("an unarmed revocation must succeed");

    let session2 = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("second session");
    let tokens2 = engine
        .issue_tokens(&realm_id, user.id(), session2.id())
        .expect("issue tokens");

    failing.arm();
    let result = engine.revoke_presented_token(
        &realm_id,
        &TokenRevocationRequest {
            token: tokens2.access_token().to_string(),
            token_type_hint: None,
            revoking_client_id: None,
        },
    );
    assert!(
        result.is_err(),
        "a revocation whose session write failed must not report success"
    );
    assert!(
        failing.refused_count() > 0,
        "the fault must actually have fired, or the assertion above is vacuous"
    );
}

#[test]
fn disabling_a_user_fails_when_the_session_revocation_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let real =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let failing = Arc::new(SessionWriteFailStorage::new(real));
    let storage = Arc::clone(&failing) as Arc<dyn StorageEngine>;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    failing.arm();

    let result = engine.update_user(
        &realm_id,
        user.id(),
        &UpdateUserRequest {
            status: Some(crate::identity::types::UserStatus::Disabled),
            ..Default::default()
        },
    );

    assert!(
        failing.refused_count() > 0,
        "the double never refused a session write; the test would prove nothing"
    );
    assert!(
        result.is_err(),
        "the session revocation that enforces a disable failed, so update_user \
         must report the disable it did not achieve — it returned Ok"
    );
    assert_eq!(
        engine
            .get_user(&realm_id, user.id())
            .expect("get user")
            .map(|u| u.status()),
        Some(crate::identity::types::UserStatus::Active),
        "a disable that failed stores no part of itself"
    );

    failing.disarm();
    assert!(
        engine
            .refresh_tokens(&realm_id, tokens.refresh_token(), None, None)
            .is_ok(),
        "sanity: the injected failure did leave the session usable, so the \
         reported success would have been a lie"
    );
}

struct OneKeyWriteFailStorage {
    inner: Arc<dyn StorageEngine>,
    needle: Mutex<Option<Vec<u8>>>,
    delete_needle: Mutex<Option<Vec<u8>>>,
}

impl OneKeyWriteFailStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            needle: Mutex::new(None),
            delete_needle: Mutex::new(None),
        }
    }

    fn arm_delete(&self, key: &[u8]) {
        self.delete_needle.lock().unwrap().replace(key.to_vec());
    }

    fn refuses_delete(&self, key: &[u8]) -> bool {
        self.delete_needle
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|n| n == key)
    }

    fn arm(&self, key: &[u8]) {
        self.needle.lock().unwrap().replace(key.to_vec());
    }

    fn refuses(&self, key: &[u8]) -> bool {
        self.needle
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|n| n == key)
    }
}

impl StorageEngine for OneKeyWriteFailStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        if self.refuses_delete(key) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected delete failure",
            )));
        }
        self.inner.delete(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        if self.refuses(key) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected eviction failure",
            )));
        }
        self.inner.put(realm_id, key, value)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        if entries.iter().any(|(k, _)| self.refuses(k)) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected eviction failure",
            )));
        }
        self.inner.put_batch(realm_id, entries)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn session_limit_eviction_that_fails_refuses_the_new_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let real =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let failing = Arc::new(OneKeyWriteFailStorage::new(real));
    let storage = Arc::clone(&failing) as Arc<dyn StorageEngine>;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("evict-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                max_concurrent_sessions: Some(1),
                session_over_limit_policy: SessionLimitPolicy::EvictOldest,
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm_id);

    let first = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("the first session is under the limit");

    let second = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("an unarmed eviction must admit the new session");
    assert!(
        engine
            .get_session(&realm_id, first.id())
            .expect("lookup")
            .is_none(),
        "sanity: the control run must actually have evicted the first session"
    );

    failing.arm(format!("ses:id:{}", second.id().as_uuid()).as_bytes());
    let third = engine.create_session(&realm_id, user.id(), &SessionContext::default());

    assert!(
        matches!(third, Err(IdentityError::SessionLimitExceeded { .. })),
        "an eviction that failed does not make room; admitting the new session \
         takes the realm over max_concurrent_sessions while the audit log says \
         the limit was enforced. Got: {third:?}"
    );
    assert!(
        engine
            .get_session(&realm_id, second.id())
            .expect("lookup")
            .is_some(),
        "sanity: the injected failure did leave the older session live, so \
         admitting a new one really would have exceeded the limit"
    );
}

#[test]
fn a_device_code_that_cannot_be_consumed_does_not_mint_tokens() {
    use crate::identity::oidc::{DeviceAuthorizationRequest, RegisterClientRequest};

    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let real =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let failing = Arc::new(OneKeyWriteFailStorage::new(real));
    let storage = Arc::clone(&failing) as Arc<dyn StorageEngine>;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "device-client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let issue = |engine: &EmbeddedIdentityEngine| {
        let resp = engine
            .device_authorize(
                &realm_id,
                &DeviceAuthorizationRequest {
                    client_id: client.client_id().clone(),
                    scope: Some("openid".to_string()),
                    resource: None,
                },
            )
            .expect("device authorize");
        engine
            .approve_device(&realm_id, &resp.user_code, user.id())
            .expect("approve device");
        resp.device_code
    };

    let good = issue(&engine);
    engine
        .poll_device_token(&realm_id, &good, client.client_id(), None, None)
        .expect("an unarmed approved device code must redeem");

    let doomed = issue(&engine);
    let hash = EmbeddedIdentityEngine::sha256_hex(doomed.as_bytes());
    failing.arm_delete(&keys::encode_device_code(&hash));

    let result = engine.poll_device_token(&realm_id, &doomed, client.client_id(), None, None);
    assert!(
        result.is_err(),
        "a device code that could not be consumed must not mint a token pair — \
         returning one hands the caller a live session over a code that is \
         still redeemable. Got: {result:?}"
    );
}

pub(super) fn commit_stale_rotation(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    session_id: &SessionId,
    refresh: &str,
    stale: &StoredGrantFamily,
) -> Result<RotationCommit, IdentityError> {
    let exp = crate::identity::tokens::decode_claims_unverified(refresh)
        .expect("decode refresh")
        .exp;
    let mut written_back = stale.clone();
    written_back.current_refresh_hash = "rotated-after-the-revocation".to_string();
    engine.commit_refresh_rotation(
        realm_id,
        session_id,
        &keys::encode_consumed_refresh(&EmbeddedIdentityEngine::sha256_hex(refresh.as_bytes())),
        crate::core::Timestamp::from_micros(exp.saturating_mul(1_000_000)),
        &(
            keys::encode_grant_family(&stale.family_id),
            serde_json::to_vec(&written_back).expect("encode family"),
        ),
    )
}

#[test]
fn a_rotation_commit_after_its_session_was_revoked_writes_nothing() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (_user, session_id, refresh, fid) = seed_family(&engine, &realm_id);
    let stale = load_family(&engine, &realm_id, &fid).expect("family");

    engine
        .revoke_session(&realm_id, &session_id)
        .expect("revoke session");
    let commit = commit_stale_rotation(&engine, &realm_id, &session_id, &refresh, &stale);

    assert!(
        matches!(commit, Err(IdentityError::SessionNotFound)),
        "a rotation that read the family before its session was revoked must be refused \
         at commit by the session re-check, not by any other defense"
    );
    let family = load_family(&engine, &realm_id, &fid).expect("family still stored");
    assert!(family.revoked, "the refused commit wrote family {fid} back");
    assert_eq!(family.current_refresh_hash, stale.current_refresh_hash);
}

#[test]
fn a_rotation_commit_after_its_family_was_revoked_finds_the_token_spent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (_user, session_id, refresh, fid) = seed_family(&engine, &realm_id);
    let stale = load_family(&engine, &realm_id, &fid).expect("family");

    engine
        .revoke_family(&realm_id, &fid)
        .expect("revoke family");
    let commit = commit_stale_rotation(&engine, &realm_id, &session_id, &refresh, &stale);

    assert!(
        matches!(commit, Ok(RotationCommit::AlreadyClaimed)),
        "revoking a grant family must spend its current refresh token, so that a rotation \
         that read the family before the revocation cannot commit"
    );
    let family = load_family(&engine, &realm_id, &fid).expect("family still stored");
    assert_eq!(
        family.current_refresh_hash, stale.current_refresh_hash,
        "the refused commit wrote family {fid} back"
    );
}

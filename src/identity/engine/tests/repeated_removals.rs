use super::*;

use crate::identity::oidc::{ApplicationStatus, UpdateClientRequest};
use crate::identity::types::StoredDelegationGrant;
use crate::identity::{ConsentGrant, ConsentKey, ConsentSurface};
use crate::storage::wal::SyncMode;

struct Fixture {
    _dir: tempfile::TempDir,
    storage: Arc<EmbeddedStorageEngine>,
    engine: EmbeddedIdentityEngine,
    realm: RealmId,
}

fn setup() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(START))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&shared),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let engine = EmbeddedIdentityEngine::new(shared, clock, config, audit).expect("engine");
    let realm = create_test_realm(&engine);
    Fixture {
        _dir: dir,
        storage,
        engine,
        realm,
    }
}

impl Fixture {
    fn assert_waits_for<T: std::fmt::Debug>(
        &self,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
        repeat: impl FnOnce() -> Result<T, IdentityError>,
    ) {
        let of_the_first = self
            .storage
            .enqueue_write_batch(&self.realm, puts, deletes)
            .expect("the first removal is in the log queue");
        drop(of_the_first);
        let synced = self.storage.wal_sync_count();

        repeat().expect("a repeated removal is a success");

        assert_eq!(
            self.storage.wal_sync_count(),
            synced + 1,
            "the answer must wait until the first removal is synced"
        );
    }
}

#[test]
fn a_repeated_revoke_of_a_delegation_waits_until_the_first_one_is_durable() {
    let f = setup();
    let mut grant = StoredDelegationGrant {
        delegation_id: "d1".to_string(),
        actor_sub: "client_a".to_string(),
        user_sub: "user_u".to_string(),
        granted_scope: "openid".to_string(),
        created_at: Timestamp::from_micros(START),
        expires_at: Timestamp::from_micros(START + 3_600_000_000),
        revoked: false,
        token_jti: "jti".to_string(),
        parent_token_jti: None,
        parent_token_expires_at: None,
    };
    f.engine
        .store_delegation_grant_inner(&f.realm, &grant)
        .expect("store");
    grant.revoked = true;
    let revoked = (
        keys::encode_delegation_grant("d1"),
        serde_json::to_vec(&grant).expect("serialize"),
    );

    f.assert_waits_for(&[revoked], &[], || {
        f.engine.revoke_delegation_grant(&f.realm, "d1", "user_u")
    });
}

#[test]
fn a_repeated_archiving_of_a_client_waits_until_the_first_one_is_durable() {
    let f = setup();
    let client = f
        .engine
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "app".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                ..Default::default()
            },
        )
        .expect("register");
    let archive = UpdateClientRequest {
        status: Some(ApplicationStatus::Archived),
        ..UpdateClientRequest::default()
    };
    let key = keys::encode_oauth_client(client.client_id());
    let stored = f.storage.get(&f.realm, &key).expect("get").expect("row");
    let mut archived: OAuthClient = serde_json::from_slice(&stored).expect("client");
    archived.set_status(ApplicationStatus::Archived);
    let row = (key, serde_json::to_vec(&archived).expect("serialize"));

    f.assert_waits_for(&[row], &[], || {
        f.engine
            .update_client(&f.realm, client.client_id(), &archive)
    });
}

#[test]
fn a_repeated_removal_of_all_consents_waits_until_the_first_one_is_durable() {
    let f = setup();
    let user = create_test_user(&f.engine, &f.realm);
    let client = f
        .engine
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "app".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                ..Default::default()
            },
        )
        .expect("register");
    let key = ConsentKey {
        user_id: user.id().clone(),
        client_id: client.client_id().clone(),
        org_id: None,
        resource: None,
    };
    let row = keys::encode_consent_key(&key);
    f.engine
        .grant_consent(
            &f.realm,
            &ConsentGrant {
                key,
                scopes: vec!["openid".to_string()],
                via: ConsentSurface::Web,
            },
        )
        .expect("consent");

    f.assert_waits_for(&[], &[row], || {
        f.engine.revoke_all_consents_for_user(&f.realm, user.id())
    });
}

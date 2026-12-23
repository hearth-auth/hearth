use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, SessionId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError, OrganizationRole,
    SessionContext, TokenRevocationRequest, UpdateUserRequest, UserStatus,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

const FAMILY_ROW: &str = "oauth:family:";

struct Rig {
    engine: Arc<EmbeddedIdentityEngine>,
    storage: Arc<HookedStorage>,
    realm: RealmId,
    user: UserId,
    _dir: tempfile::TempDir,
}

struct SignIn {
    session: SessionId,
    refresh_token: String,
}

fn rows_in(storage: &HookedStorage, realm: &RealmId, prefix: &str) -> Vec<(String, String)> {
    let mut end = prefix.as_bytes().to_vec();
    end.push(0xff);
    storage
        .scan(realm, prefix.as_bytes(), &end)
        .expect("scan")
        .into_iter()
        .map(|row| {
            (
                String::from_utf8_lossy(&row.key).into_owned(),
                String::from_utf8_lossy(&row.value).into_owned(),
            )
        })
        .collect()
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage");
        let storage = Arc::new(HookedStorage::new(Arc::new(store)));
        let shared: Arc<dyn StorageEngine> = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = EmbeddedAuditEngine::new(Arc::clone(&shared), Arc::clone(&clock));
        let config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit: Arc<dyn AuditEngine> = Arc::new(audit);
        let engine = EmbeddedIdentityEngine::new(shared, clock, config, audit).expect("engine");
        let realm = CreateRealmRequest {
            name: "deletion".to_string(),
            config: None,
        };
        let realm = engine.create_realm(&realm).expect("realm").id().clone();
        let user = CreateUserRequest {
            email: "a@example.com".to_string(),
            display_name: "A".to_string(),
            ..CreateUserRequest::default()
        };
        let user = engine
            .create_user(&realm, &user)
            .expect("user")
            .id()
            .clone();
        Self {
            engine: Arc::new(engine),
            storage,
            realm,
            user,
            _dir: dir,
        }
    }

    fn sign_in(&self) -> SignIn {
        let session = self
            .engine
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("session");
        let tokens = self
            .engine
            .issue_tokens(&self.realm, &self.user, session.id())
            .expect("tokens");
        SignIn {
            session: session.id().clone(),
            refresh_token: tokens.refresh_token().to_string(),
        }
    }

    fn rows(&self, prefix: &str) -> Vec<(String, String)> {
        rows_in(&self.storage, &self.realm, prefix)
    }

    fn live_families(&self) -> usize {
        let live = |row: &&(String, String)| row.1.contains("\"revoked\":false");
        self.rows(FAMILY_ROW).iter().filter(live).count()
    }
}

#[test]
fn a_deleted_user_leaves_no_row_behind() {
    let rig = Rig::new();
    let (engine, realm, user) = (&rig.engine, &rig.realm, &rig.user);
    for word in ["first-Horse-7-battery", "second-Horse-8-battery"] {
        let password = CleartextPassword::from_string(word.to_string());
        engine
            .set_password(realm, user, &password)
            .expect("password");
    }
    let wrong = CleartextPassword::from_string("wrong-Horse-9-battery".to_string());
    assert!(matches!(
        engine.verify_password(realm, user, &wrong),
        Ok(false) | Err(IdentityError::InvalidCredential { .. })
    ));
    let organization = CreateOrganizationRequest {
        name: "Org".to_string(),
        slug: "org".to_string(),
        ..CreateOrganizationRequest::default()
    };
    let organization = engine
        .create_organization(realm, &organization)
        .expect("organization");
    engine
        .add_member(realm, organization.id(), user, OrganizationRole::Member)
        .expect("member");
    let first = rig.sign_in();
    let second = rig.sign_in();
    let rotated = engine
        .refresh_tokens(realm, &second.refresh_token, None, None)
        .expect("refresh");
    engine
        .revoke_session(realm, &first.session)
        .expect("revoke");
    let mut families = rig.rows(FAMILY_ROW);
    assert_eq!(families.len(), 2);

    engine.delete_user(realm, user).expect("delete");

    let mut names = vec![
        user.as_uuid().to_string(),
        first.session.as_uuid().to_string(),
        second.session.as_uuid().to_string(),
    ];
    names.extend(
        families
            .drain(..)
            .map(|(key, _)| key[FAMILY_ROW.len()..].to_string()),
    );
    let mut left = rig.rows("");
    left.retain(|(key, value)| {
        !key.starts_with("audit:") && names.iter().any(|n| key.contains(n) || value.contains(n))
    });
    assert_eq!(left, Vec::new(), "rows that still name the deleted user");
    let refresh = engine.refresh_tokens(realm, rotated.refresh_token(), None, None);
    assert!(
        matches!(refresh, Err(IdentityError::InvalidToken)),
        "{refresh:?}"
    );
}

#[test]
fn a_revocation_that_could_not_end_a_grant_says_so_and_can_be_repeated() {
    let rig = Rig::new();
    let signed_in = rig.sign_in();

    rig.storage.refuse_next_write(FAMILY_ROW);
    let refused = rig.engine.revoke_session(&rig.realm, &signed_in.session);
    rig.storage.assert_hook_ran();
    assert!(
        matches!(refused, Err(IdentityError::Storage(_))),
        "{refused:?}"
    );
    assert_eq!(rig.live_families(), 1);
    assert_eq!(
        rig.rows("oauth:family-revoked:"),
        Vec::new(),
        "a refused revocation leaves nothing half done"
    );

    rig.engine
        .revoke_session(&rig.realm, &signed_in.session)
        .expect("repeat");
    assert_eq!(rig.live_families(), 0);
}

#[test]
fn a_grant_that_could_not_be_ended_does_not_keep_the_others_alive() {
    let rig = Rig::new();
    for _ in 0..3 {
        rig.sign_in();
    }
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };

    rig.storage.refuse_next_write(FAMILY_ROW);
    let refused = rig.engine.update_user(&rig.realm, &rig.user, &disable);
    rig.storage.assert_hook_ran();
    assert!(
        matches!(refused, Err(IdentityError::Storage(_))),
        "{refused:?}"
    );
    assert_eq!(rig.live_families(), 1);
}

#[test]
fn a_revocation_during_a_refresh_spends_the_newest_token() {
    let rig = Rig::new();
    let signed_in = rig.sign_in();
    let engine = Arc::clone(&rig.engine);
    let storage = Arc::clone(&rig.storage);
    let (realm, first) = (rig.realm.clone(), signed_in.refresh_token.clone());
    let (sender, newest) = std::sync::mpsc::channel();
    rig.storage
        .before_next_write("oauth:family-revoked:", move || {
            engine
                .refresh_tokens(&realm, &first, None, None)
                .expect("the refresh is first");
            let row = rows_in(&storage, &realm, FAMILY_ROW).remove(0).1;
            sender.send(row).expect("send");
        });

    let revocation = TokenRevocationRequest {
        token: signed_in.refresh_token,
        token_type_hint: Some("refresh_token".to_string()),
        revoking_client_id: None,
    };
    rig.engine
        .revoke_token(&rig.realm, &revocation)
        .expect("revoke");
    rig.storage.assert_hook_ran();

    let refreshed = newest.recv().expect("the row after the refresh");
    let revoked = refreshed.replace("\"revoked\":false", "\"revoked\":true");
    assert_ne!(refreshed, revoked);
    assert_eq!(rig.rows(FAMILY_ROW)[0].1, revoked);
}

#[test]
fn a_lost_audit_event_does_not_hide_a_grant_that_could_not_be_ended() {
    let rig = Rig::new();
    let signed_in = rig.sign_in();

    rig.storage.refuse_next_write(FAMILY_ROW);
    rig.storage.refuse_next_write("audit:");
    let refused = rig.engine.revoke_session(&rig.realm, &signed_in.session);
    rig.storage.assert_hook_ran();
    assert!(
        matches!(refused, Err(IdentityError::Storage(_))),
        "{refused:?}"
    );
}

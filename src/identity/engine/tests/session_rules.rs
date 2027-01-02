use super::control_epoch::persisted_epoch;
use super::delegation_audit_required::RefusesOneAction;
use super::user_write_races::Fixture;
use super::*;

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::identity::engine::access_cut::RowChange;
use crate::identity::oidc::StoredGrantFamily;
use crate::identity::search::{SessionStatusFilter, SortDir};
use crate::identity::OperatorTokenIssuer;
use crate::storage::Precondition;

const EMAIL: &str = "someone@example.com";

fn sign_in(f: &Fixture, user: &UserId) -> Session {
    f.engine
        .create_session(&f.realm, user, &SessionContext::default())
        .expect("sign in")
}

#[test]
fn a_changed_session_goes_to_the_cache_only_while_it_is_valid() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let mut session = sign_in(&f, &user);
    let key = (f.realm.clone(), session.id().clone());
    let cached = || f.engine.session_cache.load().contains_key(&key);

    f.engine.session_cache_invalidate(&f.realm, session.id());
    assert!(!cached());
    f.engine.recache_session(&f.realm, &session);
    assert!(cached(), "a valid session is cached");

    session.revoke();
    f.engine.recache_session(&f.realm, &session);
    assert!(!cached(), "a revoked session leaves the cache");
}

#[test]
fn forgetting_sessions_tells_the_other_nodes_when_there_were_some() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let session = sign_in(&f, &user);
    let before = persisted_epoch(&f.engine);
    f.engine.forget_cached_sessions(&f.realm, &[]);
    assert_eq!(persisted_epoch(&f.engine), before);
    f.engine.forget_cached_sessions(&f.realm, &[session]);
    assert_eq!(persisted_epoch(&f.engine), before + 1);
}

#[test]
fn a_session_that_ends_at_this_moment_is_listed_as_expired() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let session = sign_in(&f, &user);
    let left = session.expires_at().as_micros() - f.clock.now().as_micros();
    let listed = |status| {
        f.engine
            .walk_created_index(&f.realm, SortDir::Asc, None, status, 10, 10)
            .expect("walk")
            .sessions
            .len()
    };
    f.clock.advance(left - 1);
    assert_eq!(listed(SessionStatusFilter::Active), 1);
    assert_eq!(listed(SessionStatusFilter::Expired), 0);
    f.clock.advance(1);
    assert_eq!(listed(SessionStatusFilter::Active), 0);
    assert_eq!(listed(SessionStatusFilter::Expired), 1);
}

#[test]
fn the_walk_over_the_created_index_goes_on_after_a_full_batch() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let dangling: Vec<(Vec<u8>, Vec<u8>)> = (0..=i64::from(crate::core::MAX_PAGE_LIMIT))
        .map(|at| {
            let id = SessionId::generate();
            let key = keys::encode_session_created(&id, Timestamp::from_micros(at), SortDir::Asc);
            (key, Vec::new())
        })
        .collect();
    f.engine
        .storage
        .write_batch(&f.realm, &dangling, &[])
        .expect("index rows");
    let session = sign_in(&f, &user);
    let rows = dangling.len() + 1;

    let walk = f
        .engine
        .walk_created_index(
            &f.realm,
            SortDir::Asc,
            None,
            SessionStatusFilter::All,
            10,
            rows,
        )
        .expect("walk");

    assert_eq!(walk.sessions.len(), 1, "the session after {rows} rows");
    assert_eq!(walk.sessions[0].id(), session.id());
    assert!(!walk.more, "the walk saw each row");
}

#[test]
fn the_session_of_an_app_keeps_the_address_it_was_opened_from() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in(&f, &user);
    let generation = f
        .engine
        .access_generation(&f.realm, &user)
        .expect("generation");
    let app = f
        .engine
        .create_derived_session(
            &f.realm,
            &user,
            crate::identity::MfaProof::None,
            (None, crate::identity::AuthTime::default()),
            generation,
            Some(browser.id()),
            Some("192.0.2.7".to_string()),
        )
        .expect("open the app");
    let stored = f
        .engine
        .get_session(&f.realm, app.id())
        .expect("get session")
        .expect("the session exists");
    assert_eq!(stored.ip_address(), Some("192.0.2.7"));
}

#[test]
fn a_session_of_an_app_is_listed_under_the_name_of_the_app() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in(&f, &user);
    let names = || {
        f.engine
            .names_of_opened_apps(&f.realm, &user)
            .expect("names of the apps")
    };
    let generation = f
        .engine
        .access_generation(&f.realm, &user)
        .expect("generation");
    let app = f
        .engine
        .create_derived_session(
            &f.realm,
            &user,
            crate::identity::MfaProof::None,
            (None, crate::identity::AuthTime::default()),
            generation,
            Some(browser.id()),
            None,
        )
        .expect("open the app");
    assert!(names().is_empty(), "no app is known for the session yet");

    let client = f
        .engine
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "Team Calendar".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                ..Default::default()
            },
        )
        .expect("client");
    let family = StoredGrantFamily {
        family_id: "family-1".to_string(),
        current_refresh_hash: String::new(),
        session_id: app.id().clone(),
        realm_id: f.realm.clone(),
        revoked: false,
        created_at: f.clock.now(),
        expires_at: app.expires_at(),
        client_id: Some(client.client_id().clone()),
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };
    let rows = [
        (
            keys::encode_grant_family(&family.family_id),
            serde_json::to_vec(&family).expect("family row"),
        ),
        (
            keys::encode_session_grant_family(app.id(), &family.family_id),
            Vec::new(),
        ),
    ];
    f.engine
        .storage
        .write_batch(&f.realm, &rows, &[])
        .expect("grant of the app");
    let expected = HashMap::from([(app.id().clone(), "Team Calendar".to_string())]);
    assert_eq!(names(), expected);
}

#[test]
fn a_sign_in_repeats_a_refused_write_and_gives_up_after_the_third() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let refusals = &f.storage.conditional_writes_to_refuse;

    refusals.store(2, Ordering::SeqCst);
    sign_in(&f, &user);
    assert_eq!(refusals.load(Ordering::SeqCst), 0);

    refusals.store(3, Ordering::SeqCst);
    let refused = f
        .engine
        .create_session(&f.realm, &user, &SessionContext::default());
    assert!(matches!(refused, Err(IdentityError::Storage(_))));
    assert_eq!(refusals.load(Ordering::SeqCst), 0);
}

#[test]
fn a_browser_is_one_of_its_own_sessions_once() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in(&f, &user).id().clone();
    let ids = |browser: &SessionId| {
        f.engine
            .session_ids_of_browser(&f.realm, browser)
            .expect("sessions of the browser")
    };
    assert_eq!(
        ids(&browser),
        std::slice::from_ref(&browser),
        "its row is stored"
    );
    let without_a_row = SessionId::generate();
    assert_eq!(ids(&without_a_row), std::slice::from_ref(&without_a_row));
}

#[test]
fn a_renewal_is_written_only_over_the_sign_in_that_it_read() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let old = sign_in(&f, &user);
    let renewal = f
        .engine
        .renewal_of(&f.realm, &user, Some(&(old.id().clone(), f.realm.clone())))
        .expect("renewal")
        .expect("the old sign-in is current");
    let row = f
        .engine
        .row_as_seen(&f.realm, keys::encode_session_id(old.id()))
        .expect("row");
    assert_eq!(renewal.change.conditions, [row]);
}

#[test]
fn a_late_audit_event_of_the_first_sessions_does_not_stop_the_repeat_for_the_others() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(RefusesOneAction {
        inner: Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )),
        action: AuditAction::SessionRevoked,
    });
    let engine = EmbeddedIdentityEngine::new(storage, clock, IdentityConfig::default(), audit)
        .expect("engine");
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("sign in");
    let more_than_one_write = vec![session; 501];
    assert!(
        engine
            .end_sessions(&realm, &more_than_one_write[..1])
            .expect("the session ends")
            .finish()
            .is_err_and(|e| e.change_is_done()),
        "the event of a session that ended is missing"
    );

    let row_that_exists = Precondition::absent(keys::encode_user_id(user.id()));
    let change = RowChange {
        conditions: vec![row_that_exists],
        ..RowChange::default()
    };
    let written = engine
        .write_and_end_sessions(&realm, more_than_one_write, change)
        .expect("no step failed");
    assert!(written.is_none(), "the caller repeats the write");
}

#[test]
fn a_change_of_nothing_writes_nothing_while_the_user_is_signed_in() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    sign_in(&f, &user);
    let refusals = &f.storage.conditional_writes_to_refuse;
    refusals.store(1, Ordering::SeqCst);
    let (before, after) = f
        .engine
        .modify_user_and(&f.realm, &user, |_| Ok(()), |_, _| Ok(RowChange::default()))
        .expect("no step failed")
        .expect("the user exists")
        .finish()
        .expect("nothing is late");
    assert_eq!(before, after);
    assert_eq!(refusals.load(Ordering::SeqCst), 1, "no write was tried");
}

#[test]
fn a_browser_that_calls_itself_the_server_does_not_hold_a_token_of_the_server() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let context = SessionContext {
        user_agent_raw: Some(OperatorTokenIssuer::HostCli.issued_via().to_string()),
        ..SessionContext::default()
    };
    let session = f
        .engine
        .create_session(&f.realm, &user, &context)
        .expect("sign in");
    assert!(!session.is_of_a_token_made_on_the_server());
}

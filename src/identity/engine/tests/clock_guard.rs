use super::expired_rows::Follower;
use super::*;

use std::time::Duration;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::cluster::ReplicatedWriteObserver;
use crate::identity::clock_guard::{ClockGuard, PAUSE};
use crate::identity::realm_rounds::sweep_all_realms;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
const START: i64 = 2_000_000_000;

struct Host {
    _dir: tempfile::TempDir,
    engine: Arc<EmbeddedIdentityEngine>,
    audit: Arc<EmbeddedAuditEngine>,
    clock: Arc<FakeClock>,
}

impl Host {
    fn new() -> Self {
        let (dir, engine, clock, audit) = setup_engine_with_audit();
        let host = Self {
            _dir: dir,
            engine: Arc::new(engine),
            audit,
            clock,
        };
        host.set_clock(START);
        host
    }

    fn set_clock(&self, secs: i64) {
        self.clock
            .advance(secs * SECOND - self.clock.now().as_micros());
    }

    fn start(&self) -> ClockGuard {
        ClockGuard::new(
            Arc::clone(&self.engine.storage),
            Arc::clone(&self.engine) as Arc<dyn IdentityEngine>,
            Arc::clone(&self.audit) as Arc<dyn AuditEngine>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
    }

    fn event(&self, realm: &RealmId) {
        let event = CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u".to_string(),
            metadata: None,
        };
        self.audit.append(&event).expect("append");
    }

    fn stored_time(&self) -> Option<Vec<u8>> {
        let key = keys::cleanup_time_key();
        let row = self.engine.storage.get(&RealmId::system(), &key);
        row.expect("read").map(|row| row[..8].to_vec())
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_with_a_clock_far_ahead_pauses_for_a_day() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    let known = host.stored_time();

    host.set_clock(START + 100 * DAY);
    let ahead = host.start();
    assert!(!ahead.may_delete_by_age());
    tokio::time::advance(PAUSE.saturating_sub(Duration::from_secs(1))).await;
    assert!(!ahead.may_delete_by_age());
    assert_eq!(host.stored_time(), known, "the wrong time is not stored");
    assert!(!host.start().may_delete_by_age(), "nor by the next start");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(ahead.may_delete_by_age(), "it was really switched off");
    assert!(host.start().may_delete_by_age(), "the new time is stored");
}

#[tokio::test(start_paused = true)]
async fn a_corrected_clock_ends_the_pause() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    host.set_clock(START + 100 * DAY);
    let guard = host.start();
    assert!(!guard.may_delete_by_age());
    host.set_clock(START + 60);
    assert!(guard.may_delete_by_age());
    host.set_clock(START + 100 * DAY);
    assert!(!guard.may_delete_by_age(), "a new step, a new pause");
}

#[tokio::test(start_paused = true)]
async fn a_short_stop_and_a_running_server_do_not_pause() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    host.set_clock(START + DAY - 60);
    let guard = host.start();
    assert!(guard.may_delete_by_age());
    for day in 1..5 {
        tokio::time::advance(Duration::from_secs(2 * 86_400)).await;
        host.set_clock(START + DAY - 60 + day * 2 * DAY);
        assert!(guard.may_delete_by_age(), "day {day}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_start_looks_at_the_audit_log_from_before_it() {
    let host = Host::new();
    let realm = create_test_realm(&host.engine);
    host.event(&realm);
    host.set_clock(START + 100 * DAY);
    let guard = host.start();
    host.clock.advance(SECOND);
    host.event(&realm);
    assert_eq!(host.stored_time(), None);
    assert!(!guard.may_delete_by_age());
}

#[test]
fn a_revoked_token_stays_revoked_after_a_start_with_a_clock_ahead() {
    let host = Host::new();
    let realm = create_test_realm(&host.engine);
    let user = create_test_user(&host.engine, &realm);
    let session = host
        .engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = host.engine.issue_tokens(&realm, user.id(), session.id());
    let token = tokens.expect("tokens").access_token().to_string();
    let jti = crate::identity::tokens::decode_claims_unverified(&token).expect("claims");
    let (jti, exp) = (jti.jti.expect("jti"), jti.exp);
    let row = (keys::encode_revoked_jti(&jti), exp.to_le_bytes().to_vec());
    host.engine
        .storage
        .put_batch(&realm, &[row])
        .expect("revocation");

    host.set_clock(START + 100 * DAY);
    let started = EmbeddedIdentityEngine::new(
        Arc::clone(&host.engine.storage),
        Arc::clone(&host.clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&host.audit) as Arc<dyn AuditEngine>,
    )
    .expect("start");
    host.set_clock(START + 1);
    host.engine
        .validate_token(&realm, &token)
        .expect("valid but for the revocation");
    let refused = started.validate_token(&realm, &token);
    assert!(
        matches!(refused, Err(IdentityError::InvalidToken)),
        "{refused:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn daily_restarts_after_a_long_stop_do_not_prolong_the_pause() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    let mut now = START + 3 * DAY;
    let mut hours_until_cleaned = Vec::new();
    for run in 0..4 {
        host.set_clock(now);
        let guard = host.start();
        for hour in 0..23 {
            if guard.may_delete_by_age() {
                hours_until_cleaned.push(run * 23 + hour);
            }
            tokio::time::advance(Duration::from_secs(3_600)).await;
            now += 3_600;
            host.set_clock(now);
        }
    }
    assert_eq!(hours_until_cleaned, (25..92).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn a_corrected_clock_forgets_how_long_the_pause_was() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    host.set_clock(START + 100 * DAY);
    let ahead = host.start();
    assert!(!ahead.may_delete_by_age());
    tokio::time::advance(PAUSE / 2).await;
    assert!(!ahead.may_delete_by_age());
    host.set_clock(START + 60);
    assert!(host.start().may_delete_by_age());

    host.set_clock(START + 100 * DAY);
    let ahead = host.start();
    assert!(!ahead.may_delete_by_age());
    tokio::time::advance(PAUSE.saturating_sub(Duration::from_secs(1))).await;
    assert!(!ahead.may_delete_by_age(), "a whole new pause");
}

#[test]
fn a_revocation_with_a_clock_ahead_forgets_no_other_revocation() {
    let host = Host::new();
    let realm = create_test_realm(&host.engine);
    let revoke = |id: &str, exp: i64| host.engine.insert_revoked_jti_cache(&realm, id, exp);
    let revoked = |id: &str| {
        let key = super::super::control::revoked_jti_cache_key(&realm, id);
        host.engine.revoked_jti_cache.contains_key(&key)
    };
    revoke("early", START + 900);

    host.set_clock(START + 100 * DAY);
    for n in 0..2_000 {
        revoke(&format!("ahead-{n}"), START + 101 * DAY);
    }
    host.set_clock(START + 1);

    assert!(revoked("early"), "the token is still valid");
}

#[test]
fn the_cleanup_takes_expired_revocations_out_of_memory() {
    let host = Host::new();
    let realm = create_test_realm(&host.engine);
    let other = create_test_realm(&host.engine);
    let rows = [
        (&realm, "ended", START + 900),
        (&realm, "valid", START + DAY),
        (&realm, "for ever", i64::MAX),
        (&other, "ended", START + 900),
    ];
    for (realm, id, exp) in rows {
        let row = (keys::encode_revoked_jti(id), exp.to_le_bytes().to_vec());
        let stored = host.engine.storage.put_batch(realm, &[row]);
        stored.expect("revocation");
        host.engine.insert_revoked_jti_cache(realm, id, exp);
    }

    host.set_clock(START + 1_000);
    sweep_all_realms(host.engine.as_ref());

    let in_memory = rows.map(|(realm, id, _)| {
        let key = super::super::control::revoked_jti_cache_key(realm, id);
        host.engine.revoked_jti_cache.contains_key(&key)
    });
    assert_eq!(in_memory, [false, true, true, false]);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_becomes_the_leader_with_a_clock_ahead_already_pauses() {
    let host = Host::new();
    assert!(host.start().may_delete_by_age());
    let known = host.stored_time();
    let storage = Arc::new(Follower(Arc::clone(&host.engine.storage)));
    let follower = ClockGuard::new(
        storage,
        Arc::clone(&host.engine) as Arc<dyn IdentityEngine>,
        Arc::clone(&host.audit) as Arc<dyn AuditEngine>,
        Arc::clone(&host.clock) as Arc<dyn Clock>,
    );
    assert!(follower.may_delete_by_age());

    host.set_clock(START + 100 * DAY);
    assert!(!follower.may_delete_by_age());
    host.set_clock(START + 2 * HOUR);
    assert!(follower.may_delete_by_age(), "the clock was corrected");
    assert_eq!(host.stored_time(), known, "only the leader stores the time");
}

#[test]
fn the_cleanup_forgets_the_expired_revocations_of_a_deleted_realm() {
    let host = Host::new();
    let kept = create_test_realm(&host.engine);
    let gone = create_test_realm(&host.engine);
    for realm in [&kept, &gone] {
        let exp = START + 900;
        let row = (
            keys::encode_revoked_jti("ended"),
            exp.to_le_bytes().to_vec(),
        );
        let stored = host.engine.storage.put_batch(realm, &[row]);
        stored.expect("revocation");
        host.engine.insert_revoked_jti_cache(realm, "ended", exp);
    }
    let archive = UpdateRealmRequest {
        status: Some(RealmStatus::Archived),
        ..UpdateRealmRequest::default()
    };
    host.engine.update_realm(&gone, &archive).expect("archive");
    host.engine.delete_realm(&gone).expect("delete");

    host.set_clock(START + 1_000);
    sweep_all_realms(host.engine.as_ref());

    let key = super::super::control::revoked_jti_cache_key(&gone, "ended");
    assert!(!host.engine.revoked_jti_cache.contains_key(&key));
}

#[test]
fn a_follower_forgets_only_the_revocations_that_the_leader_deleted() {
    let host = Host::new();
    let realm = create_test_realm(&host.engine);
    let follower = EmbeddedIdentityEngine::new(
        Arc::new(Follower(Arc::clone(&host.engine.storage))),
        Arc::clone(&host.clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&host.audit) as Arc<dyn AuditEngine>,
    )
    .expect("follower");
    let rows: Vec<_> = (0..200)
        .map(|n| keys::encode_revoked_jti(&format!("ended-{n}")))
        .collect();
    let exp = (START + 900).to_le_bytes();
    for row in &rows {
        host.engine.storage.put(&realm, row, &exp).expect("row");
        follower.on_replicated_put(&realm, row, &exp);
    }
    let held = || {
        let ids = (0..200).map(|n| format!("ended-{n}"));
        ids.map(|id| super::super::control::revoked_jti_cache_key(&realm, &id))
            .filter(|key| follower.revoked_jti_cache.contains_key(key))
            .count()
    };

    for row in &rows[..50] {
        follower.on_replicated_delete(&realm, row);
    }
    assert_eq!(held(), 150);

    host.set_clock(START + 1_000);
    sweep_all_realms(&follower);
    assert_eq!(held(), 150, "the clock of a follower can be wrong");
    let last = host.engine.storage.get(&realm, &rows[199]).expect("get");
    assert_ne!(last, None, "only the leader deletes the shared rows");
}

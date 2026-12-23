use super::*;

use crate::audit::{acting_as, Actor, AuditContext, AuditEvent, AuditQuery};
use crate::core::CidrPolicy;
use crate::identity::engine::failed_sign_ins::RECORDED_PER_WINDOW;
use crate::identity::webauthn::CompleteAuthenticationParams;
use crate::identity::{MfaProof, SessionContext, SignInMethod};

fn events(audit: &EmbeddedAuditEngine, realm: &RealmId, action: AuditAction) -> Vec<AuditEvent> {
    audit
        .query(&AuditQuery {
            action: Some(action),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("audit query")
}

fn last(audit: &EmbeddedAuditEngine, realm: &RealmId, action: AuditAction) -> serde_json::Value {
    let newest = events(audit, realm, action)
        .into_iter()
        .max_by_key(|e| e.timestamp)
        .expect("an event");
    newest.metadata.expect("details")
}

fn from_address<T>(call: impl FnOnce() -> T) -> T {
    #[derive(serde::Serialize)]
    struct Address {
        ip: &'static str,
    }
    let who = AuditContext {
        actor: Actor::Anonymous,
        metadata: Some(crate::audit::AuditMetadata::of(&Address {
            ip: "192.0.2.7",
        })),
    };
    acting_as(Some(who), call)
}

#[test]
fn every_way_to_sign_in_records_a_failed_attempt_with_its_method_and_address() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let wrong = CleartextPassword::new(b"not-the-password".to_vec());
    let attempts: [(&str, &dyn Fn()); 4] = [
        ("password", &|| {
            let _ = engine.verify_password(&realm, user.id(), &wrong);
        }),
        ("passkey", &|| {
            let params = CompleteAuthenticationParams {
                credential_id: b"id",
                client_data_json: b"{}",
                authenticator_data: b"",
                signature: b"",
                user_handle: None,
                origin: "https://auth.example.com",
            };
            engine
                .complete_webauthn_authentication(&realm, params)
                .expect_err("an empty answer is refused");
        }),
        ("email_link", &|| {
            engine
                .validate_magic_link(&realm, "no-such-token")
                .expect_err("an unknown link is refused");
        }),
        ("email_code", &|| {
            engine.record_second_factor_failure(&realm, user.id());
        }),
    ];
    for (n, (method, attempt)) in attempts.into_iter().enumerate() {
        clock.advance(1_000);
        from_address(attempt);
        assert_eq!(
            events(&audit, &realm, AuditAction::LoginFailed).len(),
            n + 1,
            "{method} writes one event"
        );
        let details = last(&audit, &realm, AuditAction::LoginFailed);
        let seen = details.get("method").or_else(|| details.get("factor"));
        assert_eq!(seen.and_then(|m| m.as_str()), Some(method));
        assert_eq!(details["ip"], "192.0.2.7", "{method}");
    }
}

#[test]
fn a_session_records_how_the_user_signed_in_or_why_the_network_policy_refused() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "office".to_string(),
            config: Some(RealmConfig {
                cidr_policy: Some(CidrPolicy {
                    deny: vec!["198.51.100.0/24".to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm);
    let context = |ip: &str| SessionContext {
        ip_address: Some(ip.to_string()),
        sign_in: SignInMethod::Password,
        mfa_proof: MfaProof::EmailOtp,
        ..Default::default()
    };
    engine
        .create_session(&realm, user.id(), &context("192.0.2.7"))
        .expect("session");
    let created = last(&audit, &realm, AuditAction::SessionCreated);
    assert_eq!(created["method"], "password");
    assert_eq!(created["second_factor"], "email_code");

    engine
        .create_session(&realm, user.id(), &context("198.51.100.9"))
        .expect_err("the network policy refuses this address");
    let refused = last(&audit, &realm, AuditAction::LoginFailed);
    assert_eq!(refused["reason"], "network_policy");
    assert_eq!(refused["method"], "password");
    assert_eq!(refused["ip"], "198.51.100.9");
}

#[test]
fn a_flood_of_failed_sign_ins_is_counted_and_not_all_recorded() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let other = engine
        .create_realm(&CreateRealmRequest {
            name: "quiet".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm);
    let limit = usize::try_from(RECORDED_PER_WINDOW).expect("limit");
    for _ in 0..limit + 4 {
        engine.record_failed_sign_in(&realm, "password", "unknown_account");
    }
    let wrong = CleartextPassword::new(b"not-the-password".to_vec());
    let _ = engine.verify_password(&realm, user.id(), &wrong);
    let count = |realm: &RealmId| {
        let query = AuditQuery {
            action: Some(AuditAction::LoginFailed),
            limit: None,
            ..AuditQuery::for_realm(realm.clone())
        };
        audit.query(&query).expect("audit query").len()
    };
    assert_eq!(
        count(&realm),
        limit,
        "a known and an unknown account share one limit"
    );
    engine.record_failed_sign_in(&other, "password", "unknown_account");
    assert_eq!(count(&other), 1, "another realm has its own limit");

    clock.advance(601 * 1_000_000);
    engine.record_failed_sign_in(&realm, "password", "unknown_account");
    let next = last(&audit, &realm, AuditAction::LoginFailed);
    assert_eq!(next["not_recorded"], 5);
    clock.advance(1);
    engine.record_failed_sign_in(&realm, "password", "unknown_account");
    let after = last(&audit, &realm, AuditAction::LoginFailed);
    assert!(
        after.get("not_recorded").is_none(),
        "reported once: {after}"
    );
}

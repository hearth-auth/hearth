use super::*;

use crate::audit::{acting_as, Actor, AuditContext, AuditEvent, AuditQuery, CreateAuditEvent};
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
fn a_right_proof_for_a_closed_account_is_one_refused_sign_in() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    for (status, reason) in [
        (UserStatus::Disabled, "account_disabled"),
        (UserStatus::PendingVerification, "account_unverified"),
    ] {
        for (n, (sign_in, mfa_proof, method)) in [
            (SignInMethod::Password, MfaProof::None, Some("password")),
            (SignInMethod::Passkey, MfaProof::None, Some("passkey")),
            (
                SignInMethod::Federated,
                MfaProof::Proved,
                Some("federation"),
            ),
            (SignInMethod::Federated, MfaProof::None, None),
            (SignInMethod::Unknown, MfaProof::None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let realm = engine
                .create_realm(&CreateRealmRequest {
                    name: format!("r{n}-{}", reason.replace('_', "-")),
                    config: None,
                })
                .expect("realm")
                .id()
                .clone();
            let user = create_test_user(&engine, &realm);
            let update = UpdateUserRequest {
                status: Some(status),
                ..Default::default()
            };
            engine
                .update_user(&realm, user.id(), &update)
                .expect("close the account");
            let context = SessionContext {
                ip_address: Some("192.0.2.7".to_string()),
                sign_in,
                mfa_proof,
                ..Default::default()
            };
            engine
                .create_session(&realm, user.id(), &context)
                .expect_err("a closed account gets no session");
            let Some(method) = method else {
                let recorded = events(&audit, &realm, AuditAction::LoginFailed);
                assert_eq!(recorded, [], "the page of the provider records {sign_in:?}");
                continue;
            };
            let event = login_failed(&audit, &realm);
            assert_eq!(event.resource_id, user.id().as_uuid().to_string());
            let details = event.metadata.expect("details");
            assert_eq!(details["method"], method);
            assert_eq!(details["reason"], reason);
            assert_eq!(details["ip"], "192.0.2.7");
        }
    }
}

#[test]
fn a_flood_of_refused_addresses_does_not_hide_a_wrong_password() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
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
    for _ in 0..RECORDED_PER_WINDOW + 5 {
        engine
            .check_realm_network_policy(&realm, Some("198.51.100.9"))
            .expect_err("the network policy refuses this address");
    }
    let limit = usize::try_from(RECORDED_PER_WINDOW).expect("limit");
    assert_eq!(
        events(&audit, &realm, AuditAction::LoginFailed).len(),
        limit,
        "refusals have a limit of their own"
    );
    clock.advance(1_000);
    let wrong = CleartextPassword::new(b"not-the-password".to_vec());
    let _ = engine.verify_password(&realm, user.id(), &wrong);
    let details = last(&audit, &realm, AuditAction::LoginFailed);
    assert_eq!(details["method"], "password", "{details}");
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
        engine.record_failed_sign_in(&realm, None, "password", "unknown_account");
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
    engine.record_failed_sign_in(&other, None, "password", "unknown_account");
    assert_eq!(count(&other), 1, "another realm has its own limit");

    clock.advance(601 * 1_000_000);
    engine.record_failed_sign_in(&realm, None, "password", "unknown_account");
    let next = last(&audit, &realm, AuditAction::LoginFailed);
    assert_eq!(next["not_recorded"], 5);
    clock.advance(1);
    engine.record_failed_sign_in(&realm, None, "password", "unknown_account");
    let after = last(&audit, &realm, AuditAction::LoginFailed);
    assert!(
        after.get("not_recorded").is_none(),
        "reported once: {after}"
    );
}

fn login_failed(audit: &EmbeddedAuditEngine, realm: &RealmId) -> AuditEvent {
    let mut rows = events(audit, realm, AuditAction::LoginFailed);
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows.remove(0)
}

fn refused_answer(user_handle: Option<&[u8]>) -> CompleteAuthenticationParams<'_> {
    CompleteAuthenticationParams {
        credential_id: b"id",
        client_data_json: b"{}",
        authenticator_data: b"",
        signature: b"",
        user_handle,
        origin: "https://auth.example.com",
    }
}

#[test]
fn a_refused_passkey_names_the_account_it_claims_when_that_account_exists() {
    for exists in [true, false] {
        let (_dir, engine, _clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let claimed = if exists {
            *user.id().as_uuid()
        } else {
            uuid::Uuid::new_v4()
        };
        engine
            .complete_webauthn_authentication(&realm, refused_answer(Some(claimed.as_bytes())))
            .expect_err("an empty answer is refused");
        let event = login_failed(&audit, &realm);
        let details = event.metadata.expect("details");
        if exists {
            assert_eq!(event.resource_id, claimed.to_string());
            assert_eq!(details["account"], "claimed");
        } else {
            assert_eq!(event.resource_id, "unknown");
            assert_eq!(details.get("account"), None);
        }
    }
}

#[test]
fn a_used_sign_in_link_names_the_account_it_was_sent_to() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let link = engine
        .request_magic_link(&realm, user.email())
        .expect("link");
    engine
        .validate_magic_link(&realm, link.token())
        .expect("first use");
    engine
        .validate_magic_link(&realm, link.token())
        .expect_err("a link works once");
    let event = login_failed(&audit, &realm);
    assert_eq!(event.resource_id, user.id().as_uuid().to_string());
    assert_eq!(event.metadata.expect("details")["account"], "claimed");
}

#[test]
fn a_refused_passkey_as_second_factor_is_recorded_as_the_second_step() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine
        .complete_webauthn_second_factor(&realm, user.id(), refused_answer(None))
        .expect_err("an empty answer is refused");
    let event = login_failed(&audit, &realm);
    assert_eq!(event.resource_id, user.id().as_uuid().to_string());
    let details = event.metadata.expect("details");
    assert_eq!(details["stage"], "mfa");
    assert_eq!(details["factor"], "passkey");
    assert_eq!(details.get("method"), None);
}

#[test]
fn a_fault_of_the_server_is_not_recorded_as_a_failed_sign_in() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let hash = EmbeddedIdentityEngine::sha256_hex(b"a-link");
    engine
        .storage
        .put(&realm, &keys::encode_magic_link_token(&hash), b"not a link")
        .expect("damaged row");
    let error = engine
        .validate_magic_link(&realm, "a-link")
        .expect_err("a damaged row");
    assert!(
        matches!(error, IdentityError::Serialization { .. }),
        "{error:?}"
    );
    assert_eq!(events(&audit, &realm, AuditAction::LoginFailed), []);
}

#[test]
fn begun_provider_sign_ins_are_counted_apart_from_failed_ones() {
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let event = |action| CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "anonymous".to_string(),
        action,
        resource_type: "saml".to_string(),
        resource_id: String::new(),
        metadata: None,
    };
    for _ in 0..RECORDED_PER_WINDOW + 2 {
        engine.record_provider_sign_in(&event(AuditAction::SamlLoginInitiated));
    }
    engine.record_provider_sign_in(&event(AuditAction::FederationLoginStarted));
    assert!(
        events(&audit, &realm, AuditAction::FederationLoginStarted).is_empty(),
        "every kind of provider shares the limit"
    );
    engine.record_provider_sign_in(&event(AuditAction::SamlLoginFailed));
    assert_eq!(
        events(&audit, &realm, AuditAction::SamlLoginFailed).len(),
        1
    );

    clock.advance(601 * 1_000_000);
    engine.record_provider_sign_in(&event(AuditAction::FederationLoginStarted));
    let next = last(&audit, &realm, AuditAction::FederationLoginStarted);
    assert_eq!(next["not_recorded"], 3);
}

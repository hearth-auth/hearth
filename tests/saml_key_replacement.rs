use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::RealmId;
use hearth::identity::federation::saml::SamlError;
use hearth::identity::prelude::*;
use hearth::identity::{CreateUserRequest, IdentityError, SamlKeyStep, SessionContext};
use hearth_test_support::common;

const SP: &str = "https://auth.example/ui/realms/demo";

fn signs_with(engine: &dyn IdentityEngine, realm: &RealmId) -> Vec<u8> {
    let key = engine
        .get_or_create_saml_signing_key(realm, SP)
        .expect("signing key");
    key.cert_der().to_vec()
}

fn published(engine: &dyn IdentityEngine, realm: &RealmId) -> Vec<Vec<u8>> {
    engine
        .saml_signing_certificates(realm, SP)
        .expect("certificates")
}

fn refusal(result: Result<Vec<u8>, IdentityError>) -> SamlError {
    match result {
        Err(IdentityError::Saml(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn both_certificates_are_published_until_the_switch() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let engine = h.identity();
    let old = signs_with(engine, &realm);
    assert_eq!(published(engine, &realm), std::slice::from_ref(&old));

    let new = engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Publish)
        .expect("publish");
    assert_ne!(new, old);
    assert_eq!(published(engine, &realm), [old.clone(), new.clone()]);
    assert_eq!(signs_with(engine, &realm), old, "the old key still signs");

    let switched = engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Switch)
        .expect("switch");
    assert_eq!(switched, new);
    assert_eq!(published(engine, &realm), std::slice::from_ref(&new));
    assert_eq!(signs_with(engine, &realm), new);
}

#[tokio::test]
async fn a_stolen_key_goes_in_one_step_and_takes_a_waiting_one_with_it() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let engine = h.identity();
    let old = signs_with(engine, &realm);
    let waiting = engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Publish)
        .expect("publish");

    let new = engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Now)
        .expect("replace at once");

    assert!(new != old && new != waiting);
    assert_eq!(published(engine, &realm), std::slice::from_ref(&new));
    assert_eq!(signs_with(engine, &realm), new);
}

#[tokio::test]
async fn a_step_that_does_not_fit_changes_nothing() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let engine = h.identity();
    for step in [SamlKeyStep::Publish, SamlKeyStep::Switch, SamlKeyStep::Now] {
        let why = refusal(engine.replace_saml_signing_key(&realm, step));
        assert!(matches!(why, SamlError::NoSigningKey), "{step:?}: {why:?}");
    }
    let old = signs_with(engine, &realm);
    let why = refusal(engine.replace_saml_signing_key(&realm, SamlKeyStep::Switch));
    assert!(matches!(why, SamlError::NoKeyWaiting), "{why:?}");

    let new = engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Publish)
        .expect("publish");
    let why = refusal(engine.replace_saml_signing_key(&realm, SamlKeyStep::Publish));
    assert!(matches!(why, SamlError::KeyWaiting), "{why:?}");
    assert_eq!(published(engine, &realm), [old, new]);
}

fn at_once(h: &common::TestHarness, realm: &RealmId, step: SamlKeyStep) -> Vec<Vec<u8>> {
    let start = Arc::new(std::sync::Barrier::new(2));
    let both: Vec<_> = (0..2)
        .map(|_| {
            let (engine, realm, start) = (h.identity_arc(), realm.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                engine.replace_saml_signing_key(&realm, step)
            })
        })
        .collect();
    let results = both.into_iter().map(|t| t.join().expect("thread"));
    results.filter_map(Result::ok).collect()
}

#[tokio::test]
async fn of_two_operators_who_take_the_same_step_at_once_one_is_told() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let old = signs_with(h.identity(), &realm);

    let made = at_once(&h, &realm, SamlKeyStep::Publish);
    assert_eq!(made.len(), 1);
    assert_eq!(published(h.identity(), &realm), [old, made[0].clone()]);

    assert_eq!(at_once(&h, &realm, SamlKeyStep::Switch), made);
    assert_eq!(published(h.identity(), &realm), made);
    assert_eq!(signs_with(h.identity(), &realm), made[0]);
}

fn token_of(h: &common::TestHarness, realm: &RealmId, role: Option<&str>) -> String {
    let person = CreateUserRequest {
        email: format!("{}@example.com", role.unwrap_or("nobody")),
        display_name: "Operator".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: std::collections::BTreeMap::new(),
    };
    let user = if realm.as_uuid().is_nil() {
        h.identity().create_admin_user(&person)
    } else {
        h.identity().create_user(realm, &person)
    }
    .expect("user");
    if let Some(role) = role {
        let role = h.rbac().get_role_by_name(realm, role).expect("role");
        let request = hearth::rbac::AssignRoleRequest {
            subject: hearth::rbac::Subject::User(user.id().clone()),
            role_id: role.expect("seeded role").id,
            scope: hearth::rbac::Scope::Realm,
            assigned_by: None,
        };
        h.rbac().assign_role(realm, &request).expect("assign");
    }
    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = h.identity().issue_tokens(realm, user.id(), session.id());
    tokens.expect("tokens").access_token().to_string()
}

#[tokio::test]
async fn a_restored_key_whose_successor_is_unusable_is_refused() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let engine = h.identity();
    let old = signs_with(engine, &realm);
    engine
        .replace_saml_signing_key(&realm, SamlKeyStep::Publish)
        .expect("publish");
    let good = engine.export_realm_saml_key(&realm).expect("export");
    let good = String::from_utf8(good.expect("a key").to_vec()).expect("json");
    let (own, next) = good.split_once("\"next\":").expect("the waiting key");
    let bad = format!(
        "{own}\"next\":{}",
        next.replacen("\"pkcs8\":[48,", "\"pkcs8\":[49,", 1)
    );
    assert_ne!(bad, good);

    let refused = engine.import_realm_saml_key(&realm, bad.as_bytes(), true);

    assert!(
        matches!(refused, Err(IdentityError::SigningError { .. })),
        "{refused:?}"
    );
    assert_eq!(published(engine, &realm)[0], old);
    engine
        .import_realm_saml_key(&realm, good.as_bytes(), true)
        .expect("the good one is accepted");
}

async fn replace(
    app: &axum::Router,
    realm: &RealmId,
    (from, token): (&RealmId, &str),
    query: &str,
) -> (StatusCode, String) {
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/admin/realms/{}/replace-saml-key{query}",
            realm.as_uuid()
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("x-realm-id", from.as_uuid().to_string())
        .body(Body::empty())
        .expect("request");
    let resp = tower::ServiceExt::oneshot(app.clone(), request)
        .await
        .expect("response");
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, String::from_utf8(body.to_vec()).expect("text"))
}

#[tokio::test]
async fn an_operator_replaces_the_key_and_the_audit_log_names_each_step() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let system = RealmId::new(uuid::Uuid::nil());
    for realm in [&realm, &system] {
        h.rbac().seed_realm(realm).expect("seed rbac");
    }
    let app = hearth::protocol::http::router(Arc::new(hearth::protocol::http::AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    let operator = token_of(&h, &system, Some("realm.admin"));
    let operator = (&system, operator.as_str());
    let old = signs_with(h.identity(), &realm);

    for (from, role) in [(&realm, Some("realm.admin")), (&system, None)] {
        let token = token_of(&h, from, role);
        let (status, body) = replace(&app, &realm, (from, &token), "?step=now").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{from:?} {role:?}: {body}");
    }
    for query in ["", "?step=later", "?step=now&step=publish"] {
        let (status, body) = replace(&app, &realm, operator, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    let (status, body) = replace(&app, &realm, operator, "?step=switch").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(published(h.identity(), &realm), [old]);

    let mut names = Vec::new();
    for step in ["publish", "switch", "now"] {
        let (status, body) = replace(&app, &realm, operator, &format!("?step={step}")).await;
        assert_eq!(status, StatusCode::OK, "{step}: {body}");
        assert!(!body.contains("PRIVATE") && !body.contains("pkcs8"));
        let newest = published(h.identity(), &realm).pop().expect("certificate");
        let name = hex::encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &newest,
        ));
        assert!(body.contains(&name), "{step}: {body}");
        names.push((step, name));
    }

    let events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::RealmUpdated),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("audit");
    for (step, name) in names {
        let found = events.iter().any(|event| {
            let details = serde_json::to_string(&event.metadata).expect("details");
            details.contains("replace_saml_key")
                && details.contains(&format!("\"{step}\""))
                && details.contains(&name)
        });
        assert!(found, "{step}");
    }
}

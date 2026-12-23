use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::PageRequest;
use hearth::identity::{
    CidrPolicy, CleartextPassword, CreateRealmRequest, CreateUserRequest, RealmConfig,
    SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth_test_support::abuse_rig::{password, wrong_password, Rig};
use hearth_test_support::common::TestHarness;
use tower::ServiceExt as _;

async fn scraped_sessions(h: &TestHarness) -> f64 {
    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    let request = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .expect("request");
    let answer = app.oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
    let body = to_bytes(answer.into_body(), 4 << 20).await.expect("body");
    String::from_utf8_lossy(&body)
        .lines()
        .find_map(|line| line.strip_prefix("hearth_active_sessions "))
        .expect("the session gauge")
        .parse()
        .expect("a number")
}

#[tokio::test]
async fn the_session_gauge_follows_every_start_and_end_of_a_session() {
    let h = TestHarness::in_process().await.expect("harness");
    let id = h.identity();
    let mut sessions = Vec::new();
    for name in ["one", "two"] {
        let realm = id
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone();
        let user = id
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("{name}@example.com"),
                    display_name: name.to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: std::collections::BTreeMap::default(),
                },
            )
            .expect("user")
            .id()
            .clone();
        for _ in 0..2 {
            let session = id
                .create_session(&realm, &user, &SessionContext::default())
                .expect("session");
            sessions.push((realm.clone(), user.clone(), session.id().clone()));
        }
    }
    let stored = id
        .list_sessions_by_realm(&sessions[0].0, &PageRequest::default())
        .expect("list");
    assert_eq!(stored.total, 2);
    assert!((scraped_sessions(&h).await - 4.0).abs() < f64::EPSILON);

    let (realm, _, session) = &sessions[0];
    id.revoke_session(realm, session).expect("sign out");
    assert!((scraped_sessions(&h).await - 3.0).abs() < f64::EPSILON);

    let (realm, user, _) = &sessions[2];
    id.set_password(
        realm,
        user,
        &CleartextPassword::from_string("another-Passphrase-41".to_string()),
    )
    .expect("password");
    id.delete_user(realm, user).expect("delete");
    assert!((scraped_sessions(&h).await - 1.0).abs() < f64::EPSILON);
}

#[tokio::test]
async fn each_sign_in_is_counted_with_its_outcome() {
    let rig = Rig::new("{}", false).await;
    let user = rig.create_user();
    let realm = rig.realm.as_uuid().to_string();
    let counted = |outcome: &str| {
        hearth::metrics::metrics()
            .auth_attempts_total
            .with_label_values(&[realm.as_str(), outcome])
            .get()
    };
    rig.ui_login(&user, &wrong_password(), None).await;
    assert!((counted("failure") - 1.0).abs() < f64::EPSILON);
    rig.ui_login("nobody@example.com", &wrong_password(), None)
        .await;
    assert!((counted("failure") - 2.0).abs() < f64::EPSILON);
    assert!(counted("success").abs() < f64::EPSILON);
    rig.ui_login(&user, &password(), None).await;
    assert!((counted("success") - 1.0).abs() < f64::EPSILON);
    assert!((counted("failure") - 2.0).abs() < f64::EPSILON);
}

#[tokio::test]
async fn a_sign_in_that_the_network_list_refuses_counts_as_a_failure() {
    let h = TestHarness::in_process().await.expect("harness");
    let id = h.identity();
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: "office".to_string(),
            config: Some(RealmConfig {
                cidr_policy: Some(CidrPolicy {
                    allow: vec!["198.51.100.0/24".to_string()],
                    deny: Vec::new(),
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let user = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "user@example.com".to_string(),
                display_name: "Office User".to_string(),
                ..Default::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let label = realm.as_uuid().to_string();
    let counted = || {
        ["failure", "success"].map(|outcome| {
            hearth::metrics::metrics()
                .auth_attempts_total
                .with_label_values(&[label.as_str(), outcome])
                .get()
                .round()
                .to_string()
        })
    };
    let sign_in = |address: &str| {
        let context = SessionContext {
            ip_address: Some(address.to_string()),
            ..SessionContext::default()
        };
        id.create_session(&realm, &user, &context)
    };

    sign_in("203.0.113.9").expect_err("refused address");
    assert_eq!(counted()[0], "1");
    id.check_realm_network_policy(&realm, Some("203.0.113.9"))
        .expect_err("refused address");
    assert_eq!(counted()[0], "2");

    let session = sign_in("198.51.100.7").expect("allowed address");
    let before = counted();
    id.check_session_network(&realm, session.id(), Some("203.0.113.9"))
        .expect_err("the session moved to a refused address");
    assert_eq!(counted(), before, "a session that ends is not a sign-in");
}

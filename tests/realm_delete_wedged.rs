use hearth_test_support::common;
use std::collections::BTreeMap;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::config::reconcile::reconcile_realms;
use hearth::config::{Config, RealmYamlConfig};
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, RealmStatus, SessionContext, UpdateRealmRequest};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

fn build_app(h: &common::TestHarness) -> axum::Router {
    router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )))
}

fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn system_admin_token(h: &common::TestHarness, suffix: &str) -> String {
    let sys = system_realm_id();
    h.rbac().seed_realm(&sys).expect("seed system rbac");

    let user = h
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: format!("wedge-sys-{suffix}@test.example"),
            display_name: "System Admin".into(),
            first_name: "System".into(),
            last_name: "Admin".into(),
            attributes: BTreeMap::new(),
        })
        .expect("create system admin");

    let role = h
        .rbac()
        .get_role_by_name(&sys, "realm.admin")
        .expect("lookup role")
        .expect("realm.admin role exists after seed");
    h.rbac()
        .assign_role(
            &sys,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let session = h
        .identity()
        .create_session(&sys, user.id(), &SessionContext::default())
        .expect("create session");
    h.identity()
        .issue_tokens(&sys, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string()
}

fn setup_realm(h: &common::TestHarness) -> RealmId {
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed rbac");
    realm
}

fn delete_request(realm: &RealmId, token: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(format!("/admin/realms/{}", realm.as_uuid()))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", system_realm_id().as_uuid().to_string())
        .body(Body::empty())
        .expect("build request")
}

fn wedge_realm(h: &common::TestHarness, realm: &RealmId) {
    h.identity()
        .update_realm(
            realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::DeletingInProgress),
                ..Default::default()
            },
        )
        .expect("wedge realm in DeletingInProgress");

    let stored = h
        .identity()
        .get_realm(realm)
        .expect("get realm")
        .expect("realm still exists");
    assert_eq!(
        stored.status(),
        RealmStatus::DeletingInProgress,
        "precondition: the realm is wedged mid-cascade"
    );
}

fn config_with_realms(realms: HashMap<String, RealmYamlConfig>) -> Config {
    Config {
        realms: Some(realms),
        ..Config::default()
    }
}

#[tokio::test]
async fn a_wedged_realm_can_be_deleted_again_through_the_admin_api() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h, "retry");
    let realm = setup_realm(&h);
    wedge_realm(&h, &realm);

    let resp = build_app(&h)
        .oneshot(delete_request(&realm, &token))
        .await
        .expect("delete realm");

    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "a realm wedged in DeletingInProgress must be deletable again; \
         refusing it leaves the realm undeletable for the life of the deployment"
    );

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        h.identity().get_realm(&realm).expect("get realm").is_none(),
        "the retried cascade must remove the realm record"
    );
}

#[tokio::test]
async fn the_rows_of_a_realm_whose_record_is_gone_can_still_be_deleted() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h, "rows");
    let app = build_app(&h);
    let interrupted = RealmId::generate();
    let storage = h.storage_arc();
    storage
        .put(&interrupted, b"left", b"behind")
        .expect("a row that a kill in the middle of the delete left");

    for expected in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        let answer = app
            .clone()
            .oneshot(delete_request(&interrupted, &token))
            .await
            .expect("delete realm");
        assert_eq!(answer.status(), expected);
        assert_eq!(storage.get(&interrupted, b"left").expect("read"), None);
    }
}

#[tokio::test]
async fn an_active_realm_is_still_refused_by_the_admin_api() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h, "active");
    let realm = setup_realm(&h);

    let resp = build_app(&h)
        .oneshot(delete_request(&realm, &token))
        .await
        .expect("delete realm");

    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "an active realm must still be archived before it can be deleted"
    );
}

#[tokio::test]
async fn reconciliation_completes_when_a_declared_realm_is_wedged() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let mut declared: HashMap<String, RealmYamlConfig> = HashMap::new();
    declared.insert("wedged-corp".to_string(), RealmYamlConfig::default());
    declared.insert("healthy-corp".to_string(), RealmYamlConfig::default());
    reconcile_realms(
        h.identity(),
        h.rbac(),
        &config_with_realms(declared.clone()),
    )
    .expect("first reconcile creates both realms");

    let wedged = h
        .identity()
        .get_realm_by_name("wedged-corp")
        .expect("get realm")
        .expect("realm created")
        .id()
        .clone();
    wedge_realm(&h, &wedged);

    for cfg in declared.values_mut() {
        cfg.session_ttl = Some("13h".to_string());
    }

    reconcile_realms(h.identity(), h.rbac(), &config_with_realms(declared))
        .expect("a realm wedged mid-cascade must not abort startup reconciliation");

    let healthy = h
        .identity()
        .get_realm_by_name("healthy-corp")
        .expect("get realm")
        .expect("healthy realm still exists");
    assert_eq!(
        healthy.status(),
        RealmStatus::Active,
        "the realm that was not wedged must still be reconciled"
    );
}

#[tokio::test]
async fn a_wedged_realm_that_is_no_longer_declared_does_not_stop_the_start_up() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let wedged = setup_realm(&h);
    wedge_realm(&h, &wedged);
    let declared = HashMap::from([("healthy-corp".to_string(), RealmYamlConfig::default())]);

    reconcile_realms(h.identity(), h.rbac(), &config_with_realms(declared))
        .expect("an unfinished delete must not abort startup reconciliation");

    let stored = h
        .identity()
        .get_realm(&wedged)
        .expect("get realm")
        .expect("realm");
    assert_eq!(stored.status(), RealmStatus::DeletingInProgress);
}

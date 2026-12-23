use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::{
    CreateUserRequest, SessionContext, SessionVersionConfig, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h.create_realm();
        h.rbac().seed_realm(&realm).expect("seed realm");
        let current = h
            .identity()
            .get_realm(&realm)
            .expect("get realm")
            .expect("realm exists");
        let mut config = current.config().clone();
        config.session_version = SessionVersionConfig {
            enabled: true,
            delta_retention_seconds: 3600,
        };
        h.identity()
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    only_from_status: None,
                    name: None,
                    status: None,
                    config: Some(config),
                },
            )
            .expect("enable sv");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        Self { h, realm, app }
    }

    fn user(&self, label: &str) -> UserId {
        self.h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("{label}-{}@svall.test", uuid::Uuid::new_v4()),
                    display_name: label.into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user")
            .id()
            .clone()
    }

    fn assign(&self, user: &UserId, role: &str) {
        let role = self
            .h
            .rbac()
            .get_role_by_name(&self.realm, role)
            .expect("lookup role")
            .unwrap_or_else(|| panic!("seeded role '{role}' missing"));
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
    }

    fn token(&self, user: &UserId) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("create session");
        self.h
            .identity()
            .issue_tokens(&self.realm, user, session.id())
            .expect("issue tokens")
            .access_token()
            .to_string()
    }

    fn admin(&self, role: &str) -> String {
        let id = self.user("admin");
        self.assign(&id, role);
        self.token(&id)
    }

    async fn sv_bump_all(&self, bearer: &str) -> StatusCode {
        let uri = format!("/admin/realms/{}/sv-bump-all", self.realm.as_uuid());
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .expect("build request");
        self.app
            .clone()
            .oneshot(req)
            .await
            .expect("oneshot")
            .status()
    }
}

#[tokio::test]
async fn realm_sub_admin_cannot_sv_bump_all() {
    let f = Fixture::new().await;
    let token = f.admin("hearth.realm.admin");
    let status = f.sv_bump_all(&token).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a hearth.realm.admin sub-admin must not invalidate every session in the realm"
    );
}

#[tokio::test]
async fn superuser_may_sv_bump_all() {
    let f = Fixture::new().await;
    let token = f.admin("realm.admin");
    let status = f.sv_bump_all(&token).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a hearth.admin superuser may invalidate every session in the realm"
    );
}

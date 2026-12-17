use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext, UserStatus};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use serde_json::json;
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: format!("ga3-ceiling-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        h.rbac().seed_realm(&realm).expect("seed realm");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        Self { h, realm, app }
    }

    fn user(&self, label: &str, roles: &[&str]) -> UserId {
        let email = format!("{label}-{}@ga3.test", uuid::Uuid::new_v4());
        let user_id = self
            .h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email,
                    display_name: label.into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user")
            .id()
            .clone();
        for role in roles {
            let role = self
                .h
                .rbac()
                .get_role_by_name(&self.realm, role)
                .expect("role lookup")
                .unwrap_or_else(|| panic!("seeded role '{role}' missing"));
            self.h
                .rbac()
                .assign_role(
                    &self.realm,
                    &AssignRoleRequest {
                        subject: Subject::User(user_id.clone()),
                        role_id: role.id,
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("assign role");
        }
        user_id
    }

    fn token(&self, user_id: &UserId) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, user_id, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens(&self.realm, user_id, session.id())
            .expect("issue tokens")
            .access_token()
            .to_string()
    }

    fn actor(&self, roles: &[&str]) -> String {
        let id = self.user("actor", roles);
        self.token(&id)
    }

    fn email(&self, user_id: &UserId) -> String {
        self.h
            .identity()
            .get_user(&self.realm, user_id)
            .expect("lookup")
            .expect("user must still exist")
            .email()
            .to_string()
    }

    fn status(&self, user_id: &UserId) -> UserStatus {
        self.h
            .identity()
            .get_user(&self.realm, user_id)
            .expect("lookup")
            .expect("user must still exist")
            .status()
    }

    async fn rest(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<serde_json::Value>,
        content_type: &str,
    ) -> StatusCode {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content_type)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("build request");
        self.app
            .clone()
            .oneshot(req)
            .await
            .expect("oneshot")
            .status()
    }

    async fn admin(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<serde_json::Value>,
    ) -> StatusCode {
        self.rest(method, uri, bearer, body, "application/json")
            .await
    }

    async fn scim(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<serde_json::Value>,
    ) -> StatusCode {
        self.rest(method, uri, bearer, body, "application/scim+json")
            .await
    }
}

fn user_uri(id: &UserId) -> String {
    format!("/admin/users/{}", id.as_uuid())
}

fn scim_user_uri(id: &UserId) -> String {
    format!("/scim/v2/Users/{}", id.as_uuid())
}

fn scim_user_payload(email: &str) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": email,
        "emails": [{"value": email, "primary": true}],
        "active": true
    })
}

fn scim_patch_email(email: &str) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{
            "op": "replace",
            "path": "emails",
            "value": [{"value": email, "primary": true}]
        }]
    })
}

#[tokio::test]
async fn rest_users_admin_cannot_reemail_or_delete_superuser() {
    let f = Fixture::new().await;
    let superuser = f.user("root", &["realm.admin"]);
    let before = f.email(&superuser);
    let token = f.actor(&["hearth.users.admin"]);

    let patch = f
        .admin(
            "PATCH",
            &user_uri(&superuser),
            &token,
            Some(json!({"email": "attacker@evil.test"})),
        )
        .await;
    let delete = f.admin("DELETE", &user_uri(&superuser), &token, None).await;

    assert_eq!(patch, StatusCode::FORBIDDEN, "PATCH");
    assert_eq!(delete, StatusCode::FORBIDDEN, "DELETE");
    assert_eq!(f.email(&superuser), before, "email must be untouched");
}

#[tokio::test]
async fn rest_users_admin_cannot_reset_superuser_state() {
    let f = Fixture::new().await;
    let superuser = f.user("root", &["realm.admin"]);
    let token = f.actor(&["hearth.users.admin"]);

    let actions = f
        .admin(
            "PATCH",
            &format!(
                "/admin/realms/{}/users/{}/required-actions",
                f.realm.as_uuid(),
                superuser.as_uuid()
            ),
            &token,
            Some(json!({"add": ["UPDATE_PASSWORD"]})),
        )
        .await;

    assert_eq!(actions, StatusCode::FORBIDDEN, "required-actions");
    let stored =
        f.h.identity()
            .get_user(&f.realm, &superuser)
            .expect("lookup")
            .expect("superuser exists");
    assert!(
        stored.required_actions().is_empty(),
        "no required action may be forced on the superuser"
    );
}

#[tokio::test]
async fn rest_bulk_disable_refuses_a_batch_naming_a_superuser() {
    let f = Fixture::new().await;
    let superuser = f.user("root", &["realm.admin"]);
    let plain = f.user("plain", &[]);
    let token = f.actor(&["hearth.users.admin"]);

    let status = f
        .admin(
            "POST",
            "/admin/users/bulk",
            &token,
            Some(json!({
                "operation": "disable",
                "user_ids": [plain.as_uuid().to_string(), superuser.as_uuid().to_string()]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.status(&superuser), UserStatus::Active);
    assert_eq!(
        f.status(&plain),
        UserStatus::Active,
        "batch is all-or-nothing"
    );
}

#[tokio::test]
async fn rest_sub_admin_cannot_act_on_peer_with_an_extra_admin_permission() {
    let f = Fixture::new().await;
    let peer = f.user("peer", &["hearth.users.admin", "hearth.clients.admin"]);
    let before = f.email(&peer);
    let token = f.actor(&["hearth.users.admin"]);

    let status = f
        .admin(
            "PATCH",
            &user_uri(&peer),
            &token,
            Some(json!({"email": "attacker@evil.test"})),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.email(&peer), before);
}

#[tokio::test]
async fn rest_users_admin_still_manages_plain_users_and_peers() {
    let f = Fixture::new().await;
    let plain = f.user("plain", &[]);
    let peer = f.user("peer", &["hearth.users.admin"]);
    let token = f.actor(&["hearth.users.admin"]);

    let plain_status = f
        .admin(
            "PATCH",
            &user_uri(&plain),
            &token,
            Some(json!({"email": "plain-renamed@ga3.test"})),
        )
        .await;
    let peer_status = f
        .admin(
            "PATCH",
            &user_uri(&peer),
            &token,
            Some(json!({"email": "peer-renamed@ga3.test"})),
        )
        .await;

    assert_eq!(plain_status, StatusCode::OK, "plain user");
    assert_eq!(peer_status, StatusCode::OK, "same-level peer");
    assert_eq!(f.email(&plain), "plain-renamed@ga3.test");
    assert_eq!(f.email(&peer), "peer-renamed@ga3.test");
}

#[tokio::test]
async fn rest_superuser_manages_another_superuser() {
    let f = Fixture::new().await;
    let other = f.user("root2", &["realm.admin"]);
    let token = f.actor(&["realm.admin"]);

    let status = f
        .admin(
            "PATCH",
            &user_uri(&other),
            &token,
            Some(json!({"email": "root2-renamed@ga3.test"})),
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.email(&other), "root2-renamed@ga3.test");
}

#[tokio::test]
async fn scim_users_admin_cannot_modify_or_delete_superuser() {
    let f = Fixture::new().await;
    let superuser = f.user("root", &["realm.admin"]);
    let before = f.email(&superuser);
    let token = f.actor(&["hearth.users.admin"]);
    let uri = scim_user_uri(&superuser);

    let patch = f
        .scim(
            "PATCH",
            &uri,
            &token,
            Some(scim_patch_email("attacker@evil.test")),
        )
        .await;
    let put = f
        .scim(
            "PUT",
            &uri,
            &token,
            Some(scim_user_payload("attacker@evil.test")),
        )
        .await;
    let delete = f.scim("DELETE", &uri, &token, None).await;

    assert_eq!(patch, StatusCode::FORBIDDEN, "PATCH");
    assert_eq!(put, StatusCode::FORBIDDEN, "PUT");
    assert_eq!(delete, StatusCode::FORBIDDEN, "DELETE");
    assert_eq!(f.email(&superuser), before);
}

#[tokio::test]
async fn scim_users_admin_still_modifies_plain_user() {
    let f = Fixture::new().await;
    let plain = f.user("plain", &[]);
    let token = f.actor(&["hearth.users.admin"]);

    let status = f
        .scim(
            "PATCH",
            &scim_user_uri(&plain),
            &token,
            Some(scim_patch_email("plain-renamed@ga3.test")),
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.email(&plain), "plain-renamed@ga3.test");
}

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::{
    CreateRealmRequest, RealmConfig, UpdateRealmRequest, UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::http::{router, AppState};
use hearth_test_support::common::TestHarness;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

const TOKEN: &str = "directory-token-for-this-test-only";

struct Answer {
    status: StatusCode,
    body: Value,
}

impl Answer {
    fn id(&self) -> String {
        self.body["id"].as_str().expect("id").to_string()
    }

    #[track_caller]
    fn refused(&self, status: StatusCode, scim_type: Option<&str>) {
        assert_eq!(self.status, status, "{}", self.body);
        assert_eq!(self.body["scimType"].as_str(), scim_type, "{}", self.body);
        assert_eq!(
            self.body["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error",
            "{}",
            self.body
        );
    }

    #[track_caller]
    fn ok(self) -> Self {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        self
    }
}

struct Directory {
    h: TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Directory {
    async fn new() -> Self {
        let h = TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: "acme".to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone();
        h.rbac().seed_realm(&realm).expect("seed");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        let directory = Self { h, realm, app };
        directory.set_token(Some(hex::encode(Sha256::digest(TOKEN))));
        directory
    }

    fn set_token(&self, scim_bearer_token_hash: Option<String>) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        scim_bearer_token_hash,
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("set the provisioning token");
    }

    async fn send(&self, method: &str, path: &str, extra: &[(&str, &str)], body: Body) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2{path}"))
            .header("content-type", "application/scim+json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {TOKEN}"));
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.expect("body");
        Answer {
            status: parts.status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, &[], Body::from(body.to_string()))
            .await
    }

    async fn patch(&self, path: &str, operations: Value) -> Answer {
        self.call(
            "PATCH",
            path,
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": operations
            }),
        )
        .await
    }

    async fn user(&self, address: &str) -> String {
        self.call(
            "POST",
            "/Users",
            json!({
                "userName": address,
                "name": {"givenName": "Alice", "familyName": "Example"},
                "emails": [{"value": address, "primary": true, "type": "work"}]
            }),
        )
        .await
        .ok()
        .id()
    }

    fn stored(&self, id: &str) -> User {
        self.h
            .identity()
            .get_user(&self.realm, &user_id(id))
            .expect("read")
            .expect("user exists")
    }

    fn set_status(&self, id: &str, status: UserStatus) {
        self.h
            .identity()
            .update_user(
                &self.realm,
                &user_id(id),
                &UpdateUserRequest {
                    status: Some(status),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("set status");
    }
}

fn user_id(id: &str) -> UserId {
    UserId::new(id.parse().expect("uuid"))
}

#[tokio::test]
async fn a_change_that_does_not_name_active_keeps_the_status() {
    let d = Directory::new().await;
    for (n, status) in [UserStatus::Disabled, UserStatus::PendingVerification]
        .into_iter()
        .enumerate()
    {
        let address = format!("user{n}@example.com");
        let id = d.user(&address).await;
        d.set_status(&id, status);

        d.patch(
            &format!("/Users/{id}"),
            json!([{"op": "replace", "path": "displayName", "value": "Renamed"}]),
        )
        .await
        .ok();
        assert_eq!(d.stored(&id).status(), status, "PATCH");
        assert_eq!(d.stored(&id).display_name(), "Renamed");

        d.call(
            "PUT",
            &format!("/Users/{id}"),
            json!({"userName": address, "displayName": "Again"}),
        )
        .await
        .ok();
        assert_eq!(d.stored(&id).status(), status, "PUT");
        assert_eq!(d.stored(&id).display_name(), "Again");
    }
}

#[tokio::test]
async fn a_switch_off_works_however_the_directory_spells_it() {
    const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
    let d = Directory::new().await;
    let address = "alice@example.com";
    let id = d.user(address).await;
    let path = format!("/Users/{id}");
    let urn_path = format!("{USER}:active");
    for (method, body) in [
        ("PUT", json!({"userName": address, "Active": false})),
        ("PUT", json!({"USERNAME": address, "active": "False"})),
        (
            "PUT",
            json!({"userName": address, urn_path.as_str(): false}),
        ),
        ("PUT", json!({"userName": address, USER: {"active": false}})),
        (
            "PUT",
            json!({"userName": address, "active": false,
                   "Emails": [{"Value": address, "Primary": "True"}]}),
        ),
        (
            "PATCH",
            json!({"operations": [{"Op": "Replace", "Path": "Active", "Value": "False"}]}),
        ),
        (
            "PATCH",
            json!({"Operations": [{"op": "replace", "path": urn_path, "value": false}]}),
        ),
        (
            "PATCH",
            json!({"Operations": [{"op": "replace", "value": {urn_path.as_str(): false}}]}),
        ),
    ] {
        d.set_status(&id, UserStatus::Active);
        let answer = d.call(method, &path, body.clone()).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        assert_eq!(d.stored(&id).status(), UserStatus::Disabled, "{body}");
    }

    d.set_status(&id, UserStatus::Active);
    let twice = json!({"userName": address, "active": true, "Active": false});
    d.call("PUT", &path, twice)
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));

    let created = json!({"userName": "bob@example.com", "displayName": "Bob", "active": "False"});
    let bob = d.call("POST", "/Users", created).await.ok().id();
    assert_eq!(d.stored(&bob).status(), UserStatus::Disabled);
}

#[tokio::test]
async fn a_request_that_asks_for_nothing_readable_gets_a_scim_error() {
    let d = Directory::new().await;
    let id = d.user("alice@example.com").await;
    let path = format!("/Users/{id}");

    d.send("PATCH", &path, &[], Body::from("{not json"))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    d.call("PUT", &path, json!({"displayName": "No user name"}))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    let misspelled = json!({"Operation": [{"op": "replace", "path": "active", "value": false}]});
    d.call("PATCH", &path, misspelled)
        .await
        .refused(StatusCode::BAD_REQUEST, Some("invalidSyntax"));
    d.patch(&path, json!([{"op": "remove", "value": {"active": true}}]))
        .await
        .refused(StatusCode::BAD_REQUEST, Some("noTarget"));
    assert_eq!(d.stored(&id).status(), UserStatus::Active);
}

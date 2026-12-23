use hearth_test_support::common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Address {
    Root,
    Realm,
}

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    user: UserId,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    json: serde_json::Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_name = format!("wba-{}", uuid::Uuid::new_v4());
    let id = h.identity();
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("wba-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Passkey".into(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    Fixture {
        h,
        realm,
        realm_name,
        user,
    }
}

impl Fixture {
    async fn send(
        &self,
        address: Address,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Reply {
        let app = router(Arc::new(AppState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            self.h.clock_arc(),
        )));
        let mut req = Request::builder().method(method);
        req = match address {
            Address::Root => req
                .uri(path)
                .header("x-realm-id", self.realm.as_uuid().to_string()),
            Address::Realm => req.uri(format!("/realms/{}{path}", self.realm_name)),
        };
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = app
            .oneshot(req.body(Body::from(body)).expect("request"))
            .await
            .expect("response");
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        Reply {
            status,
            headers,
            json: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }

    fn session_token(&self) -> String {
        let id = self.h.identity();
        let session = id
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("session");
        id.issue_tokens(&self.realm, &self.user, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }
}

#[tokio::test]
async fn every_webauthn_route_answers_under_the_realm_address() {
    type Case<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)]);
    let f = setup().await;
    let bearer = format!("Bearer {}", f.session_token());
    let authed = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let anon = [("content-type", "application/json")];
    let cases: [Case; 6] = [
        ("POST", "/webauthn/register/begin", "{}", &authed),
        ("POST", "/webauthn/register/complete", "{}", &authed),
        ("POST", "/webauthn/auth/begin", "{}", &anon),
        ("POST", "/webauthn/auth/complete", "{}", &anon),
        ("GET", "/webauthn/credentials", "", &authed),
        ("DELETE", "/webauthn/credentials/AAAA", "", &authed),
    ];
    for (method, path, body, headers) in cases {
        let root = f
            .send(Address::Root, method, path, headers, body.to_string())
            .await;
        let realm = f
            .send(Address::Realm, method, path, headers, body.to_string())
            .await;
        assert_eq!(
            realm.status, root.status,
            "{method} {path}: realm {} != root {}",
            realm.json, root.json
        );
        if realm.status == StatusCode::NOT_FOUND {
            assert!(
                realm.json.get("error").is_some(),
                "{method} {path} is not routed under the realm address (bare 404, no handler ran)"
            );
        }
    }
}

#[tokio::test]
async fn a_webauthn_route_under_the_realm_address_takes_no_header() {
    let f = setup().await;
    let bearer = format!("Bearer {}", f.session_token());
    let reply = f
        .send(
            Address::Realm,
            "GET",
            "/webauthn/credentials",
            &[("authorization", &bearer)],
            String::new(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json);
    assert!(reply.header("x-realm-id").is_none());
}

#[tokio::test]
async fn the_realm_in_the_address_decides_for_webauthn() {
    let f = setup().await;
    let other =
        f.h.identity()
            .create_realm(&CreateRealmRequest {
                name: format!("other-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("realm");
    let bearer = format!("Bearer {}", f.session_token());
    let other_id = other.id().as_uuid().to_string();
    let mismatch = f
        .send(
            Address::Realm,
            "GET",
            "/webauthn/credentials",
            &[("authorization", &bearer), ("x-realm-id", &other_id)],
            String::new(),
        )
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert_eq!(mismatch.json["error"], "realm_mismatch");

    let unknown = Fixture {
        realm_name: "no-such-realm".into(),
        ..f
    };
    let not_found = unknown
        .send(
            Address::Realm,
            "GET",
            "/webauthn/credentials",
            &[("authorization", &bearer)],
            String::new(),
        )
        .await;
    assert_eq!(not_found.status, StatusCode::NOT_FOUND);
    assert_eq!(not_found.json["error"], "realm_not_found");
}

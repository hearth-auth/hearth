use hearth_test_support::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{ClientId, RealmId};
use hearth::identity::{
    AccessTokenAuthorization, ClientTrustLevel, CreateRealmRequest, CreateUserRequest, OAuthClient,
    RegisterClientRequest, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use serde_json::json;
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    token: String,
    client: ClientId,
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let id = h.identity();
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: format!("client-update-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    h.rbac().seed_realm(&realm).expect("seed realm");
    let admin = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("admin-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Admin".into(),
                ..Default::default()
            },
        )
        .expect("user");
    let role = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let session = id
        .create_session(&realm, admin.id(), &SessionContext::default())
        .expect("session");
    let token = id
        .issue_tokens(&realm, admin.id(), session.id())
        .expect("tokens")
        .access_token()
        .to_string();
    let client = id
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "app".into(),
                redirect_uris: vec!["https://app.example.com/cb".into()],
                grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                access_token_authorization: AccessTokenAuthorization::Introspection,
                trust_level: ClientTrustLevel::FirstParty,
                require_consent: false,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    Fixture {
        h,
        realm,
        token,
        client,
    }
}

impl Fixture {
    async fn patch(&self, body: &serde_json::Value) -> StatusCode {
        let state = Arc::new(AppState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            self.h.clock_arc(),
        ));
        router(state)
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/admin/applications/{}", self.client.as_uuid()))
                    .header("authorization", format!("Bearer {}", self.token))
                    .header("x-realm-id", self.realm.as_uuid().to_string())
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response")
            .status()
    }

    fn stored(&self) -> OAuthClient {
        self.h
            .identity()
            .get_client(&self.realm, &self.client)
            .expect("lookup")
            .expect("client")
    }
}

#[tokio::test]
async fn a_value_that_cannot_be_stored_is_refused_and_changes_nothing() {
    let f = setup().await;
    let before = f.stored();
    for (body, expected) in [
        (json!({"grant_types": []}), StatusCode::BAD_REQUEST),
        (json!({"redirect_uris": []}), StatusCode::BAD_REQUEST),
        (
            json!({"access_token_authorization": "introspecton"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"access_token_authorization": "Introspection"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"trust_level": "frist_party"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"trust_level": "CLIENT_TRUST_LEVEL_UNSPECIFIED"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(f.patch(&body).await, expected, "{body}");
        assert_eq!(f.stored(), before, "{body}");
    }
}

#[tokio::test]
async fn both_spellings_of_a_mode_and_a_trust_level_are_stored_as_asked() {
    let f = setup().await;
    for (value, stored) in [
        ("DECISION", AccessTokenAuthorization::Decision),
        ("INTROSPECTION", AccessTokenAuthorization::Introspection),
        ("EMBEDDED", AccessTokenAuthorization::Embedded),
        ("decision", AccessTokenAuthorization::Decision),
        ("introspection", AccessTokenAuthorization::Introspection),
        ("embedded", AccessTokenAuthorization::Embedded),
    ] {
        let status = f.patch(&json!({"access_token_authorization": value})).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(f.stored().access_token_authorization(), stored, "{value}");
    }
    for (value, stored) in [
        ("third_party", ClientTrustLevel::ThirdParty),
        (
            "CLIENT_TRUST_LEVEL_FIRST_PARTY",
            ClientTrustLevel::FirstParty,
        ),
        (
            "CLIENT_TRUST_LEVEL_THIRD_PARTY",
            ClientTrustLevel::ThirdParty,
        ),
        ("first_party", ClientTrustLevel::FirstParty),
    ] {
        let status = f.patch(&json!({"trust_level": value})).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(f.stored().trust_level(), stored, "{value}");
    }
}

#[tokio::test]
async fn the_clients_that_may_exchange_its_tokens_are_stored_as_asked() {
    let f = setup().await;
    let service = ClientId::generate();
    let listed = json!({"token_exchange_clients": [service.as_uuid()]});
    assert_eq!(f.patch(&listed).await, StatusCode::OK);
    assert_eq!(
        f.stored().token_exchange_clients(),
        std::slice::from_ref(&service)
    );
    assert_eq!(
        f.patch(&json!({"client_name": "Other"})).await,
        StatusCode::OK
    );
    assert_eq!(f.stored().token_exchange_clients(), [service]);
    assert_eq!(
        f.patch(&json!({"token_exchange_clients": []})).await,
        StatusCode::OK
    );
    assert_eq!(f.stored().token_exchange_clients(), []);
}

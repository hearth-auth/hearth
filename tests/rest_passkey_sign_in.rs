use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{RealmId, UserId};
use hearth::identity::{
    ClientExtensionResults, CreateRealmRequest, CreateUserRequest, RealmConfig, RealmStatus,
    RegistrationOptions, UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::{router, AppState};
use hearth_test_support::common::TestHarness;
use hearth_test_support::webauthn_helper::TestAuthenticator;
use serde_json::{json, Value};
use tower::ServiceExt;

const ORIGIN: &str = "https://hearth.local";
const RP_ID: &str = "hearth.local";

struct Fixture {
    h: TestHarness,
    app: axum::Router,
    realm: RealmId,
    user: UserId,
    key: TestAuthenticator,
}

async fn fixture() -> Fixture {
    let h = TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("passkey-api-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "passkey-api@example.com".to_string(),
                display_name: "Passkey User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
        .id()
        .clone();
    h.identity()
        .update_user(
            &realm,
            &user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..UpdateUserRequest::default()
            },
        )
        .expect("activate user");

    let key = TestAuthenticator::new(RP_ID);
    let challenge = h
        .identity()
        .start_webauthn_registration(
            &realm,
            &user,
            &RegistrationOptions {
                rp_id: RP_ID.to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");
    let (client_data, attestation) = key.build_verified_registration_response(&challenge, ORIGIN);
    h.identity()
        .complete_webauthn_registration(
            &realm,
            &user,
            &client_data,
            &attestation,
            ORIGIN,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    Fixture {
        h,
        app,
        realm,
        user,
        key,
    }
}

impl Fixture {
    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("response");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn passkey_sign_in(&self) -> (StatusCode, Value) {
        let (status, begin) = self
            .post(
                "/webauthn/auth/begin",
                json!({ "user_id": self.user.as_uuid().to_string() }),
            )
            .await;
        if status != StatusCode::OK {
            return (status, begin);
        }
        let challenge = URL_SAFE_NO_PAD
            .decode(begin["challenge"].as_str().expect("challenge"))
            .expect("challenge is base64url");
        let (client_data, auth_data, signature, _) = self
            .key
            .build_verified_authentication_response(&challenge, ORIGIN, 1, None);
        self.post(
            "/webauthn/auth/complete",
            json!({
                "credential_id": URL_SAFE_NO_PAD.encode(&self.key.credential_id),
                "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
                "authenticator_data": URL_SAFE_NO_PAD.encode(auth_data),
                "signature": URL_SAFE_NO_PAD.encode(signature),
                "origin": ORIGIN,
            }),
        )
        .await
    }

    fn configure(&self, status: Option<RealmStatus>, methods: Option<&[&str]>) {
        let config = methods.map(|methods| RealmConfig {
            allowed_auth_methods: Some(methods.iter().map(ToString::to_string).collect()),
            ..RealmConfig::default()
        });
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    status,
                    config,
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("update realm");
    }

    fn failed_sign_ins(&self) -> usize {
        let mut query = AuditQuery::for_realm(self.realm.clone());
        query.action = Some(AuditAction::LoginFailed);
        self.h.audit().query(&query).expect("audit query").len()
    }
}

#[tokio::test]
async fn an_active_user_signs_in_with_a_passkey() {
    let f = fixture().await;
    let (status, body) = f.passkey_sign_in().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], f.user.as_uuid().to_string());
}

#[tokio::test]
async fn a_user_who_is_not_active_gets_no_answer_that_names_them() {
    for user_status in [UserStatus::Disabled, UserStatus::PendingVerification] {
        let f = fixture().await;
        f.h.identity()
            .update_user(
                &f.realm,
                &f.user,
                &UpdateUserRequest {
                    status: Some(user_status),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("change the status");
        let (status, body) = f.passkey_sign_in().await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{user_status:?}: {body}");
        assert!(body.get("user_id").is_none(), "{body}");
        assert_eq!(f.failed_sign_ins(), 1, "{user_status:?}");
    }
}

#[tokio::test]
async fn a_suspended_realm_accepts_no_passkey() {
    let f = fixture().await;
    f.configure(Some(RealmStatus::Suspended), None);
    let (status, body) = f.passkey_sign_in().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("user_id").is_none(), "{body}");
}

#[tokio::test]
async fn a_realm_without_passkey_sign_in_accepts_no_passkey() {
    let f = fixture().await;
    f.configure(None, Some(&["password"]));
    let (status, body) = f.passkey_sign_in().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    f.configure(None, Some(&["passkey"]));
    let (status, body) = f.passkey_sign_in().await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

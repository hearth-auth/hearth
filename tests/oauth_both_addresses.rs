use hearth_test_support::common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod, ConsentGrant, ConsentKey,
    ConsentSurface, CreateRealmRequest, CreateUserRequest, DeviceAuthorizationRequest,
    RegisterClientRequest, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const APP: &str = "https://app.example.com";
const REDIRECT_URI: &str = "https://app.example.com/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SECRET: &str = "both-addresses-secret-0123456789";
const DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Address {
    Root,
    Realm,
}

const BOTH: [Address; 2] = [Address::Root, Address::Realm];

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    user: UserId,
    client: ClientId,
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
    let realm_name = format!("both-{}", uuid::Uuid::new_v4());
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
                email: format!("both-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Both".into(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    h.rbac().seed_realm(&realm).expect("seed realm");
    let admin = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .expect("role lookup")
        .expect("seeded realm.admin role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: admin.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let client = id
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "both".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                client_secret: Some(SECRET.into()),
                grant_types: vec![
                    "authorization_code".into(),
                    "refresh_token".into(),
                    "client_credentials".into(),
                    DEVICE.into(),
                ],
                cors_origins: vec![APP.into()],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    Fixture {
        h,
        realm,
        realm_name,
        user,
        client,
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
            Address::Root if method == "OPTIONS" => req.uri(path),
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

    async fn form(&self, address: Address, path: &str, extra: &[(&str, &str)]) -> Reply {
        let id = self.client.as_uuid().to_string();
        let mut pairs = vec![("client_id", id.as_str()), ("client_secret", SECRET)];
        pairs.extend_from_slice(extra);
        let headers = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", APP),
        ];
        let body = serde_urlencoded::to_string(pairs).expect("form");
        self.send(address, "POST", path, &headers, body).await
    }

    async fn login(&self, address: Address) -> Reply {
        let code = self
            .h
            .identity()
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: self.client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    response_type: "code".into(),
                    scope: "openid".into(),
                    state: "s".into(),
                    nonce: None,
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    resource: None,
                    user_id: self.user.clone(),
                    amr_values: vec![],
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize")
            .code()
            .to_string();
        let reply = self
            .form(
                address,
                "/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT_URI),
                    ("code_verifier", PKCE_VERIFIER),
                ],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{address:?}: {}", reply.json);
        reply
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
async fn a_browser_app_on_another_origin_can_sign_in_and_refresh() {
    let f = setup().await;
    for address in BOTH {
        let preflight = f
            .send(
                address,
                "OPTIONS",
                "/token",
                &[
                    ("origin", APP),
                    ("access-control-request-method", "POST"),
                    (
                        "access-control-request-headers",
                        "content-type,dpop,x-realm-id",
                    ),
                ],
                String::new(),
            )
            .await;
        assert_eq!(preflight.status, StatusCode::NO_CONTENT, "{address:?}");
        assert_eq!(
            preflight.header("access-control-allow-origin"),
            Some(APP),
            "{address:?}"
        );
        let allowed = preflight
            .header("access-control-allow-headers")
            .unwrap_or_default()
            .to_ascii_lowercase();
        for name in ["authorization", "content-type", "dpop", "x-realm-id"] {
            assert!(allowed.contains(name), "{address:?}: {name} in {allowed}");
        }

        let login = f.login(address).await;
        let refresh_token = login.json["refresh_token"].as_str().expect("refresh token");
        let refreshed = f
            .form(
                address,
                "/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token),
                ],
            )
            .await;
        assert_eq!(
            refreshed.status,
            StatusCode::OK,
            "{address:?}: {}",
            refreshed.json
        );
        let refused = f
            .form(address, "/token", &[("grant_type", "unknown")])
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{address:?}");
        for reply in [&login, &refreshed, &refused] {
            assert_eq!(
                reply.header("access-control-allow-origin"),
                Some(APP),
                "{address:?}"
            );
            assert_eq!(
                reply.header("access-control-expose-headers"),
                Some("DPoP-Nonce"),
                "{address:?}"
            );
            assert!(reply.header("dpop-nonce").is_some(), "{address:?}");
        }
    }
}

#[tokio::test]
async fn each_issued_token_is_counted_once() {
    for address in BOTH {
        let f = setup().await;
        let login = f.login(address).await;
        let device =
            f.h.identity()
                .device_authorize(
                    &f.realm,
                    &DeviceAuthorizationRequest {
                        client_id: f.client.clone(),
                        scope: Some("openid".into()),
                        resource: None,
                    },
                )
                .expect("device authorization");
        f.h.identity()
            .approve_device(&f.realm, &device.user_code, &f.user)
            .expect("approve");
        for extra in [
            [
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    login.json["refresh_token"].as_str().expect("refresh token"),
                ),
            ],
            [("grant_type", "client_credentials"), ("state", "unused")],
            [("grant_type", DEVICE), ("device_code", &device.device_code)],
        ] {
            let reply = f.form(address, "/token", &extra).await;
            assert_eq!(
                reply.status,
                StatusCode::OK,
                "{address:?} {extra:?}: {}",
                reply.json
            );
        }
        let realm = f.realm.as_uuid().to_string();
        let metrics = hearth::metrics::metrics();
        for grant in [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            DEVICE,
        ] {
            let count = metrics
                .tokens_issued_total
                .with_label_values(&[realm.as_str(), grant])
                .get();
            assert!(
                (count - 1.0).abs() < f64::EPSILON,
                "{address:?} {grant}: {count}"
            );
        }
        let attempts = metrics
            .auth_attempts_total
            .with_label_values(&[realm.as_str(), "success"])
            .get();
        assert!(
            (attempts - 1.0).abs() < f64::EPSILON,
            "{address:?}: {attempts}"
        );
    }
}

#[tokio::test]
async fn the_session_gauge_returns_to_its_start_after_a_revocation() {
    let gauge = &hearth::metrics::metrics().active_sessions;
    for address in BOTH {
        let f = setup().await;
        let before = gauge.get();
        let login = f.login(address).await;
        assert!(
            (gauge.get() - before - 1.0).abs() < f64::EPSILON,
            "{address:?}"
        );
        for attempt in 1..=2 {
            let reply = f
                .form(
                    address,
                    "/revoke",
                    &[(
                        "token",
                        login.json["refresh_token"].as_str().expect("refresh token"),
                    )],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{address:?}: {}", reply.json);
            assert!(
                (gauge.get() - before).abs() < f64::EPSILON,
                "{address:?}, revocation {attempt}"
            );
        }
    }
}

#[tokio::test]
async fn a_missing_parameter_is_an_invalid_request() {
    let f = setup().await;
    for address in BOTH {
        for grant in ["authorization_code", "refresh_token", DEVICE] {
            let reply = f.form(address, "/token", &[("grant_type", grant)]).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{address:?} {grant}");
            assert_eq!(
                reply.json["error"], "invalid_request",
                "{address:?} {grant}"
            );
        }
    }
}

#[tokio::test]
async fn the_key_set_can_be_cached() {
    let f = setup().await;
    for address in BOTH {
        let reply = f
            .send(address, "GET", "/.well-known/jwks.json", &[], String::new())
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{address:?}");
        assert_eq!(
            reply.header("cache-control"),
            Some("max-age=3600, must-revalidate"),
            "{address:?}"
        );
    }
}

#[tokio::test]
async fn every_endpoint_answers_under_the_realms_own_address() {
    let f = setup().await;
    let bearer = format!("Bearer {}", f.session_token());
    let headers = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let consent = format!("/oauth/consents/{}", f.client.as_uuid());
    let new_client = serde_json::json!({
        "client_name": "made through the realm address",
        "redirect_uris": [REDIRECT_URI],
    })
    .to_string();
    for address in BOTH {
        f.h.identity()
            .grant_consent(
                &f.realm,
                &ConsentGrant {
                    key: ConsentKey {
                        user_id: f.user.clone(),
                        client_id: f.client.clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".into()],
                    via: ConsentSurface::Web,
                },
            )
            .expect("consent");
        for (method, path, body, expected) in [
            ("GET", "/userinfo", "", StatusCode::OK),
            ("GET", "/v1/me/permissions", "", StatusCode::OK),
            ("GET", "/oauth/consents", "", StatusCode::OK),
            ("DELETE", consent.as_str(), "", StatusCode::NO_CONTENT),
            (
                "POST",
                "/oauth/authorize",
                r#"{"permission":"hearth.users.admin"}"#,
                StatusCode::OK,
            ),
            ("POST", "/clients", new_client.as_str(), StatusCode::CREATED),
        ] {
            let reply = f
                .send(address, method, path, &headers, body.to_string())
                .await;
            assert_eq!(
                reply.status, expected,
                "{address:?} {method} {path}: {}",
                reply.json
            );
            if path == "/oauth/authorize" {
                assert_eq!(reply.json["allowed"], true, "{address:?}");
            }
        }
    }
}

#[tokio::test]
async fn the_realm_in_the_address_decides() {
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
    let reply = f
        .send(
            Address::Realm,
            "GET",
            "/v1/me/permissions",
            &[("authorization", &bearer), ("x-realm-id", &other_id)],
            String::new(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json["error"], "realm_mismatch");

    let unknown = Fixture {
        realm_name: "no-such-realm".into(),
        ..f
    };
    let reply = unknown
        .send(
            Address::Realm,
            "GET",
            "/v1/me/permissions",
            &[("authorization", &bearer)],
            String::new(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.json["error"], "realm_not_found");
}

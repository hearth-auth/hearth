use hearth_test_support::common::{self, ListedExchange};

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{ClientId, RealmId, Uri, UserId};
use hearth::identity::tokens::{decode_claims_unverified, Audience};
use hearth::identity::{
    AccessTokenAuthorization, ClientCredentialsRequest, ClientTrustLevel, CreateRealmRequest,
    CreateUserRequest, IdentityError, RegisterClientRequest, RegisterProtectedResourceRequest,
    Rfc8693Request, SessionContext, TokenIntrospectionRequest, TokenIssuanceContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const API: &str = "https://mcp.example.com";
const OTHER_API: &str = "https://files.example.com";
const SECRET: &str = "resource-server-secret-0123456789";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    server: ClientId,
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let id = h.identity();
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: format!("aud-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("aud-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Admin".into(),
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
    let server = id
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "resource-server".into(),
                client_secret: Some(SECRET.into()),
                grant_types: vec!["client_credentials".into(), EXCHANGE.into()],
                declared_scopes: vec!["openid".into()],
                trust_level: ClientTrustLevel::FirstParty,
                access_token_authorization: AccessTokenAuthorization::Introspection,
                ..RegisterClientRequest::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    for uri in [API, OTHER_API] {
        id.register_protected_resource(
            &realm,
            &RegisterProtectedResourceRequest {
                resource_uri: uri.into(),
                display_name: uri.into(),
                scopes: vec![],
                required_claims: vec![],
                introspection_client_id: (uri == API).then(|| server.clone()),
            },
        )
        .expect("register resource");
    }
    Fixture {
        h,
        realm,
        user,
        server,
    }
}

impl Fixture {
    fn token(&self, resource: Option<&str>) -> String {
        self.token_of(resource, Some(&self.server))
    }

    fn token_of(&self, resource: Option<&str>, client: Option<&ClientId>) -> String {
        let id = self.h.identity();
        let session = id
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("session");
        id.issue_tokens_with_context(
            &self.realm,
            &self.user,
            session.id(),
            &TokenIssuanceContext {
                client_id: client.cloned(),
                resource: resource.map(|r| Uri::try_from(r.to_string()).expect("uri")),
                granted_scopes: std::iter::once("openid".to_string()).collect(),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("tokens")
        .access_token()
        .to_string()
    }

    fn exchange(&self, subject: &str, resource: Option<&str>, audience: Option<&str>) -> String {
        self.h
            .identity()
            .listed_exchange(
                &self.realm,
                &Rfc8693Request {
                    client_id: self.server.clone(),
                    subject_token: subject.to_string(),
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                    actor_token: None,
                    actor_token_type: None,
                    requested_token_type: None,
                    scope: Some("openid".into()),
                    resource: resource.map(str::to_string),
                    audience: audience.map(str::to_string),
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .expect("token exchange")
            .access_token
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let app = router(Arc::new(AppState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            self.h.clock_arc(),
        )));
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("x-realm-id", self.realm.as_uuid().to_string());
        let body = match body {
            Some(json) => {
                req = req.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let resp = app
            .oneshot(req.body(body).expect("request"))
            .await
            .expect("response");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

fn audience(token: &str) -> Audience {
    decode_claims_unverified(token).expect("claims").aud
}

#[tokio::test]
async fn a_token_for_another_api_does_not_open_hearths_own_apis() {
    let f = setup().await;
    let own = f.token_of(None, None);
    let bound = f.token(Some(API));
    let exchanged = f.exchange(&f.token(None), Some(API), None);
    assert_eq!(audience(&own), Audience::single("hearth"));
    assert_eq!(audience(&bound), Audience::single(API));
    assert_eq!(audience(&exchanged), Audience::single(API));

    for uri in [
        "/admin/users",
        "/scim/v2/Users",
        "/oauth/consents",
        "/userinfo",
        "/v1/me/permissions",
    ] {
        let (status, body) = f.call("GET", uri, &own, None).await;
        assert_eq!(status, StatusCode::OK, "control on {uri}: {body}");
        for token in [&bound, &exchanged] {
            let (status, body) = f.call("GET", uri, token, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
        }
    }
}

#[tokio::test]
async fn a_client_credentials_token_for_an_api_names_only_that_api() {
    let f = setup().await;
    for (resource, expected) in [(None, "hearth"), (Some(API), API)] {
        let token =
            f.h.identity()
                .client_credentials_token(
                    &f.realm,
                    &ClientCredentialsRequest {
                        client_id: f.server.clone(),
                        client_secret: Some(SECRET.into()),
                        resource: resource.map(str::to_string),
                        scope: None,
                        dpop_jkt: None,
                        client_assertion_type: None,
                        client_assertion: None,
                    },
                )
                .expect("client credentials")
                .access_token()
                .to_string();
        assert_eq!(audience(&token), Audience::single(expected));
    }
}

#[tokio::test]
async fn an_api_can_check_a_token_that_was_issued_for_it() {
    let f = setup().await;
    let bound = f.token(Some(API));

    for (resource, allowed) in [(Some(API), true), (None, true), (Some(OTHER_API), false)] {
        let mut ask = serde_json::json!({ "permission": "hearth.admin" });
        if let Some(resource) = resource {
            ask["resource"] = resource.into();
        }
        let (status, body) = f.call("POST", "/oauth/authorize", &bound, Some(ask)).await;
        assert_eq!(status, StatusCode::OK, "{resource:?}: {body}");
        assert_eq!(body["allowed"], allowed, "{resource:?}: {body}");
    }

    let introspected =
        f.h.identity()
            .introspect_token(
                &f.realm,
                &TokenIntrospectionRequest {
                    token: bound,
                    token_type_hint: None,
                    introspecting_client_id: Some(f.server.clone()),
                },
            )
            .expect("introspect");
    assert!(introspected.active);
    assert_eq!(
        serde_json::to_value(&introspected.aud).expect("aud as JSON"),
        API
    );
}

#[tokio::test]
async fn an_api_can_exchange_its_token_for_another_api_but_not_for_hearth() {
    let f = setup().await;
    let bound = f.token(Some(API));

    let onward = f.exchange(&bound, Some(OTHER_API), None);
    assert_eq!(audience(&onward), Audience::single(OTHER_API));
    assert_eq!(
        audience(&f.exchange(&bound, None, None)),
        Audience::single(API)
    );

    let refused = f.h.identity().listed_exchange(
        &f.realm,
        &Rfc8693Request {
            client_id: f.server.clone(),
            subject_token: bound,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: Some("openid".into()),
            resource: None,
            audience: Some("hearth".into()),
            dpop_jkt: None,
            dpop_jti: None,
        },
    );
    assert!(
        matches!(
            refused,
            Err(IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_target",
                ..
            })
        ),
        "no way back to Hearth: {refused:?}"
    );
}

#[tokio::test]
async fn only_the_named_client_introspects_a_resource_token() {
    let f = setup().await;
    let own = f.token(None);
    let tokens = [
        ("issued", f.token(Some(API))),
        (
            "exchanged for a resource",
            f.exchange(&own, Some(API), None),
        ),
        (
            "exchanged for an audience",
            f.exchange(&own, None, Some(API)),
        ),
    ];
    let ask = |token: &str, caller: &ClientId| {
        f.h.identity()
            .introspect_token(
                &f.realm,
                &TokenIntrospectionRequest {
                    token: token.to_string(),
                    token_type_hint: None,
                    introspecting_client_id: Some(caller.clone()),
                },
            )
            .expect("introspect")
            .active
    };
    for (what, token) in &tokens {
        assert!(ask(token, &f.server), "{what}: the API's own client");
    }
    for mode in [
        AccessTokenAuthorization::Embedded,
        AccessTokenAuthorization::Introspection,
        AccessTokenAuthorization::Decision,
    ] {
        let other =
            f.h.identity()
                .register_client(
                    &f.realm,
                    &RegisterClientRequest {
                        client_name: format!("other-{mode:?}"),
                        client_secret: Some(SECRET.into()),
                        grant_types: vec!["client_credentials".into()],
                        access_token_authorization: mode,
                        ..RegisterClientRequest::default()
                    },
                )
                .expect("register client")
                .client_id()
                .clone();
        for (what, token) in &tokens {
            assert!(!ask(token, &other), "{what}: another client, {mode:?}");
        }
        assert_eq!(
            ask(&own, &other),
            mode != AccessTokenAuthorization::Embedded,
            "a token for Hearth, {mode:?}"
        );
    }
}

#[tokio::test]
async fn a_device_token_works_at_the_requested_api_only() {
    use hearth::identity::DeviceAuthorizationRequest;

    let f = setup().await;
    let id = f.h.identity();
    let device = id
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "tv".into(),
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:device_code".into(),
                    "refresh_token".into(),
                ],
                trust_level: ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    let start = |resource: &str| {
        id.device_authorize(
            &f.realm,
            &DeviceAuthorizationRequest {
                client_id: device.clone(),
                scope: Some("openid".into()),
                resource: Some(resource.into()),
            },
        )
    };
    assert!(
        matches!(
            start("https://unknown.example.com"),
            Err(IdentityError::InvalidTarget { .. })
        ),
        "an unregistered resource"
    );

    let started = start(API).expect("device authorization");
    id.approve_device(&f.realm, &started.user_code, &f.user)
        .expect("approve");
    let poll =
        |resource| id.poll_device_token(&f.realm, &started.device_code, &device, None, resource);
    let refused = poll(Some(OTHER_API));
    assert!(
        matches!(refused, Err(IdentityError::InvalidTarget { .. })),
        "the grant holds another resource: {:?}",
        refused.err()
    );
    let tokens = poll(Some(API)).expect("tokens");
    assert_eq!(audience(tokens.access_token()), Audience::single(API));
    let refreshed = id
        .refresh_tokens(&f.realm, tokens.refresh_token(), None, None)
        .expect("refresh");
    assert_eq!(audience(refreshed.access_token()), Audience::single(API));
}

#[tokio::test]
async fn the_token_endpoints_read_the_resource_of_a_device_request() {
    let f = setup().await;
    let device =
        f.h.identity()
            .register_client(
                &f.realm,
                &RegisterClientRequest {
                    client_name: "tv".into(),
                    grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
                    trust_level: ClientTrustLevel::FirstParty,
                    ..RegisterClientRequest::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone();
    let realm =
        f.h.identity()
            .get_realm(&f.realm)
            .expect("realm")
            .expect("realm")
            .name()
            .to_string();
    for uri in [
        "/device_authorization".to_string(),
        format!("/realms/{realm}/device_authorization"),
    ] {
        for (resource, expected) in [
            (API, StatusCode::OK),
            ("https://unknown.example.com", StatusCode::BAD_REQUEST),
        ] {
            let (status, body) = f
                .call(
                    "POST",
                    &uri,
                    "",
                    Some(serde_json::json!({
                        "client_id": device.as_uuid().to_string(),
                        "scope": "openid",
                        "resource": resource,
                    })),
                )
                .await;
            assert_eq!(status, expected, "{uri} {resource}: {body}");
        }
    }
}

#[tokio::test]
async fn an_exchange_names_one_target() {
    let f = setup().await;
    let own = f.token(None);
    let both = |resource: &str, audience: &str| {
        f.h.identity().listed_exchange(
            &f.realm,
            &Rfc8693Request {
                client_id: f.server.clone(),
                subject_token: own.clone(),
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some("openid".into()),
                resource: Some(resource.into()),
                audience: Some(audience.into()),
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
    };
    let refused = both(API, OTHER_API);
    assert!(
        matches!(
            refused,
            Err(IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_target",
                ..
            })
        ),
        "{refused:?}"
    );
    let same = both(API, API).expect("one target, named twice");
    assert_eq!(audience(&same.access_token), Audience::single(API));
}

#[tokio::test]
async fn an_exchange_refuses_a_token_type_that_hearth_does_not_issue() {
    let f = setup().await;
    let own = f.token(None);
    let asking_for = |kind: &str| {
        f.h.identity().rfc8693_token_exchange(
            &f.realm,
            &Rfc8693Request {
                client_id: f.server.clone(),
                subject_token: own.clone(),
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: Some(kind.into()),
                scope: Some("openid".into()),
                resource: Some(API.into()),
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
    };
    for kind in ["refresh_token", "id_token", "jwt", "saml2"] {
        let answer = asking_for(&format!("urn:ietf:params:oauth:token-type:{kind}"));
        assert!(
            matches!(
                answer,
                Err(IdentityError::TokenExchangeRejected {
                    oauth_error: "invalid_request",
                    ..
                })
            ),
            "{kind}: {answer:?}"
        );
    }
    let answer = asking_for("urn:ietf:params:oauth:token-type:access_token").expect("exchange");
    assert_eq!(
        answer.issued_token_type,
        "urn:ietf:params:oauth:token-type:access_token"
    );
}

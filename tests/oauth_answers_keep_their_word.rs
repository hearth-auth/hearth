use hearth_test_support::common;

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClaimMapping, ClaimProfile, ClaimSource, Clock, RealmId, SystemClock, UserId};
use hearth::identity::{
    ClientTrustLevel, CreateRealmRequest, CreateUserRequest, DcrPolicy, OAuthClient, RealmConfig,
    RegisterClientRequest, SessionContext, TokenIssuanceContext, UpdateClientRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const SECRET: &str = "a-client-secret-for-tests-1!";
const ORIGIN: &str = "https://spa.example.com";
const MAGIC_LINK: &str = "urn:hearth:grant-type:magic-link";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const EMAIL: &str = "ada@answers.test";

struct Rig {
    h: common::TestHarness,
    api: axum::Router,
    realm: RealmId,
    realm_name: String,
    user: UserId,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn challenge(&self) -> &str {
        self.header("www-authenticate").unwrap_or_default()
    }
}

async fn rig(config: RealmConfig) -> Rig {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_name = format!("word-{}", uuid::Uuid::new_v4().simple());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(config),
        })
        .expect("realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: EMAIL.into(),
                display_name: "Ada".into(),
                ..Default::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let api = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    Rig {
        h,
        api,
        realm,
        realm_name,
        user,
    }
}

impl Rig {
    fn client(&self, request: RegisterClientRequest) -> OAuthClient {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: format!("app-{}", uuid::Uuid::new_v4().simple()),
                    ..request
                },
            )
            .expect("client")
    }

    fn public_app(&self) -> OAuthClient {
        self.client(RegisterClientRequest {
            redirect_uris: vec![format!("{ORIGIN}/cb")],
            cors_origins: vec![ORIGIN.into()],
            grant_types: vec!["authorization_code".into()],
            trust_level: ClientTrustLevel::FirstParty,
            require_consent: false,
            ..Default::default()
        })
    }

    fn machine(&self, grant_types: &[&str]) -> OAuthClient {
        self.client(RegisterClientRequest {
            client_secret: Some(SECRET.into()),
            redirect_uris: vec![format!("{ORIGIN}/cb")],
            grant_types: grant_types.iter().map(ToString::to_string).collect(),
            trust_level: ClientTrustLevel::FirstParty,
            require_consent: false,
            ..Default::default()
        })
    }

    fn user_token(&self, client: &OAuthClient, scope: &str, jkt: Option<String>) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(client.client_id().clone()),
                    granted_scopes: scope.split_whitespace().map(str::to_string).collect(),
                    dpop_jkt: jkt,
                    ..Default::default()
                },
            )
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn give_permissions(&self, names: &[&str]) {
        let role = self
            .h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: "reader".into(),
                    description: None,
                    permissions: names
                        .iter()
                        .map(|p| Permission::new(*p).expect("permission"))
                        .collect(),
                    parent_roles: Vec::new(),
                    scope_kind: hearth::rbac::RoleScopeKind::Realm,
                },
            )
            .expect("role");
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(self.user.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assignment");
    }

    fn realm_knows(&self, name: &str) {
        self.h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: "unassigned".into(),
                    description: None,
                    permissions: vec![Permission::new(name).expect("permission")],
                    parent_roles: Vec::new(),
                    scope_kind: hearth::rbac::RoleScopeKind::Realm,
                },
            )
            .expect("role");
    }

    fn magic_link(&self) -> String {
        self.h
            .identity()
            .request_magic_link(&self.realm, EMAIL)
            .expect("magic link")
            .token()
            .to_string()
    }

    async fn send(&self, request: axum::http::request::Builder, body: Body) -> Answer {
        let request = request
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .body(body)
            .expect("request");
        self.raw(request).await
    }

    async fn raw(&self, request: Request<Body>) -> Answer {
        let resp = self.api.clone().oneshot(request).await.expect("response");
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Answer {
            status,
            headers,
            body,
        }
    }

    async fn get(&self, path: &str, token: &str) -> Answer {
        self.send(
            Request::get(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::ORIGIN, ORIGIN),
            Body::empty(),
        )
        .await
    }

    async fn post(&self, path: &str, params: &[(&str, &str)]) -> Answer {
        self.post_as(path, params, None, None).await
    }

    async fn post_as(
        &self,
        path: &str,
        params: &[(&str, &str)],
        basic: Option<(&OAuthClient, &str)>,
        proof: Option<&str>,
    ) -> Answer {
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        let mut request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ORIGIN, ORIGIN);
        if let Some((client, secret)) = basic {
            let pair = format!("{}:{secret}", client.client_id().as_uuid());
            request = request.header(
                header::AUTHORIZATION,
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(pair)
                ),
            );
        }
        if let Some(proof) = proof {
            request = request.header("dpop", proof);
        }
        self.send(request, Body::from(form)).await
    }

    fn claims(&self, access_token: &str) -> Arc<hearth::identity::TokenClaims> {
        self.h
            .identity()
            .validate_token(&self.realm, access_token)
            .expect("a live token")
    }
}

fn id(client: &OAuthClient) -> String {
    client.client_id().as_uuid().to_string()
}

struct ProofKey(EcdsaKeyPair);

impl ProofKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                .expect("key"),
        )
    }

    fn proof(&self, method: &str, htu: &str, nonce: Option<&str>) -> String {
        let public = self.0.public_key().as_ref();
        let jwk = json!({
            "crv": "P-256", "kty": "EC",
            "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&public[33..65]),
        });
        let mut claims = json!({
            "htm": method, "htu": htu, "iat": SystemClock.now().as_secs(),
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD
                .encode(json!({"alg": "ES256", "jwk": jwk, "typ": "dpop+jwt"}).to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self
            .0
            .sign(&SystemRandom::new(), signed.as_bytes())
            .expect("signature");
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

fn short_tokens() -> RealmConfig {
    RealmConfig {
        access_token_ttl_micros: Some(60 * 1_000_000),
        ..RealmConfig::default()
    }
}

#[tokio::test]
async fn a_machine_token_lives_as_long_as_the_realm_says() {
    let rig = rig(short_tokens()).await;
    let app = rig.machine(&["client_credentials", JWT_BEARER]);
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
    rig.h
        .identity()
        .update_client(
            &rig.realm,
            app.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(URL_SAFE_NO_PAD.encode(key.public_key().as_ref()))),
                ..Default::default()
            },
        )
        .expect("assertion key");
    let issuer = rig
        .h
        .identity()
        .realm_oidc_discovery(&rig.realm)
        .expect("discovery")
        .issuer;
    let named = id(&app);
    let now = SystemClock.now().as_secs();
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "kid": "k", "typ": "JWT"}).to_string()),
        URL_SAFE_NO_PAD.encode(
            json!({
                "iss": named, "sub": named, "aud": issuer, "iat": now, "exp": now + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            })
            .to_string()
        )
    );
    let assertion = format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).as_ref())
    );

    let client_id = id(&app);
    for params in [
        vec![
            ("grant_type", "client_credentials"),
            ("client_id", &client_id),
            ("client_secret", SECRET),
        ],
        vec![
            ("grant_type", JWT_BEARER),
            ("client_id", &client_id),
            ("assertion", &assertion),
        ],
    ] {
        let answer = rig.post("/token", &params).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.body["expires_in"], 60, "{}", params[0].1);
        let claims = rig.claims(answer.body["access_token"].as_str().expect("token"));
        assert_eq!(claims.exp - claims.iat, 60, "{}", params[0].1);
    }
}

#[tokio::test]
async fn a_page_of_a_registered_origin_reads_the_user_answers() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.public_app();
    let token = rig.user_token(&app, "openid email", None);
    let other = rig.user_token(&rig.machine(&["client_credentials"]), "openid", None);

    for path in ["/userinfo", "/v1/me/permissions"] {
        let preflight = rig
            .send(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header("access-control-request-method", "GET"),
                Body::empty(),
            )
            .await;
        assert_eq!(preflight.status, StatusCode::NO_CONTENT, "{path}");
        assert!(
            preflight
                .header("access-control-allow-methods")
                .is_some_and(|m| m.split(", ").any(|m| m == "GET")),
            "{path}: a page may ask with GET"
        );

        let answer = rig.get(path, &token).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
        assert_eq!(
            answer.header("access-control-allow-origin"),
            Some(ORIGIN),
            "{path}"
        );
        assert_eq!(answer.header("vary"), Some("Origin"), "{path}");
        assert_eq!(answer.header("access-control-allow-credentials"), None);

        let answer = rig.get(path, &other).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        assert_eq!(
            answer.header("access-control-allow-origin"),
            None,
            "{path}: the origin is not registered for the application of this token"
        );

        let answer = rig.get(path, "garbage").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(answer.header("access-control-allow-origin"), None, "{path}");
    }

    let answer = rig.get("/userinfo", &format!("{token}x")).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.header("access-control-allow-origin"),
        Some(ORIGIN),
        "the page can read why its token is refused"
    );
    assert_eq!(answer.body["error"], "invalid_token");
}

#[tokio::test]
async fn userinfo_shows_only_the_permissions_of_its_token() {
    let rig = rig(rights_claim()).await;
    rig.give_permissions(&["docs.view", "docs.erase"]);
    let app = rig.public_app();

    let narrow = rig.user_token(&app, "openid docs.view", None);
    let answer = rig.get("/userinfo", &narrow).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["rights"], json!(["docs.view"]));

    let wide = rig.user_token(&app, "openid", None);
    let answer = rig.get("/userinfo", &wide).await;
    assert_eq!(
        answer.body["rights"],
        json!(["docs.erase", "docs.view"]),
        "a token that was not narrowed keeps the full list"
    );
}

fn rights_claim() -> RealmConfig {
    RealmConfig {
        claim_profile: Some(ClaimProfile {
            mappings: vec![ClaimMapping {
                claim: "rights".into(),
                source: ClaimSource::EffectivePermissions,
                include_in_access_token: false,
                include_in_id_token: false,
                include_in_userinfo: true,
                first_party_only: false,
                required_scopes: None,
                allowed_clients: None,
            }],
            updated_at: None,
        }),
        ..RealmConfig::default()
    }
}

#[tokio::test]
async fn userinfo_shows_an_outside_app_only_what_the_user_agreed_to() {
    let rig = rig(rights_claim()).await;
    rig.give_permissions(&["docs.view", "docs.erase"]);
    let bundle = |names: &[&str]| {
        let spec = hearth::rbac::ScopeSpec {
            name: "use:docs".into(),
            permissions: Some(names.iter().map(ToString::to_string).collect()),
        };
        rig.h
            .rbac()
            .reconcile_scopes(&rig.realm, &[spec])
            .expect("scope");
    };
    bundle(&["docs.view"]);
    let app = rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        grant_types: vec!["authorization_code".into()],
        ..Default::default()
    });
    rig.h
        .identity()
        .grant_consent(
            &rig.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.user.clone(),
                    client_id: app.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".into(), "use:docs".into()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");
    let token = rig.user_token(&app, "openid use:docs", None);
    bundle(&["docs.view", "docs.erase"]);
    let answer = rig.get("/userinfo", &token).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["rights"], json!(["docs.view"]));
}

#[tokio::test]
async fn userinfo_shows_a_delegate_only_what_its_token_holds() {
    let rig = rig(rights_claim()).await;
    rig.give_permissions(&["docs.view", "docs.erase"]);
    let app = rig.machine(&[
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ]);
    let subject = rig.user_token(&app, "openid docs.view", None);
    let caller = Some((&app, SECRET));
    let answer = rig
        .post_as(
            "/token",
            &[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("subject_token", &subject),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
            ],
            caller,
            None,
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let delegated = answer.body["access_token"].as_str().expect("token");
    let claims = rig.claims(delegated);
    assert!(claims.act.is_some() && claims.permissions.is_empty());
    assert_eq!(claims.scope.as_deref(), Some("docs.view openid"));
    let answer = rig.get("/userinfo", delegated).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let rights = answer.body["rights"].as_array().map_or(0, Vec::len);
    assert_eq!(rights, 0, "no more than its token: {}", answer.body);
}

#[tokio::test]
async fn the_magic_link_grant_checks_its_application() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.public_app();
    let confidential = rig.machine(&["authorization_code"]);
    let outside = rig.client(RegisterClientRequest {
        redirect_uris: vec!["https://other.example/cb".into()],
        grant_types: vec!["authorization_code".into()],
        ..Default::default()
    });
    let link = rig.magic_link();
    let unknown = uuid::Uuid::new_v4().to_string();
    let (own, secret_app, third) = (id(&app), id(&confidential), id(&outside));

    for (what, extra, status, error) in [
        ("no application", vec![], 401, "invalid_client"),
        (
            "an unknown one",
            vec![("client_id", unknown.as_str())],
            401,
            "invalid_client",
        ),
        (
            "a confidential one without its secret",
            vec![("client_id", secret_app.as_str())],
            401,
            "invalid_client",
        ),
        (
            "a confidential one with a wrong secret",
            vec![("client_id", secret_app.as_str()), ("client_secret", "no")],
            401,
            "invalid_client",
        ),
        (
            "one that needs consent",
            vec![("client_id", third.as_str())],
            400,
            "unauthorized_client",
        ),
    ] {
        let mut params = vec![("grant_type", MAGIC_LINK), ("token", link.as_str())];
        params.extend(extra);
        let answer = rig.post("/token", &params).await;
        assert_eq!(answer.status.as_u16(), status, "{what}: {}", answer.body);
        assert_eq!(answer.body["error"], error, "{what}");
    }

    let answer = rig
        .post(
            "/token",
            &[
                ("grant_type", MAGIC_LINK),
                ("token", &link),
                ("client_id", &own),
            ],
        )
        .await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "a refused application does not use up the link: {}",
        answer.body
    );
    let claims = rig.claims(answer.body["access_token"].as_str().expect("token"));
    assert_eq!(claims.client_id(), Some(id(&app).as_str()));

    let answer = rig
        .post_as(
            "/token",
            &[("grant_type", MAGIC_LINK), ("token", &rig.magic_link())],
            Some((&confidential, SECRET)),
            None,
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

#[tokio::test]
async fn an_agent_cannot_redeem_a_magic_link() {
    let rig = rig(RealmConfig::default()).await;
    let agent = rig
        .h
        .identity()
        .create_agent_with_login(
            &rig.realm,
            &hearth::identity::CreateAgentRequest {
                display_name: "Helper".into(),
                description: None,
                owner: hearth::identity::AgentOwner::User(rig.user.clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            &hearth::identity::AgentLoginRequest::default(),
            None,
        )
        .expect("agent");
    let widened = rig.h.identity().update_client(
        &rig.realm,
        agent.login.client_id(),
        &UpdateClientRequest {
            trust_level: Some(ClientTrustLevel::FirstParty),
            ..Default::default()
        },
    );
    assert!(
        matches!(
            widened,
            Err(hearth::identity::IdentityError::InvalidInput { .. })
        ),
        "an agent stays an outside app: {widened:?}"
    );
    let agent_id = id(&agent.login);
    let agent_secret = agent.client_secret.expect("secret").expose().to_string();
    let link = rig.magic_link();
    let answer = rig
        .post(
            "/token",
            &[
                ("grant_type", MAGIC_LINK),
                ("token", &link),
                ("client_id", &agent_id),
                ("client_secret", &agent_secret),
            ],
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["error"], "unauthorized_client");
}

#[tokio::test]
async fn a_magic_link_gives_an_application_no_more_than_it_asks_for() {
    let rig = rig(RealmConfig::default()).await;
    rig.give_permissions(&["docs.view", "docs.erase"]);
    let own = id(&rig.public_app());
    let link = rig.magic_link();
    let answer = rig
        .post(
            "/token",
            &[
                ("grant_type", MAGIC_LINK),
                ("token", &link),
                ("client_id", &own),
                ("scope", "openid docs.view"),
            ],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let claims = rig.claims(answer.body["access_token"].as_str().expect("token"));
    assert_eq!(claims.permissions, ["docs.view"]);
}

#[tokio::test]
async fn a_magic_link_narrows_to_a_permission_that_the_user_lacks() {
    let rig = rig(RealmConfig::default()).await;
    rig.give_permissions(&["docs.admin", "docs.erase"]);
    rig.realm_knows("docs.view");
    let own = id(&rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        trust_level: ClientTrustLevel::FirstParty,
        require_consent: false,
        ..Default::default()
    }));
    let answer = rig
        .post(
            "/token",
            &[
                ("grant_type", MAGIC_LINK),
                ("token", &rig.magic_link()),
                ("client_id", &own),
                ("scope", "openid docs.view"),
            ],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let claims = rig.claims(answer.body["access_token"].as_str().expect("token"));
    assert!(claims.permissions.is_empty(), "{:?}", claims.permissions);

    let refreshed = rig
        .post(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    answer.body["refresh_token"].as_str().expect("refresh"),
                ),
                ("client_id", &own),
            ],
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let claims = rig.claims(refreshed.body["access_token"].as_str().expect("token"));
    assert!(claims.permissions.is_empty(), "{:?}", claims.permissions);
}

#[tokio::test]
async fn a_magic_link_outlives_a_wrong_scope_and_then_works_once() {
    let rig = rig(RealmConfig::default()).await;
    let own = id(&rig.public_app());
    let link = rig.magic_link();
    let redeem = |scope: &'static str| {
        let (rig, own, link) = (&rig, &own, &link);
        async move {
            rig.post(
                "/token",
                &[
                    ("grant_type", MAGIC_LINK),
                    ("token", link),
                    ("client_id", own),
                    ("scope", scope),
                ],
            )
            .await
        }
    };
    let wrong = redeem("docs.nope").await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.body);
    assert_eq!(wrong.body["error"], "invalid_scope");

    let first = redeem("openid").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert!(
        first.body.get("refresh_token").is_none(),
        "the application may not use a refresh token: {}",
        first.body
    );

    let second = redeem("openid").await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST, "{}", second.body);
    assert_eq!(second.body["error"], "invalid_grant");
    assert_eq!(second.body["error_code"], "HEARTH_MAGIC_LINK_INVALID");
}

#[tokio::test]
async fn a_magic_link_is_no_second_factor_for_an_application_that_wants_one() {
    let rig = rig(RealmConfig::default()).await;
    let strict = rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        grant_types: vec!["authorization_code".into()],
        trust_level: ClientTrustLevel::FirstParty,
        require_consent: false,
        mfa_required: Some(true),
        ..Default::default()
    });
    let answer = rig
        .post(
            "/token",
            &[
                ("grant_type", MAGIC_LINK),
                ("token", &rig.magic_link()),
                ("client_id", &id(&strict)),
            ],
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["error"], "invalid_grant");
    assert_eq!(answer.body["error_code"], "HEARTH_MFA_REQUIRED");
}

#[tokio::test]
async fn a_magic_link_answer_is_bound_when_the_application_proves_a_key() {
    let rig = rig(RealmConfig::default()).await;
    let bound = rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        grant_types: vec!["authorization_code".into()],
        trust_level: ClientTrustLevel::FirstParty,
        require_consent: false,
        dpop_bound_access_tokens: true,
        ..Default::default()
    });
    let client_id = id(&bound);
    let link = rig.magic_link();
    let params = [
        ("grant_type", MAGIC_LINK),
        ("token", link.as_str()),
        ("client_id", client_id.as_str()),
    ];
    let refused = rig.post("/token", &params).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_dpop_proof");

    let key = ProofKey::new();
    let htu = rig.h.identity().oidc_discovery().token_endpoint;
    let nonce = refused.header("dpop-nonce").expect("nonce").to_string();
    let proof = key.proof("POST", &htu, Some(&nonce));
    let answer = rig.post_as("/token", &params, None, Some(&proof)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["token_type"], "DPoP");
    let claims = rig.claims(answer.body["access_token"].as_str().expect("token"));
    assert!(claims.cnf.is_some(), "the token is bound to the proven key");
}

#[tokio::test]
async fn a_refused_token_comes_with_a_challenge() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.public_app();
    for path in ["/userinfo", "/v1/me/permissions", "/oauth/consents"] {
        let answer = rig.get(path, "garbage").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(
            answer.challenge().starts_with("Bearer ")
                && answer.challenge().contains("error=\"invalid_token\""),
            "{path}: {}",
            answer.challenge()
        );
        assert_eq!(answer.body["error_code"], "HEARTH_TOKEN_INVALID", "{path}");

        let bare = rig.send(Request::get(path), Body::empty()).await;
        assert_eq!(bare.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(bare.challenge().starts_with("Bearer"), "{path}");
        assert!(
            !bare.challenge().contains("error="),
            "{path}: a request without a token gets no error code (RFC 6750 section 3.1)"
        );
    }

    let bound = rig.user_token(&app, "openid", Some("some-key-thumbprint".into()));
    for scheme in ["DPoP", "Bearer"] {
        let sent = format!("{scheme} {bound}");
        let request = Request::get("/userinfo").header(header::AUTHORIZATION, sent);
        let answer = rig.send(request, Body::empty()).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{scheme}");
        assert!(
            answer.challenge().starts_with("DPoP ")
                && answer.challenge().contains("algs=\"ES256 EdDSA\""),
            "{scheme}: {}",
            answer.challenge()
        );
    }
}

#[tokio::test]
async fn the_token_endpoint_answers_in_the_words_of_the_standard() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.machine(&["authorization_code"]);
    let public = id(&rig.public_app());

    let wrong = rig
        .post_as(
            "/token",
            &[("grant_type", "client_credentials")],
            Some((&app, "wrong")),
            None,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["error"], "invalid_client");
    assert_eq!(wrong.body["error_code"], "HEARTH_INVALID_CLIENT");
    assert!(
        wrong.challenge().starts_with("Basic "),
        "{}",
        wrong.challenge()
    );

    let not_allowed = rig
        .post_as(
            "/token",
            &[("grant_type", "client_credentials")],
            Some((&app, SECRET)),
            None,
        )
        .await;
    assert_eq!(not_allowed.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_allowed.body["error"], "unauthorized_client");

    let unknown = rig.post("/token", &[("grant_type", "x")]).await;
    assert_eq!(unknown.body["error"], "unsupported_grant_type");

    let missing = rig
        .post(
            "/token",
            &[("grant_type", "authorization_code"), ("client_id", &public)],
        )
        .await;
    assert_eq!(missing.body["error"], "invalid_request");
    assert_eq!(missing.body["error_code"], "HEARTH_INVALID_INPUT");

    for (what, request, body) in [
        (
            "broken JSON",
            Request::post("/token").header(header::CONTENT_TYPE, "application/json"),
            "{",
        ),
        ("an empty request", Request::post("/token"), ""),
    ] {
        let answer = rig.send(request, Body::from(body)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(answer.body["error"], "invalid_request", "{what}");
        assert_eq!(answer.body["error_code"], "HEARTH_INVALID_INPUT", "{what}");
    }

    let plain = Request::post("/token").header(header::CONTENT_TYPE, "text/plain");
    let answer = rig.send(plain, Body::from("grant_type=x")).await;
    assert_eq!(answer.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(answer.body["error"], "invalid_request");

    let no_realm = rig
        .raw(
            Request::post("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=x"))
                .expect("request"),
        )
        .await;
    assert_eq!(no_realm.status, StatusCode::BAD_REQUEST);
    assert_eq!(no_realm.body["error_code"], "HEARTH_INVALID_INPUT");

    let pushed = rig
        .post(
            "/as/par",
            &[
                ("client_id", &public),
                ("response_type", "code"),
                ("redirect_uri", "https://evil.test/cb"),
                ("scope", "openid"),
                (
                    "code_challenge",
                    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                ),
                ("code_challenge_method", "S256"),
            ],
        )
        .await;
    assert_eq!(pushed.status, StatusCode::BAD_REQUEST);
    assert_eq!(pushed.body["error"], "invalid_request", "{}", pushed.body);
    assert_eq!(pushed.body["error_code"], "HEARTH_INVALID_REDIRECT_URI");

    let implicit = [
        ("client_id", public.as_str()),
        ("response_type", "token"),
        ("redirect_uri", "https://spa.example.com/cb"),
    ];
    let pushed = rig.post("/as/par", &implicit).await;
    assert_eq!(pushed.status, StatusCode::BAD_REQUEST);
    assert_eq!(pushed.body["error"], "unsupported_response_type");
}

#[tokio::test]
async fn a_token_exchange_names_the_kind_of_its_subject_token() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.machine(&["urn:ietf:params:oauth:grant-type:token-exchange"]);
    let subject = rig.user_token(&app, "openid", None);
    let unnamed = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", &subject),
    ];
    let named = [
        &unnamed[..],
        &[(
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        )],
    ]
    .concat();
    let caller = Some((&app, SECRET));
    let answer = rig.post_as("/token", &unnamed, caller, None).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["error"], "invalid_request");

    let answer = rig.post_as("/token", &named, caller, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let exchanged = answer.body["access_token"].as_str().expect("token");
    let answer = rig
        .post_as("/introspect", &[("token", exchanged)], caller, None)
        .await;
    assert_eq!(answer.body["active"], true, "{}", answer.body);
    assert_eq!(
        answer.body["act"]["sub"],
        rig.claims(exchanged)
            .act
            .as_ref()
            .expect("an actor")
            .sub
            .as_str(),
        "the answer names the application that acts"
    );
}

#[tokio::test]
async fn a_scope_that_names_an_unknown_permission_is_refused() {
    let rig = rig(RealmConfig::default()).await;
    rig.give_permissions(&["docs.view"]);
    let app = rig.public_app();
    let session = rig
        .h
        .identity()
        .create_session(&rig.realm, &rig.user, &SessionContext::default())
        .expect("session");
    let refused = rig.h.identity().issue_tokens_with_context(
        &rig.realm,
        &rig.user,
        session.id(),
        &TokenIssuanceContext {
            client_id: Some(app.client_id().clone()),
            granted_scopes: ["openid", "no.such"].map(String::from).into(),
            ..Default::default()
        },
    );
    assert!(
        matches!(
            refused,
            Err(hearth::identity::IdentityError::InvalidScope { .. })
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_permission_that_somebody_holds_directly_is_no_unknown_scope() {
    let rig = rig(RealmConfig::default()).await;
    let other = rig
        .h
        .identity()
        .create_user(
            &rig.realm,
            &CreateUserRequest {
                email: "bea@answers.test".into(),
                display_name: "Bea".into(),
                ..Default::default()
            },
        )
        .expect("user");
    rig.h
        .rbac()
        .grant_user_permission(
            &rig.realm,
            &hearth::rbac::UserPermissionGrant {
                realm_id: rig.realm.clone(),
                user_id: other.id().clone(),
                permission: Permission::new("beta.access").expect("permission"),
                scope: Scope::Realm,
                granted_at: SystemClock.now(),
                granted_by: None,
            },
        )
        .expect("a direct grant");
    let token = rig.user_token(&rig.public_app(), "openid beta.access", None);
    let claims = rig.claims(&token);
    assert_eq!(claims.scope.as_deref(), Some("openid"), "left out");
    assert!(claims.permissions.is_empty(), "{:?}", claims.permissions);
}

#[tokio::test]
async fn a_device_request_names_an_unknown_scope_at_once() {
    let rig = rig(RealmConfig::default()).await;
    rig.realm_knows("docs.view");
    let app = id(&rig.client(RegisterClientRequest {
        grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
        trust_level: ClientTrustLevel::FirstParty,
        ..Default::default()
    }));
    let ask = |scope| {
        let params = [("client_id", app.as_str()), ("scope", scope)];
        let (rig, params) = (&rig, params);
        async move { rig.post("/device_authorization", &params).await }
    };
    let refused = ask("openid no.such").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_scope");
    let started = ask("openid docs.view").await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
}

#[tokio::test]
async fn the_root_discovery_follows_the_realm_that_it_speaks_for() {
    let only = |policy| async move {
        let h = common::TestHarness::in_process().await.expect("harness");
        h.identity()
            .create_realm(&CreateRealmRequest {
                name: "only".into(),
                config: Some(RealmConfig {
                    dcr_policy: policy,
                    ..RealmConfig::default()
                }),
            })
            .expect("realm");
        let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_default_realm(Some("only".into()));
        let answer = router(Arc::new(state))
            .oneshot(
                Request::get("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("answer");
        let body = to_bytes(answer.into_body(), 1 << 20).await.expect("body");
        let doc: Value = serde_json::from_slice(&body).expect("JSON");
        doc.get("registration_endpoint").is_some()
    };
    assert!(!only(None).await, "registration is off");
    assert!(only(Some(DcrPolicy::Open)).await, "registration is on");
}

#[tokio::test]
async fn discovery_offers_registration_only_where_it_is_on() {
    let off = rig(RealmConfig::default()).await;
    let on = rig(RealmConfig {
        dcr_policy: Some(DcrPolicy::Open),
        ..RealmConfig::default()
    })
    .await;
    for (rig, offered) in [(&off, false), (&on, true)] {
        let path = format!(
            "/realms/{}/.well-known/openid-configuration",
            rig.realm_name
        );
        let doc = rig.send(Request::get(path), Body::empty()).await.body;
        assert_eq!(doc.get("registration_endpoint").is_some(), offered, "{doc}");
        assert_eq!(doc["frontchannel_logout_supported"], true);
        assert!(doc.get("resource_indicators_supported").is_none(), "{doc}");
        assert_eq!(doc["frontchannel_logout_session_supported"], true);

        let path = format!(
            "/.well-known/oauth-protected-resource/realms/{}",
            rig.realm_name
        );
        let doc = rig.send(Request::get(path), Body::empty()).await.body;
        assert_eq!(
            doc["scopes_supported"],
            json!(["openid", "profile", "email"]),
            "only what the realm knows"
        );
    }
}

#[tokio::test]
async fn a_registration_keeps_its_logout_addresses() {
    let rig = rig(RealmConfig {
        dcr_policy: Some(DcrPolicy::Open),
        ..RealmConfig::default()
    })
    .await;
    let addresses = BTreeMap::from([
        (
            "post_logout_redirect_uris",
            json!([format!("{ORIGIN}/bye")]),
        ),
        ("backchannel_logout_uri", json!(format!("{ORIGIN}/bcl"))),
        ("frontchannel_logout_uri", json!(format!("{ORIGIN}/fcl"))),
    ]);
    let register = |changed: Option<(&'static str, Value)>| {
        let mut body = json!({
            "client_name": "Reg",
            "redirect_uris": [format!("{ORIGIN}/cb")],
            "token_endpoint_auth_method": "none",
        });
        for (name, value) in addresses.clone().into_iter().chain(changed) {
            body[name] = value;
        }
        rig.send(
            Request::post("/register").header(header::CONTENT_TYPE, "application/json"),
            Body::from(body.to_string()),
        )
    };
    let answer = register(None).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    for (name, value) in &addresses {
        assert_eq!(&answer.body[name], value, "{name}");
    }
    let client_id = answer.body["client_id"]
        .as_str()
        .and_then(|raw| raw.parse().ok())
        .map(hearth::core::ClientId::new)
        .expect("client id");
    let stored = rig
        .h
        .identity()
        .get_client(&rig.realm, &client_id)
        .expect("read")
        .expect("client");
    assert_eq!(
        stored.post_logout_redirect_uris(),
        [format!("{ORIGIN}/bye")]
    );
    assert_eq!(
        stored.backchannel_logout_uri(),
        Some(format!("{ORIGIN}/bcl").as_str())
    );
    assert_eq!(
        stored.frontchannel_logout_uri(),
        Some(format!("{ORIGIN}/fcl").as_str())
    );

    for bad in [
        ("post_logout_redirect_uris", json!(["not a uri"])),
        ("backchannel_logout_uri", json!("http://app.example.com/x")),
        ("frontchannel_logout_uri", json!("ftp://app.example.com/x")),
    ] {
        let name = bad.0;
        let answer = register(Some(bad)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(answer.body["error"], "invalid_client_metadata", "{name}");
    }
}

#[tokio::test]
async fn an_assertion_grant_refuses_a_public_application_with_a_secret() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.client(RegisterClientRequest {
        grant_types: vec![JWT_BEARER.into()],
        ..Default::default()
    });
    let params = [
        ("grant_type", JWT_BEARER),
        ("client_id", &id(&app)),
        ("assertion", "a.b.c"),
    ];
    let with_secret = [&params[..], &[("client_secret", SECRET)]].concat();
    for (sent, basic) in [
        (&with_secret[..], None),
        (&params[..], Some((&app, SECRET))),
    ] {
        let answer = rig.post_as("/token", sent, basic, None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert_eq!(answer.body["error"], "invalid_client");
    }
    let empty = [&params[..], &[("client_secret", "")]].concat();
    let answer = rig.post("/token", &empty).await;
    assert_eq!(answer.body["error"], "invalid_grant", "{}", answer.body);
}

#[tokio::test]
async fn a_pushed_signed_request_names_the_key_of_its_sender() {
    let rig = rig(RealmConfig::default()).await;
    let key = Ed25519KeyPair::generate().expect("key");
    let jwks = json!({"keys": [{
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k",
        "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
    }]});
    let app = rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        grant_types: vec!["authorization_code".into()],
        jwks: Some(jwks.to_string()),
        client_secret: Some(SECRET.into()),
        ..Default::default()
    });
    let path = format!(
        "/realms/{}/.well-known/openid-configuration",
        rig.realm_name
    );
    let doc = rig.send(Request::get(path), Body::empty()).await.body;
    let now = SystemClock.now().as_secs();
    let thumbprint = |byte: u8| URL_SAFE_NO_PAD.encode([byte; 32]);
    let signed = |jkt: &str| {
        let claims = json!({
            "iss": id(&app), "client_id": id(&app), "aud": doc["issuer"],
            "exp": now + 300, "iat": now, "jti": uuid::Uuid::new_v4().to_string(),
            "response_type": "code", "redirect_uri": format!("{ORIGIN}/cb"), "scope": "openid",
            "code_challenge": thumbprint(7), "code_challenge_method": "S256", "dpop_jkt": jkt,
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "kid": "k"}).to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    };
    for (named, status) in [(1, StatusCode::CREATED), (2, StatusCode::BAD_REQUEST)] {
        let answer = rig
            .post(
                "/as/par",
                &[
                    ("client_id", &id(&app)),
                    ("client_secret", SECRET),
                    ("request", &signed(&thumbprint(named))),
                    ("dpop_jkt", &thumbprint(1)),
                ],
            )
            .await;
        assert_eq!(answer.status, status, "{}", answer.body);
        if status == StatusCode::BAD_REQUEST {
            assert_eq!(answer.body["error"], "invalid_dpop_proof");
        }
    }
}

#[tokio::test]
async fn a_sign_out_names_a_missing_hint() {
    let rig = rig(RealmConfig::default()).await;
    for (query, reason) in [
        ("", "id_token_hint is required"),
        ("?id_token_hint=x", "id_token_hint could not be parsed"),
    ] {
        let answer = rig
            .send(Request::get(format!("/end_session{query}")), Body::empty())
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.body["error"], "invalid_request");
        assert_eq!(answer.body["error_description"], reason);
    }
}

#[tokio::test]
async fn a_third_party_application_always_asks_the_user() {
    let rig = rig(RealmConfig::default()).await;
    let app = rig.client(RegisterClientRequest {
        redirect_uris: vec![format!("{ORIGIN}/cb")],
        ..Default::default()
    });
    let update = |trust_level, require_consent| {
        rig.h.identity().update_client(
            &rig.realm,
            app.client_id(),
            &UpdateClientRequest {
                trust_level,
                require_consent: Some(require_consent),
                ..Default::default()
            },
        )
    };
    for trust_level in [None, Some(ClientTrustLevel::ThirdParty)] {
        let refused = update(trust_level, false).expect_err("a third party must ask");
        assert!(refused.to_string().contains("require_consent"), "{refused}");
    }
    let stored = rig
        .h
        .identity()
        .get_client(&rig.realm, app.client_id())
        .expect("read")
        .expect("client");
    assert!(stored.has_consent_step());
    update(None, true).expect("the rule itself");
    update(Some(ClientTrustLevel::FirstParty), false).expect("a first-party application");
}

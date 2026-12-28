use hearth_test_support::common::{self, ListedExchange};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{RealmId, UserId};
use hearth::identity::oidc::TokenIntrospectionRequest;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest, OAuthClient,
    OidcTokenResponse, RegisterClientRequest, ResponseMode, TokenExchangeRequest,
};

const REDIRECT_URI: &str = "https://app.example.com/callback";
const VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

struct Env {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    client: OAuthClient,
}

async fn env() -> Env {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("token-cid-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("rp-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Relying Party User".into(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "standard-rp".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                require_consent: false,
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client");
    Env {
        h,
        realm,
        user,
        client,
    }
}

fn claims(jwt: &str) -> serde_json::Value {
    let payload = jwt.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn header_type(jwt: &str) -> String {
    let header = jwt.split('.').next().expect("a JWT");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
    header["typ"].as_str().expect("typ").to_string()
}

impl Env {
    fn with_header_type(&self, jwt: &str, header_type: &str) -> String {
        let key = self
            .h
            .identity()
            .export_realm_signing_key_pkcs8(&self.realm)
            .expect("the realm's key");
        let key =
            aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key).expect("key");
        let mut parts = jwt.split('.');
        let header = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
        let mut header: serde_json::Value = serde_json::from_slice(&header).unwrap();
        header["typ"] = header_type.into();
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            parts.next().expect("claims")
        );
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()));
        format!("{signed}.{signature}")
    }
}

fn issued(client: &OAuthClient) -> String {
    client.client_id().as_uuid().to_string()
}

fn assert_audience_is_the_client(label: &str, claims: &serde_json::Value, client_id: &str) {
    let aud_contains = match &claims["aud"] {
        serde_json::Value::String(s) => s == client_id,
        serde_json::Value::Array(list) => list.iter().any(|a| a == client_id),
        _ => false,
    };
    assert!(
        aud_contains,
        "{label}: aud must contain the client_id {client_id}; claims {claims}"
    );
    if let Some(azp) = claims.get("azp") {
        assert_eq!(azp, client_id, "{label}: azp must equal the client_id");
    }
}

impl Env {
    fn authorize(
        &self,
        response_mode: Option<ResponseMode>,
    ) -> hearth::identity::AuthorizationResponse {
        use data_encoding::BASE64URL_NOPAD;
        let challenge = BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes()).as_ref(),
        );
        self.h
            .identity()
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: self.client.client_id().clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    scope: "openid profile".into(),
                    state: "st".into(),
                    response_type: "code".into(),
                    user_id: self.user.clone(),
                    code_challenge: Some(challenge),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: Some("n-0S6_WzA2Mj".into()),
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode,
                    request: None,
                },
            )
            .expect("authorize")
    }

    fn code_exchange(&self) -> OidcTokenResponse {
        let code = self.authorize(None).code().to_string();
        self.h
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: self.client.client_id().clone(),
                    code,
                    redirect_uri: REDIRECT_URI.into(),
                    code_verifier: Some(VERIFIER.into()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("code exchange")
    }
}

#[tokio::test]
async fn id_token_aud_and_azp_are_the_issued_client_id() {
    let env = env().await;
    let tokens = env.code_exchange();
    let id = claims(tokens.id_token());
    assert_audience_is_the_client("code-exchange ID token", &id, &issued(&env.client));
}

#[tokio::test]
async fn access_token_and_introspection_client_id_are_the_issued_client_id() {
    let env = env().await;
    let tokens = env.code_exchange();
    let access = claims(tokens.access_token());
    assert_eq!(
        access["client_id"],
        issued(&env.client),
        "RFC 9068 §2.2: the access token's client_id claim; claims {access}"
    );

    let introspection = env
        .h
        .identity()
        .introspect_token(
            &env.realm,
            &TokenIntrospectionRequest {
                token: tokens.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(env.client.client_id().clone()),
            },
        )
        .expect("introspect");
    assert!(
        introspection.active,
        "the issuing client introspects its own token"
    );
    assert_eq!(
        introspection.client_id.as_deref(),
        Some(issued(&env.client).as_str()),
        "RFC 7662 §2.2: introspection names the client the token was issued to"
    );
}

#[tokio::test]
async fn end_session_refuses_an_id_token_hint_issued_to_another_client() {
    use hearth::identity::oidc::RpLogoutRequest;
    use hearth::identity::IdentityError;

    let env = env().await;
    let other = env
        .h
        .identity()
        .register_client(
            &env.realm,
            &RegisterClientRequest {
                client_name: "other-rp".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec!["authorization_code".into()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("other client");
    let tokens = env.code_exchange();
    let logout = |client: &OAuthClient| {
        env.h.identity().initiate_logout(
            &env.realm,
            &RpLogoutRequest {
                id_token_hint: Some(tokens.id_token().to_string()),
                session_id: None,
                post_logout_redirect_uri: None,
                client_id: Some(client.client_id().clone()),
                state: None,
            },
        )
    };

    let refused = logout(&other);
    assert!(
        matches!(refused, Err(IdentityError::ClientMismatch)),
        "a hint issued to another client must be refused, got {:?}",
        refused.map(|_| ())
    );
    assert!(
        env.h
            .identity()
            .validate_token(&env.realm, tokens.access_token())
            .is_ok(),
        "the refused logout revoked nothing"
    );
    logout(&env.client).expect("the hint's own client logs out");
}

#[tokio::test]
async fn the_header_type_says_what_kind_of_token_it_is() {
    let env = env().await;
    let first = env.code_exchange();
    let rotated = env
        .h
        .identity()
        .refresh_tokens(&env.realm, first.refresh_token(), None, None)
        .expect("refresh");
    let kinds = [
        ("access", header_type(first.access_token())),
        ("refresh", header_type(first.refresh_token())),
        ("ID", header_type(first.id_token())),
        ("rotated access", header_type(rotated.access_token())),
        ("rotated refresh", header_type(rotated.refresh_token())),
    ];
    assert_eq!(
        kinds.map(|(kind, typ)| format!("{kind}: {typ}")),
        [
            "access: at+jwt",
            "refresh: rt+jwt",
            "ID: JWT",
            "rotated access: at+jwt",
            "rotated refresh: rt+jwt",
        ]
    );
}

#[tokio::test]
async fn only_an_access_token_works_as_a_bearer_token() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use hearth::protocol::http::{router, AppState};
    use tower::ServiceExt as _;

    let env = env().await;
    let tokens = env.code_exchange();
    let state = AppState::new(
        env.h.identity_arc(),
        env.h.rbac_arc(),
        env.h.audit_arc(),
        env.h.clock_arc(),
    )
    .with_agent_approval(true);
    let app = router(std::sync::Arc::new(state));
    let send = |method: &'static str, path: &'static str, token: &str| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-realm-id", env.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"tool":"files.read"}"#))
            .expect("request");
        let app = app.clone();
        async move { app.oneshot(request).await.expect("response").status() }
    };
    let unnamed = env.with_header_type(tokens.access_token(), "JWT");
    for (method, path) in [
        ("GET", "/userinfo"),
        ("GET", "/v1/me/permissions"),
        ("GET", "/oauth/consents"),
        ("GET", "/admin/users"),
        ("GET", "/scim/v2/Users"),
        ("POST", "/v1/tools/invoke"),
    ] {
        let access = send(method, path, tokens.access_token()).await;
        assert!(
            path == "/scim/v2/Users" || access != StatusCode::UNAUTHORIZED,
            "{path}: the access token is recognised; got {access}"
        );
        for (kind, token) in [
            ("refresh", tokens.refresh_token()),
            ("ID", tokens.id_token()),
            ("access token under typ JWT", unnamed.as_str()),
        ] {
            assert_eq!(
                send(method, path, token).await,
                StatusCode::UNAUTHORIZED,
                "{path}: {kind}"
            );
        }
    }
}

#[tokio::test]
async fn only_an_access_token_can_be_introspected_or_exchanged() {
    use hearth::identity::{ClientCredentialsRequest, Rfc8693Request};

    const SECRET: &str = "token-kind-exchange-secret-012345";
    const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
    const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

    let env = env().await;
    let tokens = env.code_exchange();
    let service = env
        .h
        .identity()
        .register_client(
            &env.realm,
            &RegisterClientRequest {
                client_name: "service".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                client_secret: Some(SECRET.into()),
                grant_types: vec![
                    "client_credentials".into(),
                    "urn:ietf:params:oauth:grant-type:token-exchange".into(),
                ],
                declared_scopes: vec!["openid".into()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    let actor = env
        .h
        .identity()
        .client_credentials_token(
            &env.realm,
            &ClientCredentialsRequest {
                client_id: service.clone(),
                client_secret: Some(SECRET.into()),
                scope: Some("openid".into()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("actor token")
        .access_token()
        .to_string();
    let refusal = |subject: &str, actor: &str| {
        env.h
            .identity()
            .listed_exchange(
                &env.realm,
                &Rfc8693Request {
                    client_id: service.clone(),
                    subject_token: subject.into(),
                    subject_token_type: ACCESS_TOKEN.into(),
                    actor_token: Some(actor.into()),
                    actor_token_type: Some(JWT.into()),
                    requested_token_type: None,
                    scope: Some("openid".into()),
                    resource: None,
                    audience: None,
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .err()
            .map(|e| format!("{e:?}"))
            .unwrap_or_default()
    };
    let access = tokens.access_token();
    let unnamed = env.with_header_type(access, "JWT");
    for wrong in [tokens.refresh_token(), tokens.id_token(), &unnamed] {
        assert!(
            refusal(wrong, &actor).contains("invalid or expired subject_token"),
            "as the subject: {}",
            refusal(wrong, &actor)
        );
        assert!(
            refusal(access, wrong).contains("actor_token "),
            "as the actor: {}",
            refusal(access, wrong)
        );
        let answer = env
            .h
            .identity()
            .introspect_token(
                &env.realm,
                &TokenIntrospectionRequest {
                    token: wrong.to_string(),
                    token_type_hint: None,
                    introspecting_client_id: Some(env.client.client_id().clone()),
                },
            )
            .expect("introspection");
        assert!(!answer.active);
    }
    assert_eq!(refusal(access, &actor), "", "the control exchange works");
}

#[tokio::test]
async fn only_an_id_token_ends_a_session() {
    let env = env().await;
    let tokens = env.code_exchange();
    let logout = |hint: &str| {
        env.h.identity().initiate_logout(
            &env.realm,
            &hearth::identity::oidc::RpLogoutRequest {
                id_token_hint: Some(hint.to_string()),
                ..Default::default()
            },
        )
    };
    for (kind, hint) in [
        ("access", tokens.access_token()),
        ("refresh", tokens.refresh_token()),
    ] {
        let refused = logout(hint).err();
        assert!(
            matches!(refused, Some(hearth::identity::IdentityError::InvalidToken)),
            "{kind}: {refused:?}"
        );
        env.h
            .identity()
            .validate_token(&env.realm, tokens.access_token())
            .unwrap_or_else(|e| panic!("the session is still there after the {kind} token: {e}"));
    }
    logout(tokens.id_token()).expect("the ID token ends the session");
}

use hearth_test_support::common;

use std::str::FromStr as _;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{ClientId, Clock, FakeClock, RealmId, SessionId, Timestamp};
use hearth::identity::oidc::RpLogoutRequest;
use hearth::identity::prelude::*;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, DcrPolicy, EmbeddedIdentityEngine, IdTokenSigningAlg, IdentityConfig,
    IdentityError, OidcTokenResponse, RealmConfig, RegisterClientRequest, TokenExchangeRequest,
    TokenIntrospectionRequest, TokenRevocationRequest, UpdateClientRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt as _;

const REDIRECT_URI: &str = "https://rp.example.com/cb";
const PKCE_VERIFIER: &str = "rs256-verifier-abcdefghijklmnopqrstuvwxyz-0123456789";

struct DcrRealm {
    state: Arc<AppState>,
    name: String,
    id: RealmId,
}

fn dcr_realm(h: &common::TestHarness) -> DcrRealm {
    let name = format!("rs256-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: name.clone(),
            config: Some(RealmConfig {
                dcr_policy: Some(DcrPolicy::Open),
                ..Default::default()
            }),
        })
        .unwrap();
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));
    DcrRealm {
        state,
        name,
        id: realm.id().clone(),
    }
}

async fn send(state: &Arc<AppState>, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = router(Arc::clone(state)).oneshot(request).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn get_json(state: &Arc<AppState>, uri: &str) -> (StatusCode, serde_json::Value) {
    send(
        state,
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn realm_register(
    realm: &DcrRealm,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        &realm.state,
        Request::builder()
            .method("POST")
            .uri(format!("/realms/{}/register", realm.name))
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn global_register(
    realm: &DcrRealm,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        &realm.state,
        Request::builder()
            .method("POST")
            .uri("/register")
            .header("Content-Type", "application/json")
            .header("X-Realm-ID", realm.id.as_uuid().to_string())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

fn registration(extra: &serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({
        "client_name": "RS256 Relying Party",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code"],
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

fn client_id_of(body: &serde_json::Value) -> ClientId {
    ClientId::from_str(body["client_id"].as_str().expect("client_id")).expect("uuid client_id")
}

fn admin_register(
    engine: &dyn IdentityEngine,
    realm: &RealmId,
    alg: Option<&str>,
) -> Result<ClientId, IdentityError> {
    engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "Admin RP".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                id_token_signed_response_alg: alg.map(str::to_string),
                ..Default::default()
            },
        )
        .map(|c| c.client_id().clone())
}

fn new_user(engine: &dyn IdentityEngine, realm: &RealmId) -> hearth::core::UserId {
    engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("u-{}@rs256.test", uuid::Uuid::new_v4()),
                display_name: "RS256 User".to_string(),
                first_name: "R".to_string(),
                last_name: "S".to_string(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .unwrap()
        .id()
        .clone()
}

fn code_flow(engine: &dyn IdentityEngine, realm: &RealmId, client: &ClientId) -> OidcTokenResponse {
    let user = new_user(engine, realm);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest.as_ref());
    let code = engine
        .authorize(
            realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.clone(),
                redirect_uri: REDIRECT_URI.to_string(),
                scope: "openid".to_string(),
                state: "st".to_string(),
                response_type: "code".to_string(),
                user_id: user,
                code_challenge: Some(challenge),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some(format!("n-{}", uuid::Uuid::new_v4())),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string();
    engine
        .exchange_authorization_code(
            realm,
            &TokenExchangeRequest {
                client_id: client.clone(),
                code,
                redirect_uri: REDIRECT_URI.to_string(),
                code_verifier: Some(PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange authorization code")
}

fn jws_part(token: &str, index: usize) -> serde_json::Value {
    let segment = token.split('.').nth(index).expect("jws segment");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).expect("b64")).expect("json")
}

fn header_alg(token: &str) -> String {
    jws_part(token, 0)["alg"].as_str().expect("alg").to_string()
}

fn header_kid(token: &str) -> String {
    jws_part(token, 0)["kid"].as_str().expect("kid").to_string()
}

fn verify_against_jwks(token: &str, jwks: &serde_json::Value) -> serde_json::Value {
    let kid = header_kid(token);
    let jwk = jwks["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .unwrap_or_else(|| panic!("kid {kid} is not published in the JWKS: {jwks}"))
        .clone();
    let (signing_input, sig_b64) = token.rsplit_once('.').expect("jws");
    let sig = URL_SAFE_NO_PAD.decode(sig_b64).expect("sig");
    match jwk["kty"].as_str() {
        Some("RSA") => {
            assert_eq!(jwk["alg"], "RS256");
            let n = URL_SAFE_NO_PAD.decode(jwk["n"].as_str().unwrap()).unwrap();
            let e = URL_SAFE_NO_PAD.decode(jwk["e"].as_str().unwrap()).unwrap();
            aws_lc_rs::signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(
                    &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
                    signing_input.as_bytes(),
                    &sig,
                )
                .expect("RS256 signature must verify against the published RSA JWK");
        }
        Some("OKP") => {
            assert_eq!(jwk["alg"], "EdDSA");
            let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &x)
                .verify(signing_input.as_bytes(), &sig)
                .expect("EdDSA signature must verify against the published OKP JWK");
        }
        other => panic!("unexpected kty {other:?}"),
    }
    jwk
}

fn rsa_kids(jwks: &hearth::identity::JwksDocument) -> Vec<String> {
    jwks.keys
        .iter()
        .filter(|k| k.kty == "RSA")
        .map(|k| k.kid.clone())
        .collect()
}

fn session_of(token: &str) -> SessionId {
    let sid = jws_part(token, 1)["sid"].as_str().expect("sid").to_string();
    sid.parse().unwrap()
}

fn engine_with_clock(
    kek: Option<[u8; 32]>,
) -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<FakeClock>,
    Arc<dyn StorageEngine>,
) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_800_000_000 * 1_000_000,
    )));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            key_encryption_key: kek.map(hearth::identity::key_encryption::StorageKek::new),
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .unwrap();
    (dir, engine, clock, storage)
}

fn plain_realm(engine: &dyn IdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("rs256-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .unwrap()
        .id()
        .clone()
}

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn rsa_key_storage_key(realm: &RealmId) -> Vec<u8> {
    format!("realm:idtoken_rsa:{}", realm.as_uuid()).into_bytes()
}

fn rsa_retiring_blobs(storage: &Arc<dyn StorageEngine>, realm: &RealmId) -> usize {
    let start = format!("realm:idtoken_rsa_retiring:{}:", realm.as_uuid()).into_bytes();
    let mut end = start.clone();
    *end.last_mut().unwrap() += 1;
    storage.scan(&system_realm(), &start, &end).unwrap().len()
}

#[tokio::test]
async fn discovery_advertises_rs256_and_eddsa_for_id_tokens() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);

    for uri in [
        "/.well-known/openid-configuration".to_string(),
        format!("/realms/{}/.well-known/openid-configuration", realm.name),
    ] {
        let (status, doc) = get_json(&realm.state, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {doc}");
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            serde_json::json!(["RS256", "EdDSA"]),
            "{uri} must advertise RS256 (and never none/HS*)"
        );
    }
}

#[tokio::test]
async fn dynamic_registration_without_the_parameter_gets_rs256() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);

    let (status, body) = realm_register(&realm, registration(&serde_json::json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["id_token_signed_response_alg"], "RS256");
    let client = h
        .identity()
        .get_client(&realm.id, &client_id_of(&body))
        .unwrap()
        .unwrap();
    assert_eq!(
        client.id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256
    );

    let (status, body) = global_register(&realm, registration(&serde_json::json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["id_token_signed_response_alg"], "RS256");
}

#[tokio::test]
async fn dynamic_registration_honours_an_explicit_rs256_or_eddsa() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);

    for (requested, expected) in [
        ("RS256", IdTokenSigningAlg::Rs256),
        ("EdDSA", IdTokenSigningAlg::EdDsa),
    ] {
        for global in [false, true] {
            let body =
                registration(&serde_json::json!({ "id_token_signed_response_alg": requested }));
            let (status, resp) = if global {
                global_register(&realm, body).await
            } else {
                realm_register(&realm, body).await
            };
            assert_eq!(
                status,
                StatusCode::CREATED,
                "{requested} global={global}: {resp}"
            );
            assert_eq!(resp["id_token_signed_response_alg"], requested);
            let client = h
                .identity()
                .get_client(&realm.id, &client_id_of(&resp))
                .unwrap()
                .unwrap();
            assert_eq!(client.id_token_signed_response_alg(), expected);
        }
    }
}

#[tokio::test]
async fn dynamic_registration_refuses_unsupported_algorithms() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);

    for bad in [
        serde_json::json!("HS256"),
        serde_json::json!("none"),
        serde_json::json!("rs256"),
        serde_json::json!("ES256"),
        serde_json::json!("PS256"),
        serde_json::json!(""),
        serde_json::json!(256),
        serde_json::json!(["RS256"]),
    ] {
        let body = registration(&serde_json::json!({ "id_token_signed_response_alg": bad }));
        let (status, resp) = realm_register(&realm, body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "realm DCR accepted {bad}: {resp}"
        );
        assert_eq!(resp["error"], "invalid_client_metadata", "{bad}");
    }
    for bad in ["HS256", "none", "HS512", "RS512"] {
        let body = registration(&serde_json::json!({ "id_token_signed_response_alg": bad }));
        let (status, resp) = global_register(&realm, body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "global DCR accepted {bad}: {resp}"
        );
        assert_eq!(resp["error"], "invalid_client_metadata", "{bad}");
    }

    let page = h
        .identity()
        .list_clients(&realm.id, &hearth::core::PageRequest::new(0, 100))
        .unwrap();
    assert_eq!(
        page.total, 0,
        "a refused registration must not leave a client"
    );
    assert_eq!(
        rsa_kids(&h.identity().realm_jwks(&realm.id).unwrap()),
        [] as [std::string::String; 0]
    );
}

#[tokio::test]
async fn admin_registration_defaults_to_eddsa_and_validates_the_parameter() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();

    let default = admin_register(h.identity(), &realm, None).unwrap();
    let client = h.identity().get_client(&realm, &default).unwrap().unwrap();
    assert_eq!(
        client.id_token_signed_response_alg(),
        IdTokenSigningAlg::EdDsa
    );
    assert!(
        rsa_kids(&h.identity().realm_jwks(&realm).unwrap()).is_empty(),
        "an EdDSA registration must not provision an RSA key"
    );

    let rs = admin_register(h.identity(), &realm, Some("RS256")).unwrap();
    let client = h.identity().get_client(&realm, &rs).unwrap().unwrap();
    assert_eq!(
        client.id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256
    );

    for bad in ["HS256", "none", "rs256"] {
        assert!(
            matches!(
                admin_register(h.identity(), &realm, Some(bad)),
                Err(IdentityError::InvalidInput { .. })
            ),
            "{bad} must be refused by the engine"
        );
    }
}

fn admin_token(h: &common::TestHarness, realm: &RealmId) -> String {
    use hearth::rbac::{AssignRoleRequest, Scope, Subject};
    h.rbac().seed_realm(realm).expect("seed rbac");
    let user = new_user(h.identity(), realm);
    let role = h
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin");
    let session = h
        .identity()
        .create_session(realm, &user, &hearth::identity::SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, &user, session.id())
        .expect("issue")
        .access_token()
        .to_string()
}

async fn admin_call(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    realm: &RealmId,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send(
        state,
        Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn admin_rest_api_sets_and_validates_id_token_signed_response_alg() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let token = admin_token(&h, &realm);
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let (status, created) = admin_call(
        &state,
        "POST",
        "/admin/applications",
        &token,
        &realm,
        registration(&serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["id_token_signed_response_alg"], "EdDSA",
        "the admin surface defaults to EdDSA and says so"
    );
    let id = created["client_id"]
        .as_str()
        .expect("client_id")
        .to_string();

    let (status, body) = admin_call(
        &state,
        "PATCH",
        &format!("/admin/applications/{id}"),
        &token,
        &realm,
        serde_json::json!({ "id_token_signed_response_alg": "RS256" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id_token_signed_response_alg"], "RS256");
    assert_eq!(
        h.identity()
            .get_client(&realm, &ClientId::from_str(&id).unwrap())
            .unwrap()
            .unwrap()
            .id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256
    );

    let (status, body) = admin_call(
        &state,
        "PATCH",
        &format!("/admin/applications/{id}"),
        &token,
        &realm,
        serde_json::json!({ "id_token_signed_response_alg": "HS256" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "HS256 must be refused: {body}"
    );

    let (status, created) = admin_call(
        &state,
        "POST",
        "/admin/applications",
        &token,
        &realm,
        registration(&serde_json::json!({ "id_token_signed_response_alg": "none" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "none must be refused: {created}"
    );
}

#[tokio::test]
async fn rs256_client_receives_an_id_token_that_verifies_against_the_realm_jwks() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);
    let (status, body) = realm_register(&realm, registration(&serde_json::json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let client = client_id_of(&body);

    let tokens = code_flow(h.identity(), &realm.id, &client);
    assert_eq!(header_alg(tokens.id_token()), "RS256");
    assert_eq!(
        jws_part(tokens.id_token(), 1)["token_type"],
        "id_token",
        "only an ID token is ever RS256"
    );

    let (status, jwks) = get_json(
        &realm.state,
        &format!("/realms/{}/.well-known/jwks.json", realm.name),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{jwks}");
    let jwk = verify_against_jwks(tokens.id_token(), &jwks);
    assert_eq!(jwk["kty"], "RSA");
    assert_eq!(jwk["use"], "sig");
    assert!(jwk["n"].as_str().is_some_and(|n| !n.is_empty()));
    assert_eq!(jwk["e"], "AQAB");
    assert!(
        jwk.get("x").is_none() && jwk.get("crv").is_none(),
        "an RSA JWK carries no OKP fields: {jwk}"
    );

    assert_eq!(header_alg(tokens.access_token()), "EdDSA");
    let access_jwk = verify_against_jwks(tokens.access_token(), &jwks);
    assert_eq!(access_jwk["kty"], "OKP");
    let access = h
        .identity()
        .validate_token(&realm.id, tokens.access_token())
        .expect("the EdDSA access token must still validate");
    assert_eq!(access.token_type, "access");
    assert_eq!(
        access.sub,
        jws_part(tokens.id_token(), 1)["sub"].as_str().expect("sub"),
        "the access token and the RS256 ID token describe the same user"
    );
}

#[tokio::test]
async fn eddsa_client_keeps_eddsa_id_tokens() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let client = admin_register(h.identity(), &realm, None).unwrap();

    let tokens = code_flow(h.identity(), &realm, &client);
    assert_eq!(header_alg(tokens.id_token()), "EdDSA");
    assert_eq!(header_alg(tokens.access_token()), "EdDSA");
    let jwks = h.identity().realm_jwks(&realm).unwrap();
    assert!(rsa_kids(&jwks).is_empty(), "no RS256 client, no RSA key");
    assert!(jwks.keys.iter().all(|k| k.kty == "OKP"));
}

#[tokio::test]
async fn updating_a_client_switches_its_id_token_algorithm() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let client = admin_register(h.identity(), &realm, None).unwrap();

    let update = |alg: &str| {
        h.identity().update_client(
            &realm,
            &client,
            &UpdateClientRequest {
                id_token_signed_response_alg: Some(alg.to_string()),
                ..Default::default()
            },
        )
    };
    assert!(matches!(
        update("HS256"),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert_eq!(
        h.identity()
            .get_client(&realm, &client)
            .unwrap()
            .unwrap()
            .id_token_signed_response_alg(),
        IdTokenSigningAlg::EdDsa,
        "a refused update must change nothing"
    );

    let updated = update("RS256").expect("switch to RS256");
    assert_eq!(
        updated.id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256
    );
    let tokens = code_flow(h.identity(), &realm, &client);
    assert_eq!(header_alg(tokens.id_token()), "RS256");

    update("EdDSA").expect("switch back");
    let tokens = code_flow(h.identity(), &realm, &client);
    assert_eq!(header_alg(tokens.id_token()), "EdDSA");
}

#[tokio::test]
async fn device_grant_signs_the_id_token_with_the_clients_algorithm() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Device RP".to_string(),
                redirect_uris: Vec::new(),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
                id_token_signed_response_alg: Some("RS256".to_string()),
                ..Default::default()
            },
        )
        .unwrap()
        .client_id()
        .clone();
    let user = new_user(h.identity(), &realm);
    let auth = h
        .identity()
        .device_authorize(
            &realm,
            &hearth::identity::DeviceAuthorizationRequest {
                client_id: client.clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .unwrap();
    h.identity()
        .approve_device(&realm, &auth.user_code, &user)
        .unwrap();
    let tokens = h
        .identity()
        .poll_device_token(&realm, &auth.device_code, &client, None, None)
        .unwrap();
    assert_eq!(header_alg(tokens.id_token()), "RS256");
    assert_eq!(header_alg(tokens.access_token()), "EdDSA");
    let jwks = serde_json::to_value(h.identity().realm_jwks(&realm).unwrap()).unwrap();
    verify_against_jwks(tokens.id_token(), &jwks);
}

#[tokio::test]
async fn an_rs256_id_token_is_never_accepted_as_an_access_token() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = dcr_realm(&h);
    let (_, body) = realm_register(&realm, registration(&serde_json::json!({}))).await;
    let tokens = code_flow(h.identity(), &realm.id, &client_id_of(&body));
    let id_token = tokens.id_token();
    assert_eq!(header_alg(id_token), "RS256");

    assert!(matches!(
        h.identity().validate_token(&realm.id, id_token),
        Err(IdentityError::InvalidToken)
    ));

    let introspection = h
        .identity()
        .introspect_token(
            &realm.id,
            &TokenIntrospectionRequest {
                token: id_token.to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .unwrap();
    assert!(
        !introspection.active,
        "an RS256 ID token must introspect inactive"
    );

    let (status, body) = send(
        &realm.state,
        Request::builder()
            .method("GET")
            .uri(format!("/realms/{}/userinfo", realm.name))
            .header("Authorization", format!("Bearer {id_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "userinfo accepted an RS256 token: {body}"
    );

    let control = h
        .identity()
        .validate_token(&realm.id, tokens.access_token())
        .expect("control: the access token validates");
    assert_eq!(
        control.token_type, "access",
        "control: the EdDSA access token from the same grant is accepted as an access token"
    );
}

#[tokio::test]
async fn an_rs256_logout_token_verifies_and_is_good_for_nothing_else() {
    let (sent, mut notices) = tokio::sync::mpsc::unbounded_channel();
    let dispatcher = hearth::protocol::http::BackchannelLogoutDispatcher::with_delivery(Arc::new(
        move |_: &str, token: &str| {
            let _ = sent.send(token.to_owned());
            Ok(())
        },
    ));
    let h = common::TestHarness::in_process_with_identity(
        |identity| identity.backchannel_logout = dispatcher,
        Arc::new(hearth::core::SystemClock) as Arc<dyn Clock>,
    )
    .await
    .unwrap();
    let realm = h.create_realm();
    let client = admin_register(h.identity(), &realm, Some("RS256")).unwrap();
    h.identity()
        .update_client(
            &realm,
            &client,
            &UpdateClientRequest {
                backchannel_logout_uri: Some(Some("https://app.example.com/bcl".to_string())),
                ..Default::default()
            },
        )
        .expect("a logout address");
    let first = code_flow(h.identity(), &realm, &client);
    h.identity()
        .initiate_logout(
            &realm,
            &RpLogoutRequest {
                id_token_hint: Some(first.id_token().to_string()),
                ..Default::default()
            },
        )
        .expect("logout");
    let logout_token = &tokio::time::timeout(std::time::Duration::from_secs(10), notices.recv())
        .await
        .expect("a notice within 10 s")
        .expect("an open channel");
    assert_eq!(header_alg(logout_token), "RS256");
    let jwks = serde_json::to_value(h.identity().realm_jwks(&realm).unwrap()).unwrap();
    let jwk = verify_against_jwks(logout_token, &jwks);
    assert_eq!(jwk["kid"], header_kid(first.id_token()).as_str());

    assert!(matches!(
        h.identity().validate_token(&realm, logout_token),
        Err(IdentityError::InvalidToken)
    ));
    let introspection = h
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: logout_token.clone(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .unwrap();
    assert!(!introspection.active);
    let as_hint = h.identity().initiate_logout(
        &realm,
        &RpLogoutRequest {
            id_token_hint: Some(logout_token.clone()),
            ..Default::default()
        },
    );
    assert!(
        matches!(as_hint, Err(IdentityError::InvalidToken)),
        "got {as_hint:?}"
    );
}

#[tokio::test]
async fn an_rs256_id_token_hint_ends_the_session_and_a_forged_one_does_not() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let client = admin_register(h.identity(), &realm, Some("RS256")).unwrap();
    let tokens = code_flow(h.identity(), &realm, &client);
    assert_eq!(
        header_alg(tokens.id_token()),
        "RS256",
        "precondition: the hint under test is an RS256 ID token"
    );
    let session = session_of(tokens.id_token());
    assert!(h
        .identity()
        .get_session(&realm, &session)
        .unwrap()
        .is_some());

    let mut parts: Vec<String> = tokens.id_token().split('.').map(str::to_string).collect();
    let mut claims = jws_part(tokens.id_token(), 1);
    claims["sub"] = serde_json::json!("00000000-0000-0000-0000-000000000000");
    parts[1] = URL_SAFE_NO_PAD.encode(claims.to_string());
    let forged = parts.join(".");
    let refused = h.identity().initiate_logout(
        &realm,
        &RpLogoutRequest {
            id_token_hint: Some(forged),
            ..Default::default()
        },
    );
    assert!(
        matches!(refused, Err(IdentityError::InvalidToken)),
        "a forged RS256 hint must fail signature verification, got {refused:?}"
    );
    assert!(
        h.identity()
            .get_session(&realm, &session)
            .unwrap()
            .is_some(),
        "a forged hint must revoke nothing"
    );

    let result = h
        .identity()
        .initiate_logout(
            &realm,
            &RpLogoutRequest {
                id_token_hint: Some(tokens.id_token().to_string()),
                ..Default::default()
            },
        )
        .expect("a genuine RS256 id_token_hint must be accepted");
    assert_eq!(result.session_id, session);
    assert!(h
        .identity()
        .get_session(&realm, &session)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn revoking_an_rs256_id_token_ends_its_session() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let client = admin_register(h.identity(), &realm, Some("RS256")).unwrap();
    let tokens = code_flow(h.identity(), &realm, &client);
    assert_eq!(
        header_alg(tokens.id_token()),
        "RS256",
        "precondition: the token under test is an RS256 ID token"
    );
    let session = session_of(tokens.id_token());
    assert!(h
        .identity()
        .get_session(&realm, &session)
        .unwrap()
        .is_some());

    h.identity()
        .revoke_token(
            &realm,
            &TokenRevocationRequest {
                token: tokens.id_token().to_string(),
                token_type_hint: None,
                revoking_client_id: Some(client.clone()),
            },
        )
        .unwrap();
    assert!(h
        .identity()
        .get_session(&realm, &session)
        .unwrap()
        .is_none());
}

#[test]
fn rotation_keeps_the_old_rsa_kid_valid_through_its_grace_period() {
    let (_dir, engine, clock, storage) = engine_with_clock(None);
    let realm = plain_realm(&engine);
    let client = admin_register(&engine, &realm, Some("RS256")).unwrap();

    let before = code_flow(&engine, &realm, &client);
    let old_kid = header_kid(before.id_token());
    assert_eq!(
        rsa_kids(&engine.realm_jwks(&realm).unwrap()),
        vec![old_kid.clone()]
    );

    engine.rotate_realm_signing_key(&realm, 3_600).unwrap();

    let after = code_flow(&engine, &realm, &client);
    let new_kid = header_kid(after.id_token());
    assert_ne!(new_kid, old_kid, "new ID tokens must use the new RSA key");
    let jwks = serde_json::to_value(engine.realm_jwks(&realm).unwrap()).unwrap();
    verify_against_jwks(before.id_token(), &jwks);
    verify_against_jwks(after.id_token(), &jwks);
    assert_eq!(rsa_retiring_blobs(&storage, &realm), 1);

    engine
        .initiate_logout(
            &realm,
            &RpLogoutRequest {
                id_token_hint: Some(before.id_token().to_string()),
                ..Default::default()
            },
        )
        .expect("an in-grace RS256 hint must be accepted");

    clock.advance(3_601 * 1_000_000);
    let kids = rsa_kids(&engine.realm_jwks(&realm).unwrap());
    assert_eq!(
        kids,
        vec![new_kid],
        "the retired RSA kid must leave the JWKS"
    );
    let refused = engine.initiate_logout(
        &realm,
        &RpLogoutRequest {
            id_token_hint: Some(before.id_token().to_string()),
            ..Default::default()
        },
    );
    assert!(
        matches!(refused, Err(IdentityError::InvalidToken)),
        "a hint signed by an RSA key past its grace deadline must be refused, got {refused:?}"
    );
}

#[test]
fn revoking_rotation_drops_the_old_rsa_key_immediately() {
    let (_dir, engine, _clock, storage) = engine_with_clock(None);
    let realm = plain_realm(&engine);
    let client = admin_register(&engine, &realm, Some("RS256")).unwrap();
    let before = code_flow(&engine, &realm, &client);
    assert_eq!(
        header_alg(before.id_token()),
        "RS256",
        "precondition: the token under test is an RS256 ID token, so `old_kid` is an RSA kid"
    );
    let old_kid = header_kid(before.id_token());
    assert_eq!(
        rsa_kids(&engine.realm_jwks(&realm).unwrap()),
        vec![old_kid.clone()]
    );

    engine.rotate_realm_signing_key(&realm, 3_600).unwrap();
    engine.rotate_realm_signing_key(&realm, 0).unwrap();

    let kids = rsa_kids(&engine.realm_jwks(&realm).unwrap());
    assert_eq!(kids.len(), 1);
    assert!(!kids.contains(&old_kid));
    assert_eq!(rsa_retiring_blobs(&storage, &realm), 0);
    let refused = engine.initiate_logout(
        &realm,
        &RpLogoutRequest {
            id_token_hint: Some(before.id_token().to_string()),
            ..Default::default()
        },
    );
    assert!(
        matches!(refused, Err(IdentityError::InvalidToken)),
        "a hint signed by a revoked RSA key must be refused, got {refused:?}"
    );
}

#[test]
fn rotation_does_not_create_an_rsa_key() {
    let (_dir, engine, _clock, storage) = engine_with_clock(None);
    let realm = plain_realm(&engine);
    engine.rotate_realm_signing_key(&realm, 3_600).unwrap();
    assert_eq!(
        rsa_kids(&engine.realm_jwks(&realm).unwrap()),
        [] as [std::string::String; 0]
    );
    assert!(storage
        .get(&system_realm(), &rsa_key_storage_key(&realm))
        .unwrap()
        .is_none());
}

#[test]
fn rsa_key_is_stored_enveloped_under_the_kek() {
    let (_dir, engine, _clock, storage) = engine_with_clock(Some([7u8; 32]));
    let realm = plain_realm(&engine);
    admin_register(&engine, &realm, Some("RS256")).unwrap();
    let raw = storage
        .get(&system_realm(), &rsa_key_storage_key(&realm))
        .unwrap()
        .expect("an RS256 registration provisions the key");
    assert!(
        raw.starts_with(b"HKEY"),
        "the RSA key must be HKEY-enveloped at rest"
    );
}

#[test]
fn realm_delete_removes_the_rsa_keys() {
    let (_dir, engine, _clock, storage) = engine_with_clock(None);
    let realm = plain_realm(&engine);
    admin_register(&engine, &realm, Some("RS256")).unwrap();
    engine.rotate_realm_signing_key(&realm, 3_600).unwrap();
    assert_eq!(rsa_retiring_blobs(&storage, &realm), 1);

    engine
        .update_realm(
            &realm,
            &hearth::identity::UpdateRealmRequest {
                status: Some(hearth::identity::RealmStatus::Archived),
                ..Default::default()
            },
        )
        .unwrap();
    engine.delete_realm(&realm).unwrap();
    assert!(storage
        .get(&system_realm(), &rsa_key_storage_key(&realm))
        .unwrap()
        .is_none());
    assert_eq!(rsa_retiring_blobs(&storage, &realm), 0);
}

#[tokio::test]
async fn concurrent_rs256_registrations_converge_on_one_rsa_key() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let identity = h.identity_arc();

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let identity = Arc::clone(&identity);
            let realm = realm.clone();
            std::thread::spawn(move || {
                let client = admin_register(identity.as_ref(), &realm, Some("RS256")).unwrap();
                code_flow(identity.as_ref(), &realm, &client)
                    .id_token()
                    .to_string()
            })
        })
        .collect();
    let id_tokens: Vec<String> = handles.into_iter().map(|t| t.join().unwrap()).collect();

    let jwks = h.identity().realm_jwks(&realm).unwrap();
    assert_eq!(
        rsa_kids(&jwks).len(),
        1,
        "exactly one RSA key: {:?}",
        rsa_kids(&jwks)
    );
    let jwks = serde_json::to_value(jwks).unwrap();
    for token in &id_tokens {
        assert_eq!(
            header_alg(token),
            "RS256",
            "every client here registered RS256, so every ID token must be RS256"
        );
        let jwk = verify_against_jwks(token, &jwks);
        assert_eq!(
            jwk["kty"], "RSA",
            "each ID token must verify against the single published RSA key"
        );
    }
}

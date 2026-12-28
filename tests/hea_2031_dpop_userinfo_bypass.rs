use hearth_test_support::common;

use std::sync::Arc;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use hearth::core::{ClientId, RealmId, UserId};
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest,
    RegisterClientRequest, TokenExchangeRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use tower::ServiceExt as _;

const REDIRECT_URI: &str = "https://example.com/callback";
const PKCE_VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567";

struct DPopKey {
    key_pair: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl DPopKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            pub_bytes,
        }
    }

    fn public_jwk_json(&self) -> serde_json::Value {
        let x = &self.pub_bytes[1..33];
        let y = &self.pub_bytes[33..65];
        let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x);
        let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y);
        serde_json::json!({"crv":"P-256","kty":"EC","x":x_b64,"y":y_b64})
    }

    fn thumbprint(&self) -> String {
        let jwk_str = serde_json::to_string(&self.public_jwk_json()).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, jwk_str.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.key_pair.sign(&rng, data).unwrap().as_ref().to_vec()
    }
}

fn make_resource_dpop_proof(key: &DPopKey, htm: &str, htu: &str, access_token: &str) -> String {
    let jwk = key.public_jwk_json();
    let header = serde_json::json!({"alg": "ES256", "jwk": jwk, "typ": "dpop+jwt"});
    let iat = SystemClock.now().as_secs();
    let jti = uuid::Uuid::new_v4().to_string();
    let ath_bytes = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, access_token.as_bytes());
    let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ath_bytes.as_ref());
    let claims = serde_json::json!({"htm": htm, "htu": htu, "iat": iat, "jti": jti, "ath": ath});

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header_b64 = b64.encode(serde_json::to_string(&header).unwrap().as_bytes());
    let claims_b64 = b64.encode(serde_json::to_string(&claims).unwrap().as_bytes());
    let msg = format!("{header_b64}.{claims_b64}");
    let sig = key.sign(msg.as_bytes());
    format!("{header_b64}.{claims_b64}.{}", b64.encode(&sig))
}

fn pkce_challenge() -> String {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn decode_claims_json(token: &str) -> serde_json::Value {
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    assert_eq!(parts.len(), 3, "token must be a 3-part JWT");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64-decode claims");
    serde_json::from_slice(&payload).expect("parse claims JSON")
}

struct Fixture {
    harness: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    user: UserId,
    access_token: String,
    dpop_key: DPopKey,
}

async fn setup() -> Fixture {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_name = format!("hea2031-{}", uuid::Uuid::new_v4());
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    harness.rbac().seed_realm(&realm).expect("seed realm");

    let user = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("victim-{}@hea2031.test", uuid::Uuid::new_v4()),
                display_name: "Victim".to_string(),
                first_name: "Victim".to_string(),
                last_name: "User".to_string(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect("create user");

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "hea2031-client".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    let dpop_key = DPopKey::generate();
    let jkt = dpop_key.thumbprint();

    let access_token = mint_bound_user_token(&harness, &realm, user.id(), client.client_id(), &jkt);

    let claims = decode_claims_json(&access_token);
    assert_eq!(
        claims["cnf"]["jkt"].as_str(),
        Some(jkt.as_str()),
        "fixture must mint a DPoP-bound access token; got claims: {claims}"
    );

    Fixture {
        harness,
        realm,
        realm_name,
        user: user.id().clone(),
        access_token,
        dpop_key,
    }
}

fn mint_bound_user_token(
    h: &common::TestHarness,
    realm: &RealmId,
    user_id: &UserId,
    client_id: &ClientId,
    jkt: &str,
) -> String {
    let auth = h
        .identity()
        .authorize(
            realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client_id.clone(),
                redirect_uri: REDIRECT_URI.to_string(),
                response_type: "code".to_string(),
                scope: "openid".to_string(),
                state: uuid::Uuid::new_v4().to_string(),
                nonce: None,
                code_challenge: Some(pkce_challenge()),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                resource: None,
                user_id: user_id.clone(),
                amr_values: vec![],
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    h.identity()
        .exchange_authorization_code(
            realm,
            &TokenExchangeRequest {
                client_id: client_id.clone(),
                code: auth.code().to_string(),
                redirect_uri: REDIRECT_URI.to_string(),
                code_verifier: Some(PKCE_VERIFIER.to_string()),
                dpop_jkt: Some(jkt.to_string()),
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange auth code")
        .access_token()
        .to_string()
}

fn app(f: &Fixture) -> axum::Router {
    router(Arc::new(AppState::new(
        f.harness.identity_arc(),
        f.harness.rbac_arc(),
        f.harness.audit_arc(),
        f.harness.clock_arc(),
    )))
}

async fn assert_dpop_rejected(resp: axum::response::Response) {
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "bound token replayed as plain Bearer must be 401"
    );
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["error"].as_str(),
        Some("invalid_token"),
        "error body must be invalid_token; got {json}"
    );
    assert!(
        json["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("DPoP")),
        "error_description must name the DPoP requirement (proves it was DPoP enforcement, \
         not a sub-parse or lookup failure); got: {json}"
    );
}

#[tokio::test]
async fn userinfo_rejects_bound_token_replayed_as_plain_bearer() {
    let f = setup().await;
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/userinfo")
                .header("Authorization", format!("Bearer {}", f.access_token))
                .header("X-Realm-ID", f.realm.as_uuid().to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_dpop_rejected(resp).await;
}

#[tokio::test]
async fn userinfo_accepts_bound_token_with_valid_dpop_proof() {
    let f = setup().await;
    let proof = make_resource_dpop_proof(
        &f.dpop_key,
        "GET",
        "https://hearth.local/userinfo",
        &f.access_token,
    );
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/userinfo")
                .header("Authorization", format!("DPoP {}", f.access_token))
                .header("X-Realm-ID", f.realm.as_uuid().to_string())
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "valid DPoP proof must pass enforcement and return the userinfo claims"
    );
}

#[tokio::test]
async fn realm_userinfo_rejects_bound_token_replayed_as_plain_bearer() {
    let f = setup().await;
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/realms/{}/userinfo", f.realm_name))
                .header("Authorization", format!("Bearer {}", f.access_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_dpop_rejected(resp).await;
}

#[tokio::test]
async fn realm_userinfo_accepts_bound_token_with_valid_dpop_proof() {
    let f = setup().await;
    let htu = format!("https://hearth.local/realms/{}/userinfo", f.realm_name);
    let proof = make_resource_dpop_proof(&f.dpop_key, "GET", &htu, &f.access_token);
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/realms/{}/userinfo", f.realm_name))
                .header("Authorization", format!("DPoP {}", f.access_token))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "valid DPoP proof must pass enforcement at the realm-scoped userinfo"
    );
}

#[tokio::test]
async fn me_permissions_rejects_bound_token_replayed_as_plain_bearer() {
    let f = setup().await;
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/me/permissions")
                .header("Authorization", format!("Bearer {}", f.access_token))
                .header("X-Realm-ID", f.realm.as_uuid().to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_dpop_rejected(resp).await;
}

#[tokio::test]
async fn me_permissions_accepts_bound_token_with_valid_dpop_proof() {
    let f = setup().await;
    let proof = make_resource_dpop_proof(
        &f.dpop_key,
        "GET",
        "https://hearth.local/v1/me/permissions",
        &f.access_token,
    );
    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/me/permissions")
                .header("Authorization", format!("DPoP {}", f.access_token))
                .header("X-Realm-ID", f.realm.as_uuid().to_string())
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "valid DPoP proof must pass enforcement and resolve permissions"
    );
}

#[tokio::test]
async fn oauth_decide_permission_denies_bound_token_replayed_as_plain_bearer() {
    let f = setup().await;

    let role = f
        .harness
        .rbac()
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: "docs.viewer".into(),
                description: None,
                permissions: vec![Permission::new("docs.view").expect("valid perm")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    f.harness
        .rbac()
        .assign_role(
            &f.realm,
            &AssignRoleRequest {
                subject: Subject::User(f.user.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let resp = app(&f)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header("Authorization", format!("Bearer {}", f.access_token))
                .header("X-Realm-ID", f.realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({"permission": "docs.view"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["allowed"].as_bool(),
        Some(false),
        "a DPoP-bound token replayed as plain Bearer must be denied (fail-closed), \
         not silently authorized; got: {json}"
    );
}

async fn post_register_begin(f: &Fixture, htu: &str) -> (StatusCode, serde_json::Value) {
    let proof = make_resource_dpop_proof(&f.dpop_key, "POST", htu, &f.access_token);
    let resp = app(f)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/realms/{}/webauthn/register/begin", f.realm_name))
                .header("Authorization", format!("DPoP {}", f.access_token))
                .header("Content-Type", "application/json")
                .header("DPoP", proof)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn realm_mfa_binds_dpop_to_the_original_realm_address() {
    let f = setup().await;
    let realm_htu = format!(
        "https://hearth.local/realms/{}/webauthn/register/begin",
        f.realm_name
    );
    let (status, json) = post_register_begin(&f, &realm_htu).await;
    assert_ne!(
        status,
        StatusCode::UNAUTHORIZED,
        "a proof bound to the realm address must clear DPoP enforcement (it then \
         stops at the third-party-client check); got {status}: {json}"
    );

    let (status, json) =
        post_register_begin(&f, "https://hearth.local/webauthn/register/begin").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a proof bound to the host root must be refused at the realm address; got {status}: {json}"
    );
    assert_eq!(
        json["error"].as_str(),
        Some("invalid_dpop_proof"),
        "got {json}"
    );
}

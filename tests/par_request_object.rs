use hearth_test_support::common;

use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use data_encoding::BASE64URL_NOPAD;
use hearth::core::{ClientId, Clock, RealmId, SystemClock};
use hearth::identity::{CreateRealmRequest, RegisterClientRequest};
use hearth::protocol::http::{router, AppState};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const REDIRECT_URI: &str = "https://app.example.com/callback";
const SECRET: &str = "par-request-object-secret-01234567";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    client: ClientId,
    key: Ed25519KeyPair,
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).expect("key");
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    let realm_name = format!("par-object-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let jwks = json!({"keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": "k1",
        "x": BASE64URL_NOPAD.encode(key.public_key().as_ref()),
    }]});
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "signed requests".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                client_secret: Some(SECRET.into()),
                grant_types: vec!["authorization_code".into()],
                jwks: Some(jwks.to_string()),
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
        client,
        key,
    }
}

impl Fixture {
    fn request_object(&self, extra: &Value) -> String {
        let id = self.client.as_uuid().to_string();
        let now = SystemClock.now().as_micros() / 1_000_000;
        let issuer = self
            .h
            .identity()
            .realm_oidc_discovery(&self.realm)
            .expect("discovery")
            .issuer;
        let mut claims = json!({
            "iss": id,
            "client_id": id,
            "aud": issuer,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
            "response_type": "code",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "state": "signed-state",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        });
        for (name, value) in extra.as_object().expect("an object") {
            claims[name] = value.clone();
        }
        let header = json!({"alg": "EdDSA", "kid": "k1", "typ": "oauth-authz-req+jwt"});
        let input = format!(
            "{}.{}",
            BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
            BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
        );
        let signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", BASE64URL_NOPAD.encode(signature.as_ref()))
    }

    async fn push(&self, realm_address: bool, extra: &[(&str, &str)]) -> (StatusCode, Value) {
        let id = self.client.as_uuid().to_string();
        let mut form = vec![("client_id", id.as_str()), ("client_secret", SECRET)];
        form.extend_from_slice(extra);
        let request = if realm_address {
            Request::builder().uri(format!("/realms/{}/as/par", self.realm_name))
        } else {
            Request::builder()
                .uri("/as/par")
                .header("x-realm-id", self.realm.as_uuid().to_string())
        };
        let state = AppState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            self.h.clock_arc(),
        );
        let resp = router(Arc::new(state))
            .oneshot(
                request
                    .method("POST")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(serde_urlencoded::to_string(form).expect("form")))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
async fn a_push_may_carry_its_parameters_in_the_request_object_alone() {
    let f = setup().await;
    for realm_address in [false, true] {
        let object = f.request_object(&json!({}));
        let (status, body) = f.push(realm_address, &[("request", &object)]).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
}

#[tokio::test]
async fn only_the_signed_parameters_of_a_push_are_stored() {
    let f = setup().await;
    let object = f.request_object(&json!({}));
    let (status, body) = f
        .push(
            false,
            &[
                ("request", &object),
                ("redirect_uri", "https://elsewhere.example.com/"),
                ("scope", "openid email"),
                ("state", "outer-state"),
                ("nonce", "outer-nonce"),
                ("prompt", "consent"),
                ("resource", "https://unknown.example.com/"),
                ("response_mode", "fragment"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let stored =
        f.h.identity()
            .consume_par(&f.realm, body["request_uri"].as_str().expect("request_uri"))
            .expect("stored request");
    let stored = json!(stored);
    assert_eq!(stored["redirect_uri"], REDIRECT_URI);
    assert_eq!(stored["scope"], "openid");
    assert_eq!(stored["state"], "signed-state");
    for absent in ["nonce", "prompt", "resource", "response_mode"] {
        assert_eq!(stored[absent], Value::Null, "{absent}: {stored}");
    }
}

#[tokio::test]
async fn a_push_is_refused_when_its_request_object_lacks_what_it_needs() {
    let f = setup().await;
    for missing in [
        json!({"redirect_uri": null}),
        json!({"response_type": null}),
        json!({"state": null, "code_challenge": null}),
        json!({"code_challenge": null}),
        json!({"code_challenge_method": null}),
        json!({"code_challenge_method": "plain"}),
    ] {
        let object = f.request_object(&missing);
        let (status, body) = f
            .push(
                false,
                &[
                    ("request", &object),
                    ("redirect_uri", REDIRECT_URI),
                    ("response_type", "code"),
                    ("state", "outer-state"),
                    ("code_challenge", CHALLENGE),
                    ("code_challenge_method", "S256"),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{missing}: {body}");
    }
}

#[tokio::test]
async fn a_push_cannot_name_a_request_uri() {
    let f = setup().await;
    let object = f.request_object(&json!({}));
    let (status, body) = f
        .push(
            false,
            &[
                ("request", &object),
                ("request_uri", "urn:ietf:params:oauth:request_uri:x"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
}

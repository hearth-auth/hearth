use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::http::StatusCode;
use ciborium::Value as Cbor;
use hearth::core::{RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::CompleteAuthenticationParams;
use hearth::identity::{
    AuthenticationOptions, CreateUserRequest, IdentityError, SessionContext, UpdateUserRequest,
    UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, Browser};
use hearth_test_support::common::TestHarness;
use hearth_test_support::webauthn_helper::{auth_data_for_rp, TestAuthenticator};

const SECRET: [u8; 32] = [42u8; 32];
const CSRF: &str = "csrf-algorithms";
const ORIGIN: &str = "http://localhost";
const RP_ID: &str = "localhost";

fn b64(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}
fn signed_in(h: &TestHarness) -> (Browser, RealmId, UserId) {
    use hmac::{Hmac, Mac};
    let realm = h.create_realm();
    let id = h.identity();
    let user = id
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "algorithms@acme.test".to_string(),
                display_name: "Passkey User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    id.update_user(
        &realm,
        user.id(),
        &UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        },
    )
    .expect("activate");
    let session = id
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");

    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::new(email),
        std::env::temp_dir(),
    ));
    let state = WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        CookieSecret::from_bytes(SECRET),
        None,
        h.clock_arc(),
    )
    .with_dev_mode(true);

    let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&SECRET).expect("hmac key");
    mac.update(session.id().as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm.as_uuid().as_bytes());
    let tag = b64(&mac.finalize().into_bytes());
    let mut browser = Browser::new(web::router(state));
    browser.accept_set_cookie(
        &format!(
            "hearth_ui_session={}.{}.{tag}; Path=/",
            session.id().as_uuid(),
            realm.as_uuid()
        ),
        "/",
    );
    browser.accept_set_cookie(&format!("hearth_ui_csrf={CSRF}; Path=/"), "/");
    (browser, realm, user.id().clone())
}
async fn begin(browser: &mut Browser) -> (Vec<u8>, Vec<i64>) {
    let resp = browser
        .post_json(
            "/ui/account/passkeys/register-begin",
            &serde_json::json!({}),
            &[("x-csrf-token", CSRF)],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "setup: register-begin");
    let opts: serde_json::Value = serde_json::from_str(&body_text(resp).await).expect("json");
    let challenge = data_encoding::BASE64URL_NOPAD
        .decode(opts["challenge"].as_str().expect("challenge").as_bytes())
        .expect("b64 challenge");
    let algs = opts["pubKeyCredParams"]
        .as_array()
        .expect("pubKeyCredParams")
        .iter()
        .filter_map(|p| p["alg"].as_i64())
        .collect();
    (challenge, algs)
}

async fn complete(browser: &mut Browser, cdj: &[u8], att: &[u8]) -> (StatusCode, String) {
    let resp = browser
        .post_json(
            "/ui/account/passkeys/register-complete",
            &serde_json::json!({
                "client_data_json": b64(cdj),
                "attestation_object": b64(att),
            }),
            &[("x-csrf-token", CSRF)],
        )
        .await;
    (resp.status(), body_text(resp).await)
}
fn ed25519_attestation(credential_id: &[u8], public_key: &[u8]) -> Vec<u8> {
    let int = |i: i64| Cbor::Integer(i.into());
    let key = Cbor::Map(vec![
        (int(1), int(1)),
        (int(3), int(-8)),
        (int(-1), int(6)),
        (int(-2), Cbor::Bytes(public_key.to_vec())),
    ]);
    let mut auth_data = auth_data_for_rp(RP_ID, 0);
    auth_data[32] = 0x45;
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(
        &u16::try_from(credential_id.len())
            .expect("length")
            .to_be_bytes(),
    );
    auth_data.extend_from_slice(credential_id);
    ciborium::into_writer(&key, &mut auth_data).expect("encode key");

    let text = |s: &str| Cbor::Text(s.to_string());
    let obj = Cbor::Map(vec![
        (text("fmt"), text("none")),
        (text("attStmt"), Cbor::Map(vec![])),
        (text("authData"), Cbor::Bytes(auth_data)),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&obj, &mut out).expect("encode attestation");
    out
}

fn client_data(kind: &str, challenge: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": kind,
        "challenge": b64(challenge),
        "origin": ORIGIN,
    }))
    .expect("client data")
}

#[tokio::test]
async fn the_account_page_offers_the_algorithms_that_hearth_can_check() {
    let h = TestHarness::in_process().await.expect("harness");
    let (mut browser, _realm, _user) = signed_in(&h);
    let (challenge, algorithms) = begin(&mut browser).await;
    assert_eq!(algorithms, [-7, -8]);
    let (cdj, att) = TestAuthenticator::new(RP_ID).build_registration_response(&challenge, ORIGIN);
    let (status, body) = complete(&mut browser, &cdj, &att).await;
    assert_eq!(status, StatusCode::OK, "ES256: {body}");
}

#[tokio::test]
async fn an_ed25519_passkey_registers_and_signs_in() {
    let h = TestHarness::in_process().await.expect("harness");
    let (mut browser, realm, user) = signed_in(&h);
    let (challenge, _) = begin(&mut browser).await;
    let key = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("key");
    let credential_id = [7u8; 32];
    let attestation = ed25519_attestation(&credential_id, key.public_key().as_ref());
    let cdj = client_data("webauthn.create", &challenge);
    let (status, body) = complete(&mut browser, &cdj, &attestation).await;
    assert_eq!(status, StatusCode::OK, "Ed25519: {body}");

    let ids = h.identity();
    let options = AuthenticationOptions {
        rp_id: RP_ID.to_string(),
    };
    let sign_in = |signed_with: &Ed25519KeyPair, count: u32| {
        let challenge = ids
            .start_webauthn_authentication(&realm, Some(&user), &options)
            .expect("start");
        let cdj = client_data("webauthn.get", &challenge);
        let auth_data = auth_data_for_rp(RP_ID, count);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &cdj).as_ref());
        ids.complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &credential_id,
                client_data_json: &cdj,
                authenticator_data: &auth_data,
                signature: signed_with.sign(&signed).as_ref(),
                user_handle: None,
                origin: ORIGIN,
            },
        )
    };
    sign_in(&key, 1).expect("an Ed25519 passkey signs in");
    let other = Ed25519KeyPair::from_seed_unchecked(&[8u8; 32]).expect("key");
    assert!(matches!(
        sign_in(&other, 2),
        Err(IdentityError::InvalidAssertion { .. })
    ));
}

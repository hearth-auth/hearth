use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::identity::oidc::RpLogoutRequest;
use hearth::identity::tokens::decode_claims_unverified;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest, OAuthClient,
    RegisterClientRequest, TokenExchangeRequest, UpdateClientRequest,
};

fn pkce_verifier() -> &'static str {
    "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc"
}

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref())
}

async fn setup_env() -> (
    common::TestHarness,
    RealmId,
    hearth::core::UserId,
    OAuthClient,
) {
    let harness = common::TestHarness::in_process()
        .await
        .expect("in-process harness");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("f10-hardening-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");

    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "f10-test@example.com".to_string(),
                display_name: "F10 Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let client = harness
        .identity()
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "F10 Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let client = harness
        .identity()
        .update_client(
            realm.id(),
            client.client_id(),
            &UpdateClientRequest {
                post_logout_redirect_uris: Some(vec!["https://app.example.com/logout".to_string()]),
                ..Default::default()
            },
        )
        .expect("update client post_logout_redirect_uris");

    let realm_id = realm.id().clone();
    let user_id = user.id().clone();
    (harness, realm_id, user_id, client)
}

fn do_authcode_exchange(
    h: &common::TestHarness,
    realm_id: &RealmId,
    user_id: &hearth::core::UserId,
    client: &OAuthClient,
) -> hearth::identity::OidcTokenResponse {
    let auth = h
        .identity()
        .authorize(
            realm_id,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid profile email".to_string(),
                state: "state".to_string(),
                response_type: "code".to_string(),
                user_id: user_id.clone(),
                code_challenge: Some(pkce_challenge(pkce_verifier())),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");
    h.identity()
        .exchange_authorization_code(
            realm_id,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(pkce_verifier().to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code")
}

#[tokio::test]
async fn mfa_pending_cookie_contains_nonce() {
    use hearth::core::{RealmId, UserId};
    use hearth::protocol::web::auth::{
        issue_mfa_pending_cookie, parse_mfa_pending_cookie, CookieSecret, MFA_PENDING_COOKIE,
    };

    let secret = CookieSecret::from_bytes([0u8; 32]);
    let realm_id = RealmId::new(uuid::Uuid::new_v4());
    let user_id = UserId::new(uuid::Uuid::new_v4());

    let full_cookie = issue_mfa_pending_cookie(
        &secret,
        &realm_id,
        &user_id,
        None,
        uuid::Uuid::nil(),
        false,
        SystemClock.now(),
    );

    let value = full_cookie
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("must start with cookie name")
        .split(';')
        .next()
        .expect("must have a value part");

    let parts: Vec<&str> = value.splitn(9, '.').collect();
    assert_eq!(
        parts.len(),
        8,
        "pending cookie must have 8 dot-separated fields \
         (uid.realm.exp.return.nonce.first.generation.mac)"
    );
    let nonce_field = parts[4];
    assert!(!nonce_field.is_empty(), "nonce field must not be empty");
    assert_eq!(
        nonce_field.len(),
        22,
        "nonce must be 22 base64url chars (16 bytes)"
    );

    let pending =
        parse_mfa_pending_cookie(&secret, value, SystemClock.now()).expect("parse must succeed");
    assert_eq!(
        pending.nonce, nonce_field,
        "parsed nonce must match cookie nonce"
    );
    assert_eq!(pending.realm_id, realm_id, "realm_id round-trip");
    assert_eq!(pending.user_id, user_id, "user_id round-trip");
}

#[tokio::test]
async fn mfa_pending_cookie_nonces_are_unique() {
    use hearth::core::{RealmId, UserId};
    use hearth::protocol::web::auth::{issue_mfa_pending_cookie, CookieSecret, MFA_PENDING_COOKIE};

    let secret = CookieSecret::from_bytes([1u8; 32]);
    let realm_id = RealmId::new(uuid::Uuid::new_v4());
    let user_id = UserId::new(uuid::Uuid::new_v4());

    let extract_nonce = |full: &str| -> String {
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .expect("cookie name prefix")
            .split(';')
            .next()
            .expect("value part")
            .to_string();
        value.split('.').nth(4).expect("nonce part").to_string()
    };

    let a = issue_mfa_pending_cookie(
        &secret,
        &realm_id,
        &user_id,
        None,
        uuid::Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let b = issue_mfa_pending_cookie(
        &secret,
        &realm_id,
        &user_id,
        None,
        uuid::Uuid::nil(),
        false,
        SystemClock.now(),
    );
    assert_ne!(
        extract_nonce(&a),
        extract_nonce(&b),
        "each cookie must have a unique nonce"
    );
}

#[tokio::test]
async fn mfa_pending_cookie_rejects_tampered_nonce() {
    use hearth::core::{RealmId, UserId};
    use hearth::protocol::web::auth::{
        issue_mfa_pending_cookie, parse_mfa_pending_cookie, CookieSecret, MFA_PENDING_COOKIE,
    };

    let secret = CookieSecret::from_bytes([2u8; 32]);
    let realm_id = RealmId::new(uuid::Uuid::new_v4());
    let user_id = UserId::new(uuid::Uuid::new_v4());

    let full = issue_mfa_pending_cookie(
        &secret,
        &realm_id,
        &user_id,
        None,
        uuid::Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("prefix")
        .split(';')
        .next()
        .expect("value");

    let mut parts: Vec<&str> = value.splitn(8, '.').collect();
    let original_nonce = parts[4];
    let tampered_nonce = if let Some(rest) = original_nonce.strip_prefix('A') {
        format!("B{rest}")
    } else {
        format!("A{}", &original_nonce[1..])
    };
    let tampered_nonce_str = tampered_nonce.clone();
    parts[4] = &tampered_nonce_str;
    let tampered = parts.join(".");

    assert!(
        parse_mfa_pending_cookie(&secret, &tampered, SystemClock.now()).is_none(),
        "tampered nonce must cause MAC verification failure"
    );
}

#[tokio::test]
async fn id_token_contains_azp_claim() {
    let (harness, realm_id, user_id, client) = setup_env().await;
    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);

    let claims = decode_claims_unverified(token_response.id_token()).expect("decode ID token");
    let azp = claims
        .azp
        .as_deref()
        .expect("azp MUST be present in ID tokens");
    assert_eq!(
        azp,
        &client.client_id().as_uuid().to_string(),
        "azp must equal client_id"
    );
}

#[tokio::test]
async fn access_token_has_no_azp_claim() {
    let (harness, realm_id, user_id, client) = setup_env().await;
    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);

    let claims =
        decode_claims_unverified(token_response.access_token()).expect("decode access token");
    assert!(
        claims.azp.is_none(),
        "azp must NOT be present on access tokens"
    );
}

#[tokio::test]
async fn rp_logout_no_redirect_without_client_id() {
    let (harness, realm_id, _user_id, _client) = setup_env().await;

    let result = harness.identity().initiate_logout(
        &realm_id,
        &RpLogoutRequest {
            id_token_hint: None,
            session_id: None,
            post_logout_redirect_uri: Some("https://attacker.example.com/".to_string()),
            client_id: None,
            state: None,
        },
    );

    match result {
        Ok(logout_result) => {
            assert!(
                logout_result.post_logout_redirect_uri.is_none(),
                "post_logout_redirect_uri must be None when no client_id is provided (open-redirect guard)"
            );
        }
        Err(hearth::identity::IdentityError::InvalidToken) => {}
        Err(e) => panic!("unexpected error: {e}"),
    }
}

#[tokio::test]
async fn rp_logout_redirect_allowed_with_registered_client() {
    let (harness, realm_id, user_id, client) = setup_env().await;

    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);

    let result = harness.identity().initiate_logout(
        &realm_id,
        &RpLogoutRequest {
            id_token_hint: Some(token_response.id_token().to_string()),
            session_id: None,
            post_logout_redirect_uri: Some("https://app.example.com/logout".to_string()),
            client_id: Some(client.client_id().clone()),
            state: None,
        },
    );

    let logout_result = result.expect("logout with registered client must succeed");
    assert_eq!(
        logout_result.post_logout_redirect_uri.as_deref(),
        Some("https://app.example.com/logout"),
        "registered post_logout_redirect_uri must be returned"
    );
}

#[tokio::test]
async fn rp_logout_rejects_unregistered_redirect_uri() {
    let (harness, realm_id, user_id, client) = setup_env().await;

    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);

    let result = harness.identity().initiate_logout(
        &realm_id,
        &RpLogoutRequest {
            id_token_hint: Some(token_response.id_token().to_string()),
            session_id: None,
            post_logout_redirect_uri: Some("https://attacker.example.com/evil".to_string()),
            client_id: Some(client.client_id().clone()),
            state: None,
        },
    );

    let logout_result = result.expect("logout must succeed");
    assert!(
        logout_result.post_logout_redirect_uri.is_none(),
        "unregistered redirect URI must not be returned"
    );
}

#[test]
fn confirm_link_submit_redirect_on_failure_goes_to_login() {
    let src = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/protocol/web/confirm_link.rs"
    ));
    assert!(
        src.contains("login_error(realm, \"fed_link_failed\", return_to)"),
        "federation confirm_link_submit must redirect to the login page on password failure"
    );
    assert!(
        !src.contains("confirm-link?ticket=") || !src.contains("error=1"),
        "federation confirm_link_submit must NOT use ?error=1 to reveal ticket validity"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn agent_card_is_realm_scoped() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url");
    let client = reqwest::Client::new();

    let boot: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json()
        .await
        .expect("bootstrap JSON");
    let system_token = boot["access_token"].as_str().expect("token").to_string();
    let system_realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();

    let other_realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("realm-b-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create second realm");
    let other_realm_id = other_realm.id().as_uuid().to_string();

    let owner_user_id = boot["user_id"]
        .as_str()
        .unwrap_or(&uuid::Uuid::nil().to_string())
        .to_string();
    let create_resp = client
        .post(format!("{base}/v1/agents"))
        .bearer_auth(&system_token)
        .header("X-Realm-ID", &system_realm_id)
        .json(&serde_json::json!({
            "display_name": "Test Agent",
            "description": "system realm agent",
            "owner_type": "user",
            "owner_id": owner_user_id,
        }))
        .send()
        .await
        .expect("create agent");
    let agent_body: serde_json::Value = create_resp.json().await.expect("create agent json");
    let agent_id = agent_body["id"].as_str().expect("agent id").to_string();

    let resp_a = client
        .get(format!("{base}/.well-known/agent.json?agent_id={agent_id}"))
        .bearer_auth(&system_token)
        .header("X-Realm-ID", &system_realm_id)
        .send()
        .await
        .expect("agent.json realm A");
    assert_eq!(
        resp_a.status().as_u16(),
        200,
        "agent.json must return the agent when queried in its own realm"
    );

    let resp_b = client
        .get(format!("{base}/.well-known/agent.json?agent_id={agent_id}"))
        .bearer_auth(&system_token)
        .header("X-Realm-ID", &other_realm_id)
        .send()
        .await
        .expect("agent.json cross-realm");
    let cross_status = resp_b.status().as_u16();
    assert!(
        cross_status == 401 || cross_status == 403,
        "agent.json cross-realm BOLA: system token must not access other realm (got {cross_status})"
    );
}

fn forge_signature(token: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "id_token must be a JWT");
    let bogus_sig = data_encoding::BASE64URL_NOPAD.encode(&[0u8; 64]);
    format!("{}.{}.{}", parts[0], parts[1], bogus_sig)
}

fn session_id_of(id_token: &str) -> hearth::core::SessionId {
    let claims = decode_claims_unverified(id_token).expect("decode id token");
    claims.sid.parse().expect("id token sid is a session ID")
}

#[tokio::test]
async fn rp_logout_rejects_unsigned_id_token_hint() {
    let (harness, realm_id, user_id, client) = setup_env().await;
    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);
    let session_id = session_id_of(token_response.id_token());

    assert!(
        harness
            .identity()
            .get_session(&realm_id, &session_id)
            .expect("get session")
            .is_some(),
        "precondition: victim session is live"
    );

    let forged_hint = forge_signature(token_response.id_token());
    let result = harness.identity().initiate_logout(
        &realm_id,
        &RpLogoutRequest {
            id_token_hint: Some(forged_hint),
            session_id: None,
            post_logout_redirect_uri: None,
            client_id: None,
            state: None,
        },
    );

    assert!(
        matches!(result, Err(hearth::identity::IdentityError::InvalidToken)),
        "a forged id_token_hint must be refused, got {result:?}"
    );

    assert!(
        harness
            .identity()
            .get_session(&realm_id, &session_id)
            .expect("get session")
            .is_some(),
        "a forged id_token_hint must not revoke the victim's session (audit §4.19#1)"
    );
}

#[tokio::test]
async fn rp_logout_accepts_valid_id_token_hint() {
    let (harness, realm_id, user_id, client) = setup_env().await;
    let token_response = do_authcode_exchange(&harness, &realm_id, &user_id, &client);
    let session_id = session_id_of(token_response.id_token());

    harness
        .identity()
        .initiate_logout(
            &realm_id,
            &RpLogoutRequest {
                id_token_hint: Some(token_response.id_token().to_string()),
                session_id: None,
                post_logout_redirect_uri: None,
                client_id: None,
                state: None,
            },
        )
        .expect("a validly signed hint must be accepted");

    assert!(
        harness
            .identity()
            .get_session(&realm_id, &session_id)
            .expect("get session")
            .is_none(),
        "a valid hint must revoke the named session"
    );
}

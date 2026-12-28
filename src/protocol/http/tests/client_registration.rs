use super::*;

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn par_accepts_a_signed_request_object() {
    use crate::identity::{CreateRealmRequest, RegisterClientRequest};
    use base64::Engine as _;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());

    let realm_rec = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("par-jar-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
    let pair =
        aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("from_pkcs8");
    let pub_bytes = aws_lc_rs::signature::KeyPair::public_key(&pair)
        .as_ref()
        .to_vec();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x = b64.encode(&pub_bytes);
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"hea1019","x":"{x}"}}]}}"#
    );

    let client = state
        .identity
        .register_client(
            realm_rec.id(),
            &RegisterClientRequest {
                client_name: "JAR HTTP Client".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                jwks: Some(jwks),
                ..Default::default()
            },
        )
        .await
        .expect("register client");

    let now = SystemClock.now().as_secs();
    let issuer = format!("https://hearth.local/realms/{}", realm_rec.name());
    let cid_http = client.client_id().as_uuid().to_string();
    let cid_jar = client.client_id().as_uuid().to_string();
    const REDIRECT: &str = "https://app.example.com/callback";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    let header_b64 = b64.encode(
        serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "kid": "hea1019"}))
            .expect("header json"),
    );
    let claims_b64 = b64.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": cid_jar, "aud": issuer,
            "exp": now + 300, "iat": now,
            "jti": uuid::Uuid::new_v4().to_string(),
            "client_id": cid_jar,
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid",
            "state": "jar-state",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "nonce": "hea1019-nonce"
        }))
        .expect("claims json"),
    );
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .expect("pair")
        .sign(signing_input.as_bytes());
    let jar_jwt = format!("{signing_input}.{}", b64.encode(sig.as_ref()));

    let body = serde_json::to_vec(&serde_json::json!({
        "client_id": cid_http,
        "redirect_uri": REDIRECT,
        "scope": "openid",
        "state": "par-state",
        "response_type": "code",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": "hea1019-nonce",
        "request": jar_jwt,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": jwks_client_assertion(
            pkcs8.as_ref(), "hea1019", client.client_id(), &issuer
        ),
    }))
    .expect("body json");

    let app = router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/realms/{}/as/par", realm_rec.name()))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "JAR in HTTP PAR body must be accepted (HEA-1019 regression)"
    );
    let resp_body = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert!(
        json.get("request_uri").is_some(),
        "response must include request_uri"
    );
}

#[tokio::test]
async fn par_endpoint_stores_the_pushed_prompt() {
    use crate::identity::{CreateRealmRequest, RegisterClientRequest};

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let realm = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("par-prompt-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");
    let client = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "PAR prompt client".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                ..Default::default()
            },
        )
        .await
        .expect("register client");

    let body = format!(
        "client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid\
         &state=par-state&response_type=code\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
         &code_challenge_method=S256&prompt=none",
        client.client_id().as_uuid()
    );
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/realms/{}/as/par", realm.name()))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let request_uri = json["request_uri"].as_str().expect("request_uri");

    let stored = state
        .identity
        .consume_par(realm.id(), request_uri)
        .await
        .expect("consume the pushed request");
    assert_eq!(stored.prompt.as_deref(), Some("none"));
}

fn jwks_client_assertion(
    pkcs8: &[u8],
    kid: &str,
    client: &crate::core::ClientId,
    issuer: &str,
) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let now = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    let input = format!(
        "{}.{}",
        b64.encode(serde_json::json!({"alg": "EdDSA", "kid": kid}).to_string()),
        b64.encode(
            serde_json::json!({
                "iss": client.as_uuid().to_string(), "sub": client.as_uuid().to_string(), "aud": issuer,
                "exp": now + 60, "iat": now, "jti": uuid::Uuid::new_v4().to_string(),
            })
            .to_string()
        )
    );
    let sig = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
        .expect("pair")
        .sign(input.as_bytes());
    format!("{input}.{}", b64.encode(sig.as_ref()))
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn authorize_succeeds_without_user_id_in_body_when_bearer_present() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 32_000)
        .await
        .expect("body");
    let boot: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let access_token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/clients")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"test-app","redirect_uris":["https://example.com/cb"],"trust_level":"CLIENT_TRUST_LEVEL_FIRST_PARTY"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED, "register client");
    let body = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    let verifier = "dGhpcyBpcyBhIHRlc3QgdmVyaWZpZXIgdGhpcyBpcyBhIHRlc3Q";
    let challenge = {
        use aws_lc_rs::digest;
        use data_encoding::BASE64URL_NOPAD;
        let hash = digest::digest(&digest::SHA256, verifier.as_bytes());
        BASE64URL_NOPAD.encode(hash.as_ref())
    };

    let body = serde_json::json!({
        "client_id":             client_id,
        "redirect_uri":          "https://example.com/cb",
        "response_type":         "code",
        "scope":                 "openid",
        "state":                 "test-state",
        "code_challenge":        challenge,
        "code_challenge_method": "S256"
    });
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/authorize")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_string(&body).expect("json"),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "authorize without user_id must succeed when Bearer token is present (HEA-2117)"
    );
    let resp_body = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert!(
        json.get("code")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()),
        "response must contain a non-empty authorization code; got: {json}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_create_first_party_client_via_api() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/applications")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"fp-app","redirect_uris":["https://example.com/cb"],"trust_level":2}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "admin create first-party client"
    );
    let b = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"fp-app-renamed"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "patch unrelated field");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "get client");
    use crate::core::ClientId;
    use crate::identity::oidc::ClientTrustLevel;
    let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
    let realm_id_t = crate::core::RealmId::new(realm_uuid);
    let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::FirstParty,
        "trust_level must survive a PATCH that omits the field (..Default::default() landmine)"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dcr_cannot_self_grant_first_party_trust() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, _token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/register")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"dcr-attacker","redirect_uris":["https://evil.example.com/cb"],"trust_level":2}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    if resp.status() == StatusCode::CREATED {
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
        let client_id = client["client_id"].as_str().expect("client_id").to_string();
        use crate::core::ClientId;
        use crate::identity::oidc::ClientTrustLevel;
        let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
        let realm_id_t = crate::core::RealmId::new(realm_uuid);
        let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");
        let stored = state
            .identity
            .get_client(&realm_id_t, &ClientId::new(client_uuid))
            .await
            .expect("get_client ok")
            .expect("client exists");
        assert_eq!(
            stored.trust_level(),
            ClientTrustLevel::ThirdParty,
            "DCR must not allow self-granted first-party trust"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn patch_client_trust_level_roundtrip() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/applications")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"tp-app","redirect_uris":["https://example.com/cb"]}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED, "create client");
    let b = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    use crate::core::ClientId;
    use crate::identity::oidc::ClientTrustLevel;
    let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
    let realm_id_t = crate::core::RealmId::new(realm_uuid);
    let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{"trust_level":"first_party"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "patch upgrade to first_party"
    );
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::FirstParty,
        "trust_level must be FirstParty after PATCH with trust_level=first_party"
    );

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{"trust_level":"third_party"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "patch downgrade to third_party"
    );
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::ThirdParty,
        "trust_level must be ThirdParty after PATCH with trust_level=third_party"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_registration_accepts_jwks_and_the_dpop_flag() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;
    let realm = crate::core::RealmId::new(realm_id.parse().expect("realm uuid"));
    let jwks = serde_json::json!({"keys": [{
        "kty": "OKP", "crv": "Ed25519", "kid": "admin-k1", "alg": "EdDSA", "use": "sig",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    }]});
    let send = |method: &'static str, uri: String, body: serde_json::Value| {
        let state = Arc::clone(&state);
        let realm_id = realm_id.clone();
        let token = token.clone();
        async move {
            let resp = router(state)
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("X-Realm-ID", &realm_id)
                        .header("Authorization", format!("Bearer {token}"))
                        .header("Content-Type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .expect("request"),
                )
                .await
                .expect("response");
            let status = resp.status();
            let b = axum::body::to_bytes(resp.into_body(), 64_000)
                .await
                .expect("body");
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default(),
            )
        }
    };
    let stored = async |id: &str| {
        state
            .identity
            .get_client(
                &realm,
                &crate::core::ClientId::new(id.parse().expect("client uuid")),
            )
            .await
            .expect("get client")
            .expect("client exists")
    };

    for (uri, jwks_value) in [
        ("/admin/applications", jwks.clone()),
        ("/admin/applications", serde_json::json!(jwks.to_string())),
        ("/clients", jwks.clone()),
    ] {
        let (status, body) = send(
            "POST",
            uri.to_string(),
            serde_json::json!({
                "client_name": "Key RP",
                "redirect_uris": ["https://rp.example.com/cb"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "dpop_bound_access_tokens": true,
                "jwks": jwks_value,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{uri}: {body}");
        let client = stored(body["client_id"].as_str().expect("client_id")).await;
        assert!(client.dpop_bound_access_tokens(), "{uri}: DPoP flag stored");
        assert!(
            client.jwks().is_some_and(|j| j.contains("admin-k1")),
            "{uri}: jwks stored"
        );
    }

    let (status, body) = send(
        "POST",
        "/admin/applications".to_string(),
        serde_json::json!({"client_name": "plain", "redirect_uris": ["https://rp.example.com/cb"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["client_id"].as_str().expect("client_id").to_string();
    let (status, body) = send(
        "PATCH",
        format!("/admin/applications/{id}"),
        serde_json::json!({"dpop_bound_access_tokens": true, "jwks": jwks}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch DPoP flag + jwks: {body}");
    let client = stored(&id).await;
    assert!(client.dpop_bound_access_tokens());
    assert!(client.jwks().is_some());
}

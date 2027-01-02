use super::refresh_races::{commit_stale_rotation, load_family, seed_family};
use super::*;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

use crate::core::Uri;
use crate::identity::engine::refresh_commit::RotationCommit;
use crate::identity::oidc::{PushedAuthorizationRequest, StoredAuthorizationCode};
use crate::identity::tokens::Audience;
use crate::rbac::ResolvedPermissions;

const SECOND: i64 = 1_000_000;
const CALLBACK: &str = "https://app.example.com/callback";

struct Signer {
    key: Ed25519KeyPair,
    client: OAuthClient,
}

impl Signer {
    fn new(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> Self {
        let key = Ed25519KeyPair::generate().expect("key");
        let jwks = serde_json::json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1",
            "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        }]});
        let request = RegisterClientRequest {
            client_name: "Signing App".to_string(),
            redirect_uris: vec![CALLBACK.to_string()],
            grant_types: vec!["authorization_code".to_string()],
            jwks: Some(jwks.to_string()),
            ..Default::default()
        };
        let client = engine.register_client(realm, &request).expect("client");
        Self { key, client }
    }

    fn request_object(
        &self,
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
        dpop_jkt: Option<&str>,
    ) -> String {
        let id = self.client.client_id().as_uuid().to_string();
        let mut claims = serde_json::json!({
            "iss": id, "aud": engine.realm_issuer_url(realm), "client_id": id,
            "exp": START / SECOND + 600, "jti": uuid::Uuid::new_v4().to_string(),
            "response_type": "code", "redirect_uri": CALLBACK, "scope": "openid",
            "state": "signed", "code_challenge": pkce_challenge(TEST_PKCE_VERIFIER),
            "code_challenge_method": "S256",
        });
        if let Some(jkt) = dpop_jkt {
            claims["dpop_jkt"] = jkt.into();
        }
        let part = |json: &serde_json::Value| URL_SAFE_NO_PAD.encode(json.to_string());
        let header = serde_json::json!({"alg": "EdDSA", "kid": "k1"});
        let signed = format!("{}.{}", part(&header), part(&claims));
        let signature = self.key.sign(signed.as_bytes());
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

fn pushed(client: &OAuthClient) -> PushedAuthorizationRequest {
    PushedAuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: CALLBACK.to_string(),
        scope: "openid".to_string(),
        state: "state".to_string(),
        resource: None,
        response_type: "code".to_string(),
        code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: None,
        request: None,
        response_mode: None,
        prompt: None,
        max_age: None,
        id_token_hint: None,
        login_hint: None,
    }
}

#[test]
fn a_signed_request_keeps_how_the_user_signed_in() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let signer = Signer::new(&engine, &realm);
    let request = AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: signer.client.client_id().clone(),
        redirect_uri: CALLBACK.to_string(),
        scope: "openid".to_string(),
        state: "plain".to_string(),
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        resource: None,
        amr_values: vec!["pwd".to_string()],
        response_mode: None,
        request: Some(signer.request_object(&engine, &realm, None)),
    };
    let answer = engine.authorize(&realm, &request).expect("authorize");
    assert_eq!(answer.state(), "signed");
    let key = keys::encode_oauth_code(&EmbeddedIdentityEngine::sha256_hex(
        answer.code().as_bytes(),
    ));
    let row = engine
        .storage
        .get(&realm, &key)
        .expect("get")
        .expect("code");
    let stored: StoredAuthorizationCode = serde_json::from_slice(&row).expect("decode");
    assert_eq!(stored.amr_values, ["pwd"]);
}

#[test]
fn a_pushed_signed_request_and_its_proof_name_the_same_key() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let signer = Signer::new(&engine, &realm);
    let [first, second] = [1_u8, 2].map(|n| URL_SAFE_NO_PAD.encode([n; 32]));
    let push = |signed: Option<&str>, proven: &str| {
        let request = PushedAuthorizationRequest {
            dpop_jkt: Some(proven.to_string()),
            request: Some(signer.request_object(&engine, &realm, signed)),
            ..pushed(&signer.client)
        };
        let answer = engine.push_authorization_request(&realm, &request)?;
        engine.consume_par(&realm, &answer.request_uri)
    };
    for signed in [None, Some(first.as_str())] {
        let stored = push(signed, &first).expect("the same key");
        assert_eq!(stored.dpop_jkt.as_ref(), Some(&first));
    }
    let refused = push(Some(&first), &second);
    assert!(
        matches!(refused, Err(IdentityError::InvalidDPopProof { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_pushed_request_keeps_what_was_sent_and_drops_empty_values() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let kept = |value: &str| {
        let request = PushedAuthorizationRequest {
            prompt: Some(value.to_string()),
            id_token_hint: Some(value.to_string()),
            login_hint: Some(value.to_string()),
            organization: Some(value.to_string()),
            ..pushed(&client)
        };
        let answer = engine
            .push_authorization_request(&realm, &request)
            .expect("push");
        clock.advance(89 * SECOND);
        let stored = engine
            .consume_par(&realm, &answer.request_uri)
            .expect("a pushed request is valid for 90 seconds");
        [
            stored.prompt,
            stored.id_token_hint,
            stored.login_hint,
            stored.organization,
        ]
    };
    assert_eq!(kept("login"), [(); 4].map(|()| Some("login".to_string())));
    assert_eq!(kept(""), [None, None, None, None]);
}

#[test]
fn a_grant_from_a_bearer_token_keeps_the_address_of_its_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let context = SessionContext {
        ip_address: Some("192.0.2.7".to_string()),
        ..SessionContext::default()
    };
    let session = engine
        .create_session(&realm, user.id(), &context)
        .expect("sign in");
    let address = |bearer: Option<&SessionId>| {
        engine
            .approving_address(&realm, bearer, Some("192.0.2.8"))
            .expect("address")
    };
    assert_eq!(address(Some(session.id())).as_deref(), Some("192.0.2.7"));
    assert_eq!(address(None).as_deref(), Some("192.0.2.8"));
}

#[test]
fn a_bearer_token_for_a_resource_grants_only_that_resource() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (_user, _session, refresh, _fid) = seed_family(&engine, &realm);
    let [mail, files] = ["https://mail.example.com", "https://files.example.com"]
        .map(|uri| Uri::try_from(uri.to_string()).expect("uri"));
    let claims = TokenClaims {
        aud: Audience::for_access(&engine.config.token.audience, Some(&mail)),
        ..tokens::decode_claims_unverified(&refresh).expect("decode")
    };
    let granted = ResolvedPermissions::default();
    let grant = |resource| engine.check_grant_within_bearer(&realm, &claims, &granted, resource);
    grant(Some(&mail)).expect("its own resource");
    for other in [Some(&files), None] {
        let refused = grant(other);
        assert!(
            matches!(refused, Err(IdentityError::InvalidTarget { .. })),
            "{other:?}: {refused:?}"
        );
    }
}

#[test]
fn a_session_past_its_idle_time_ends_although_its_row_changes_meanwhile() {
    let f = super::user_write_races::Fixture::new();
    let config = RealmConfig {
        idle_timeout_secs: Some(60),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    f.engine.update_realm(&f.realm, &request).expect("policy");
    let user = f.create("someone@example.com").expect("user").id().clone();
    let session = f
        .engine
        .create_session(&f.realm, &user, &SessionContext::default())
        .expect("sign in");
    f.clock.advance(61 * SECOND);
    let limits = crate::identity::types::SessionLimits::default();
    let mut elsewhere = session.clone();
    elsewhere.record_use(
        Timestamp::from_micros(session.created_at().as_micros() + 1),
        limits,
    );
    let row = EmbeddedIdentityEngine::serialize_session(&elsewhere).expect("row");
    let key = keys::encode_session_id(session.id());
    let (other_node, realm) = (Arc::clone(&f.storage), f.realm.clone());
    f.storage.on_reading(key.clone(), move || {
        other_node.put(&realm, &key, &row).expect("a use elsewhere");
    });

    let refused = f.engine.refreshable_session_locked(&f.realm, session.id());
    assert!(matches!(refused, Err(IdentityError::SessionNotFound)));
    let (row, _) = f
        .engine
        .load_session_row(&f.realm, session.id())
        .expect("read")
        .expect("the row stays");
    assert!(!row.is_valid(f.clock.now()), "the session was not ended");
}

#[test]
fn a_rotation_without_a_joined_audit_write_is_refused_when_the_token_is_spent() {
    let (_dir, engine, _storage) = super::refresh_durable_write::engine_without_joined_writes();
    let realm = create_test_realm(&engine);
    let (_user, session, refresh, fid) = seed_family(&engine, &realm);
    let family = load_family(&engine, &realm, &fid).expect("family");
    let rotate = || commit_stale_rotation(&engine, &realm, &session, &refresh, &family);
    assert!(matches!(rotate(), Ok(RotationCommit::Committed)));
    assert!(matches!(rotate(), Ok(RotationCommit::AlreadyClaimed)));
}

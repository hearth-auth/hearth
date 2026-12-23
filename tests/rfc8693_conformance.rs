use hearth_test_support::common::{self, ListedExchange};

use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    tokens::ActClaim, CreateRealmRequest, CreateUserRequest, IdentityEngine, IdentityError,
    RegisterClientRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
};
use serde_json::Value;

const VECTORS: &str = include_str!("fixtures/rfc8693/conformance_vectors.json");

fn now_secs() -> i64 {
    SystemClock.now().as_secs()
}

fn make_exchange_client(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
) -> hearth::core::ClientId {
    identity
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("rfc8693-client-{}", uuid::Uuid::new_v4()),
                client_secret: Some("rfc8693-client-secret!".to_string()),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone()
}

fn make_realm(harness: &common::TestHarness) -> RealmId {
    let realm_id = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("rfc8693-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    harness.declare_scopes(&realm_id, &["mcp:tools:invoke"]);
    realm_id
}

fn make_subject_token(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &hearth::core::UserId,
    scope: &str,
) -> String {
    use std::collections::BTreeSet;

    let session = identity
        .create_session(realm_id, user_id, &SessionContext::default())
        .expect("create session");
    let granted_scopes: BTreeSet<String> = scope.split_whitespace().map(String::from).collect();
    identity
        .issue_tokens_with_context(
            realm_id,
            user_id,
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: Some(common::issuing_app(identity, realm_id)),
                granted_scopes,
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string()
}

fn mock_subject_jwt(sub: &str, aud: &str, scope: &str, exp: i64, tid: &str) -> String {
    use base64::Engine as _;
    let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"test"}"#);
    let now = now_secs();
    let payload = serde_json::json!({
        "sub": sub, "iss": "hearth", "aud": aud,
        "exp": exp, "iat": now, "sid": "sid-test",
        "tid": tid,
        "token_type": "access",
        "jti": uuid::Uuid::new_v4().to_string(),
        "scope": scope, "roles": [], "groups": [],
        "permissions": [], "required_actions": [],
    });
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("fakesig");
    format!("{hdr}.{body}.{sig}")
}

#[test]
fn act_chain_round_trip_from_fixture() {
    let doc: Value = serde_json::from_str(VECTORS).expect("parse rfc8693 fixture JSON");
    let vectors = doc["act_chain_vectors"]
        .as_array()
        .expect("act_chain_vectors array");

    for v in vectors {
        let id = v["id"].as_str().unwrap_or("?");
        let json_val = &v["json"];
        let expected_depth =
            usize::try_from(v["expected_depth"].as_u64().unwrap()).expect("depth fits usize");

        let claim: ActClaim = serde_json::from_value(json_val.clone())
            .unwrap_or_else(|e| panic!("{id}: deserialization failed: {e}"));

        assert_eq!(
            claim.depth_up_to(32),
            expected_depth,
            "{id}: expected act chain depth {expected_depth}, got {}",
            claim.depth_up_to(32)
        );

        let serialized =
            serde_json::to_value(&claim).unwrap_or_else(|e| panic!("{id}: serialize failed: {e}"));
        let re_parsed: ActClaim = serde_json::from_value(serialized)
            .unwrap_or_else(|e| panic!("{id}: re-deserialize failed: {e}"));
        assert_eq!(re_parsed, claim, "{id}: round-trip mismatch");
    }
}

#[test]
fn act_chain_depth1_no_inner_act() {
    let claim = ActClaim {
        sub: "agt_agent-a".to_string(),
        act: None,
    };
    let val = serde_json::to_value(&claim).expect("serialize");
    assert!(
        val.get("act").is_none(),
        "depth-1 claim must omit the 'act' key"
    );
    assert_eq!(claim.depth_up_to(32), 1);
}

#[test]
fn act_chain_depth2_one_hop() {
    let claim = ActClaim {
        sub: "agt_agent-b".to_string(),
        act: Some(Box::new(ActClaim {
            sub: "agt_agent-a".to_string(),
            act: None,
        })),
    };
    let val = serde_json::to_value(&claim).expect("serialize");
    let inner = val["act"].as_object().expect("inner act object");
    assert_eq!(inner["sub"].as_str().unwrap(), "agt_agent-a");
    assert!(
        inner.get("act").is_none(),
        "inner should not have a nested act"
    );
    assert_eq!(claim.depth_up_to(32), 2);
}

#[tokio::test]
async fn rfc8693_response_required_fields() {
    let doc: Value = serde_json::from_str(VECTORS).expect("parse fixture");
    let required: Vec<&str> = doc["response_required_fields"]
        .as_array()
        .expect("response_required_fields")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    let harness = common::TestHarness::in_process().await.expect("test setup");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);

    let user_id = identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "RFC8693 User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");

    let response = identity
        .listed_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: make_exchange_client(identity, &realm_id),
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: None,
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("rfc8693_token_exchange");

    let response_val = serde_json::json!({
        "access_token": response.access_token,
        "issued_token_type": response.issued_token_type,
        "token_type": response.token_type,
        "expires_in": response.expires_in,
        "scope": response.scope,
    });

    for field in &required {
        let val = response_val.get(field).unwrap_or(&Value::Null);
        assert!(
            !val.is_null() && val.as_str().is_none_or(|s| !s.is_empty()),
            "RFC 8693 required field '{field}' must be present and non-empty"
        );
    }

    let expected_type = doc["issued_token_type_value"].as_str().unwrap();
    assert_eq!(
        response.issued_token_type, expected_type,
        "issued_token_type must be '{expected_type}'"
    );
}

#[tokio::test]
async fn rfc8693_err01_wrong_subject_token_type() {
    let harness = common::TestHarness::in_process().await.expect("test setup");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "RFC8693 User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();

    let subject_token = mock_subject_jwt(
        &user_id.as_uuid().to_string(),
        "hearth",
        "mcp:tools:invoke",
        now_secs() + 900,
        &realm_id.to_string(),
    );

    let err = identity
        .listed_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: make_exchange_client(identity, &realm_id),
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: None,
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect_err("must reject wrong subject_token_type");

    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_request",
                ..
            }
        ),
        "ERR-01: expected invalid_request, got: {err}"
    );
}

#[tokio::test]
async fn rfc8693_err02_invalid_signature_subject_token_rejected() {
    let harness = common::TestHarness::in_process().await.expect("test setup");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "RFC8693 User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();

    let subject_token = mock_subject_jwt(
        &user_id.as_uuid().to_string(),
        "hearth",
        "mcp:tools:invoke",
        now_secs() - 60,
        &realm_id.to_string(),
    );

    let err = identity
        .listed_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: make_exchange_client(identity, &realm_id),
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: None,
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect_err("must reject subject token with invalid signature");

    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            }
        ),
        "ERR-02: expected invalid_grant for invalid-signature subject_token, got: {err}"
    );
}

#[tokio::test]
async fn rfc8693_err03_scope_wider_than_subject() {
    let harness = common::TestHarness::in_process().await.expect("test setup");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "RFC8693 User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "openid");

    let err = identity
        .listed_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: make_exchange_client(identity, &realm_id),
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect_err("must reject scope wider than subject");

    assert!(
        matches!(err, IdentityError::EmptyScopeIntersection),
        "ERR-03: expected EmptyScopeIntersection (maps to invalid_scope), got: {err}"
    );
}

#[test]
fn error_vector_codes_are_documented_in_fixture() {
    let doc: Value = serde_json::from_str(VECTORS).expect("parse fixture");
    let errors: Vec<&str> = doc["error_vectors"]
        .as_array()
        .expect("error_vectors")
        .iter()
        .map(|v| v["error"].as_str().unwrap())
        .collect();

    for expected in &["invalid_request", "invalid_grant", "invalid_scope"] {
        assert!(
            errors.contains(expected),
            "fixture must document error code '{expected}'"
        );
    }
}

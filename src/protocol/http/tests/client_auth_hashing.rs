use super::*;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

fn hashes_during(f: impl FnOnce()) -> (u64, u64) {
    use crate::identity::credentials::{fast_secret_verification_count, hash_verification_count};
    let slow = hash_verification_count();
    let fast = fast_secret_verification_count();
    f();
    (
        hash_verification_count() - slow,
        fast_secret_verification_count() - fast,
    )
}

async fn client_auth_fixture(
    temp_dir: &std::path::Path,
) -> (Arc<AppState>, RealmId, ClientId, ClientId, String) {
    use crate::identity::{CreateRealmRequest, GeneratedClientSecret, RegisterClientRequest};

    let state = test_state(temp_dir);
    let realm = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("client-auth-timing-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");

    let secret = GeneratedClientSecret::generate();
    let confidential = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Confidential".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                generated_client_secret: Some(secret.clone()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .await
        .expect("register confidential client");
    let public = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Public".to_string(),
                redirect_uris: vec!["https://spa.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .await
        .expect("register public client");

    let realm_id = realm.id().clone();
    let conf_id = confidential.client_id().clone();
    let pub_id = public.client_id().clone();
    (
        state,
        realm_id,
        conf_id,
        pub_id,
        secret.expose().to_string(),
    )
}

#[test]
fn http_client_auth_hashes_the_same_for_unknown_and_registered_clients() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, _public, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let unknown = ClientId::generate();

    let known_hashes = hashes_during(|| {
        let r = block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &conf_id.as_uuid().to_string(),
            Some("wrong-secret"),
            super::oauth::ClientAssertion::NONE,
        ));
        assert!(r.is_err(), "a wrong secret must still be refused");
    });
    let unknown_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &unknown.as_uuid().to_string(),
            Some("wrong-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });

    assert_eq!(
        known_hashes,
        (0, 1),
        "a presented secret must cost exactly one fast verification and no Argon2id"
    );
    assert_eq!(
        unknown_hashes, known_hashes,
        "an unregistered client_id must cost the same hashing work at the HTTP \
         edge as a registered one, or token-endpoint latency enumerates clients"
    );
}

#[test]
fn http_client_auth_hashes_the_same_for_public_and_confidential_clients() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();

    let public_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &pub_id.as_uuid().to_string(),
            Some("stray-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });
    let conf_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &conf_id.as_uuid().to_string(),
            Some("stray-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });

    assert_eq!(
        public_hashes, conf_hashes,
        "client type must not be readable from hashing work"
    );
    assert_eq!(public_hashes, (0, 1));
}

#[test]
fn http_client_auth_without_a_secret_costs_no_hashing() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let unknown = ClientId::generate();

    for (label, id) in [
        ("public", pub_id.as_uuid().to_string()),
        ("confidential", conf_id.as_uuid().to_string()),
        ("unknown", unknown.as_uuid().to_string()),
    ] {
        let n = hashes_during(|| {
            drop(block_on(super::oauth::enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &id,
                None,
                super::oauth::ClientAssertion::NONE,
            )));
        });
        assert_eq!(
            n,
            (0, 0),
            "{label}: no secret presented must cost no hashing"
        );
    }
}

#[test]
fn http_client_auth_still_accepts_the_right_secret_and_refuses_the_wrong_one() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, secret) = block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let cid = conf_id.as_uuid().to_string();

    assert!(
        block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &cid,
            Some(secret.as_str()),
            super::oauth::ClientAssertion::NONE
        ))
        .is_ok(),
        "the registered secret must still authenticate"
    );
    assert!(
        block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &cid,
            Some("nope"),
            super::oauth::ClientAssertion::NONE
        ))
        .is_err(),
        "a wrong secret must still be refused"
    );
    for (secret, accepted) in [(None, true), (Some("stray"), false)] {
        let outcome = block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &pub_id.as_uuid().to_string(),
            secret,
            super::oauth::ClientAssertion::NONE,
        ));
        assert_eq!(outcome.is_ok(), accepted, "public client, {secret:?}");
    }
}

#[tokio::test]
async fn a_kdf_shed_rest_response_carries_the_rate_limited_error_code() {
    let resp = super::identity_error_response(&crate::identity::IdentityError::KdfOverloaded {
        retry_after: std::time::Duration::from_secs(3),
    });

    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(body["error"], "kdf_overloaded");
    assert_eq!(
        body["error_code"],
        crate::protocol::error_codes::RATE_LIMITED
    );
}

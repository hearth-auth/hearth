use super::*;

fn register_confidential_client(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    secret: &str,
) -> OAuthClient {
    engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "Confidential App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: Some(secret.to_string()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client")
}

fn stored_secret_hash(engine: &EmbeddedIdentityEngine, realm: &RealmId, id: &ClientId) -> String {
    engine
        .get_client(realm, id)
        .expect("get client")
        .expect("client exists")
        .client_secret_hash()
        .expect("confidential client has a hash")
        .to_string()
}

#[test]
fn unknown_and_registered_clients_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (known, _secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    let known_work = secret_work(|| {
        let r = engine.authenticate_client(&realm, known.client_id(), Some("wrong-secret"));
        assert!(r.is_err(), "wrong secret must fail");
    });
    let unknown_work = secret_work(|| {
        let r = engine.authenticate_client(&realm, &unknown, Some("wrong-secret"));
        assert!(r.is_err(), "unknown client must fail");
    });

    assert_eq!(
        known_work,
        (0, 1),
        "a presented secret costs one fast verification and no Argon2id"
    );
    assert_eq!(
        unknown_work, known_work,
        "an unregistered client_id must cost the same hashing work as a \
         registered one, or response time enumerates clients"
    );
}

#[test]
fn public_and_confidential_clients_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let (confidential, _secret) = register_generated_client(&engine, &realm);

    let public_work = secret_work(|| {
        drop(engine.authenticate_client(&realm, public.client_id(), Some("x")));
    });
    let conf_work = secret_work(|| {
        drop(engine.authenticate_client(&realm, confidential.client_id(), Some("x")));
    });

    assert_eq!(
        public_work, conf_work,
        "client type must not be readable from hashing work"
    );
    assert_eq!(public_work, (0, 1));
}

#[test]
fn confidential_only_auth_does_equal_fast_work_on_every_arm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let (conf, secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    for (label, id, presented, ok) in [
        ("right secret", conf.client_id(), secret.expose(), true),
        ("wrong secret", conf.client_id(), "wrong", false),
        ("public", public.client_id(), "x", false),
        ("unknown", &unknown, "x", false),
    ] {
        let work = secret_work(|| {
            let r = engine.authenticate_confidential_client(&realm, id, Some(presented));
            assert_eq!(r.is_ok(), ok, "{label}: decision");
        });
        assert_eq!(work, (0, 1), "{label}: one fast verification, no Argon2id");
    }
}

#[test]
fn omitting_the_secret_costs_no_hashing_on_any_arm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let public = register_test_client(&engine, &realm);
    let confidential = register_confidential_client(&engine, &realm, "s3cret");
    let (generated, _secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    for (label, id) in [
        ("public", public.client_id()),
        ("confidential (argon2)", confidential.client_id()),
        ("confidential (fast)", generated.client_id()),
        ("unknown", &unknown),
    ] {
        let n = secret_work(|| drop(engine.authenticate_client(&realm, id, None)));
        assert_eq!(
            n,
            (0, 0),
            "{label}: no secret presented must cost no hashing"
        );
    }
}

#[test]
fn caller_chosen_and_legacy_argon2_secrets_still_authenticate() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "correct-horse");
    assert!(
        stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"),
        "a caller-chosen secret must stay on Argon2id"
    );

    let work = secret_work(|| {
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
            .is_ok());
    });
    assert_eq!(work, (1, 0));
    assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
}

#[test]
fn equalised_client_auth_still_decides_correctly() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "correct-horse");
    let (fast, fast_secret) = register_generated_client(&engine, &realm);
    let public = register_test_client(&engine, &realm);
    let unknown = ClientId::generate();

    assert!(engine
        .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
        .is_ok());
    assert!(engine
        .authenticate_client(&realm, fast.client_id(), Some(fast_secret.expose()))
        .is_ok());
    assert!(matches!(
        engine.authenticate_client(&realm, fast.client_id(), Some("correct-horse")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, client.client_id(), Some("wrong")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, client.client_id(), None),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, &unknown, Some("anything")),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(matches!(
        engine.authenticate_client(&realm, &unknown, None),
        Err(IdentityError::InvalidClientSecret)
    ));
    assert!(engine
        .authenticate_client(&realm, public.client_id(), None)
        .is_ok());
    assert!(matches!(
        engine.authenticate_client(&realm, public.client_id(), Some("stray")),
        Err(IdentityError::InvalidClientSecret)
    ));
}

#[test]
fn a_generated_secret_is_stored_in_the_fast_format() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client, secret) = register_generated_client(&engine, &realm);
    let stored = stored_secret_hash(&engine, &realm, client.client_id());
    assert!(
        stored.starts_with(credentials::FAST_CLIENT_SECRET_PREFIX),
        "got {stored:?}"
    );
    assert!(!stored.contains(secret.expose()));
}

#[test]
fn a_caller_chosen_secret_is_stored_as_argon2id() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "password1");
    assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
}

#[test]
fn registering_with_both_secret_kinds_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let r = engine.register_client(
        &realm,
        &RegisterClientRequest {
            client_name: "Ambiguous".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            client_secret: Some("chosen".to_string()),
            generated_client_secret: Some(crate::identity::GeneratedClientSecret::generate()),
            ..Default::default()
        },
    );
    assert!(
        matches!(r, Err(IdentityError::InvalidInput { .. })),
        "got {r:?}"
    );
}

#[test]
fn regenerating_a_secret_produces_the_fast_format() {
    use base64::Engine as _;
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_confidential_client(&engine, &realm, "legacy-secret");

    let fresh = engine
        .regenerate_client_secret(&realm, client.client_id())
        .expect("regenerate");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&fresh)
        .expect("base64url");
    assert_eq!(raw.len(), 32, "a rotated secret must carry 256 bits");
    assert!(stored_secret_hash(&engine, &realm, client.client_id())
        .starts_with(credentials::FAST_CLIENT_SECRET_PREFIX));

    let work = secret_work(|| {
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some(&fresh))
            .is_ok());
        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some("legacy-secret"))
            .is_err());
    });
    assert_eq!(
        work,
        (0, 2),
        "rotated clients authenticate on the fast path"
    );
}

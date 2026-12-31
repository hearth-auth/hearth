use super::*;

#[test]
fn update_client_trust_level_sets_require_consent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);

    for (level, consent) in [
        (crate::identity::ClientTrustLevel::ThirdParty, true),
        (crate::identity::ClientTrustLevel::FirstParty, false),
    ] {
        let updated = engine
            .update_client(
                &realm_id,
                client.client_id(),
                &crate::identity::oidc::UpdateClientRequest {
                    trust_level: Some(level),
                    ..crate::identity::oidc::UpdateClientRequest::default()
                },
            )
            .expect("update client");
        assert_eq!(updated.require_consent(), consent, "trust level {level:?}");
    }
}

#[test]
fn a_third_party_client_stored_without_a_consent_page_asks_all_the_same() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    for (trust_level, asks) in [
        (crate::identity::ClientTrustLevel::ThirdParty, true),
        (crate::identity::ClientTrustLevel::FirstParty, false),
    ] {
        let imported = engine
            .import_client(
                &realm_id,
                &crate::identity::ImportClientRequest {
                    client_name: format!("{trust_level:?}"),
                    redirect_uris: vec!["https://app.acme.test/cb".to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    trust_level,
                    require_consent: Some(false),
                    ..Default::default()
                },
            )
            .expect("import");
        let stored = engine
            .get_client(&realm_id, imported.client_id())
            .expect("read")
            .expect("client");
        assert_eq!(stored.has_consent_step(), asks, "{trust_level:?}");
        assert_eq!(stored.require_consent(), asks, "{trust_level:?}");
    }
}

#[test]
fn refreshed_access_token_carries_the_permissions_of_an_embedded_client() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "refresh-embed-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let issued = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let permissions = |token: &str| {
        tokens::decode_claims_unverified(token)
            .expect("decode")
            .permissions
    };
    assert!(
        permissions(issued.access_token()).contains(&"docs.read".to_string()),
        "setup: the issued access token carries the permission"
    );

    let refreshed = engine
        .refresh_tokens(&realm_id, issued.refresh_token(), None, None)
        .expect("refresh");
    assert!(
        permissions(refreshed.access_token()).contains(&"docs.read".to_string()),
        "the refreshed access token must carry the permission"
    );
}

fn client_token_pair(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    client: &OAuthClient,
) -> TokenPair {
    let user = create_test_user(engine, realm_id);
    grant_openid_consent(engine, realm_id, &user, client);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    engine
        .issue_tokens_with_context(
            realm_id,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                granted_scopes: BTreeSet::from(["openid".to_string()]),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue tokens")
}

#[test]
fn update_client_revokes_the_client_grants_only_when_it_archives_the_client() {
    use crate::identity::oidc::UpdateClientRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let pair = client_token_pair(&engine, &realm_id, &client);

    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                client_name: Some("Renamed App".to_string()),
                ..UpdateClientRequest::default()
            },
        )
        .expect("rename client");
    let pair = engine
        .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
        .expect("a rename must keep the client's grants");

    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                status: Some(crate::identity::oidc::ApplicationStatus::Archived),
                ..UpdateClientRequest::default()
            },
        )
        .expect("archive client");
    assert!(
        engine
            .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
            .is_err(),
        "archiving the client must revoke its grants"
    );
}

#[test]
fn revoke_token_by_the_client_it_was_issued_to_takes_effect() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let revoke = |token: &str, hint: &str| {
        engine
            .revoke_token(
                &realm_id,
                &TokenRevocationRequest {
                    token: token.to_string(),
                    token_type_hint: Some(hint.to_string()),
                    revoking_client_id: Some(client.client_id().clone()),
                },
            )
            .expect("revoke");
    };

    let pair = client_token_pair(&engine, &realm_id, &client);
    revoke(pair.access_token(), "access_token");
    assert!(
        engine
            .validate_token(&realm_id, pair.access_token())
            .is_err(),
        "the access token must be revoked"
    );

    let pair = client_token_pair(&engine, &realm_id, &client);
    revoke(pair.refresh_token(), "refresh_token");
    assert!(
        engine
            .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
            .is_err(),
        "the refresh token must be revoked"
    );
}

#[test]
fn register_client_refuses_the_password_grant() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let result = engine.register_client(
        &realm_id,
        &RegisterClientRequest {
            client_name: "ROPC App".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string(), "password".to_string()],
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "the password grant must be refused"
    );
}

#[test]
fn check_assertion_public_key_accepts_only_a_32_byte_key() {
    assert!(
        EmbeddedIdentityEngine::check_assertion_public_key(&URL_SAFE_NO_PAD.encode([7u8; 32]))
            .is_ok()
    );
    for bad in [
        URL_SAFE_NO_PAD.encode([7u8; 31]),
        URL_SAFE_NO_PAD.encode([7u8; 33]),
        "not base64url!".to_string(),
    ] {
        assert!(
            matches!(
                EmbeddedIdentityEngine::check_assertion_public_key(&bad),
                Err(IdentityError::InvalidInput { .. })
            ),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn jwt_bearer_accepts_an_assertion_lifetime_of_exactly_600_seconds() {
    use crate::identity::oidc::UpdateClientRequest;
    use crate::identity::tokens::{Audience, JwtAssertionClaims};

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    declare_test_scopes(&engine, &realm_id, &["read"]);
    let assertion_key = SigningKey::generate().expect("generate key");
    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "JWT Bearer App".to_string(),
                redirect_uris: vec![],
                grant_types: vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()],
                ..Default::default()
            },
        )
        .expect("register client");
    engine
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(
                    URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes()),
                )),
                ..UpdateClientRequest::default()
            },
        )
        .expect("set assertion key");
    let client_id = client.client_id().as_uuid().to_string();
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let grant = |lifetime: i64| {
        let assertion = assertion_key
            .issue_assertion_jwt(&JwtAssertionClaims {
                iss: client_id.clone(),
                sub: client_id.clone(),
                aud: Audience::single(engine.realm_issuer_url(&realm_id)),
                exp: now_secs + lifetime,
                jti: Some(uuid::Uuid::new_v4().to_string()),
                iat: Some(now_secs),
                nbf: None,
            })
            .expect("sign assertion");
        engine.jwt_bearer_token(
            &realm_id,
            &crate::identity::JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: Some("read".to_string()),
                dpop_jkt: None,
                resource: None,
            },
        )
    };

    grant(600).expect("a lifetime of exactly 600 s must be accepted");
    assert!(
        matches!(
            grant(601),
            Err(IdentityError::JwtBearerAssertionInvalid { .. })
        ),
        "a lifetime of 601 s must be refused"
    );
}

#[test]
fn revoke_id_token_by_its_authorized_party_ends_the_session() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let user = create_test_user(&engine, &realm_id);
    grant_openid_consent(&engine, &realm_id, &user, &client);
    let code = mint_test_code(&engine, &realm_id, &client, &user);
    let tokens = engine
        .exchange_authorization_code(&realm_id, &test_code_exchange(&client, &code))
        .expect("exchange");
    engine
        .validate_token(&realm_id, tokens.access_token())
        .expect("setup: the access token must be valid before the revocation");

    engine
        .revoke_token(
            &realm_id,
            &TokenRevocationRequest {
                token: tokens.id_token().to_string(),
                token_type_hint: None,
                revoking_client_id: Some(client.client_id().clone()),
            },
        )
        .expect("revoke");
    assert!(
        engine
            .validate_token(&realm_id, tokens.access_token())
            .is_err(),
        "revoking the ID token must end the session of its access token"
    );
}

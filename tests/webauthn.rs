use hearth::identity::ClientExtensionResults;
use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    AuthenticationOptions, CompleteAuthenticationParams, CreateRealmRequest, CreateUserRequest,
    IdentityError, RegistrationOptions, User,
};

fn create_realm(harness: &common::TestHarness) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("webauthn-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("webauthn-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "WebAuthn Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

use hearth_test_support::webauthn_helper;

#[tokio::test]
async fn webauthn_full_lifecycle() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";

    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");

    let (client_data_json, attestation_object) =
        authenticator.build_registration_response(&challenge, origin);

    let cred_info = harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &client_data_json,
            &attestation_object,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    assert_eq!(cred_info.credential_id(), authenticator.credential_id);

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list credentials");
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].credential_id(), authenticator.credential_id);

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let (auth_cdj, auth_data, sig, _handle) =
        authenticator.build_authentication_response(&auth_challenge, origin, 1, None);

    let auth_result = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &auth_cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: None,
                origin,
            },
        )
        .expect("complete authentication");

    assert_eq!(auth_result.user_id(), user.id());
    assert_eq!(auth_result.sign_count(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webauthn_credential_management() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";

    let auth1 = webauthn_helper::TestAuthenticator::new("example.com");
    let auth2 = webauthn_helper::TestAuthenticator::new("example.com");

    let challenge1 = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start reg1");

    let (cdj1, att1) = auth1.build_registration_response(&challenge1, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &cdj1,
            &att1,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete reg1");

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start auth1");

    let (acdj, aad, asig, _) =
        auth1.build_authentication_response(&auth_challenge, origin, 1, None);
    harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &auth1.credential_id,
                client_data_json: &acdj,
                authenticator_data: &aad,
                signature: &asig,
                user_handle: None,
                origin,
            },
        )
        .expect("auth with key1");

    let challenge2 = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start reg2");

    let (cdj2, att2) = auth2.build_registration_response(&challenge2, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &cdj2,
            &att2,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete reg2");

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list");
    assert_eq!(creds.len(), 2, "should have 2 credentials");

    harness
        .identity()
        .revoke_webauthn_credential(&realm, user.id(), &auth1.credential_id)
        .expect("revoke key1");

    let creds_after = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list after revoke");
    assert_eq!(
        creds_after.len(),
        1,
        "should have 1 credential after revoke"
    );
    assert_eq!(
        creds_after[0].credential_id(),
        auth2.credential_id,
        "remaining credential should be key2"
    );

    let auth_challenge2 = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start auth2");

    let (acdj2, aad2, asig2, _) =
        auth2.build_authentication_response(&auth_challenge2, origin, 1, None);
    let result = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &auth2.credential_id,
                client_data_json: &acdj2,
                authenticator_data: &aad2,
                signature: &asig2,
                user_handle: None,
                origin,
            },
        )
        .expect("auth with key2");

    assert_eq!(result.user_id(), user.id());
}

#[tokio::test]
async fn webauthn_credential_naming() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";

    let auth = webauthn_helper::TestAuthenticator::new("example.com");

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");

    let (cdj, att) = auth.build_registration_response(&challenge, origin);
    let cred = harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &cdj,
            &att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list");
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].name(), None, "name should start as None");

    harness
        .identity()
        .rename_webauthn_credential(&realm, user.id(), cred.credential_id(), "MacBook Touch ID")
        .expect("rename");

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list after rename");
    assert_eq!(creds[0].name(), Some("MacBook Touch ID"));

    harness
        .identity()
        .rename_webauthn_credential(&realm, user.id(), cred.credential_id(), "   ")
        .expect("rename to blank");

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list after blank rename");
    assert_eq!(creds[0].name(), None, "blank rename should clear name");

    let fake_id = vec![0xde, 0xad, 0xbe, 0xef];
    let err = harness
        .identity()
        .rename_webauthn_credential(&realm, user.id(), &fake_id, "Ghost")
        .expect_err("unknown credential should return error");
    assert!(
        matches!(err, IdentityError::WebAuthnCredentialNotFound),
        "expected WebAuthnCredentialNotFound, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_counter_replay_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");
    let (reg_cdj, reg_att) = authenticator.build_registration_response(&reg_challenge, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &reg_cdj,
            &reg_att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let challenge1 = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start auth1");
    let (auth_cdj1, auth_data1, sig1, _) =
        authenticator.build_authentication_response(&challenge1, origin, 1, None);
    harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &auth_cdj1,
                authenticator_data: &auth_data1,
                signature: &sig1,
                user_handle: None,
                origin,
            },
        )
        .expect("first authentication should succeed");

    let challenge2 = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start auth2");
    let (auth_cdj2, auth_data2, sig2, _) =
        authenticator.build_authentication_response(&challenge2, origin, 1, None);
    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &auth_cdj2,
                authenticator_data: &auth_data2,
                signature: &sig2,
                user_handle: None,
                origin,
            },
        )
        .expect_err("replayed counter should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidAssertion { .. }),
        "expected InvalidAssertion, got: {err}"
    );
    assert!(
        err.to_string().contains("sign counter"),
        "expected sign-counter message, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_rp_id_mismatch_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");
    let (reg_cdj, reg_att) = authenticator.build_registration_response(&reg_challenge, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &reg_cdj,
            &reg_att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let evil_auth_data = webauthn_helper::auth_data_for_rp("evil.com", 1);
    let cdj = webauthn_helper::get_client_data_json(&auth_challenge, origin);
    let fake_sig = vec![0u8; 64];

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &cdj,
                authenticator_data: &evil_auth_data,
                signature: &fake_sig,
                user_handle: None,
                origin,
            },
        )
        .expect_err("RP-ID mismatch should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidAssertion { .. }),
        "expected InvalidAssertion, got: {err}"
    );
    assert!(
        err.to_string().contains("RP ID hash mismatch"),
        "expected RP ID mismatch message, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_tampered_client_data_json_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");
    let (reg_cdj, reg_att) = authenticator.build_registration_response(&reg_challenge, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &reg_cdj,
            &reg_att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let tampered_cdj = webauthn_helper::get_client_data_json(&auth_challenge, "https://evil.com");
    let (_, auth_data, _, _) =
        authenticator.build_authentication_response(&auth_challenge, origin, 1, None);
    let fake_sig = vec![0u8; 64];

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &tampered_cdj,
                authenticator_data: &auth_data,
                signature: &fake_sig,
                user_handle: None,
                origin,
            },
        )
        .expect_err("tampered clientDataJSON origin should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidAssertion { .. }),
        "expected InvalidAssertion, got: {err}"
    );
    assert!(
        err.to_string().contains("origin mismatch"),
        "expected origin mismatch message, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_cbor_malformed_auth_data_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");

    let (real_cdj, _) = authenticator.build_registration_response(&reg_challenge, origin);
    let garbage_attestation_object = b"\xff\x00\xde\xad\xbe\xef garbage not valid CBOR";

    let err = harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &real_cdj,
            garbage_attestation_object,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect_err("malformed CBOR attestation object should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for malformed CBOR, got: {err}"
    );
    assert!(
        err.to_string().contains("CBOR") || err.to_string().contains("attestation"),
        "expected CBOR/attestation error message, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_discoverable_userhandle_spoofing_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let origin = "https://example.com";

    let attacker = create_user(&harness, &realm);
    let victim = create_user(&harness, &realm);

    let attacker_authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            attacker.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: true,
            },
        )
        .expect("start registration");

    let (reg_cdj, reg_att) =
        attacker_authenticator.build_registration_response(&reg_challenge, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            attacker.id(),
            &reg_cdj,
            &reg_att,
            origin,
            true,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            None,
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let (auth_cdj, auth_data, sig, _) =
        attacker_authenticator.build_authentication_response(&auth_challenge, origin, 1, None);

    let victim_handle = victim.id().as_uuid().to_string();
    let spoofed_handle = victim_handle.as_bytes().to_vec();

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &attacker_authenticator.credential_id,
                client_data_json: &auth_cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: Some(&spoofed_handle),
                origin,
            },
        )
        .expect_err("userHandle spoofing must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidAssertion { .. }),
        "expected InvalidAssertion for spoofed userHandle, got: {err}"
    );
}

fn create_realm_with_config(
    harness: &common::TestHarness,
    config: hearth::identity::RealmConfig,
) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("webauthn-uv-{}", uuid::Uuid::new_v4()),
            config: Some(config),
        })
        .expect("create realm");
    realm.id().clone()
}

fn register_discoverable(
    harness: &common::TestHarness,
    realm: &RealmId,
    user: &User,
    rp_id: &str,
    origin: &str,
    user_verified: bool,
) -> webauthn_helper::TestAuthenticator {
    let authenticator = webauthn_helper::TestAuthenticator::new(rp_id);
    let challenge = harness
        .identity()
        .start_webauthn_registration(
            realm,
            user.id(),
            &RegistrationOptions {
                rp_id: rp_id.to_string(),
                discoverable: true,
            },
        )
        .expect("start registration");
    let (cdj, att) = if user_verified {
        authenticator.build_verified_registration_response(&challenge, origin)
    } else {
        authenticator.build_registration_response(&challenge, origin)
    };
    harness
        .identity()
        .complete_webauthn_registration(
            realm,
            user.id(),
            &cdj,
            &att,
            origin,
            true,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");
    authenticator
}

#[tokio::test]
async fn realm_requiring_user_verification_refuses_an_unverified_assertion() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm_with_config(
        &harness,
        hearth::identity::RealmConfig {
            webauthn_user_verification: Some("required".to_string()),
            ..hearth::identity::RealmConfig::default()
        },
    );
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = register_discoverable(&harness, &realm, &user, "example.com", origin, true);

    let challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let (cdj, auth_data, sig, _) =
        authenticator.build_authentication_response(&challenge, origin, 1, None);

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: None,
                origin,
            },
        )
        .expect_err("realm policy requires user verification");

    assert!(
        matches!(err, IdentityError::InvalidAssertion { .. }),
        "expected InvalidAssertion for a UV-less assertion under a required policy, got: {err}"
    );
}

#[tokio::test]
async fn realm_requiring_user_verification_accepts_a_verified_assertion() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm_with_config(
        &harness,
        hearth::identity::RealmConfig {
            webauthn_user_verification: Some("required".to_string()),
            ..hearth::identity::RealmConfig::default()
        },
    );
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";
    let authenticator = register_discoverable(&harness, &realm, &user, "example.com", origin, true);

    let challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let (cdj, auth_data, sig, _) =
        authenticator.build_verified_authentication_response(&challenge, origin, 1, None);

    let result = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: None,
                origin,
            },
        )
        .expect("a user-verified assertion satisfies a required policy");

    assert!(
        result.user_verified(),
        "the result must report that user verification was proven"
    );
    assert_eq!(result.user_id(), user.id());
}

fn build_web_app(harness: &common::TestHarness) -> axum::Router {
    use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
    use hearth::identity::onboarding::OnboardingService;
    use hearth::protocol::web::{self, CookieSecret, WebState};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let email = Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let onboarding = Arc::new(OnboardingService::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        email,
        data_dir,
    ));
    let state = WebState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        onboarding,
        CookieSecret::from_bytes([7u8; 32]),
        None,
        harness.clock_arc(),
    )
    .with_dev_mode(true);
    web::router(state)
}

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let step = unix_secs / 30;
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret_bytes,
    );
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

fn enroll_totp(harness: &common::TestHarness, realm: &RealmId, user: &User) {
    let enrollment = harness
        .identity()
        .enroll_totp(realm, user.id())
        .expect("enroll_totp");
    let now = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    let code = compute_totp_code(&enrollment.secret_base32, now);
    harness
        .identity()
        .verify_totp_enrollment(realm, user.id(), &code)
        .expect("verify_totp_enrollment");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn uv_less_passkey_does_not_satisfy_mfa_required() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use tower::ServiceExt as _;

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_id = create_realm_with_config(
        &harness,
        hearth::identity::RealmConfig {
            mfa_required: Some(true).into(),
            ..hearth::identity::RealmConfig::default()
        },
    );
    let realm_name = harness
        .identity()
        .get_realm(&realm_id)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string();

    let user = create_user(&harness, &realm_id);
    harness
        .identity()
        .update_user(
            &realm_id,
            user.id(),
            &hearth::identity::UpdateUserRequest {
                status: Some(hearth::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");
    enroll_totp(&harness, &realm_id, &user);

    let origin = "http://example.com";
    let authenticator =
        register_discoverable(&harness, &realm_id, &user, "example.com", origin, false);

    let app = build_web_app(&harness);

    let begin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-begin"))
                .header("host", "example.com")
                .body(Body::empty())
                .expect("build begin request"),
        )
        .await
        .expect("begin response");
    assert_eq!(begin.status(), StatusCode::OK, "passkey-begin must succeed");
    let begin_bytes = axum::body::to_bytes(begin.into_body(), 64 * 1024)
        .await
        .expect("read begin body");
    let begin_json: serde_json::Value =
        serde_json::from_slice(&begin_bytes).expect("begin body is JSON");
    let challenge = URL_SAFE_NO_PAD
        .decode(
            begin_json["challenge"]
                .as_str()
                .expect("challenge in begin body"),
        )
        .expect("challenge is base64url");

    let (cdj, auth_data, sig, _) = authenticator.build_authentication_response(
        &challenge,
        origin,
        1,
        Some(&user.id().as_uuid().to_string()),
    );
    let body = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(&authenticator.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(&cdj),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(&sig),
        "user_handle": URL_SAFE_NO_PAD.encode(user.id().as_uuid().to_string().as_bytes()),
    });
    let complete = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-complete"))
                .header("host", "example.com")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("build complete request"),
        )
        .await
        .expect("complete response");

    let cookies: Vec<String> = complete
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    let status = complete.status();
    let body_bytes = axum::body::to_bytes(complete.into_body(), 64 * 1024)
        .await
        .expect("read complete body");
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

    let session_cookie = cookies
        .iter()
        .find(|c| c.starts_with("hearth_ui_session=") && !c.starts_with("hearth_ui_session=;"));
    assert!(
        session_cookie.is_none(),
        "a passkey that never proved user verification was issued a session under \
         mfa_required: status={status} cookie={session_cookie:?} body={body_text}"
    );
    assert!(
        body_text.contains("/ui/mfa-challenge"),
        "the response must direct the user to the MFA challenge, got: {body_text}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn uv_proven_passkey_satisfies_mfa_required() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use tower::ServiceExt as _;

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_id = create_realm_with_config(
        &harness,
        hearth::identity::RealmConfig {
            mfa_required: Some(true).into(),
            ..hearth::identity::RealmConfig::default()
        },
    );
    let realm_name = harness
        .identity()
        .get_realm(&realm_id)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string();

    let user = create_user(&harness, &realm_id);
    harness
        .identity()
        .update_user(
            &realm_id,
            user.id(),
            &hearth::identity::UpdateUserRequest {
                status: Some(hearth::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");

    let origin = "http://example.com";
    let authenticator =
        register_discoverable(&harness, &realm_id, &user, "example.com", origin, false);
    let app = build_web_app(&harness);

    let begin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-begin"))
                .header("host", "example.com")
                .body(Body::empty())
                .expect("build begin request"),
        )
        .await
        .expect("begin response");
    assert_eq!(begin.status(), StatusCode::OK);
    let begin_bytes = axum::body::to_bytes(begin.into_body(), 64 * 1024)
        .await
        .expect("read begin body");
    let begin_json: serde_json::Value =
        serde_json::from_slice(&begin_bytes).expect("begin body is JSON");
    let challenge = URL_SAFE_NO_PAD
        .decode(begin_json["challenge"].as_str().expect("challenge"))
        .expect("challenge is base64url");

    let (cdj, auth_data, sig, _) = authenticator.build_verified_authentication_response(
        &challenge,
        origin,
        1,
        Some(&user.id().as_uuid().to_string()),
    );
    let body = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(&authenticator.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(&cdj),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(&sig),
        "user_handle": URL_SAFE_NO_PAD.encode(user.id().as_uuid().to_string().as_bytes()),
    });
    let complete = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-complete"))
                .header("host", "example.com")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("build complete request"),
        )
        .await
        .expect("complete response");

    let cookies: Vec<String> = complete
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    let body_bytes = axum::body::to_bytes(complete.into_body(), 64 * 1024)
        .await
        .expect("read complete body");
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.starts_with("hearth_ui_session=;")),
        "a user-verified passkey must produce a session: cookies={cookies:?} body={body_text}"
    );
}

#[tokio::test]
async fn registration_challenge_minted_in_realm_a_is_refused_in_realm_b() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_a = create_realm(&harness);
    let realm_b = create_realm(&harness);
    let user_a = create_user(&harness, &realm_a);
    let user_b = create_user(&harness, &realm_b);
    let origin = "https://example.com";

    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm_a,
            user_a.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration in realm A");

    let (cdj, att) = authenticator.build_registration_response(&challenge, origin);

    let err = harness
        .identity()
        .complete_webauthn_registration(
            &realm_b,
            user_b.id(),
            &cdj,
            &att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect_err("a realm-A challenge must not enrol a credential in realm B");
    assert!(
        matches!(err, IdentityError::WebAuthnRegistrationFailed { .. }),
        "expected WebAuthnRegistrationFailed for a cross-realm redemption, got: {err}"
    );

    let leaked = harness
        .identity()
        .list_webauthn_credentials(&realm_b, user_b.id())
        .expect("list realm B credentials");
    assert!(
        leaked.is_empty(),
        "a realm-A challenge enrolled {} credential(s) in realm B",
        leaked.len()
    );

    let info = harness
        .identity()
        .complete_webauthn_registration(
            &realm_a,
            user_a.id(),
            &cdj,
            &att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("the minting realm still completes its own ceremony");
    assert_eq!(info.credential_id(), authenticator.credential_id);
}

#[tokio::test]
async fn authentication_challenge_minted_in_realm_a_is_refused_in_realm_b() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_a = create_realm(&harness);
    let realm_b = create_realm(&harness);
    let user_a = create_user(&harness, &realm_a);
    let user_b = create_user(&harness, &realm_b);
    let origin = "https://example.com";

    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");
    for (realm, user) in [(&realm_a, &user_a), (&realm_b, &user_b)] {
        let challenge = harness
            .identity()
            .start_webauthn_registration(
                realm,
                user.id(),
                &RegistrationOptions {
                    rp_id: "example.com".to_string(),
                    discoverable: true,
                },
            )
            .expect("start registration");
        let (cdj, att) = authenticator.build_registration_response(&challenge, origin);
        harness
            .identity()
            .complete_webauthn_registration(
                realm,
                user.id(),
                &cdj,
                &att,
                origin,
                true,
                &ClientExtensionResults::default(),
            )
            .expect("complete registration");
    }

    let challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm_a,
            None,
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication in realm A");

    let handle = user_b.id().as_uuid().to_string();
    let (cdj, auth_data, sig, user_handle) =
        authenticator.build_authentication_response(&challenge, origin, 1, Some(&handle));

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm_b,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: user_handle.as_deref(),
                origin,
            },
        )
        .expect_err("a realm-A challenge must not authenticate in realm B");
    assert!(
        matches!(
            err,
            IdentityError::WebAuthnAuthenticationFailed { .. }
                | IdentityError::InvalidAssertion { .. }
        ),
        "expected a rejection for a cross-realm assertion, got: {err}"
    );
}

#[tokio::test]
async fn registration_challenge_is_refused_at_an_authentication_redemption() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";

    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start registration");
    let (cdj, att) = authenticator.build_registration_response(&challenge, origin);
    harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &cdj,
            &att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect("complete registration");

    let reg_challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm,
            user.id(),
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: false,
            },
        )
        .expect("start second registration");
    let (auth_cdj, auth_data, sig, _) =
        authenticator.build_authentication_response(&reg_challenge, origin, 7, None);

    let err = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &auth_cdj,
                authenticator_data: &auth_data,
                signature: &sig,
                user_handle: None,
                origin,
            },
        )
        .expect_err("a registration challenge must not authenticate");
    assert!(
        matches!(
            err,
            IdentityError::WebAuthnAuthenticationFailed { .. }
                | IdentityError::InvalidAssertion { .. }
        ),
        "expected a rejection for a registration challenge on the login path, got: {err}"
    );

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");
    let (ok_cdj, ok_auth_data, ok_sig, _) =
        authenticator.build_authentication_response(&auth_challenge, origin, 8, None);
    let result = harness
        .identity()
        .complete_webauthn_authentication(
            &realm,
            CompleteAuthenticationParams {
                credential_id: &authenticator.credential_id,
                client_data_json: &ok_cdj,
                authenticator_data: &ok_auth_data,
                signature: &ok_sig,
                user_handle: None,
                origin,
            },
        )
        .expect("the matching ceremony still succeeds");
    assert_eq!(result.user_id(), user.id());
}

#[tokio::test]
async fn authentication_challenge_is_refused_at_a_registration_redemption() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let origin = "https://example.com";

    let auth_challenge = harness
        .identity()
        .start_webauthn_authentication(
            &realm,
            Some(user.id()),
            &AuthenticationOptions {
                rp_id: "example.com".to_string(),
            },
        )
        .expect("start authentication");

    let attacker = webauthn_helper::TestAuthenticator::new("example.com");
    let (cdj, att) = attacker.build_registration_response(&auth_challenge, origin);

    let err = harness
        .identity()
        .complete_webauthn_registration(
            &realm,
            user.id(),
            &cdj,
            &att,
            origin,
            false,
            &ClientExtensionResults::default(),
        )
        .expect_err("an authentication challenge must not enrol a credential");
    assert!(
        matches!(err, IdentityError::WebAuthnRegistrationFailed { .. }),
        "expected WebAuthnRegistrationFailed for a login challenge on the enrol path, got: {err}"
    );

    let creds = harness
        .identity()
        .list_webauthn_credentials(&realm, user.id())
        .expect("list credentials");
    assert!(
        creds.is_empty(),
        "an authentication challenge enrolled {} credential(s)",
        creds.len()
    );
}

fn realm_requiring_webauthn_with_enrolled_user(
    harness: &common::TestHarness,
    webauthn_required: Option<bool>,
) -> (RealmId, User, webauthn_helper::TestAuthenticator) {
    let realm_id = create_realm_with_config(
        harness,
        hearth::identity::RealmConfig {
            mfa_required: Some(true).into(),
            webauthn_required,
            ..hearth::identity::RealmConfig::default()
        },
    );
    let user = create_user(harness, &realm_id);
    harness
        .identity()
        .update_user(
            &realm_id,
            user.id(),
            &hearth::identity::UpdateUserRequest {
                status: Some(hearth::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");
    let authenticator = register_discoverable(
        harness,
        &realm_id,
        &user,
        "example.com",
        "http://example.com",
        true,
    );
    (realm_id, user, authenticator)
}

#[tokio::test]
async fn webauthn_required_refuses_a_totp_second_factor() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let (realm_id, user, _authenticator) =
        realm_requiring_webauthn_with_enrolled_user(&harness, Some(true));

    let err = harness
        .identity()
        .create_session(
            &realm_id,
            user.id(),
            &hearth::identity::SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..hearth::identity::SessionContext::default()
            },
        )
        .expect_err("a non-WebAuthn factor must not satisfy webauthn_required");
    assert!(
        matches!(err, IdentityError::MfaRequired),
        "expected MfaRequired for a TOTP second factor under webauthn_required, got: {err}"
    );
}

#[tokio::test]
async fn webauthn_required_accepts_a_webauthn_assertion() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let (realm_id, user, _authenticator) =
        realm_requiring_webauthn_with_enrolled_user(&harness, Some(true));

    let session = harness
        .identity()
        .create_session(
            &realm_id,
            user.id(),
            &hearth::identity::SessionContext {
                mfa_proof: hearth::identity::MfaProof::ProvedWebAuthn,
                ..hearth::identity::SessionContext::default()
            },
        )
        .expect("a user-verified WebAuthn assertion satisfies webauthn_required");
    assert_eq!(
        session.user_id(),
        user.id(),
        "session must be bound to the authenticating user"
    );
}

#[tokio::test]
async fn a_realm_without_webauthn_required_still_accepts_totp() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let (realm_id, user, _authenticator) =
        realm_requiring_webauthn_with_enrolled_user(&harness, None);

    let session = harness
        .identity()
        .create_session(
            &realm_id,
            user.id(),
            &hearth::identity::SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..hearth::identity::SessionContext::default()
            },
        )
        .expect("TOTP still satisfies a realm that did not ask for a passkey");
    assert_eq!(session.user_id(), user.id());
}

async fn passkey_browser_login(
    app: &axum::Router,
    realm_name: &str,
    user: &User,
    authenticator: &webauthn_helper::TestAuthenticator,
) -> (Vec<String>, String) {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use tower::ServiceExt as _;

    let origin = "http://example.com";
    let begin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-begin"))
                .header("host", "example.com")
                .body(Body::empty())
                .expect("build begin request"),
        )
        .await
        .expect("begin response");
    assert_eq!(begin.status(), StatusCode::OK, "passkey-begin must succeed");
    let begin_bytes = axum::body::to_bytes(begin.into_body(), 64 * 1024)
        .await
        .expect("read begin body");
    let begin_json: serde_json::Value =
        serde_json::from_slice(&begin_bytes).expect("begin body is JSON");
    let challenge = URL_SAFE_NO_PAD
        .decode(begin_json["challenge"].as_str().expect("challenge"))
        .expect("challenge is base64url");

    let (cdj, auth_data, sig, _) = authenticator.build_verified_authentication_response(
        &challenge,
        origin,
        1,
        Some(&user.id().as_uuid().to_string()),
    );
    let body = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(&authenticator.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(&cdj),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(&sig),
        "user_handle": URL_SAFE_NO_PAD.encode(user.id().as_uuid().to_string().as_bytes()),
    });
    let complete = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/realms/{realm_name}/login/passkey-complete"))
                .header("host", "example.com")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("build complete request"),
        )
        .await
        .expect("complete response");

    let cookies: Vec<String> = complete
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    let body_bytes = axum::body::to_bytes(complete.into_body(), 64 * 1024)
        .await
        .expect("read complete body");
    (cookies, String::from_utf8_lossy(&body_bytes).into_owned())
}

#[tokio::test]
async fn webauthn_required_realm_issues_a_session_for_a_passkey_login() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let (realm_id, user, authenticator) =
        realm_requiring_webauthn_with_enrolled_user(&harness, Some(true));
    let realm_name = harness
        .identity()
        .get_realm(&realm_id)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string();
    let app = build_web_app(&harness);
    let (cookies, body_text) =
        passkey_browser_login(&app, &realm_name, &user, &authenticator).await;

    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.starts_with("hearth_ui_session=;")),
        "a user-verified passkey must open a session on a webauthn_required realm: \
         cookies={cookies:?} body={body_text}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_signs_in_while_the_password_queue_sheds() {
    use hearth::identity::{gate, init_gate, KdfGateConfig};
    use std::time::Duration;

    assert!(
        init_gate(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(20),
            ..KdfGateConfig::default()
        }),
        "init_gate must win the OnceLock"
    );
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let (realm_id, user, authenticator) =
        realm_requiring_webauthn_with_enrolled_user(&harness, Some(true));
    let realm = harness
        .identity()
        .get_realm(&realm_id)
        .expect("get realm")
        .expect("realm exists");
    let app = build_web_app(&harness);
    let (held, holds) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let flood = tokio::spawn(gate().run(move || {
        let _ = held.send(());
        let _ = released.recv();
    }));
    holds.await.expect("the flood holds the only permit");
    let shed = gate().run(|| ()).await;
    assert!(
        matches!(shed, Err(hearth::identity::KdfGateError::Overloaded { .. })),
        "{shed:?}"
    );

    let (cookies, body) = passkey_browser_login(&app, realm.name(), &user, &authenticator).await;

    let session = cookies
        .iter()
        .find(|cookie| cookie.starts_with("hearth_ui_session="));
    assert!(session.is_some(), "cookies={cookies:?} body={body}");
    assert_eq!(gate().available_permits(), 0, "the flood ended too soon");
    drop(release);
    flood.await.expect("join").expect("flood");
}

#[tokio::test]
async fn a_passkey_id_of_another_user_is_refused_for_every_registration() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness);
    let origin = "https://example.com";
    let authenticator = webauthn_helper::TestAuthenticator::new("example.com");
    let register = |user: &User, discoverable: bool| {
        let options = RegistrationOptions {
            rp_id: "example.com".to_string(),
            discoverable,
        };
        let challenge = harness
            .identity()
            .start_webauthn_registration(&realm, user.id(), &options)
            .expect("begin");
        let (client_data, attestation) =
            authenticator.build_registration_response(&challenge, origin);
        harness
            .identity()
            .complete_webauthn_registration(
                &realm,
                user.id(),
                &client_data,
                &attestation,
                origin,
                discoverable,
                &ClientExtensionResults::default(),
            )
            .map(drop)
    };
    let (owner, other) = (create_user(&harness, &realm), create_user(&harness, &realm));
    register(&owner, true).expect("the owner");
    for discoverable in [true, false] {
        let refused = register(&other, discoverable);
        assert!(
            matches!(
                refused,
                Err(IdentityError::WebAuthnRegistrationFailed { .. })
            ),
            "discoverable: {discoverable}: {refused:?}"
        );
    }
}

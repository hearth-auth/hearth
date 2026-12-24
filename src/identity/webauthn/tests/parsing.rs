use super::*;

#[test]
fn test_helper_produces_valid_cose_key() {
    let helper = WebAuthnTestHelper::new("example.com");
    let cose = helper.cose_public_key();
    let (alg, raw) = extract_public_key_bytes(&cose).expect("parse COSE");
    assert_eq!(alg, COSE_ALG_ES256);
    assert_eq!(raw.len(), 65);
    assert_eq!(raw[0], 0x04);
}

#[test]
fn parse_authenticator_data_too_short() {
    let result = parse_authenticator_data(&[0u8; 10]);
    assert!(result.is_err());
}

#[test]
fn parse_client_data_json_valid() {
    let json = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": "dGVzdA",
        "origin": "https://example.com",
    }))
    .expect("json");
    let cd = parse_client_data_json(&json).expect("parse");
    assert_eq!(cd.r#type, "webauthn.create");
    assert_eq!(cd.challenge, "dGVzdA");
    assert_eq!(cd.origin, "https://example.com");
}

#[test]
fn parse_client_data_json_invalid() {
    let result = parse_client_data_json(b"not json");
    assert!(result.is_err());
}

#[test]
fn registration_ceremony_none_attestation() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_registration_response(&challenge, origin);

    let (info, stored) = complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration should succeed");

    assert_eq!(info.credential_id(), helper.credential_id);
    assert_eq!(info.algorithm(), COSE_ALG_ES256);
    assert_eq!(stored.sign_count, 0);
    assert_eq!(stored.rp_id, "example.com");
}

#[test]
fn registration_ceremony_packed_self_attestation() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_packed_registration_response(&challenge, origin);

    let (info, stored) = complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("packed self-attestation registration should succeed");

    assert_eq!(info.credential_id(), helper.credential_id);
    assert_eq!(info.algorithm(), COSE_ALG_ES256);
    assert_eq!(stored.algorithm, COSE_ALG_ES256);
}

#[test]
fn client_challenge_match_is_accepted() {
    let challenge = generate_challenge().expect("generate");
    let encoded = URL_SAFE_NO_PAD.encode(&challenge);
    assert!(client_challenge_matches(&encoded, &challenge));
}

#[test]
fn client_challenge_same_length_mismatch_is_rejected() {
    let challenge = generate_challenge().expect("generate");
    let mut other = challenge.clone();
    other[CHALLENGE_SIZE - 1] ^= 0x01;
    let encoded = URL_SAFE_NO_PAD.encode(&other);
    assert_eq!(encoded.len(), URL_SAFE_NO_PAD.encode(&challenge).len());
    assert!(!client_challenge_matches(&encoded, &challenge));
}

#[test]
fn client_challenge_different_length_is_rejected() {
    let challenge = generate_challenge().expect("generate");
    let encoded = URL_SAFE_NO_PAD.encode(&challenge);
    assert!(!client_challenge_matches(
        &encoded[..encoded.len() - 1],
        &challenge
    ));
    assert!(!client_challenge_matches(
        &format!("{encoded}A"),
        &challenge
    ));
    assert!(!client_challenge_matches("", &challenge));
}

use super::*;

fn build_auth_data_with_extensions(extensions: &[(&str, bool)]) -> Vec<u8> {
    let mut data = vec![0u8; 37];
    data[32] = 0x01 | 0x80;

    let entries: Vec<(ciborium::Value, ciborium::Value)> = extensions
        .iter()
        .map(|(k, v)| {
            (
                ciborium::Value::Text((*k).to_string()),
                ciborium::Value::Bool(*v),
            )
        })
        .collect();
    let ext_map = ciborium::Value::Map(entries);
    ciborium::into_writer(&ext_map, &mut data).expect("encode extensions");
    data
}

#[test]
fn extension_key_present_no_ed_flag() {
    let mut data = vec![0u8; 37];
    data[32] = 0x01;
    assert!(!parse_extension_key_present(&data, "prf"));
    assert!(!parse_extension_key_present(&data, "largeBlob"));
}

#[test]
fn extension_key_present_prf_in_map() {
    let data = build_auth_data_with_extensions(&[("prf", true)]);
    assert!(parse_extension_key_present(&data, "prf"));
    assert!(!parse_extension_key_present(&data, "largeBlob"));
}

#[test]
fn extension_key_present_large_blob_in_map() {
    let data = build_auth_data_with_extensions(&[("largeBlob", true)]);
    assert!(!parse_extension_key_present(&data, "prf"));
    assert!(parse_extension_key_present(&data, "largeBlob"));
}

#[test]
fn extension_key_present_both_in_map() {
    let data = build_auth_data_with_extensions(&[("prf", true), ("largeBlob", true)]);
    assert!(parse_extension_key_present(&data, "prf"));
    assert!(parse_extension_key_present(&data, "largeBlob"));
}

#[test]
fn extension_key_present_too_short() {
    assert!(!parse_extension_key_present(&[0u8; 10], "prf"));
}

#[test]
fn registration_rejects_none_attestation_when_policy_forbids_it() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_registration_response(&challenge, origin);

    let policy = crate::identity::WebAuthnAttestationPolicy {
        allow_none: false,
        aaguid_allowlist: vec![],
        require_prf: false,
        require_large_blob: false,
    };

    let err = complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        Some(&policy),
        &ClientExtensionResults::default(),
    )
    .expect_err("should reject none attestation");

    assert!(
        matches!(err, IdentityError::AttestationPolicyViolation { .. }),
        "expected AttestationPolicyViolation, got: {err:?}"
    );
}

#[test]
fn registration_rejects_aaguid_not_in_allowlist() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_registration_response(&challenge, origin);

    let policy = crate::identity::WebAuthnAttestationPolicy {
        allow_none: true,
        aaguid_allowlist: vec!["d8522d9f-575b-4866-88a9-ba99fa02f35b".to_string()],
        require_prf: false,
        require_large_blob: false,
    };

    let err = complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        Some(&policy),
        &ClientExtensionResults::default(),
    )
    .expect_err("should reject AAGUID not in allowlist");

    assert!(
        matches!(err, IdentityError::AttestationPolicyViolation { .. }),
        "expected AttestationPolicyViolation, got: {err:?}"
    );
}

#[test]
fn registration_passes_aaguid_in_allowlist() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_registration_response(&challenge, origin);

    let policy = crate::identity::WebAuthnAttestationPolicy {
        allow_none: true,
        aaguid_allowlist: vec!["00000000-0000-0000-0000-000000000000".to_string()],
        require_prf: false,
        require_large_blob: false,
    };

    complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        Some(&policy),
        &ClientExtensionResults::default(),
    )
    .expect("registration should pass for AAGUID in allowlist");
}

#[test]
fn registration_passes_with_no_policy() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (client_data_json, attestation_object) =
        helper.build_registration_response(&challenge, origin);

    complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration should succeed with no policy");
}

fn register_under_extension_policy(
    require_prf: bool,
    require_large_blob: bool,
    authenticator_extensions: &[(&str, bool)],
    client_extensions: &ClientExtensionResults,
) -> Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError> {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";
    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (client_data_json, attestation_object) = helper
        .build_registration_response_with_extensions(&challenge, origin, authenticator_extensions);
    let policy = crate::identity::WebAuthnAttestationPolicy {
        allow_none: true,
        aaguid_allowlist: vec![],
        require_prf,
        require_large_blob,
    };
    complete_registration(
        &pending,
        &client_data_json,
        &attestation_object,
        origin,
        1_000_000,
        Some(&policy),
        client_extensions,
    )
}

fn large_blob(supported: bool) -> ClientExtensionResults {
    ClientExtensionResults {
        large_blob: Some(LargeBlobOutputs {
            supported: Some(supported),
        }),
    }
}

fn assert_policy_violation(
    res: &Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError>,
    case: &str,
) {
    assert!(
        matches!(res, Err(IdentityError::AttestationPolicyViolation { .. })),
        "{case}: expected AttestationPolicyViolation, got {res:?}"
    );
}

#[test]
fn require_prf_is_not_satisfied_by_large_blob() {
    assert_policy_violation(
        &register_under_extension_policy(true, false, &[("largeBlob", true)], &large_blob(true)),
        "largeBlob in authData and client results",
    );
    assert_policy_violation(
        &register_under_extension_policy(true, false, &[], &ClientExtensionResults::default()),
        "no extension",
    );
    assert_policy_violation(
        &register_under_extension_policy(
            true,
            false,
            &[("hmac-secret", false)],
            &ClientExtensionResults::default(),
        ),
        "hmac-secret: false",
    );
}

#[test]
fn require_prf_accepts_prf_or_hmac_secret() {
    for ext in ["prf", "hmac-secret"] {
        register_under_extension_policy(
            true,
            false,
            &[(ext, true)],
            &ClientExtensionResults::default(),
        )
        .unwrap_or_else(|e| panic!("{ext}: PRF evidence must satisfy require_prf: {e:?}"));
    }
}

#[test]
fn require_large_blob_reads_client_extension_results() {
    assert_policy_violation(
        &register_under_extension_policy(
            false,
            true,
            &[("hmac-secret", true)],
            &ClientExtensionResults::default(),
        ),
        "PRF only",
    );
    assert_policy_violation(
        &register_under_extension_policy(false, true, &[], &large_blob(false)),
        "largeBlob.supported = false",
    );
    register_under_extension_policy(false, true, &[], &large_blob(true))
        .expect("largeBlob.supported = true satisfies require_large_blob");
}

#[test]
fn require_prf_and_large_blob_each_checked() {
    assert_policy_violation(
        &register_under_extension_policy(
            true,
            true,
            &[("hmac-secret", true)],
            &ClientExtensionResults::default(),
        ),
        "PRF without largeBlob",
    );
    assert_policy_violation(
        &register_under_extension_policy(true, true, &[], &large_blob(true)),
        "largeBlob without PRF",
    );
    register_under_extension_policy(true, true, &[("hmac-secret", true)], &large_blob(true))
        .expect("both satisfied");
}

#[test]
fn registration_extension_inputs_follow_the_policy() {
    let policy = |require_prf, require_large_blob| crate::identity::WebAuthnAttestationPolicy {
        allow_none: true,
        aaguid_allowlist: vec![],
        require_prf,
        require_large_blob,
    };
    assert!(RegistrationExtensionInputs::for_policy(None).is_empty());
    assert!(RegistrationExtensionInputs::for_policy(Some(&policy(false, false))).is_empty());
    let json = |p| {
        serde_json::to_value(RegistrationExtensionInputs::for_policy(Some(&p))).expect("serialize")
    };
    assert_eq!(json(policy(true, false)), serde_json::json!({ "prf": {} }));
    assert_eq!(
        json(policy(false, true)),
        serde_json::json!({ "largeBlob": { "support": "required" } })
    );
    assert_eq!(
        json(policy(true, true)),
        serde_json::json!({ "prf": {}, "largeBlob": { "support": "required" } })
    );
}

#[test]
fn client_extension_results_parse_large_blob_and_ignore_other_outputs() {
    let parsed: ClientExtensionResults = serde_json::from_value(serde_json::json!({
        "largeBlob": { "supported": true },
        "credProps": { "rk": true },
        "prf": { "enabled": true }
    }))
    .expect("parse client extension results");
    assert!(parsed.large_blob_supported());
    assert!(!ClientExtensionResults::default().large_blob_supported());
}

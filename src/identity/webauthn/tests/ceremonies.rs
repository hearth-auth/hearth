use super::*;

#[test]
fn registration_rejects_a_mismatched_challenge_of_any_length() {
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

    let mut same_len = challenge.clone();
    same_len[0] ^= 0x80;
    let shorter = challenge[..CHALLENGE_SIZE - 1].to_vec();
    for wrong in [same_len, shorter] {
        let (cdj, att) = helper.build_registration_response(&wrong, origin);
        let err = complete_registration(
            &pending,
            &cdj,
            &att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect_err("a mismatched challenge must be refused");
        assert!(
            matches!(
                &err,
                IdentityError::WebAuthnRegistrationFailed { reason }
                    if reason == "challenge mismatch"
            ),
            "unexpected error: {err:?}"
        );
    }
}

#[test]
fn authentication_rejects_a_mismatched_challenge_of_any_length() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();
    let reg_challenge = generate_challenge().expect("generate");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let auth_challenge = generate_challenge().expect("generate");
    let auth_pending = PendingWebAuthnChallenge {
        challenge: auth_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let mut same_len = auth_challenge.clone();
    same_len[CHALLENGE_SIZE - 1] ^= 0x01;
    let shorter = auth_challenge[..CHALLENGE_SIZE - 1].to_vec();
    for wrong in [same_len, shorter] {
        let (cdj, auth_data, sig, _handle) =
            helper.build_authentication_response(&wrong, origin, 1, None);
        let err =
            complete_authentication(&auth_pending, &stored, &cdj, &auth_data, &sig, None, origin)
                .expect_err("a mismatched challenge must be refused");
        assert!(
            matches!(
                &err,
                IdentityError::InvalidAssertion { reason } if reason == "challenge mismatch"
            ),
            "unexpected error: {err:?}"
        );
    }
}

#[test]
fn authentication_ceremony_roundtrip() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let auth_challenge = generate_challenge().expect("generate");
    let auth_pending = PendingWebAuthnChallenge {
        challenge: auth_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (cdj, auth_data, sig, _handle) =
        helper.build_authentication_response(&auth_challenge, origin, 1, None);

    let result =
        complete_authentication(&auth_pending, &stored, &cdj, &auth_data, &sig, None, origin)
            .expect("authentication should succeed");

    assert_eq!(result.user_id(), &user_id);
    assert_eq!(result.sign_count(), 1);
    assert_eq!(result.credential_id(), helper.credential_id);
}

#[test]
fn authentication_counter_updates() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("generate");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj, att) = helper.build_registration_response(&challenge, origin);
    let (_info, mut stored) = complete_registration(
        &reg_pending,
        &cdj,
        &att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("reg");

    let c1 = generate_challenge().expect("gen");
    let p1 = PendingWebAuthnChallenge {
        challenge: c1.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj1, ad1, sig1, _) = helper.build_authentication_response(&c1, origin, 1, None);
    let r1 =
        complete_authentication(&p1, &stored, &cdj1, &ad1, &sig1, None, origin).expect("auth 1");
    assert_eq!(r1.sign_count(), 1);
    stored.sign_count = r1.sign_count();

    let c2 = generate_challenge().expect("gen");
    let p2 = PendingWebAuthnChallenge {
        challenge: c2.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 3_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj2, ad2, sig2, _) = helper.build_authentication_response(&c2, origin, 5, None);
    let r2 =
        complete_authentication(&p2, &stored, &cdj2, &ad2, &sig2, None, origin).expect("auth 2");
    assert_eq!(r2.sign_count(), 5);
}

#[test]
fn multi_credential_both_authenticate() {
    let helper1 = WebAuthnTestHelper::new("example.com");
    let helper2 = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let c1 = generate_challenge().expect("gen");
    let p1 = PendingWebAuthnChallenge {
        challenge: c1.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj1, att1) = helper1.build_registration_response(&c1, origin);
    let (info1, stored1) = complete_registration(
        &p1,
        &cdj1,
        &att1,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("reg1");

    let c2 = generate_challenge().expect("gen");
    let p2 = PendingWebAuthnChallenge {
        challenge: c2.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj2, att2) = helper2.build_registration_response(&c2, origin);
    let (info2, stored2) = complete_registration(
        &p2,
        &cdj2,
        &att2,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("reg2");

    assert_ne!(info1.credential_id(), info2.credential_id());

    {
        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
            started_under: uuid::Uuid::nil(),
        };
        let (cdj, auth_data, sig, _) =
            helper1.build_authentication_response(&challenge, origin, 1, None);
        let result =
            complete_authentication(&pending, &stored1, &cdj, &auth_data, &sig, None, origin)
                .expect("auth with credential 1");
        assert_eq!(result.credential_id(), helper1.credential_id);
    }

    {
        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
            started_under: uuid::Uuid::nil(),
        };
        let (cdj, auth_data, sig, _) =
            helper2.build_authentication_response(&challenge, origin, 1, None);
        let result =
            complete_authentication(&pending, &stored2, &cdj, &auth_data, &sig, None, origin)
                .expect("auth with credential 2");
        assert_eq!(result.credential_id(), helper2.credential_id);
    }
}

#[test]
fn discoverable_credential_username_less_auth() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let auth_challenge = generate_challenge().expect("gen");
    let auth_pending = PendingWebAuthnChallenge {
        challenge: auth_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: None,
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let user_handle_str = user_id.as_uuid().to_string();
    let (cdj, ad, sig, handle) =
        helper.build_authentication_response(&auth_challenge, origin, 1, Some(&user_handle_str));

    let result = complete_authentication(
        &auth_pending,
        &stored,
        &cdj,
        &ad,
        &sig,
        handle.as_deref(),
        origin,
    )
    .expect("discoverable auth should succeed");

    assert_eq!(result.user_id(), &user_id);
    assert_eq!(result.sign_count(), 1);
}

#[test]
fn discoverable_auth_without_user_handle_fails() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_c = generate_challenge().expect("gen");
    let reg_p = PendingWebAuthnChallenge {
        challenge: reg_c.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj, att) = helper.build_registration_response(&reg_c, origin);
    let (_info, stored) = complete_registration(
        &reg_p,
        &cdj,
        &att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("reg");

    let auth_c = generate_challenge().expect("gen");
    let auth_p = PendingWebAuthnChallenge {
        challenge: auth_c.clone(),
        rp_id: "example.com".to_string(),
        user_id: None,
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (acdj, aad, asig, _) = helper.build_authentication_response(&auth_c, origin, 1, None);

    let result = complete_authentication(&auth_p, &stored, &acdj, &aad, &asig, None, origin);
    let err = result.expect_err("should fail without userHandle");
    assert!(err.to_string().contains("no user ID available"));
}

#[test]
fn unsupported_attestation_format_rejected() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("gen");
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

    let client_data_json =
        WebAuthnTestHelper::build_client_data_json("webauthn.create", &challenge, origin);
    let auth_data = helper.build_auth_data(0, true);

    let att_obj = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("fmt".to_string()),
            ciborium::Value::Text("tpm".to_string()),
        ),
        (
            ciborium::Value::Text("attStmt".to_string()),
            ciborium::Value::Map(vec![]),
        ),
        (
            ciborium::Value::Text("authData".to_string()),
            ciborium::Value::Bytes(auth_data),
        ),
    ]);
    let mut att_bytes = Vec::new();
    ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode");

    let err = complete_registration(
        &pending,
        &client_data_json,
        &att_bytes,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect_err("tpm should be rejected");
    assert!(err.to_string().contains("unsupported attestation format"));
}

#[test]
fn packed_attestation_with_x5c_rejected() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("gen");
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

    let client_data_json =
        WebAuthnTestHelper::build_client_data_json("webauthn.create", &challenge, origin);
    let auth_data = helper.build_auth_data(0, true);

    let att_obj = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("fmt".to_string()),
            ciborium::Value::Text("packed".to_string()),
        ),
        (
            ciborium::Value::Text("attStmt".to_string()),
            ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("alg".to_string()),
                    ciborium::Value::Integer((-7).into()),
                ),
                (
                    ciborium::Value::Text("sig".to_string()),
                    ciborium::Value::Bytes(vec![0u8; 64]),
                ),
                (
                    ciborium::Value::Text("x5c".to_string()),
                    ciborium::Value::Array(vec![ciborium::Value::Bytes(vec![0u8; 32])]),
                ),
            ]),
        ),
        (
            ciborium::Value::Text("authData".to_string()),
            ciborium::Value::Bytes(auth_data),
        ),
    ]);
    let mut att_bytes = Vec::new();
    ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode");

    let err = complete_registration(
        &pending,
        &client_data_json,
        &att_bytes,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect_err("packed with x5c should be rejected");
    assert!(err
        .to_string()
        .contains("x5c certificate chain is not supported"));
}

#[test]
fn sign_counter_replay_rejected() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, mut stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    {
        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
            started_under: uuid::Uuid::nil(),
        };
        let (cdj, auth_data, sig, _) =
            helper.build_authentication_response(&challenge, origin, 1, None);
        let result =
            complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
                .expect("first auth");
        assert_eq!(result.sign_count(), 1);
        stored.sign_count = result.sign_count();
    }

    {
        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 3_000_000,
            started_under: uuid::Uuid::nil(),
        };
        let (cdj, auth_data, sig, _) =
            helper.build_authentication_response(&challenge, origin, 1, None);
        let err = complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
            .expect_err("replay should be rejected");
        assert!(err.to_string().contains("sign counter did not increment"));
    }
}

#[test]
fn sign_counter_zero_to_zero_accepted() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");
    assert_eq!(stored.sign_count, 0);

    let challenge = generate_challenge().expect("gen");
    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (cdj, auth_data, sig, _) =
        helper.build_authentication_response(&challenge, origin, 0, None);
    complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
        .expect("zero-to-zero should be accepted");
}

#[test]
fn rp_id_mismatch_rejected_on_authentication() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let challenge = generate_challenge().expect("gen");
    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let evil_auth_data = WebAuthnTestHelper::build_auth_data_custom_rp("evil.com", 1);
    let client_data_json =
        WebAuthnTestHelper::build_client_data_json("webauthn.get", &challenge, origin);

    let client_data_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &client_data_json);
    let mut signed_data = evil_auth_data.clone();
    signed_data.extend_from_slice(client_data_hash.as_ref());
    let sig = helper.sign(&signed_data);

    let err = complete_authentication(
        &pending,
        &stored,
        &client_data_json,
        &evil_auth_data,
        &sig,
        None,
        origin,
    )
    .expect_err("RP ID mismatch should be rejected");
    assert!(err.to_string().contains("RP ID hash mismatch"));
}

#[test]
fn tampered_challenge_in_client_data_rejected() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let real_challenge = generate_challenge().expect("gen");
    let (legit_cdj, auth_data, sig, _) =
        helper.build_authentication_response(&real_challenge, origin, 1, None);

    let fake_challenge = generate_challenge().expect("gen");
    let tampered_cdj =
        WebAuthnTestHelper::build_client_data_json("webauthn.get", &fake_challenge, origin);

    let pending = PendingWebAuthnChallenge {
        challenge: fake_challenge,
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let _ = legit_cdj;
    let err = complete_authentication(
        &pending,
        &stored,
        &tampered_cdj,
        &auth_data,
        &sig,
        None,
        origin,
    )
    .expect_err("tampered clientDataJSON should fail signature verification");
    assert!(err.to_string().contains("signature verification failed"));
}

#[test]
fn tampered_origin_in_client_data_rejected() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_challenge = generate_challenge().expect("gen");
    let reg_pending = PendingWebAuthnChallenge {
        challenge: reg_challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
    let (_info, stored) = complete_registration(
        &reg_pending,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("registration");

    let challenge = generate_challenge().expect("gen");
    let evil_cdj =
        WebAuthnTestHelper::build_client_data_json("webauthn.get", &challenge, "https://evil.com");

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let auth_data = WebAuthnTestHelper::build_auth_data_custom_rp("example.com", 1);
    let client_data_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &evil_cdj);
    let mut signed_data = auth_data.clone();
    signed_data.extend_from_slice(client_data_hash.as_ref());
    let sig = helper.sign(&signed_data);

    let err = complete_authentication(&pending, &stored, &evil_cdj, &auth_data, &sig, None, origin)
        .expect_err("wrong origin should be rejected");
    assert!(err.to_string().contains("origin mismatch"));
}

#[test]
fn conformance_registration_enforces_all_fields() {
    let helper = WebAuthnTestHelper::new("example.com");
    let challenge = generate_challenge().expect("gen");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    assert!(challenge.len() >= 16, "challenge must be at least 16 bytes");

    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (cdj, att) = helper.build_registration_response(&challenge, origin);

    let client_data: serde_json::Value = serde_json::from_slice(&cdj).expect("parse cdj");
    assert_eq!(client_data["type"], "webauthn.create");
    assert_eq!(client_data["challenge"], URL_SAFE_NO_PAD.encode(&challenge));
    assert_eq!(client_data["origin"], origin);

    let (info, stored) = complete_registration(
        &pending,
        &cdj,
        &att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("conformant registration");

    assert_ne!(info.credential_id(), [] as [u8; 0]);
    assert_eq!(info.algorithm(), COSE_ALG_ES256);
    assert_eq!(stored.rp_id, "example.com");

    let wrong_type_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(&challenge),
        "origin": origin,
    }))
    .expect("json");
    let err = complete_registration(
        &pending,
        &wrong_type_cdj,
        &att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    );
    assert!(err.is_err());
}

#[test]
fn conformance_authentication_enforces_all_fields() {
    let helper = WebAuthnTestHelper::new("example.com");
    let origin = "https://example.com";
    let user_id = UserId::generate();

    let reg_c = generate_challenge().expect("gen");
    let reg_p = PendingWebAuthnChallenge {
        challenge: reg_c.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    };
    let (reg_cdj, reg_att) = helper.build_registration_response(&reg_c, origin);
    let (_info, stored) = complete_registration(
        &reg_p,
        &reg_cdj,
        &reg_att,
        origin,
        1_000_000,
        None,
        &ClientExtensionResults::default(),
    )
    .expect("reg");

    let auth_c = generate_challenge().expect("gen");
    assert!(auth_c.len() >= 16);

    let auth_p = PendingWebAuthnChallenge {
        challenge: auth_c.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(user_id.clone()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 2_000_000,
        started_under: uuid::Uuid::nil(),
    };

    let (cdj, ad, sig, _) = helper.build_authentication_response(&auth_c, origin, 1, None);

    let client_data: serde_json::Value = serde_json::from_slice(&cdj).expect("parse cdj");
    assert_eq!(client_data["type"], "webauthn.get");
    assert_eq!(client_data["challenge"], URL_SAFE_NO_PAD.encode(&auth_c));

    let result = complete_authentication(&auth_p, &stored, &cdj, &ad, &sig, None, origin)
        .expect("conformant authentication");
    assert_eq!(result.user_id(), &user_id);
    assert_eq!(result.sign_count(), 1);

    let wrong_type_cdj = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": URL_SAFE_NO_PAD.encode(&auth_c),
        "origin": origin,
    }))
    .expect("json");
    let err = complete_authentication(&auth_p, &stored, &wrong_type_cdj, &ad, &sig, None, origin);
    assert!(err.is_err());
}

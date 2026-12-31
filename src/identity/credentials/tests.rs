use super::*;

fn test_config() -> CredentialConfig {
    CredentialConfig::fast_for_testing()
}

#[test]
fn owasp_floor_accepts_both_published_parameter_sets() {
    assert!(validate_argon2_cost(19_456, 2).is_ok());
    assert!(validate_argon2_cost(47_104, 1).is_ok());
    assert!(validate_argon2_cost(65_536, 3).is_ok());
}

#[test]
fn owasp_floor_rejects_costs_below_the_published_sets() {
    for (m, t) in [
        (19_455_u32, 2_u32),
        (256, 1),
        (47_103, 1),
        (1_024, 3),
        (65_536, 0),
    ] {
        let err = validate_argon2_cost(m, t)
            .expect_err(&format!("m={m} t={t} must be refused by the OWASP floor"));
        assert!(
            err.contains("OWASP"),
            "refusal must name the standard it enforces, got: {err}"
        );
    }
}

#[test]
fn the_production_default_credential_config_clears_the_floor() {
    let d = CredentialConfig::default();
    assert!(
        validate_argon2_cost(d.memory_cost_kib, d.time_cost).is_ok(),
        "the shipped production default must not be refused by its own floor"
    );
}

#[test]
fn fast_for_testing_is_below_the_floor_and_reports_it() {
    let t = CredentialConfig::fast_for_testing();
    assert!(
        validate_argon2_cost(t.memory_cost_kib, t.time_cost).is_err(),
        "fast_for_testing is deliberately below the floor; the check must see that"
    );
    assert!(
        !t.meets_owasp_floor(),
        "meets_owasp_floor must agree with validate_argon2_cost"
    );
    assert!(CredentialConfig::default().meets_owasp_floor());
}

#[test]
fn cleartext_password_debug_is_redacted() {
    let pw = CleartextPassword::from_string("supersecret".to_string());
    let debug = format!("{pw:?}");
    assert!(
        !debug.contains("supersecret"),
        "debug must not reveal password: {debug}"
    );
    assert!(
        debug.contains("***"),
        "debug should show redacted placeholder: {debug}"
    );
}

#[test]
fn cleartext_password_as_bytes() {
    let pw = CleartextPassword::from_string("hello".to_string());
    assert_eq!(pw.as_bytes(), b"hello");
}

#[test]
fn cleartext_password_from_raw_bytes() {
    let pw = CleartextPassword::new(vec![0x00, 0xFF, 0x42]);
    assert_eq!(pw.as_bytes(), &[0x00, 0xFF, 0x42]);
}

#[test]
fn stored_credential_debug_redacts_hash() {
    let cred = StoredCredential {
        algorithm: PasswordAlgorithm::Argon2id,
        hash: "$argon2id$v=19$m=256,t=1,p=1$somesalt$somehash".to_string(),
        created_at: 1_000_000,
        pepper_version: None,
    };
    let debug = format!("{cred:?}");
    assert!(
        !debug.contains("somesalt"),
        "debug must not reveal salt: {debug}"
    );
    assert!(
        !debug.contains("somehash"),
        "debug must not reveal hash: {debug}"
    );
    assert!(
        debug.contains("REDACTED"),
        "debug should show REDACTED: {debug}"
    );
}

#[test]
fn stored_credential_serde_roundtrip() {
    let cred = StoredCredential {
        algorithm: PasswordAlgorithm::Argon2id,
        hash: "$argon2id$v=19$m=256,t=1,p=1$salt$hash".to_string(),
        created_at: 1_000_000,
        pepper_version: Some(3),
    };
    let json = serde_json::to_string(&cred).expect("serialize");
    let deserialized: StoredCredential = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deserialized.algorithm, cred.algorithm);
    assert_eq!(deserialized.hash, cred.hash);
    assert_eq!(deserialized.created_at, cred.created_at);
    assert_eq!(deserialized.pepper_version, cred.pepper_version);
}

#[test]
fn stored_credential_pepper_version_serde_default() {
    let json =
        r#"{"algorithm":"Argon2id","hash":"$argon2id$v=19$m=256,t=1,p=1$x$y","created_at":0}"#;
    let cred: StoredCredential = serde_json::from_str(json).expect("deserialize legacy");
    assert_eq!(
        cred.pepper_version, None,
        "legacy credentials must deserialize with pepper_version=None"
    );
}

#[test]
fn hash_and_verify_correct_password() {
    let config = test_config();
    let pw = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

    assert_eq!(cred.algorithm, PasswordAlgorithm::Argon2id);
    assert!(
        cred.hash.starts_with("$argon2id$"),
        "hash should be PHC format"
    );

    let result = verify_password(&pw, &cred).expect("verify");
    assert!(result, "correct password should verify");
}

#[test]
fn hash_and_verify_wrong_password() {
    let config = test_config();
    let pw = CleartextPassword::from_string("correct-password".to_string());
    let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

    let wrong = CleartextPassword::from_string("wrong-password".to_string());
    let result = verify_password(&wrong, &cred).expect("verify");
    assert!(!result, "wrong password should not verify");
}

#[test]
fn different_hashes_for_same_password() {
    let config = test_config();
    let pw1 = CleartextPassword::from_string("same-password".to_string());
    let pw2 = CleartextPassword::from_string("same-password".to_string());
    let cred1 = hash_password(&pw1, &config, 1_000_000).expect("hash1");
    let cred2 = hash_password(&pw2, &config, 1_000_000).expect("hash2");

    assert_ne!(
        cred1.hash, cred2.hash,
        "same password should produce different hashes (different salts)"
    );
}

#[test]
fn verify_bcrypt_hash() {
    let hash = bcrypt::hash(b"bcrypt-password", bcrypt::DEFAULT_COST).expect("bcrypt hash");
    let pw = CleartextPassword::from_string("bcrypt-password".to_string());
    let result = verify_hash(&pw, &hash).expect("verify");
    assert!(result, "correct password should verify against bcrypt hash");

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let result = verify_hash(&wrong, &hash).expect("verify");
    assert!(
        !result,
        "wrong password should not verify against bcrypt hash"
    );
}

#[test]
fn verify_bcrypt_2y_hash() {
    let canonical = bcrypt::hash(b"TestMigration1!", 4).expect("bcrypt hash");
    let php_variant = canonical.replacen("$2b$", "$2y$", 1);
    assert!(php_variant.starts_with("$2y$"), "prefix swap sanity check");

    let pw = CleartextPassword::from_string("TestMigration1!".to_string());
    let result = verify_hash(&pw, &php_variant).expect("verify_hash must not error on $2y$");
    assert!(result, "$2y$ hash must verify against the correct password");

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let result = verify_hash(&wrong, &php_variant).expect("verify_hash must not error on $2y$");
    assert!(!result, "$2y$ hash must reject a wrong password");
}

#[test]
fn verify_scrypt_hash() {
    use password_hash::PasswordHasher;
    let params = scrypt::Params::new(8, 1, 1, 32).expect("scrypt params");
    let salt = SaltString::generate(&mut OsRng);
    let scrypt_hasher = scrypt::Scrypt;
    let hash = scrypt_hasher
        .hash_password_customized(b"scrypt-password", None, None, params, &salt)
        .expect("scrypt hash");

    let pw = CleartextPassword::from_string("scrypt-password".to_string());
    let result = verify_hash(&pw, &hash.to_string()).expect("verify");
    assert!(result, "correct password should verify against scrypt hash");

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let result = verify_hash(&wrong, &hash.to_string()).expect("verify");
    assert!(
        !result,
        "wrong password should not verify against scrypt hash"
    );
}

fn build_pbkdf2_phc(password: &[u8], iterations: u32, salt: &[u8]) -> String {
    let mut derived = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password, salt, iterations, &mut derived).expect("pbkdf2 derivation");
    format!(
        "$pbkdf2-sha256$i={iterations}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(derived),
    )
}

#[test]
fn sibling_verifiers_refuse_an_absurd_work_factor() {
    let pw = CleartextPassword::from_string("pw".to_string());

    let err = verify_hash(
        &pw,
        "$2b$31$abcdefghijklmnopqrstuvwxyz012345678901234567890123",
    )
    .expect_err("bcrypt cost 31 must be refused");
    assert!(err.to_string().contains("bcrypt cost 31"), "got: {err}");

    let err = verify_hash(
        &pw,
        "$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
    )
    .expect_err("a four-terabyte argon2 memory parameter must be refused");
    assert!(err.to_string().contains("argon2 parameter m"), "got: {err}");

    let err = verify_hash(
        &pw,
        "$scrypt$ln=40,r=8,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
    )
    .expect_err("an absurd scrypt ln must be refused");
    assert!(
        err.to_string().contains("scrypt parameter ln"),
        "got: {err}"
    );
}

#[test]
fn sibling_verifiers_still_accept_recommended_parameters() {
    let pw = CleartextPassword::from_string("correct horse".to_string());

    let stored = hash_password(&pw, &CredentialConfig::default(), 0).expect("hash");
    assert!(
        verify_hash(&pw, &stored.hash).expect("verify"),
        "the default argon2 parameters must still verify"
    );

    for cost in [10u32, 14] {
        let h = bcrypt::hash(pw.as_bytes(), cost).expect("bcrypt hash");
        assert!(
            verify_hash(&pw, &h).expect("bcrypt verify must be attempted, not refused"),
            "bcrypt cost {cost} must still verify"
        );
    }
}

#[test]
fn pbkdf2_iterations_are_bounded() {
    let err = pbkdf2_iterations_within_limit(u32::MAX)
        .expect_err("an absurd work factor must be refused");
    assert!(
        err.to_string().contains("exceeds the maximum"),
        "the refusal must say what is wrong; got: {err}"
    );

    let err = pbkdf2_iterations_within_limit(PBKDF2_MAX_ITERATIONS + 1)
        .expect_err("one over the ceiling must be refused");
    assert!(err.to_string().contains("exceeds the maximum"));
}

#[test]
fn pbkdf2_iterations_still_accepts_real_world_counts() {
    pbkdf2_iterations_within_limit(PBKDF2_MAX_ITERATIONS).expect("ceiling is inclusive");
    for n in [27_500u32, 210_000, 600_000] {
        assert_eq!(
            pbkdf2_iterations(&format!("i={n}")).unwrap_or_else(|e| panic!("{n} must verify: {e}")),
            n
        );
    }
}

#[test]
fn pbkdf2_iterations_still_refuses_zero() {
    assert!(pbkdf2_iterations("i=0").is_err());
    assert!(pbkdf2_iterations("nonsense").is_err());
}

#[test]
fn verify_pbkdf2_sha256_correct_password() {
    let phc = build_pbkdf2_phc(b"keycloak-password", 1000, b"keycloak-salt-16");
    let pw = CleartextPassword::from_string("keycloak-password".to_string());
    assert!(
        verify_hash(&pw, &phc).expect("verify"),
        "should accept correct password"
    );
}

#[test]
fn verify_pbkdf2_sha256_wrong_password() {
    let phc = build_pbkdf2_phc(b"keycloak-password", 1000, b"keycloak-salt-16");
    let wrong = CleartextPassword::from_string("different".to_string());
    assert!(
        !verify_hash(&wrong, &phc).expect("verify"),
        "should reject wrong password"
    );
}

#[test]
fn verify_pbkdf2_sha256_via_stored_credential() {
    let phc = build_pbkdf2_phc(b"migrated-password", 1000, b"stable-salt-abc");
    let cred = StoredCredential {
        algorithm: PasswordAlgorithm::Pbkdf2Sha256,
        hash: phc,
        created_at: 1_000_000,
        pepper_version: None,
    };
    let pw = CleartextPassword::from_string("migrated-password".to_string());
    assert!(verify_password(&pw, &cred).expect("verify"));
}

#[test]
fn verify_pbkdf2_sha256_rejects_malformed_phc() {
    let pw = CleartextPassword::from_string("x".to_string());
    let bad = "$pbkdf2-sha256$i=$c2FsdA$aGFzaA";
    assert!(verify_hash(&pw, bad).is_err(), "malformed PHC must error");
}

#[test]
fn verify_pbkdf2_sha256_refuses_a_digest_shorter_than_16_bytes() {
    let pw = CleartextPassword::from_string("keycloak-password".to_string());
    let salt = STANDARD_NO_PAD.encode(b"keycloak-salt-16");
    let phc_with_digest_of = |len: usize| {
        let mut derived = vec![0u8; len];
        pbkdf2::<Hmac<Sha256>>(
            b"keycloak-password",
            b"keycloak-salt-16",
            1000,
            &mut derived,
        )
        .expect("pbkdf2 derivation");
        format!(
            "$pbkdf2-sha256$i=1000${salt}${}",
            STANDARD_NO_PAD.encode(derived)
        )
    };
    for len in [0, 1, 15] {
        let result = verify_hash(&pw, &phc_with_digest_of(len));
        assert!(
            matches!(
                &result,
                Err(IdentityError::InvalidInput { reason }) if reason.contains("shorter than 16")
            ),
            "a {len}-byte digest must be refused: {result:?}"
        );
    }
    assert!(
        verify_hash(&pw, &phc_with_digest_of(16)).expect("a 16-byte digest verifies"),
        "a 16-byte digest of the right password must verify"
    );
}

#[test]
fn custom_params_respected() {
    let config = CredentialConfig {
        memory_cost_kib: 512,
        time_cost: 2,
        parallelism: 1,
        pepper: None,
    };
    let pw = CleartextPassword::from_string("test-password".to_string());
    let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

    assert!(
        cred.hash.contains("m=512"),
        "hash should contain m=512: {}",
        cred.hash
    );
    assert!(
        cred.hash.contains("t=2"),
        "hash should contain t=2: {}",
        cred.hash
    );

    let result = verify_password(&pw, &cred).expect("verify");
    assert!(result, "custom-params hash should still verify");
}

#[test]
fn default_credential_config_meets_owasp_2023_minimum() {
    let config = CredentialConfig::default();
    assert_eq!(
        config.memory_cost_kib, 19_456,
        "memory cost must be 19 MiB (OWASP 2023 minimum m=19456); see HEA-823"
    );
    assert_eq!(
        config.time_cost, 2,
        "time cost must be >= 2 iterations (OWASP 2023 minimum); see HEA-823"
    );
    assert_eq!(
        config.parallelism, 1,
        "parallelism must be >= 1 (OWASP 2023 minimum); see HEA-823"
    );
}

#[test]
fn params_need_rehash_detects_memory_change() {
    let config = CredentialConfig {
        memory_cost_kib: 512,
        time_cost: 2,
        parallelism: 1,
        pepper: None,
    };
    let pw = CleartextPassword::from_string("pw".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    assert!(!argon2_params_need_rehash(&cred.hash, &config));

    let new_config = CredentialConfig {
        memory_cost_kib: 1024,
        ..config.clone()
    };
    assert!(argon2_params_need_rehash(&cred.hash, &new_config));
}

#[test]
fn params_need_rehash_detects_time_change() {
    let config = CredentialConfig {
        memory_cost_kib: 512,
        time_cost: 1,
        parallelism: 1,
        pepper: None,
    };
    let pw = CleartextPassword::from_string("pw".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    let new_config = CredentialConfig {
        time_cost: 3,
        ..config.clone()
    };
    assert!(argon2_params_need_rehash(&cred.hash, &new_config));
}

#[test]
fn params_need_rehash_detects_parallelism_change() {
    let config = CredentialConfig {
        memory_cost_kib: 512,
        time_cost: 2,
        parallelism: 1,
        pepper: None,
    };
    let pw = CleartextPassword::from_string("pw".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");
    assert!(!argon2_params_need_rehash(&cred.hash, &config));
    let new_config = CredentialConfig {
        parallelism: 2,
        ..config.clone()
    };
    assert!(
        argon2_params_need_rehash(&cred.hash, &new_config),
        "parallelism change must trigger rehash (HSS-010)"
    );
}

#[test]
fn params_need_rehash_false_for_non_argon2id() {
    let config = CredentialConfig::default();
    let bcrypt_hash = "$2b$12$fakebcrypthashfakebcrypthashfakebcrypthashfakebcrypt";
    assert!(!argon2_params_need_rehash(bcrypt_hash, &config));
}

#[test]
fn dummy_hash_is_valid_argon2id() {
    let config = test_config();
    let dummy = compute_dummy_hash(&config);
    assert!(
        dummy.starts_with("$argon2id$"),
        "dummy hash should be argon2id"
    );

    let parsed = PasswordHash::new(&dummy).expect("should parse as PHC");
    assert_eq!(parsed.algorithm, argon2::ARGON2ID_IDENT);
}

#[test]
fn password_algorithm_debug_is_safe() {
    let alg = PasswordAlgorithm::Argon2id;
    let debug = format!("{alg:?}");
    assert!(debug.contains("Argon2id"), "should show variant name");
}

#[test]
fn cleartext_password_has_no_display() {
    fn assert_no_display<T: fmt::Debug>() {}
    assert_no_display::<CleartextPassword>();
}

fn test_pepper_key() -> PepperKey {
    PepperKey::new(vec![0xABu8; 32]).expect("32 bytes is valid")
}

#[test]
fn pepper_key_too_short_is_rejected() {
    let result = PepperKey::new(vec![0u8; 31]);
    assert!(result.is_err(), "31 bytes should be rejected");
}

#[test]
fn pepper_key_exactly_32_bytes_accepted() {
    let result = PepperKey::new(vec![0u8; 32]);
    assert!(result.is_ok(), "32 bytes should be accepted");
}

#[test]
fn pepper_key_debug_is_redacted() {
    let key = test_pepper_key();
    let debug = format!("{key:?}");
    assert!(
        !debug.contains("AB") && !debug.contains("ab"),
        "pepper key debug must not reveal key bytes: {debug}"
    );
    assert!(
        debug.contains("REDACTED"),
        "pepper key debug should show REDACTED: {debug}"
    );
}

#[test]
fn pepper_key_from_hex() {
    let key = PepperKey::from_hex(&"ab".repeat(32)).expect("valid hex");
    assert_eq!(key.as_bytes().len(), 32);
}

#[test]
fn pepper_key_from_hex_too_short() {
    assert!(PepperKey::from_hex(&"ab".repeat(31)).is_err());
}

#[test]
fn hash_with_pepper_embeds_pepper_version() {
    let key = test_pepper_key();
    let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
    let pw = CleartextPassword::from_string("correct-horse".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    assert_eq!(cred.pepper_version, Some(1), "pepper_version must be set");
}

#[test]
fn hash_without_pepper_has_no_pepper_version() {
    let config = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("password".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");
    assert_eq!(cred.pepper_version, None);
}

#[test]
fn verify_with_active_pepper_correct_password() {
    let key = PepperKey::new(vec![0x55u8; 32]).expect("ok");
    let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
    let pw = CleartextPassword::from_string("hunter2".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config).expect("verify");
    assert!(matches, "correct password should verify");
    assert!(!needs_rehash, "up-to-date pepper needs no rehash");
}

#[test]
fn verify_with_active_pepper_wrong_password() {
    let key = PepperKey::new(vec![0x55u8; 32]).expect("ok");
    let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
    let pw = CleartextPassword::from_string("hunter2".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let (matches, needs_rehash) =
        verify_password_with_pepper(&wrong, &cred, &config).expect("verify");
    assert!(!matches, "wrong password must not verify");
    assert!(!needs_rehash, "wrong password produces no rehash");
}

#[test]
fn verify_with_previous_pepper_triggers_rehash() {
    let old_key = PepperKey::new(vec![0x11u8; 32]).expect("ok");
    let old_config = CredentialConfig::fast_for_testing_with_pepper(1, old_key.clone());
    let pw = CleartextPassword::from_string("supersecret".to_string());
    let cred = hash_password(&pw, &old_config, 0).expect("hash with old pepper");
    assert_eq!(cred.pepper_version, Some(1));

    let new_key = PepperKey::new(vec![0x22u8; 32]).expect("ok");
    let rotated_config = CredentialConfig {
        pepper: Some(PepperConfig {
            active_version: 2,
            active_key: new_key,
            previous_version: Some(1),
            previous_key: Some(old_key),
        }),
        ..CredentialConfig::fast_for_testing()
    };

    let (matches, needs_rehash) =
        verify_password_with_pepper(&pw, &cred, &rotated_config).expect("verify");
    assert!(
        matches,
        "previous pepper should still verify during grace window"
    );
    assert!(needs_rehash, "previous pepper match must trigger rehash");
}

#[test]
fn verify_with_unknown_pepper_version_rejected() {
    let key = PepperKey::new(vec![0x33u8; 32]).expect("ok");
    let mut cred = {
        let cfg = CredentialConfig::fast_for_testing_with_pepper(99, key.clone());
        let pw = CleartextPassword::from_string("pw".to_string());
        hash_password(&pw, &cfg, 0).expect("hash")
    };
    cred.pepper_version = Some(99);

    let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
    let pw = CleartextPassword::from_string("pw".to_string());
    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config).expect("verify");
    assert!(!matches, "unknown pepper version must be rejected");
    assert!(!needs_rehash);
}

#[test]
fn verify_legacy_credential_triggers_rehash_when_pepper_configured() {
    let legacy_config = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("legacy_pass".to_string());
    let cred = hash_password(&pw, &legacy_config, 0).expect("hash");
    assert_eq!(cred.pepper_version, None);

    let key = PepperKey::new(vec![0x77u8; 32]).expect("ok");
    let peppered_config = CredentialConfig::fast_for_testing_with_pepper(1, key);

    let (matches, needs_rehash) =
        verify_password_with_pepper(&pw, &cred, &peppered_config).expect("verify");
    assert!(matches, "legacy credential should still verify");
    assert!(
        needs_rehash,
        "legacy credential must be flagged for pepper rehash"
    );
}

#[test]
fn verify_no_pepper_config_no_pepper_version_unchanged() {
    let config = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("simple".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config).expect("verify");
    assert!(matches);
    assert!(!needs_rehash);
}

#[test]
fn different_peppers_produce_different_hashes() {
    let key_a = PepperKey::new(vec![0xAAu8; 32]).expect("ok");
    let key_b = PepperKey::new(vec![0xBBu8; 32]).expect("ok");
    let config_a = CredentialConfig::fast_for_testing_with_pepper(1, key_a);
    let config_b = CredentialConfig::fast_for_testing_with_pepper(2, key_b);
    let pw = CleartextPassword::from_string("same-password".to_string());
    let cred_a = hash_password(&pw, &config_a, 0).expect("hash a");
    let cred_b = hash_password(&pw, &config_b, 0).expect("hash b");
    assert_ne!(
        cred_a.hash, cred_b.hash,
        "different peppers must produce different hashes"
    );
}

#[test]
fn wrong_pepper_does_not_verify() {
    let key_a = PepperKey::new(vec![0xAAu8; 32]).expect("ok");
    let key_b = PepperKey::new(vec![0xBBu8; 32]).expect("ok");
    let config_a = CredentialConfig::fast_for_testing_with_pepper(1, key_a);
    let config_b = CredentialConfig::fast_for_testing_with_pepper(1, key_b);
    let pw = CleartextPassword::from_string("same-password".to_string());
    let cred = hash_password(&pw, &config_a, 0).expect("hash");
    let (matches, _) = verify_password_with_pepper(&pw, &cred, &config_b).expect("verify");
    assert!(
        !matches,
        "wrong pepper key must not verify even with correct password"
    );
}

#[test]
fn every_argon2id_entry_point_takes_its_memory_from_the_pool() {
    use crate::identity::argon2_pool::{configure_argon2_memory_pool, global, Argon2PoolStats};

    let config = test_config();
    configure_argon2_memory_pool(&config, 2).expect("valid parameters");
    let checkouts = |s: Argon2PoolStats| s.allocated + s.reused;
    let before = global().stats();

    let pw = CleartextPassword::from_string("correct horse".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");
    assert!(verify_hash(&pw, &cred.hash).expect("check"));
    let (matches, _) = verify_password_with_pepper(&pw, &cred, &config).expect("check");
    assert!(matches);
    let secret = hash_raw_secret(b"caller-chosen", &config).expect("hash secret");
    assert!(verify_raw_secret(b"caller-chosen", &secret).expect("check secret"));
    let dummy = compute_dummy_hash(&config);
    assert!(!verify_hash(&pw, &dummy).expect("check dummy"));

    let after = global().stats();
    assert_eq!(checkouts(after) - checkouts(before), 7, "{after:?}");
    assert!(
        after.reused - before.reused >= 6,
        "at most the first one allocates: {after:?}"
    );

    let parsed = PasswordHash::new(&cred.hash).expect("PHC");
    let params = argon2::Params::new(
        config.memory_cost_kib,
        config.time_cost,
        config.parallelism,
        None,
    )
    .expect("params");
    let reference =
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password(pw.as_bytes(), parsed.salt.expect("salt"))
            .expect("reference hash")
            .to_string();
    assert_eq!(cred.hash, reference);
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let config = CredentialConfig::fast_for_testing();
            let pw = CleartextPassword::new(bytes);
            let _ = hash_password(&pw, &config, 1_000_000);
        }

        #[test]
        fn hash_roundtrip_always_verifies(s in ".{1,128}") {
            let config = CredentialConfig::fast_for_testing();
            let pw = CleartextPassword::from_string(s.clone());
            let cred = hash_password(&pw, &config, 1_000_000).expect("hash should succeed");
            let pw2 = CleartextPassword::from_string(s);
            let result = verify_password(&pw2, &cred).expect("verify should succeed");
            prop_assert!(result, "password should verify after hashing");
        }

        #[test]
        fn hash_roundtrip_with_pepper_always_verifies(s in ".{1,128}") {
            let key = PepperKey::new(vec![0xDEu8; 32]).expect("ok");
            let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
            let pw = CleartextPassword::from_string(s.clone());
            let cred = hash_password(&pw, &config, 1_000_000).expect("hash should succeed");
            let pw2 = CleartextPassword::from_string(s);
            let (matches, needs_rehash) =
                verify_password_with_pepper(&pw2, &cred, &config).expect("verify");
            prop_assert!(matches, "peppered password should verify after hashing");
            prop_assert!(!needs_rehash, "active pepper needs no rehash");
        }

        #[test]
        fn stored_credential_roundtrip(
            alg_idx in 0_usize..4,
            hash in ".*",
            created_at in any::<i64>(),
            pepper_version in proptest::option::of(any::<u32>()),
        ) {
            let algorithm = [
                PasswordAlgorithm::Argon2id,
                PasswordAlgorithm::Bcrypt,
                PasswordAlgorithm::Scrypt,
                PasswordAlgorithm::Pbkdf2Sha256,
            ][alg_idx].clone();
            let cred = StoredCredential { algorithm, hash, created_at, pepper_version };
            let bytes = crate::codec::encode(&cred).expect("encode");
            let dec: StoredCredential = crate::codec::decode(&bytes).expect("decode");
            prop_assert_eq!(&cred.algorithm, &dec.algorithm);
            prop_assert_eq!(&cred.hash, &dec.hash);
            prop_assert_eq!(cred.created_at, dec.created_at);
            prop_assert_eq!(cred.pepper_version, dec.pepper_version);
        }

        #[test]
        fn credential_history_roundtrip(
            items in proptest::collection::vec(
                (0_usize..4, ".*", any::<i64>(), proptest::option::of(any::<u32>())),
                0..5,
            )
        ) {
            let algorithms = [
                PasswordAlgorithm::Argon2id,
                PasswordAlgorithm::Bcrypt,
                PasswordAlgorithm::Scrypt,
                PasswordAlgorithm::Pbkdf2Sha256,
            ];
            let history: Vec<StoredCredential> = items
                .into_iter()
                .map(|(alg_idx, hash, created_at, pepper_version)| StoredCredential {
                    algorithm: algorithms[alg_idx].clone(),
                    hash,
                    created_at,
                    pepper_version,
                })
                .collect();
            let bytes = crate::codec::encode(history.as_slice()).expect("encode");
            let decoded: Vec<StoredCredential> = crate::codec::decode(&bytes).expect("decode");
            prop_assert_eq!(history.len(), decoded.len());
            for (orig, dec) in history.iter().zip(decoded.iter()) {
                prop_assert_eq!(&orig.algorithm, &dec.algorithm);
                prop_assert_eq!(&orig.hash, &dec.hash);
                prop_assert_eq!(orig.created_at, dec.created_at);
                prop_assert_eq!(orig.pepper_version, dec.pepper_version);
            }
        }
    }
}

use crate::identity::oidc::GeneratedClientSecret;

fn secret_work(f: impl FnOnce()) -> (u64, u64) {
    let slow = hash_verification_count();
    let fast = fast_secret_verification_count();
    f();
    (
        hash_verification_count() - slow,
        fast_secret_verification_count() - fast,
    )
}

#[test]
fn generated_client_secret_carries_256_bits_from_the_csprng() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let a = GeneratedClientSecret::generate();
    let b = GeneratedClientSecret::generate();
    let raw = URL_SAFE_NO_PAD
        .decode(a.expose())
        .expect("a generated secret is unpadded base64url");
    assert_eq!(raw.len(), 32, "256 bits of entropy, not a UUID's 122");
    assert_ne!(a.expose(), b.expose());
    assert_eq!(
        format!("{a:?}"),
        "GeneratedClientSecret(<redacted>)",
        "Debug must not reveal the plaintext"
    );
}

#[test]
fn generated_secret_hash_is_self_describing_and_not_a_phc_argon2_string() {
    let secret = GeneratedClientSecret::generate();
    let stored = hash_generated_client_secret(&secret);
    assert!(
        stored.starts_with(FAST_CLIENT_SECRET_PREFIX),
        "fast hash must carry the {FAST_CLIENT_SECRET_PREFIX} prefix, got {stored:?}"
    );
    assert!(is_fast_client_secret_hash(&stored));
    assert!(
        !stored.contains(secret.expose()),
        "the stored form must not contain the plaintext"
    );
    let legacy = hash_raw_secret(b"caller-chosen", &test_config()).expect("argon2");
    assert!(legacy.starts_with("$argon2id$"));
    assert!(
        !is_fast_client_secret_hash(&legacy),
        "an Argon2id PHC string must never be mistaken for a fast hash"
    );
}

#[test]
fn fast_hash_verifies_the_right_secret_with_no_argon2_work() {
    let secret = GeneratedClientSecret::generate();
    let stored = hash_generated_client_secret(&secret);

    let (slow, fast) = secret_work(|| {
        assert!(verify_client_secret(secret.expose().as_bytes(), &stored).expect("verify"));
    });
    assert_eq!(
        (slow, fast),
        (0, 1),
        "one SHA-256 verification, no Argon2id"
    );

    let (slow, fast) = secret_work(|| {
        assert!(!verify_client_secret(b"not-the-secret", &stored).expect("verify"));
    });
    assert_eq!(
        (slow, fast),
        (0, 1),
        "a WRONG secret for a fast client must cost no Argon2id either — \
         that is the amplification vector"
    );
}

#[test]
fn legacy_argon2_client_secret_hashes_still_verify() {
    let stored = hash_raw_secret(b"legacy-secret", &test_config()).expect("argon2");
    let (slow, fast) = secret_work(|| {
        assert!(verify_client_secret(b"legacy-secret", &stored).expect("verify"));
        assert!(!verify_client_secret(b"wrong", &stored).expect("verify"));
    });
    assert_eq!((slow, fast), (2, 0), "legacy hashes are detected by format");
}

fn argon2id_hash_with(secret: &[u8], m: u32, t: u32, p: u32) -> String {
    let params = argon2::Params::new(m, t, p, None).expect("params");
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    argon2
        .hash_password(secret, &SaltString::generate(&mut OsRng))
        .expect("hash")
        .to_string()
}

#[test]
fn client_secret_verification_refuses_argon2_costs_above_the_ceiling() {
    let over_t = argon2id_hash_with(b"right-secret", 8, work_factor::MAX_ARGON2_T + 1, 1);
    assert!(
        !verify_raw_secret(b"right-secret", &over_t).expect("a refusal is a non-match"),
        "a hash above the t ceiling must never verify, even with the right secret"
    );
    assert!(
        !verify_client_secret(b"right-secret", &over_t).expect("a refusal is a non-match"),
        "the client-secret dispatcher must inherit the refusal"
    );

    let within = argon2id_hash_with(b"right-secret", 8, work_factor::MAX_ARGON2_T, 1);
    assert!(verify_raw_secret(b"right-secret", &within).expect("verify"));

    let started = std::time::Instant::now();
    let absurd = "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
                  $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ";
    assert!(!verify_raw_secret(b"anything", absurd).expect("a refusal is a non-match"));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "the refusal must happen before the KDF runs"
    );
}

#[test]
fn stored_client_secret_hash_validation_refuses_argon2_costs_above_the_ceiling() {
    for (hash, param) in [
        (
            "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
             $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
            "argon2 parameter m",
        ),
        (
            "$argon2id$v=19$m=256,t=65,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
            "argon2 parameter t",
        ),
        (
            "$argon2id$v=19$m=256,t=1,p=17$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
            "argon2 parameter p",
        ),
    ] {
        let err = validate_stored_client_secret_hash(hash).expect_err(hash);
        assert!(err.to_string().contains(param), "{hash}: got {err}");
    }
    let ok = hash_raw_secret(b"s", &test_config()).expect("argon2");
    validate_stored_client_secret_hash(&ok).expect("the server's own hash must pass");
}

#[test]
fn dummy_client_secret_verification_costs_exactly_what_the_fast_arm_costs() {
    let (slow, fast) = secret_work(|| verify_dummy_client_secret(b"anything"));
    assert_eq!(
        (slow, fast),
        (0, 1),
        "the unknown/public arms must do the fast arm's work — no more (Argon2id \
         would reveal client existence and keep the amplification), no less"
    );
}

#[test]
fn malformed_fast_hashes_fail_closed() {
    let secret = GeneratedClientSecret::generate();
    let stored = hash_generated_client_secret(&secret);
    let truncated = &stored[..stored.len() - 4];
    assert!(!verify_client_secret(secret.expose().as_bytes(), truncated).expect("verify"));
    assert!(
        !verify_client_secret(secret.expose().as_bytes(), FAST_CLIENT_SECRET_PREFIX)
            .expect("verify")
    );
    let v2 = stored.replacen("v=1", "v=2", 1);
    assert!(!is_fast_client_secret_hash(&v2));
    let outcome = verify_client_secret(secret.expose().as_bytes(), &v2);
    assert!(
        matches!(outcome, Ok(false)),
        "an unknown fast-hash version must never verify, got {outcome:?}"
    );
}

#[test]
fn importable_hash_accepts_each_format_that_sign_in_verifies() {
    use password_hash::PasswordHasher;
    let pw = CleartextPassword::from_string("import-pw".to_string());
    let salt = SaltString::generate(&mut OsRng);
    let scrypt_hash = scrypt::Scrypt
        .hash_password_customized(
            b"import-pw",
            None,
            None,
            scrypt::Params::new(8, 1, 1, 32).expect("scrypt params"),
            &salt,
        )
        .expect("scrypt hash")
        .to_string();
    let argon2_hash = hash_password(&pw, &CredentialConfig::fast_for_testing(), 0)
        .expect("argon2 hash")
        .hash;
    let bcrypt_hash = bcrypt::hash("import-pw", 4).expect("bcrypt hash");
    let hashes = [
        bcrypt_hash.replacen("$2b$", "$2y$", 1),
        bcrypt_hash,
        argon2_hash,
        scrypt_hash,
        build_pbkdf2_phc(b"import-pw", 1_000, b"import-salt"),
    ];
    for hash in &hashes {
        let prefix = &hash[..10];
        check_importable_hash(hash, &CredentialConfig::default())
            .unwrap_or_else(|e| panic!("{prefix}: {e}"));
        assert!(
            verify_hash(&pw, hash).expect("verify"),
            "{prefix}: the password must verify"
        );
    }
}

#[test]
fn importable_hash_refuses_what_sign_in_cannot_verify() {
    let digest = STANDARD_NO_PAD.encode([7u8; 32]);
    let salt = "c29tZXNhbHQ";
    let bcrypt_cost_18 = bcrypt::hash("import-pw", 4)
        .expect("bcrypt hash")
        .replacen("$04$", "$18$", 1);
    let cases = [
        (String::new(), "unsupported password hash format"),
        (
            "5f4dcc3b5aa765d61d8327deb882cf99".to_string(),
            "unsupported password hash format",
        ),
        (
            format!("$argon2i$v=19$m=65536,t=2,p=1${salt}${digest}"),
            "unsupported password hash format",
        ),
        ("$2b$10$tooshort".to_string(), "malformed bcrypt hash"),
        (bcrypt_cost_18, "above the import limit of 13"),
        (
            format!("$argon2id$v=19$m=65536,t=2,p=1${salt}"),
            "no salt or no digest",
        ),
        (
            format!("$argon2id$v=19$m=7,t=1,p=1${salt}${digest}"),
            "invalid argon2 parameters",
        ),
        (
            format!("$argon2id$v=19$m=65536,t=2,p=1,x=3${salt}${digest}"),
            "invalid argon2 parameters",
        ),
        (
            format!("$argon2id$v=19$m=2097152,t=2,p=1${salt}${digest}"),
            "above the import limit",
        ),
        (
            format!("$scrypt$ln=21,r=8,p=1${salt}${digest}"),
            "above the import limit",
        ),
        (
            format!("$pbkdf2-sha256$i=2000001${salt}${digest}"),
            "above the import limit",
        ),
        (format!("$pbkdf2-sha256$i=1000${salt}"), "missing hash"),
        (format!("$pbkdf2-sha256$i=1000${salt}$"), "shorter than 16"),
        (
            format!("$pbkdf2-sha256$i=1000${salt}$AAAAAAAAAAA"),
            "shorter than 16",
        ),
    ];
    for (hash, expected) in &cases {
        let err = check_importable_hash(hash, &CredentialConfig::default())
            .expect_err("the import check must refuse this hash")
            .to_string();
        assert!(err.contains(expected), "{expected}: got {err}");
        if !hash.is_empty() {
            assert!(
                !err.contains(hash.as_str()),
                "the reason echoed the hash: {err}"
            );
        }
    }
}

const SALT: &str = "c29tZXNhbHQ";

fn argon2_hash_of_cost(memory_kib: u32, time: u32, lanes: u32) -> String {
    let digest = STANDARD_NO_PAD.encode([7u8; 32]);
    format!("$argon2id$v=19$m={memory_kib},t={time},p={lanes}${SALT}${digest}")
}

fn scrypt_hash_of_cost(log_n: u32, r: u32, p: u32) -> String {
    let digest = STANDARD_NO_PAD.encode([7u8; 32]);
    format!("$scrypt$ln={log_n},r={r},p={p}${SALT}${digest}")
}

fn pbkdf2_hash_with_salt_of(bytes: usize) -> (CleartextPassword, String) {
    let password = uuid::Uuid::new_v4().to_string();
    let salt = uuid::Uuid::new_v4().as_bytes().repeat(bytes.div_ceil(16));
    let hash = build_pbkdf2_phc(password.as_bytes(), 1, &salt[..bytes]);
    (CleartextPassword::from_string(password), hash)
}

fn pbkdf2_hash_of_cost(rounds: u32, digest_bytes: usize) -> String {
    let digest = STANDARD_NO_PAD.encode(vec![7u8; digest_bytes]);
    format!("$pbkdf2-sha256$i={rounds}${SALT}${digest}")
}

fn bcrypt_hash_of_cost(cost: u32) -> String {
    bcrypt::hash("import-pw", 4)
        .expect("bcrypt hash")
        .replacen("$04$", &format!("${cost:02}$"), 1)
}

#[test]
fn importable_hash_accepts_each_algorithm_at_the_import_limit() {
    for hash in [
        argon2_hash_of_cost(19_456, 16, 1),
        argon2_hash_of_cost(65_536, 4, 4),
        argon2_hash_of_cost(155_648, 2, 1),
        argon2_hash_of_cost(4_864, 64, 16),
        bcrypt_hash_of_cost(13),
        scrypt_hash_of_cost(17, 8, 1),
        scrypt_hash_of_cost(14, 8, 8),
        pbkdf2_hash_of_cost(1_200_000, 32),
        pbkdf2_hash_of_cost(600_000, 64),
    ] {
        check_importable_hash(&hash, &CredentialConfig::default())
            .unwrap_or_else(|e| panic!("{hash}: {e}"));
    }
}

#[test]
fn importable_hash_refuses_each_algorithm_just_above_the_import_limit() {
    for (hash, parts) in [
        (
            argon2_hash_of_cost(19_456, 17, 1),
            ["m=19456, t=17", "limit of 311296"],
        ),
        (
            argon2_hash_of_cost(155_649, 1, 1),
            ["memory m=155649 KiB", "limit of 155648"],
        ),
        (
            argon2_hash_of_cost(1_048_576, 64, 16),
            ["m=1048576, t=64", "limit of 311296"],
        ),
        (
            argon2_hash_of_cost(19_456, 2, 17),
            ["argon2 parameter p=17", "(16)"],
        ),
        (
            argon2_hash_of_cost(19_456, 2, u32::MAX),
            ["argon2 parameter p=4294967295", "(16)"],
        ),
        (
            bcrypt_hash_of_cost(14),
            ["bcrypt cost 14", "import limit of 13"],
        ),
        (
            scrypt_hash_of_cost(18, 8, 1),
            ["ln=18, r=8, p=1", "limit of 1048576"],
        ),
        (
            scrypt_hash_of_cost(17, 8, 2),
            ["ln=17, r=8, p=2", "limit of 1048576"],
        ),
        (
            pbkdf2_hash_of_cost(1_200_001, 32),
            ["1200001 iterations", "limit of 1200000"],
        ),
        (
            pbkdf2_hash_of_cost(600_001, 64),
            ["600001 iterations", "limit of 1200000"],
        ),
        (
            pbkdf2_hash_of_cost(1_000, 48_000),
            ["digest of 48000 bytes", "limit of 64"],
        ),
        (
            pbkdf2_hash_of_cost(1, 65),
            ["digest of 65 bytes", "limit of 64"],
        ),
        (
            pbkdf2_hash_with_salt_of(65).1,
            ["salt of 65 bytes", "limit of 64"],
        ),
    ] {
        let short = &hash[..40];
        let Err(err) = check_importable_hash(&hash, &CredentialConfig::default()) else {
            panic!("{short}: the import must refuse this work factor");
        };
        let err = err.to_string();
        for part in parts {
            assert!(err.contains(part), "{short}: no '{part}' in: {err}");
        }
        assert!(
            err.contains("password email"),
            "{short}: the error must name the way out: {err}"
        );
    }
}

#[test]
fn importable_hash_accepts_argon2_up_to_a_higher_configured_cost() {
    for (configured, memory_kib, time, accepted) in [
        ((131_072, 4), 131_072, 4, true),
        ((131_072, 4), 131_072, 5, false),
        ((131_072, 4), 155_648, 3, true),
        ((131_072, 4), 155_649, 1, false),
        ((262_144, 1), 262_144, 1, true),
        ((262_144, 1), 262_145, 1, false),
    ] {
        let hash = argon2_hash_of_cost(memory_kib, time, 1);
        let config = CredentialConfig {
            memory_cost_kib: configured.0,
            time_cost: configured.1,
            ..CredentialConfig::default()
        };
        let answer = check_importable_hash(&hash, &config);
        assert_eq!(
            answer.is_ok(),
            accepted,
            "m={memory_kib} t={time} for {configured:?}: {answer:?}"
        );
    }
}

#[test]
fn pbkdf2_sign_in_bounds_the_salt_the_digest_and_their_rounds() {
    let (pw, long_salt) = pbkdf2_hash_with_salt_of(1024);
    assert!(verify_hash(&pw, &long_salt).expect("a salt of 1024 bytes verifies"));
    let long_digest = verify_hash(&pw, &pbkdf2_hash_of_cost(1, 1024));
    assert!(!long_digest.expect("a digest of 1024 bytes is checked"));

    for (hash, reason) in [
        (pbkdf2_hash_with_salt_of(1025).1, "salt of 1025 bytes"),
        (pbkdf2_hash_of_cost(1, 1025), "digest of 1025 bytes"),
        (pbkdf2_hash_of_cost(1_400_000, 65), "4200000 rounds"),
    ] {
        let err = verify_hash(&pw, &hash).expect_err(reason).to_string();
        assert!(err.contains(reason), "no '{reason}' in: {err}");
    }
}

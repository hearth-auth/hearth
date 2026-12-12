use hearth::identity::{
    hash_password, verify_password_with_pepper, CleartextPassword, CredentialConfig, PepperConfig,
    PepperKey, StoredCredential,
};

fn make_key(byte: u8) -> PepperKey {
    PepperKey::new(vec![byte; 32]).expect("valid key")
}

fn make_config_with_pepper(version: u32, byte: u8) -> CredentialConfig {
    CredentialConfig::fast_for_testing_with_pepper(version, make_key(byte))
}

#[test]
fn a46_no_pepper_both_sides_verifies_unchanged() {
    let config = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("plain-legacy".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config).expect("ok");
    assert!(matches);
    assert!(!needs_rehash, "no rehash needed when no pepper is involved");
}

#[test]
fn a46_active_pepper_hash_verify_roundtrip() {
    let config = make_config_with_pepper(1, 0xAA);
    let pw = CleartextPassword::from_string("peppered-password".to_string());
    let cred = hash_password(&pw, &config, 0).expect("hash");

    assert_eq!(cred.pepper_version, Some(1));

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config).expect("ok");
    assert!(matches, "correct password must verify with active pepper");
    assert!(!needs_rehash, "up-to-date pepper requires no rehash");
}

#[test]
fn a46_previous_pepper_accepted_flags_rehash() {
    let config_v1 = make_config_with_pepper(1, 0x11);
    let pw = CleartextPassword::from_string("my-password".to_string());
    let cred = hash_password(&pw, &config_v1, 0).expect("hash v1");
    assert_eq!(cred.pepper_version, Some(1));

    let config_v2 = CredentialConfig {
        pepper: Some(PepperConfig {
            active_version: 2,
            active_key: make_key(0x22),
            previous_version: Some(1),
            previous_key: Some(make_key(0x11)),
        }),
        ..CredentialConfig::fast_for_testing()
    };

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config_v2).expect("ok");
    assert!(matches, "previous pepper must verify during grace window");
    assert!(
        needs_rehash,
        "verified with previous pepper must trigger rehash"
    );
}

#[test]
fn a46_previous_pepper_wrong_password_no_rehash() {
    let config_v1 = make_config_with_pepper(1, 0x11);
    let pw = CleartextPassword::from_string("my-password".to_string());
    let cred = hash_password(&pw, &config_v1, 0).expect("hash v1");

    let config_v2 = CredentialConfig {
        pepper: Some(PepperConfig {
            active_version: 2,
            active_key: make_key(0x22),
            previous_version: Some(1),
            previous_key: Some(make_key(0x11)),
        }),
        ..CredentialConfig::fast_for_testing()
    };

    let wrong = CleartextPassword::from_string("wrong".to_string());
    let (matches, needs_rehash) =
        verify_password_with_pepper(&wrong, &cred, &config_v2).expect("ok");
    assert!(!matches);
    assert!(!needs_rehash, "failed auth must not trigger rehash");
}

#[test]
fn a46_closed_grace_window_rejects_old_pepper() {
    let config_v1 = make_config_with_pepper(1, 0x11);
    let pw = CleartextPassword::from_string("old-password".to_string());
    let cred = hash_password(&pw, &config_v1, 0).expect("hash v1");

    let config_v2 = make_config_with_pepper(2, 0x22);

    let (matches, needs_rehash) = verify_password_with_pepper(&pw, &cred, &config_v2).expect("ok");
    assert!(!matches, "expired pepper version must be rejected");
    assert!(!needs_rehash);
}

#[test]
fn a46_legacy_credential_flags_rehash_when_pepper_introduced() {
    let no_pepper_cfg = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("pre-pepper-password".to_string());
    let cred = hash_password(&pw, &no_pepper_cfg, 0).expect("hash");
    assert_eq!(cred.pepper_version, None);

    let peppered_cfg = make_config_with_pepper(1, 0xBB);
    let (matches, needs_rehash) =
        verify_password_with_pepper(&pw, &cred, &peppered_cfg).expect("ok");
    assert!(
        matches,
        "legacy credential must still be valid after pepper introduction"
    );
    assert!(
        needs_rehash,
        "legacy credential must be scheduled for pepper rehash"
    );
}

#[test]
fn a46_adversarial_different_pepper_key_rejected() {
    let config_a = make_config_with_pepper(1, 0xAA);
    let config_b = make_config_with_pepper(1, 0xBB);

    let pw = CleartextPassword::from_string("hunter2".to_string());
    let cred = hash_password(&pw, &config_a, 0).expect("hash with pepper A");

    let (matches, _) = verify_password_with_pepper(&pw, &cred, &config_b).expect("verify");
    assert!(
        !matches,
        "wrong pepper key must not verify correct password"
    );
}

#[test]
fn a46_adversarial_pepper_produces_unique_hashes_per_key() {
    let pw = CleartextPassword::from_string("common-password".to_string());

    let hashes: Vec<String> = (0u8..5)
        .map(|b| {
            let cfg = make_config_with_pepper(u32::from(b), b);
            hash_password(&pw, &cfg, 0).expect("hash").hash
        })
        .collect();

    for i in 0..hashes.len() {
        for j in (i + 1)..hashes.len() {
            assert_ne!(
                hashes[i], hashes[j],
                "different pepper keys must produce different hashes"
            );
        }
    }
}

#[test]
fn a46_adversarial_forged_pepper_version_does_not_bypass() {
    let cfg_no_pepper = CredentialConfig::fast_for_testing();
    let pw = CleartextPassword::from_string("secret".to_string());
    let cred = hash_password(&pw, &cfg_no_pepper, 0).expect("hash");

    let forged = StoredCredential {
        pepper_version: Some(1),
        ..cred
    };

    let peppered_cfg = make_config_with_pepper(1, 0xCC);
    let (matches, _) = verify_password_with_pepper(&pw, &forged, &peppered_cfg).expect("verify");
    assert!(
        !matches,
        "forged pepper_version on unpeppered credential must not verify"
    );
}

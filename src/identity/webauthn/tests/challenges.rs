use super::*;

#[test]
fn challenge_generation_produces_32_bytes() {
    let challenge = generate_challenge().expect("generate");
    assert_eq!(challenge.len(), CHALLENGE_SIZE);
}

#[test]
fn challenge_store_insert_and_remove() {
    let store = WebAuthnChallengeStore::new();
    let challenge = generate_challenge().expect("generate");
    let pending = PendingWebAuthnChallenge {
        challenge: challenge.clone(),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
    };

    let key = store.insert(pending);
    assert!(store
        .redeem(&key, &test_realm(), CeremonyType::Registration)
        .is_ok());
    assert!(matches!(
        store.redeem(&key, &test_realm(), CeremonyType::Registration),
        Err(ChallengeRedemptionError::NotFound)
    ));
}

#[test]
fn challenge_store_refuses_a_foreign_realm_without_consuming_the_entry() {
    let store = WebAuthnChallengeStore::new();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    let key = store.insert(PendingWebAuthnChallenge {
        challenge: generate_challenge().expect("generate"),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: realm_a.clone(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
    });

    assert!(matches!(
        store.redeem(&key, &realm_b, CeremonyType::Registration),
        Err(ChallengeRedemptionError::RealmMismatch)
    ));
    assert!(
        store
            .redeem(&key, &realm_a, CeremonyType::Registration)
            .is_ok(),
        "the minting realm must still be able to redeem its own challenge"
    );
}

#[test]
fn challenge_store_refuses_the_other_ceremony() {
    let store = WebAuthnChallengeStore::new();
    let realm = RealmId::generate();
    let reg_key = store.insert(PendingWebAuthnChallenge {
        challenge: generate_challenge().expect("generate"),
        rp_id: "example.com".to_string(),
        user_id: Some(UserId::generate()),
        realm_id: realm.clone(),
        ceremony_type: CeremonyType::Registration,
        created_at: 1_000_000,
    });
    let auth_key = store.insert(PendingWebAuthnChallenge {
        challenge: generate_challenge().expect("generate"),
        rp_id: "example.com".to_string(),
        user_id: None,
        realm_id: realm.clone(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 1_000_000,
    });

    assert!(matches!(
        store.redeem(&reg_key, &realm, CeremonyType::Authentication),
        Err(ChallengeRedemptionError::CeremonyMismatch)
    ));
    assert!(matches!(
        store.redeem(&auth_key, &realm, CeremonyType::Registration),
        Err(ChallengeRedemptionError::CeremonyMismatch)
    ));
    assert!(store
        .redeem(&reg_key, &realm, CeremonyType::Registration)
        .is_ok());
    assert!(store
        .redeem(&auth_key, &realm, CeremonyType::Authentication)
        .is_ok());
}

#[test]
fn challenge_store_cleanup_expired() {
    let store = WebAuthnChallengeStore::new();
    let challenge = generate_challenge().expect("generate");
    let key = URL_SAFE_NO_PAD.encode(&challenge);
    let pending = PendingWebAuthnChallenge {
        challenge,
        rp_id: "example.com".to_string(),
        user_id: None,
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at: 1_000_000,
    };

    store.insert(pending);
    store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS + 1);
    assert!(matches!(
        store.redeem(&key, &test_realm(), CeremonyType::Authentication),
        Err(ChallengeRedemptionError::NotFound)
    ));
}

fn pending_at(created_at: i64) -> PendingWebAuthnChallenge {
    PendingWebAuthnChallenge {
        challenge: generate_challenge().expect("generate"),
        rp_id: "example.com".to_string(),
        user_id: None,
        realm_id: test_realm(),
        ceremony_type: CeremonyType::Authentication,
        created_at,
    }
}

#[test]
fn a_sweep_examines_only_the_expired_challenges() {
    let store = WebAuthnChallengeStore::new();
    let expired = store.insert(pending_at(1_000_000));
    let live: Vec<String> = (0..1_000)
        .map(|_| store.insert(pending_at(2_000_000)))
        .collect();

    store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS);

    let examined = store.examined.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        examined <= 2,
        "the sweep examined {examined} of 1,001 challenges; one had expired"
    );
    assert!(matches!(
        store.redeem(&expired, &test_realm(), CeremonyType::Authentication),
        Err(ChallengeRedemptionError::NotFound)
    ));
    for key in &live {
        store
            .redeem(key, &test_realm(), CeremonyType::Authentication)
            .expect("a live challenge stays");
    }
}

#[test]
fn a_sweep_keeps_a_newer_challenge_under_an_expired_key() {
    let store = WebAuthnChallengeStore::new();
    let old = pending_at(1_000_000);
    let newer = PendingWebAuthnChallenge {
        created_at: 2_000_000,
        ..old.clone()
    };
    let key = store.insert(old);
    store.insert(newer);

    store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS);

    let kept = store
        .redeem(&key, &test_realm(), CeremonyType::Authentication)
        .expect("the newer challenge stays");
    assert_eq!(kept.created_at, 2_000_000);
}

#[test]
fn a_full_store_keeps_the_challenges_of_a_quiet_realm() {
    let store = WebAuthnChallengeStore::new();
    let quiet = PendingWebAuthnChallenge {
        realm_id: RealmId::generate(),
        ..pending_at(1_000_000)
    };
    let quiet_realm = quiet.realm_id.clone();
    let key = store.insert(quiet);
    let oldest_of_the_busy_realm = store.insert(pending_at(1_000_001));
    for _ in 1..MAX_PENDING_CHALLENGES {
        store.insert(pending_at(1_000_002));
    }

    store
        .redeem(&key, &quiet_realm, CeremonyType::Authentication)
        .expect("another realm's flood leaves it alone");
    assert!(matches!(
        store.redeem(
            &oldest_of_the_busy_realm,
            &test_realm(),
            CeremonyType::Authentication
        ),
        Err(ChallengeRedemptionError::NotFound)
    ));
}

#[test]
fn a_full_store_drops_the_oldest_challenge_for_a_new_one() {
    let store = WebAuthnChallengeStore::new();
    let oldest = store.insert(pending_at(1_000_000));
    let second = store.insert(pending_at(1_000_001));
    for _ in 2..MAX_PENDING_CHALLENGES {
        store.insert(pending_at(1_000_002));
    }
    let newest = store.insert(pending_at(1_000_003));

    assert_eq!(
        store.challenges.lock().expect("lock").by_key.len(),
        MAX_PENDING_CHALLENGES
    );
    assert!(matches!(
        store.redeem(&oldest, &test_realm(), CeremonyType::Authentication),
        Err(ChallengeRedemptionError::NotFound)
    ));
    for kept in [second, newest] {
        store
            .redeem(&kept, &test_realm(), CeremonyType::Authentication)
            .expect("a newer challenge stays");
    }
}

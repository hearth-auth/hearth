use super::*;

const SECRET: [u8; 32] = [7; 32];

fn pending(ceremony_type: CeremonyType, user_id: Option<UserId>) -> PendingWebAuthnChallenge {
    PendingWebAuthnChallenge {
        challenge: Vec::new(),
        rp_id: "example.com".to_string(),
        user_id,
        realm_id: test_realm(),
        ceremony_type,
        created_at: 1_000_000,
        started_under: uuid::Uuid::nil(),
    }
}

#[test]
fn a_challenge_carries_what_the_answer_is_checked_against() {
    let user = UserId::generate();
    let sent = seal_challenge(
        &SECRET,
        &pending(CeremonyType::Registration, Some(user.clone())),
    )
    .expect("seal");
    let encoded = URL_SAFE_NO_PAD.encode(&sent);

    let opened =
        open_challenge(&SECRET, &encoded, &test_realm(), CeremonyType::Registration).expect("open");
    assert_eq!(opened.challenge, sent);
    assert_eq!(opened.rp_id, "example.com");
    assert_eq!(opened.user_id, Some(user.clone()));
    assert_eq!(opened.created_at, 1_000_000);

    let id = user.as_uuid().to_string();
    assert!(
        !sent.windows(id.len()).any(|bytes| bytes == id.as_bytes()),
        "the browser can not read the user out of the challenge"
    );
}

#[test]
fn two_challenges_for_the_same_request_differ() {
    let request = pending(CeremonyType::Authentication, None);
    assert_ne!(
        seal_challenge(&SECRET, &request).expect("seal"),
        seal_challenge(&SECRET, &request).expect("seal")
    );
}

#[test]
fn a_challenge_of_another_realm_ceremony_or_server_is_refused() {
    let sent = seal_challenge(&SECRET, &pending(CeremonyType::Authentication, None)).expect("seal");
    let encoded = URL_SAFE_NO_PAD.encode(&sent);
    let open = |secret: &[u8; 32], text: &str, realm: &RealmId, ceremony| {
        open_challenge(secret, text, realm, ceremony).map(|opened| opened.created_at)
    };

    assert_eq!(
        open(
            &SECRET,
            &encoded,
            &RealmId::generate(),
            CeremonyType::Authentication
        ),
        Err(ChallengeRedemptionError::RealmMismatch)
    );
    assert_eq!(
        open(&SECRET, &encoded, &test_realm(), CeremonyType::Registration),
        Err(ChallengeRedemptionError::CeremonyMismatch)
    );
    let made_up = URL_SAFE_NO_PAD.encode([9u8; 32]);
    for (secret, text) in [
        (&[8; 32], encoded.as_str()),
        (&SECRET, made_up.as_str()),
        (&SECRET, "not base64!"),
        (&SECRET, ""),
    ] {
        assert_eq!(
            open(secret, text, &test_realm(), CeremonyType::Authentication),
            Err(ChallengeRedemptionError::NotFound)
        );
    }
}

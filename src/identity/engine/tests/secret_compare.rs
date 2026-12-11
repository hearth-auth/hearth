use super::*;

const VERIFIER: &str = "hearth-pkce-test-verifier-0123456789-abcdefghijklmnop";
const CHALLENGE: &str = "tkhZrXs-8UahTymveqbA_ABOqYwnNNwlb8osSyUgRoc";

#[test]
fn pkce_s256_matching_verifier_is_accepted() {
    assert!(EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        VERIFIER, CHALLENGE
    ));
}

#[test]
fn pkce_s256_same_length_mismatch_is_rejected() {
    let mut forged = CHALLENGE[..CHALLENGE.len() - 1].to_string();
    forged.push('A');
    assert_eq!(forged.len(), CHALLENGE.len());
    assert_ne!(forged, CHALLENGE);
    assert!(!EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        VERIFIER, &forged
    ));
    assert!(!EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        "hearth-pkce-test-verifier-0123456789-abcdefghijklmnoq",
        CHALLENGE
    ));
}

#[test]
fn pkce_s256_different_length_challenge_is_rejected() {
    assert!(!EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        VERIFIER,
        &CHALLENGE[..CHALLENGE.len() - 1]
    ));
    assert!(!EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        VERIFIER,
        &format!("{CHALLENGE}A")
    ));
    assert!(!EmbeddedIdentityEngine::pkce_s256_verifier_matches(
        VERIFIER, ""
    ));
}

#[test]
fn refresh_token_matching_hash_is_accepted() {
    let token = "rt-opaque-value";
    let stored = EmbeddedIdentityEngine::sha256_hex(token.as_bytes());
    assert!(EmbeddedIdentityEngine::refresh_token_matches_hash(
        token, &stored
    ));
}

#[test]
fn refresh_token_same_length_mismatch_is_rejected() {
    let stored = EmbeddedIdentityEngine::sha256_hex(b"rt-opaque-value");
    assert!(!EmbeddedIdentityEngine::refresh_token_matches_hash(
        "rt-opaque-valuf",
        &stored
    ));
    let mut flipped = stored[..stored.len() - 1].to_string();
    flipped.push(if stored.ends_with('0') { '1' } else { '0' });
    assert_eq!(flipped.len(), stored.len());
    assert!(!EmbeddedIdentityEngine::refresh_token_matches_hash(
        "rt-opaque-value",
        &flipped
    ));
}

#[test]
fn refresh_token_different_length_hash_is_rejected() {
    let stored = EmbeddedIdentityEngine::sha256_hex(b"rt-opaque-value");
    assert!(!EmbeddedIdentityEngine::refresh_token_matches_hash(
        "rt-opaque-value",
        &stored[..stored.len() - 2]
    ));
    assert!(!EmbeddedIdentityEngine::refresh_token_matches_hash(
        "rt-opaque-value",
        &format!("{stored}00")
    ));
    assert!(!EmbeddedIdentityEngine::refresh_token_matches_hash(
        "rt-opaque-value",
        ""
    ));
}

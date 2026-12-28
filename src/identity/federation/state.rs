use aws_lc_rs::rand::SecureRandom;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::core::UserId;
use crate::identity::IdentityError;

const TOKEN_BYTES: usize = 32;

pub fn generate_state_token() -> Result<String, IdentityError> {
    fill_random_b64(TOKEN_BYTES)
}

pub fn generate_nonce() -> Result<String, IdentityError> {
    fill_random_b64(TOKEN_BYTES)
}

pub fn generate_pkce_verifier() -> Result<String, IdentityError> {
    fill_random_b64(TOKEN_BYTES)
}

pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn compute_confirm_ticket_mac(secret: &[u8; 32], user_id: &UserId, ticket: &str) -> String {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(b"fed-confirm|");
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(ticket.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

pub fn verify_confirm_ticket_mac(
    secret: &[u8; 32],
    user_id: &UserId,
    ticket: &str,
    candidate_tag: &str,
) -> bool {
    let expected = compute_confirm_ticket_mac(secret, user_id, ticket);
    expected.as_bytes().ct_eq(candidate_tag.as_bytes()).into()
}

pub fn compute_federation_state_mac(secret: &[u8; 32], state_token: &str) -> String {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(b"fed-state-bind|");
    mac.update(state_token.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

pub fn verify_federation_state_mac(
    secret: &[u8; 32],
    state_token: &str,
    candidate_tag: &str,
) -> bool {
    let expected = compute_federation_state_mac(secret, state_token);
    expected.as_bytes().ct_eq(candidate_tag.as_bytes()).into()
}

fn fill_random_b64(n: usize) -> Result<String, IdentityError> {
    let mut bytes = vec![0u8; n];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| IdentityError::SigningError {
            reason: "failed to generate random token".to_string(),
        })?;
    Ok(URL_SAFE_NO_PAD.encode(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_token_is_base64url_with_expected_length() {
        let token = generate_state_token().expect("generate");
        assert_eq!(
            token.len(),
            43,
            "32 random bytes → 43 base64url chars: {token}"
        );
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "unreserved url-safe chars only: {token}"
        );
    }

    #[test]
    fn state_tokens_are_unique() {
        let a = generate_state_token().expect("generate");
        let b = generate_state_token().expect("generate");
        assert_ne!(a, b);
    }

    #[test]
    fn nonce_and_state_are_independent_and_distinct() {
        let s = generate_state_token().expect("state");
        let n = generate_nonce().expect("nonce");
        assert_ne!(s, n);
        assert_eq!(s.len(), n.len());
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_spec_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn pkce_verifier_meets_rfc_length_floor() {
        let v = generate_pkce_verifier().expect("generate");
        assert!(
            v.len() >= 43 && v.len() <= 128,
            "RFC 7636 §4.1 bounds: got {}",
            v.len()
        );
    }

    #[test]
    fn pkce_challenge_is_deterministic_for_same_verifier() {
        let v = "the-same-verifier";
        assert_eq!(pkce_s256_challenge(v), pkce_s256_challenge(v));
    }

    #[test]
    fn pkce_challenge_differs_across_verifiers() {
        assert_ne!(pkce_s256_challenge("a"), pkce_s256_challenge("b"));
    }

    #[test]
    fn confirm_ticket_mac_roundtrip() {
        let secret = [7u8; 32];
        let user = UserId::generate();
        let ticket = "ticket-abc";
        let tag = compute_confirm_ticket_mac(&secret, &user, ticket);
        assert!(verify_confirm_ticket_mac(&secret, &user, ticket, &tag));
    }

    #[test]
    fn confirm_ticket_mac_rejects_wrong_user() {
        let secret = [7u8; 32];
        let alice = UserId::generate();
        let bob = UserId::generate();
        let ticket = "ticket-abc";
        let tag = compute_confirm_ticket_mac(&secret, &alice, ticket);
        assert!(!verify_confirm_ticket_mac(&secret, &bob, ticket, &tag));
    }

    #[test]
    fn confirm_ticket_mac_rejects_wrong_ticket() {
        let secret = [7u8; 32];
        let user = UserId::generate();
        let tag = compute_confirm_ticket_mac(&secret, &user, "ticket-a");
        assert!(!verify_confirm_ticket_mac(&secret, &user, "ticket-b", &tag));
    }

    #[test]
    fn confirm_ticket_mac_rejects_wrong_secret() {
        let user = UserId::generate();
        let ticket = "abc";
        let tag = compute_confirm_ticket_mac(&[7u8; 32], &user, ticket);
        assert!(!verify_confirm_ticket_mac(&[8u8; 32], &user, ticket, &tag));
    }

    #[test]
    fn confirm_ticket_mac_domain_separated_from_other_cookies() {
        let secret = [7u8; 32];
        let user = UserId::generate();
        let ticket = "abc";
        let tag = compute_confirm_ticket_mac(&secret, &user, ticket);

        let mut naive = <Hmac<Sha256> as Mac>::new_from_slice(&secret)
            .expect("HMAC-SHA256 accepts any 32-byte key");
        naive.update(user.as_uuid().as_bytes());
        naive.update(b"|");
        naive.update(ticket.as_bytes());
        let naive_tag = URL_SAFE_NO_PAD.encode(naive.finalize().into_bytes());
        assert_ne!(tag, naive_tag);
    }
}

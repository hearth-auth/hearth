use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::identity::error::IdentityError;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn generate_user_code(
        rng: &aws_lc_rs::rand::SystemRandom,
    ) -> Result<String, IdentityError> {
        crate::identity::user_code::generate_user_code_with(rng)
    }

    pub(super) fn pkce_s256_challenge(verifier: &str) -> String {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest.as_ref())
    }

    pub(super) fn pkce_s256_verifier_matches(verifier: &str, challenge: &str) -> bool {
        crate::core::ct_eq_secret_str(&Self::pkce_s256_challenge(verifier), challenge)
    }
}

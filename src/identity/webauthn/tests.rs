use super::test_helper::WebAuthnTestHelper;
use super::*;

fn test_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

const CHALLENGE_SIZE: usize = 32;

fn generate_challenge() -> Result<Vec<u8>, aws_lc_rs::error::Unspecified> {
    aws_lc_rs::rand::generate::<[u8; CHALLENGE_SIZE]>(&aws_lc_rs::rand::SystemRandom::new())
        .map(|bytes| bytes.expose().to_vec())
}

mod attestation;
mod ceremonies;
mod challenges;
mod parsing;
mod policy;

use ring::rand::SecureRandom;

use crate::identity::IdentityError;

pub const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKMNPQRSTVWXYZ23456789";

pub const USER_CODE_LENGTH: usize = 8;

pub const ACCEPT_LIMIT: u16 = 256 - (256 % USER_CODE_ALPHABET.len() as u16);

#[must_use]
pub fn user_code_char_for_byte(byte: u8) -> Option<char> {
    if u16::from(byte) >= ACCEPT_LIMIT {
        return None;
    }
    let idx = usize::from(byte) % USER_CODE_ALPHABET.len();
    Some(USER_CODE_ALPHABET[idx] as char)
}

pub fn generate_user_code() -> Result<String, IdentityError> {
    let rng = ring::rand::SystemRandom::new();
    generate_user_code_with(&rng)
}

pub fn generate_user_code_with(rng: &dyn SecureRandom) -> Result<String, IdentityError> {
    let mut code = String::with_capacity(USER_CODE_LENGTH);
    let mut buf = [0u8; 16];
    let mut next = buf.len();
    while code.len() < USER_CODE_LENGTH {
        if next == buf.len() {
            rng.fill(&mut buf)
                .map_err(|_| IdentityError::SigningError {
                    reason: "random generation failed".to_string(),
                })?;
            next = 0;
        }
        let byte = buf[next];
        next += 1;
        if let Some(ch) = user_code_char_for_byte(byte) {
            code.push(ch);
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_limit_is_an_exact_multiple_of_the_alphabet() {
        let n = USER_CODE_ALPHABET.len() as u16;
        assert_eq!(ACCEPT_LIMIT, 252, "9 * 28");
        assert_eq!(
            ACCEPT_LIMIT % n,
            0,
            "accepted range must be a whole number of alphabet cycles"
        );
        assert!(
            ACCEPT_LIMIT + n > 256,
            "must be the *largest* such multiple"
        );
    }

    #[test]
    fn every_symbol_has_the_same_number_of_preimages() {
        let mut counts = [0u32; 28];
        let mut rejected = 0u32;
        for b in 0..=u8::MAX {
            match user_code_char_for_byte(b) {
                Some(ch) => {
                    let idx = USER_CODE_ALPHABET
                        .iter()
                        .position(|&a| a as char == ch)
                        .expect("char must be in the alphabet");
                    counts[idx] += 1;
                }
                None => rejected += 1,
            }
        }
        assert_eq!(rejected, 4, "256 % 28 == 4 bytes must be rejected");
        for (i, c) in counts.iter().enumerate() {
            assert_eq!(
                *c, 9,
                "symbol {} has {c} pre-images, expected 9 — modulo bias",
                USER_CODE_ALPHABET[i] as char
            );
        }
    }

    #[test]
    fn generated_codes_have_the_right_shape() {
        for _ in 0..64 {
            let code = generate_user_code().expect("generate");
            assert_eq!(code.len(), USER_CODE_LENGTH);
            assert!(
                code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)),
                "code {code:?} contains a character outside the alphabet"
            );
        }
    }
}

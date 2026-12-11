use crate::identity::credentials::PasswordAlgorithm;
use crate::identity::migration::auth0::Auth0PasswordHash;
use crate::identity::migration::error::MigrationError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAuth0Credential {
    pub algorithm: PasswordAlgorithm,
    pub phc_string: String,
}

pub fn parse_auth0_credential(
    cred: &Auth0PasswordHash,
) -> Result<ParsedAuth0Credential, MigrationError> {
    let value = cred.hash.value.trim();
    if value.is_empty() {
        return Err(MigrationError::ParseError {
            reason: "custom_password_hash.hash.value is empty".to_string(),
        });
    }

    if value.starts_with("$2a$") || value.starts_with("$2b$") || value.starts_with("$2y$") {
        return Ok(ParsedAuth0Credential {
            algorithm: PasswordAlgorithm::Bcrypt,
            phc_string: value.to_string(),
        });
    }

    if value.starts_with("$argon2") {
        return Ok(ParsedAuth0Credential {
            algorithm: PasswordAlgorithm::Argon2id,
            phc_string: value.to_string(),
        });
    }

    if value.starts_with("$pbkdf2-sha256$") {
        return Ok(ParsedAuth0Credential {
            algorithm: PasswordAlgorithm::Pbkdf2Sha256,
            phc_string: value.to_string(),
        });
    }

    if value.starts_with("$scrypt$") {
        return Ok(ParsedAuth0Credential {
            algorithm: PasswordAlgorithm::Scrypt,
            phc_string: value.to_string(),
        });
    }

    Err(MigrationError::UnsupportedAlgorithm {
        algorithm: cred.algorithm.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::migration::auth0::Auth0PasswordHashValue;

    fn cred(algo: &str, value: &str) -> Auth0PasswordHash {
        Auth0PasswordHash {
            algorithm: algo.to_string(),
            hash: Auth0PasswordHashValue {
                value: value.to_string(),
            },
        }
    }

    #[test]
    fn bcrypt_2a_prefix_is_passthrough() {
        let c = cred(
            "bcrypt",
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
        );
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Bcrypt);
        assert!(parsed.phc_string.starts_with("$2a$"));
    }

    #[test]
    fn bcrypt_2b_prefix_is_passthrough() {
        let c = cred(
            "bcrypt",
            "$2b$04$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK",
        );
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Bcrypt);
    }

    #[test]
    fn bcrypt_2y_prefix_is_passthrough() {
        let c = cred(
            "bcrypt",
            "$2y$10$somethingsomethingsomething.abcdefghijklmno",
        );
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Bcrypt);
    }

    #[test]
    fn argon2_prefix_is_passthrough() {
        let c = cred("argon2", "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash");
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Argon2id);
    }

    #[test]
    fn pbkdf2_sha256_prefix_is_passthrough() {
        let c = cred("pbkdf2", "$pbkdf2-sha256$i=27500$c2FsdA$aGFzaA");
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Pbkdf2Sha256);
    }

    #[test]
    fn scrypt_phc_prefix_is_passthrough() {
        let c = cred("scrypt", "$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA");
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Scrypt);
    }

    #[test]
    fn md5_returns_unsupported() {
        let c = cred("md5", "5f4dcc3b5aa765d61d8327deb882cf99");
        match parse_auth0_credential(&c) {
            Err(MigrationError::UnsupportedAlgorithm { algorithm }) => {
                assert_eq!(algorithm, "md5");
            }
            other => panic!("expected UnsupportedAlgorithm, got {other:?}"),
        }
    }

    #[test]
    fn sha1_returns_unsupported() {
        let c = cred("sha1", "7c4a8d09ca3762af61e59520943dc26494f8941b");
        assert!(matches!(
            parse_auth0_credential(&c),
            Err(MigrationError::UnsupportedAlgorithm { .. })
        ));
    }

    #[test]
    fn pbkdf2_sha512_not_phc_shape_returns_unsupported() {
        let c = cred("pbkdf2", "rawhashbytes_nopad");
        assert!(matches!(
            parse_auth0_credential(&c),
            Err(MigrationError::UnsupportedAlgorithm { .. })
        ));
    }

    #[test]
    fn empty_hash_value_is_parse_error() {
        let c = cred("bcrypt", "");
        assert!(matches!(
            parse_auth0_credential(&c),
            Err(MigrationError::ParseError { .. })
        ));
    }

    #[test]
    fn whitespace_only_hash_is_parse_error() {
        let c = cred("bcrypt", "   \t\n ");
        assert!(matches!(
            parse_auth0_credential(&c),
            Err(MigrationError::ParseError { .. })
        ));
    }

    #[test]
    fn phc_prefix_wins_over_declared_algorithm() {
        let c = cred(
            "argon2",
            "$2a$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNopqrstu",
        );
        let parsed = parse_auth0_credential(&c).expect("parse");
        assert_eq!(parsed.algorithm, PasswordAlgorithm::Bcrypt);
    }
}

use aws_lc_rs::{digest, hmac, signature};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::identity::error::IdentityError;

pub const DPOP_MAX_CLOCK_SKEW_SECS: i64 = 60;
pub const DPOP_NONCE_WINDOW_SECS: i64 = 300;
pub const DPOP_MAX_AGE_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DPopJwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PublicJwk {
    #[serde(flatten)]
    jwk: DPopJwk,
    #[serde(rename = "d")]
    private_key: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
struct DPopHeader {
    typ: String,
    alg: String,
    jwk: PublicJwk,
}

#[derive(Debug, Deserialize)]
struct DPopClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    ath: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedDPopProof {
    pub jkt: String,
    pub jti: String,
    pub nonce: Option<String>,
}

pub fn compute_jwk_thumbprint(jwk: &DPopJwk) -> Result<String, IdentityError> {
    let canonical = match jwk.kty.as_str() {
        "EC" => {
            let crv = jwk
                .crv
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "EC JWK missing crv".to_string(),
                })?;
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "EC JWK missing x".to_string(),
                })?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "EC JWK missing y".to_string(),
                })?;
            format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#)
        }
        "OKP" => {
            let crv = jwk
                .crv
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "OKP JWK missing crv".to_string(),
                })?;
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "OKP JWK missing x".to_string(),
                })?;
            format!(r#"{{"crv":"{crv}","kty":"OKP","x":"{x}"}}"#)
        }
        other => {
            return Err(IdentityError::InvalidDPopProof {
                reason: format!("unsupported key type: {other}"),
            })
        }
    };

    let hash = digest::digest(&digest::SHA256, canonical.as_bytes());
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_ref()))
}

fn check_alg_matches_jwk(alg: &str, jwk: &DPopJwk) -> Result<(), IdentityError> {
    let (want_kty, want_crv) = match alg {
        "ES256" => ("EC", "P-256"),
        "EdDSA" => ("OKP", "Ed25519"),
        other => {
            return Err(IdentityError::InvalidDPopProof {
                reason: format!("unsupported DPoP algorithm: {other}"),
            })
        }
    };
    if jwk.kty != want_kty {
        return Err(IdentityError::InvalidDPopProof {
            reason: format!(
                "alg {alg} requires kty {want_kty}, got {got}",
                got = jwk.kty
            ),
        });
    }
    match jwk.crv.as_deref() {
        Some(crv) if crv == want_crv => Ok(()),
        Some(crv) => Err(IdentityError::InvalidDPopProof {
            reason: format!("alg {alg} requires crv {want_crv}, got {crv}"),
        }),
        None => Err(IdentityError::InvalidDPopProof {
            reason: format!("alg {alg} requires crv {want_crv}, but the JWK has none"),
        }),
    }
}

fn verify_dpop_signature(
    header_b64: &str,
    payload_b64: &str,
    sig_b64: &str,
    jwk: &DPopJwk,
    alg: &str,
) -> Result<(), IdentityError> {
    let message = format!("{header_b64}.{payload_b64}");
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| IdentityError::InvalidDPopProof {
            reason: "invalid base64url in signature".to_string(),
        })?;

    match alg {
        "ES256" => {
            let x_bytes = decode_b64url_field(jwk.x.as_deref(), "x")?;
            let y_bytes = decode_b64url_field(jwk.y.as_deref(), "y")?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return Err(IdentityError::InvalidDPopProof {
                    reason: "P-256 x/y must be 32 bytes each".to_string(),
                });
            }
            let mut pub_key = Vec::with_capacity(65);
            pub_key.push(0x04);
            pub_key.extend_from_slice(&x_bytes);
            pub_key.extend_from_slice(&y_bytes);

            let key =
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &pub_key);
            key.verify(message.as_bytes(), &sig_bytes).map_err(|_| {
                IdentityError::InvalidDPopProof {
                    reason: "ES256 signature verification failed".to_string(),
                }
            })
        }
        "EdDSA" => {
            let x_bytes = decode_b64url_field(jwk.x.as_deref(), "x")?;
            if x_bytes.len() != 32 {
                return Err(IdentityError::InvalidDPopProof {
                    reason: "Ed25519 x must be 32 bytes".to_string(),
                });
            }
            let key = signature::UnparsedPublicKey::new(&signature::ED25519, &x_bytes);
            key.verify(message.as_bytes(), &sig_bytes).map_err(|_| {
                IdentityError::InvalidDPopProof {
                    reason: "EdDSA signature verification failed".to_string(),
                }
            })
        }
        other => Err(IdentityError::InvalidDPopProof {
            reason: format!("unsupported DPoP algorithm: {other}"),
        }),
    }
}

fn decode_b64url_field(value: Option<&str>, name: &str) -> Result<Vec<u8>, IdentityError> {
    let v = value.ok_or_else(|| IdentityError::InvalidDPopProof {
        reason: format!("JWK missing field: {name}"),
    })?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(v)
        .map_err(|_| IdentityError::InvalidDPopProof {
            reason: format!("invalid base64url in JWK field: {name}"),
        })
}

pub fn normalize_htu(htu: &str) -> Result<String, IdentityError> {
    let without_fragment = htu.split('#').next().unwrap_or(htu);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    Ok(without_query.to_string())
}

pub fn validate_dpop_proof(
    proof_jwt: &str,
    expected_method: &str,
    expected_htu: &str,
    now_secs: i64,
    expected_nonce: Option<&str>,
    access_token: Option<&str>,
) -> Result<ValidatedDPopProof, IdentityError> {
    let parts: Vec<&str> = proof_jwt.splitn(3, '.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::InvalidDPopProof {
            reason: "proof JWT must have 3 parts".to_string(),
        });
    }
    let (header_b64, payload_b64, sig_b64) = (parts[0], parts[1], parts[2]);

    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| IdentityError::InvalidDPopProof {
            reason: "invalid base64url in header".to_string(),
        })?;
    let header: DPopHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| IdentityError::InvalidDPopProof {
            reason: format!("header parse error: {e}"),
        })?;

    if header.typ != "dpop+jwt" {
        return Err(IdentityError::InvalidDPopProof {
            reason: format!("typ must be dpop+jwt, got {}", header.typ),
        });
    }
    if header.jwk.private_key.is_some() {
        return Err(IdentityError::InvalidDPopProof {
            reason: "JWK in header must not contain private key material".to_string(),
        });
    }

    let jwk = header.jwk.jwk;
    check_alg_matches_jwk(&header.alg, &jwk)?;

    verify_dpop_signature(header_b64, payload_b64, sig_b64, &jwk, &header.alg)?;

    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| IdentityError::InvalidDPopProof {
            reason: "invalid base64url in payload".to_string(),
        })?;
    let claims: DPopClaims =
        serde_json::from_slice(&payload_bytes).map_err(|e| IdentityError::InvalidDPopProof {
            reason: format!("payload parse error: {e}"),
        })?;

    if claims.jti.is_empty() {
        return Err(IdentityError::InvalidDPopProof {
            reason: "jti must be non-empty".to_string(),
        });
    }

    if !claims.htm.eq_ignore_ascii_case(expected_method) {
        return Err(IdentityError::InvalidDPopProof {
            reason: format!(
                "htm mismatch: expected {expected_method}, got {}",
                claims.htm
            ),
        });
    }

    let proof_htu = normalize_htu(&claims.htu)?;
    let server_htu = normalize_htu(expected_htu)?;
    if proof_htu != server_htu {
        return Err(IdentityError::InvalidDPopProof {
            reason: format!("htu mismatch: expected {server_htu}, got {proof_htu}"),
        });
    }

    let age = now_secs.saturating_sub(claims.iat);
    if age > DPOP_MAX_AGE_SECS + DPOP_MAX_CLOCK_SKEW_SECS {
        return Err(IdentityError::InvalidDPopProof {
            reason: format!("proof iat too old: age={age}s"),
        });
    }
    if claims.iat > now_secs + DPOP_MAX_CLOCK_SKEW_SECS {
        return Err(IdentityError::InvalidDPopProof {
            reason: "proof iat is in the future".to_string(),
        });
    }

    if let Some(token) = access_token {
        let expected_ath = compute_access_token_hash(token);
        let presented_ath =
            claims
                .ath
                .as_deref()
                .ok_or_else(|| IdentityError::InvalidDPopProof {
                    reason: "ath claim required when access_token is present".to_string(),
                })?;
        let matches: bool = presented_ath
            .as_bytes()
            .ct_eq(expected_ath.as_bytes())
            .into();
        if !matches {
            return Err(IdentityError::InvalidDPopProof {
                reason: "ath mismatch: access token hash does not match".to_string(),
            });
        }
    }

    if let Some(expected) = expected_nonce {
        match claims.nonce.as_deref() {
            Some(n) if n == expected => {}
            _ => return Err(IdentityError::DPopNonceInvalid),
        }
    }

    let jkt = compute_jwk_thumbprint(&jwk)?;

    Ok(ValidatedDPopProof {
        jkt,
        jti: claims.jti,
        nonce: claims.nonce,
    })
}

pub fn compute_dpop_nonce(secret: &[u8; 32], window_id: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &window_id.to_le_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
}

pub fn current_dpop_nonce(secret: &[u8; 32], now_secs: i64) -> String {
    compute_dpop_nonce(secret, now_secs / DPOP_NONCE_WINDOW_SECS)
}

pub fn is_valid_dpop_nonce(secret: &[u8; 32], nonce: &str, now_secs: i64) -> bool {
    let current_window = now_secs / DPOP_NONCE_WINDOW_SECS;
    let cur = compute_dpop_nonce(secret, current_window);
    let prev = compute_dpop_nonce(secret, current_window - 1);
    (nonce.as_bytes().ct_eq(cur.as_bytes()) | nonce.as_bytes().ct_eq(prev.as_bytes())).into()
}

pub fn compute_access_token_hash(access_token: &str) -> String {
    let hash = digest::digest(&digest::SHA256, access_token.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_ref())
}

pub struct DPopProcessor {
    nonce_secret: [u8; 32],
}

impl DPopProcessor {
    #[must_use]
    pub fn new(nonce_secret: [u8; 32]) -> Self {
        Self { nonce_secret }
    }

    #[must_use]
    pub fn current_nonce(&self, now_secs: i64) -> String {
        current_dpop_nonce(&self.nonce_secret, now_secs)
    }

    #[must_use]
    pub fn is_valid_nonce(&self, nonce: &str, now_secs: i64) -> bool {
        is_valid_dpop_nonce(&self.nonce_secret, nonce, now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_thumbprint_matches_rfc7638_vector() {
        let jwk = DPopJwk {
            kty: "EC".to_string(),
            crv: Some("P-256".to_string()),
            x: Some("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".to_string()),
            y: Some("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".to_string()),
            n: None,
            e: None,
        };
        let expected = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U";
        assert_eq!(compute_jwk_thumbprint(&jwk).expect("thumbprint"), expected);
    }

    #[test]
    fn nonce_current_and_previous_accepted() {
        let secret = [42u8; 32];
        let now = 1_000 * DPOP_NONCE_WINDOW_SECS + 1;
        let current = current_dpop_nonce(&secret, now);
        let prev = compute_dpop_nonce(&secret, now / DPOP_NONCE_WINDOW_SECS - 1);
        assert!(is_valid_dpop_nonce(&secret, &current, now));
        assert!(is_valid_dpop_nonce(&secret, &prev, now));
    }

    #[test]
    fn nonce_two_windows_ago_rejected() {
        let secret = [7u8; 32];
        let now = 2000 * DPOP_NONCE_WINDOW_SECS;
        let old = compute_dpop_nonce(&secret, now / DPOP_NONCE_WINDOW_SECS - 2);
        assert!(!is_valid_dpop_nonce(&secret, &old, now));
    }

    #[test]
    fn nonce_tampered_rejected() {
        let secret = [99u8; 32];
        let now = 500 * DPOP_NONCE_WINDOW_SECS + 42;
        let mut tampered = current_dpop_nonce(&secret, now).into_bytes();
        tampered[0] ^= 0x01;
        let tampered_str = String::from_utf8(tampered).expect("utf8");
        assert!(!is_valid_dpop_nonce(&secret, &tampered_str, now));
    }

    #[test]
    fn normalize_htu_strips_query_and_fragment() {
        assert_eq!(
            normalize_htu("https://server.example.com/token?foo=1#bar").expect("normalize"),
            "https://server.example.com/token"
        );
        assert_eq!(
            normalize_htu("https://server.example.com/token").expect("normalize"),
            "https://server.example.com/token"
        );
    }

    const PROOF_NOW: i64 = 1_700_000_000;

    fn ed25519_key() -> (signature::Ed25519KeyPair, String) {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::KeyPair as _;
        let rng = SystemRandom::new();
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let kp = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("keypair");
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
        (kp, x)
    }

    fn signed_proof(kp: &signature::Ed25519KeyPair, alg: &str, jwk: &serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({ "typ": "dpop+jwt", "alg": alg, "jwk": jwk });
        let claims = serde_json::json!({
            "jti": "jti-alg-kty",
            "htm": "POST",
            "htu": "https://rs.example/resource",
            "iat": PROOF_NOW,
        });
        let h = b64.encode(serde_json::to_vec(&header).expect("header json"));
        let c = b64.encode(serde_json::to_vec(&claims).expect("claims json"));
        let msg = format!("{h}.{c}");
        let sig = b64.encode(kp.sign(msg.as_bytes()).as_ref());
        format!("{msg}.{sig}")
    }

    fn validate_fixture(proof: &str) -> Result<ValidatedDPopProof, IdentityError> {
        validate_dpop_proof(
            proof,
            "POST",
            "https://rs.example/resource",
            PROOF_NOW,
            None,
            None,
        )
    }

    #[test]
    fn eddsa_proof_with_okp_jwk_is_accepted() {
        let (kp, x) = ed25519_key();
        let jwk = serde_json::json!({ "crv": "Ed25519", "kty": "OKP", "x": x });
        let res = validate_fixture(&signed_proof(&kp, "EdDSA", &jwk));
        assert!(
            res.is_ok(),
            "a well-formed EdDSA/OKP proof must be accepted, got {res:?}"
        );
    }

    #[test]
    fn a_proof_that_shows_a_private_key_is_rejected() {
        let (kp, x) = ed25519_key();
        let jwk = serde_json::json!({ "crv": "Ed25519", "kty": "OKP", "x": x, "d": "c2VjcmV0" });
        match validate_fixture(&signed_proof(&kp, "EdDSA", &jwk)) {
            Err(IdentityError::InvalidDPopProof { reason }) => {
                assert!(reason.contains("private key"), "{reason}");
            }
            other => panic!("a proof with a private key must be refused, got {other:?}"),
        }
    }

    #[test]
    fn eddsa_proof_with_ec_jwk_is_rejected() {
        let (kp, x) = ed25519_key();
        let y = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        let jwk = serde_json::json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y });
        let res = validate_fixture(&signed_proof(&kp, "EdDSA", &jwk));
        assert!(
            matches!(res, Err(IdentityError::InvalidDPopProof { .. })),
            "an EdDSA proof carrying an EC JWK must be refused, got {res:?}"
        );
    }

    #[test]
    fn one_key_cannot_mint_two_thumbprints_via_unauthenticated_y() {
        let (kp, x) = ed25519_key();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let first = serde_json::json!({
            "crv": "P-256", "kty": "EC", "x": x.clone(), "y": b64.encode([1u8; 32]),
        });
        let second = serde_json::json!({
            "crv": "P-256", "kty": "EC", "x": x, "y": b64.encode([2u8; 32]),
        });
        let jkt1 = compute_jwk_thumbprint(&serde_json::from_value(first.clone()).expect("jwk"))
            .expect("thumbprint");
        let jkt2 = compute_jwk_thumbprint(&serde_json::from_value(second.clone()).expect("jwk"))
            .expect("thumbprint");
        assert_ne!(jkt1, jkt2, "fixture must vary the thumbprint");

        for jwk in [first, second] {
            let res = validate_fixture(&signed_proof(&kp, "EdDSA", &jwk));
            assert!(
                matches!(res, Err(IdentityError::InvalidDPopProof { .. })),
                "each variant must be refused, got {res:?}"
            );
        }
    }

    #[test]
    fn es256_proof_with_okp_jwk_is_rejected_on_kty() {
        let (kp, x) = ed25519_key();
        let jwk = serde_json::json!({ "crv": "Ed25519", "kty": "OKP", "x": x });
        let res = validate_fixture(&signed_proof(&kp, "ES256", &jwk));
        match res {
            Err(IdentityError::InvalidDPopProof { reason }) => assert!(
                reason.contains("kty"),
                "the kty disagreement must be what refuses this, got {reason}"
            ),
            other => panic!("an ES256 proof carrying an OKP JWK must be refused, got {other:?}"),
        }
    }

    #[test]
    fn eddsa_proof_with_wrong_curve_is_rejected() {
        let (kp, x) = ed25519_key();
        let jwk = serde_json::json!({ "crv": "X25519", "kty": "OKP", "x": x });
        let res = validate_fixture(&signed_proof(&kp, "EdDSA", &jwk));
        match res {
            Err(IdentityError::InvalidDPopProof { reason }) => assert!(
                reason.contains("crv"),
                "the crv disagreement must be what refuses this, got {reason}"
            ),
            other => panic!("an EdDSA proof on a non-Ed25519 curve must be refused, got {other:?}"),
        }
    }

    #[test]
    fn unsupported_key_type_rejected() {
        let jwk = DPopJwk {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: Some("abc".to_string()),
            e: Some("AQAB".to_string()),
        };
        assert!(matches!(
            compute_jwk_thumbprint(&jwk),
            Err(IdentityError::InvalidDPopProof { .. })
        ));
    }
}

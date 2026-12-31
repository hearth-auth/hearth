use aws_lc_rs::signature::{
    RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use super::oidc::Jwk;

enum KeyKind {
    Rsa(&'static RsaParameters),
    Curve {
        kty: &'static str,
        crv: &'static str,
        coordinate_bytes: usize,
        algorithm: &'static dyn VerificationAlgorithm,
    },
}

fn ec(crv: &'static str, bytes: usize, algorithm: &'static dyn VerificationAlgorithm) -> KeyKind {
    KeyKind::Curve {
        kty: "EC",
        crv,
        coordinate_bytes: bytes,
        algorithm,
    }
}

fn key_kind(alg: &str) -> Option<KeyKind> {
    Some(match alg {
        "RS256" => KeyKind::Rsa(&RSA_PKCS1_2048_8192_SHA256),
        "RS384" => KeyKind::Rsa(&RSA_PKCS1_2048_8192_SHA384),
        "RS512" => KeyKind::Rsa(&RSA_PKCS1_2048_8192_SHA512),
        "PS256" => KeyKind::Rsa(&RSA_PSS_2048_8192_SHA256),
        "PS384" => KeyKind::Rsa(&RSA_PSS_2048_8192_SHA384),
        "PS512" => KeyKind::Rsa(&RSA_PSS_2048_8192_SHA512),
        "ES256" => ec("P-256", 32, &ECDSA_P256_SHA256_FIXED),
        "ES384" => ec("P-384", 48, &ECDSA_P384_SHA384_FIXED),
        "ES512" => ec("P-521", 66, &ECDSA_P521_SHA512_FIXED),
        "EdDSA" => KeyKind::Curve {
            kty: "OKP",
            crv: "Ed25519",
            coordinate_bytes: 32,
            algorithm: &ED25519,
        },
        _ => return None,
    })
}

pub(crate) fn is_supported(alg: &str) -> bool {
    key_kind(alg).is_some()
}

pub(crate) fn fits(alg: &str, key: &Jwk) -> bool {
    let kind_fits = match key_kind(alg) {
        Some(KeyKind::Rsa(_)) => key.kty == "RSA",
        Some(KeyKind::Curve { kty, crv, .. }) => key.kty == kty && key.crv.as_deref() == Some(crv),
        None => false,
    };
    kind_fits && key.alg.as_deref().is_none_or(|own| own == alg)
}

pub fn verify_jws(
    alg: &str,
    key: &Jwk,
    signing_input: &str,
    signature_b64: &str,
) -> Result<(), String> {
    let kind = key_kind(alg)
        .filter(|_| fits(alg, key))
        .ok_or_else(|| format!("the key does not fit the algorithm {alg}"))?;
    let member = |value: &Option<String>, name: &str| {
        let value = value
            .as_deref()
            .ok_or_else(|| format!("{alg} JWK missing '{name}' parameter"))?;
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| format!("{alg} JWK '{name}' is not valid base64url"))
    };
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| "invalid signature encoding".to_string())?;
    let message = signing_input.as_bytes();
    let verified = match kind {
        KeyKind::Rsa(parameters) => {
            let (n, e) = (member(&key.n, "n")?, member(&key.e, "e")?);
            RsaPublicKeyComponents { n, e }.verify(parameters, message, &signature)
        }
        KeyKind::Curve {
            kty,
            coordinate_bytes,
            algorithm,
            ..
        } => {
            let coordinate = |value: &Option<String>, name: &str| {
                let bytes = member(value, name)?;
                if bytes.len() == coordinate_bytes {
                    Ok(bytes)
                } else {
                    Err(format!(
                        "{alg} JWK '{name}' must be {coordinate_bytes} bytes"
                    ))
                }
            };
            let x = coordinate(&key.x, "x")?;
            let point = if kty == "EC" {
                [vec![0x04], x, coordinate(&key.y, "y")?].concat()
            } else {
                x
            };
            UnparsedPublicKey::new(algorithm, point).verify(message, &signature)
        }
    };
    verified.map_err(|_| format!("{alg} signature verification failed"))
}

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::certificate::X509Certificate;
use x509_parser::x509::X509Version;

use super::{COSE_ALG_EDDSA, COSE_ALG_ES256};
use crate::identity::error::IdentityError;

const COSE_ALG_ES384: i64 = -35;
const COSE_ALG_RS256: i64 = -257;

const AAGUID_EXTENSION: &str = "1.3.6.1.4.1.45724.1.1.4";
const AUTHENTICATOR_UNIT: &str = "Authenticator Attestation";

fn refused(reason: &str) -> IdentityError {
    IdentityError::InvalidAttestation {
        reason: reason.to_string(),
    }
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, IdentityError> {
    x509_parser::parse_x509_certificate(der)
        .map(|(_, certificate)| certificate)
        .map_err(|_| refused("the attestation certificate cannot be read"))
}

fn verify(
    certificate: &X509Certificate<'_>,
    alg: i64,
    signed_data: &[u8],
    signature_bytes: &[u8],
) -> Result<(), IdentityError> {
    let algorithm: &'static dyn VerificationAlgorithm = match alg {
        COSE_ALG_ES256 => &signature::ECDSA_P256_SHA256_ASN1,
        COSE_ALG_ES384 => &signature::ECDSA_P384_SHA384_ASN1,
        COSE_ALG_EDDSA => &signature::ED25519,
        COSE_ALG_RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        _ => {
            return Err(refused(
                "the attestation is signed with an unknown algorithm",
            ))
        }
    };
    let key = &certificate.public_key().subject_public_key.data;
    UnparsedPublicKey::new(algorithm, key)
        .verify(signed_data, signature_bytes)
        .map_err(|_| refused("the attestation is not signed by its certificate"))
}

fn check_packed_form(
    certificate: &X509Certificate<'_>,
    aaguid: [u8; 16],
) -> Result<(), IdentityError> {
    let units = certificate.subject().iter_organizational_unit();
    let is_authenticator = units
        .filter_map(|unit| unit.as_str().ok())
        .any(|unit| unit == AUTHENTICATOR_UNIT);
    if certificate.version() != X509Version::V3 || certificate.is_ca() || !is_authenticator {
        return Err(refused(
            "the attestation certificate is not one of an authenticator",
        ));
    }
    let model = [&[0x04, 0x10], &aaguid[..]].concat();
    let mut extensions = certificate.extensions().iter();
    if extensions.any(|e| e.oid.to_id_string() == AAGUID_EXTENSION && e.value != model) {
        return Err(refused(
            "the attestation certificate belongs to another model of authenticator",
        ));
    }
    Ok(())
}

pub(super) fn check_packed(
    chain: &[Vec<u8>],
    alg: i64,
    aaguid: [u8; 16],
    signed_data: &[u8],
    signature_bytes: &[u8],
) -> Result<(), IdentityError> {
    let leaf = chain
        .first()
        .ok_or_else(|| refused("the attestation has an empty certificate chain"))?;
    let certificate = parse(leaf)?;
    verify(&certificate, alg, signed_data, signature_bytes)?;
    check_packed_form(&certificate, aaguid)
}

pub(super) fn check_fido_u2f(
    chain: &[Vec<u8>],
    aaguid: [u8; 16],
    signed_data: &[u8],
    signature_bytes: &[u8],
) -> Result<(), IdentityError> {
    let [certificate] = chain else {
        return Err(refused(
            "a fido-u2f attestation has exactly one certificate",
        ));
    };
    if aaguid != [0; 16] {
        return Err(refused("a fido-u2f authenticator names no model"));
    }
    verify(
        &parse(certificate)?,
        COSE_ALG_ES256,
        signed_data,
        signature_bytes,
    )
}

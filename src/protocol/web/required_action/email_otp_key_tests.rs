use super::derive_email_otp_hmac_key;

const OLD_PUBLIC_KEY: &[u8] = b"hearth-dev-email-otp-key-not-for-production";

#[test]
fn derives_from_the_process_secret_not_a_public_constant() {
    let a = derive_email_otp_hmac_key(&[1u8; 32]);
    let b = derive_email_otp_hmac_key(&[2u8; 32]);
    assert_ne!(a.as_slice(), OLD_PUBLIC_KEY);
    assert_eq!(a.len(), 32, "a full HMAC-SHA256 key");
    assert_ne!(a, b, "the key must depend on the secret, not be a constant");
    assert_eq!(
        a,
        derive_email_otp_hmac_key(&[1u8; 32]),
        "deterministic for one secret, so issue and verify agree"
    );
}

pub(super) const CLOCK_SKEW_SECS: i64 = 60;

pub(super) const CLIENT_TOKEN_CUTOFF_PREFIX: &str = "client-cutoff:";

pub(super) const AUDIENCE_TOKEN_CUTOFF_PREFIX: &str = "aud-cutoff:";

pub(super) const AUDIENCE_CUTOFF_HASH_HEX_LEN: usize = 32;

pub(super) fn audience_cutoff_hash_hex(aud: &str, out: &mut [u8; AUDIENCE_CUTOFF_HASH_HEX_LEN]) {
    use sha2::Digest as _;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha2::Sha256::digest(aud.as_bytes());
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (pair, byte) in pairs.iter_mut().zip(digest.iter()) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
}

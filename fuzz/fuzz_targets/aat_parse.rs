#![no_main]

use libfuzzer_sys::fuzz_target;

use hearth::identity::{
    decode_claims_unverified, verify_assertion_signature, verify_token_signature,
};

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url(bytes: &[u8], out: &mut String) {
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        let take = chunk.len() + 1;
        for i in 0..take {
            let idx = ((n >> (18 - 6 * i)) & 0x3F) as usize;
            out.push(B64URL[idx] as char);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);

    let _ = decode_claims_unverified(&input);

    let zero_key = [0u8; 32];
    let _ = verify_token_signature(&input, &zero_key);
    let _ = verify_assertion_signature(&input, &zero_key);

    if data.is_empty() {
        return;
    }
    let third = data.len().div_ceil(3).max(1);
    let mut token = String::with_capacity(data.len() * 2 + 2);
    for (i, part) in data.chunks(third).take(3).enumerate() {
        if i > 0 {
            token.push('.');
        }
        b64url(part, &mut token);
    }
    while token.matches('.').count() < 2 {
        token.push('.');
        token.push('A');
    }
    let _ = decode_claims_unverified(&token);
    let _ = verify_token_signature(&token, &zero_key);
});

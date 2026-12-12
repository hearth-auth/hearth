#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);

    let _ = hearth::identity::decode_claims_unverified(&input);

    let dummy_key = [0u8; 32];
    let _ = hearth::identity::verify_token_signature(&input, &dummy_key);
});

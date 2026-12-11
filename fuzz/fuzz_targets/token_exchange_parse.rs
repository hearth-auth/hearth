#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    hearth::identity::fuzz_parse_token_exchange(data);
});

#![no_main]

use hearth::identity::federation::saml::{parse_idp_metadata, parse_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_response(data);
    let _ = parse_idp_metadata(data);
});

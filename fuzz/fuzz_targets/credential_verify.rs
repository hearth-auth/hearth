#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use hearth::identity::{
    hash_password, verify_password_with_pepper, CleartextPassword, CredentialConfig, PepperKey,
    StoredCredential,
};

static TEMPLATE: OnceLock<Option<StoredCredential>> = OnceLock::new();

const TEMPLATE_PASSWORD: &[u8] = b"correct horse battery staple";

const MAX_PBKDF2_ITERATIONS: u64 = 1_000_000;

const KDF_MARKER: u8 = 0xA5;

fn pbkdf2_iterations_are_absurd(hash_str: &str) -> bool {
    let Some(rest) = hash_str.strip_prefix("$pbkdf2-sha256$") else {
        return false;
    };
    let Some(params) = rest.split('$').next() else {
        return false;
    };
    params
        .strip_prefix("i=")
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|i| i > MAX_PBKDF2_ITERATIONS)
}

fuzz_target!(|data: &[u8]| {
    let cheap = CredentialConfig::fast_for_testing();

    let password = CleartextPassword::new(data.to_vec());

    let lossy_hash = String::from_utf8_lossy(data).into_owned();

    let template = TEMPLATE
        .get_or_init(|| {
            hash_password(
                &CleartextPassword::new(TEMPLATE_PASSWORD.to_vec()),
                &cheap,
                0,
            )
            .ok()
        })
        .as_ref();
    let Some(template) = template else {
        return;
    };

    if !pbkdf2_iterations_are_absurd(&lossy_hash) {
        let mut credential = template.clone();
        credential.hash = lossy_hash.clone();
        credential.pepper_version = None;
        let _ = verify_password_with_pepper(&password, &credential, &cheap);

        let mut stale = template.clone();
        stale.hash = lossy_hash.clone();
        stale.pepper_version = Some(u32::MAX);
        let _ = verify_password_with_pepper(&password, &stale, &cheap);
    }

    let _ = PepperKey::from_hex(&lossy_hash);

    if data.last() != Some(&KDF_MARKER) {
        return;
    }

    let correct = CleartextPassword::new(TEMPLATE_PASSWORD.to_vec());
    let _ = verify_password_with_pepper(&correct, template, &cheap);

    if let Ok(key) = PepperKey::new(data.to_vec()) {
        let peppered_cfg = CredentialConfig::fast_for_testing_with_pepper(1, key);
        if let Ok(peppered) = hash_password(&correct, &peppered_cfg, 0) {
            let _ = verify_password_with_pepper(&correct, &peppered, &peppered_cfg);
            let _ = verify_password_with_pepper(&password, &peppered, &peppered_cfg);
            let mut legacy = peppered;
            legacy.pepper_version = None;
            let _ = verify_password_with_pepper(&correct, &legacy, &peppered_cfg);
        }
    }
});

use std::time::Duration;

use hearth::identity::hibp::{HibpClient, HibpError};

#[test]
fn a_test_does_not_reach_the_leaked_password_service() {
    assert_eq!(
        std::env::var("HTTPS_PROXY").as_deref(),
        Ok("http://127.0.0.1:9"),
        "scripts/tests-without-network.sh did not run"
    );
    let answer = HibpClient::new().is_pwned(b"password", None, Duration::from_secs(5));
    assert!(
        matches!(answer, Err(HibpError::Unreachable { .. })),
        "{answer:?}"
    );
}

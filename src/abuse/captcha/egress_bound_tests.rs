use super::turnstile::{
    turnstile_agent_config, TURNSTILE_CONNECT_TIMEOUT, TURNSTILE_REQUEST_TIMEOUT,
};

#[test]
fn turnstile_agent_config_bounds_both_timeouts() {
    let timeouts = turnstile_agent_config().timeouts();
    assert_eq!(
        timeouts.connect,
        Some(TURNSTILE_CONNECT_TIMEOUT),
        "siteverify must bound connect time"
    );
    assert_eq!(
        timeouts.global,
        Some(TURNSTILE_REQUEST_TIMEOUT),
        "siteverify must bound total request time"
    );
    assert!(
        TURNSTILE_REQUEST_TIMEOUT < std::time::Duration::from_secs(10),
        "this sits on the login path, so its budget must be tighter than \
         the provider-egress default"
    );
}

use super::*;

use crate::identity::hibp::{HibpError, HibpTransport};

const PASSWORD: &str = "correct-horse-battery-staple";

fn realm_with(engine: &EmbeddedIdentityEngine, config: RealmConfig) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("ga-login-{}", uuid::Uuid::new_v4().simple()),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone()
}

struct AlwaysPwned;
impl HibpTransport for AlwaysPwned {
    fn get_range(
        &self,
        prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        let (pw_prefix, pw_suffix) = crate::identity::hibp::sha1_prefix_suffix(PASSWORD.as_bytes());
        if pw_prefix.eq_ignore_ascii_case(prefix) {
            Ok(format!("{pw_suffix}:42"))
        } else {
            Ok(String::new())
        }
    }
}

#[test]
fn registration_checks_the_breach_list_before_creating_the_account() {
    let (_dir, engine, _clock) = setup_engine();
    let engine = engine.with_hibp_transport(Arc::new(AlwaysPwned));
    let realm = realm_with(
        &engine,
        RealmConfig {
            registration_policy: Some(RegistrationPolicy::Open),
            breach_check: crate::identity::BreachCheckConfig {
                enabled: true,
                ..Default::default()
            },
            ..RealmConfig::default()
        },
    );
    let fresh = format!("fresh-{}@example.com", uuid::Uuid::new_v4().simple());
    let err = engine
        .register_user(
            &realm,
            &RegisterUserRequest {
                email: fresh.clone(),
                display_name: "Fresh".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: CleartextPassword::from_string(PASSWORD.to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect_err("a breached password is refused");
    assert!(
        matches!(err, IdentityError::PasswordCompromised),
        "got {err:?}"
    );
    assert!(
        engine
            .get_user_by_email(&realm, &fresh)
            .expect("lookup")
            .is_none(),
        "no account may be left behind for the refused registration"
    );

    let existing = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("taken-{}@example.com", uuid::Uuid::new_v4().simple()),
                display_name: "Taken".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    let err = engine
        .register_user(
            &realm,
            &RegisterUserRequest {
                email: existing.email().to_string(),
                display_name: "Taken".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: CleartextPassword::from_string(PASSWORD.to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect_err("a breached password is refused for a registered address too");
    assert!(
        matches!(err, IdentityError::PasswordCompromised),
        "got {err:?}"
    );
}

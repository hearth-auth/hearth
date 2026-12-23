use hearth_test_support::common;

use hearth::config::Config;
use hearth::identity::{
    ApprovalWebhookConfig, CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityError,
    PasswordPolicy, RealmConfig, RealmQuotaConfig, SessionContext, UpdateRealmRequest,
};

const YEARS_100_DAYS: u32 = 36_500;
const YEARS_100_SECS: u32 = YEARS_100_DAYS * 86_400;
const YEARS_100_MICROS: i64 = YEARS_100_SECS as i64 * 1_000_000;

type Raise = fn(&mut RealmConfig);

fn highest() -> RealmConfig {
    let years = Some(YEARS_100_MICROS);
    let mut config = RealmConfig {
        session_ttl_micros: years,
        access_token_ttl_micros: years,
        refresh_token_ttl_micros: years,
        password_reset_token_ttl_micros: years,
        magic_link_ttl_micros: years,
        set_password_token_ttl_micros: years,
        lockout_duration_micros: years,
        email_otp_expiry_seconds: Some(YEARS_100_SECS.into()),
        device_code_ttl_secs: Some(YEARS_100_SECS.into()),
        idle_timeout_secs: Some(YEARS_100_SECS),
        absolute_timeout_secs: Some(YEARS_100_SECS),
        audit_retention_days: Some(YEARS_100_DAYS),
        password_memory_cost: Some(1_048_576),
        password_time_cost: Some(64),
        password_policy: Some(PasswordPolicy {
            max_age_days: Some(YEARS_100_DAYS),
            ..PasswordPolicy::default()
        }),
        quotas: Some(RealmQuotaConfig {
            max_disk_bytes: Some(1 << 60),
            ..RealmQuotaConfig::default()
        }),
        approval_webhook: Some(ApprovalWebhookConfig {
            url: "https://approvals.example.com/hook".to_string(),
            secret: None,
            timeout_ms: 60_000,
        }),
        ..RealmConfig::default()
    };
    config.breach_check.timeout_ms = 60_000;
    config
}

fn add<T: std::ops::AddAssign + From<u8>>(value: &mut Option<T>) {
    *value.as_mut().expect("a value") += T::from(1);
}

const RAISED: [(&str, Raise); 18] = [
    ("session_ttl", |c| add(&mut c.session_ttl_micros)),
    ("access_token_ttl", |c| add(&mut c.access_token_ttl_micros)),
    ("refresh_token_ttl", |c| {
        add(&mut c.refresh_token_ttl_micros);
    }),
    ("password_reset_token_ttl", |c| {
        add(&mut c.password_reset_token_ttl_micros);
    }),
    ("magic_link_ttl", |c| add(&mut c.magic_link_ttl_micros)),
    ("set_password_token_ttl", |c| {
        add(&mut c.set_password_token_ttl_micros);
    }),
    ("lockout_duration", |c| add(&mut c.lockout_duration_micros)),
    ("email_code", |c| add(&mut c.email_otp_expiry_seconds)),
    ("device_code_ttl", |c| add(&mut c.device_code_ttl_secs)),
    ("session_idle_timeout_secs", |c| {
        add(&mut c.idle_timeout_secs);
    }),
    ("session_absolute_timeout_secs", |c| {
        add(&mut c.absolute_timeout_secs);
    }),
    ("audit.retention_days", |c| add(&mut c.audit_retention_days)),
    ("password_memory_cost", |c| add(&mut c.password_memory_cost)),
    ("password_time_cost", |c| add(&mut c.password_time_cost)),
    ("max_age_days", |c| {
        add(&mut c.password_policy.as_mut().expect("policy").max_age_days);
    }),
    ("max_disk_bytes", |c| {
        add(&mut c.quotas.as_mut().expect("quotas").max_disk_bytes);
    }),
    ("approval_webhook.timeout_ms", |c| {
        c.approval_webhook.as_mut().expect("webhook").timeout_ms += 1;
    }),
    ("breach_check.timeout_ms", |c| {
        c.breach_check.timeout_ms += 1;
    }),
];

fn realm_request(name: &str, config: RealmConfig) -> CreateRealmRequest {
    CreateRealmRequest {
        name: name.to_string(),
        config: Some(config),
    }
}

#[tokio::test]
async fn a_realm_setting_above_its_limit_is_refused() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&realm_request("highest", highest()))
        .expect("the limits are inclusive");

    for (setting, raise) in RAISED {
        let mut config = highest();
        raise(&mut config);
        let update = UpdateRealmRequest {
            config: Some(config.clone()),
            ..UpdateRealmRequest::default()
        };
        for refused in [
            h.identity().create_realm(&realm_request("raised", config)),
            h.identity().update_realm(realm.id(), &update),
        ] {
            match refused {
                Err(IdentityError::InvalidInput { reason }) => {
                    assert!(reason.contains(setting), "{setting}: {reason}");
                    assert!(reason.contains("must be at most"), "{setting}: {reason}");
                }
                other => panic!("{setting}: {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn a_user_signs_in_to_a_realm_with_the_highest_values() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let config = RealmConfig {
        password_memory_cost: Some(19_456),
        ..highest()
    };
    let realm = h
        .identity()
        .create_realm(&realm_request("highest", config))
        .expect("create realm");
    let user = h
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ann@example.com".to_string(),
                display_name: "Ann".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");
    let password = CleartextPassword::from_string("Correct-Horse-9-Battery".to_string());
    h.identity()
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");
    assert!(h
        .identity()
        .verify_password(realm.id(), user.id(), &password)
        .expect("verify password"));
    let session = h
        .identity()
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .expect("create session");
    let tokens = h
        .identity()
        .issue_tokens(realm.id(), user.id(), session.id())
        .expect("issue tokens");
    h.identity()
        .validate_token(realm.id(), tokens.access_token())
        .expect("the token is valid");
}

#[test]
fn the_file_check_names_a_password_age_above_the_limit() {
    let check = |days: u32| {
        let yaml = format!(
            "storage: {{ data_dir: /tmp/x }}\nrealms:\n  acme:\n    auth:\n      \
             password_policy: {{ max_age_days: {days} }}\n"
        );
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parse");
        config
            .validate_all()
            .into_iter()
            .filter(|issue| issue.field == "realms.acme.auth.password_policy.max_age_days")
            .map(|issue| issue.reason)
            .collect::<Vec<_>>()
    };
    assert_eq!(check(YEARS_100_DAYS), Vec::<String>::new());
    assert_eq!(
        check(999_999_999),
        ["must be at most 36500, got 999999999; leave the key out if passwords never expire"]
    );
}

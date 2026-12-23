use hearth_test_support::common;
use hearth_test_support::poll;
use std::collections::BTreeMap;

use hearth::config::{AuthConfig, RealmAuthYaml, RealmYamlConfig};
use hearth::identity::{CreateRealmRequest, MfaSetting, RealmConfig};

fn realm_yaml(mfa_required: Option<bool>) -> RealmYamlConfig {
    RealmYamlConfig {
        auth: Some(RealmAuthYaml {
            mfa_required,
            ..RealmAuthYaml::default()
        }),
        ..RealmYamlConfig::default()
    }
}

fn global(mfa_required: Option<bool>) -> AuthConfig {
    AuthConfig {
        mfa_required,
        ..AuthConfig::default()
    }
}

#[test]
fn a_realm_with_no_mfa_setting_requires_mfa() {
    let cfg = realm_yaml(None)
        .to_realm_config("test", &global(None), None)
        .expect("realm config");
    assert_eq!(cfg.mfa_required, MfaSetting::from(Some(true)));

    let bare = RealmYamlConfig::default()
        .to_realm_config("test", &global(None), None)
        .expect("realm config");
    assert_eq!(
        bare.mfa_required,
        MfaSetting::from(Some(true)),
        "no auth block at all"
    );
}

#[test]
fn an_explicit_opt_out_is_honoured() {
    let realm_off = realm_yaml(Some(false))
        .to_realm_config("test", &global(None), None)
        .expect("realm config");
    assert_eq!(realm_off.mfa_required, MfaSetting::from(Some(false)));

    let global_off = realm_yaml(None)
        .to_realm_config("test", &global(Some(false)), None)
        .expect("realm config");
    assert_eq!(
        global_off.mfa_required,
        MfaSetting::from(Some(false)),
        "global opt-out"
    );

    let realm_wins = realm_yaml(Some(true))
        .to_realm_config("test", &global(Some(false)), None)
        .expect("realm config");
    assert_eq!(
        realm_wins.mfa_required,
        MfaSetting::from(Some(true)),
        "realm beats global"
    );
}

#[tokio::test]
async fn realms_with_mfa_off_are_listed_for_the_startup_warning() {
    let h = common::TestHarness::in_process().await.expect("harness");
    for (name, mfa) in [("mfa-on", Some(true)), ("mfa-off", Some(false))] {
        h.identity()
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: Some(RealmConfig {
                    mfa_required: mfa.into(),
                    ..RealmConfig::default()
                }),
            })
            .expect("realm");
    }
    let off = hearth::identity::realms_with_mfa_off(h.identity()).expect("list");
    assert!(off.iter().any(|n| n == "mfa-off"), "{off:?}");
    assert!(!off.iter().any(|n| n == "mfa-on"), "{off:?}");
}

fn mfa_events(
    h: &common::TestHarness,
    realm: &hearth::core::RealmId,
) -> Vec<hearth::audit::AuditEvent> {
    h.audit()
        .query(&hearth::audit::AuditQuery {
            action: Some(hearth::audit::AuditAction::MfaRequirementChanged),
            ..hearth::audit::AuditQuery::for_realm(realm.clone())
        })
        .expect("audit query")
}

#[tokio::test]
async fn a_realm_mfa_change_is_audited() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "mfa-audit".to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let update = |mfa: Option<bool>, theme: &str| {
        let mut config = h
            .identity()
            .get_realm(realm.id())
            .expect("get")
            .expect("realm")
            .config()
            .clone();
        config.mfa_required = mfa.into();
        config.web_theme_name = Some(theme.to_string());
        h.identity()
            .update_realm(
                realm.id(),
                &hearth::identity::UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("update realm");
    };

    update(Some(true), "unrelated");
    assert!(mfa_events(&h, realm.id()).is_empty(), "no change, no event");

    update(Some(false), "unrelated-2");
    let events = mfa_events(&h, realm.id());
    assert_eq!(events.len(), 1, "{events:?}");
    let meta = events[0].metadata.as_ref().expect("metadata");
    assert_eq!(meta["old"], true, "{meta}");
    assert_eq!(meta["new"], false, "{meta}");
    assert_eq!(events[0].resource_type, "realm");
}

#[tokio::test]
async fn startup_applies_the_system_realm_policy() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system = hearth::core::RealmId::new(uuid::Uuid::nil());

    assert!(h
        .identity()
        .apply_system_realm_mfa_required(true)
        .expect("apply"));
    let realm = h
        .identity()
        .get_realm(&system)
        .expect("get")
        .expect("system");
    assert_eq!(realm.config().mfa_required, MfaSetting::from(Some(true)));
    assert_eq!(mfa_events(&h, &system).len(), 1);

    assert!(
        !h.identity()
            .apply_system_realm_mfa_required(true)
            .expect("apply again"),
        "unchanged"
    );
    assert_eq!(mfa_events(&h, &system).len(), 1, "a no-op writes no event");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_enrols_totp_for_both_dev_admins() {
    let h = common::TestHarness::server().await.expect("server harness");
    h.identity()
        .apply_system_realm_mfa_required(true)
        .expect("startup policy");
    let base = h.base_url().expect("base_url");
    let client = reqwest::Client::new();

    let first: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json()
        .await
        .expect("json");
    let secret = first["totp_secret"].as_str().unwrap_or_default();
    let admin_secret = first["admin_totp_secret"].as_str().unwrap_or_default();
    assert_eq!(secret.len(), 32, "dev-realm admin TOTP secret: {first}");
    assert_eq!(admin_secret.len(), 32, "system admin TOTP secret: {first}");
    let system_token = first["system_access_token"].as_str().unwrap_or_default();
    assert!(!system_token.is_empty(), "system token minted: {first}");

    let realm_id = first["realm_id"].as_str().expect("realm_id");
    let realm = h
        .identity()
        .get_realm(&hearth::core::RealmId::new(
            uuid::Uuid::parse_str(realm_id).expect("uuid"),
        ))
        .expect("get")
        .expect("dev-realm");
    assert_eq!(realm.config().mfa_required, MfaSetting::from(Some(true)));

    let token = first["access_token"].as_str().expect("access_token");
    let users = client
        .get(format!("{base}/admin/users"))
        .bearer_auth(token)
        .header("X-Realm-ID", realm_id)
        .send()
        .await
        .expect("users");
    assert_eq!(users.status(), 200, "the dev-realm token works");

    let again: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .bearer_auth(token)
        .send()
        .await
        .expect("re-bootstrap")
        .json()
        .await
        .expect("json");
    assert!(
        again["access_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "{again}"
    );
    assert!(
        again["system_access_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "{again}"
    );
    assert_eq!(again["totp_secret"].as_str().unwrap_or_default(), "");
    assert_eq!(again["admin_totp_secret"].as_str().unwrap_or_default(), "");
}

fn active_user(
    h: &common::TestHarness,
    realm: &hearth::core::RealmId,
    email: &str,
) -> hearth::core::UserId {
    let user = h
        .identity()
        .create_user(
            realm,
            &hearth::identity::CreateUserRequest {
                email: email.to_string(),
                display_name: "MFA".to_string(),
                ..Default::default()
            },
        )
        .expect("user");
    h.identity()
        .update_user(
            realm,
            user.id(),
            &hearth::identity::UpdateUserRequest {
                status: Some(hearth::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    user.id().clone()
}

fn session_with(
    h: &common::TestHarness,
    realm: &hearth::core::RealmId,
    user: &hearth::core::UserId,
    proof: hearth::identity::MfaProof,
) -> Result<hearth::identity::Session, hearth::identity::IdentityError> {
    h.identity().create_session(
        realm,
        user,
        &hearth::identity::SessionContext {
            mfa_proof: proof,
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn only_strong_factors_satisfy_mfa() {
    use hearth::identity::{IdentityError, MfaProof};
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "strong-factors".to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let user = active_user(&h, realm.id(), "strong@example.com");

    for proof in [
        MfaProof::None,
        MfaProof::EmailOtp,
        MfaProof::PasskeyPossession,
    ] {
        let err = session_with(&h, realm.id(), &user, proof).expect_err("refused");
        assert!(
            matches!(err, IdentityError::MfaRequired),
            "{proof:?}: {err:?}"
        );
    }
    for proof in [MfaProof::Proved, MfaProof::ProvedWebAuthn] {
        session_with(&h, realm.id(), &user, proof)
            .unwrap_or_else(|e| panic!("{proof:?} satisfies MFA: {e:?}"));
    }
    assert!(!MfaProof::EmailOtp.satisfies_mfa_required());
    assert!(!MfaProof::EmailOtp.satisfies_webauthn_required());
}

#[tokio::test]
async fn an_email_otp_completes_a_sign_in_where_mfa_is_optional() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "optional-mfa".to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(false).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let user = active_user(&h, realm.id(), "opt@example.com");
    session_with(&h, realm.id(), &user, hearth::identity::MfaProof::EmailOtp)
        .expect("an email OTP opens a session where MFA is optional");
}

fn org(
    h: &common::TestHarness,
    realm: &hearth::core::RealmId,
    slug: &str,
    mfa_required: bool,
) -> hearth::identity::Organization {
    h.identity()
        .create_organization(
            realm,
            &hearth::identity::CreateOrganizationRequest {
                name: slug.to_string(),
                slug: slug.to_string(),
                description: None,
                config: Some(hearth::identity::OrganizationConfig {
                    mfa_required: mfa_required.into(),
                    ..Default::default()
                }),
                attributes: BTreeMap::new(),
            },
        )
        .expect("org")
}

fn realm_with_mfa(h: &common::TestHarness, name: &str, mfa: bool) -> hearth::identity::Realm {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(mfa).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
}

#[tokio::test]
async fn an_org_requires_mfa_for_its_members_in_an_optional_realm() {
    use hearth::identity::{IdentityError, MfaProof, OrganizationRole};
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = realm_with_mfa(&h, "org-tightens", false);
    let strict = org(&h, realm.id(), "strict", true);
    let member = active_user(&h, realm.id(), "member@example.com");
    let outsider = active_user(&h, realm.id(), "outsider@example.com");
    h.identity()
        .add_member(realm.id(), strict.id(), &member, OrganizationRole::Member)
        .expect("join");

    let err = session_with(&h, realm.id(), &member, MfaProof::None).expect_err("member");
    assert!(matches!(err, IdentityError::MfaRequired), "{err:?}");
    session_with(&h, realm.id(), &member, MfaProof::Proved).expect("member with TOTP");
    session_with(&h, realm.id(), &outsider, MfaProof::None).expect("a non-member is not bound");
}

#[tokio::test]
async fn an_org_cannot_loosen_a_realm_that_requires_mfa() {
    use hearth::identity::{IdentityError, MfaProof, OrganizationRole};
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = realm_with_mfa(&h, "org-loosen", true);
    let lax = org(&h, realm.id(), "lax", false);
    let member = active_user(&h, realm.id(), "lax-member@example.com");
    h.identity()
        .add_member(realm.id(), lax.id(), &member, OrganizationRole::Member)
        .expect("join");
    let err = session_with(&h, realm.id(), &member, MfaProof::None).expect_err("still required");
    assert!(matches!(err, IdentityError::MfaRequired), "{err:?}");
}

#[tokio::test]
async fn an_org_mfa_change_is_audited() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = realm_with_mfa(&h, "org-audit", false);
    let o = org(&h, realm.id(), "audited", false);
    let update = |config: hearth::identity::OrganizationConfig| {
        h.identity()
            .update_organization(
                realm.id(),
                o.id(),
                &hearth::identity::UpdateOrganizationRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("update org")
    };
    update(hearth::identity::OrganizationConfig {
        mfa_required: true.into(),
        ..Default::default()
    });
    let events = mfa_events(&h, realm.id());
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].resource_type, "org");
    assert_eq!(events[0].resource_id, o.id().as_uuid().to_string());
    let meta = events[0].metadata.as_ref().expect("metadata");
    assert_eq!(meta["old"], false, "{meta}");
    assert_eq!(meta["new"], true, "{meta}");

    update(hearth::identity::OrganizationConfig {
        mfa_required: true.into(),
        max_members: Some(10),
    });
    assert_eq!(mfa_events(&h, realm.id()).len(), 1, "unchanged, no event");
}

#[tokio::test]
async fn a_scim_created_org_does_not_require_mfa() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = realm_with_mfa(&h, "org-scim", false);
    let o = h
        .identity()
        .create_scim_organization(
            realm.id(),
            &hearth::identity::CreateOrganizationRequest {
                name: "scim".to_string(),
                slug: "scim".to_string(),
                description: None,
                config: None,
                attributes: BTreeMap::new(),
            },
            None,
        )
        .expect("scim org");
    assert_eq!(
        o.config().mfa_required,
        hearth::identity::OrgMfaSetting::from(false)
    );
}

fn mfa_method_issues(yaml: &str) -> Vec<String> {
    let config = hearth::config::Config::from_yaml_str_unchecked(yaml).expect("parse");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field.ends_with("auth.mfa_methods"))
        .map(|i| format!("{}: {}", i.field, i.reason))
        .collect()
}

#[test]
fn a_realm_requiring_mfa_must_offer_a_qualifying_method() {
    let only_email = "realms:\n  shop:\n    auth:\n      mfa_methods: [email_otp]\n";
    let issues = mfa_method_issues(only_email);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(
        issues[0].starts_with("realms.shop.auth.mfa_methods"),
        "{issues:?}"
    );

    let global_only_email = "auth:\n  mfa_methods: [email_otp]\nrealms:\n  shop: {}\n";
    assert_eq!(
        mfa_method_issues(global_only_email).len(),
        1,
        "inherited methods"
    );

    for ok in [
        "realms:\n  shop:\n    auth:\n      mfa_methods: [totp, email_otp]\n",
        "realms:\n  shop:\n    auth:\n      mfa_methods: [webauthn]\n",
        "realms:\n  shop:\n    auth:\n      mfa_required: false\n      mfa_methods: [email_otp]\n",
    ] {
        assert!(
            mfa_method_issues(ok).is_empty(),
            "{ok}: {:?}",
            mfa_method_issues(ok)
        );
    }
}

fn unmet(realm: &str) -> Vec<(String, String)> {
    let yaml = format!("realms:\n  shop:\n    {realm}\n");
    let config = hearth::config::Config::from_yaml_str_unchecked(&yaml).expect("parse");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field.starts_with("realms.shop"))
        .map(|i| (i.field, i.reason))
        .collect()
}

#[test]
fn a_setting_that_no_allowed_method_can_meet_is_refused() {
    let app = "applications: {web: {name: Web, mfa_required: true, redirect_uris: ['https://a.example/cb']}}";
    let methods = "realms.shop.auth.mfa_methods";
    let on_app = "realms.shop.applications.web.mfa_required";
    let auth = |fields: &str| format!("auth: {{mfa_required: false, {fields}}}");
    for (realm, field, setting) in [
        (
            auth("webauthn_required: true, mfa_methods: [totp, email_otp]"),
            methods,
            "webauthn_required",
        ),
        (
            auth("mfa_required_roles: [realm.admin], mfa_methods: [email_otp]"),
            methods,
            "mfa_required_roles",
        ),
        (
            format!("{}\n    {app}", auth("mfa_methods: [email_otp]")),
            on_app,
            "mfa_methods",
        ),
    ] {
        let issues = unmet(&realm);
        assert_eq!(issues.len(), 1, "{realm}: {issues:?}");
        assert_eq!(issues[0].0, field, "{realm}");
        assert!(issues[0].1.contains(setting), "{realm}: {issues:?}");
    }
    for ok in [
        auth("webauthn_required: true, mfa_methods: [webauthn]"),
        auth("webauthn_required: true"),
        auth("mfa_required_roles: [realm.admin], mfa_methods: [totp]"),
        auth("mfa_required_roles: [], mfa_methods: [email_otp]"),
        format!("{}\n    {app}", auth("mfa_methods: [webauthn, email_otp]")),
        format!(
            "{}\n    {}",
            auth("mfa_methods: [email_otp]"),
            app.replace("true", "false")
        ),
    ] {
        assert_eq!(unmet(&ok), Vec::new(), "{ok}");
    }
    let inherited = "auth: {mfa_required: false, webauthn_required: true, mfa_methods: [totp]}\n\
                     realms: {shop: {}}\n";
    let issues = mfa_method_issues(inherited);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0].contains("inherited"), "{issues:?}");
}

fn email_only(h: &common::TestHarness, realm: &hearth::core::RealmId) {
    h.identity()
        .update_realm(
            realm,
            &hearth::identity::UpdateRealmRequest {
                config: Some(RealmConfig {
                    mfa_required: Some(false).into(),
                    mfa_methods: Some(vec!["email_otp".to_string()]),
                    ..RealmConfig::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm");
}

#[tokio::test]
async fn settings_from_before_the_shorter_list_are_named_for_the_startup_warning() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let named = || {
        hearth::identity::settings_no_method_can_meet(h.identity())
            .expect("list")
            .into_iter()
            .map(|r| (r.realm, r.organizations, r.applications))
            .collect::<Vec<_>>()
    };
    let realm = realm_with_mfa(&h, "shorter-list", false);
    org(&h, realm.id(), "strict", true);
    org(&h, realm.id(), "lax", false);
    let register = |name: &str, mfa_required: Option<bool>| {
        let request = hearth::identity::RegisterClientRequest {
            client_name: name.to_string(),
            redirect_uris: vec!["https://a.example/cb".to_string()],
            mfa_required,
            ..Default::default()
        };
        h.identity().register_client(realm.id(), &request)
    };
    register("bank", Some(true)).expect("client");
    register("blog", None).expect("client");
    let quiet = realm_with_mfa(&h, "nothing-stored", false);
    email_only(&h, quiet.id());
    assert_eq!(named(), Vec::new(), "a realm that offers apps");
    email_only(&h, realm.id());
    let err = register("late", Some(true)).expect_err("nobody could sign in to it");
    assert!(
        matches!(err, hearth::identity::IdentityError::MfaCannotBeMet),
        "{err:?}"
    );
    assert_eq!(
        named(),
        [(
            "shorter-list".to_string(),
            vec!["strict".to_string()],
            vec!["bank".to_string()]
        )]
    );
}

struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn warnings_with(log: &std::path::Path, text: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| {
            event["level"] == "WARN"
                && event["fields"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains(text))
        })
        .collect()
}

#[test]
fn serve_warns_at_startup_about_a_realm_with_mfa_off() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = tempfile::tempdir().expect("tempdir");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind to port 0")
        .local_addr()
        .expect("local addr")
        .port();
    let config = dir.path().join("hearth.yaml");
    std::fs::write(
        &config,
        format!(
            "storage:\n  data_dir: \"{}\"\n\
             observability:\n  log_format: json\n\
             realms:\n  \
               mfa-on: {{}}\n  \
               mfa-off:\n    auth:\n      mfa_required: false\n",
            dir.path().join("data").display()
        ),
    )
    .expect("write config");
    let log = dir.path().join("serve.log");
    let log_file = std::fs::File::create(&log).expect("create log file");
    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["serve", "--dev", "--port", &port.to_string(), "--config"])
            .arg(&config)
            .stdout(log_file.try_clone().expect("clone log file"))
            .stderr(log_file)
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn hearth serve"),
    );

    let warnings = poll::blocking::eventually(Duration::from_secs(30), || {
        let warnings = warnings_with(&log, "MFA is NOT required");
        if warnings.is_empty() {
            Err(format!(
                "no MFA-off startup warning; log:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            ))
        } else {
            Ok(warnings)
        }
    });
    assert_eq!(
        warnings.len(),
        1,
        "one MFA-off startup warning in 30 s; log:\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    let realms = warnings[0]["fields"]["realms"]
        .as_str()
        .expect("the warning names the realms");
    let named: Vec<&str> = realms.split(", ").collect();
    assert!(named.contains(&"mfa-off"), "realms: {realms}");
    assert!(!named.contains(&"mfa-on"), "realms: {realms}");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_reload_warns_about_a_requirement_that_the_shorter_list_cannot_meet() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = tempfile::tempdir().expect("tempdir");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind to port 0")
        .local_addr()
        .expect("local addr")
        .port();
    let config = dir.path().join("hearth.yaml");
    let offer = |method: &str| {
        let file = format!(
            "storage:\n  data_dir: \"{}\"\n\
             observability:\n  log_format: json\n\
             realms:\n  dev-realm:\n    auth:\n      mfa_required: false\n      mfa_methods: [{method}]\n",
            dir.path().join("data").display()
        );
        std::fs::write(&config, file).expect("write config");
    };
    offer("totp");
    let log = dir.path().join("serve.log");
    let log_file = std::fs::File::create(&log).expect("create log file");
    let server = Server(
        Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["serve", "--dev", "--port", &port.to_string(), "--config"])
            .arg(&config)
            .stdout(log_file.try_clone().expect("clone log file"))
            .stderr(log_file)
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn hearth serve"),
    );
    let base = format!("http://127.0.0.1:{port}");
    let http = reqwest::Client::new();
    let first: serde_json::Value = poll::eventually(Duration::from_secs(30), || async {
        let answer = http.get(format!("{base}/dev/credentials")).send().await?;
        answer.error_for_status()?.json().await
    })
    .await;
    let token = first["access_token"].as_str().expect("token");
    let realm = first["realm_id"].as_str().expect("realm_id");
    for n in 0..23 {
        let org = serde_json::json!({
            "slug": format!("org-{n}"),
            "display_name": format!("Org {n}"),
            "mfa_required": true,
        });
        let answer = http
            .post(format!("{base}/admin/organizations"))
            .bearer_auth(token)
            .header("X-Realm-ID", realm)
            .json(&org)
            .send()
            .await
            .expect("answer");
        assert_eq!(answer.status(), 201);
    }
    let text = "nobody can meet the requirement";
    assert_eq!(warnings_with(&log, text), [] as [serde_json::Value; 0]);

    offer("email_otp");
    let hup = Command::new("kill")
        .args(["-HUP", &server.0.id().to_string()])
        .status()
        .expect("kill");
    assert!(hup.success());
    let warnings = poll::blocking::eventually(Duration::from_secs(30), || {
        let warnings = warnings_with(&log, text);
        if warnings.is_empty() {
            return Err(std::fs::read_to_string(&log).unwrap_or_default());
        }
        Ok(warnings)
    });
    let named = warnings[0]["fields"]["organizations"]
        .as_str()
        .expect("names");
    assert_eq!(named.matches("rg").count(), 20, "{named}");
    assert!(named.ends_with(" and 3 more"), "{named}");
}

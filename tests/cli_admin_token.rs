use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::onboarding::{consume_setup_token, ensure_setup_token, OnboardingError};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, UserStatus,
};
use hearth::rbac::{
    prelude::*, AssignRoleRequest, EmbeddedRbacEngine, Scope, Subject, UpdateRoleRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use serde_json::json;

const MASTER_KEY: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const KEK_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const OPERATOR: &str = "ops@hearth.example";
const NOT_AN_OPERATOR: &str = "viewer@hearth.example";

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn kek() -> StorageKek {
    let bytes: [u8; 32] = hex::decode(KEK_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    StorageKek::new(bytes)
}

struct Engines {
    identity: Arc<EmbeddedIdentityEngine>,
    rbac: Arc<EmbeddedRbacEngine>,
    audit: Arc<EmbeddedAuditEngine>,
    clock: Arc<dyn Clock>,
}

fn open(data_dir: &Path) -> Engines {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    std::env::remove_var("HEARTH_KEK");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::production(
            data_dir.to_path_buf(),
            64 * 1024 * 1024,
            4 * 1024 * 1024,
            10_000,
        ))
        .expect("open the production store"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock))
            .with_kek(Some(*kek().as_bytes())),
    );
    let identity = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            storage,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                key_encryption_key: Some(kek()),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac) as Arc<dyn RbacEngine>,
            Arc::clone(&audit) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine"),
    );
    Engines {
        identity,
        rbac,
        audit,
        clock,
    }
}

fn seed_store(data_dir: &Path) {
    let e = open(data_dir);
    let sys = system_realm();
    e.rbac.seed_realm(&sys).expect("seed system realm roles");
    let role = e
        .rbac
        .get_role_by_name(&sys, "realm.admin")
        .expect("look up realm.admin")
        .expect("realm.admin seeded");
    for email in [OPERATOR, NOT_AN_OPERATOR] {
        let user = e
            .identity
            .create_admin_user(&CreateUserRequest {
                email: email.to_string(),
                display_name: "Operator".into(),
                ..Default::default()
            })
            .expect("account in the system realm");
        if email == OPERATOR {
            e.rbac
                .assign_role(
                    &sys,
                    &AssignRoleRequest {
                        subject: Subject::User(user.id().clone()),
                        role_id: role.id.clone(),
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("grant realm.admin");
        }
    }
}

fn write_config(dir: &Path, data_dir: &Path) -> PathBuf {
    let path = dir.join("hearth.yaml");
    std::fs::write(
        &path,
        format!(
            "storage:\n  data_dir: \"{}\"\nsecurity:\n  key_encryption_key: \"{KEK_HEX}\"\n",
            data_dir.display()
        ),
    )
    .expect("write config");
    path
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn hearth(args: &[&std::ffi::OsStr]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(args)
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .output()
        .expect("run hearth");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

fn admin_realms_status(e: &Engines, token: &str) -> StatusCode {
    let state = Arc::new(hearth::protocol::http::AppState::new_dev(
        Arc::clone(&e.identity) as Arc<dyn IdentityEngine>,
        Arc::clone(&e.rbac) as Arc<dyn RbacEngine>,
        Arc::clone(&e.audit) as Arc<dyn AuditEngine>,
        Arc::clone(&e.clock),
    ));
    let app = hearth::protocol::http::router(state);
    let mut req = Request::builder()
        .uri("/admin/realms")
        .header("authorization", format!("Bearer {token}"))
        .header("x-realm-id", uuid::Uuid::nil().to_string())
        .body(Body::empty())
        .expect("request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40_000,
        ))));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(app.oneshot(req))
        .expect("router response")
        .status()
}

#[test]
fn admin_token_mints_a_short_lived_system_admin_token_the_admin_api_accepts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = write_config(dir.path(), &data_dir);

    let run = hearth(&[
        os("admin"),
        os("token"),
        os("--config"),
        config.as_os_str(),
        os("--user"),
        os(OPERATOR),
        os("--ttl"),
        os("10m"),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must carry the token alone, so `SYSTEM_TOKEN=$(hearth admin token …)` \
         works: {:?}",
        run.stdout
    );
    let token = lines[0].trim().to_string();
    assert_eq!(token.split('.').count(), 3, "a JWT: {token}");
    assert!(
        !run.stderr.contains(&token),
        "the token must never be logged: {}",
        run.stderr
    );

    let e = open(&data_dir);
    let sys = system_realm();
    let claims = e
        .identity
        .validate_token(&sys, &token)
        .expect("the token validates in the system realm");
    assert!(
        claims.permissions.iter().any(|p| p == "hearth.admin"),
        "the token must carry hearth.admin: {:?}",
        claims.permissions
    );
    assert_eq!(
        claims.exp - claims.iat,
        600,
        "the token lives exactly --ttl"
    );

    assert_eq!(
        admin_realms_status(&e, &token),
        StatusCode::OK,
        "the realm admin API must accept the token as a system-realm admin"
    );

    let events = e
        .audit
        .query(&AuditQuery {
            action: Some(AuditAction::TokenIssued),
            ..AuditQuery::for_realm(sys)
        })
        .expect("query the system realm's audit trail");
    let issued: Vec<_> = events
        .iter()
        .filter(|ev| {
            ev.metadata
                .as_ref()
                .and_then(|m| m.get("issued_via"))
                .and_then(serde_json::Value::as_str)
                == Some("hearth admin token")
        })
        .collect();
    assert_eq!(
        issued.len(),
        1,
        "exactly one audit record for the issuance: {events:?}"
    );
    let record = serde_json::to_string(issued[0]).expect("serialise the audit record");
    assert!(
        !record.contains(&token),
        "the audit record must not carry the token"
    );
    assert_eq!(
        issued[0]
            .metadata
            .as_ref()
            .and_then(|m| m.get("ttl_secs"))
            .and_then(serde_json::Value::as_u64),
        Some(600)
    );
}

#[test]
fn admin_token_refuses_a_data_directory_a_running_server_holds() {
    use fs2::FileExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("LOCK"))
        .expect("open LOCK");
    lock.try_lock_exclusive().expect("hold the lock");

    let run = hearth(&[
        os("admin"),
        os("token"),
        os("--data-dir"),
        data_dir.as_os_str(),
        os("--config"),
        write_config(dir.path(), &data_dir).as_os_str(),
        os("--user"),
        os(OPERATOR),
    ]);
    assert_ne!(run.code, Some(0), "must refuse while the store is held");
    assert!(run.stdout.trim().is_empty(), "no token: {}", run.stdout);
    let all = format!("{}{}", run.stdout, run.stderr);
    assert!(
        all.contains("locked") && all.contains("stop"),
        "the refusal must name the lock and say to stop the server: {all}"
    );
}

#[test]
fn admin_token_refuses_a_cluster_node_data_directory_unless_it_will_run_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    std::fs::write(data_dir.join("raft.db"), b"").expect("mark as a cluster node");
    let config = write_config(dir.path(), &data_dir);

    let run = hearth(&[
        os("admin"),
        os("token"),
        os("--config"),
        config.as_os_str(),
        os("--user"),
        os(OPERATOR),
    ]);
    assert_ne!(run.code, Some(0), "must refuse a cluster node's store");
    assert!(run.stdout.trim().is_empty(), "no token: {}", run.stdout);
    let all = format!("{}{}", run.stdout, run.stderr);
    assert!(
        all.contains("cluster") && all.contains("--sole-cluster-node"),
        "the refusal must say why, and name the override: {all}"
    );

    let run = hearth(&[
        os("admin"),
        os("token"),
        os("--config"),
        config.as_os_str(),
        os("--user"),
        os(OPERATOR),
        os("--sole-cluster-node"),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
    let token = run.stdout.trim();
    let e = open(&data_dir);
    e.identity
        .validate_token(&system_realm(), token)
        .expect("the token minted for the sole node validates");
}

#[test]
fn admin_token_refuses_a_non_operator_and_a_long_ttl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = write_config(dir.path(), &data_dir);

    for (user, ttl, why) in [
        (NOT_AN_OPERATOR, "15m", "an account without hearth.admin"),
        ("nobody@hearth.example", "15m", "an unknown account"),
        (OPERATOR, "2h", "a TTL over one hour"),
        (OPERATOR, "30s", "a TTL under one minute"),
    ] {
        let run = hearth(&[
            os("admin"),
            os("token"),
            os("--config"),
            config.as_os_str(),
            os("--user"),
            os(user),
            os("--ttl"),
            os(ttl),
        ]);
        assert_ne!(run.code, Some(0), "{why} must be refused");
        assert!(
            run.stdout.trim().is_empty(),
            "{why}: no token may be printed: {}",
            run.stdout
        );
    }

    let e = open(&data_dir);
    let issued = e
        .audit
        .query(&AuditQuery {
            action: Some(AuditAction::TokenIssued),
            ..AuditQuery::for_realm(system_realm())
        })
        .expect("query the audit trail");
    assert!(
        issued.is_empty(),
        "a refusal records no issuance: {issued:?}"
    );
}

#[test]
fn admin_token_signs_with_the_configured_issuer_and_audience() {
    const ISSUER: &str = "https://auth.hearth.example";
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = dir.path().join("hearth.yaml");
    std::fs::write(
        &config,
        format!(
            "oidc:\n  issuer: \"{ISSUER}\"\nstorage:\n  data_dir: \"{}\"\n\
             security:\n  key_encryption_key: \"{KEK_HEX}\"\n",
            data_dir.display()
        ),
    )
    .expect("write config");

    let run = hearth(&[
        os("admin"),
        os("token"),
        os("--config"),
        config.as_os_str(),
        os("--user"),
        os(OPERATOR),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );

    let claims = jwt_claims(run.stdout.trim());
    assert_eq!(
        claims["iss"],
        format!("{ISSUER}/realms/system"),
        "the token must name the configured issuer: {claims}"
    );
    assert_eq!(
        claims["aud"], "hearth",
        "the audience is hearth without token.audience, as in serve: {claims}"
    );
}

#[test]
fn admin_token_without_a_configuration_takes_the_issuer_of_the_last_start_or_refuses() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let token = || {
        let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["admin", "token", "--user", OPERATOR, "--data-dir"])
            .arg(&data_dir)
            .env("HEARTH_MASTER_KEY", MASTER_KEY)
            .env("HEARTH_KEK", KEK_HEX)
            .output()
            .expect("run hearth");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    let (code, stdout, stderr) = token();
    assert_eq!((code, &*stdout), (Some(2), ""), "{stderr}");
    assert!(stderr.contains("--config"), "{stderr}");

    let config = hearth::config::Config::from_yaml_str_unchecked(
        "oidc: { issuer: 'https://auth.hearth.example' }\ntoken: { audience: ours }\n",
    )
    .expect("YAML");
    let storage = EmbeddedStorageEngine::open(StorageConfig::production(
        data_dir.clone(),
        64 * 1024 * 1024,
        4 * 1024 * 1024,
        10_000,
    ))
    .expect("open the store");
    let snapshot = hearth::config::ConfigSnapshot::from_config(&config, SystemClock.now());
    hearth::config::reconcile::save_snapshot(&storage, &snapshot).expect("save");
    drop(storage);

    let (code, stdout, stderr) = token();
    assert_eq!(code, Some(0), "{stderr}");
    let claims = jwt_claims(stdout.trim());
    assert_eq!(claims["iss"], "https://auth.hearth.example/realms/system");
    assert_eq!(claims["aud"], "ours");
}

fn jwt_claims(token: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = token
        .split('.')
        .nth(1)
        .expect("a compact JWT has a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("JSON claims")
}

const NEW_OPERATOR: &str = "second@hearth.example";

fn create(config: &Path, more: &[&str]) -> Run {
    let mut args = vec![
        os("admin"),
        os("create"),
        os("--config"),
        config.as_os_str(),
    ];
    args.extend(more.iter().map(|arg| os(arg)));
    hearth(&args)
}

fn setup_link(e: &Engines, data_dir: &Path) -> Option<String> {
    let (identity, rbac) = (e.identity.as_ref(), e.rbac.as_ref());
    ensure_setup_token(identity, rbac, data_dir, None, None, None, false).expect("setup token")
}

fn holds_admin(e: &Engines, email: &str) -> bool {
    let user = e.identity.get_user_by_email(&system_realm(), email);
    let user = user.expect("read").expect("account");
    let held = e.rbac.resolve_uncapped(user.id(), &system_realm(), None);
    let held = held.expect("permissions").permissions;
    held.iter().any(|p| p.as_str() == "hearth.admin")
}

#[test]
fn admin_create_makes_an_operator_who_sets_the_password_with_a_link_that_works_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = write_config(dir.path(), &data_dir);

    let run = create(&config, &["--user", NEW_OPERATOR, "--name", "Second"]);
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    let link = run.stdout.trim();
    let (page, secret) = link.split_once("?token=").expect("a link with a token");
    assert!(page.ends_with("/ui/admin/reset-password"), "{page}");
    assert!(!run.stderr.contains(secret), "the token is never logged");
    let other_operators = "1 other account already holds hearth.admin";
    assert!(run.stderr.contains(other_operators), "{}", run.stderr);

    let e = open(&data_dir);
    let sys = system_realm();
    assert!(holds_admin(&e, NEW_OPERATOR));
    let password = || CleartextPassword::new(b"quartz lantern 4717 meadow orbit".to_vec());
    let set = e
        .identity
        .reset_password_with_token(&sys, secret, &password());
    let user = set.expect("the link sets the password");
    let again = e
        .identity
        .reset_password_with_token(&sys, secret, &password());
    assert!(matches!(
        again,
        Err(hearth::identity::IdentityError::PasswordResetTokenInvalid)
    ));
    let account = e
        .identity
        .get_user(&sys, &user)
        .expect("read")
        .expect("account");
    assert_eq!(account.status(), UserStatus::Active);
    assert_eq!(account.email(), NEW_OPERATOR);

    let events = e
        .audit
        .query(&AuditQuery::for_realm(sys.clone()))
        .expect("audit");
    let id = user.as_uuid().to_string();
    for action in [AuditAction::UserCreated, AuditAction::RoleAssigned] {
        let event = events
            .iter()
            .find(|event| event.action == action && event.resource_id == id);
        let event = event.unwrap_or_else(|| panic!("no {action:?} in {events:?}"));
        let metadata = event.metadata.as_ref().expect("metadata");
        assert_eq!(
            metadata.get("issuer"),
            Some(&json!("host CLI")),
            "{action:?}"
        );
    }
    let all = serde_json::to_string(&events).expect("events");
    assert!(
        !all.contains(secret),
        "the audit log does not hold the token"
    );
}

#[test]
fn admin_create_never_changes_an_account_that_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = write_config(dir.path(), &data_dir);
    let sys = system_realm();
    let account = |e: &Engines| {
        let user = e.identity.get_user_by_email(&sys, NOT_AN_OPERATOR);
        format!("{:?}", user.expect("read").expect("account"))
    };
    let before = account(&open(&data_dir));

    for address in [NOT_AN_OPERATOR, "VIEWER@hearth.example"] {
        let run = create(&config, &["--user", address]);
        assert_ne!(run.code, Some(0), "{address}: {}", run.stdout);
        assert!(run.stdout.trim().is_empty(), "no link: {}", run.stdout);
        assert!(
            run.stderr.contains("already") && run.stderr.contains("another address"),
            "the refusal names the way out: {}",
            run.stderr
        );
    }
    let e = open(&data_dir);
    assert_eq!(account(&e), before);
    assert!(!holds_admin(&e, NOT_AN_OPERATOR));
}

#[test]
fn admin_create_needs_a_stopped_server_a_store_that_was_set_up_and_no_cluster() {
    use fs2::FileExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).expect("empty data dir");
    let run = create(&write_config(dir.path(), &empty), &["--user", NEW_OPERATOR]);
    assert_ne!(run.code, Some(0), "a folder without a store");
    assert!(run.stderr.contains("setup page"), "{}", run.stderr);
    let files = std::fs::read_dir(&empty).expect("folder").count();
    assert_eq!(files, 0, "the folder stays empty, so the service can start");

    drop(open(&empty));
    let run = create(&write_config(dir.path(), &empty), &["--user", NEW_OPERATOR]);
    assert_ne!(run.code, Some(0), "a store that was never set up");
    assert!(run.stderr.contains("setup page"), "{}", run.stderr);

    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = write_config(dir.path(), &data_dir);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("LOCK"))
        .expect("open LOCK");
    lock.try_lock_exclusive().expect("hold the lock");
    let run = create(&config, &["--user", NEW_OPERATOR]);
    assert_ne!(run.code, Some(0), "a running server");
    assert!(run.stderr.contains("stop `hearth serve`"), "{}", run.stderr);
    drop(lock);

    std::fs::write(data_dir.join("raft.db"), b"").expect("mark as a cluster node");
    let run = create(&config, &["--user", NEW_OPERATOR]);
    assert_ne!(run.code, Some(0), "a cluster node");
    assert!(run.stderr.contains("--sole-cluster-node"), "{}", run.stderr);

    let e = open(&data_dir);
    let user = e.identity.get_user_by_email(&system_realm(), NEW_OPERATOR);
    assert!(user.expect("read").is_none(), "a refusal writes no account");
    drop(e);

    let run = create(&config, &["--user", NEW_OPERATOR, "--sole-cluster-node"]);
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
}

#[test]
fn admin_create_works_when_nobody_is_left() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let sys = system_realm();
    {
        let e = open(&data_dir);
        let user = e.identity.get_user_by_email(&sys, OPERATOR);
        let user = user.expect("read").expect("operator");
        e.identity.delete_user(&sys, user.id()).expect("delete");
    }
    let run = create(
        &write_config(dir.path(), &data_dir),
        &["--user", NEW_OPERATOR],
    );
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(!run.stderr.contains("already hold"), "{}", run.stderr);
    assert!(holds_admin(&open(&data_dir), NEW_OPERATOR));
}

#[test]
fn admin_create_leaves_no_account_when_the_admin_role_gives_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let sys = system_realm();
    {
        let e = open(&data_dir);
        let role = e.rbac.get_role_by_name(&sys, "realm.admin");
        let role = role.expect("read").expect("role").id;
        let empty = UpdateRoleRequest {
            permissions: Some(Vec::new()),
            ..UpdateRoleRequest::default()
        };
        e.rbac
            .update_role(&sys, &role, &empty)
            .expect("empty the role");
    }
    let run = create(
        &write_config(dir.path(), &data_dir),
        &["--user", NEW_OPERATOR],
    );
    assert_ne!(run.code, Some(0), "{}", run.stdout);
    assert!(run.stdout.trim().is_empty(), "no link: {}", run.stdout);
    assert!(run.stderr.contains("realm.admin"), "{}", run.stderr);
    let e = open(&data_dir);
    let user = e.identity.get_user_by_email(&sys, NEW_OPERATOR);
    assert!(user.expect("read").is_none(), "no account stays behind");
}

#[test]
fn admin_create_gives_a_server_its_first_operator_when_its_realms_come_from_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let customers = CreateRealmRequest {
        name: "customers".into(),
        config: None,
    };
    let made = open(&data_dir).identity.create_realm(&customers);
    made.expect("a realm and no account in the system realm");

    let run = create(
        &write_config(dir.path(), &data_dir),
        &["--user", NEW_OPERATOR],
    );
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(holds_admin(&open(&data_dir), NEW_OPERATOR));
}

#[test]
fn admin_create_needs_the_key_the_store_was_written_with() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let config = dir.path().join("other.yaml");
    let store = format!("storage:\n  data_dir: \"{}\"\n", data_dir.display());
    let other_key = format!("security:\n  key_encryption_key: \"{}\"\n", "b7".repeat(32));
    for keys in [String::new(), other_key] {
        std::fs::write(&config, format!("{store}{keys}")).expect("write config");
        let run = create(&config, &["--user", NEW_OPERATOR]);
        assert_ne!(run.code, Some(0), "{keys:?}: {}", run.stderr);
        assert!(run.stdout.trim().is_empty(), "no link: {}", run.stdout);
        let e = open(&data_dir);
        let user = e.identity.get_user_by_email(&system_realm(), NEW_OPERATOR);
        assert!(user.expect("read").is_none(), "{keys:?}: no account");
    }
}

#[test]
fn admin_create_closes_the_setup_page_of_the_first_start() {
    for realm in [Some("customers"), None] {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let link = {
            let e = open(&data_dir);
            let link = setup_link(&e, &data_dir).expect("the first start opens the page");
            if let Some(name) = realm {
                let request = CreateRealmRequest {
                    name: name.into(),
                    config: None,
                };
                e.identity.create_realm(&request).expect("realm");
            }
            link
        };
        if realm.is_none() {
            seed_store(&data_dir);
        }
        let config = write_config(dir.path(), &data_dir);
        let run = create(&config, &["--user", NEW_OPERATOR]);
        assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);

        let e = open(&data_dir);
        let after_a_restart = setup_link(&e, &data_dir);
        assert_eq!(after_a_restart, None, "realm {realm:?}");
        let page = consume_setup_token(e.identity.as_ref(), &data_dir, &link);
        assert!(
            matches!(page, Err(OnboardingError::InvalidSetupToken)),
            "realm {realm:?}: the old link still works"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn admin_create_says_what_to_do_when_the_link_cannot_be_written() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    seed_store(&data_dir);
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["admin", "create", "--user", NEW_OPERATOR, "--config"])
        .arg(write_config(dir.path(), &data_dir))
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .stdout(full.expect("/dev/full"))
        .output()
        .expect("run hearth");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("was created") && stderr.contains("another address"),
        "{stderr}"
    );
}

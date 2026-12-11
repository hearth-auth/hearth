use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MASTER_KEY: &str = "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e";
const BACKUP_PASSPHRASE: &str = "the backup passphrase of the cli test";
const OPERATOR_EMAIL: &str = "operator@hearth.test";
const OPERATOR_PASSWORD: &str = "Operat0r-Recovery-Pa55!";

struct Engines {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    audit: Arc<dyn AuditEngine>,
}

fn open(dir: &Path) -> Engines {
    #[allow(unused_unsafe)]
    unsafe {
        std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    }
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&storage),
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac),
            Arc::clone(&audit),
        )
        .expect("identity"),
    ) as Arc<dyn IdentityEngine>;
    Engines {
        identity,
        rbac,
        audit,
    }
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy");
        }
    }
}

fn hearth(args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(args)
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("HEARTH_BACKUP_PASSPHRASE", BACKUP_PASSPHRASE)
        .output()
        .expect("run hearth");
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

fn seed_source_store(dir: &Path) {
    let e = open(dir);
    e.identity
        .create_realm(&CreateRealmRequest {
            name: "tenant".to_string(),
            config: None,
        })
        .expect("tenant realm");
    let sys = RealmId::new(uuid::Uuid::nil());
    let op = e
        .identity
        .create_admin_user(&CreateUserRequest {
            email: OPERATOR_EMAIL.to_string(),
            display_name: "Operator".to_string(),
            ..Default::default()
        })
        .expect("operator");
    e.identity
        .set_password(
            &sys,
            op.id(),
            &CleartextPassword::from_string(OPERATOR_PASSWORD.to_string()),
        )
        .expect("password");
    e.rbac.seed_realm(&sys).expect("seed system roles");
    let role = e
        .rbac
        .get_role_by_name(&sys, "realm.admin")
        .expect("role")
        .expect("seeded");
    e.rbac
        .assign_role(
            &sys,
            &AssignRoleRequest {
                subject: Subject::User(op.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("grant realm.admin");
}

fn wrong_password() -> String {
    ["wrong", "password", "123"].join("-")
}

async fn admin_login(e: &Engines, data_dir: &Path, password: &str) -> bool {
    let email = Arc::new(
        hearth::identity::email::EmailService::new(
            Arc::new(hearth::identity::email::LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            hearth::identity::email::EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email"),
    );
    let onboarding = Arc::new(hearth::identity::onboarding::OnboardingService::new(
        Arc::clone(&e.identity),
        Arc::clone(&e.rbac),
        email,
        data_dir.to_path_buf(),
    ));
    let state = hearth::protocol::web::WebState::new(
        Arc::clone(&e.identity),
        Arc::clone(&e.rbac),
        Arc::clone(&e.audit),
        onboarding,
        hearth::protocol::web::CookieSecret::from_bytes([7u8; 32]),
        None,
    )
    .with_dev_mode(true);
    let body = format!(
        "email={}&password={}",
        OPERATOR_EMAIL.replace('@', "%40"),
        password
    );
    let resp = hearth::protocol::web::router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/login")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    let signed_in = resp
        .headers()
        .get(axum::http::header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("0;url="));
    if signed_in {
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a successful console login answers the continue page"
        );
        assert!(
            resp.headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|c| c.starts_with("hearth_ui_session=")),
            "a successful console login sets the session cookie"
        );
    } else {
        assert!(
            !resp.status().is_redirection(),
            "a console login POST must not answer a bare redirect, got {}",
            resp.status()
        );
    }
    signed_in
}

#[tokio::test]
async fn cli_export_and_offline_restore_bring_back_operator_console_access() {
    let dir = tempfile::tempdir().expect("tempdir");
    let origin = dir.path().join("origin");
    seed_source_store(&origin);
    let source = dir.path().join("source");
    copy_dir(&origin, &source);

    let key_file = dir.path().join("backup-signing.pem");
    let (code, out) = hearth(&[
        os("backup"),
        os("keygen"),
        os("--output"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "keygen: {out}");
    let verify_key = hearth::backup::BackupSigningKey::from_pem(
        &std::fs::read_to_string(&key_file).expect("key"),
    )
    .expect("key parses")
    .verify_key_b64();

    let archive = dir.path().join("full.hearth-backup");
    let (code, out) = hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source.as_os_str(),
        os("--output"),
        archive.as_os_str(),
        os("--include-audit"),
        os("--sign-key"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "backup create: {out}");

    let restored = dir.path().join("restored");
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        restored.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
    ]);
    assert_eq!(
        code,
        Some(0),
        "a full archive — system realm included — must restore cleanly: {out}"
    );
    assert!(
        out.contains("operator-console") && out.contains("/ui/admin/login"),
        "the restore must say the operator console was restored and where to sign in: {out}"
    );

    let e = open(&restored);
    assert!(
        e.identity
            .get_realm_by_name("tenant")
            .expect("lookup")
            .is_some(),
        "the tenant realm is restored beside the system realm"
    );
    assert!(
        admin_login(&e, &restored, OPERATOR_PASSWORD).await,
        "the operator must sign in to the console with the original password"
    );
    assert!(
        !admin_login(&e, &restored, &wrong_password()).await,
        "a wrong password must not sign in"
    );
}

#[tokio::test]
async fn an_archive_without_the_system_realm_restores_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let origin = dir.path().join("origin");
    seed_source_store(&origin);
    let source = dir.path().join("source");
    copy_dir(&origin, &source);

    let archive = dir.path().join("tenant.hearth-backup");
    let (code, out) = hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source.as_os_str(),
        os("--output"),
        archive.as_os_str(),
        os("--realm"),
        os("tenant"),
    ]);
    assert_eq!(code, Some(0), "backup create: {out}");

    let restored = dir.path().join("restored");
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        restored.as_os_str(),
        os("--allow-unsigned"),
    ]);
    assert_eq!(code, Some(0), "tenant-only restore: {out}");
    assert!(
        out.contains("does not contain the system realm"),
        "the restore must warn that no operator account came back: {out}"
    );
    let e = open(&restored);
    assert!(
        !admin_login(&e, &restored, OPERATOR_PASSWORD).await,
        "no operator exists after a tenant-only restore"
    );
}

fn system_key(dir: &Path) -> Vec<u8> {
    open(dir)
        .identity
        .export_realm_signing_key_pkcs8(&RealmId::new(uuid::Uuid::nil()))
        .expect("system key")
}

fn signed_full_archive(dir: &Path) -> (std::path::PathBuf, String, Vec<u8>) {
    let origin = dir.join("origin");
    seed_source_store(&origin);
    let source = dir.join("source");
    copy_dir(&origin, &source);
    let key_file = dir.join("backup-signing.pem");
    let (code, out) = hearth(&[
        os("backup"),
        os("keygen"),
        os("--output"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "keygen: {out}");
    let verify_key = hearth::backup::BackupSigningKey::from_pem(
        &std::fs::read_to_string(&key_file).expect("key"),
    )
    .expect("key parses")
    .verify_key_b64();
    let archive = dir.join("full.hearth-backup");
    let (code, out) = hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source.as_os_str(),
        os("--output"),
        archive.as_os_str(),
        os("--sign-key"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "backup create: {out}");
    let key = system_key(&source);
    (archive, verify_key, key)
}

fn live_target(dir: &Path, name: &str) -> std::path::PathBuf {
    let seeded = dir.join(format!("{name}-seed"));
    {
        let e = open(&seeded);
        e.identity
            .create_admin_user(&CreateUserRequest {
                email: "live-operator@hearth.test".to_string(),
                display_name: "Live operator".to_string(),
                ..Default::default()
            })
            .expect("live operator");
    }
    let target = dir.join(name);
    copy_dir(&seeded, &target);
    target
}

#[tokio::test]
async fn replacing_a_live_system_signing_key_takes_the_explicit_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (archive, verify_key, archived_key) = signed_full_archive(dir.path());

    let kept = live_target(dir.path(), "kept");
    let live_key = system_key(&kept);
    assert_ne!(live_key, archived_key, "precondition: distinct keys");
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        kept.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
        os("--mode"),
        os("overwrite"),
    ]);
    assert!(code.is_some_and(|c| c <= 1), "overwrite restore: {out}");
    assert_eq!(
        system_key(&kept),
        live_key,
        "overwrite alone must keep the live system key: {out}"
    );
    assert!(
        out.contains("--replace-system-signing-key"),
        "the restore must say how to replace the key: {out}"
    );

    let replaced = live_target(dir.path(), "replaced");
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        replaced.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
        os("--mode"),
        os("overwrite"),
        os("--replace-system-signing-key"),
    ]);
    assert_eq!(code, Some(0), "overwrite + replace restore: {out}");
    assert_eq!(
        system_key(&replaced),
        archived_key,
        "--replace-system-signing-key installs the archived key: {out}"
    );
}

#[tokio::test]
async fn the_cli_says_when_operator_access_did_not_come_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (archive, verify_key, _) = signed_full_archive(dir.path());

    let fresh = dir.path().join("fresh");
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        fresh.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
    ]);
    assert_eq!(code, Some(0), "fresh restore: {out}");
    assert!(
        out.contains("1 operator-console account restored"),
        "a fresh restore reports the operator it restored: {out}"
    );
    assert!(
        out.contains("archived system signing key was installed"),
        "and that the archived key was installed: {out}"
    );

    let again = dir.path().join("again");
    copy_dir(&fresh, &again);
    let (code, out) = hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        again.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
    ]);
    assert!(code.is_some_and(|c| c <= 1), "repeat restore: {out}");
    assert!(
        out.contains("did NOT restore operator-console access"),
        "a restore that brought no operator back must say so: {out}"
    );
    assert!(
        !out.contains("sign in at /ui/admin/login with their original passwords"),
        "it must not claim the archived operators sign in: {out}"
    );
}

#[test]
fn an_offline_backup_records_its_completion_time() {
    use hearth::backup::marker::{last_success, BackupSource};

    let dir = tempfile::tempdir().expect("tempdir");
    let origin = dir.path().join("origin");
    seed_source_store(&origin);
    let source = dir.path().join("source");
    copy_dir(&origin, &source);
    assert_eq!(last_success(&source, BackupSource::Offline), None);

    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let (code, out) = hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source.as_os_str(),
        os("--output"),
        dir.path().join("a.hearth-backup").as_os_str(),
    ]);
    assert_eq!(code, Some(0), "backup create: {out}");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    let recorded = last_success(&source, BackupSource::Offline)
        .expect("a successful offline backup must record its completion time");
    assert!(
        (before..=after).contains(&recorded),
        "recorded {recorded}, the backup ran from {before} to {after}"
    );
    assert_eq!(last_success(&source, BackupSource::Online), None);
}

#[tokio::test]
async fn a_cli_backup_uses_the_backup_passphrase_and_refuses_without_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let origin = dir.path().join("origin");
    seed_source_store(&origin);
    let source = dir.path().join("source");
    copy_dir(&origin, &source);

    let archive = dir.path().join("pass.hearth-backup");
    let (code, out) = hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source.as_os_str(),
        os("--output"),
        archive.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "backup create: {out}");
    let reader = hearth::backup::BackupArchive::open(&archive).expect("open archive");
    let wrapped = reader
        .manifest
        .wrapped_dek_b64
        .as_deref()
        .expect("an encrypted archive has a wrapped key");
    let params = reader
        .manifest
        .dek_wrapping_params
        .as_ref()
        .expect("an encrypted archive has wrapping parameters");
    let unwrap = |passphrase: &str| {
        hearth::backup::BackupExporter::unwrap_dek(
            wrapped,
            params,
            &secrecy::SecretString::from(passphrase.to_string()),
        )
    };
    assert!(
        unwrap(BACKUP_PASSPHRASE).is_ok(),
        "the backup passphrase must open the archive"
    );
    assert!(
        unwrap(MASTER_KEY).is_err(),
        "the master key must not open the archive"
    );

    let refused = dir.path().join("refused.hearth-backup");
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args([os("backup"), os("create"), os("--data-dir")])
        .arg(&source)
        .arg("--output")
        .arg(&refused)
        .env_remove("HEARTH_KEK")
        .env_remove("HEARTH_BACKUP_PASSPHRASE")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .output()
        .expect("run hearth");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(0),
        "a backup must not use the master key: {text}"
    );
    assert!(
        text.contains("HEARTH_BACKUP_PASSPHRASE"),
        "the refusal must name HEARTH_BACKUP_PASSPHRASE: {text}"
    );
}

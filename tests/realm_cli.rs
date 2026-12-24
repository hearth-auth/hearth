#![cfg(unix)]

use hearth_test_support::poll;

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, RealmStatus,
};
use hearth::rbac::{prelude::*, AssignRoleRequest, EmbeddedRbacEngine, Scope, Subject};
use hearth::storage::kek::StorageKek;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const KEK: [u8; 32] = [0x33; 32];
const MASTER_KEY: &str = "a11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0de";
const OPERATOR: &str = "ops@hearth.example";

struct Site {
    dir: tempfile::TempDir,
    port: u16,
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Site {
    fn new() -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let dir = tempfile::tempdir().expect("tempdir");
        Self { dir, port }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn hearth(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
        command
            .current_dir(self.dir.path())
            .env("HEARTH_MASTER_KEY", MASTER_KEY)
            .env("HEARTH_KEK", "33".repeat(32));
        command
    }

    #[track_caller]
    fn start(&self, realms: &str) -> Running {
        std::fs::write(
            self.dir.path().join("hearth.yaml"),
            format!(
                "server: {{ bind_address: \"127.0.0.1\", port: {}, trust_forwarded_proto: true, \
                 trusted_proxies: [\"127.0.0.1\"] }}\nsecurity: {{ allowed_hosts: [\"127.0.0.1\"] }}\nstorage: {{ data_dir: data }}\n\
                 oidc: {{ issuer: \"https://auth.example.com\" }}\nemail:\n  transport: smtp\n  \
                 from: auth@example.com\n  smtp: {{ host: mail.example.com, port: 587 }}\n\
                 onboarding: {{ enabled: false }}\nrealms: {realms}\n",
                self.port
            ),
        )
        .expect("write hearth.yaml");
        let log = self.dir.path().join("log");
        let out = std::fs::File::create(&log).expect("log file");
        let mut server = Running(
            self.hearth()
                .args(["serve", "--config", "hearth.yaml"])
                .stdin(Stdio::null())
                .stdout(out.try_clone().expect("clone log"))
                .stderr(out)
                .spawn()
                .expect("spawn hearth"),
        );
        poll::blocking::eventually(Duration::from_secs(60), || {
            let ended = server.0.try_wait().expect("server state");
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            assert!(ended.is_none(), "the server stopped: {ended:?}\n{text}");
            TcpStream::connect(("127.0.0.1", self.port)).map(drop)
        });
        server
    }

    fn token(&self) -> String {
        let minted = self
            .hearth()
            .args(["admin", "token", "--ttl", "10m", "--config", "hearth.yaml"])
            .args(["--user", OPERATOR])
            .output()
            .expect("run hearth admin token");
        assert!(minted.status.success(), "{minted:?}");
        String::from_utf8(minted.stdout).expect("utf-8")
    }

    fn realm_command(&self, token: &str, args: &[&str]) -> (Option<i32>, String) {
        let out = self
            .hearth()
            .arg("realm")
            .args(args)
            .arg("--url")
            .arg(format!("http://127.0.0.1:{}", self.port))
            .args(["--token-env", "HEARTH_TEST_TOKEN"])
            .env("HEARTH_TEST_TOKEN", token)
            .output()
            .expect("run hearth realm");
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }
}

type Engines = (
    Arc<EmbeddedIdentityEngine>,
    Arc<EmbeddedRbacEngine>,
    Arc<dyn AuditEngine>,
);

fn open(dir: &Path) -> Engines {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock)).with_kek(Some(KEK)),
    ) as Arc<dyn AuditEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        key_encryption_key: Some(StorageKek::new(KEK)),
        ..IdentityConfig::default()
    };
    let rbac_engine = Arc::clone(&rbac) as Arc<dyn RbacEngine>;
    let identity =
        EmbeddedIdentityEngine::with_rbac(storage, clock, config, rbac_engine, Arc::clone(&audit))
            .expect("identity");
    (Arc::new(identity), rbac, audit)
}

fn add_operator(dir: &Path) {
    let (identity, rbac, _) = open(dir);
    let system = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&system).expect("seed system realm roles");
    let role = rbac
        .get_role_by_name(&system, "realm.admin")
        .expect("read role")
        .expect("realm.admin");
    let user = identity
        .create_admin_user(&CreateUserRequest {
            email: OPERATOR.to_string(),
            display_name: "Operator".to_string(),
            ..CreateUserRequest::default()
        })
        .expect("operator");
    rbac.assign_role(
        &system,
        &AssignRoleRequest {
            subject: Subject::User(user.id().clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("grant realm.admin");
}

fn keys_of(site: &Site, realm: &str) -> Vec<String> {
    let (identity, ..) = open(&site.data());
    let realm = identity
        .get_realm_by_name(realm)
        .expect("read realm")
        .expect("a realm");
    let jwks = identity.realm_jwks(realm.id()).expect("jwks");
    jwks.keys.into_iter().map(|key| key.kid).collect()
}

#[test]
fn a_realm_is_deleted_by_a_command_once_the_file_no_longer_names_it() {
    let site = Site::new();
    drop(site.start("{ acme: {}, old: {} }"));
    add_operator(&site.data());
    let token = site.token();
    let server = site.start("{ acme: {} }");

    let (code, text) = site.realm_command(&token, &["delete", "acme"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("archived"), "{text}");
    let (code, text) = site.realm_command(&token, &["delete", "nobody"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("there is no realm 'nobody'"), "{text}");
    let (code, text) = site.realm_command(&token, &["delete", "old"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Realm 'old' is deleted"), "{text}");
    let (code, _) = site.realm_command("not-a-token", &["delete", "old"]);
    assert_eq!(code, Some(1));

    drop(server);
    let (identity, ..) = open(&site.data());
    assert_eq!(
        identity.get_realm_by_name("old").expect("read realm"),
        None,
        "the realm is gone"
    );
    let acme = identity
        .get_realm_by_name("acme")
        .expect("read realm")
        .expect("acme");
    assert_eq!(acme.status(), RealmStatus::Active);
}

#[test]
fn a_signing_key_is_rotated_exactly_once_per_command() {
    let site = Site::new();
    drop(site.start("{ acme: {} }"));
    add_operator(&site.data());
    let token = site.token();
    let first = keys_of(&site, "acme");
    assert_eq!(first.len(), 1);

    let server = site.start("{ acme: {} }");
    let (code, text) = site.realm_command(
        &token,
        &["rotate-signing-key", "acme", "--grace-period", "7d"],
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("604800 s"), "{text}");
    drop(server);
    let rotated = keys_of(&site, "acme");
    assert_eq!(rotated.len(), 2, "the old key stays valid: {rotated:?}");
    assert!(rotated.contains(&first[0]), "{rotated:?}");

    drop(site.start("{ acme: { session_ttl: 2h } }"));
    assert_eq!(keys_of(&site, "acme"), rotated, "a start rotates nothing");

    let (identity, _, audit) = open(&site.data());
    let acme = identity
        .get_realm_by_name("acme")
        .expect("read realm")
        .expect("acme");
    let events = audit
        .query(&AuditQuery {
            realm_id: acme.id().clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::RealmUpdated),
            limit: None,
            agent_id: None,
            tool: None,
        })
        .expect("audit log");
    let rotations = events.iter().filter(|event| {
        let metadata = event.metadata.as_ref();
        metadata.is_some_and(|m| m.get("action") == Some(&"rotate_signing_key".into()))
    });
    assert_eq!(rotations.count(), 1);
}

fn add_users(site: &Site, realm: &str, emails: impl Iterator<Item = String>) {
    let (identity, ..) = open(&site.data());
    let realm = identity.get_realm_by_name(realm).expect("read realm");
    let realm = realm.expect("a realm");
    for email in emails {
        let request = CreateUserRequest {
            email,
            display_name: "User".to_string(),
            ..CreateUserRequest::default()
        };
        identity.create_user(realm.id(), &request).expect("user");
    }
}

fn users_of(site: &Site, realm: &str) -> (RealmStatus, u64) {
    let (identity, ..) = open(&site.data());
    let realm = identity.get_realm_by_name(realm).expect("read realm");
    let realm = realm.expect("a realm");
    let users = identity.list_users(realm.id(), &hearth::core::PageRequest::new(0, 1));
    (realm.status(), users.expect("users").total)
}

#[test]
fn the_users_of_a_realm_move_by_a_command_once_the_realm_stands_still() {
    const MOVED: u64 = 130;
    let site = Site::new();
    drop(site.start("{ acme: {}, old: {} }"));
    add_operator(&site.data());
    add_users(
        &site,
        "old",
        (0..MOVED).map(|n| format!("u{n}@example.com")),
    );
    add_users(&site, "old", ["kim@example.com".to_string()].into_iter());
    add_users(&site, "acme", ["kim@example.com".to_string()].into_iter());
    let token = site.token();
    let command = ["move-users", "old", "--to", "acme"];

    let server = site.start("{ acme: {}, old: {} }");
    let (code, text) = site.realm_command(&token, &command);
    assert_eq!(code, Some(1), "{text}");
    for part in ["409", "in use", "/suspend"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    drop(server);
    assert_eq!(users_of(&site, "old"), (RealmStatus::Active, MOVED + 1));

    let server = site.start("{ acme: {} }");
    let (code, text) = site.realm_command(&token, &command);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("kim@example.com"), "{text}");
    let skip = [&command[..], &["--skip-existing"]].concat();
    let (code, text) = site.realm_command(&token, &skip);
    assert_eq!(code, Some(1), "one user is left: {text}");
    for part in [
        "130 users moved from 'old' to 'acme'",
        "not moved: ",
        "1 users were not moved",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let (code, text) = site.realm_command("not-a-token", &command);
    assert_eq!(code, Some(1), "{text}");
    drop(server);
    assert_eq!(users_of(&site, "old"), (RealmStatus::Archived, 1));
    assert_eq!(users_of(&site, "acme"), (RealmStatus::Active, MOVED + 1));
}

#[test]
fn the_users_of_a_realm_are_copied_by_a_command_and_stay() {
    let site = Site::new();
    drop(site.start("{ acme: {}, old: {} }"));
    add_operator(&site.data());
    add_users(&site, "old", (0..3).map(|n| format!("u{n}@example.com")));
    let token = site.token();
    let server = site.start("{ acme: {}, old: {} }");

    for _ in 0..2 {
        let (code, text) = site.realm_command(
            &token,
            &[
                "copy-users",
                "old",
                "--to",
                "acme",
                "--without-organizations",
            ],
        );
        assert_eq!(code, Some(0), "{text}");
        assert!(
            text.contains("3 users copied from 'old' to 'acme'"),
            "{text}"
        );
    }
    let (code, text) = site.realm_command(&token, &["copy-users", "old", "--to", "nobody"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("there is no realm 'nobody'"), "{text}");

    drop(server);
    assert_eq!(users_of(&site, "old"), (RealmStatus::Active, 3));
    assert_eq!(users_of(&site, "acme"), (RealmStatus::Active, 3));
}

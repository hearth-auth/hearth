#![cfg(unix)]

use hearth_test_support::poll;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::config::reconcile::deterministic_client_id;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    IdentityError, ImportClientRequest, OAuthClient, Realm, RealmStatus, UpdateClientRequest,
    UpdateRealmRequest,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::kek::StorageKek;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const KEK: [u8; 32] = [0x33; 32];
const MASTER_KEY: &str = "a11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0de";

const FIRST: &str = "  aa:
    permissions: [{ name: docs.read, display_name: Read }]
    applications:
      web:
        name: Web
        redirect_uris: [\"https://web.example.com/cb\"]
        confidential: true
        client_secret: first-secret-of-the-web-application
    protected_resources:
      - resource_uri: https://old.example.com
        display_name: Old
        scopes: [{ name: \"read:docs\", display_name: Read, permissions: [docs.read] }]
    federation:
      providers:
        corp:
          type: oidc
          issuer: https://corp.example.com
          client_id: hearth
          client_secret: corp-secret
          authorization_endpoint: https://corp.example.com/auth
          token_endpoint: https://corp.example.com/token
          jwks_uri: https://corp.example.com/jwks
  zz: {}
";

const SECOND: &str = "  aa:
    permissions: [{ name: docs.read, display_name: Read }]
    session_ttl: 2h
    applications:
      web:
        name: Web Two
        redirect_uris: [\"https://web.example.com/cb\"]
        confidential: true
        client_secret: first-secret-of-the-web-application
    protected_resources:
      - resource_uri: https://new.example.com
        display_name: New
        scopes: [{ name: \"read:docs\", display_name: Read, permissions: [docs.read] }]
    federation:
      providers: {}
  zz:
    applications:
      late:
        name: Late
        redirect_uris: [\"https://late.example.com/cb\"]
";

struct Site {
    dir: tempfile::TempDir,
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    #[track_caller]
    fn wait_for_port(&mut self, site: &Site, port: u16) {
        poll::blocking::eventually(Duration::from_secs(60), || {
            let ended = self.0.try_wait().expect("server state");
            let text = site.log();
            assert!(ended.is_none(), "the server stopped: {ended:?}\n{text}");
            TcpStream::connect(("127.0.0.1", port)).map(drop)
        });
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}

impl Site {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    fn command(&self, args: &[&str], port: u16, realms: &str) -> Command {
        let file = self.dir.path().join("hearth.yaml");
        std::fs::write(
            &file,
            format!(
                "server:\n  bind_address: \"127.0.0.1\"\n  port: {port}\n  default_realm: aa\n  \
                 trust_forwarded_proto: true\n  trusted_proxies: [\"127.0.0.1\"]\nstorage:\n  \
                 data_dir: \"{}\"\noidc:\n  issuer: \"https://auth.example.com\"\nemail:\n  \
                 transport: smtp\n  from: \"auth@example.com\"\n  smtp:\n    host: \
                 \"mail.example.com\"\n    port: 587\nonboarding:\n  enabled: false\nrealms:\n\
                 {realms}",
                self.data().display()
            ),
        )
        .expect("write hearth.yaml");
        let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
        command
            .args(args)
            .arg(file)
            .current_dir(self.dir.path())
            .env("HEARTH_MASTER_KEY", MASTER_KEY)
            .env("HEARTH_KEK", "33".repeat(32));
        command
    }

    #[track_caller]
    fn starts_with(&self, realms: &str) {
        drop(self.start(realms));
    }

    #[track_caller]
    fn start(&self, realms: &str) -> Running {
        let port = free_port();
        let mut server = self.spawn(port, realms);
        server.wait_for_port(self, port);
        server
    }

    fn spawn(&self, port: u16, realms: &str) -> Running {
        let out = std::fs::File::create(self.dir.path().join("log")).expect("log file");
        Running(
            self.command(&["serve", "--config"], port, realms)
                .stdout(out.try_clone().expect("clone log"))
                .stderr(out)
                .spawn()
                .expect("spawn hearth"),
        )
    }

    fn output(&self, args: &[&str], realms: &str) -> (Option<i32>, String) {
        let out = self
            .command(args, 1, realms)
            .stdin(Stdio::null())
            .output()
            .expect("run hearth");
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    fn file(&self) -> std::path::PathBuf {
        self.dir.path().join("hearth.yaml")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).expect("read log")
    }

    fn rewrite(&self, change: impl Fn(&str) -> String) {
        let yaml = std::fs::read_to_string(self.file()).expect("read hearth.yaml");
        let changed = change(&yaml);
        assert_ne!(changed, yaml, "the edit must change the file");
        std::fs::write(self.file(), changed).expect("edit hearth.yaml");
    }

    fn reload(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["config", "reload", "--config"])
            .arg(self.file())
            .current_dir(self.dir.path())
            .env("HEARTH_KEK", "33".repeat(32))
            .output()
            .expect("run hearth config reload")
    }

    fn get(&self, path: &str) -> String {
        let yaml = std::fs::read_to_string(self.file()).expect("read hearth.yaml");
        let port = yaml
            .split("  port: ")
            .nth(1)
            .and_then(|rest| rest.lines().next());
        let address = format!("127.0.0.1:{}", port.expect("a port"));
        let mut stream = TcpStream::connect(&address).expect("connect");
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: auth.example.com\r\nConnection: close\r\n\r\n"
        )
        .expect("ask");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("read the answer");
        answer
    }

    fn open(&self) -> Arc<dyn IdentityEngine> {
        open(&self.data()).1
    }
}

fn open(dir: &Path) -> (Arc<dyn StorageEngine>, Arc<dyn IdentityEngine>) {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock)).with_kek(Some(KEK)),
    ) as Arc<dyn AuditEngine>;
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
                key_encryption_key: Some(StorageKek::new(KEK)),
                ..IdentityConfig::default()
            },
            rbac,
            audit,
        )
        .expect("identity"),
    );
    (storage, identity)
}

fn realm(engine: &dyn IdentityEngine, name: &str) -> Realm {
    engine
        .get_realm_by_name(name)
        .expect("read realm")
        .unwrap_or_else(|| panic!("realm {name}"))
}

fn app(engine: &dyn IdentityEngine, name: &str, key: &str) -> Option<OAuthClient> {
    engine
        .get_client(
            realm(engine, name).id(),
            &deterministic_client_id(name, key),
        )
        .expect("read application")
}

fn app_of(site: &Site, name: &str, key: &str) -> bool {
    app(site.open().as_ref(), name, key).is_some()
}

fn set_status(engine: &dyn IdentityEngine, name: &str, status: RealmStatus) {
    engine
        .update_realm(
            realm(engine, name).id(),
            &UpdateRealmRequest {
                status: Some(status),
                ..Default::default()
            },
        )
        .expect("set realm status");
}

#[test]
fn a_suspended_realm_takes_everything_from_the_file() {
    let site = Site::new();
    site.starts_with(FIRST);
    set_status(site.open().as_ref(), "aa", RealmStatus::Suspended);

    site.starts_with(SECOND);

    let engine = site.open();
    let aa = realm(engine.as_ref(), "aa");
    assert_eq!(aa.status(), RealmStatus::Suspended, "it stays suspended");
    assert_eq!(aa.config().session_ttl_micros, Some(7_200_000_000));
    let web = app(engine.as_ref(), "aa", "web").expect("web");
    assert_eq!(web.client_name(), "Web Two");
    let resources: Vec<String> = engine
        .list_protected_resources(aa.id())
        .expect("resources")
        .iter()
        .map(|r| r.display_name.clone())
        .collect();
    assert_eq!(resources, ["New"]);
    let offered = engine.list_idps(aa.id()).expect("providers");
    assert!(offered.is_empty(), "{offered:?}");
    assert!(app(engine.as_ref(), "zz", "late").is_some());
}

#[test]
fn a_realm_stuck_in_its_deletion_is_skipped() {
    let site = Site::new();
    site.starts_with(FIRST);
    set_status(site.open().as_ref(), "aa", RealmStatus::DeletingInProgress);

    site.starts_with(SECOND);

    let engine = site.open();
    let web = app(engine.as_ref(), "aa", "web").expect("web");
    assert_eq!(web.client_name(), "Web", "the stuck realm is left alone");
    assert!(app(engine.as_ref(), "zz", "late").is_some());
}

#[test]
fn a_declared_realm_that_was_just_deleted_does_not_stop_the_start() {
    let site = Site::new();
    site.starts_with(FIRST);
    {
        let engine = site.open();
        set_status(engine.as_ref(), "aa", RealmStatus::Archived);
        engine
            .delete_realm(realm(engine.as_ref(), "aa").id())
            .expect("delete realm");
    }

    site.starts_with(SECOND);

    let engine = site.open();
    assert!(engine.get_realm_by_name("aa").expect("read").is_none());
    assert!(app(engine.as_ref(), "zz", "late").is_some());
}

#[test]
fn one_message_names_every_realm_that_failed_and_the_others_take_the_file() {
    let site = Site::new();
    let app = |key: &str| {
        format!(
            "    applications:\n      {key}:\n        name: {key}\n        redirect_uris: \
             [\"https://{key}.example.com/cb\"]\n"
        )
    };
    let two = format!("  aa:\n{}  bb:\n{}", app("one"), app("two"));
    site.starts_with(&two);
    {
        let (storage, engine) = open(&site.data());
        for name in ["aa", "bb"] {
            let id = realm(engine.as_ref(), name).id().clone();
            for entry in storage.scan(&id, b"", &[0xff; 8]).expect("scan realm") {
                if entry.key.starts_with(b"oauth:client:") {
                    storage
                        .put(&id, &entry.key, b"damaged")
                        .expect("damage application");
                }
            }
        }
    }

    let file = format!("{two}  cc:\n{}metrics: {{ enabled: true }}\n", app("three"));
    let running = site.start(&file);

    assert!(site.get("/readyz").contains("\"config\":\"not_applied\""));
    let metrics = site.get("/metrics");
    assert!(metrics.contains("hearth_config_not_applied 1"), "{metrics}");
    let text = site.log();
    let message = text
        .lines()
        .find(|line| line.contains("hearth.yaml could not be applied:"))
        .unwrap_or_else(|| panic!("no message in {text}"));
    assert!(
        message.contains("realm 'aa', applications.one"),
        "{message}"
    );
    assert!(
        message.contains("realm 'bb', applications.two"),
        "{message}"
    );
    let reload = site.reload();
    let said = String::from_utf8_lossy(&reload.stderr).into_owned();
    assert_eq!(reload.status.code(), Some(1), "{said}");
    assert!(said.contains("realm 'bb', applications.two"), "{said}");

    site.rewrite(|yaml| {
        yaml.replace(&two, "")
            .replace("default_realm: aa", "default_realm: cc")
    });
    let reload = site.reload();
    assert_eq!(reload.status.code(), Some(0), "{reload:?}");
    assert!(!site.get("/readyz").contains("not_applied"));
    assert!(site.get("/metrics").contains("hearth_config_not_applied 0"));
    drop(running);
    assert!(app_of(&site, "cc", "three"), "the third realm is there");
}

#[test]
fn a_file_that_the_check_refuses_changes_nothing() {
    let site = Site::new();
    let faulty = "  aa:\n    roles: [{ name: \"a b\" }]\n  new: {}\n";
    let running = site.start("  aa: {}\n  zz: {}\n");
    let unchanged = |site: &Site| {
        let engine = site.open();
        assert_eq!(realm(engine.as_ref(), "zz").status(), RealmStatus::Active);
        assert!(engine.get_realm_by_name("new").expect("read").is_none());
    };

    site.rewrite(|yaml| yaml.replace("  aa: {}\n  zz: {}\n", faulty));
    let reload = site.reload();
    assert_eq!(reload.status.code(), Some(1), "{reload:?}");
    let kill = Command::new("kill")
        .args(["-HUP", &running.0.id().to_string()])
        .status()
        .expect("run kill");
    assert!(kill.success());
    poll::blocking::eventually(Duration::from_secs(20), || {
        let log = site.log();
        let refused = log.contains("hearth.yaml was not loaded; the earlier settings stay");
        refused.then_some(()).ok_or(log)
    });
    assert!(!site.get("/readyz").contains("not_applied"));
    drop(running);
    unchanged(&site);

    let (code, text) = site.output(&["serve", "--config"], faulty);
    assert_eq!(code, Some(1), "{text}");
    unchanged(&site);
}

#[test]
fn a_realms_key_with_nothing_behind_it_leaves_every_realm_on() {
    let site = Site::new();
    let realms = "  aa: {}\n  zz: {}\n";
    let running = site.start(realms);
    site.rewrite(|yaml| {
        yaml.replace(realms, "")
            .replace("  default_realm: aa\n", "")
    });

    let reload = site.reload();

    assert_eq!(reload.status.code(), Some(0), "{reload:?}");
    drop(running);
    let engine = site.open();
    for name in ["aa", "zz"] {
        assert_eq!(realm(engine.as_ref(), name).status(), RealmStatus::Active);
    }
}

#[test]
fn the_check_refuses_an_application_without_grant_types_before_a_write() {
    let site = Site::new();
    let realms = "  aa:
    applications:
      web:
        name: Web
        redirect_uris: [\"https://web.example.com/cb\"]
        grant_types: []
";
    for args in [&["config", "validate"][..], &["serve", "--config"][..]] {
        let (code, text) = site.output(args, realms);
        assert_eq!(code, Some(1), "{text}");
        assert!(
            text.contains("realms.aa.applications.web") && text.contains("grant_types"),
            "{text}"
        );
    }
    assert!(!site.data().exists(), "nothing was written");
}

#[test]
fn the_check_refuses_a_reserved_realm_name() {
    let site = Site::new();
    for (realms, field, reason) in [
        ("  aa: {}\n  login: {}\n", "realms.login", "reserved"),
        ("  aa: {}\n  users: {}\n", "realms.users", "reserved"),
    ] {
        let (code, text) = site.output(&["config", "validate"], realms);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains(field) && text.contains(reason), "{text}");
    }
}

#[test]
fn an_application_whose_change_was_refused_belongs_to_the_file_all_the_same() {
    let site = Site::new();
    site.starts_with("  aa: {}\n");
    {
        let engine = site.open();
        engine
            .import_client(
                realm(engine.as_ref(), "aa").id(),
                &ImportClientRequest {
                    id: Some(deterministic_client_id("aa", "web")),
                    client_name: "Web".to_string(),
                    redirect_uris: vec!["https://web.example.com/cb".to_string()],
                    client_secret: Some("a-secret-from-the-console".to_string()),
                    ..Default::default()
                },
            )
            .expect("import application");
    }

    site.starts_with(&FIRST.replace(
        "        confidential: true\n        client_secret: first-secret-of-the-web-application\n",
        "",
    ));

    let engine = site.open();
    let aa = realm(engine.as_ref(), "aa").id().clone();
    let id = deterministic_client_id("aa", "web");
    let web = app(engine.as_ref(), "aa", "web").expect("web");
    assert!(!web.is_public(), "the last credential stays");
    let rename = UpdateClientRequest {
        client_name: Some("Mine".to_string()),
        ..Default::default()
    };
    let refused = engine.update_client(&aa, &id, &rename);
    assert!(
        matches!(refused, Err(IdentityError::YamlManagedResource { .. })),
        "{refused:?}"
    );
    let refused = engine.delete_client(&aa, &id);
    assert!(
        matches!(refused, Err(IdentityError::YamlManagedResource { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_reload_names_the_changed_settings_that_need_a_restart() {
    let site = Site::new();
    let file = site.dir.path().join("hearth.yaml");
    let running = site.start(FIRST);
    let before = std::fs::read_to_string(&file).expect("read hearth.yaml");
    std::fs::write(
        &file,
        before
            .replace("name: Web\n", "name: Web Two\n")
            .replace("default_realm: aa\n", "default_realm: zz\n")
            + "token:\n  access_token_ttl: 5m\n",
    )
    .expect("edit hearth.yaml");

    let reload = site.reload();
    assert!(reload.status.success(), "{reload:?}");
    let line = String::from_utf8_lossy(&reload.stdout).into_owned();
    assert!(line.contains("hearth.yaml is applied"), "{line}");
    assert!(site.log().contains("are NOT in force"));
    assert!(
        line.contains("server.default_realm, token.access_token_ttl"),
        "{line}"
    );
    assert!(!line.contains("applications"), "{line}");
    drop(running);
    let web = app(site.open().as_ref(), "aa", "web").expect("web");
    assert_eq!(web.client_name(), "Web Two");
}

#[test]
fn a_reload_with_a_realm_move_changes_nothing_and_the_next_start_moves() {
    let site = Site::new();
    let port = free_port();
    let mut server = site.spawn(port, "  aa: {}\n  old: {}\n");
    let user = CreateUserRequest {
        email: "kim@example.com".into(),
        display_name: "Kim".into(),
        ..Default::default()
    };
    server.wait_for_port(&site, port);
    drop(server);
    let kim = {
        let engine = site.open();
        engine
            .create_user(realm(engine.as_ref(), "old").id(), &user)
            .expect("create user")
    };

    server = site.spawn(port, "  aa: {}\n  old: {}\n");
    server.wait_for_port(&site, port);
    let moved = "  aa: {}\n  newer:\n    migrate_from: old\n";
    let (code, text) = site.output(&["config", "validate"], moved);
    assert_eq!(code, Some(0), "{text}");
    let pid = i32::try_from(server.0.id()).expect("pid");
    assert!(Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("kill -HUP")
        .success());
    poll::blocking::eventually(Duration::from_secs(20), || {
        let text = site.log();
        if text.contains("a reload does not move or copy the users of a realm") {
            Ok(())
        } else {
            Err(text)
        }
    });
    drop(server);
    {
        let engine = site.open();
        assert_eq!(
            realm(engine.as_ref(), "old").status(),
            RealmStatus::Active,
            "the source realm still signs its users in"
        );
        assert!(engine.get_realm_by_name("newer").expect("read").is_none());
    }

    site.starts_with(moved);

    let engine = site.open();
    let new = realm(engine.as_ref(), "newer");
    assert!(engine
        .get_user(new.id(), kim.id())
        .expect("read user")
        .is_some());
}

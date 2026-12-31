use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use crate::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions, CrossRealmMigrationError,
    CrossRealmMigrationReport,
};
use crate::identity::types::{RealmRestoreStart, RestoreRunId};
use crate::identity::{
    AgentOwner, ConsentGrant, ConsentKey, ConsentSurface, CreateAgentRequest,
    CreateOrganizationRequest, OrganizationRole, RegisterClientRequest,
};
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine, GroupId,
    GroupMember, Permission, RbacEngine, RoleId, RoleScopeKind, Scope, Subject, UpdateRoleRequest,
    UserPermissionGrant,
};
use crate::storage::{ScanEntry, StorageError};

mod rounds;

type Planted = (usize, RealmId, Vec<u8>, Vec<u8>);

pub(super) struct FailingWrites {
    inner: EmbeddedStorageEngine,
    pub(super) writes: AtomicUsize,
    fail_from: AtomicUsize,
    only_one: AtomicBool,
    planted: std::sync::Mutex<Option<Planted>>,
}

impl FailingWrites {
    pub(super) fn arm(&self, fail_from: usize, only_one: bool) {
        self.writes.store(0, Ordering::SeqCst);
        self.fail_from.store(fail_from, Ordering::SeqCst);
        self.only_one.store(only_one, Ordering::SeqCst);
    }

    fn write(&self) -> Result<(), StorageError> {
        let number = self.writes.fetch_add(1, Ordering::SeqCst);
        let planted = self.planted.lock().expect("planted").clone();
        if let Some((_, realm, key, value)) = planted.filter(|(at, ..)| *at == number) {
            self.inner.put(&realm, &key, &value)?;
        }
        let first = self.fail_from.load(Ordering::SeqCst);
        if number == first || (number > first && !self.only_one.load(Ordering::SeqCst)) {
            return Err(StorageError::Io(std::io::Error::other("test: disk error")));
        }
        Ok(())
    }
}

impl StorageEngine for FailingWrites {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm, start, end)
    }

    fn put_batch(
        &self,
        realm: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put_batch(realm, entries)
    }

    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.write()?;
        self.inner.write_batch(realm, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

pub(super) struct Portal {
    _dir: tempfile::TempDir,
    pub(super) storage: Arc<FailingWrites>,
    pub(super) engine: Arc<EmbeddedIdentityEngine>,
    pub(super) rbac: Arc<dyn RbacEngine>,
    source: RealmId,
    destination: RealmId,
    other: RealmId,
    user: UserId,
}

pub(super) const NEVER: usize = usize::MAX;

impl Portal {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(FailingWrites {
            inner: EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
            writes: AtomicUsize::new(0),
            fail_from: AtomicUsize::new(NEVER),
            only_one: AtomicBool::new(false),
            planted: std::sync::Mutex::new(None),
        });
        let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let engine = EmbeddedIdentityEngine::with_rbac(
            shared,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac),
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        let [source, destination, other] =
            ["old-portal", "new-portal", "other-portal"].map(|name| {
                let request = CreateRealmRequest {
                    name: name.to_string(),
                    config: None,
                };
                let realm = engine.create_realm(&request).expect("realm").id().clone();
                let role = CreateRoleRequest {
                    name: "billing".to_string(),
                    ..Default::default()
                };
                rbac.create_role(&realm, &role).expect("role");
                let org = CreateOrganizationRequest {
                    name: "Acme".to_string(),
                    slug: "acme".to_string(),
                    ..Default::default()
                };
                engine.create_organization(&realm, &org).expect("org");
                realm
            });
        let request = CreateUserRequest {
            email: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
            ..Default::default()
        };
        let user = engine
            .create_user(&source, &request)
            .expect("user")
            .id()
            .clone();
        let org = engine
            .get_organization_by_slug(&source, "acme")
            .expect("read")
            .expect("org");
        engine
            .add_member(&source, org.id(), &user, OrganizationRole::Member)
            .expect("member");
        let role = rbac
            .get_role_by_name(&source, "billing")
            .expect("read")
            .expect("role");
        let assignment = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        };
        rbac.assign_role(&source, &assignment).expect("assign");
        Self {
            _dir: dir,
            storage,
            engine: Arc::new(engine),
            rbac,
            source,
            destination,
            other,
            user,
        }
    }

    fn move_to(
        &self,
        destination: &RealmId,
    ) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
        self.migrate(destination, true)
    }

    fn migrate(
        &self,
        destination: &RealmId,
        move_semantics: bool,
    ) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
        if move_semantics {
            self.set_source(RealmStatus::Suspended);
        }
        let report = self.round(destination, move_semantics, None);
        if move_semantics {
            self.set_source(RealmStatus::Active);
        }
        report
    }

    fn set_source(&self, status: RealmStatus) {
        let storage = &self.storage;
        let (writes, first) = (&storage.writes, &storage.fail_from);
        let before = (
            writes.load(Ordering::SeqCst),
            first.swap(NEVER, Ordering::SeqCst),
        );
        let change = crate::identity::UpdateRealmRequest {
            status: Some(status),
            ..Default::default()
        };
        let changed = self.engine.update_realm(&self.source, &change);
        changed.expect("change the status");
        writes.store(before.0, Ordering::SeqCst);
        first.store(before.1, Ordering::SeqCst);
    }

    fn round(
        &self,
        destination: &RealmId,
        move_semantics: bool,
        after: Option<UserId>,
    ) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
        execute_cross_realm_migration(
            self.engine.as_ref(),
            self.rbac.as_ref(),
            self.storage.as_ref(),
            &self.source,
            destination,
            "old-portal",
            &CrossRealmMigrateOptions {
                move_semantics,
                after,
                limit: 1,
                ..CrossRealmMigrateOptions::default()
            },
        )
    }

    fn with_every_access() -> Self {
        let portal = Self::new();
        for access in ALL_ACCESS {
            portal.define(&portal.source, access, "docs.read");
            portal.define(&portal.destination, access, "docs.read");
            portal.give(access);
        }
        portal.set_password("first-Password-1!");
        let (engine, source, user) = (&portal.engine, &portal.source, &portal.user);
        let pending = engine.enroll_totp(source, user).expect("enroll");
        let secret = data_encoding::BASE32_NOPAD.decode(pending.secret_base32.as_bytes());
        let code = crate::identity::totp::compute_totp(&secret.expect("secret"), 0);
        engine
            .verify_totp_enrollment(source, user, &code)
            .expect("enrolled");
        portal
    }

    fn set_password(&self, password: &str) {
        let password = CleartextPassword::from_string(password.to_string());
        self.engine
            .set_password(&self.source, &self.user, &password)
            .expect("set password");
    }

    fn password_works(&self, password: &str) -> bool {
        let password = CleartextPassword::from_string(password.to_string());
        self.engine
            .verify_password(&self.destination, &self.user, &password)
            .expect("verify")
    }

    fn arrived(&self) -> bool {
        let user = self.engine.get_user(&self.destination, &self.user);
        user.expect("read").is_some()
    }

    fn destination_rows(&self) -> Vec<(String, Vec<u8>)> {
        let rows = self.storage.scan(&self.destination, &[], &[0xff]);
        let rows = rows.expect("scan").into_iter().map(|row| {
            let key = String::from_utf8_lossy(&row.key).into_owned();
            (key, row.value)
        });
        let of_the_realm = [
            "audit:",
            "mfa:dek:",
            "usr:srch:ob:",
            "rba:rights",
            "rba:role_use:",
            "rba:group_use:",
            "org:id:",
        ];
        rows.filter(|(key, _)| !of_the_realm.iter().any(|prefix| key.starts_with(prefix)))
            .collect()
    }

    fn progress_key(&self) -> Vec<u8> {
        let run = format!("old-portal:{}:move", self.destination.as_uuid());
        keys::config_migration_progress_key(&run, &self.user)
    }

    fn is_complete_in(&self, realm: &RealmId) -> bool {
        let user = self.engine.get_user(realm, &self.user).expect("read user");
        let roles = self.rbac.list_user_assignments(realm, &self.user);
        let orgs = self
            .engine
            .list_user_organizations(realm, &self.user, None, 10)
            .expect("read memberships");
        user.is_some() && roles.expect("read roles").len() == 1 && orgs.items.len() == 1
    }
}

#[test]
fn a_move_with_failed_writes_never_loses_a_role_or_a_membership() {
    for only_one in [true, false] {
        let mut failed_runs = 0;
        for write in 0.. {
            let portal = Portal::new();
            portal.storage.arm(write, only_one);
            let first = portal.move_to(&portal.destination);
            let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
            portal.storage.arm(NEVER, true);
            let when = format!("only one {only_one}, write {write}: {first:?}");

            let moved = portal.is_complete_in(&portal.destination);
            assert!(moved || portal.is_complete_in(&portal.source), "{when}");
            if let Ok(report) = &first {
                assert_eq!(report.failed_users.len() as u64, report.failed, "{when}");
                if report.failed > 0 {
                    failed_runs += 1;
                    let id = portal.user.as_uuid().to_string();
                    assert!(report.failed_users[0].starts_with(&id), "{when}");
                } else {
                    assert!(moved, "{when}");
                }
            }

            let second = portal.move_to(&portal.destination).expect("no conflict");
            assert_eq!(second.failed, 0, "{when}, then {second:?}");
            assert!(portal.is_complete_in(&portal.destination), "{when}");
            let left = portal.engine.get_user(&portal.source, &portal.user);
            assert_eq!(left.expect("read"), None, "{when}");
            if !reached {
                break;
            }
        }
        assert!(failed_runs > 5, "only {failed_runs} runs failed");
    }
}

#[test]
fn an_unfinished_move_refuses_another_destination_and_changes_nothing() {
    let mut refused = 0;
    for write in 0.. {
        let portal = Portal::new();
        portal.storage.arm(write, false);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let source = portal.is_complete_in(&portal.source);

        match portal.move_to(&portal.other) {
            Ok(report) if source && report.migrated == 1 => {
                assert!(!portal.arrived(), "{when}");
                assert_eq!(report.migrated, 1, "{when}");
                assert!(portal.is_complete_in(&portal.other), "{when}");
                continue;
            }
            Ok(report) if report.migrated == 0 && !source => {
                assert!(portal.is_complete_in(&portal.destination), "{when}");
                continue;
            }
            Err(error @ CrossRealmMigrationError::OtherDestination { .. }) => {
                refused += 1;
                let text = error.to_string();
                for name in ["old-portal", "new-portal", "other-portal"] {
                    assert!(text.contains(name), "{text}");
                }
            }
            result => panic!("{when}: {result:?}"),
        }

        assert_eq!(portal.is_complete_in(&portal.source), source, "{when}");
        let taken = portal.engine.get_user(&portal.other, &portal.user);
        assert_eq!(taken.expect("read"), None, "{when}");
        portal.move_to(&portal.destination).expect("put back");
        assert!(portal.is_complete_in(&portal.destination), "{when}");
    }
    assert!(refused > 5, "only {refused} moves were refused");
}

#[test]
fn each_destination_gets_the_users_of_the_source() {
    let portal = Portal::new();
    let first = portal.migrate(&portal.destination, false).expect("copy");
    assert_eq!(first.migrated, 1);

    let again = portal.migrate(&portal.destination, false).expect("again");
    assert_eq!((again.migrated, again.skipped), (1, 0));

    let second = portal.migrate(&portal.other, false).expect("second copy");
    assert_eq!(second.migrated, 1);
    assert!(portal.is_complete_in(&portal.other));
    assert!(portal.is_complete_in(&portal.source));
}

#[test]
fn a_finished_copy_is_not_a_finished_move() {
    let portal = Portal::new();
    portal.migrate(&portal.destination, false).expect("copy");

    let result = portal.move_to(&portal.destination);

    assert!(
        matches!(&result, Err(CrossRealmMigrationError::Conflict(e)) if e.emails.len() == 1),
        "{result:?}"
    );
    assert!(portal.is_complete_in(&portal.source));
}

#[test]
fn a_migration_that_an_older_version_finished_is_not_run_again() {
    let portal = Portal::new();
    portal.migrate(&portal.destination, false).expect("copy");
    let system = keys::system_realm_id();
    let markers = b"config:migration:".to_vec();
    let rows = portal
        .storage
        .scan(&system, &markers, &keys::prefix_end(&markers))
        .expect("markers");
    for row in rows {
        portal.storage.delete(&system, &row.key).expect("delete");
    }
    let user = portal.user.as_uuid();
    for old in [
        format!("config:migration:progress:old-portal:{user}"),
        "config:migration:completed:old-portal".to_string(),
    ] {
        portal
            .storage
            .put(&system, old.as_bytes(), b"done")
            .expect("old marker");
    }

    let same = portal.migrate(&portal.destination, false).expect("same");
    assert_eq!((same.migrated, same.skipped), (1, 0));

    let other = portal.migrate(&portal.other, false).expect("other");
    assert_eq!((other.migrated, other.skipped), (1, 0));
    assert!(portal.is_complete_in(&portal.other));
}

#[test]
fn a_source_that_cannot_be_listed_is_a_failed_move_that_runs_again() {
    let portal = Portal::new();
    let broken = keys::encode_user_id(&UserId::generate());
    portal
        .storage
        .put(&portal.source, &broken, b"not a user")
        .expect("put");

    let refused = portal.move_to(&portal.destination);

    let refused = refused.expect_err("the users cannot be read").to_string();
    assert!(refused.contains("cannot be moved or copied"), "{refused}");
    portal
        .storage
        .delete(&portal.source, &broken)
        .expect("delete");
    let report = portal.move_to(&portal.destination).expect("report");
    assert_eq!((report.migrated, report.failed), (1, 0), "{report:?}");
}

#[test]
fn a_move_out_of_an_archived_realm_keeps_that_it_was_suspended() {
    let portal = Portal::new();
    portal.set_source(RealmStatus::Suspended);
    portal.set_source(RealmStatus::Archived);
    let report = portal.round(&portal.destination, true, None);
    assert_eq!(report.expect("move").migrated, 1);
    let source = portal.engine.get_realm(&portal.source).expect("get");
    assert!(source.expect("realm").suspended_before_archive());
}

#[test]
fn a_move_waits_for_a_restore_that_is_not_finished() {
    for half_source in [true, false] {
        let mut portal = Portal::new();
        let restore = RealmRestoreStart {
            run: RestoreRunId::generate(),
            archive: "a".to_string(),
            status: RealmStatus::Active,
            suspended_before_archive: false,
            created_at: None,
        };
        let request = CreateRealmRequest {
            name: "half".to_string(),
            config: None,
        };
        let half = portal
            .engine
            .import_realm(&request, None, None, Some(&restore))
            .expect("begin the restore")
            .id()
            .clone();
        if half_source {
            portal.source = half.clone();
        } else {
            portal.destination = half.clone();
        }

        let refused = portal.migrate(&portal.destination, false);

        let refused = refused.expect_err("the restore is not finished");
        assert!(refused.to_string().contains("'half'"), "{refused}");
        portal
            .engine
            .finish_realm_restore(&half, restore.run)
            .expect("finish the restore");
        let report = portal.migrate(&portal.destination, false).expect("report");
        assert!(
            !report.failed_users.concat().contains("restore"),
            "{report:?}"
        );
        assert_eq!(report.failed, 0, "{report:?}");
    }
}

#[test]
fn a_move_names_the_agents_and_provider_links_that_it_does_not_copy() {
    for has_password in [false, true] {
        let portal = Portal::new();
        let (engine, source, user) = (&portal.engine, &portal.source, &portal.user);
        if has_password {
            let password = CleartextPassword::from_string("Correct-Horse-Battery-9!".to_string());
            engine.set_password(source, user, &password).expect("set");
        }
        let idp = corporate_provider(source);
        engine.register_idp(&idp).expect("provider");
        engine
            .link_external_identity(source, user, &idp.id, &idp.issuer, "external-1")
            .expect("link");
        let agent = CreateAgentRequest {
            display_name: "Report bot".to_string(),
            description: None,
            owner: AgentOwner::User(user.clone()),
            capabilities: Vec::new(),
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        engine.create_agent(source, &agent, None).expect("agent");
        engine
            .set_scim_external_id(source, user, "directory-1")
            .expect("directory id");
        let client = engine
            .register_client(
                source,
                &RegisterClientRequest {
                    client_name: "Shop".to_string(),
                    redirect_uris: vec!["https://shop.example.com/cb".to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    ..Default::default()
                },
            )
            .expect("client");
        let grant = ConsentGrant {
            key: ConsentKey {
                user_id: user.clone(),
                client_id: client.client_id().clone(),
                org_id: None,
                resource: None,
            },
            scopes: vec!["openid".to_string()],
            via: ConsentSurface::Web,
        };
        engine.grant_consent(source, &grant).expect("consent");

        let report = portal.move_to(&portal.destination).expect("move");

        assert_eq!(report.migrated, 1, "{report:?}");
        let notes = &report.not_copied;
        let id = user.as_uuid().to_string();
        assert!(notes.iter().all(|note| note.contains(&id)), "{notes:?}");
        let named = |words: &[&str]| {
            let all = |note: &&String| words.iter().all(|word| note.contains(word));
            notes.iter().filter(all).count()
        };
        assert_eq!(named(&["'corporate'", "link the account again"]), 1);
        assert_eq!(named(&["'Report bot'", "create it again"]), 1);
        assert_eq!(named(&["user directory", "send the user again"]), 1);
        assert_eq!(
            named(&["consent for 1 application", "asks for the consent again"]),
            1
        );
        let only_provider = usize::from(!has_password);
        assert_eq!(named(&["no password", "'corporate'"]), only_provider);
        assert_eq!(notes.len(), 4 + only_provider, "{notes:?}");
        assert!(!notes.concat().contains("alice@example.com"), "{notes:?}");
    }
}

fn corporate_provider(realm: &RealmId) -> IdpConfig {
    let now = Timestamp::from_micros(1_000_000);
    IdpConfig {
        id: crate::core::IdpId::generate(),
        realm_id: realm.clone(),
        name: "corporate".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Corporate".to_string(),
        issuer: "https://idp.example.com".to_string(),
        disabled: false,
        authorization_endpoint: "https://idp.example.com/authorize".to_string(),
        token_endpoint: "https://idp.example.com/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example.com/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "hearth".to_string(),
        client_secret: FederationSecret::new("secret".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: 60,
        want_assertions_signed: false,
        trust_asserted_email: false,
        allow_new_users: true,
        portal_sign_in: true,
        sign_authn_requests: false,
        apple: None,
        created_at: now,
        updated_at: now,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    RealmRole,
    OrganizationRole,
    AdditionalRole,
    Group,
    Permission,
}

const ALL_ACCESS: [Access; 5] = [
    Access::RealmRole,
    Access::OrganizationRole,
    Access::AdditionalRole,
    Access::Group,
    Access::Permission,
];

impl Access {
    fn name(self) -> &'static str {
        match self {
            Self::RealmRole => "auditor",
            Self::OrganizationRole => "reviewer",
            Self::AdditionalRole => "planner",
            Self::Group => "staff",
            Self::Permission => "docs.direct",
        }
    }
}

fn permission(name: &str) -> Permission {
    Permission::new(name).expect("permission")
}

impl Portal {
    fn acme(&self, realm: &RealmId) -> OrganizationId {
        let org = self.engine.get_organization_by_slug(realm, "acme");
        org.expect("read").expect("org").id().clone()
    }

    fn role(&self, realm: &RealmId, name: &str, gives: &str) -> RoleId {
        let request = CreateRoleRequest {
            name: name.to_string(),
            permissions: vec![permission(gives)],
            scope_kind: RoleScopeKind::Any,
            ..Default::default()
        };
        self.rbac.create_role(realm, &request).expect("role").id
    }

    fn assign(&self, realm: &RealmId, subject: Subject, role_id: RoleId, scope: Scope) {
        let request = AssignRoleRequest {
            subject,
            role_id,
            scope,
            assigned_by: None,
        };
        self.rbac.assign_role(realm, &request).expect("assign");
    }

    fn define(&self, realm: &RealmId, access: Access, gives: &str) {
        match access {
            Access::RealmRole | Access::OrganizationRole | Access::AdditionalRole => {
                self.role(realm, access.name(), gives);
            }
            Access::Group => {
                let role = self.role(realm, "staff-role", gives);
                let group = CreateGroupRequest {
                    name: "Staff".to_string(),
                    slug: "staff".to_string(),
                    description: None,
                };
                let group = self.rbac.create_group(realm, &group).expect("group");
                self.assign(realm, Subject::Group(group.id), role, Scope::Realm);
            }
            Access::Permission => self
                .rbac
                .reconcile_permissions(realm, &[access.name().to_string()])
                .expect("permission"),
        }
    }

    fn group(&self, realm: &RealmId) -> Option<GroupId> {
        let page = crate::core::PageRequest::new(0, 100);
        let groups = self.rbac.list_groups(realm, &page).expect("groups").items;
        groups.into_iter().find(|g| g.slug == "staff").map(|g| g.id)
    }

    fn give(&self, access: Access) {
        let (realm, user) = (&self.source, Subject::User(self.user.clone()));
        let role = || {
            let role = self.rbac.get_role_by_name(realm, access.name());
            role.expect("read").expect("role").id
        };
        let org_id = self.acme(realm);
        match access {
            Access::RealmRole => self.assign(realm, user, role(), Scope::Realm),
            Access::OrganizationRole => self.assign(realm, user, role(), Scope::Org { org_id }),
            Access::AdditionalRole => self
                .rbac
                .add_additional_role(realm, &org_id, &self.user, access.name(), None)
                .expect("additional role"),
            Access::Group => {
                let group = self.group(realm).expect("group");
                self.rbac
                    .add_group_member(realm, &group, &GroupMember::User(self.user.clone()))
                    .expect("group member");
            }
            Access::Permission => {
                self.grant(access.name());
            }
        }
    }

    fn grant(&self, name: &str) {
        let grant = UserPermissionGrant {
            realm_id: self.source.clone(),
            user_id: self.user.clone(),
            permission: permission(name),
            scope: Scope::Realm,
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        };
        grant_unchecked(self.rbac.as_ref(), &grant);
    }

    fn has(&self, realm: &RealmId, access: Access) -> bool {
        let org_id = self.acme(realm);
        let assigned = |scope: Scope| {
            let roles = self.rbac.list_user_assignments(realm, &self.user);
            roles.expect("roles").iter().any(|a| {
                let role = self.rbac.get_role(realm, &a.role_id).expect("read");
                a.scope == scope && role.is_some_and(|role| role.name == access.name())
            })
        };
        match access {
            Access::RealmRole => assigned(Scope::Realm),
            Access::OrganizationRole => assigned(Scope::Org { org_id }),
            Access::AdditionalRole => self
                .rbac
                .list_additional_roles(realm, &org_id, &self.user)
                .expect("additional roles")
                .contains(&access.name().to_string()),
            Access::Group => self.group(realm).is_some_and(|group| {
                let members = self.rbac.list_group_members(realm, &group, None, 10);
                let member = GroupMember::User(self.user.clone());
                members.expect("members").items.contains(&member)
            }),
            Access::Permission => self
                .rbac
                .list_user_permissions(realm, &self.user)
                .expect("permissions")
                .iter()
                .any(|grant| {
                    grant.permission.as_str() == access.name() && &grant.realm_id == realm
                }),
        }
    }

    fn in_source(&self) -> bool {
        let user = self.engine.get_user(&self.source, &self.user);
        user.expect("read").is_some()
    }
}

#[test]
fn a_move_carries_every_kind_of_access_that_the_destination_has_too() {
    let portal = Portal::new();
    for access in ALL_ACCESS {
        portal.define(&portal.source, access, "docs.read");
        portal.define(&portal.destination, access, "docs.read");
        portal.give(access);
    }

    let report = portal.move_to(&portal.destination).expect("move");

    assert_eq!((report.migrated, report.failed), (1, 0), "{report:?}");
    assert_eq!(report.not_copied, Vec::<String>::new());
    let organizations: Vec<&String> = report.organizations_matched.iter().collect();
    assert!(
        matches!(organizations[..], [one] if one.starts_with("'acme': 'Acme'")),
        "{organizations:?}"
    );
    for access in ALL_ACCESS {
        assert!(portal.has(&portal.destination, access), "{access:?}");
    }
    assert!(!portal.in_source());
}

#[test]
fn a_user_stays_in_the_source_until_the_destination_has_the_same_access() {
    for access in ALL_ACCESS {
        for other_rights in [false, true] {
            if other_rights && access == Access::Permission {
                continue;
            }
            let portal = Portal::new();
            let when = format!("{access:?}, other rights {other_rights}");
            portal.define(&portal.source, access, "docs.read");
            portal.give(access);
            if other_rights {
                portal.define(&portal.destination, access, "docs.delete");
            }
            let before = portal.destination_rows();

            let report = portal.move_to(&portal.destination).expect("move");

            assert_eq!((report.migrated, report.failed), (0, 1), "{when}");
            let reason = &report.failed_users[0];
            assert!(reason.contains(access.name()), "{when}: {reason}");
            assert!(portal.in_source(), "{when}");
            assert_eq!(portal.destination_rows(), before, "{when}");
            if other_rights {
                continue;
            }

            portal.define(&portal.destination, access, "docs.read");
            let report = portal.move_to(&portal.destination).expect("move");

            assert_eq!((report.migrated, report.failed), (1, 0), "{when}");
            assert!(portal.has(&portal.destination, access), "{when}");
            assert!(!portal.in_source(), "{when}");
        }
    }
}

#[test]
fn a_user_stays_when_the_destination_gives_the_role_in_another_place_only() {
    for (access, kind) in [
        (Access::RealmRole, RoleScopeKind::Organization),
        (Access::OrganizationRole, RoleScopeKind::Realm),
        (Access::AdditionalRole, RoleScopeKind::Realm),
    ] {
        let portal = Portal::new();
        portal.define(&portal.source, access, "docs.read");
        portal.give(access);
        let role = portal.role(&portal.destination, access.name(), "docs.read");
        let other_kind = UpdateRoleRequest {
            scope_kind: Some(kind),
            ..UpdateRoleRequest::default()
        };
        portal
            .rbac
            .update_role(&portal.destination, &role, &other_kind)
            .expect("another kind");
        let before = portal.destination_rows();

        let report = portal.move_to(&portal.destination).expect("move");

        assert_eq!((report.migrated, report.failed), (0, 1), "{access:?}");
        let reason = &report.failed_users[0];
        assert!(
            reason.contains("does not give the role"),
            "{access:?}: {reason}"
        );
        assert!(portal.in_source(), "{access:?}");
        assert_eq!(portal.destination_rows(), before, "{access:?}");
    }
}

#[test]
fn a_group_that_gives_more_in_the_destination_is_not_the_same_group() {
    let portal = Portal::new();
    portal.define(&portal.source, Access::Group, "docs.read");
    let staff = portal.group(&portal.source).expect("group");
    let role = portal
        .rbac
        .get_role_by_name(&portal.source, "staff-role")
        .expect("read")
        .expect("role");
    for assignment in portal
        .rbac
        .list_group_assignments(&portal.source, &staff)
        .expect("assignments")
    {
        portal
            .rbac
            .unassign_role(&portal.source, &assignment.id)
            .expect("unassign");
    }
    let org_id = portal.acme(&portal.source);
    let scope = Scope::Org { org_id };
    portal.assign(&portal.source, Subject::Group(staff), role.id, scope);
    portal.give(Access::Group);
    portal.define(&portal.destination, Access::Group, "docs.read");

    let report = portal.move_to(&portal.destination).expect("move");

    assert_eq!((report.migrated, report.failed), (0, 1), "{report:?}");
    assert!(!portal.has(&portal.destination, Access::Group));
}

#[test]
fn a_copy_names_the_access_that_the_destination_does_not_have() {
    for access in ALL_ACCESS {
        let portal = Portal::new();
        portal.define(&portal.source, access, "docs.read");
        portal.give(access);

        let report = portal.migrate(&portal.destination, false).expect("copy");

        assert_eq!((report.migrated, report.failed), (1, 0), "{access:?}");
        assert_eq!(report.not_copied.len(), 1, "{access:?}: {report:?}");
        assert!(report.not_copied[0].contains(access.name()), "{report:?}");
        assert!(portal.in_source() && portal.has(&portal.source, access));
    }
}

#[test]
fn administrator_rights_are_named_and_do_not_move() {
    for kind in ["role", "group", "permission"] {
        let portal = Portal::new();
        for realm in [&portal.source, &portal.destination] {
            portal.rbac.seed_realm(realm).expect("seed");
        }
        let user = Subject::User(portal.user.clone());
        let admin = |realm: &RealmId| {
            let role = portal.rbac.get_role_by_name(realm, "realm.admin");
            role.expect("read").expect("role").id
        };
        match kind {
            "role" => portal.assign(&portal.source, user, admin(&portal.source), Scope::Realm),
            "group" => {
                for realm in [&portal.source, &portal.destination] {
                    portal.define(realm, Access::Group, "docs.read");
                    let group = Subject::Group(portal.group(realm).expect("group"));
                    portal.assign(realm, group, admin(realm), Scope::Realm);
                }
                portal.give(Access::Group);
            }
            _ => portal.grant("hearth.users.admin"),
        }

        let report = portal.move_to(&portal.destination).expect("move");

        assert_eq!((report.migrated, report.failed), (1, 0), "{kind}");
        assert_eq!(report.not_copied.len(), 1, "{kind}: {report:?}");
        assert!(report.not_copied[0].contains("administrator"), "{report:?}");
        let rights = portal
            .rbac
            .resolve_permissions(&portal.user, &portal.destination, None, None)
            .expect("rights")
            .permissions;
        assert!(
            rights.iter().all(|p| !p.is_reserved()),
            "{kind}: {rights:?}"
        );
        assert!(portal.is_complete_in(&portal.destination), "{kind}");
    }
}

#[test]
fn the_note_on_a_provider_user_says_whether_an_email_link_works() {
    for (methods, link_works) in [(None, true), (Some(vec!["password".to_string()]), false)] {
        let portal = Portal::new();
        let mut config = portal
            .engine
            .get_realm(&portal.destination)
            .expect("read")
            .expect("realm")
            .config()
            .clone();
        config.allowed_auth_methods = methods;
        let update = UpdateRealmRequest {
            config: Some(config),
            ..Default::default()
        };
        portal
            .engine
            .update_realm(&portal.destination, &update)
            .expect("update");
        let idp = corporate_provider(&portal.source);
        portal.engine.register_idp(&idp).expect("provider");
        portal
            .engine
            .link_external_identity(
                &portal.source,
                &portal.user,
                &idp.id,
                &idp.issuer,
                "external-1",
            )
            .expect("link");

        let report = portal.move_to(&portal.destination).expect("move");

        let user = portal.engine.get_user(&portal.destination, &portal.user);
        let user = user.expect("read").expect("moved");
        let link = portal
            .engine
            .request_magic_link(&portal.destination, user.email());
        let signs_in = link.is_ok_and(|link| {
            portal
                .engine
                .validate_magic_link(&portal.destination, link.token())
                .is_ok_and(|id| id == portal.user)
        });
        assert_eq!(signs_in, link_works);
        let note = report.not_copied.iter().find(|n| n.contains("no password"));
        let note = note.expect("the user has no password");
        assert_eq!(note.contains("a link by e-mail"), link_works, "{note}");
        assert_eq!(note.contains("cannot sign in"), !link_works, "{note}");
    }
}

#[test]
fn a_failed_move_leaves_nothing_of_the_user_in_the_destination() {
    let mut removed = 0;
    for write in 0.. {
        let portal = Portal::with_every_access();
        let before = portal.destination_rows();
        portal.storage.arm(write, true);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        let when = format!("write {write}: {first:?}");
        if portal.arrived() {
            for access in ALL_ACCESS {
                assert!(
                    portal.has(&portal.destination, access),
                    "{when}, {access:?}"
                );
            }
        } else {
            let rows = portal.destination_rows();
            let other = rows.iter().filter(|row| !before.contains(row));
            let other: Vec<&String> = other.map(|(key, _)| key).collect();
            assert_eq!((other, rows.len()), (Vec::new(), before.len()), "{when}");
            assert!(portal.in_source(), "{when}");
            removed += 1;
        }
    }
    assert!(
        removed > 8,
        "only {removed} runs failed before the copy was complete"
    );
}

#[test]
fn a_move_that_stopped_half_way_starts_again_from_the_source_as_it_is_now() {
    let (mut half, mut whole) = (0, 0);
    for write in 0.. {
        let portal = Portal::with_every_access();
        portal.storage.arm(write, false);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        if !portal.in_source() {
            continue;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let key = portal.progress_key();
        let progress = portal.storage.get(&keys::system_realm_id(), &key);
        let copied = progress.expect("read").as_deref() == Some(b"copied");
        portal.set_password("second-Password-2!");
        let taken = portal
            .rbac
            .list_user_assignments(&portal.source, &portal.user)
            .expect("roles");
        for assignment in &taken {
            let gone = portal.rbac.unassign_role(&portal.source, &assignment.id);
            gone.expect("unassign");
        }

        let second = portal.move_to(&portal.destination).expect("move");

        assert_eq!(
            (second.migrated, second.failed),
            (1, 0),
            "{when}: {second:?}"
        );
        assert!(!portal.in_source(), "{when}");
        let told = second
            .not_copied
            .iter()
            .any(|note| note.contains("was in both realms") && note.contains("password"));
        assert_eq!(told, copied, "{when}: {second:?}");
        if copied {
            whole += 1;
            assert!(portal.password_works("first-Password-1!"), "{when}");
        } else {
            half += 1;
            assert!(!portal.password_works("first-Password-1!"), "{when}");
            assert!(portal.password_works("second-Password-2!"), "{when}");
            assert!(
                !portal.has(&portal.destination, Access::RealmRole),
                "{when}"
            );
        }
        assert!(portal.has(&portal.destination, Access::Group), "{when}");
    }
    assert!(half > 8 && whole > 0, "half {half}, whole {whole}");
}

fn moved_but_still_in_the_source() -> Portal {
    for write in 0..200 {
        let portal = Portal::with_every_access();
        portal.storage.arm(write, false);
        let _stopped = portal.move_to(&portal.destination);
        portal.storage.arm(NEVER, true);
        let key = portal.progress_key();
        let progress = portal.storage.get(&keys::system_realm_id(), &key);
        if progress.expect("read").as_deref() == Some(b"copied") && portal.in_source() {
            return portal;
        }
    }
    panic!("no write stops a move between the copy and the removal");
}

#[test]
fn what_changed_in_the_source_after_the_copy_is_not_lost_without_a_word() {
    let portal = moved_but_still_in_the_source();
    let extra = portal.role(&portal.source, "added-later", "docs.read");
    let user = Subject::User(portal.user.clone());
    portal.assign(&portal.source, user, extra, Scope::Realm);
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..Default::default()
    };
    portal
        .engine
        .update_user(&portal.source, &portal.user, &disable)
        .expect("disable");

    let report = portal.move_to(&portal.destination).expect("move");

    assert_eq!((report.migrated, report.failed), (1, 0), "{report:?}");
    let moved = portal.engine.get_user(&portal.destination, &portal.user);
    let moved = moved
        .expect("read")
        .expect("the user is in the destination");
    assert_eq!(moved.status(), UserStatus::Disabled);
    let [note, in_both] = &report.not_copied[..] else {
        panic!("{report:?}");
    };
    assert!(note.contains("'added-later'"), "{note}");
    assert!(in_both.contains("was in both realms"), "{in_both}");
    assert!(!note.contains("billing"), "{note}");
    assert!(!portal.in_source());
}

#[test]
fn the_source_keeps_a_user_whom_the_destination_no_longer_has() {
    let portal = moved_but_still_in_the_source();
    portal
        .engine
        .delete_user(&portal.destination, &portal.user)
        .expect("delete the copy");
    let row = keys::realm_move_copy_key(&portal.user);
    let row = portal.storage.get(&portal.destination, &row).expect("read");
    assert_eq!(row, None, "the row that names the run goes with the user");

    let report = portal.move_to(&portal.destination).expect("move");

    assert_eq!((report.migrated, report.failed), (0, 1), "{report:?}");
    assert!(portal.in_source());
}

#[test]
fn a_user_who_waits_again_keeps_the_password_after_a_move() {
    let portal = Portal::new();
    let has_password = |realm: &RealmId| {
        let row = portal
            .storage
            .get(realm, &keys::encode_credential_key(&portal.user));
        row.expect("read").is_some()
    };
    for status in [UserStatus::Active, UserStatus::PendingVerification] {
        let change = UpdateUserRequest {
            status: Some(status),
            ..Default::default()
        };
        portal
            .engine
            .update_user(&portal.source, &portal.user, &change)
            .expect("change the status");
    }
    portal
        .engine
        .set_password(
            &portal.source,
            &portal.user,
            &CleartextPassword::from_string("a password of the user".to_string()),
        )
        .expect("set a password");

    let report = portal.move_to(&portal.destination).expect("move");
    assert_eq!((report.migrated, report.failed), (1, 0), "{report:?}");
    assert!(has_password(&portal.destination));
    let activate = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    portal
        .engine
        .update_user(&portal.destination, &portal.user, &activate)
        .expect("activate");

    assert!(has_password(&portal.destination));
}

#[test]
fn a_disabled_user_is_not_active_in_the_destination() {
    let portal = Portal::new();
    portal.define(&portal.source, Access::Group, "docs.read");
    portal.give(Access::Group);
    let first = portal.move_to(&portal.destination).expect("move");
    assert_eq!((first.failed, portal.arrived()), (1, false), "{first:?}");
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..Default::default()
    };
    portal
        .engine
        .update_user(&portal.source, &portal.user, &disable)
        .expect("disable");
    portal.define(&portal.destination, Access::Group, "docs.read");

    let second = portal.move_to(&portal.destination).expect("move");

    assert_eq!((second.migrated, second.failed), (1, 0), "{second:?}");
    let moved = portal.engine.get_user(&portal.destination, &portal.user);
    let moved = moved.expect("read").expect("moved");
    assert_eq!(moved.status(), UserStatus::Disabled);
}

#[test]
fn a_suspended_organization_keeps_the_whole_user_in_the_source() {
    let portal = Portal::new();
    let before = portal.destination_rows();
    let set = |status| {
        let request = crate::identity::UpdateOrganizationRequest {
            status: Some(status),
            ..Default::default()
        };
        let acme = portal.acme(&portal.destination);
        portal
            .engine
            .update_organization(&portal.destination, &acme, &request)
            .expect("status");
    };
    set(crate::identity::OrganizationStatus::Suspended);

    let report = portal.move_to(&portal.destination).expect("move");

    assert_eq!((report.migrated, report.failed), (0, 1), "{report:?}");
    assert!(report.failed_users[0].contains("suspended"), "{report:?}");
    assert!(portal.in_source() && !portal.arrived());
    assert_eq!(portal.destination_rows().len(), before.len());
    set(crate::identity::OrganizationStatus::Active);
    portal.move_to(&portal.destination).expect("move");
    assert!(portal.is_complete_in(&portal.destination));
}

#[test]
fn a_copy_into_a_suspended_organization_leaves_out_the_membership_only() {
    let portal = Portal::new();
    let request = crate::identity::UpdateOrganizationRequest {
        status: Some(crate::identity::OrganizationStatus::Suspended),
        ..Default::default()
    };
    let acme = portal.acme(&portal.destination);
    portal
        .engine
        .update_organization(&portal.destination, &acme, &request)
        .expect("suspend");

    let report = portal.migrate(&portal.destination, false).expect("copy");

    assert_eq!((report.migrated, report.failed), (1, 0), "{report:?}");
    assert_eq!(report.not_copied.len(), 1, "{report:?}");
    assert!(report.not_copied[0].contains("suspended"), "{report:?}");
    assert!(portal.arrived());
}

#[test]
fn another_account_with_the_same_address_stays_whole() {
    let mut met = 0;
    for write in 0.. {
        let portal = Portal::with_every_access();
        portal.storage.arm(write, false);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        if portal.arrived() || !portal.in_source() {
            continue;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let request = CreateUserRequest {
            email: "alice@example.com".to_string(),
            display_name: "Another Alice".to_string(),
            ..Default::default()
        };
        let other = portal.engine.create_user(&portal.destination, &request);
        let other = other.expect("user");

        let _refused = portal.move_to(&portal.destination);

        met += 1;
        let found = portal
            .engine
            .get_user_by_email(&portal.destination, "alice@example.com")
            .expect("read")
            .expect("the other account");
        assert_eq!(found, other, "{when}");
        assert!(portal.in_source() && !portal.arrived(), "{when}");
    }
    assert!(met > 1, "met {met}");
}

#[test]
fn a_half_copy_goes_even_when_the_user_was_deleted_in_the_source() {
    let mut half = 0;
    for write in 0.. {
        let portal = Portal::with_every_access();
        portal.storage.arm(write, false);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let key = portal.progress_key();
        let progress = portal.storage.get(&keys::system_realm_id(), &key);
        if progress.expect("read").as_deref() != Some(b"copying") {
            continue;
        }
        half += usize::from(portal.arrived());
        portal
            .engine
            .delete_user(&portal.source, &portal.user)
            .expect("delete");

        portal.move_to(&portal.destination).expect("move");

        assert!(!portal.arrived(), "{when}");
    }
    assert!(half > 5, "only {half} half copies");
}

#[test]
fn an_address_that_was_reserved_before_a_failed_move_stays_reserved() {
    let mut removed = 0;
    for write in 0..40 {
        let portal = Portal::new();
        let request = CreateUserRequest {
            email: "alice@example.com".to_string(),
            display_name: "Earlier Alice".to_string(),
            ..Default::default()
        };
        let earlier = portal.engine.create_user(&portal.destination, &request);
        portal
            .engine
            .delete_user(&portal.destination, earlier.expect("user").id())
            .expect("delete");
        let before = portal.destination_rows();
        assert!(before
            .iter()
            .any(|(key, _)| key.starts_with("email:reserved:")));
        portal.storage.arm(write, true);
        let first = portal.move_to(&portal.destination);
        portal.storage.arm(NEVER, true);
        if portal.arrived() {
            continue;
        }

        assert_eq!(
            portal.destination_rows(),
            before,
            "write {write}: {first:?}"
        );
        removed += 1;
    }
    assert!(removed > 3, "only {removed} runs failed");
}

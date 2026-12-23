use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use crate::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions, CrossRealmMigrationError,
    CrossRealmMigrationReport,
};
use crate::identity::{
    AgentOwner, CreateAgentRequest, CreateOrganizationRequest, OrganizationRole,
};
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine, GroupId,
    GroupMember, Permission, RbacEngine, RoleId, Scope, Subject, UserPermissionGrant,
};
use crate::storage::{ScanEntry, StorageError};

pub(super) struct FailingWrites {
    inner: EmbeddedStorageEngine,
    pub(super) writes: AtomicUsize,
    fail_from: AtomicUsize,
    only_one: AtomicBool,
}

impl FailingWrites {
    pub(super) fn arm(&self, fail_from: usize, only_one: bool) {
        self.writes.store(0, Ordering::SeqCst);
        self.fail_from.store(fail_from, Ordering::SeqCst);
        self.only_one.store(only_one, Ordering::SeqCst);
    }

    fn write(&self) -> Result<(), StorageError> {
        let number = self.writes.fetch_add(1, Ordering::SeqCst);
        let first = self.fail_from.load(Ordering::SeqCst);
        if number == first || (number > first && !self.only_one.load(Ordering::SeqCst)) {
            return Err(StorageError::Io(std::io::Error::other("test: disk error")));
        }
        Ok(())
    }
}

impl StorageEngine for FailingWrites {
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
        execute_cross_realm_migration(
            self.engine.as_ref(),
            self.rbac.as_ref(),
            self.storage.as_ref(),
            &self.source,
            destination,
            "old-portal",
            &CrossRealmMigrateOptions {
                move_semantics,
                ..CrossRealmMigrateOptions::default()
            },
        )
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
            Ok(report) if matches!(first, Err(CrossRealmMigrationError::NotStarted { .. })) => {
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
            .link_external_identity(source, user, &idp.id, "external-1")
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

        let report = portal.move_to(&portal.destination).expect("move");

        assert_eq!(report.migrated, 1);
        let notes = &report.not_copied;
        let id = user.as_uuid().to_string();
        assert!(notes.iter().all(|note| note.contains(&id)), "{notes:?}");
        let named = |words: &[&str]| {
            let all = |note: &&String| words.iter().all(|word| note.contains(word));
            notes.iter().filter(all).count()
        };
        assert_eq!(named(&["'corporate'", "link the account again"]), 1);
        assert_eq!(named(&["'Report bot'", "create it again"]), 1);
        let only_provider = usize::from(!has_password);
        assert_eq!(named(&["no password", "'corporate'"]), only_provider);
        assert_eq!(notes.len(), 2 + only_provider, "{notes:?}");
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
        self.rbac
            .seed_user_permission_unchecked(&self.source, &grant)
            .expect("grant");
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

            let report = portal.move_to(&portal.destination).expect("move");

            assert_eq!((report.migrated, report.failed), (0, 1), "{when}");
            let reason = &report.failed_users[0];
            assert!(reason.contains(access.name()), "{when}: {reason}");
            assert!(portal.in_source(), "{when}");
            assert!(portal.is_complete_in(&portal.destination), "{when}");
            assert!(!portal.has(&portal.destination, access), "{when}");
            if other_rights {
                continue;
            }

            let roles = portal
                .rbac
                .list_user_assignments(&portal.destination, &portal.user);
            let billing = &roles.expect("roles")[0].id;
            portal
                .rbac
                .unassign_role(&portal.destination, billing)
                .expect("an administrator removes a role in the destination");
            portal.define(&portal.destination, access, "docs.read");
            let report = portal.move_to(&portal.destination).expect("move");

            assert_eq!((report.migrated, report.failed), (1, 0), "{when}");
            assert!(portal.has(&portal.destination, access), "{when}");
            let billing = portal.rbac.get_role_by_name(&portal.destination, "billing");
            let billing = billing.expect("read").expect("role").id;
            let roles = portal
                .rbac
                .list_user_assignments(&portal.destination, &portal.user);
            let given_back = roles.expect("roles").iter().any(|a| a.role_id == billing);
            assert!(!given_back, "{when}");
            assert!(!portal.in_source(), "{when}");
        }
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
            .link_external_identity(&portal.source, &portal.user, &idp.id, "external-1")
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

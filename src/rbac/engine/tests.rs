use super::*;
use crate::core::{FakeClock, OrganizationId, RealmId, Timestamp, UserId};
use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::resolve::{Resolver, ScopeLookup};
use crate::rbac::types::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, CycleKind, GroupMember, Permission,
    RoleId, RoleSubject, Scope, Subject, UpdateRoleRequest, UserPermissionGrant,
};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError};

fn mk_engine() -> (EmbeddedRbacEngine, RealmId) {
    let tmp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
    let _ = tmp.keep();
    (EmbeddedRbacEngine::new(storage, clock), RealmId::generate())
}

fn perm(s: &str) -> Permission {
    Permission::new(s).expect("valid perm")
}

#[test]
fn visit_all_assignments_visits_every_assignment() {
    let (engine, realm) = mk_engine();
    let role = mk_role(&engine, &realm, "reader", "docs.read");
    let users = [UserId::generate(), UserId::generate()];
    for user in &users {
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
    }

    let mut seen = Vec::new();
    engine
        .visit_all_assignments(&realm, &mut |assignment| {
            seen.push(assignment);
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit");

    assert_eq!(seen.len(), users.len(), "one visit per assignment");
    for user in &users {
        assert!(
            seen.iter()
                .any(|a| a.subject == Subject::User(user.clone()) && a.role_id == role),
            "the assignment of {user:?} must be visited"
        );
    }
}

#[test]
fn export_all_group_memberships_visits_every_membership() {
    let (engine, realm) = mk_engine();
    let group = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "Staff".to_string(),
                slug: "staff".to_string(),
                description: None,
            },
        )
        .expect("create group");
    let members = [
        GroupMember::User(UserId::generate()),
        GroupMember::User(UserId::generate()),
    ];
    for member in &members {
        engine
            .add_group_member(&realm, &group.id, member)
            .expect("add member");
    }

    let mut seen = Vec::new();
    engine
        .export_all_group_memberships(&realm, &mut |edge| {
            seen.push(edge);
            std::ops::ControlFlow::Continue(())
        })
        .expect("export");

    assert_eq!(seen.len(), members.len(), "one visit per membership");
    for member in &members {
        assert!(
            seen.iter()
                .any(|e| e.group_id == group.id && &e.member == member),
            "the membership of {member:?} must be visited"
        );
    }
}

#[test]
fn a_read_view_reads_the_rows_of_its_storage() {
    let tmp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
    let engine = EmbeddedRbacEngine::new(Arc::clone(&storage), clock);
    let realm = RealmId::generate();
    let role = mk_role(&engine, &realm, "viewer", "docs.read");

    let view = engine
        .read_view(Arc::clone(&storage))
        .expect("the RBAC engine has a read view");

    let read = view.get_role(&realm, &role).expect("get role");
    assert_eq!(read.map(|r| r.id), Some(role), "the view reads the role");
}

#[test]
fn a_missing_scope_row_reads_as_missing() {
    let (engine, realm) = mk_engine();
    assert_eq!(
        engine
            .scope_permissions(&realm, "nosuch:bundle")
            .expect("lookup"),
        ScopeLookup::Missing,
        "a missing row is not an empty bundle, which every user would satisfy"
    );
}

struct CountingStorage {
    inner: Arc<dyn StorageEngine>,
    reads: std::sync::atomic::AtomicUsize,
}

impl CountingStorage {
    fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StorageEngine for CountingStorage {
    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(realm_id, key)
    }
    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, StorageError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.scan(realm_id, start, end)
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.inner.put_batch(realm_id, entries)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

fn mk_counting_engine() -> (EmbeddedRbacEngine, Arc<CountingStorage>, RealmId) {
    let tmp = tempfile::tempdir().expect("tmp");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let _ = tmp.keep();
    let counting = Arc::new(CountingStorage {
        inner,
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let storage = counting.clone() as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
    (
        EmbeddedRbacEngine::new(storage, clock),
        counting,
        RealmId::generate(),
    )
}

fn assign(engine: &EmbeddedRbacEngine, realm: &RealmId, user: &UserId, role_id: &RoleId) {
    engine
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role_id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
}

fn mk_role(engine: &EmbeddedRbacEngine, realm: &RealmId, name: &str, p: &str) -> RoleId {
    engine
        .create_role(
            realm,
            &CreateRoleRequest {
                name: name.to_string(),
                description: None,
                permissions: vec![perm(p)],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role")
        .id
}

#[test]
fn resolution_cache_memoizes_and_invalidates_on_mutation() {
    let (engine, storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let user = UserId::generate();
    let role1 = mk_role(&engine, &realm, "viewer", "docs.view");
    assign(&engine, &realm, &user, &role1);

    let r1 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(r1.permissions.contains(&perm("docs.view")));
    let after_first = storage.reads();
    assert!(after_first > 0, "first resolve must read storage");

    let r2 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert_eq!(r2, r1);
    assert_eq!(
        storage.reads(),
        after_first,
        "cache hit must not touch storage"
    );

    let role2 = mk_role(&engine, &realm, "editor", "docs.edit");
    assign(&engine, &realm, &user, &role2);

    let before_third = storage.reads();
    let r3 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        storage.reads() > before_third,
        "post-mutation resolve must re-read storage (cache invalidated)"
    );
    assert!(
        r3.permissions.contains(&perm("docs.edit")),
        "resolution after mutation must reflect the new grant (no stale cache)"
    );
    assert!(r3.permissions.contains(&perm("docs.view")));
}

#[test]
fn resolution_cache_invalidates_on_permission_revoke() {
    let (engine, _storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let user = UserId::generate();
    let grant = UserPermissionGrant {
        realm_id: realm.clone(),
        user_id: user.clone(),
        permission: perm("billing.read"),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(1),
        granted_by: None,
    };
    engine.grant_user_permission(&realm, &grant).expect("grant");

    let r1 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(r1.permissions.contains(&perm("billing.read")));

    engine
        .revoke_user_permission(&realm, &user, &perm("billing.read"), &Scope::Realm)
        .expect("revoke");

    let r2 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        !r2.permissions.contains(&perm("billing.read")),
        "revoked permission must not survive in a cached resolution"
    );
}

#[test]
fn concurrent_resolves_under_mutation_never_go_stale() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Barrier;

    let (engine, _storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let engine = Arc::new(engine);
    let user = UserId::generate();

    let readers = 8;
    let barrier = Arc::new(Barrier::new(readers + 1));
    let stop = Arc::new(AtomicBool::new(false));

    let handles: Vec<_> = (0..readers)
        .map(|_| {
            let engine = Arc::clone(&engine);
            let realm = realm.clone();
            let user = user.clone();
            let barrier = Arc::clone(&barrier);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                barrier.wait();
                while !stop.load(Ordering::Relaxed) {
                    let r = engine
                        .resolve_permissions(&user, &realm, None, None)
                        .expect("concurrent resolve must not error");
                    let _ = r.permissions.contains(&perm("live.edit"));
                }
            })
        })
        .collect();

    barrier.wait();
    let grant = UserPermissionGrant {
        realm_id: realm.clone(),
        user_id: user.clone(),
        permission: perm("live.edit"),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(1),
        granted_by: None,
    };
    for _ in 0..200 {
        engine.grant_user_permission(&realm, &grant).expect("grant");
        engine
            .revoke_user_permission(&realm, &user, &perm("live.edit"), &Scope::Realm)
            .expect("revoke");
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("reader thread panicked");
    }

    engine.grant_user_permission(&realm, &grant).expect("grant");
    let settled = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        settled.permissions.contains(&perm("live.edit")),
        "post-settle grant must be visible (no lost invalidation)"
    );

    engine
        .revoke_user_permission(&realm, &user, &perm("live.edit"), &Scope::Realm)
        .expect("revoke");
    let after_revoke = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        !after_revoke.permissions.contains(&perm("live.edit")),
        "post-settle revoke must invalidate — a stale hit is privilege escalation"
    );
}

#[test]
fn resolution_cache_invalidates_on_group_member_removal() {
    let (engine, _storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let user = UserId::generate();

    let role = mk_role(&engine, &realm, "viewer", "docs.view");
    let group = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "Docs Viewers".to_string(),
                slug: "docs-viewers".to_string(),
                description: None,
            },
        )
        .expect("create group");
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::Group(group.id.clone()),
                role_id: role,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role to group");
    let member = GroupMember::User(user.clone());
    engine
        .add_group_member(&realm, &group.id, &member)
        .expect("add group member");

    let r1 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(r1.permissions.contains(&perm("docs.view")));

    engine
        .remove_group_member(&realm, &group.id, &member)
        .expect("remove group member");

    let r2 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        !r2.permissions.contains(&perm("docs.view")),
        "group-granted permission must not survive removal in a cached resolution"
    );
}

#[test]
fn resolution_cache_invalidates_on_direct_grant() {
    let (engine, _storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let user = UserId::generate();

    let r1 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(!r1.permissions.contains(&perm("billing.read")));

    let grant = UserPermissionGrant {
        realm_id: realm.clone(),
        user_id: user.clone(),
        permission: perm("billing.read"),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(1),
        granted_by: None,
    };
    engine.grant_user_permission(&realm, &grant).expect("grant");

    let r2 = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        r2.permissions.contains(&perm("billing.read")),
        "direct grant must invalidate the cache and appear in a fresh resolution"
    );
}

#[test]
fn deleting_a_group_invalidates_the_realm_cache() {
    let (engine, storage, realm) = mk_counting_engine();
    engine.seed_realm(&realm).expect("seed");
    let user = UserId::generate();
    let role = mk_role(&engine, &realm, "viewer", "docs.view");
    assign(&engine, &realm, &user, &role);
    let group = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "Empty".to_string(),
                slug: "empty".to_string(),
                description: None,
            },
        )
        .expect("create group");
    engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");

    engine
        .delete_group(&realm, &group.id)
        .expect("delete group");

    let before = storage.reads();
    engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    assert!(
        storage.reads() > before,
        "a group delete is an RBAC write and must invalidate the realm's cached resolutions"
    );
}

#[test]
fn create_and_get_role_roundtrip() {
    let (engine, realm) = mk_engine();
    let role = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "docs.viewer".to_string(),
                description: Some("read docs".to_string()),
                permissions: vec![perm("docs.view")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create");
    let fetched = RoleEngine::get_role(&engine, &realm, &role.id)
        .expect("get")
        .expect("some");
    assert_eq!(fetched.id, role.id);
    assert_eq!(fetched.name, "docs.viewer");

    let by_name = engine
        .get_role_by_name(&realm, "docs.viewer")
        .expect("get by name")
        .expect("some");
    assert_eq!(by_name.id, role.id);
}

#[test]
fn duplicate_role_name_rejected() {
    let (engine, realm) = mk_engine();
    engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "r".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("first");
    let result = engine.create_role(
        &realm,
        &CreateRoleRequest {
            name: "r".to_string(),
            description: None,
            permissions: vec![],
            parent_roles: vec![],
            ..Default::default()
        },
    );
    match result {
        Err(RbacError::DuplicateRoleName) => {}
        other => panic!("expected DuplicateRoleName, got {other:?}"),
    }
}

#[test]
fn reserved_namespace_rejected_for_operator_role() {
    let (engine, realm) = mk_engine();
    let result = engine.create_role(
        &realm,
        &CreateRoleRequest {
            name: "evil".to_string(),
            description: None,
            permissions: vec![perm("hearth.admin")],
            parent_roles: vec![],
            ..Default::default()
        },
    );
    match result {
        Err(RbacError::ReservedNamespace { permission }) => {
            assert_eq!(permission, "hearth.admin");
        }
        other => panic!("expected ReservedNamespace, got {other:?}"),
    }
}

#[test]
fn create_group_and_membership() {
    let (engine, realm) = mk_engine();
    let g = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "Engineering".to_string(),
                slug: "eng".to_string(),
                description: None,
            },
        )
        .expect("create group");
    let user = UserId::generate();
    engine
        .add_group_member(&realm, &g.id, &GroupMember::User(user.clone()))
        .expect("add member");

    let page = engine
        .list_group_members(&realm, &g.id, None, 100)
        .expect("list");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0], GroupMember::User(user));
}

#[test]
fn duplicate_slug_rejected() {
    let (engine, realm) = mk_engine();
    engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "A".to_string(),
                slug: "slug".to_string(),
                description: None,
            },
        )
        .expect("first");
    let result = engine.create_group(
        &realm,
        &CreateGroupRequest {
            name: "B".to_string(),
            slug: "slug".to_string(),
            description: None,
        },
    );
    match result {
        Err(RbacError::DuplicateGroupSlug) => {}
        other => panic!("expected DuplicateGroupSlug, got {other:?}"),
    }
}

#[test]
fn group_cycle_rejected_at_write_time() {
    let (engine, realm) = mk_engine();
    let a = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "A".to_string(),
                slug: "a".to_string(),
                description: None,
            },
        )
        .expect("a");
    let b = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "B".to_string(),
                slug: "b".to_string(),
                description: None,
            },
        )
        .expect("b");
    engine
        .add_group_member(&realm, &a.id, &GroupMember::Group(b.id.clone()))
        .expect("add b to a");
    let result = engine.add_group_member(&realm, &b.id, &GroupMember::Group(a.id.clone()));
    match result {
        Err(RbacError::CycleDetected {
            kind: CycleKind::GroupMembership,
            ..
        }) => {}
        other => panic!("expected group cycle, got {other:?}"),
    }
}

#[test]
fn role_parent_cycle_rejected_at_update_time() {
    let (engine, realm) = mk_engine();
    let a = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "a".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("a");
    let b = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "b".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![a.id.clone()],
                ..Default::default()
            },
        )
        .expect("b with parent a");
    let result = engine.update_role(
        &realm,
        &a.id,
        &UpdateRoleRequest {
            parent_roles: Some(vec![b.id.clone()]),
            ..UpdateRoleRequest::default()
        },
    );
    match result {
        Err(RbacError::CycleDetected {
            kind: CycleKind::RoleComposition,
            ..
        }) => {}
        other => panic!("expected role cycle, got {other:?}"),
    }
}

#[test]
fn assign_and_unassign_role_to_user() {
    let (engine, realm) = mk_engine();
    let role = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "r".to_string(),
                description: None,
                permissions: vec![perm("docs.view")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r");
    let user = UserId::generate();
    let a = engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");

    let list = engine.list_user_assignments(&realm, &user).expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, a.id);

    engine.unassign_role(&realm, &a.id).expect("unassign");
    let list = engine.list_user_assignments(&realm, &user).expect("list");
    assert_eq!(list, [] as [crate::rbac::types::RoleAssignment; 0]);
}

#[test]
fn resolve_permissions_through_engine_returns_union() {
    let (engine, realm) = mk_engine();
    let r1 = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "r1".to_string(),
                description: None,
                permissions: vec![perm("docs.view"), perm("docs.edit")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r1");
    let user = UserId::generate();
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: r1.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");

    let resolved = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    let names: Vec<&str> = resolved
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    assert!(names.contains(&"docs.view"));
    assert!(names.contains(&"docs.edit"));
    assert_eq!(resolved.permissions.len(), 2);
}

#[test]
fn resolve_is_realm_isolated() {
    let (engine, realm_a) = mk_engine();
    let realm_b = RealmId::generate();
    let r_a = engine
        .create_role(
            &realm_a,
            &CreateRoleRequest {
                name: "only_in_a".to_string(),
                description: None,
                permissions: vec![perm("a.only")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r");
    let user = UserId::generate();
    engine
        .assign_role(
            &realm_a,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: r_a.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");

    let resolved = engine
        .resolve_permissions(&user, &realm_b, None, None)
        .expect("resolve b");
    assert_eq!(
        resolved.permissions,
        [] as [crate::rbac::types::Permission; 0]
    );
    assert_eq!(resolved.roles, [] as [std::string::String; 0]);
}

#[test]
fn seed_realm_runs_and_is_idempotent() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed 1");
    let first = engine
        .get_role_by_name(&realm, "realm.admin")
        .expect("get")
        .expect("some");
    engine.seed_realm(&realm).expect("seed 2");
    let second = engine
        .get_role_by_name(&realm, "realm.admin")
        .expect("get")
        .expect("some");
    assert_eq!(first.id, second.id);
}

#[test]
fn seeded_realm_admin_resolves_with_hearth_admin() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let role = engine
        .get_role_by_name(&realm, "realm.admin")
        .expect("get")
        .expect("some");

    let user = UserId::generate();
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");

    let resolved = engine
        .resolve_permissions(&user, &realm, None, None)
        .expect("resolve");
    let names: Vec<&str> = resolved
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    assert!(names.contains(&"hearth.admin"));
    assert!(names.contains(&"realm.admin"));
}

#[test]
fn list_role_members_returns_assigned_subjects() {
    let (engine, realm) = mk_engine();
    let role = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "r".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r");
    let user = UserId::generate();
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");

    let page = engine
        .list_role_members(&realm, &role.id, None, 100)
        .expect("list");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0], RoleSubject::User(user));
}

#[test]
fn delete_role_removes_name_index() {
    let (engine, realm) = mk_engine();
    let r = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "tmp".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r");
    RoleEngine::delete_role(&engine, &realm, &r.id, false).expect("delete");
    assert!(RoleEngine::get_role(&engine, &realm, &r.id)
        .expect("get")
        .is_none());
    assert!(RoleEngine::get_role_by_name(&engine, &realm, "tmp")
        .expect("get by name")
        .is_none());
}

#[test]
fn delete_group_cascades_members_and_assignments() {
    let (engine, realm) = mk_engine();
    let g = engine
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "G".to_string(),
                slug: "g".to_string(),
                description: None,
            },
        )
        .expect("g");
    let user = UserId::generate();
    engine
        .add_group_member(&realm, &g.id, &GroupMember::User(user))
        .expect("add");
    let role = engine
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "r".to_string(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("r");
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::Group(g.id.clone()),
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign to group");

    engine.delete_group(&realm, &g.id).expect("delete");
    assert!(engine.get_group(&realm, &g.id).expect("get").is_none());
    assert_eq!(
        engine
            .list_group_members(&realm, &g.id, None, 100)
            .expect("list")
            .items,
        [] as [crate::rbac::types::GroupMember; 0]
    );
    assert_eq!(
        engine
            .list_group_assignments(&realm, &g.id)
            .expect("list asgn"),
        [] as [crate::rbac::types::RoleAssignment; 0]
    );
}

#[test]
fn list_additional_role_holders_spans_orgs_and_dedups() {
    let (e, realm) = mk_engine();
    e.seed_realm(&realm).expect("seed");
    let (org1, org2) = (
        OrganizationId::new(uuid::Uuid::new_v4()),
        OrganizationId::new(uuid::Uuid::new_v4()),
    );
    let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
    for (org, user, role) in [
        (&org1, &a, "realm.admin"),
        (&org2, &a, "realm.admin"),
        (&org2, &b, "realm.admin"),
        (&org1, &c, "realm.member"),
    ] {
        e.add_additional_role(&realm, org, user, role, None)
            .expect("extra role");
    }

    let mut admins = e
        .list_additional_role_holders(&realm, &["realm.admin"], 10)
        .expect("list");
    admins.sort_by_key(|u| *u.as_uuid());
    let mut expected = vec![a.clone(), b.clone()];
    expected.sort_by_key(|u| *u.as_uuid());
    assert_eq!(admins, expected, "each holder once, across orgs");
    assert_eq!(
        e.list_additional_role_holders(&realm, &["realm.member"], 10)
            .expect("list"),
        vec![c],
    );
    assert_eq!(
        e.list_additional_role_holders(&realm, &["realm"], 10)
            .expect("list"),
        [] as [crate::core::UserId; 0]
    );
    assert_eq!(
        e.list_additional_role_holders(&realm, &["realm.admin"], 1)
            .expect("list")
            .len(),
        1,
        "the limit caps the result"
    );
}

#[test]
fn list_permission_grantees_spans_scopes_and_filters_permissions() {
    let (e, realm) = mk_engine();
    let org = OrganizationId::new(uuid::Uuid::new_v4());
    let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
    for (user, permission, scope) in [
        (&a, "hearth.admin", Scope::Realm),
        (
            &a,
            "hearth.admin",
            Scope::Org {
                org_id: org.clone(),
            },
        ),
        (
            &b,
            "hearth.users.admin",
            Scope::Org {
                org_id: org.clone(),
            },
        ),
        (&c, "docs.read", Scope::Realm),
    ] {
        e.seed_user_permission_unchecked(
            &realm,
            &UserPermissionGrant {
                realm_id: realm.clone(),
                user_id: user.clone(),
                permission: perm(permission),
                scope,
                granted_at: Timestamp::from_micros(1),
                granted_by: None,
            },
        )
        .expect("grant");
    }

    let mut found = e
        .list_permission_grantees(&realm, &["hearth.admin", "hearth.users.admin"], 10)
        .expect("list");
    found.sort_by_key(|u| *u.as_uuid());
    let mut expected = vec![a, b];
    expected.sort_by_key(|u| *u.as_uuid());
    assert_eq!(found, expected);
    assert_eq!(
        e.list_permission_grantees(&realm, &["hearth.clients.admin"], 10)
            .expect("list"),
        [] as [crate::core::UserId; 0]
    );
}

struct HoldsTheRbacEngine {
    _engine: Arc<EmbeddedRbacEngine>,
}
impl SvBumper for HoldsTheRbacEngine {
    fn bump_user_sessions(&self, _realm_id: &RealmId, _user_id: &UserId) {}
}

#[test]
fn the_sv_bumper_does_not_keep_the_engines_alive() {
    let (engine, _realm) = mk_engine();
    let engine = Arc::new(engine);
    let bumper = Arc::new(HoldsTheRbacEngine {
        _engine: Arc::clone(&engine),
    });
    engine.init_sv_bumper(&(Arc::clone(&bumper) as Arc<dyn SvBumper>));
    let rbac = Arc::downgrade(&engine);
    drop(engine);
    drop(bumper);
    assert!(
        rbac.upgrade().is_none(),
        "the bumper and the RBAC engine hold each other, so neither is ever freed"
    );
}

#[test]
fn a_bump_reaches_the_bumper_while_it_lives() {
    struct Counts(std::sync::atomic::AtomicUsize);
    impl SvBumper for Counts {
        fn bump_user_sessions(&self, _realm_id: &RealmId, _user_id: &UserId) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let (engine, realm) = mk_engine();
    let counts = Arc::new(Counts(std::sync::atomic::AtomicUsize::new(0)));
    engine.init_sv_bumper(&(Arc::clone(&counts) as Arc<dyn SvBumper>));
    engine.bump_sv_for_user(&realm, &UserId::generate());
    assert_eq!(counts.0.load(std::sync::atomic::Ordering::Relaxed), 1);
}

fn rename_role(engine: &EmbeddedRbacEngine, realm: &RealmId, role: &RoleId, name: &str) {
    engine
        .update_role(
            realm,
            role,
            &UpdateRoleRequest {
                name: Some(name.to_string()),
                ..Default::default()
            },
        )
        .expect("rename");
}

fn org_permissions(
    engine: &EmbeddedRbacEngine,
    realm: &RealmId,
    org: &OrganizationId,
    user: &UserId,
) -> Vec<Permission> {
    engine
        .resolve_permissions(user, realm, Some(org), None)
        .expect("resolve")
        .permissions
}

#[test]
fn a_renamed_role_stays_with_its_extra_role_holders_and_its_old_name_gives_nothing() {
    let (e, realm) = mk_engine();
    let weak = mk_role(&e, &realm, "billing", "docs.read");
    let strong = mk_role(&e, &realm, "owner", "docs.delete");
    let org = OrganizationId::new(uuid::Uuid::new_v4());
    let users = [UserId::generate(), UserId::generate()];
    for user in &users {
        e.add_additional_role(&realm, &org, user, "billing", None)
            .expect("extra role");
    }

    let stale = keys::encode_org_extra_role(&realm, &org, &users[0], "finance");
    let value = EmbeddedRbacEngine::ser(&"finance").expect("ser");
    e.store.put(&realm, &stale, &value).expect("old row");

    rename_role(&e, &realm, &weak, "finance");
    rename_role(&e, &realm, &strong, "billing");

    for user in &users {
        assert_eq!(
            org_permissions(&e, &realm, &org, user),
            [perm("docs.read")],
            "the holder keeps the renamed role and gets no other"
        );
        assert_eq!(
            e.list_additional_roles(&realm, &org, user).expect("list"),
            ["finance"]
        );
    }
}

type TakeName = fn(&EmbeddedRbacEngine, &RealmId);

#[test]
fn a_role_that_takes_a_free_name_reaches_nobody_through_old_rows() {
    let take_name: [(&str, TakeName); 4] = [
        ("a restored role", |e, realm| {
            let (source, from) = mk_engine();
            let id = mk_role(&source, &from, "ghost", "docs.delete");
            let mut role = RoleEngine::get_role(&source, &from, &id)
                .expect("get")
                .expect("role");
            role.realm_id = realm.clone();
            e.import_role(realm, &role, false).expect("import");
        }),
        ("a new role", |e, realm| {
            mk_role(e, realm, "ghost", "docs.delete");
        }),
        ("a renamed role", |e, realm| {
            let role = mk_role(e, realm, "owner", "docs.delete");
            rename_role(e, realm, &role, "ghost");
        }),
        ("a role from hearth.yaml", |e, realm| {
            e.reconcile_roles(
                realm,
                &[crate::rbac::RoleSpec {
                    name: "ghost".to_string(),
                    description: None,
                    permissions: vec!["docs.delete".to_string()],
                    parent_names: vec![],
                    scope_kind: crate::rbac::RoleScopeKind::Realm,
                }],
            )
            .expect("reconcile");
        }),
    ];
    for (how, take) in take_name {
        let (e, realm) = mk_engine();
        let org = OrganizationId::new(uuid::Uuid::new_v4());
        let user = UserId::generate();
        let row = keys::encode_org_extra_role(&realm, &org, &user, "ghost");
        let value = EmbeddedRbacEngine::ser(&"ghost").expect("ser");
        e.store.put(&realm, &row, &value).expect("old row");

        take(&e, &realm);

        assert!(e.get_role_by_name(&realm, "ghost").expect("get").is_some());
        assert_eq!(org_permissions(&e, &realm, &org, &user), [], "{how}");
    }
}

#[test]
fn a_restored_role_keeps_its_own_holders_and_takes_none_from_the_role_it_replaces() {
    let (e, realm) = mk_engine();
    let org = OrganizationId::new(uuid::Uuid::new_v4());
    let user = UserId::generate();
    let id = mk_role(&e, &realm, "billing", "docs.read");
    e.add_additional_role(&realm, &org, &user, "billing", None)
        .expect("extra role");

    let role = RoleEngine::get_role(&e, &realm, &id)
        .expect("get")
        .expect("role");
    e.import_role(&realm, &role, true).expect("import");
    assert_eq!(
        org_permissions(&e, &realm, &org, &user),
        [perm("docs.read")],
        "the same role, restored over itself"
    );

    let (source, from) = mk_engine();
    let other = mk_role(&source, &from, "billing", "docs.delete");
    let mut role = RoleEngine::get_role(&source, &from, &other)
        .expect("get")
        .expect("role");
    role.realm_id = realm.clone();
    e.import_role(&realm, &role, false).expect("import");
    assert_eq!(
        org_permissions(&e, &realm, &org, &user),
        [],
        "another role that takes over the name"
    );
}

fn mk_group(engine: &EmbeddedRbacEngine, realm: &RealmId, name: &str) -> crate::rbac::GroupId {
    engine
        .create_group(
            realm,
            &CreateGroupRequest {
                name: name.to_string(),
                slug: name.to_string(),
                description: None,
            },
        )
        .expect("create group")
        .id
}

fn read_all<T>(mut page: impl FnMut(Option<&str>) -> crate::rbac::Page<T>) -> Vec<T> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let next = page(cursor.as_deref());
        assert!(next.items.len() <= 2, "a page holds at most the limit");
        all.extend(next.items);
        cursor = next.next_cursor;
        if cursor.is_none() {
            return all;
        }
    }
}

#[test]
fn lists_read_page_by_page_hold_every_entry_once() {
    let (e, realm) = mk_engine();
    let roles: Vec<RoleId> = ["a", "b", "c", "d", "e"]
        .iter()
        .map(|name| mk_role(&e, &realm, name, "docs.read"))
        .collect();
    let group = mk_group(&e, &realm, "staff");
    let users: std::collections::BTreeSet<UserId> = (0..5).map(|_| UserId::generate()).collect();
    for user in &users {
        assign(&e, &realm, user, &roles[0]);
        e.add_group_member(&realm, &group, &GroupMember::User(user.clone()))
            .expect("member");
    }

    let listed = read_all(|c| e.list_roles(&realm, c, 2).expect("roles"));
    let names: Vec<&str> = listed.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c", "d", "e"]);

    let holders = read_all(|c| {
        e.list_role_members(&realm, &roles[0], c, 2)
            .expect("holders")
    });
    assert_eq!(holders.len(), 5);
    let holders: std::collections::BTreeSet<UserId> = holders
        .into_iter()
        .filter_map(|s| match s {
            crate::rbac::RoleSubject::User(u) => Some(u),
            crate::rbac::RoleSubject::Group(_) => None,
        })
        .collect();
    assert_eq!(holders, users);

    let members = read_all(|c| e.list_group_members(&realm, &group, c, 2).expect("members"));
    assert_eq!(members.len(), 5);
    let members: std::collections::BTreeSet<UserId> = members
        .into_iter()
        .filter_map(|m| match m {
            GroupMember::User(u) => Some(u),
            GroupMember::Group(_) => None,
        })
        .collect();
    assert_eq!(members, users);

    let last = e.list_roles(&realm, Some("c"), 2).expect("last page");
    assert_eq!((last.items.len(), last.next_cursor), (2, None));
}

fn set_parents(
    e: &EmbeddedRbacEngine,
    realm: &RealmId,
    role: &RoleId,
    parents: &[&RoleId],
) -> Result<Role, RbacError> {
    e.update_role(
        realm,
        role,
        &UpdateRoleRequest {
            parent_roles: Some(parents.iter().map(|p| (*p).clone()).collect()),
            ..Default::default()
        },
    )
}

#[test]
fn a_parent_chain_never_grows_past_what_its_holders_can_resolve() {
    let (e, realm) = mk_engine();
    let chain: Vec<RoleId> = (0..12)
        .map(|i| mk_role(&e, &realm, &format!("r{i}"), "docs.read"))
        .collect();
    let user = UserId::generate();
    assign(&e, &realm, &user, &chain[0]);

    for i in 0..10 {
        set_parents(&e, &realm, &chain[i], &[&chain[i + 1]]).expect("within the limit");
    }
    let refused = set_parents(&e, &realm, &chain[10], &[&chain[11]]);
    assert!(
        matches!(
            refused,
            Err(RbacError::DepthExceeded {
                kind: crate::rbac::TraversalKind::RoleComposition,
                limit: 10
            })
        ),
        "{refused:?}"
    );
    e.resolve_permissions(&user, &realm, None, None)
        .expect("the holder of the lowest role still resolves");

    let shortcut = set_parents(&e, &realm, &chain[0], &[&chain[10], &chain[1]]);
    assert_eq!(shortcut.expect("no deeper").parent_roles.len(), 2);
    let refused = set_parents(&e, &realm, &chain[10], &[&chain[11]]);
    assert!(
        matches!(refused, Err(RbacError::DepthExceeded { .. })),
        "the longest way counts, not the shortest: {refused:?}"
    );
}

#[test]
fn a_chain_that_is_too_long_can_be_cut() {
    let (e, realm) = mk_engine();
    let chain: Vec<RoleId> = (0..14)
        .map(|i| mk_role(&e, &realm, &format!("r{i}"), "docs.read"))
        .collect();
    for i in 0..13 {
        let mut role = RoleEngine::get_role(&e, &realm, &chain[i])
            .expect("get")
            .expect("role");
        role.parent_roles = vec![chain[i + 1].clone()];
        e.import_role(&realm, &role, true).expect("an old chain");
    }
    for role in [&chain[1], &chain[12]] {
        assert_eq!(
            set_parents(&e, &realm, role, &[])
                .expect("removing a parent")
                .parent_roles,
            []
        );
    }
}

#[test]
fn a_group_chain_never_grows_past_what_its_members_can_resolve() {
    let (e, realm) = mk_engine();
    let chain: Vec<_> = (0..11)
        .map(|i| mk_group(&e, &realm, &format!("g{i}")))
        .collect();
    let user = UserId::generate();
    e.add_group_member(&realm, &chain[0], &GroupMember::User(user.clone()))
        .expect("member");

    for i in 0..9 {
        e.add_group_member(&realm, &chain[i + 1], &GroupMember::Group(chain[i].clone()))
            .expect("within the limit");
    }
    let refused = e.add_group_member(&realm, &chain[10], &GroupMember::Group(chain[9].clone()));
    assert!(
        matches!(
            refused,
            Err(RbacError::DepthExceeded {
                kind: crate::rbac::TraversalKind::GroupMembership,
                limit: 10
            })
        ),
        "{refused:?}"
    );
    e.resolve_permissions(&user, &realm, None, None)
        .expect("the member of the innermost group still resolves");
}

#[test]
fn a_restore_that_renames_a_role_takes_its_holders_along_and_frees_the_old_name() {
    let (e, realm) = mk_engine();
    let org = OrganizationId::new(uuid::Uuid::new_v4());
    let user = UserId::generate();
    let id = mk_role(&e, &realm, "billing", "docs.read");
    let backup = RoleEngine::get_role(&e, &realm, &id)
        .expect("get")
        .expect("role");
    rename_role(&e, &realm, &id, "finance");
    e.add_additional_role(&realm, &org, &user, "finance", None)
        .expect("extra role");

    e.import_role(&realm, &backup, true).expect("import");
    assert_eq!(
        e.list_additional_roles(&realm, &org, &user).expect("list"),
        ["billing"]
    );
    assert_eq!(
        org_permissions(&e, &realm, &org, &user),
        [perm("docs.read")]
    );

    mk_role(&e, &realm, "finance", "docs.delete");
    assert_eq!(
        org_permissions(&e, &realm, &org, &user),
        [perm("docs.read")],
        "the old name is free and reaches nobody"
    );
}

#[test]
fn a_role_that_lost_its_name_leaves_the_new_owner_alone() {
    let (e, realm) = mk_engine();
    let org = OrganizationId::new(uuid::Uuid::new_v4());
    let user = UserId::generate();
    let first = mk_role(&e, &realm, "billing", "docs.delete");
    let (source, from) = mk_engine();
    let second = mk_role(&source, &from, "billing", "docs.read");
    let mut role = RoleEngine::get_role(&source, &from, &second)
        .expect("get")
        .expect("role");
    role.realm_id = realm.clone();
    e.import_role(&realm, &role, false).expect("import");
    e.add_additional_role(&realm, &org, &user, "billing", None)
        .expect("extra role");

    rename_role(&e, &realm, &first, "owner");

    let owner = e.get_role_by_name(&realm, "billing").expect("get");
    assert_eq!(owner.expect("still there").id, second);
    assert_eq!(
        org_permissions(&e, &realm, &org, &user),
        [perm("docs.read")]
    );
}

fn at_the_same_time<A: Send, B: Send>(
    a: impl FnOnce() -> A + Send,
    b: impl FnOnce() -> B + Send,
) -> (A, B) {
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        let a = threads.spawn(|| {
            start.wait();
            a()
        });
        start.wait();
        let b = b();
        (a.join().expect("thread"), b)
    })
}

#[test]
fn a_rename_beside_a_creation_or_a_deletion_leaves_one_role_per_name() {
    let (e, realm) = mk_engine();
    let rename = |id: &RoleId, name: &str| {
        e.update_role(
            &realm,
            id,
            &UpdateRoleRequest {
                name: Some(name.to_string()),
                ..Default::default()
            },
        )
    };
    let create = |name: &str| {
        e.create_role(
            &realm,
            &CreateRoleRequest {
                name: name.to_string(),
                ..Default::default()
            },
        )
    };
    for round in 0..300 {
        let (old, new) = (format!("old-{round}"), format!("new-{round}"));
        let id = mk_role(&e, &realm, &old, "docs.read");
        let (renamed, created) = at_the_same_time(|| rename(&id, &new), || create(&new));
        assert_ne!(
            renamed.is_ok(),
            created.is_ok(),
            "round {round}: one of the two gets the name"
        );
        if renamed.is_err() {
            rename(&id, &format!("{new}-late")).expect("rename");
        }

        let gone = format!("gone-{round}");
        let (_, deleted) =
            at_the_same_time(|| rename(&id, &gone), || e.delete_role(&realm, &id, true));
        deleted.expect("delete");
        create(&gone).expect("the name of a deleted role is free");
    }
}

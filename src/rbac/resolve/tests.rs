use super::*;
use crate::core::Timestamp;
use std::collections::HashMap;

struct Fake {
    parents: HashMap<String, Vec<GroupId>>,
    user_asgn: HashMap<UserId, Vec<RoleAssignment>>,
    group_asgn: HashMap<GroupId, Vec<RoleAssignment>>,
    roles: HashMap<RoleId, Role>,
    group_slugs: HashMap<GroupId, String>,
    scopes: HashMap<String, Option<Vec<Permission>>>,
    user_perms: HashMap<UserId, Vec<UserPermissionGrant>>,
    resource_scopes: HashMap<String, HashMap<String, Option<Vec<Permission>>>>,
    archived: HashSet<Permission>,
}

impl Fake {
    fn new() -> Self {
        Self {
            parents: HashMap::new(),
            user_asgn: HashMap::new(),
            group_asgn: HashMap::new(),
            roles: HashMap::new(),
            group_slugs: HashMap::new(),
            scopes: HashMap::new(),
            user_perms: HashMap::new(),
            resource_scopes: HashMap::new(),
            archived: HashSet::new(),
        }
    }

    fn key_of(m: &GroupMember) -> String {
        match m {
            GroupMember::User(u) => format!("u:{}", u.as_uuid()),
            GroupMember::Group(g) => format!("g:{}", g.as_uuid()),
        }
    }

    fn add_parent(&mut self, child: &GroupMember, parent: GroupId) {
        self.parents
            .entry(Self::key_of(child))
            .or_default()
            .push(parent);
    }

    fn upsert_role(&mut self, role: Role) {
        self.roles.insert(role.id.clone(), role);
    }

    fn upsert_group_slug(&mut self, g: &GroupId, slug: &str) {
        self.group_slugs.insert(g.clone(), slug.to_string());
    }

    fn set_scope(&mut self, name: &str, perms: Option<Vec<Permission>>) {
        self.scopes.insert(name.to_string(), perms);
    }
}

fn lookup(row: Option<&Option<Vec<Permission>>>) -> ScopeLookup {
    match row {
        None => ScopeLookup::Missing,
        Some(None) => ScopeLookup::NoNarrowing,
        Some(Some(list)) => ScopeLookup::Bundle(list.clone()),
    }
}

impl Resolver for Fake {
    fn parent_groups_of(
        &self,
        _r: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<GroupId>, RbacError> {
        Ok(self
            .parents
            .get(&Self::key_of(member))
            .cloned()
            .unwrap_or_default())
    }

    fn user_assignments(
        &self,
        _r: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        Ok(self.user_asgn.get(user_id).cloned().unwrap_or_default())
    }

    fn group_assignments(
        &self,
        _r: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        Ok(self.group_asgn.get(group_id).cloned().unwrap_or_default())
    }

    fn get_role(&self, _r: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        Ok(self.roles.get(role_id).cloned())
    }

    fn get_group_slug(
        &self,
        _r: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<String>, RbacError> {
        Ok(self.group_slugs.get(group_id).cloned())
    }

    fn scope_permissions(&self, _r: &RealmId, scope_name: &str) -> Result<ScopeLookup, RbacError> {
        Ok(lookup(self.scopes.get(scope_name)))
    }

    fn user_permissions(
        &self,
        _r: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        Ok(self.user_perms.get(user_id).cloned().unwrap_or_default())
    }

    fn get_role_id_by_name(&self, _r: &RealmId, name: &str) -> Result<Option<RoleId>, RbacError> {
        Ok(self
            .roles
            .values()
            .find(|r| r.name == name)
            .map(|r| r.id.clone()))
    }

    fn additional_roles(
        &self,
        _r: &RealmId,
        _org_id: &OrganizationId,
        _user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        Ok(Vec::new())
    }

    fn permission_archived(
        &self,
        _r: &RealmId,
        permission: &Permission,
    ) -> Result<bool, RbacError> {
        Ok(self.archived.contains(permission))
    }

    fn first_unknown_permission(
        &self,
        _r: &RealmId,
        permissions: BTreeSet<Permission>,
    ) -> Result<Option<Permission>, RbacError> {
        Ok(permissions.into_iter().find(|permission| {
            !self.archived.contains(permission)
                && !self
                    .roles
                    .values()
                    .any(|role| role.permissions.contains(permission))
        }))
    }

    fn resource_scope_permissions(
        &self,
        _r: &RealmId,
        resource_uri: &Uri,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        Ok(lookup(
            self.resource_scopes
                .get(resource_uri.as_str())
                .and_then(|scopes| scopes.get(scope_name)),
        ))
    }
}

fn mk_role(realm: &RealmId, name: &str, perms: &[&str], parents: Vec<RoleId>) -> Role {
    Role {
        id: RoleId::generate(),
        realm_id: realm.clone(),
        name: name.to_string(),
        description: None,
        permissions: perms
            .iter()
            .map(|p| Permission::new(*p).expect("valid perm in test"))
            .collect(),
        parent_roles: parents,
        scope_kind: crate::rbac::RoleScopeKind::Realm,
        status: crate::rbac::RoleStatus::Active,
        yaml_managed: false,
        created_at: Timestamp::from_micros(1),
        updated_at: Timestamp::from_micros(1),
    }
}

fn mk_asgn(realm: &RealmId, subject: Subject, role_id: RoleId, scope: Scope) -> RoleAssignment {
    RoleAssignment {
        id: crate::rbac::types::AssignmentId::generate(),
        realm_id: realm.clone(),
        subject,
        role_id,
        scope,
        assigned_at: Timestamp::from_micros(1),
        assigned_by: None,
    }
}

#[test]
fn worked_example_resolves_to_union_of_docs_perms() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let leads = GroupId::generate();
    let engineers = GroupId::generate();

    let mut fake = Fake::new();
    fake.upsert_group_slug(&leads, "leads");
    fake.upsert_group_slug(&engineers, "engineers");
    fake.add_parent(&GroupMember::User(alice.clone()), leads.clone());
    fake.add_parent(&GroupMember::Group(leads.clone()), engineers.clone());

    let docs_editor = mk_role(&realm, "docs.editor", &["docs.view", "docs.edit"], vec![]);
    let docs_admin = mk_role(
        &realm,
        "docs.admin",
        &["docs.delete"],
        vec![docs_editor.id.clone()],
    );
    let editor_id = docs_editor.id.clone();
    let admin_id = docs_admin.id.clone();
    fake.upsert_role(docs_editor);
    fake.upsert_role(docs_admin);

    fake.group_asgn.insert(
        engineers.clone(),
        vec![mk_asgn(
            &realm,
            Subject::Group(engineers.clone()),
            editor_id,
            Scope::Realm,
        )],
    );
    fake.group_asgn.insert(
        leads.clone(),
        vec![mk_asgn(
            &realm,
            Subject::Group(leads.clone()),
            admin_id,
            Scope::Realm,
        )],
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    let names: Vec<&str> = resolved
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    assert!(names.contains(&"docs.view"));
    assert!(names.contains(&"docs.edit"));
    assert!(names.contains(&"docs.delete"));
    assert_eq!(resolved.permissions.len(), 3, "expected exactly 3");
    assert!(resolved.roles.contains(&"docs.admin".to_string()));
    assert!(resolved.roles.contains(&"docs.editor".to_string()));
    assert!(resolved.groups.contains(&"leads".to_string()));
    assert!(resolved.groups.contains(&"engineers".to_string()));
}

#[test]
fn org_scope_only_applies_with_matching_oid() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let org_a = OrganizationId::generate();
    let org_b = OrganizationId::generate();

    let role = mk_role(&realm, "org.member", &["org.read"], vec![]);
    let role_id = role.id.clone();

    let mut fake = Fake::new();
    fake.upsert_role(role);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            role_id,
            Scope::Org {
                org_id: org_a.clone(),
            },
        )],
    );

    let none = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    assert_eq!(none.permissions, [] as [crate::rbac::types::Permission; 0]);

    let r_a = resolve_permissions(&fake, &alice, &realm, Some(&org_a), None).expect("resolve");
    assert_eq!(r_a.permissions.len(), 1);

    let r_b = resolve_permissions(&fake, &alice, &realm, Some(&org_b), None).expect("resolve");
    assert_eq!(r_b.permissions, [] as [crate::rbac::types::Permission; 0]);
}

#[test]
fn role_cycle_self_edge_returns_cycle_error() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let id = RoleId::generate();
    let role = Role {
        id: id.clone(),
        realm_id: realm.clone(),
        name: "r1".to_string(),
        description: None,
        permissions: vec![],
        parent_roles: vec![id.clone()],
        scope_kind: crate::rbac::RoleScopeKind::Realm,
        status: crate::rbac::RoleStatus::Active,
        yaml_managed: false,
        created_at: Timestamp::from_micros(1),
        updated_at: Timestamp::from_micros(1),
    };

    let mut fake = Fake::new();
    fake.upsert_role(role);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            id,
            Scope::Realm,
        )],
    );

    let result = resolve_permissions(&fake, &alice, &realm, None, None);
    match result {
        Err(RbacError::CycleDetected {
            kind: CycleKind::RoleComposition,
            ..
        }) => {}
        other => panic!("expected role-composition cycle, got {other:?}"),
    }
}

#[test]
fn role_cycle_three_hop_returns_cycle_error() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let id_a = RoleId::generate();
    let id_b = RoleId::generate();
    let id_c = RoleId::generate();

    let mk = |id: &RoleId, name: &str, parent: &RoleId| Role {
        id: id.clone(),
        realm_id: realm.clone(),
        name: name.to_string(),
        description: None,
        permissions: vec![],
        parent_roles: vec![parent.clone()],
        scope_kind: crate::rbac::RoleScopeKind::Realm,
        status: crate::rbac::RoleStatus::Active,
        yaml_managed: false,
        created_at: Timestamp::from_micros(1),
        updated_at: Timestamp::from_micros(1),
    };

    let mut fake = Fake::new();
    fake.upsert_role(mk(&id_a, "a", &id_b));
    fake.upsert_role(mk(&id_b, "b", &id_c));
    fake.upsert_role(mk(&id_c, "c", &id_a));
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            id_a,
            Scope::Realm,
        )],
    );

    match resolve_permissions(&fake, &alice, &realm, None, None) {
        Err(RbacError::CycleDetected {
            kind: CycleKind::RoleComposition,
            ..
        }) => {}
        other => panic!("expected CycleDetected, got {other:?}"),
    }
}

#[test]
fn role_diamond_does_not_false_positive_as_cycle() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let d = mk_role(&realm, "d", &["p.d"], vec![]);
    let b = mk_role(&realm, "b", &["p.b"], vec![d.id.clone()]);
    let c = mk_role(&realm, "c", &["p.c"], vec![d.id.clone()]);
    let a = mk_role(&realm, "a", &["p.a"], vec![b.id.clone(), c.id.clone()]);
    let a_id = a.id.clone();

    let mut fake = Fake::new();
    fake.upsert_role(a);
    fake.upsert_role(b);
    fake.upsert_role(c);
    fake.upsert_role(d);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            a_id,
            Scope::Realm,
        )],
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    assert_eq!(resolved.permissions.len(), 4, "expected p.a, p.b, p.c, p.d");
}

#[test]
fn role_depth_exceeds_limit_returns_error() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let mut ids: Vec<RoleId> = (0..=(MAX_ROLE_DEPTH + 2))
        .map(|_| RoleId::generate())
        .collect();
    ids.reverse();

    let mut fake = Fake::new();
    for window in ids.windows(2) {
        let child = &window[0];
        let parent = &window[1];
        fake.upsert_role(Role {
            id: child.clone(),
            realm_id: realm.clone(),
            name: format!("r_{}", child.as_uuid()),
            description: None,
            permissions: vec![],
            parent_roles: vec![parent.clone()],
            scope_kind: crate::rbac::RoleScopeKind::Realm,
            status: crate::rbac::RoleStatus::Active,
            yaml_managed: false,
            created_at: Timestamp::from_micros(1),
            updated_at: Timestamp::from_micros(1),
        });
    }
    let leaf = ids.last().expect("ids non-empty").clone();
    fake.upsert_role(Role {
        id: leaf,
        realm_id: realm.clone(),
        name: "leaf".to_string(),
        description: None,
        permissions: vec![],
        parent_roles: vec![],
        scope_kind: crate::rbac::RoleScopeKind::Realm,
        status: crate::rbac::RoleStatus::Active,
        yaml_managed: false,
        created_at: Timestamp::from_micros(1),
        updated_at: Timestamp::from_micros(1),
    });

    let head = ids.first().expect("ids non-empty").clone();
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            head,
            Scope::Realm,
        )],
    );

    let result = resolve_permissions(&fake, &alice, &realm, None, None);
    match result {
        Err(RbacError::DepthExceeded {
            kind: TraversalKind::RoleComposition,
            limit,
        }) => assert_eq!(limit, MAX_ROLE_DEPTH),
        other => panic!("expected role DepthExceeded, got {other:?}"),
    }
}

#[test]
fn group_depth_exceeds_limit_returns_error() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let groups: Vec<GroupId> = (0..=(MAX_GROUP_DEPTH + 2))
        .map(|_| GroupId::generate())
        .collect();

    let mut fake = Fake::new();
    for (i, g) in groups.iter().enumerate() {
        fake.upsert_group_slug(g, &format!("g{i}"));
    }
    fake.add_parent(&GroupMember::User(alice.clone()), groups[0].clone());
    for window in groups.windows(2) {
        fake.add_parent(&GroupMember::Group(window[0].clone()), window[1].clone());
    }

    let result = resolve_permissions(&fake, &alice, &realm, None, None);
    match result {
        Err(RbacError::DepthExceeded {
            kind: TraversalKind::GroupMembership,
            limit,
        }) => assert_eq!(limit, MAX_GROUP_DEPTH),
        other => panic!("expected group DepthExceeded, got {other:?}"),
    }
}

#[test]
fn groups_nested_as_deep_as_the_limit_resolve() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let mut fake = Fake::new();
    let mut member = GroupMember::User(alice.clone());
    for i in 0..MAX_GROUP_DEPTH {
        let group = GroupId::generate();
        fake.upsert_group_slug(&group, &format!("g{i}"));
        fake.add_parent(&member, group.clone());
        member = GroupMember::Group(group);
    }
    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    assert_eq!(resolved.groups.len(), MAX_GROUP_DEPTH);
}

#[test]
fn group_breadth_exceeds_limit_returns_error() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let mut fake = Fake::new();
    let join = |fake: &mut Fake, n: usize| {
        let g = GroupId::generate();
        fake.upsert_group_slug(&g, &format!("g{n}"));
        fake.add_parent(&GroupMember::User(alice.clone()), g);
    };
    for n in 0..MAX_GROUP_BREADTH {
        join(&mut fake, n);
    }
    let groups = bfs_groups(&fake, &realm, &alice).expect("at the limit");
    assert_eq!(groups.len(), MAX_GROUP_BREADTH);

    join(&mut fake, MAX_GROUP_BREADTH);
    let result = resolve_permissions(&fake, &alice, &realm, None, None);
    match result {
        Err(RbacError::BreadthExceeded {
            kind: TraversalKind::GroupMembership,
            limit,
        }) => assert_eq!(limit, MAX_GROUP_BREADTH),
        other => panic!("expected group BreadthExceeded, got {other:?}"),
    }
}

#[test]
fn group_cycle_does_not_loop_forever() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let a = GroupId::generate();
    let b = GroupId::generate();

    let mut fake = Fake::new();
    fake.upsert_group_slug(&a, "a");
    fake.upsert_group_slug(&b, "b");
    fake.add_parent(&GroupMember::User(alice.clone()), a.clone());
    fake.add_parent(&GroupMember::Group(a.clone()), b.clone());
    fake.add_parent(&GroupMember::Group(b.clone()), a.clone());

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    assert_eq!(resolved.groups.len(), 2);
}

#[test]
fn scope_narrowing_intersects_with_scope_perms() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let role = mk_role(
        &realm,
        "r",
        &["docs.view", "docs.edit", "hearth.admin"],
        vec![],
    );
    let rid = role.id.clone();
    let mut fake = Fake::new();
    fake.upsert_role(role);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            rid,
            Scope::Realm,
        )],
    );
    fake.set_scope(
        "docs",
        Some(vec![
            Permission::new("docs.view").expect("valid"),
            Permission::new("docs.edit").expect("valid"),
        ]),
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, Some("docs")).expect("resolve");
    let names: Vec<&str> = resolved
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    assert!(names.contains(&"docs.view"));
    assert!(names.contains(&"docs.edit"));
    assert!(!names.contains(&"hearth.admin"));
    assert_eq!(resolved.permissions.len(), 2);
}

#[test]
fn scope_none_means_no_narrowing() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let role = mk_role(&realm, "r", &["docs.view", "hearth.admin"], vec![]);
    let rid = role.id.clone();
    let mut fake = Fake::new();
    fake.upsert_role(role);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            rid,
            Scope::Realm,
        )],
    );
    fake.set_scope("openid", None);

    let resolved =
        resolve_permissions(&fake, &alice, &realm, None, Some("openid")).expect("resolve");
    assert_eq!(resolved.permissions.len(), 2);
}

#[test]
fn scope_unknown_narrows_to_empty() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let role = mk_role(&realm, "r", &["docs.view"], vec![]);
    let rid = role.id.clone();
    let mut fake = Fake::new();
    fake.upsert_role(role);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            rid,
            Scope::Realm,
        )],
    );

    let resolved =
        resolve_permissions(&fake, &alice, &realm, None, Some("unknown_scope")).expect("resolve");
    assert_eq!(
        resolved.permissions,
        [] as [crate::rbac::types::Permission; 0]
    );
}

#[test]
fn permissions_are_deduplicated_and_sorted() {
    let realm = RealmId::generate();
    let alice = UserId::generate();

    let r1 = mk_role(&realm, "r1", &["b.x", "a.x"], vec![]);
    let r2 = mk_role(&realm, "r2", &["a.x", "c.x"], vec![]);
    let r1_id = r1.id.clone();
    let r2_id = r2.id.clone();
    let mut fake = Fake::new();
    fake.upsert_role(r1);
    fake.upsert_role(r2);
    fake.user_asgn.insert(
        alice.clone(),
        vec![
            mk_asgn(&realm, Subject::User(alice.clone()), r1_id, Scope::Realm),
            mk_asgn(&realm, Subject::User(alice.clone()), r2_id, Scope::Realm),
        ],
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    let names: Vec<&str> = resolved
        .permissions
        .iter()
        .map(Permission::as_str)
        .collect();
    assert_eq!(names, vec!["a.x", "b.x", "c.x"]);
}

#[test]
fn missing_role_is_tolerated_at_resolve_time() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let dangling = RoleId::generate();

    let mut fake = Fake::new();
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            dangling,
            Scope::Realm,
        )],
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("resolve");
    assert_eq!(
        resolved.permissions,
        [] as [crate::rbac::types::Permission; 0]
    );
    assert_eq!(resolved.roles, [] as [std::string::String; 0]);
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn perm_vocab() -> Vec<&'static str> {
        vec![
            "docs.view",
            "docs.edit",
            "docs.delete",
            "org.billing.view",
            "org.billing.admin",
            "users.list",
            "users.invite",
            "a.b",
            "z.a",
            "m.n.o",
        ]
    }

    proptest! {
        #[test]
        fn resolved_permissions_are_sorted_and_deduped(
            per_role in proptest::collection::vec(
                proptest::collection::vec(0usize..10, 0..6),
                1..5,
            ),
        ) {
            let realm = RealmId::generate();
            let alice = UserId::generate();
            let vocab = perm_vocab();

            let mut fake = Fake::new();
            let mut asgns = Vec::new();
            for idx_set in &per_role {
                let perm_strs: Vec<&str> = idx_set
                    .iter()
                    .flat_map(|i| std::iter::repeat_n(vocab[*i], 2))
                    .collect();
                let role = mk_role(&realm, "r", &perm_strs, vec![]);
                let rid = role.id.clone();
                fake.upsert_role(role);
                asgns.push(mk_asgn(
                    &realm,
                    Subject::User(alice.clone()),
                    rid,
                    Scope::Realm,
                ));
            }
            fake.user_asgn.insert(alice.clone(), asgns);

            let resolved = resolve_permissions(&fake, &alice, &realm, None, None)
                .expect("resolve");

            let sorted: Vec<_> = {
                let mut v = resolved.permissions.clone();
                v.sort();
                v
            };
            prop_assert_eq!(&resolved.permissions, &sorted);

            let mut seen = std::collections::HashSet::new();
            for p in &resolved.permissions {
                prop_assert!(
                    seen.insert(p.as_str().to_string()),
                    "duplicate permission in resolved set: {}", p.as_str()
                );
            }

            let mut roles_sorted = resolved.roles.clone();
            roles_sorted.sort();
            prop_assert_eq!(&resolved.roles, &roles_sorted);

            let mut groups_sorted = resolved.groups.clone();
            groups_sorted.sort();
            prop_assert_eq!(&resolved.groups, &groups_sorted);
        }
    }
}

#[test]
fn resolve_with_dangling_role_emits_orphan_event_and_succeeds() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let dangling = RoleId::generate();

    let mut fake = Fake::new();
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            dangling,
            Scope::Realm,
        )],
    );

    let resolved = resolve_permissions(&fake, &alice, &realm, None, None).expect("must not error");
    assert_eq!(
        resolved.permissions,
        [] as [crate::rbac::types::Permission; 0]
    );
    assert_eq!(resolved.roles, [] as [std::string::String; 0]);
}

const MCP: &str = "https://mcp.acme.com";

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn scope_fixture() -> (Fake, RealmId, UserId) {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let mut fake = Fake::new();
    let role = mk_role(&realm, "reader", &["docs.read", "org.read"], vec![]);
    fake.user_asgn.insert(
        alice.clone(),
        vec![mk_asgn(
            &realm,
            Subject::User(alice.clone()),
            role.id.clone(),
            Scope::Realm,
        )],
    );
    fake.roles.insert(role.id.clone(), role);
    let perms = |list: &[&str]| -> Option<Vec<Permission>> {
        Some(
            list.iter()
                .map(|p| Permission::new(*p).expect("perm"))
                .collect(),
        )
    };
    fake.scopes.insert("openid".into(), None);
    fake.scopes.insert(
        "read:docs".into(),
        perms(&["docs.read", "docs.list", "docs.share"]),
    );
    fake.scopes
        .insert("view:docs".into(), perms(&["docs.read"]));
    fake.scopes.insert("org".into(), perms(&["org.read"]));
    fake.resource_scopes.insert(
        MCP.to_string(),
        HashMap::from([("mcp:tools:invoke".to_string(), perms(&["docs.read"]))]),
    );
    (fake, realm, alice)
}

#[test]
fn scope_definitions_read_the_registry_not_the_user() {
    let (fake, realm, _alice) = scope_fixture();
    let realm_defs = scope_definitions(
        &fake,
        &realm,
        &strings(&["openid", "read:docs", "view:docs", "docs.delete", "nope"]),
        None,
    )
    .expect("definitions");
    assert_eq!(
        realm_defs,
        strings(&["docs.delete", "docs.list", "docs.read", "docs.share"])
    );
    let uri = Uri::try_from(MCP.to_string()).expect("uri");
    let resource_defs = scope_definitions(
        &fake,
        &realm,
        &strings(&["openid", "mcp:tools:invoke", "read:docs"]),
        Some(&uri),
    )
    .expect("definitions");
    assert_eq!(
        resource_defs,
        strings(&["docs.read"]),
        "under a resource only its own bundles count"
    );
}

fn resolve_scopes(
    fake: &Fake,
    realm: &RealmId,
    user: Option<&UserId>,
    requested: &[&str],
    trust_level: ClientTrustLevel,
    mode: ScopeMode,
    declared: &[&str],
    resource: Option<&str>,
) -> Result<ResolvedPermissions, RbacError> {
    let requested = strings(requested);
    let declared = strings(declared);
    let uri = resource.map(|r| Uri::try_from(r.to_string()).expect("uri"));
    resolve_with_scopes(
        fake,
        realm,
        &ScopeRequest {
            user_id: user,
            org_id: None,
            requested: &requested,
            trust_level,
            declared: &declared,
            resource: uri.as_ref(),
            mode,
            narrowed: false,
            user_follows: false,
            tool_groups: &ToolGroupMap::default(),
        },
    )
}

fn perm_names(r: &ResolvedPermissions) -> Vec<&str> {
    r.permissions.iter().map(Permission::as_str).collect()
}

use ClientTrustLevel::{FirstParty, ThirdParty};
use ScopeMode::{Reissue, Request};

#[test]
fn a_bundle_is_granted_only_when_fully_held() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["read:docs", "docs.read"],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("first-party partial grant");
    assert_eq!(r.granted_scopes, strings(&["docs.read"]));
    assert_eq!(perm_names(&r), vec!["docs.read"]);
}

#[test]
fn a_third_party_client_never_gets_an_unsatisfiable_bundle() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "read:docs"],
        ThirdParty,
        Request,
        &[],
        None,
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn an_unknown_scope_is_refused_for_every_trust_level() {
    let (f, realm, alice) = scope_fixture();
    for requested in [["openid", "nosuch:bundle"], ["openid", "nosuchword"]] {
        for trust in [FirstParty, ThirdParty] {
            let r = resolve_scopes(
                &f,
                &realm,
                Some(&alice),
                &requested,
                trust,
                Request,
                &[],
                None,
            );
            assert!(
                matches!(r, Err(RbacError::InvalidScope { .. })),
                "{requested:?} {trust:?}: {r:?}"
            );
        }
    }
}

#[test]
fn an_undeclared_scope_is_refused_for_every_trust_level() {
    let (f, realm, alice) = scope_fixture();
    for trust in [FirstParty, ThirdParty] {
        let r = resolve_scopes(
            &f,
            &realm,
            Some(&alice),
            &["view:docs", "org"],
            trust,
            Request,
            &["view:docs"],
            None,
        );
        assert!(
            matches!(r, Err(RbacError::InvalidScope { .. })),
            "{trust:?}: {r:?}"
        );
    }
}

#[test]
fn a_bare_word_realm_scope_narrows_like_a_bundle() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["org"],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("org");
    assert_eq!(r.granted_scopes, strings(&["org"]));
    assert_eq!(perm_names(&r), vec!["org.read"]);
}

#[test]
fn only_resource_bundles_apply_under_a_resource() {
    let (f, realm, alice) = scope_fixture();
    for requested in [
        ["openid", "view:docs"],
        ["openid", "docs.read"],
        ["openid", "org"],
    ] {
        let r = resolve_scopes(
            &f,
            &realm,
            Some(&alice),
            &requested,
            FirstParty,
            Request,
            &[],
            Some(MCP),
        );
        assert!(
            matches!(r, Err(RbacError::InvalidScope { .. })),
            "{requested:?}: {r:?}"
        );
    }
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "mcp:tools:invoke"],
        ThirdParty,
        Request,
        &["mcp:tools:invoke"],
        Some(MCP),
    )
    .expect("resource bundle");
    assert_eq!(r.granted_scopes, strings(&["openid", "mcp:tools:invoke"]));
    assert_eq!(perm_names(&r), vec!["docs.read"]);
}

#[test]
fn a_scope_that_is_no_bundle_never_applies_under_a_resource() {
    let (mut f, realm, alice) = scope_fixture();
    let rows = f.resource_scopes.get_mut(MCP).expect("resource");
    rows.insert(
        "org".to_string(),
        Some(vec![Permission::new("org.read").expect("perm")]),
    );
    let uri = Uri::try_from(MCP.to_string()).expect("uri");
    assert_eq!(
        scope_definitions(&f, &realm, &strings(&["org"]), Some(&uri)).expect("definitions"),
        Vec::<String>::new()
    );
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "org"],
        FirstParty,
        Request,
        &[],
        Some(MCP),
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn on_reissue_an_undeclared_scope_stays_with_a_first_party_client_only() {
    let (f, realm, alice) = scope_fixture();
    for (trust_level, expected) in [
        (FirstParty, vec!["openid", "view:docs"]),
        (ThirdParty, vec!["openid"]),
    ] {
        let r = resolve_scopes(
            &f,
            &realm,
            Some(&alice),
            &["openid", "view:docs"],
            trust_level,
            Reissue,
            &["read:docs"],
            None,
        )
        .expect("reissue");
        assert_eq!(r.granted_scopes, strings(&expected), "{trust_level:?}");
    }
}

#[test]
fn the_organizations_of_a_user_come_from_roles_groups_and_grants() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let group = GroupId::generate();
    let role = RoleId::generate();
    let [by_role, by_group, by_grant] = [(); 3].map(|()| OrganizationId::generate());
    let in_org = |org_id: &OrganizationId| Scope::Org {
        org_id: org_id.clone(),
    };
    let mut fake = Fake::new();
    fake.add_parent(&GroupMember::User(alice.clone()), group.clone());
    let user = Subject::User(alice.clone());
    fake.user_asgn.insert(
        alice.clone(),
        vec![
            mk_asgn(&realm, user.clone(), role.clone(), in_org(&by_role)),
            mk_asgn(&realm, user, role.clone(), Scope::Realm),
        ],
    );
    fake.group_asgn.insert(
        group.clone(),
        vec![mk_asgn(
            &realm,
            Subject::Group(group),
            role,
            in_org(&by_group),
        )],
    );
    fake.user_perms.insert(
        alice.clone(),
        vec![UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: alice.clone(),
            permission: Permission::new("docs.read").expect("perm"),
            scope: in_org(&by_grant),
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        }],
    );
    assert_eq!(
        org_contexts(&fake, &realm, &alice).expect("contexts"),
        BTreeSet::from([by_role, by_group, by_grant])
    );
}

#[test]
fn a_direct_grant_is_a_source_only_for_its_permission_and_in_the_realm() {
    let realm = RealmId::generate();
    let alice = UserId::generate();
    let read = Permission::new("docs.read").expect("perm");
    let sources = |permission: &str, scope: Scope| {
        let mut fake = Fake::new();
        fake.user_perms.insert(
            alice.clone(),
            vec![UserPermissionGrant {
                realm_id: realm.clone(),
                user_id: alice.clone(),
                permission: Permission::new(permission).expect("perm"),
                scope,
                granted_at: Timestamp::from_micros(1),
                granted_by: None,
            }],
        );
        permission_sources(&fake, &realm, &alice, &read)
            .expect("sources")
            .len()
    };
    let org_id = OrganizationId::generate();
    assert_eq!(sources("docs.read", Scope::Realm), 1);
    assert_eq!(sources("docs.write", Scope::Realm), 0);
    assert_eq!(sources("docs.read", Scope::Org { org_id }), 0);
}

#[test]
fn a_resource_bundle_must_be_declared_too() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["mcp:tools:invoke"],
        ThirdParty,
        Request,
        &["view:docs"],
        Some(MCP),
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn only_oidc_scopes_give_first_party_the_full_set_and_third_party_nothing() {
    let (f, realm, alice) = scope_fixture();
    let first = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "profile"],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("first");
    assert_eq!(perm_names(&first), vec!["docs.read", "org.read"]);
    let third = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "profile"],
        ThirdParty,
        Request,
        &[],
        None,
    )
    .expect("third");
    assert_eq!(third.granted_scopes, strings(&["openid", "profile"]));
    assert!(
        third.permissions.is_empty(),
        "a third-party OIDC-only grant carries no permission"
    );
}

#[test]
fn every_requested_bundle_dropped_means_no_permissions() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "read:docs"],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("first-party drop");
    assert_eq!(r.granted_scopes, strings(&["openid"]));
    assert!(r.permissions.is_empty(), "no permission is granted");
}

#[test]
fn nothing_grantable_is_refused() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["read:docs"],
        FirstParty,
        Request,
        &[],
        None,
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn reissue_drops_an_ungrantable_scope_for_every_trust_level() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "read:docs", "view:docs"],
        ThirdParty,
        Reissue,
        &[],
        None,
    )
    .expect("reissue drops");
    assert_eq!(r.granted_scopes, strings(&["openid", "view:docs"]));
    assert_eq!(perm_names(&r), vec!["docs.read"]);
}

#[test]
fn a_narrowed_grant_never_widens_to_the_full_set() {
    let (f, realm, alice) = scope_fixture();
    let requested = strings(&["openid"]);
    let r = resolve_with_scopes(
        &f,
        &realm,
        &ScopeRequest {
            user_id: Some(&alice),
            org_id: None,
            requested: &requested,
            trust_level: FirstParty,
            declared: &[],
            resource: None,
            mode: Reissue,
            narrowed: true,
            user_follows: false,
            tool_groups: &ToolGroupMap::default(),
        },
    )
    .expect("reissue");
    assert!(r.permissions.is_empty(), "no permission is granted");
    assert!(r.scope_narrowed);
}

#[test]
fn reissue_refuses_a_scope_the_registry_no_longer_knows() {
    let (f, realm, alice) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &["openid", "gone:bundle"],
        FirstParty,
        Reissue,
        &[],
        None,
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn only_a_new_request_is_refused_for_a_permission_that_nobody_knows() {
    let (f, realm, alice) = scope_fixture();
    let resolve = |mode| {
        let scopes = ["docs.read", "ghost.read"];
        resolve_scopes(
            &f,
            &realm,
            Some(&alice),
            &scopes,
            FirstParty,
            mode,
            &[],
            None,
        )
    };
    match resolve(Request) {
        Err(RbacError::InvalidScope { reason }) => {
            assert_eq!(reason, "unknown scope 'ghost.read'");
        }
        other => panic!("a new request must be refused, got {other:?}"),
    }
    let again = resolve(Reissue).expect("a refresh drops the scope");
    assert_eq!(again.granted_scopes, strings(&["docs.read"]));
}

#[test]
fn a_permission_that_nobody_knows_is_refused_before_the_user_is_known() {
    let (f, realm, _) = scope_fixture();
    let resolve = |scope: &str, user_follows| {
        resolve_with_scopes(
            &f,
            &realm,
            &ScopeRequest {
                user_id: None,
                org_id: None,
                requested: &strings(&[scope]),
                trust_level: FirstParty,
                declared: &[],
                resource: None,
                mode: Request,
                narrowed: false,
                user_follows,
                tool_groups: &ToolGroupMap::default(),
            },
        )
        .map(|r| r.granted_scopes)
    };
    let refused = resolve("ghost.read", true);
    assert!(
        matches!(refused, Err(RbacError::InvalidScope { .. })),
        "{refused:?}"
    );
    for (scope, user_follows) in [
        ("docs.read", true),
        ("read:docs", true),
        ("ghost.read", false),
    ] {
        let granted = resolve(scope, user_follows).expect("granted");
        assert_eq!(granted, strings(&[scope]), "user_follows={user_follows}");
    }
}

#[test]
fn without_a_user_legal_scopes_are_granted_with_no_permissions() {
    let (f, realm, _) = scope_fixture();
    let r = resolve_scopes(
        &f,
        &realm,
        None,
        &["read:docs"],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("client credentials");
    assert_eq!(r.granted_scopes, strings(&["read:docs"]));
    assert!(r.scope_narrowed, "a bundle narrows the token");
    assert!(r.permissions.is_empty() && r.roles.is_empty());
    let r = resolve_scopes(
        &f,
        &realm,
        None,
        &["nosuch:bundle"],
        FirstParty,
        Request,
        &[],
        None,
    );
    assert!(matches!(r, Err(RbacError::InvalidScope { .. })), "{r:?}");
}

#[test]
fn an_empty_request_depends_on_the_trust_level() {
    let (f, realm, alice) = scope_fixture();
    let first = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &[],
        FirstParty,
        Request,
        &[],
        None,
    )
    .expect("first");
    assert_eq!(perm_names(&first), vec!["docs.read", "org.read"]);
    let third = resolve_scopes(
        &f,
        &realm,
        Some(&alice),
        &[],
        ThirdParty,
        Request,
        &[],
        None,
    );
    assert!(
        matches!(third, Err(RbacError::InvalidScope { .. })),
        "{third:?}"
    );
}

#[test]
fn live_narrowing_keeps_a_tool_deny() {
    let (mut f, realm, alice) = scope_fixture();
    let role = mk_role(
        &realm,
        "restricted",
        &[
            "tool.mail.deny",
            "toolgroup.suite.deny",
            "docs.deny",
            "tool.deny",
        ],
        vec![],
    );
    f.user_asgn.get_mut(&alice).expect("alice").push(mk_asgn(
        &realm,
        Subject::User(alice.clone()),
        role.id.clone(),
        Scope::Realm,
    ));
    f.roles.insert(role.id.clone(), role);
    let r = resolve_permissions(&f, &alice, &realm, None, Some("view:docs")).expect("resolve");
    assert_eq!(
        perm_names(&r),
        vec!["docs.read", "tool.mail.deny", "toolgroup.suite.deny"]
    );
}

use super::*;
use crate::rbac::types::{Role, RoleScopeKind, RoleSpec};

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
fn a_file_role_never_makes_a_chain_its_holders_cannot_resolve() {
    let (e, realm) = mk_engine();
    let chain: Vec<RoleId> = (0..12)
        .map(|i| mk_role(&e, &realm, &format!("r{i}"), "docs.read"))
        .collect();
    let spec = |parents: &[&str]| RoleSpec {
        name: "from-file".to_string(),
        description: None,
        permissions: vec!["docs.read".to_string()],
        parent_names: parents.iter().map(ToString::to_string).collect(),
        scope_kind: RoleScopeKind::Realm,
    };
    e.reconcile_roles(&realm, &[spec(&[])]).expect("file role");
    let file = e
        .get_role_by_name(&realm, "from-file")
        .expect("lookup")
        .expect("role")
        .id;
    for i in 0..9 {
        set_parents(&e, &realm, &chain[i], &[&chain[i + 1]]).expect("within the limit");
    }
    set_parents(&e, &realm, &chain[9], &[&file]).expect("within the limit");
    let user = UserId::generate();
    assign(&e, &realm, &user, &chain[0]);

    let refused = e.reconcile_roles(&realm, &[spec(&["r11"])]);
    assert!(
        matches!(refused, Err(RbacError::DepthExceeded { .. })),
        "{refused:?}"
    );
    e.resolve_permissions(&user, &realm, None, None)
        .expect("the holder of the lowest role still resolves");
}

#[test]
fn an_old_chain_that_is_too_long_can_change_but_not_grow() {
    let (e, realm) = mk_engine();
    let chain: Vec<RoleId> = (0..16)
        .map(|i| mk_role(&e, &realm, &format!("r{i:02}"), "docs.read"))
        .collect();
    let other: Vec<RoleId> = (0..14)
        .map(|i| mk_role(&e, &realm, &format!("s{i:02}"), "docs.read"))
        .collect();
    for roles in [&chain, &other] {
        for pair in roles.windows(2) {
            let mut role = RoleEngine::get_role(&e, &realm, &pair[0])
                .expect("get")
                .expect("role");
            role.parent_roles = vec![pair[1].clone()];
            e.import_role(&realm, &role, true).expect("an old chain");
        }
    }
    let shorter = set_parents(&e, &realm, &chain[1], &[&other[1]]);
    assert_eq!(shorter.expect("shorter").parent_roles, [other[1].clone()]);
    let longer = set_parents(&e, &realm, &chain[1], &[&other[0]]);
    assert!(
        matches!(longer, Err(RbacError::DepthExceeded { .. })),
        "{longer:?}"
    );
}

#[test]
fn a_parent_that_is_named_twice_is_stored_once() {
    let (e, realm) = mk_engine();
    let parent = mk_role(&e, &realm, "parent", "docs.read");
    let child = mk_role(&e, &realm, "child", "docs.read");
    let updated = set_parents(&e, &realm, &child, &[&parent, &parent]).expect("update");
    assert_eq!(updated.parent_roles, std::slice::from_ref(&parent));
    let created = e
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "created".to_string(),
                parent_roles: vec![parent.clone(), parent.clone()],
                ..Default::default()
            },
        )
        .expect("create");
    assert_eq!(created.parent_roles, [parent]);
}

struct LockProbe {
    engine: std::sync::OnceLock<Arc<EmbeddedRbacEngine>>,
    free: std::sync::Mutex<Vec<bool>>,
}

impl SvBumper for LockProbe {
    fn bump_user_sessions(&self, _: &RealmId, _: &UserId) {
        let engine = self.engine.get().expect("engine");
        let free = engine.assign_write_lock.try_lock().is_ok();
        self.free.lock().expect("free").push(free);
    }
}

#[test]
fn raising_the_versions_of_a_groups_members_leaves_other_writes_free() {
    let (e, realm) = mk_engine();
    let e = Arc::new(e);
    let (outer, inner) = (mk_group(&e, &realm, "outer"), mk_group(&e, &realm, "inner"));
    let user = GroupMember::User(UserId::generate());
    e.add_group_member(&realm, &inner, &user).expect("member");

    let probe = Arc::new(LockProbe {
        engine: std::sync::OnceLock::new(),
        free: std::sync::Mutex::new(Vec::new()),
    });
    assert!(probe.engine.set(Arc::clone(&e)).is_ok());
    let bumper: Arc<dyn SvBumper> = probe.clone();
    e.init_sv_bumper(&bumper);
    e.add_group_member(&realm, &outer, &GroupMember::Group(inner))
        .expect("nest");
    e.add_group_member(&realm, &outer, &user).expect("member");
    assert_eq!(*probe.free.lock().expect("free"), [true, true]);
}

#[test]
fn a_role_that_lost_its_name_to_a_restored_one_still_counts_in_a_chain() {
    let (e, realm) = mk_engine();
    let give_parent = |role: &RoleId, parent: &RoleId| set_parents(&e, &realm, role, &[parent]);
    let chain = |name: &str, length: usize| {
        let ids: Vec<RoleId> = (0..length)
            .map(|n| mk_role(&e, &realm, &format!("{name}{n}"), "docs.read"))
            .collect();
        for pair in ids.windows(2) {
            give_parent(&pair[0], &pair[1]).expect("short chain");
        }
        ids
    };
    let lower = chain("lower", 5);
    let upper = chain("upper", 5);
    let nameless = mk_role(&e, &realm, "staff", "docs.read");
    give_parent(&nameless, &upper[0]).expect("6 roles");
    let mut restored = RoleEngine::get_role(&e, &realm, &nameless)
        .expect("get")
        .expect("role");
    restored.id = RoleId::generate();
    restored.parent_roles.clear();
    e.import_role(&realm, &restored, true).expect("restore");
    let listed = e.list_roles(&realm, None, usize::MAX).expect("roles").items;
    assert!(listed.iter().all(|r| r.id != nameless), "no name row left");

    give_parent(&lower[4], &nameless).expect("11 roles");
    let extra = mk_role(&e, &realm, "extra", "docs.read");
    for (role, parent) in [(&extra, &lower[0]), (&upper[4], &extra)] {
        assert!(
            matches!(
                give_parent(role, parent),
                Err(RbacError::DepthExceeded { .. })
            ),
            "12 roles in one chain"
        );
    }
    assert!(matches!(
        give_parent(&upper[4], &lower[0]),
        Err(RbacError::CycleDetected { .. })
    ));
}

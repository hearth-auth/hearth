use hearth_test_support::common;

use hearth::core::{RealmId, UserId};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission, RbacError,
    Scope, Subject, TraversalKind, UpdateRoleRequest,
};

fn p(s: &str) -> Permission {
    Permission::new(s).expect("valid perm in test")
}

#[test]
fn permission_grammar_basic_dotted_accepted() {
    assert_eq!(
        Permission::new("docs.read")
            .expect("docs.read is valid")
            .as_str(),
        "docs.read"
    );
    assert_eq!(
        Permission::new("org.billing.view")
            .expect("org.billing.view is valid")
            .as_str(),
        "org.billing.view"
    );
    assert_eq!(
        Permission::new("a.b.c.d")
            .expect("a.b.c.d is valid")
            .as_str(),
        "a.b.c.d"
    );
}

#[test]
fn permission_grammar_empty_rejected() {
    assert!(
        Permission::new("").is_err(),
        "empty string must be rejected"
    );
}

#[test]
fn permission_grammar_no_dot_rejected() {
    let err = Permission::new("docs").expect_err("single-segment must be rejected");
    assert!(err.contains("separator"), "got: {err}");
    let err = Permission::new("nodot").expect_err("single-segment must be rejected");
    assert!(err.contains("separator"), "got: {err}");
}

#[test]
fn permission_grammar_delimiter_chars_rejected() {
    let err = Permission::new("docs read").expect_err("space in permission must be rejected");
    assert!(err.contains("separator"), "space: got: {err}");
    let err = Permission::new("docs/read").expect_err("slash in permission must be rejected");
    assert!(err.contains("separator"), "slash: got: {err}");
    let err = Permission::new("docs:read").expect_err("colon in permission must be rejected");
    assert!(err.contains(':'), "colon: got: {err}");
}

#[test]
fn permission_grammar_length_over_128_rejected() {
    let seg = "a".repeat(65);
    let long = format!("{seg}.{seg}");
    assert!(long.len() > 128);
    let err = Permission::new(&long).expect_err("length > 128 must be rejected");
    assert!(err.contains("maximum length"), "got: {err}");
}

#[test]
fn permission_grammar_max_128_accepted() {
    let seg = "a".repeat(63);
    let s = format!("{seg}.{seg}");
    assert_eq!(s.len(), 127);
    assert_eq!(
        Permission::new(&s)
            .expect("length == 127 must be accepted")
            .as_str(),
        s.as_str()
    );
}

#[tokio::test]
async fn group_depth_cap_exceeded() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    let user = UserId::generate();

    let g0 = h
        .rbac()
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "g0".into(),
                slug: "g0".into(),
                description: None,
            },
        )
        .expect("g0");
    h.rbac()
        .add_group_member(&realm, &g0.id, &GroupMember::User(user.clone()))
        .expect("user in g0");

    let mut last_id = g0.id;
    let mut depth_err = None;
    for i in 1..=12 {
        let g = h
            .rbac()
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: format!("g{i}"),
                    slug: format!("g{i}"),
                    description: None,
                },
            )
            .expect("create group");
        match h
            .rbac()
            .add_group_member(&realm, &g.id, &GroupMember::Group(last_id.clone()))
        {
            Ok(_) => last_id = g.id,
            Err(e) => {
                depth_err = Some(e);
                break;
            }
        }
    }

    match depth_err {
        Some(RbacError::DepthExceeded {
            kind: TraversalKind::GroupMembership,
            ..
        }) => {}
        other => panic!("expected GroupMembership DepthExceeded, got {other:?}"),
    }
}

#[test]
fn invalid_permission_grammar_rejected_at_construction() {
    let err = Permission::new("").expect_err("empty string must be rejected");
    assert!(err.contains("empty"), "empty: got: {err}");
    let err = Permission::new("no-dot").expect_err("no namespace separator must be rejected");
    assert!(err.contains("separator"), "no-dot: got: {err}");
    let err =
        Permission::new("has space.x").expect_err("whitespace in permission must be rejected");
    assert!(err.contains("invalid character"), "whitespace: got: {err}");
    let err = Permission::new("slash/x.y").expect_err("slash in permission must be rejected");
    assert!(err.contains("invalid character"), "slash: got: {err}");
    let err = Permission::new("colon:x.y").expect_err("colon in permission must be rejected");
    assert!(err.contains(':'), "colon: got: {err}");
    let long = format!("a.{}", "z".repeat(130));
    let err = Permission::new(&long).expect_err("too-long permission must be rejected");
    assert!(err.contains("maximum length"), "too-long: got: {err}");
}

#[tokio::test]
async fn create_role_rejects_hearth_namespace_permission() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();

    let result = h.rbac().create_role(
        &realm,
        &CreateRoleRequest {
            name: "evil-role".into(),
            description: None,
            permissions: vec![Permission::new("hearth.admin").expect("valid grammar")],
            parent_roles: vec![],
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(RbacError::ReservedNamespace { .. })),
        "hearth.* permission must be rejected at create_role; got {result:?}"
    );
}

#[tokio::test]
async fn update_role_rejects_hearth_namespace_permission() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();

    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "safe-role".into(),
                description: None,
                permissions: vec![p("docs.read")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create");

    let result = h.rbac().update_role(
        &realm,
        &role.id,
        &UpdateRoleRequest {
            permissions: Some(vec![
                Permission::new("hearth.internal").expect("valid grammar")
            ]),
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(RbacError::ReservedNamespace { .. })),
        "hearth.* permission must be rejected at update_role; got {result:?}"
    );
}

#[tokio::test]
async fn multiple_hearth_namespace_permissions_rejected() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();

    let result = h.rbac().create_role(
        &realm,
        &CreateRoleRequest {
            name: "multi-evil".into(),
            description: None,
            permissions: vec![
                p("docs.read"),
                Permission::new("hearth.scope.impersonate").expect("valid grammar"),
            ],
            parent_roles: vec![],
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(RbacError::ReservedNamespace { .. })),
        "any hearth.* permission must cause ReservedNamespace; got {result:?}"
    );
}

#[tokio::test]
async fn token_size_cap_permissions_exceeded() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    let user = UserId::generate();

    for batch in 0..11usize {
        let count = if batch < 10 { 10 } else { 1 };
        let batch_perms: Vec<Permission> =
            (0..count).map(|i| p(&format!("ns{batch}.p{i}"))).collect();
        let role = h
            .rbac()
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: format!("bulk-{batch}"),
                    description: None,
                    permissions: batch_perms,
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create bulk role");
        h.rbac()
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign bulk role");
    }

    let result = h.rbac().resolve_permissions(&user, &realm, None, None);
    assert!(
        matches!(
            result,
            Err(RbacError::TokenSizeExceeded { ref limit, .. }) if limit == "permissions_per_token"
        ),
        "expected TokenSizeExceeded(permissions_per_token), got {result:?}"
    );
}

#[tokio::test]
async fn token_size_cap_roles_exceeded() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    let user = UserId::generate();

    for i in 0..51usize {
        let role = h
            .rbac()
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: format!("role-{i}"),
                    description: None,
                    permissions: vec![p(&format!("r{i}.act"))],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        h.rbac()
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
    }

    let result = h.rbac().resolve_permissions(&user, &realm, None, None);
    assert!(
        matches!(
            result,
            Err(RbacError::TokenSizeExceeded { ref limit, .. })
                if limit == "roles_per_token" || limit == "permissions_per_token"
        ),
        "expected TokenSizeExceeded for roles or permissions, got {result:?}"
    );
}

#[tokio::test]
async fn token_size_within_cap_succeeds() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    let user = UserId::generate();

    for i in 0..5usize {
        let role = h
            .rbac()
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: format!("small-{i}"),
                    description: None,
                    permissions: (0..5).map(|j| p(&format!("s{i}.p{j}"))).collect(),
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create");
        h.rbac()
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
    }

    let result = h.rbac().resolve_permissions(&user, &realm, None, None);
    assert!(
        result.is_ok(),
        "under-cap resolution must succeed; got {result:?}"
    );
    assert_eq!(result.expect("ok").permissions.len(), 25);
}

use super::*;
use crate::rbac::types::RoleScopeKind;

fn role_of_kind(engine: &EmbeddedRbacEngine, realm: &RealmId, kind: RoleScopeKind) -> RoleId {
    engine
        .create_role(
            realm,
            &CreateRoleRequest {
                name: format!("role.{kind:?}"),
                description: None,
                permissions: vec![perm("docs.read")],
                parent_roles: vec![],
                scope_kind: kind,
            },
        )
        .expect("create role")
        .id
}

#[test]
fn a_role_is_assigned_only_where_its_scope_kind_allows() {
    let (engine, realm) = mk_engine();
    let org = Scope::Org {
        org_id: OrganizationId::generate(),
    };
    for (kind, in_realm, in_org) in [
        (RoleScopeKind::Realm, true, false),
        (RoleScopeKind::Organization, false, true),
        (RoleScopeKind::Any, true, true),
    ] {
        let role_id = role_of_kind(&engine, &realm, kind);
        for (scope, allowed) in [(Scope::Realm, in_realm), (org.clone(), in_org)] {
            for subject in [
                Subject::User(UserId::generate()),
                Subject::Group(
                    engine
                        .create_group(
                            &realm,
                            &CreateGroupRequest {
                                name: "staff".to_string(),
                                slug: format!("g{}", uuid::Uuid::new_v4().simple()),
                                description: None,
                            },
                        )
                        .expect("group")
                        .id,
                ),
            ] {
                let answer = engine.assign_role(
                    &realm,
                    &AssignRoleRequest {
                        subject,
                        role_id: role_id.clone(),
                        scope: scope.clone(),
                        assigned_by: None,
                    },
                );
                if allowed {
                    answer.expect("allowed");
                } else {
                    assert!(
                        matches!(&answer, Err(RbacError::RoleScopeKind { kind: k, .. }) if *k == kind),
                        "{kind:?} at {scope:?}: {answer:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn an_extra_role_in_an_organization_is_not_a_realm_role() {
    let (engine, realm) = mk_engine();
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    for (kind, allowed) in [
        (RoleScopeKind::Realm, false),
        (RoleScopeKind::Organization, true),
        (RoleScopeKind::Any, true),
    ] {
        role_of_kind(&engine, &realm, kind);
        let name = format!("role.{kind:?}");
        let answer = engine.add_additional_role(&realm, &org, &user, &name, None);
        assert_eq!(answer.is_ok(), allowed, "{kind:?}: {answer:?}");
    }
}

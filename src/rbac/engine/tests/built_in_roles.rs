use super::*;
use crate::rbac::types::{RoleScopeKind, RoleStatus};

#[test]
fn seeding_gives_a_built_in_role_back_what_an_earlier_file_took_from_it() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let stored = |name: &str| {
        let role = engine.get_role_by_name(&realm, name).expect("read");
        role.expect("a built-in role")
    };
    for name in ["realm.admin", "org.owner"] {
        let before = stored(name);
        engine
            .modify_role(&realm, &before.id, |role| {
                role.permissions = Vec::new();
                role.parent_roles = Vec::new();
                role.scope_kind = RoleScopeKind::Any;
                role.status = RoleStatus::Archived;
                role.yaml_managed = true;
                Ok(())
            })
            .expect("what earlier versions did");

        engine.seed_realm(&realm).expect("the next start");

        assert_eq!(stored(name), before);
    }
}

#[test]
fn seeding_leaves_a_built_in_role_that_was_changed_by_hand() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let member = engine.get_role_by_name(&realm, "realm.member");
    let member = member.expect("read").expect("a built-in role").id;
    let more = UpdateRoleRequest {
        permissions: Some(vec![perm("docs.read")]),
        ..Default::default()
    };
    let changed = engine.update_role(&realm, &member, &more).expect("update");

    engine.seed_realm(&realm).expect("the next start");

    let stored = engine
        .get_role_by_name(&realm, "realm.member")
        .expect("read");
    assert_eq!(stored, Some(changed));
}

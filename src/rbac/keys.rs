use crate::core::{OrganizationId, RealmId, UserId};
pub(crate) use crate::storage::prefix_scan_end as prefix_end;

use super::types::{AssignmentId, GroupId, GroupMember, RoleId, Scope};

pub(crate) const RBAC_KEY_PREFIX: &[u8] = b"rba:";

pub(crate) const ROLE_PREFIX: &str = "rba:role:";
pub(crate) const ROLE_NAME_PREFIX: &str = "rba:role:name:";
pub(crate) const ROLE_LAST_USE_PREFIX: &str = "rba:role_use:";
pub(crate) const GROUP_LAST_USE_PREFIX: &str = "rba:group_use:";
pub(crate) const ROLE_HIERARCHY: &[u8] = b"rba:hierarchy:role";
pub(crate) const OPERATOR_TURN: &[u8] = b"rba:operator_turn";
pub(crate) const RIGHTS: &[u8] = b"rba:rights";
pub(crate) const GROUP_HIERARCHY: &[u8] = b"rba:hierarchy:group";
pub(crate) const GROUP_PREFIX: &str = "rba:group:";
pub(crate) const GROUP_SLUG_PREFIX: &str = "rba:group:slug:";
pub(crate) const ASSIGN_USER_PREFIX: &str = "rba:assign:user:";
pub(crate) const ASSIGN_GROUP_PREFIX: &str = "rba:assign:group:";
pub(crate) const ASSIGN_ROLE_PREFIX: &str = "rba:assign:role:";
pub(crate) const ASSIGN_PRI_PREFIX: &str = "rba:assign:pri:";
pub(crate) const GM_GROUP_PREFIX: &str = "rba:gm:group:";
pub(crate) const GM_MEMBER_PREFIX: &str = "rba:gm:member:";
pub(crate) const PERM_PREFIX: &str = "rba:perm:";
pub(crate) const SCOPE_PREFIX: &str = "rba:scope:";
pub(crate) const USER_PERM_PREFIX: &str = "rba:user_perm:";
pub(crate) const USER_PERM_BY_PERM_PREFIX: &str = "rba:user_perm:by_perm:";
pub(crate) const ORG_ROLE_PREFIX: &str = "rba:org_role:";
pub(crate) const FIRST_ADMINISTRATOR: &[u8] = b"rba:first_administrator";

pub(crate) fn encode_role(role_id: &RoleId) -> Vec<u8> {
    format!("{ROLE_PREFIX}{}", role_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_role_last_use(role_id: &RoleId) -> Vec<u8> {
    format!("{ROLE_LAST_USE_PREFIX}{}", role_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_group_last_use(group_id: &GroupId) -> Vec<u8> {
    format!("{GROUP_LAST_USE_PREFIX}{}", group_id.as_uuid()).into_bytes()
}

pub(crate) fn role_scan_prefix() -> &'static [u8] {
    ROLE_PREFIX.as_bytes()
}

pub(crate) fn is_role_name(key: &[u8]) -> bool {
    key.starts_with(ROLE_NAME_PREFIX.as_bytes())
}

pub(crate) fn encode_role_name(realm_id: &RealmId, name: &str) -> Vec<u8> {
    format!("{ROLE_NAME_PREFIX}{}:{name}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn role_name_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{ROLE_NAME_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_group(group_id: &GroupId) -> Vec<u8> {
    format!("{GROUP_PREFIX}{}", group_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_group_slug(realm_id: &RealmId, slug: &str) -> Vec<u8> {
    format!("{GROUP_SLUG_PREFIX}{}:{slug}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn group_slug_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{GROUP_SLUG_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_assignment(id: &AssignmentId) -> Vec<u8> {
    format!("{ASSIGN_PRI_PREFIX}{}", id.as_uuid()).into_bytes()
}

pub(crate) fn encode_assign_user(user_id: &UserId, id: &AssignmentId) -> Vec<u8> {
    format!("{ASSIGN_USER_PREFIX}{}:{}", user_id.as_uuid(), id.as_uuid()).into_bytes()
}

pub(crate) fn assign_user_scan_prefix(user_id: &UserId) -> Vec<u8> {
    format!("{ASSIGN_USER_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_assign_group(group_id: &GroupId, id: &AssignmentId) -> Vec<u8> {
    format!(
        "{ASSIGN_GROUP_PREFIX}{}:{}",
        group_id.as_uuid(),
        id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn assign_group_scan_prefix(group_id: &GroupId) -> Vec<u8> {
    format!("{ASSIGN_GROUP_PREFIX}{}:", group_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_assign_role(role_id: &RoleId, id: &AssignmentId) -> Vec<u8> {
    format!("{ASSIGN_ROLE_PREFIX}{}:{}", role_id.as_uuid(), id.as_uuid()).into_bytes()
}

pub(crate) fn assign_role_scan_prefix(role_id: &RoleId) -> Vec<u8> {
    format!("{ASSIGN_ROLE_PREFIX}{}:", role_id.as_uuid()).into_bytes()
}

fn member_parts(member: &GroupMember) -> (&'static str, String) {
    match member {
        GroupMember::User(u) => ("user", u.as_uuid().to_string()),
        GroupMember::Group(g) => ("group", g.as_uuid().to_string()),
    }
}

pub(crate) fn encode_gm_forward(group_id: &GroupId, member: &GroupMember) -> Vec<u8> {
    let (mtype, mid) = member_parts(member);
    format!(
        "{GM_GROUP_PREFIX}{}:member:{mtype}:{mid}",
        group_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn gm_forward_scan_prefix(group_id: &GroupId) -> Vec<u8> {
    format!("{GM_GROUP_PREFIX}{}:member:", group_id.as_uuid()).into_bytes()
}

pub(crate) fn gm_forward_realm_scan_prefix() -> Vec<u8> {
    GM_GROUP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_gm_forward_group(key: &[u8]) -> Option<GroupId> {
    let text = std::str::from_utf8(key).ok()?;
    let rest = text.strip_prefix(GM_GROUP_PREFIX)?;
    let (group_part, _) = rest.split_once(":member:")?;
    Some(GroupId::new(uuid::Uuid::parse_str(group_part).ok()?))
}

pub(crate) fn encode_gm_reverse(member: &GroupMember, group_id: &GroupId) -> Vec<u8> {
    let (mtype, mid) = member_parts(member);
    format!(
        "{GM_MEMBER_PREFIX}{mtype}:{mid}:group:{}",
        group_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn gm_reverse_scan_prefix(member: &GroupMember) -> Vec<u8> {
    let (mtype, mid) = member_parts(member);
    format!("{GM_MEMBER_PREFIX}{mtype}:{mid}:group:").into_bytes()
}

pub(crate) fn encode_permission(realm_id: &RealmId, permission: &str) -> Vec<u8> {
    format!("{PERM_PREFIX}{}:{permission}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn permission_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{PERM_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_scope(realm_id: &RealmId, scope_name: &str) -> Vec<u8> {
    format!("{SCOPE_PREFIX}{}:{scope_name}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn scope_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{SCOPE_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) const RESOURCE_SCOPE_PREFIX: &str = "rba:res_scope:";

pub(crate) fn encode_resource_scope(
    realm_id: &RealmId,
    uri_hash: &str,
    scope_name: &str,
) -> Vec<u8> {
    format!(
        "{RESOURCE_SCOPE_PREFIX}{}:{uri_hash}:{scope_name}",
        realm_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn resource_scope_realm_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{RESOURCE_SCOPE_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

fn scope_key(scope: &Scope) -> String {
    match scope {
        Scope::Realm => "_realm".to_string(),
        Scope::Org { org_id } => org_id.as_uuid().to_string(),
    }
}

pub(crate) fn encode_user_permission(
    realm_id: &RealmId,
    user_id: &UserId,
    scope: &Scope,
    permission: &str,
) -> Vec<u8> {
    format!(
        "{USER_PERM_PREFIX}{}:{}:{}:{permission}",
        realm_id.as_uuid(),
        user_id.as_uuid(),
        scope_key(scope)
    )
    .into_bytes()
}

pub(crate) fn encode_user_permission_by_perm(
    realm_id: &RealmId,
    permission: &str,
    scope: &Scope,
    user_id: &UserId,
) -> Vec<u8> {
    let mut key = user_permission_holders_prefix(realm_id, permission);
    key.extend(format!("{}:{}", scope_key(scope), user_id.as_uuid()).into_bytes());
    key
}

pub(crate) fn user_permission_holders_prefix(realm_id: &RealmId, permission: &str) -> Vec<u8> {
    format!(
        "{USER_PERM_BY_PERM_PREFIX}{}:{permission}:",
        realm_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn user_permission_realm_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{USER_PERM_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn user_permission_scan_prefix(realm_id: &RealmId, user_id: &UserId) -> Vec<u8> {
    format!(
        "{USER_PERM_PREFIX}{}:{}:",
        realm_id.as_uuid(),
        user_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_org_extra_role(
    realm_id: &RealmId,
    org_id: &OrganizationId,
    user_id: &UserId,
    role_name: &str,
) -> Vec<u8> {
    format!(
        "{ORG_ROLE_PREFIX}{}:{}:{}:{role_name}",
        realm_id.as_uuid(),
        org_id.as_uuid(),
        user_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn decode_org_extra_role(key: &[u8]) -> Option<(OrganizationId, UserId, &str)> {
    let rest = std::str::from_utf8(key)
        .ok()?
        .strip_prefix(ORG_ROLE_PREFIX)?;
    let mut parts = rest.splitn(4, ':').skip(1);
    let org = uuid::Uuid::parse_str(parts.next()?).ok()?;
    let user = uuid::Uuid::parse_str(parts.next()?).ok()?;
    Some((OrganizationId::new(org), UserId::new(user), parts.next()?))
}

pub(crate) fn org_extra_role_org_scan_prefix(
    realm_id: &RealmId,
    org_id: &OrganizationId,
) -> Vec<u8> {
    format!(
        "{ORG_ROLE_PREFIX}{}:{}:",
        realm_id.as_uuid(),
        org_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn org_extra_role_realm_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{ORG_ROLE_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn org_extra_role_scan_prefix(
    realm_id: &RealmId,
    org_id: &OrganizationId,
    user_id: &UserId,
) -> Vec<u8> {
    format!(
        "{ORG_ROLE_PREFIX}{}:{}:{}:",
        realm_id.as_uuid(),
        org_id.as_uuid(),
        user_id.as_uuid()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::generate()
    }

    #[test]
    fn role_key_has_correct_prefix() {
        let id = RoleId::generate();
        let k = encode_role(&id);
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.starts_with("rba:role:"));
        assert!(s.contains(&id.as_uuid().to_string()));
    }

    #[test]
    fn role_name_key_embeds_realm() {
        let r = rid();
        let k = encode_role_name(&r, "docs.admin");
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.starts_with("rba:role:name:"));
        assert!(s.contains(&r.as_uuid().to_string()));
        assert!(s.ends_with(":docs.admin"));
    }

    #[test]
    fn role_name_scan_prefix_matches_encoded_keys() {
        let r = rid();
        let prefix = role_name_scan_prefix(&r);
        let k = encode_role_name(&r, "docs.admin");
        assert!(k.starts_with(&prefix));
    }

    #[test]
    fn role_name_scan_bounded_to_realm() {
        let r1 = rid();
        let r2 = rid();
        let prefix = role_name_scan_prefix(&r1);
        let k_other = encode_role_name(&r2, "docs.admin");
        assert!(!k_other.starts_with(&prefix));
    }

    #[test]
    fn group_key_and_slug_index() {
        let r = rid();
        let g = GroupId::generate();
        let k = encode_group(&g);
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.starts_with("rba:group:"));
        assert!(
            !s.starts_with("rba:group:slug:"),
            "slug has a separate prefix"
        );

        let kslug = encode_group_slug(&r, "engineering");
        let sslug = std::str::from_utf8(&kslug).expect("utf8");
        assert!(sslug.starts_with("rba:group:slug:"));
        assert!(sslug.ends_with(":engineering"));
    }

    #[test]
    fn group_slug_scan_prefix_matches() {
        let r = rid();
        let k = encode_group_slug(&r, "engineers");
        assert!(k.starts_with(&group_slug_scan_prefix(&r)));
    }

    #[test]
    fn assignment_keys_distinct_by_index() {
        let aid = AssignmentId::generate();
        let uid = UserId::generate();
        let gid = GroupId::generate();
        let rid = RoleId::generate();

        let pri = encode_assignment(&aid);
        let au = encode_assign_user(&uid, &aid);
        let ag = encode_assign_group(&gid, &aid);
        let ar = encode_assign_role(&rid, &aid);

        for k in [&pri, &au, &ag, &ar] {
            let s = std::str::from_utf8(k).expect("utf8");
            assert!(s.starts_with("rba:assign:"));
        }
        assert_ne!(pri, au);
        assert_ne!(au, ag);
        assert_ne!(ag, ar);
        assert_ne!(pri, ar);
    }

    #[test]
    fn assign_user_scan_prefix_matches() {
        let uid = UserId::generate();
        let aid = AssignmentId::generate();
        let k = encode_assign_user(&uid, &aid);
        assert!(k.starts_with(&assign_user_scan_prefix(&uid)));
    }

    #[test]
    fn assign_group_scan_prefix_matches() {
        let gid = GroupId::generate();
        let aid = AssignmentId::generate();
        let k = encode_assign_group(&gid, &aid);
        assert!(k.starts_with(&assign_group_scan_prefix(&gid)));
    }

    #[test]
    fn assign_role_scan_prefix_matches() {
        let rid = RoleId::generate();
        let aid = AssignmentId::generate();
        let k = encode_assign_role(&rid, &aid);
        assert!(k.starts_with(&assign_role_scan_prefix(&rid)));
    }

    #[test]
    fn group_membership_forward_and_reverse_match_scans() {
        let gid = GroupId::generate();
        let uid = UserId::generate();
        let member = GroupMember::User(uid);

        let fwd = encode_gm_forward(&gid, &member);
        assert!(fwd.starts_with(&gm_forward_scan_prefix(&gid)));

        let rev = encode_gm_reverse(&member, &gid);
        assert!(rev.starts_with(&gm_reverse_scan_prefix(&member)));

        assert_ne!(fwd, rev);

        let other_member = GroupMember::Group(GroupId::generate());
        let rev2 = encode_gm_reverse(&other_member, &gid);
        assert_ne!(rev, rev2);
    }

    #[test]
    fn decode_gm_forward_group_inverts_encode_for_both_member_kinds() {
        let gid = GroupId::generate();
        for member in [
            GroupMember::User(UserId::generate()),
            GroupMember::Group(GroupId::generate()),
        ] {
            let key = encode_gm_forward(&gid, &member);
            assert_eq!(
                decode_gm_forward_group(&key),
                Some(gid.clone()),
                "the backup exporter recovers the owning group from the key; it must \
                 invert encode_gm_forward exactly"
            );
            assert!(key.starts_with(&gm_forward_realm_scan_prefix()));
        }

        let rev = encode_gm_reverse(&GroupMember::User(UserId::generate()), &gid);
        assert_eq!(decode_gm_forward_group(&rev), None);
        assert_eq!(
            decode_gm_forward_group(b"rba:gm:group:not-a-uuid:member:user:x"),
            None
        );
    }

    #[test]
    fn group_membership_reverse_discriminator_embedded() {
        let gid = GroupId::generate();
        let uid = UserId::generate();

        let user_member = GroupMember::User(uid);
        let rev = encode_gm_reverse(&user_member, &gid);
        let s = std::str::from_utf8(&rev).expect("utf8");
        assert!(s.starts_with("rba:gm:member:user:"));
        assert!(s.contains(":group:"));
    }

    #[test]
    fn permission_registry_key_embeds_realm() {
        let r = rid();
        let k = encode_permission(&r, "docs.edit");
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.starts_with("rba:perm:"));
        assert!(s.contains(&r.as_uuid().to_string()));
        assert!(s.ends_with(":docs.edit"));
        assert!(k.starts_with(&permission_scan_prefix(&r)));
    }

    #[test]
    fn scope_key_embeds_realm() {
        let r = rid();
        let k = encode_scope(&r, "docs");
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.starts_with("rba:scope:"));
        assert!(s.ends_with(":docs"));
        assert!(k.starts_with(&scope_scan_prefix(&r)));
    }

    #[test]
    fn prefix_end_is_strictly_greater() {
        let p = b"abc".to_vec();
        let e = prefix_end(&p);
        assert!(e > p);
    }

    #[test]
    fn keys_roundtrip_contain_entity_uuid() {
        let rid = RoleId::generate();
        let k = encode_role(&rid);
        let s = std::str::from_utf8(&k).expect("utf8");
        assert!(s.contains(&rid.as_uuid().to_string()));
    }
}

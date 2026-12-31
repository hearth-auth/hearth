use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;

use crate::core::{OrganizationId, PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::{IdentityEngine, Organization, OrganizationRole, OrganizationStatus};
use crate::rbac::{
    is_admin_permission, AssignRoleRequest, GroupId, GroupMember, Permission, PermissionStatus,
    RbacEngine, RoleId, RoleStatus, Scope, Subject, UserPermissionGrant,
};

pub(super) type AccessResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Default, PartialEq, Eq)]
pub(super) struct FoundAccess {
    writes: Vec<Write>,
    pub(super) roles_left: u64,
    pub(super) organizations: BTreeSet<String>,
    pub(super) administrator: Vec<String>,
    pub(super) missing: Vec<Missing>,
}

impl FoundAccess {
    pub(super) fn roles_found(&self) -> u64 {
        let roles = self.writes.iter().filter(|w| matches!(w, Write::Role(_)));
        roles.count() as u64
    }
}

#[derive(PartialEq, Eq)]
enum Write {
    Member(OrganizationId, OrganizationRole),
    AdditionalRole(OrganizationId, String),
    Role(AssignRoleRequest),
    Group(GroupId),
    Permission(UserPermissionGrant),
}

#[derive(PartialEq, Eq)]
pub(super) struct Missing {
    pub(super) access: String,
    pub(super) reason: String,
}

#[derive(Clone)]
struct Org {
    slug: String,
    name: String,
}

struct Held {
    name: String,
    org: Option<Org>,
    kind: Kind,
}

enum Kind {
    Member(OrganizationRole),
    Role(RoleId, String),
    AdditionalRole(String),
    Group(GroupId, String),
    Permission(UserPermissionGrant),
}

type Rights = BTreeSet<(Option<String>, Permission)>;

struct Groups {
    of_user: HashMap<UserId, Vec<GroupId>>,
    parents: HashMap<GroupId, Vec<GroupId>>,
    slugs: HashMap<GroupId, String>,
}

pub(super) struct AccessCopy<'a> {
    engine: &'a dyn IdentityEngine,
    rbac: &'a dyn RbacEngine,
    src: &'a RealmId,
    dst: &'a RealmId,
    orgs: bool,
    src_groups: Groups,
    dst_groups: Groups,
    dst_permissions: HashSet<Permission>,
}

impl<'a> AccessCopy<'a> {
    pub(super) fn new(
        engine: &'a dyn IdentityEngine,
        rbac: &'a dyn RbacEngine,
        (src, dst): (&'a RealmId, &'a RealmId),
        orgs: bool,
    ) -> AccessResult<Self> {
        let dst_permissions = rbac
            .export_all_permissions(dst)?
            .into_iter()
            .filter(|record| record.status == PermissionStatus::Active)
            .map(|record| record.name)
            .collect();
        Ok(Self {
            engine,
            rbac,
            src,
            dst,
            orgs,
            src_groups: Groups::read(rbac, src)?,
            dst_groups: Groups::read(rbac, dst)?,
            dst_permissions,
        })
    }

    pub(super) fn find(&self, user_id: &UserId) -> AccessResult<FoundAccess> {
        let mut found = FoundAccess::default();
        for held in self.held_by(self.src, user_id, &mut found.roles_left)? {
            let is_role = matches!(held.kind, Kind::Role(..));
            if self.gives_administration(&held)? {
                found.administrator.push(held.name);
            } else {
                match self.counterpart(user_id, &held, &mut found.organizations)? {
                    Ok(write) => {
                        found.writes.push(write);
                        continue;
                    }
                    Err(reason) => found.missing.push(Missing {
                        access: held.name,
                        reason: format!("the destination realm {reason}"),
                    }),
                }
            }
            found.roles_left += u64::from(is_role);
        }
        Ok(found)
    }

    pub(super) fn write(&self, user_id: &UserId, found: &FoundAccess) -> AccessResult<()> {
        for write in &found.writes {
            match write {
                Write::Member(org_id, role) => {
                    self.engine.add_member(self.dst, org_id, user_id, *role)?;
                }
                Write::AdditionalRole(org_id, name) => {
                    self.rbac
                        .add_additional_role(self.dst, org_id, user_id, name, None)?;
                }
                Write::Role(request) => {
                    self.rbac.assign_role(self.dst, request)?;
                }
                Write::Group(group_id) => {
                    let member = GroupMember::User(user_id.clone());
                    self.rbac.add_group_member(self.dst, group_id, &member)?;
                }
                Write::Permission(grant) => {
                    self.rbac.grant_user_permission(self.dst, grant)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn only_in_source(&self, user_id: &UserId) -> AccessResult<Vec<String>> {
        let names = |realm| -> AccessResult<Vec<String>> {
            let held = self.held_by(realm, user_id, &mut 0)?;
            Ok(held.into_iter().map(|held| held.name).collect())
        };
        let arrived = names(self.dst)?;
        let mut left = names(self.src)?;
        left.retain(|name| !arrived.contains(name));
        Ok(left)
    }

    fn held_by(
        &self,
        realm: &RealmId,
        user_id: &UserId,
        roles_left: &mut u64,
    ) -> AccessResult<Vec<Held>> {
        let groups = if realm == self.src {
            &self.src_groups
        } else {
            &self.dst_groups
        };
        let mut held = Vec::new();
        if self.orgs {
            self.add_memberships(realm, user_id, &mut held)?;
        }
        for assignment in self.rbac.list_user_assignments(realm, user_id)? {
            let role = self.rbac.get_role(realm, &assignment.role_id)?;
            let role = role.filter(|role| role.status == RoleStatus::Active);
            let (Some(role), Some(org)) = (role, self.scope_of(realm, &assignment.scope)?) else {
                *roles_left += 1;
                continue;
            };
            let name = named("role", &role.name, org.as_ref());
            let kind = Kind::Role(role.id, role.name);
            held.push(Held { name, org, kind });
        }
        for group_id in groups.of_user.get(user_id).into_iter().flatten() {
            if let Some(slug) = groups.slugs.get(group_id) {
                held.push(Held {
                    name: named("group", slug, None),
                    org: None,
                    kind: Kind::Group(group_id.clone(), slug.clone()),
                });
            }
        }
        for grant in self.rbac.list_user_permissions(realm, user_id)? {
            if let Some(org) = self.scope_of(realm, &grant.scope)? {
                held.push(Held {
                    name: named("permission", grant.permission.as_str(), org.as_ref()),
                    org,
                    kind: Kind::Permission(grant),
                });
            }
        }
        Ok(held)
    }

    fn add_memberships(
        &self,
        realm: &RealmId,
        user_id: &UserId,
        held: &mut Vec<Held>,
    ) -> AccessResult<()> {
        let mut cursor: Option<String> = None;
        loop {
            let page =
                self.engine
                    .list_user_organizations(realm, user_id, cursor.as_deref(), 100)?;
            for membership in &page.items {
                let org_id = membership.org_id();
                let Some(org) = self.engine.get_organization(realm, org_id)? else {
                    continue;
                };
                let org = Some(Org::of(&org));
                held.push(Held {
                    name: named("membership", "member", org.as_ref()),
                    org: org.clone(),
                    kind: Kind::Member(membership.role()),
                });
                for role in self.rbac.list_additional_roles(realm, org_id, user_id)? {
                    held.push(Held {
                        name: named("additional role", &role, org.as_ref()),
                        org: org.clone(),
                        kind: Kind::AdditionalRole(role),
                    });
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(());
            }
        }
    }

    fn scope_of(&self, realm: &RealmId, scope: &Scope) -> AccessResult<Option<Option<Org>>> {
        let Scope::Org { org_id } = scope else {
            return Ok(Some(None));
        };
        if !self.orgs {
            return Ok(None);
        }
        let org = self.engine.get_organization(realm, org_id)?;
        Ok(org.map(|org| Some(Org::of(&org))))
    }

    fn counterpart(
        &self,
        user_id: &UserId,
        held: &Held,
        organizations: &mut BTreeSet<String>,
    ) -> AccessResult<Result<Write, String>> {
        let org_id = match &held.org {
            None => None,
            Some(org) => {
                let Some(found) = self.engine.get_organization_by_slug(self.dst, &org.slug)? else {
                    return Ok(Err(format!("has no organization '{}'", org.slug)));
                };
                if found.status() != OrganizationStatus::Active {
                    return Ok(Err(format!(
                        "has suspended the organization '{}'",
                        org.slug
                    )));
                }
                organizations.insert(format!(
                    "'{}': '{}' in the source, '{}' in the destination",
                    org.slug,
                    org.name,
                    found.name()
                ));
                Some(found.id().clone())
            }
        };
        let scope = org_id
            .clone()
            .map_or(Scope::Realm, |org_id| Scope::Org { org_id });
        Ok(match (&held.kind, org_id) {
            (Kind::Member(role), Some(org_id)) => Ok(Write::Member(org_id, *role)),
            (Kind::AdditionalRole(name), Some(org_id)) => {
                match self.rbac.get_role_by_name(self.src, name)? {
                    Some(src_role) => self
                        .same_role(&src_role.id, name, &scope)?
                        .map(|_| Write::AdditionalRole(org_id, name.clone())),
                    None => Err(format!(
                        "cannot be compared: the source has no role '{name}'"
                    )),
                }
            }
            (Kind::Member(_) | Kind::AdditionalRole(_), None) => {
                Err("cannot be compared: no organization".to_string())
            }
            (Kind::Role(src_role, name), _) => {
                self.same_role(src_role, name, &scope)?.map(|role_id| {
                    Write::Role(AssignRoleRequest {
                        role_id,
                        subject: Subject::User(user_id.clone()),
                        scope,
                        assigned_by: None,
                    })
                })
            }
            (Kind::Group(src_group, slug), _) => {
                self.same_group(src_group, slug)?.map(Write::Group)
            }
            (Kind::Permission(grant), _) if self.dst_permissions.contains(&grant.permission) => {
                Ok(Write::Permission(UserPermissionGrant {
                    realm_id: self.dst.clone(),
                    scope,
                    ..grant.clone()
                }))
            }
            (Kind::Permission(grant), _) => {
                Err(format!("has no permission '{}'", grant.permission.as_str()))
            }
        })
    }

    fn gives_administration(&self, held: &Held) -> AccessResult<bool> {
        let role_gives = |role_id: &RoleId| -> AccessResult<bool> {
            let permissions = self.rbac.resolve_role_permissions(self.src, role_id)?;
            Ok(permissions.iter().any(|p| is_admin_permission(p.as_str())))
        };
        match &held.kind {
            Kind::Member(_) => Ok(false),
            Kind::Role(role_id, _) => role_gives(role_id),
            Kind::AdditionalRole(name) => match self.rbac.get_role_by_name(self.src, name)? {
                Some(role) => role_gives(&role.id),
                None => Ok(false),
            },
            Kind::Group(group_id, _) => {
                let rights = self.group_rights(self.src, &self.src_groups, group_id)?;
                Ok(rights.iter().any(|(_, p)| is_admin_permission(p.as_str())))
            }
            Kind::Permission(grant) => Ok(grant.permission.is_reserved()),
        }
    }

    fn same_role(
        &self,
        src_role: &RoleId,
        name: &str,
        scope: &Scope,
    ) -> AccessResult<Result<RoleId, String>> {
        let found = self
            .rbac
            .get_role_by_name(self.dst, name)?
            .filter(|role| role.status == RoleStatus::Active);
        let Some(role) = found else {
            return Ok(Err(format!("has no role '{name}'")));
        };
        let gives = |realm, role_id| self.rbac.resolve_role_permissions(realm, role_id);
        if gives(self.src, src_role)? != gives(self.dst, &role.id)? {
            return Ok(Err(format!("gives the role '{name}' other permissions")));
        }
        if !role.scope_kind.allows(scope) {
            let place = match scope {
                Scope::Realm => "the whole realm",
                Scope::Org { .. } => "one organization",
            };
            return Ok(Err(format!("does not give the role '{name}' for {place}")));
        }
        Ok(Ok(role.id))
    }

    fn same_group(&self, src_group: &GroupId, slug: &str) -> AccessResult<Result<GroupId, String>> {
        let mut groups = self.dst_groups.slugs.iter();
        let Some((group_id, _)) = groups.find(|(_, found)| *found == slug) else {
            return Ok(Err(format!("has no group '{slug}'")));
        };
        if self.group_rights(self.src, &self.src_groups, src_group)?
            != self.group_rights(self.dst, &self.dst_groups, group_id)?
        {
            return Ok(Err(format!("gives the group '{slug}' other permissions")));
        }
        Ok(Ok(group_id.clone()))
    }

    fn group_rights(
        &self,
        realm: &RealmId,
        groups: &Groups,
        group_id: &GroupId,
    ) -> AccessResult<Rights> {
        let mut rights = Rights::new();
        let mut seen = HashSet::new();
        let mut queue = vec![group_id.clone()];
        while let Some(group_id) = queue.pop() {
            if !seen.insert(group_id.clone()) {
                continue;
            }
            for assignment in self.rbac.list_group_assignments(realm, &group_id)? {
                let org = match &assignment.scope {
                    Scope::Realm => None,
                    Scope::Org { org_id } => match self.engine.get_organization(realm, org_id)? {
                        Some(org) => Some(org.slug().to_string()),
                        None => continue,
                    },
                };
                let given = self
                    .rbac
                    .resolve_role_permissions(realm, &assignment.role_id)?;
                rights.extend(given.into_iter().map(|p| (org.clone(), p)));
            }
            queue.extend(groups.parents.get(&group_id).into_iter().flatten().cloned());
        }
        Ok(rights)
    }
}

impl Org {
    fn of(org: &Organization) -> Self {
        Self {
            slug: org.slug().to_string(),
            name: org.name().to_string(),
        }
    }
}

impl Groups {
    fn read(rbac: &dyn RbacEngine, realm: &RealmId) -> AccessResult<Self> {
        let mut groups = Self {
            of_user: HashMap::new(),
            parents: HashMap::new(),
            slugs: HashMap::new(),
        };
        rbac.export_all_group_memberships(realm, &mut |edge| {
            match edge.member {
                GroupMember::User(user) => groups.of_user.entry(user).or_default(),
                GroupMember::Group(group) => groups.parents.entry(group).or_default(),
            }
            .push(edge.group_id);
            ControlFlow::Continue(())
        })?;
        let mut offset = 0;
        loop {
            let page = rbac.list_groups(realm, &PageRequest::new(offset, MAX_PAGE_LIMIT))?;
            offset += page.items.len() as u64;
            let done = page.items.is_empty() || offset >= page.total;
            groups
                .slugs
                .extend(page.items.into_iter().map(|group| (group.id, group.slug)));
            if done {
                return Ok(groups);
            }
        }
    }
}

fn named(kind: &str, name: &str, org: Option<&Org>) -> String {
    match org {
        Some(org) => format!("{kind} '{name}' in the organization '{}'", org.slug),
        None => format!("{kind} '{name}'"),
    }
}

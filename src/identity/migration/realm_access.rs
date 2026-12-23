use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;

use crate::core::{PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::{IdentityEngine, IdentityError, Organization, OrganizationRole};
use crate::rbac::{
    is_admin_permission, AssignRoleRequest, GroupId, GroupMember, Permission, PermissionStatus,
    RbacEngine, RoleId, RoleStatus, Scope, Subject, UserPermissionGrant,
};

pub(super) type AccessResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Default)]
pub(super) struct AccessReport {
    pub(super) roles_copied: u64,
    pub(super) roles_left: u64,
    pub(super) organizations: BTreeSet<String>,
    pub(super) administrator: Vec<String>,
    pub(super) missing: Vec<Missing>,
}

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

enum Outcome {
    Copied,
    Administrator,
    Missing(String),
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

    pub(super) fn copy(
        &self,
        user_id: &UserId,
        only: Option<&[String]>,
    ) -> AccessResult<AccessReport> {
        let mut report = AccessReport::default();
        for held in self.held_by(user_id, &mut report)? {
            if only.is_some_and(|only| !only.contains(&held.name)) {
                continue;
            }
            let outcome = self.copy_one(user_id, &held, &mut report)?;
            if matches!(held.kind, Kind::Role(..)) {
                if matches!(outcome, Outcome::Copied) {
                    report.roles_copied += 1;
                } else {
                    report.roles_left += 1;
                }
            }
            match outcome {
                Outcome::Copied => {}
                Outcome::Administrator => report.administrator.push(held.name),
                Outcome::Missing(reason) => report.missing.push(Missing {
                    access: held.name,
                    reason,
                }),
            }
        }
        Ok(report)
    }

    fn held_by(&self, user_id: &UserId, report: &mut AccessReport) -> AccessResult<Vec<Held>> {
        let mut held = Vec::new();
        if self.orgs {
            self.add_memberships(user_id, &mut held)?;
        }
        for assignment in self.rbac.list_user_assignments(self.src, user_id)? {
            let role = self.rbac.get_role(self.src, &assignment.role_id)?;
            let role = role.filter(|role| role.status == RoleStatus::Active);
            let (Some(role), Some(org)) = (role, self.scope_of(&assignment.scope)?) else {
                report.roles_left += 1;
                continue;
            };
            let name = named("role", &role.name, org.as_ref());
            let kind = Kind::Role(role.id, role.name);
            held.push(Held { name, org, kind });
        }
        for group_id in self.src_groups.of_user.get(user_id).into_iter().flatten() {
            if let Some(slug) = self.src_groups.slugs.get(group_id) {
                held.push(Held {
                    name: named("group", slug, None),
                    org: None,
                    kind: Kind::Group(group_id.clone(), slug.clone()),
                });
            }
        }
        for grant in self.rbac.list_user_permissions(self.src, user_id)? {
            if let Some(org) = self.scope_of(&grant.scope)? {
                held.push(Held {
                    name: named("permission", grant.permission.as_str(), org.as_ref()),
                    org,
                    kind: Kind::Permission(grant),
                });
            }
        }
        Ok(held)
    }

    fn add_memberships(&self, user_id: &UserId, held: &mut Vec<Held>) -> AccessResult<()> {
        let mut cursor: Option<String> = None;
        loop {
            let page =
                self.engine
                    .list_user_organizations(self.src, user_id, cursor.as_deref(), 100)?;
            for membership in &page.items {
                let org_id = membership.org_id();
                let Some(org) = self.engine.get_organization(self.src, org_id)? else {
                    continue;
                };
                let org = Some(Org::of(&org));
                held.push(Held {
                    name: named("membership", "member", org.as_ref()),
                    org: org.clone(),
                    kind: Kind::Member(membership.role()),
                });
                for role in self.rbac.list_additional_roles(self.src, org_id, user_id)? {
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

    fn scope_of(&self, scope: &Scope) -> AccessResult<Option<Option<Org>>> {
        let Scope::Org { org_id } = scope else {
            return Ok(Some(None));
        };
        if !self.orgs {
            return Ok(None);
        }
        let org = self.engine.get_organization(self.src, org_id)?;
        Ok(org.map(|org| Some(Org::of(&org))))
    }

    fn copy_one(
        &self,
        user_id: &UserId,
        held: &Held,
        report: &mut AccessReport,
    ) -> AccessResult<Outcome> {
        if self.gives_administration(held)? {
            return Ok(Outcome::Administrator);
        }
        let org_id = match &held.org {
            None => None,
            Some(org) => {
                let Some(found) = self.engine.get_organization_by_slug(self.dst, &org.slug)? else {
                    return Ok(missing(&format!("has no organization '{}'", org.slug)));
                };
                report.organizations.insert(format!(
                    "'{}': '{}' in the source, '{}' in the destination",
                    org.slug,
                    org.name,
                    found.name()
                ));
                Some(found.id().clone())
            }
        };
        match (&held.kind, org_id) {
            (Kind::Member(role), Some(org_id)) => {
                match self.engine.add_member(self.dst, &org_id, user_id, *role) {
                    Ok(_) | Err(IdentityError::AlreadyMember) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            (Kind::AdditionalRole(name), Some(org_id)) => {
                let Some(src_role) = self.rbac.get_role_by_name(self.src, name)? else {
                    return Ok(missing("cannot be compared: the source has no such role"));
                };
                if let Err(reason) = self.same_role(&src_role.id, name)? {
                    return Ok(missing(&reason));
                }
                self.rbac
                    .add_additional_role(self.dst, &org_id, user_id, name, None)?;
            }
            (Kind::Role(src_role, name), org_id) => {
                let role_id = match self.same_role(src_role, name)? {
                    Ok(role_id) => role_id,
                    Err(reason) => return Ok(missing(&reason)),
                };
                let request = AssignRoleRequest {
                    role_id,
                    subject: Subject::User(user_id.clone()),
                    scope: org_id.map_or(Scope::Realm, |org_id| Scope::Org { org_id }),
                    assigned_by: None,
                };
                self.rbac.assign_role(self.dst, &request)?;
            }
            (Kind::Group(src_group, slug), _) => {
                let group_id = match self.same_group(src_group, slug)? {
                    Ok(group_id) => group_id,
                    Err(reason) => return Ok(missing(&reason)),
                };
                let member = GroupMember::User(user_id.clone());
                self.rbac.add_group_member(self.dst, &group_id, &member)?;
            }
            (Kind::Permission(grant), org_id) => {
                if !self.dst_permissions.contains(&grant.permission) {
                    let name = grant.permission.as_str();
                    return Ok(missing(&format!("has no permission '{name}'")));
                }
                let grant = UserPermissionGrant {
                    realm_id: self.dst.clone(),
                    scope: org_id.map_or(Scope::Realm, |org_id| Scope::Org { org_id }),
                    ..grant.clone()
                };
                self.rbac.grant_user_permission(self.dst, &grant)?;
            }
            (Kind::Member(_) | Kind::AdditionalRole(_), None) => {}
        }
        Ok(Outcome::Copied)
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

    fn same_role(&self, src_role: &RoleId, name: &str) -> AccessResult<Result<RoleId, String>> {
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

fn missing(reason: &str) -> Outcome {
    Outcome::Missing(format!("the destination realm {reason}"))
}

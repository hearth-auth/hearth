use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, OnceLock, Weak};

use crate::core::{Clock, ImportOutcome, OrganizationId, RealmId, Uri, UserId};
use crate::storage::StorageEngine;

use super::error::RbacError;
use super::keys;
use super::registry::{classify_scope_string, ScopeKind};
use super::resolve::{self, Resolver};
use super::seed::{self, StoredScope};
use super::store::RbacStore;
use super::types::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, Group, GroupId,
    GroupMember, GroupMembership, GroupMembershipEdge, OrphanKind, OrphanRef, Page, Permission,
    PermissionRecord, PermissionStatus, ProtectedResource, RbacImportRecords, ResolvedPermissions,
    Role, RoleAssignment, RoleId, RoleSpec, RoleStatus, RoleSubject, Scope, ScopeExport,
    ScopeRequest, ScopeSpec, Subject, UpdateGroupRequest, UpdateRoleRequest, UserPermissionGrant,
};
use super::{RbacEngine, SvBumper};

mod lookups;
mod resolver;
mod staging;

pub struct EmbeddedRbacEngine {
    store: RbacStore,
    clock: Arc<dyn Clock>,
    sv_bumper: OnceLock<Weak<dyn SvBumper>>,
    assign_write_lock: std::sync::Mutex<()>,
}

struct RoleReferences {
    assignments: Vec<(Vec<u8>, Option<RoleAssignment>, AssignmentId)>,
    children: Vec<Role>,
    org_rows: Vec<Vec<u8>>,
}

impl RbacEngine for EmbeddedRbacEngine {
    fn read_view(&self, storage: Arc<dyn StorageEngine>) -> Option<Arc<dyn RbacEngine>> {
        Some(Arc::new(Self::new(storage, Arc::clone(&self.clock))))
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        self.store.on_replicated_row(realm_id, key);
    }

    fn on_replicated_snapshot(&self) {
        self.store.on_replicated_snapshot();
    }

    fn resolve_permissions(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        requested_scope: Option<&str>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_permissions(self, user_id, realm_id, org_id, requested_scope)
    }

    fn resolve_with_scopes(
        &self,
        realm_id: &RealmId,
        request: &ScopeRequest<'_>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_with_scopes(self, realm_id, request)
    }

    fn scope_definitions(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<Vec<String>, RbacError> {
        resolve::scope_definitions(self, realm_id, scopes, resource)
    }

    fn grant_user_permission(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        if grant.permission.is_reserved() {
            return Err(RbacError::ReservedNamespace {
                permission: grant.permission.as_str().to_string(),
            });
        }
        self.seed_user_permission_unchecked(realm_id, grant)
    }

    fn seed_user_permission_unchecked(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        let primary = keys::encode_user_permission(
            realm_id,
            &grant.user_id,
            &grant.scope,
            grant.permission.as_str(),
        );
        let reverse = keys::encode_user_permission_by_perm(
            realm_id,
            grant.permission.as_str(),
            &grant.scope,
            &grant.user_id,
        );
        let bytes = Self::ser(grant)?;
        self.store
            .put_batch(realm_id, &[(primary, bytes), (reverse, Vec::new())])?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %grant.user_id,
            permission = grant.permission.as_str(),
            scope_type = match &grant.scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_granted",
            "user permission granted"
        );
        Ok(grant.clone())
    }

    fn revoke_user_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> Result<(), RbacError> {
        let primary = keys::encode_user_permission(realm_id, user_id, scope, permission.as_str());
        let reverse =
            keys::encode_user_permission_by_perm(realm_id, permission.as_str(), scope, user_id);
        self.store.delete(realm_id, &primary)?;
        self.store.delete(realm_id, &reverse)?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %user_id,
            permission = permission.as_str(),
            scope_type = match scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_revoked",
            "user permission revoked"
        );
        Ok(())
    }

    fn list_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        self.load_user_permissions(realm_id, user_id)
    }

    fn add_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
        _granted_by: Option<&UserId>,
    ) -> Result<(), RbacError> {
        if role_name.is_empty() {
            return Err(RbacError::InvalidRoleName {
                reason: "role name must not be empty".to_string(),
            });
        }
        if self.get_role_by_name(realm_id, role_name)?.is_none() {
            return Err(RbacError::RoleNotFound);
        }
        let key = keys::encode_org_extra_role(realm_id, org_id, user_id, role_name);
        let value = Self::ser(&role_name)?;
        self.store.put(realm_id, &key, &value)?;
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role added"
        );
        Ok(())
    }

    fn remove_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<(), RbacError> {
        let key = keys::encode_org_extra_role(realm_id, org_id, user_id, role_name);
        self.store.delete(realm_id, &key)?;
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role removed"
        );
        Ok(())
    }

    fn list_additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let name: String = Self::de(&entry.value)?;
            out.push(name);
        }
        Ok(out)
    }

    fn list_additional_role_holders(
        &self,
        realm_id: &RealmId,
        role_names: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.store.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let holder = role_names
                .iter()
                .find_map(|name| Self::org_role_key_holder(&key, name));
            if let Some(user) = holder {
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }

    fn list_permission_grantees(
        &self,
        realm_id: &RealmId,
        permissions: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        let prefix = keys::user_permission_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.store.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let Some(rest) = key
                .strip_prefix(prefix.as_slice())
                .and_then(|r| std::str::from_utf8(r).ok())
            else {
                continue;
            };
            let mut parts = rest.splitn(3, ':');
            let (Some(user), Some(_scope), Some(perm)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if !permissions.contains(&perm) {
                continue;
            }
            if let Ok(uuid) = uuid::Uuid::parse_str(user) {
                let user = UserId::new(uuid);
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }

    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
    }

    fn purge_org_roles_for_org(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_org_scan_prefix(realm_id, org_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
    }

    fn create_role(&self, realm_id: &RealmId, req: &CreateRoleRequest) -> Result<Role, RbacError> {
        Self::validate_role_name(&req.name)?;
        Self::validate_permissions_for_operator(&req.permissions)?;

        if self.load_role_id_by_name(realm_id, &req.name)?.is_some() {
            return Err(RbacError::DuplicateRoleName);
        }

        for p in &req.parent_roles {
            if self.load_role(realm_id, p)?.is_none() {
                return Err(RbacError::RoleNotFound);
            }
        }

        let now = self.clock.now();
        let role = Role {
            id: RoleId::generate(),
            realm_id: realm_id.clone(),
            name: req.name.clone(),
            description: req.description.clone(),
            permissions: req.permissions.clone(),
            parent_roles: req.parent_roles.clone(),
            scope_kind: req.scope_kind,
            status: RoleStatus::Active,
            yaml_managed: false,
            created_at: now,
            updated_at: now,
        };

        self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;

        let role_key = keys::encode_role(&role.id);
        let name_key = keys::encode_role_name(realm_id, &role.name);
        self.store.put_batch(
            realm_id,
            &[
                (role_key, Self::ser(&role)?),
                (name_key, Self::ser(&role.id)?),
            ],
        )?;

        Ok(role)
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        self.load_role(realm_id, role_id)
    }

    fn get_role_by_name(&self, realm_id: &RealmId, name: &str) -> Result<Option<Role>, RbacError> {
        let Some(id) = self.load_role_id_by_name(realm_id, name)? else {
            return Ok(None);
        };
        self.load_role(realm_id, &id)
    }

    fn update_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
    ) -> Result<Role, RbacError> {
        let Some(mut role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let mut rename: Option<(Vec<u8>, Vec<u8>)> = None;
        if let Some(new_name) = &req.name {
            Self::validate_role_name(new_name)?;
            if new_name != &role.name {
                if self.load_role_id_by_name(realm_id, new_name)?.is_some() {
                    return Err(RbacError::DuplicateRoleName);
                }
                rename = Some((
                    keys::encode_role_name(realm_id, &role.name),
                    keys::encode_role_name(realm_id, new_name),
                ));
                role.name.clone_from(new_name);
            }
        }

        if let Some(desc) = &req.description {
            role.description.clone_from(desc);
        }

        if let Some(perms) = &req.permissions {
            Self::validate_permissions_for_operator(perms)?;
            role.permissions.clone_from(perms);
        }

        if let Some(parents) = &req.parent_roles {
            for p in parents {
                if self.load_role(realm_id, p)?.is_none() {
                    return Err(RbacError::RoleNotFound);
                }
            }
            self.check_role_parents_no_cycle(realm_id, role_id, parents)?;
            role.parent_roles.clone_from(parents);
        }

        if let Some(scope_kind) = req.scope_kind {
            role.scope_kind = scope_kind;
        }

        if let Some(status) = req.status {
            role.status = status;
        }

        role.updated_at = self.clock.now();

        let role_key = keys::encode_role(&role.id);
        let mut writes: Vec<(Vec<u8>, Vec<u8>)> = vec![(role_key, Self::ser(&role)?)];
        if let Some((_old, new)) = &rename {
            writes.push((new.clone(), Self::ser(&role.id)?));
        }
        self.store.put_batch(realm_id, &writes)?;

        if let Some((old, _)) = rename {
            self.store.delete(realm_id, &old)?;
        }

        Ok(role)
    }

    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError> {
        let Some(role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let RoleReferences {
            assignments,
            children,
            org_rows,
        } = self.role_references(realm_id, &role)?;
        if !cascade && (!assignments.is_empty() || !children.is_empty() || !org_rows.is_empty()) {
            return Err(RbacError::RoleInUse {
                assignments: assignments.len(),
                child_roles: children.len(),
                org_roles: org_rows.len(),
            });
        }

        let now = self.clock.now();
        let mut puts = Vec::with_capacity(children.len());
        for mut child in children {
            child.parent_roles.retain(|p| p != role_id);
            child.updated_at = now;
            puts.push((keys::encode_role(&child.id), Self::ser(&child)?));
        }
        let mut deletes = org_rows;
        let mut subjects = Vec::new();
        for (role_idx, assignment, aid) in assignments {
            deletes.push(role_idx);
            deletes.push(keys::encode_assignment(&aid));
            if let Some(a) = assignment {
                deletes.push(match &a.subject {
                    Subject::User(u) => keys::encode_assign_user(u, &aid),
                    Subject::Group(g) => keys::encode_assign_group(g, &aid),
                });
                subjects.push(a.subject);
            }
        }
        deletes.push(keys::encode_role(role_id));
        deletes.push(keys::encode_role_name(realm_id, &role.name));
        self.store.write_batch(realm_id, &puts, &deletes)?;

        for subject in &subjects {
            match subject {
                Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
                Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
            }
        }
        Ok(())
    }

    fn list_roles(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Role>, RbacError> {
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let start = match cursor {
            Some(c) => {
                let mut v = prefix.clone();
                v.extend_from_slice(c.as_bytes());
                v.push(0);
                v
            }
            None => prefix.clone(),
        };
        let entries = self.store.scan(realm_id, &start, &end)?;

        let mut items = Vec::new();
        let mut next_cursor = None;
        for entry in entries {
            if items.len() >= limit {
                let name_bytes = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(name_bytes).to_string());
                break;
            }
            let id: RoleId = Self::de(&entry.value)?;
            if let Some(role) = self.load_role(realm_id, &id)? {
                items.push(role);
            }
        }

        Ok(Page { items, next_cursor })
    }

    fn create_group(
        &self,
        realm_id: &RealmId,
        req: &CreateGroupRequest,
    ) -> Result<Group, RbacError> {
        Self::validate_group_slug(&req.slug)?;
        if req.name.is_empty() {
            return Err(RbacError::InvalidGroupSlug {
                reason: "group name must not be empty".to_string(),
            });
        }
        if self.load_group_id_by_slug(realm_id, &req.slug)?.is_some() {
            return Err(RbacError::DuplicateGroupSlug);
        }

        let now = self.clock.now();
        let group = Group {
            id: GroupId::generate(),
            realm_id: realm_id.clone(),
            name: req.name.clone(),
            slug: req.slug.clone(),
            description: req.description.clone(),
            created_at: now,
            updated_at: now,
            yaml_managed: false,
        };

        self.store.put_batch(
            realm_id,
            &[
                (keys::encode_group(&group.id), Self::ser(&group)?),
                (
                    keys::encode_group_slug(realm_id, &group.slug),
                    Self::ser(&group.id)?,
                ),
            ],
        )?;

        Ok(group)
    }

    fn get_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<Group>, RbacError> {
        self.load_group(realm_id, group_id)
    }

    fn update_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        req: &UpdateGroupRequest,
    ) -> Result<Group, RbacError> {
        let Some(mut group) = self.load_group(realm_id, group_id)? else {
            return Err(RbacError::GroupNotFound);
        };
        if group.yaml_managed {
            return Err(RbacError::YamlManaged { kind: "group" });
        }

        let mut reslug: Option<(Vec<u8>, Vec<u8>)> = None;
        if let Some(new_slug) = &req.slug {
            Self::validate_group_slug(new_slug)?;
            if new_slug != &group.slug {
                if self.load_group_id_by_slug(realm_id, new_slug)?.is_some() {
                    return Err(RbacError::DuplicateGroupSlug);
                }
                reslug = Some((
                    keys::encode_group_slug(realm_id, &group.slug),
                    keys::encode_group_slug(realm_id, new_slug),
                ));
                group.slug.clone_from(new_slug);
            }
        }

        if let Some(name) = &req.name {
            group.name.clone_from(name);
        }
        if let Some(desc) = &req.description {
            group.description.clone_from(desc);
        }
        group.updated_at = self.clock.now();

        let mut writes: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(keys::encode_group(&group.id), Self::ser(&group)?)];
        if let Some((_, new)) = &reslug {
            writes.push((new.clone(), Self::ser(&group.id)?));
        }
        self.store.put_batch(realm_id, &writes)?;

        if let Some((old, _)) = reslug {
            self.store.delete(realm_id, &old)?;
        }

        Ok(group)
    }

    fn delete_group(&self, realm_id: &RealmId, group_id: &GroupId) -> Result<(), RbacError> {
        let Some(group) = self.load_group(realm_id, group_id)? else {
            return Err(RbacError::GroupNotFound);
        };
        if group.yaml_managed {
            return Err(RbacError::YamlManaged { kind: "group" });
        }

        let fwd_prefix = keys::gm_forward_scan_prefix(group_id);
        let fwd_end = keys::prefix_end(&fwd_prefix);
        for e in self.store.scan(realm_id, &fwd_prefix, &fwd_end)? {
            let member: GroupMember = Self::de(&e.value)?;
            self.store.delete(realm_id, &e.key)?;
            self.store
                .delete(realm_id, &keys::encode_gm_reverse(&member, group_id))?;
        }

        let rev_prefix = keys::gm_reverse_scan_prefix(&GroupMember::Group(group_id.clone()));
        let rev_end = keys::prefix_end(&rev_prefix);
        for e in self.store.scan(realm_id, &rev_prefix, &rev_end)? {
            let parent_group: GroupId = Self::de(&e.value)?;
            self.store.delete(realm_id, &e.key)?;
            self.store.delete(
                realm_id,
                &keys::encode_gm_forward(&parent_group, &GroupMember::Group(group_id.clone())),
            )?;
        }

        let asgn_prefix = keys::assign_group_scan_prefix(group_id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        for e in self.store.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                self.store
                    .delete(realm_id, &keys::encode_assignment(&aid))?;
                self.store
                    .delete(realm_id, &keys::encode_assign_role(&a.role_id, &aid))?;
            }
            self.store.delete(realm_id, &e.key)?;
        }

        self.store.delete(realm_id, &keys::encode_group(group_id))?;
        self.store
            .delete(realm_id, &keys::encode_group_slug(realm_id, &group.slug))?;
        Ok(())
    }

    fn list_groups(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Group>, RbacError> {
        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let all = self.store.scan(realm_id, &prefix, &end)?;

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let window = &all[start..end_idx];

        let mut items = Vec::with_capacity(window.len());
        for entry in window {
            let gid: GroupId = Self::de(&entry.value)?;
            if let Some(g) = self.load_group(realm_id, &gid)? {
                items.push(g);
            }
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn add_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<GroupMembership, RbacError> {
        if self.load_group(realm_id, group_id)?.is_none() {
            return Err(RbacError::GroupNotFound);
        }
        if let GroupMember::Group(g) = member {
            if self.load_group(realm_id, g)?.is_none() {
                return Err(RbacError::GroupNotFound);
            }
        }

        self.check_group_no_cycle(realm_id, group_id, member)?;

        let now = self.clock.now();
        let membership = GroupMembership {
            group_id: group_id.clone(),
            member: member.clone(),
            added_at: now,
            added_by: None,
        };

        self.store.put_batch(
            realm_id,
            &[
                (
                    keys::encode_gm_forward(group_id, member),
                    Self::ser(member)?,
                ),
                (
                    keys::encode_gm_reverse(member, group_id),
                    Self::ser(group_id)?,
                ),
            ],
        )?;

        match member {
            GroupMember::User(uid) => self.bump_sv_for_user(realm_id, uid),
            GroupMember::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(membership)
    }

    fn remove_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        self.store
            .delete(realm_id, &keys::encode_gm_forward(group_id, member))?;
        self.store
            .delete(realm_id, &keys::encode_gm_reverse(member, group_id))?;

        match member {
            GroupMember::User(uid) => self.bump_sv_for_user(realm_id, uid),
            GroupMember::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(())
    }

    fn list_group_members(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        _cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<GroupMember>, RbacError> {
        let prefix = keys::gm_forward_scan_prefix(group_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;

        let mut items = Vec::new();
        for entry in entries {
            if items.len() >= limit {
                break;
            }
            let m: GroupMember = Self::de(&entry.value)?;
            items.push(m);
        }
        Ok(Page {
            items,
            next_cursor: None,
        })
    }

    fn resolve_role_permissions(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Vec<Permission>, RbacError> {
        Ok(resolve::expand_role_permissions(self, realm_id, role_id)?
            .into_iter()
            .collect())
    }

    fn group_conferred_permissions(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<Permission>, RbacError> {
        let mut conferred: BTreeSet<Permission> = BTreeSet::new();
        let mut visited: HashSet<GroupId> = HashSet::new();
        let mut queue: Vec<GroupId> = vec![group_id.clone()];
        while let Some(gid) = queue.pop() {
            if !visited.insert(gid.clone()) {
                continue;
            }
            for assignment in self.group_assignments(realm_id, &gid)? {
                conferred.extend(resolve::expand_role_permissions(
                    self,
                    realm_id,
                    &assignment.role_id,
                )?);
            }
            for parent in self.parent_groups_of(realm_id, &GroupMember::Group(gid.clone()))? {
                queue.push(parent);
            }
        }
        Ok(conferred.into_iter().collect())
    }

    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError> {
        match self.load_role(realm_id, &req.role_id)? {
            None => return Err(RbacError::RoleNotFound),
            Some(role) if role.status != RoleStatus::Active => {
                return Err(RbacError::RoleArchived);
            }
            Some(_) => {}
        }
        if let Subject::Group(g) = &req.subject {
            if self.load_group(realm_id, g)?.is_none() {
                return Err(RbacError::GroupNotFound);
            }
        }

        let assignment = {
            let _guard = self
                .assign_write_lock
                .lock()
                .expect("assign write lock poisoned");

            let existing = self
                .subject_assignments(realm_id, &req.subject)?
                .into_iter()
                .find(|a| a.role_id == req.role_id && a.scope == req.scope);
            if let Some(existing) = existing {
                return Ok(existing);
            }

            let now = self.clock.now();
            let id = AssignmentId::generate();
            let assignment = RoleAssignment {
                id: id.clone(),
                realm_id: realm_id.clone(),
                subject: req.subject.clone(),
                role_id: req.role_id.clone(),
                scope: req.scope.clone(),
                assigned_at: now,
                assigned_by: req.assigned_by.clone(),
            };

            let pri = keys::encode_assignment(&id);
            let subject_idx = match &assignment.subject {
                Subject::User(u) => keys::encode_assign_user(u, &id),
                Subject::Group(g) => keys::encode_assign_group(g, &id),
            };
            let role_idx = keys::encode_assign_role(&assignment.role_id, &id);

            self.store.put_batch(
                realm_id,
                &[
                    (pri, Self::ser(&assignment)?),
                    (subject_idx, Self::ser(&id)?),
                    (role_idx, Self::ser(&id)?),
                ],
            )?;

            assignment
        };

        match &assignment.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(assignment)
    }

    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError> {
        let Some(a) = self.load_assignment(realm_id, assignment_id)? else {
            return Err(RbacError::AssignmentNotFound);
        };

        self.store
            .delete(realm_id, &keys::encode_assignment(assignment_id))?;
        let subject_idx = match &a.subject {
            Subject::User(u) => keys::encode_assign_user(u, assignment_id),
            Subject::Group(g) => keys::encode_assign_group(g, assignment_id),
        };
        self.store.delete(realm_id, &subject_idx)?;
        self.store.delete(
            realm_id,
            &keys::encode_assign_role(&a.role_id, assignment_id),
        )?;

        match &a.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(())
    }

    fn get_assignment(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError> {
        self.load_assignment(realm_id, assignment_id)
    }

    fn list_user_org_contexts(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<OrganizationId>, RbacError> {
        Ok(resolve::org_contexts(self, realm_id, user_id)?
            .into_iter()
            .collect())
    }

    fn list_user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_user_scan_prefix(user_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn list_group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_group_scan_prefix(group_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn purge_user_from_realm(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), RbacError> {
        let asgn_prefix = keys::assign_user_scan_prefix(user_id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        for e in self.store.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                self.store
                    .delete(realm_id, &keys::encode_assignment(&aid))?;
                self.store
                    .delete(realm_id, &keys::encode_assign_role(&a.role_id, &aid))?;
            }
            self.store.delete(realm_id, &e.key)?;
        }

        let member = GroupMember::User(user_id.clone());
        let gm_prefix = keys::gm_reverse_scan_prefix(&member);
        let gm_end = keys::prefix_end(&gm_prefix);
        for e in self.store.scan(realm_id, &gm_prefix, &gm_end)? {
            let group_id: GroupId = Self::de(&e.value)?;
            self.store
                .delete(realm_id, &keys::encode_gm_forward(&group_id, &member))?;
            self.store.delete(realm_id, &e.key)?;
        }

        let org_role_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        self.purge_org_role_rows(realm_id, &org_role_prefix, Some(user_id))?;

        Ok(())
    }

    fn list_role_members(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<RoleSubject>, RbacError> {
        let prefix = keys::assign_role_scan_prefix(role_id);
        let end = keys::prefix_end(&prefix);
        let start = match cursor {
            Some(c) => {
                let mut v = prefix.clone();
                v.extend_from_slice(c.as_bytes());
                v.push(0);
                v
            }
            None => prefix.clone(),
        };
        let entries = self.store.scan(realm_id, &start, &end)?;
        let mut items = Vec::new();
        let mut next_cursor = None;
        for entry in entries {
            if items.len() >= limit {
                let suffix = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(suffix).to_string());
                break;
            }
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                let subject = match a.subject {
                    Subject::User(u) => RoleSubject::User(u),
                    Subject::Group(g) => RoleSubject::Group(g),
                };
                items.push(subject);
            }
        }
        Ok(Page { items, next_cursor })
    }

    fn seed_realm(&self, realm_id: &RealmId) -> Result<(), RbacError> {
        seed::seed_realm(&self.store, &self.clock, realm_id)
    }

    fn reconcile_permissions(
        &self,
        realm_id: &RealmId,
        permission_names: &[String],
    ) -> Result<(), RbacError> {
        for name in permission_names {
            let perm = Permission::new(name.clone())
                .map_err(|reason| RbacError::InvalidPermission { reason })?;
            let key = keys::encode_permission(realm_id, perm.as_str());
            if let Some(raw) = self.store.get(realm_id, &key)? {
                if let Ok(mut record) = Self::de::<PermissionRecord>(&raw) {
                    if record.status == PermissionStatus::Archived {
                        record.status = PermissionStatus::Active;
                        self.store.put(realm_id, &key, &Self::ser(&record)?)?;
                    }
                }
                continue;
            }
            let record = PermissionRecord {
                name: perm,
                status: PermissionStatus::Active,
            };
            self.store.put(realm_id, &key, &Self::ser(&record)?)?;
        }
        Ok(())
    }

    fn archive_removed_permissions(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(mut record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            if record.status != PermissionStatus::Active {
                continue;
            }
            let perm_name = record.name.as_str();
            if perm_name.starts_with("hearth.") {
                continue;
            }
            if !yaml_names.contains(perm_name) {
                record.status = PermissionStatus::Archived;
                let key = keys::encode_permission(realm_id, perm_name);
                self.store.put(realm_id, &key, &Self::ser(&record)?)?;
            }
        }
        Ok(())
    }

    fn archive_removed_roles(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let now = self.clock.now();
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(id) = Self::de::<RoleId>(&entry.value) else {
                continue;
            };
            let Some(mut role) = self.load_role(realm_id, &id)? else {
                continue;
            };
            if !role.yaml_managed || role.status == RoleStatus::Archived {
                continue;
            }
            if !yaml_names.contains(&role.name) {
                role.status = RoleStatus::Archived;
                role.updated_at = now;
                let role_key = keys::encode_role(&role.id);
                self.store.put(realm_id, &role_key, &Self::ser(&role)?)?;
            }
        }
        Ok(())
    }

    fn reconcile_roles(&self, realm_id: &RealmId, specs: &[RoleSpec]) -> Result<(), RbacError> {
        let now = self.clock.now();

        for spec in specs {
            Self::validate_role_name(&spec.name)?;

            let permissions: Vec<Permission> = spec
                .permissions
                .iter()
                .map(|p| {
                    Permission::new(p.clone())
                        .map_err(|reason| RbacError::InvalidPermission { reason })
                })
                .collect::<Result<_, _>>()?;
            Self::validate_permissions_for_operator(&permissions)?;

            let mut parent_roles: Vec<RoleId> = Vec::with_capacity(spec.parent_names.len());
            for pname in &spec.parent_names {
                match self.load_role_id_by_name(realm_id, pname)? {
                    Some(pid) => parent_roles.push(pid),
                    None => {
                        return Err(RbacError::Serialization {
                            reason: format!(
                                "role '{}' references missing parent '{pname}'",
                                spec.name
                            ),
                        });
                    }
                }
            }

            if let Some(existing_id) = self.load_role_id_by_name(realm_id, &spec.name)? {
                let Some(mut role) = self.load_role(realm_id, &existing_id)? else {
                    continue;
                };
                let was_archived = role.status == RoleStatus::Archived;
                let drift = role.description != spec.description
                    || role.permissions != permissions
                    || role.parent_roles != parent_roles
                    || role.scope_kind != spec.scope_kind
                    || was_archived
                    || !role.yaml_managed;
                if drift {
                    role.description.clone_from(&spec.description);
                    role.permissions = permissions;
                    role.parent_roles = parent_roles;
                    role.scope_kind = spec.scope_kind;
                    role.status = RoleStatus::Active;
                    role.yaml_managed = true;
                    role.updated_at = now;
                    self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;
                    let role_key = keys::encode_role(&role.id);
                    self.store.put(realm_id, &role_key, &Self::ser(&role)?)?;
                }
                continue;
            }

            let role = Role {
                id: RoleId::generate(),
                realm_id: realm_id.clone(),
                name: spec.name.clone(),
                description: spec.description.clone(),
                permissions,
                parent_roles,
                scope_kind: spec.scope_kind,
                status: RoleStatus::Active,
                yaml_managed: true,
                created_at: now,
                updated_at: now,
            };
            self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;
            let role_key = keys::encode_role(&role.id);
            let name_key = keys::encode_role_name(realm_id, &role.name);
            self.store.put_batch(
                realm_id,
                &[
                    (role_key, Self::ser(&role)?),
                    (name_key, Self::ser(&role.id)?),
                ],
            )?;
        }
        Ok(())
    }

    fn reconcile_scopes(&self, realm_id: &RealmId, specs: &[ScopeSpec]) -> Result<(), RbacError> {
        for spec in specs {
            let permissions: Option<Vec<Permission>> = match &spec.permissions {
                None => None,
                Some(list) => Some(
                    list.iter()
                        .map(|p| {
                            Permission::new(p.clone())
                                .map_err(|reason| RbacError::InvalidPermission { reason })
                        })
                        .collect::<Result<_, _>>()?,
                ),
            };
            let stored = seed::StoredScope {
                name: spec.name.clone(),
                permissions,
            };
            let key = keys::encode_scope(realm_id, &spec.name);
            self.store.put(realm_id, &key, &Self::ser(&stored)?)?;
        }

        let declared: HashSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let Ok(stored) = Self::de::<seed::StoredScope>(&entry.value) else {
                continue;
            };
            let is_bundle = classify_scope_string(&stored.name) == Some(ScopeKind::Bundle);
            if is_bundle && !declared.contains(stored.name.as_str()) {
                self.store.delete(realm_id, &entry.key)?;
            }
        }
        Ok(())
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        resources: &[ProtectedResource],
    ) -> Result<(), RbacError> {
        let mut desired: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut desired_keys: HashSet<Vec<u8>> = HashSet::new();
        for resource in resources {
            let uri = Uri::try_from(resource.resource_uri.clone()).map_err(|e| {
                RbacError::Serialization {
                    reason: format!("invalid resource URI '{}': {e}", resource.resource_uri),
                }
            })?;
            let hash = uri.storage_hash();
            for bundle in &resource.scopes {
                let permissions: Option<Vec<Permission>> = if bundle.permissions.is_empty() {
                    None
                } else {
                    Some(bundle.permissions.clone())
                };
                let stored = seed::StoredScope {
                    name: bundle.name.clone(),
                    permissions,
                };
                let key = keys::encode_resource_scope(realm_id, &hash, &bundle.name);
                desired_keys.insert(key.clone());
                desired.push((key, Self::ser(&stored)?));
            }
        }

        let prefix = keys::resource_scope_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            if !desired_keys.contains(&entry.key) {
                self.store.delete(realm_id, &entry.key)?;
            }
        }
        for (key, value) in &desired {
            self.store.put(realm_id, key, value)?;
        }
        Ok(())
    }

    fn reconcile_groups(&self, realm_id: &RealmId, groups: &[Group]) -> Result<(), RbacError> {
        let now = self.clock.now();
        let mut declared = std::collections::HashSet::new();
        for group in groups {
            let slug = if group.slug.is_empty() {
                continue;
            } else {
                &group.slug
            };
            declared.insert(slug.clone());

            match self.load_group_id_by_slug(realm_id, slug)? {
                Some(gid) => {
                    if let Some(mut existing) = self.load_group(realm_id, &gid)? {
                        let drift = existing.name != group.name
                            || existing.description != group.description
                            || !existing.yaml_managed;
                        if drift {
                            existing.name.clone_from(&group.name);
                            existing.description.clone_from(&group.description);
                            existing.yaml_managed = true;
                            existing.updated_at = now;
                            let group_key = keys::encode_group(&existing.id);
                            self.store
                                .put(realm_id, &group_key, &Self::ser(&existing)?)?;
                        }
                    }
                }
                None => {
                    let new_group = Group {
                        id: GroupId::generate(),
                        realm_id: realm_id.clone(),
                        name: group.name.clone(),
                        slug: slug.clone(),
                        description: group.description.clone(),
                        created_at: now,
                        updated_at: now,
                        yaml_managed: true,
                    };
                    let group_key = keys::encode_group(&new_group.id);
                    let slug_key = keys::encode_group_slug(realm_id, slug);
                    self.store.put_batch(
                        realm_id,
                        &[
                            (group_key, Self::ser(&new_group)?),
                            (slug_key, Self::ser(&new_group.id)?),
                        ],
                    )?;
                }
            }
        }

        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let Ok(gid) = Self::de::<GroupId>(&entry.value) else {
                continue;
            };
            let Some(mut existing) = self.load_group(realm_id, &gid)? else {
                continue;
            };
            if existing.yaml_managed && !declared.contains(&existing.slug) {
                existing.yaml_managed = false;
                existing.updated_at = now;
                let group_key = keys::encode_group(&existing.id);
                self.store
                    .put(realm_id, &group_key, &Self::ser(&existing)?)?;
            }
        }
        Ok(())
    }

    fn export_all_permissions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<PermissionRecord>, RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            out.push(record);
        }
        Ok(out)
    }

    fn export_all_scopes(&self, realm_id: &RealmId) -> Result<Vec<ScopeExport>, RbacError> {
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(stored) = Self::de::<StoredScope>(&entry.value) else {
                continue;
            };
            out.push(ScopeExport {
                name: stored.name,
                permissions: stored.permissions,
            });
        }
        Ok(out)
    }

    fn export_all_group_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, GroupMembershipEdge>,
    ) -> Result<(), RbacError> {
        let prefix = keys::gm_forward_realm_scan_prefix();
        let end = keys::prefix_end(&prefix);
        self.store
            .visit_entries(realm_id, &prefix, &end, &mut |key, value| {
                let (Some(group_id), Ok(member)) = (
                    keys::decode_gm_forward_group(key),
                    Self::de::<GroupMember>(value),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(GroupMembershipEdge { group_id, member })
            })?;
        Ok(())
    }

    fn orphaned_references(&self, realm_id: &RealmId) -> Result<Vec<OrphanRef>, RbacError> {
        let scan = |prefix: Vec<u8>| {
            let end = keys::prefix_end(&prefix);
            self.store.scan(realm_id, &prefix, &end)
        };
        let mut archived_perms: HashSet<String> = HashSet::new();
        for entry in scan(keys::permission_scan_prefix(realm_id))? {
            if let Ok(record) = Self::de::<PermissionRecord>(&entry.value) {
                if record.status == PermissionStatus::Archived {
                    archived_perms.insert(record.name.as_str().to_string());
                }
            }
        }
        let mut roles: std::collections::HashMap<RoleId, Role> = std::collections::HashMap::new();
        for entry in scan(keys::role_name_scan_prefix(realm_id))? {
            if let Ok(id) = Self::de::<RoleId>(&entry.value) {
                if let Some(role) = self.load_role(realm_id, &id)? {
                    roles.insert(id, role);
                }
            }
        }

        let mut out: BTreeSet<OrphanRef> = BTreeSet::new();
        let role_ref = |out: &mut BTreeSet<OrphanRef>, id: &RoleId| match roles.get(id) {
            None => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: id.to_string(),
                });
            }
            Some(role) if role.status == RoleStatus::Archived => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: role.name.clone(),
                });
            }
            Some(_) => {}
        };
        let archived_perm = |out: &mut BTreeSet<OrphanRef>, p: &Permission| {
            if archived_perms.contains(p.as_str()) {
                out.insert(OrphanRef {
                    kind: OrphanKind::Permission,
                    reference: p.as_str().to_string(),
                });
            }
        };

        for role in roles.values().filter(|r| r.status != RoleStatus::Archived) {
            for p in &role.permissions {
                archived_perm(&mut out, p);
            }
            for parent in &role.parent_roles {
                role_ref(&mut out, parent);
            }
        }
        for assignment in self.export_all_assignments(realm_id)? {
            role_ref(&mut out, &assignment.role_id);
        }
        for entry in scan(keys::user_permission_realm_scan_prefix(realm_id))? {
            if let Ok(grant) = Self::de::<UserPermissionGrant>(&entry.value) {
                archived_perm(&mut out, &grant.permission);
            }
        }
        for entry in scan(keys::org_extra_role_realm_scan_prefix(realm_id))? {
            let Ok(name) = Self::de::<String>(&entry.value) else {
                continue;
            };
            match self.load_role_id_by_name(realm_id, &name)? {
                Some(id) => role_ref(&mut out, &id),
                None => {
                    out.insert(OrphanRef {
                        kind: OrphanKind::RoleName,
                        reference: name,
                    });
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    fn visit_all_assignments(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RoleAssignment>,
    ) -> Result<(), RbacError> {
        let prefix = keys::ASSIGN_PRI_PREFIX.as_bytes().to_vec();
        let end = keys::prefix_end(&prefix);
        self.store
            .visit_entries(
                realm_id,
                &prefix,
                &end,
                &mut |_, value| match Self::de::<RoleAssignment>(value) {
                    Ok(assignment) => visit(assignment),
                    Err(_) => std::ops::ControlFlow::Continue(()),
                },
            )?;
        Ok(())
    }

    fn import_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let role_key = keys::encode_role(&role.id);
        let exists = self.store.get(realm_id, &role_key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let name_key = keys::encode_role_name(realm_id, &role.name);
        self.store.put_batch(
            realm_id,
            &[
                (role_key, Self::ser(role)?),
                (name_key, Self::ser(&role.id)?),
            ],
        )?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_permission(realm_id, record.name.as_str());
        let exists = self.store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.store.put(realm_id, &key, &Self::ser(record)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Groups(std::slice::from_ref(group)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_assignment(
        &self,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Assignments(std::slice::from_ref(assignment)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_scope(
        &self,
        realm_id: &RealmId,
        scope: &ScopeExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_scope(realm_id, &scope.name);
        let exists = self.store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let stored = StoredScope {
            name: scope.name.clone(),
            permissions: scope.permissions.clone(),
        };
        self.store.put(realm_id, &key, &Self::ser(&stored)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_group_membership(
        &self,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::GroupMemberships(std::slice::from_ref(edge)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        match records {
            RbacImportRecords::Groups(groups) => {
                self.store.import_staged(realm_id, groups, |group| {
                    Self::stage_group(&self.store, realm_id, group, overwrite)
                })
            }
            RbacImportRecords::Assignments(assignments) => {
                self.store
                    .import_staged(realm_id, assignments, |assignment| {
                        Self::stage_assignment(&self.store, realm_id, assignment, overwrite)
                    })
            }
            RbacImportRecords::GroupMemberships(edges) => {
                self.store.import_staged(realm_id, edges, |edge| {
                    Self::stage_group_membership(&self.store, realm_id, edge, overwrite)
                })
            }
        }
    }
}

#[cfg(test)]
mod tests;

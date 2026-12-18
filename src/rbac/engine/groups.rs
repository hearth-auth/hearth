use crate::core::RealmId;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{
    AssignmentId, CreateGroupRequest, Group, GroupId, GroupMember, GroupMembership, Page,
    UpdateGroupRequest,
};

use super::EmbeddedRbacEngine;

impl GroupEngine for EmbeddedRbacEngine {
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
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all.len());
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
}

use crate::core::RealmId;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{
    CreateGroupRequest, Group, GroupId, GroupMember, GroupMembership, Page, UpdateGroupRequest,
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

        self.insert_group(realm_id, &group)?;

        Ok(group)
    }

    fn get_group_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Group>, RbacError> {
        match self.load_group_id_by_slug(realm_id, slug)? {
            Some(group_id) => self.get_group(realm_id, &group_id),
            None => Ok(None),
        }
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
        if let Some(slug) = &req.slug {
            Self::validate_group_slug(slug)?;
        }
        let now = self.clock.now();
        self.modify_group(realm_id, group_id, |group| {
            if group.yaml_managed {
                return Err(RbacError::YamlManaged { kind: "group" });
            }
            if let Some(slug) = &req.slug {
                group.slug.clone_from(slug);
            }
            if let Some(name) = &req.name {
                group.name.clone_from(name);
            }
            if let Some(description) = &req.description {
                group.description.clone_from(description);
            }
            group.updated_at = now;
            Ok(())
        })
    }

    fn delete_group(&self, realm_id: &RealmId, group_id: &GroupId) -> Result<(), RbacError> {
        let _ending = crate::storage::ending_access();
        self.remove_group(realm_id, group_id)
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
        let now = self.clock.now();
        let membership = GroupMembership {
            group_id: group_id.clone(),
            member: member.clone(),
            added_at: now,
            added_by: None,
        };

        self.insert_member(realm_id, group_id, member)?;

        Ok(membership)
    }

    fn remove_group_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        let _ending = crate::storage::ending_access();
        self.store.write_batch(
            realm_id,
            &[],
            &[
                keys::encode_gm_forward(group_id, member),
                keys::encode_gm_reverse(member, group_id),
            ],
        )?;

        Ok(())
    }

    fn list_group_members(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<GroupMember>, RbacError> {
        let prefix = keys::gm_forward_scan_prefix(group_id);
        let (entries, next_cursor) = self.page_of(realm_id, &prefix, cursor, limit)?;
        let items = entries
            .iter()
            .map(|entry| Self::de(&entry.value))
            .collect::<Result<_, _>>()?;
        Ok(Page { items, next_cursor })
    }
}

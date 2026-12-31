use uuid::Uuid;

use crate::core::{ImportOutcome, RealmId};
use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::operator_turn::OperatorTurn;
use crate::rbac::prelude::*;
use crate::rbac::seed::is_seed_role;
use crate::rbac::store::{new_mark, StagedRows};
use crate::rbac::types::{
    AssignRoleRequest, AssignmentId, Group, GroupId, GroupMember, Role, RoleAssignment, RoleId,
    Subject,
};
use crate::storage::Precondition;

use super::{EmbeddedRbacEngine, RoleReferences};

const ROWS_PER_GROUP_DELETE: usize = 500;

type RowKeys = Vec<Vec<u8>>;

#[derive(Default)]
pub(super) struct Change {
    pub(super) conditions: Vec<Precondition>,
    pub(super) puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) deletes: RowKeys,
}

impl Change {
    fn replace(&mut self, row: Precondition, value: Vec<u8>) {
        self.puts.push((row.key.clone(), value));
        self.conditions.push(row);
    }

    fn remove(&mut self, row: Precondition) {
        self.deletes.push(row.key.clone());
        self.conditions.push(row);
    }

    pub(super) fn mark_role_used(&mut self, role_id: &RoleId) {
        self.mark(keys::encode_role_last_use(role_id));
    }

    pub(super) fn mark_group_used(&mut self, group_id: &GroupId) {
        self.mark(keys::encode_group_last_use(group_id));
    }

    fn mark(&mut self, key: Vec<u8>) {
        self.puts.push((key, new_mark()));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TakenName {
    Refuse,
    TakeOver,
}

impl EmbeddedRbacEngine {
    pub(super) fn commit(&self, realm_id: &RealmId, change: &Change) -> Result<bool, RbacError> {
        Ok(self.store.write_batch_if(
            realm_id,
            &change.conditions,
            &change.puts,
            &change.deletes,
        )?)
    }

    pub(super) fn row_as_read(
        &self,
        realm_id: &RealmId,
        key: Vec<u8>,
    ) -> Result<Precondition, RbacError> {
        let expected = self.store.get(realm_id, &key)?;
        Ok(Precondition { key, expected })
    }

    pub(super) fn rows_unchanged(
        &self,
        realm_id: &RealmId,
        rows: &[Precondition],
    ) -> Result<bool, RbacError> {
        for row in rows {
            if self.store.get(realm_id, &row.key)? != row.expected {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn load_role_row(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<(Role, Precondition), RbacError> {
        let row = self.row_as_read(realm_id, keys::encode_role(role_id))?;
        let role: Role = match &row.expected {
            Some(bytes) => Self::de(bytes)?,
            None => return Err(RbacError::RoleNotFound),
        };
        if &role.realm_id != realm_id {
            return Err(RbacError::RoleNotFound);
        }
        Ok((role, row))
    }

    pub(super) fn load_group_row(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<(Group, Precondition), RbacError> {
        let row = self.row_as_read(realm_id, keys::encode_group(group_id))?;
        let group: Group = match &row.expected {
            Some(bytes) => Self::de(bytes)?,
            None => return Err(RbacError::GroupNotFound),
        };
        if &group.realm_id != realm_id {
            return Err(RbacError::GroupNotFound);
        }
        Ok((group, row))
    }

    fn set_parents(
        &self,
        realm_id: &RealmId,
        before: Option<&Role>,
        parents: &[RoleId],
        change: &mut Change,
    ) -> Result<(), RbacError> {
        let hierarchy = self.row_as_read(realm_id, keys::ROLE_HIERARCHY.to_vec())?;
        change.replace(hierarchy, new_mark());
        for parent in parents {
            let (_, unchanged) = self.load_role_row(realm_id, parent)?;
            change.conditions.push(unchanged);
            change.mark_role_used(parent);
        }
        match before {
            Some(role) => self.check_new_role_parents(realm_id, role, parents),
            None => self.check_first_role_parents(realm_id, parents),
        }
    }

    fn release_role_name(
        &self,
        realm_id: &RealmId,
        before: &Role,
        new_name: &str,
        change: &mut Change,
    ) -> Result<(), RbacError> {
        let last_use = self.row_as_read(realm_id, keys::encode_role_last_use(&before.id))?;
        let old = self.row_as_read(realm_id, keys::encode_role_name(realm_id, &before.name))?;
        if old.expected != Some(Self::ser(&before.id)?) {
            return Ok(());
        }
        change.conditions.push(last_use);
        change.remove(old);
        let value = Self::ser(&new_name)?;
        for key in self.org_rows_named(realm_id, &before.name)? {
            let holder = &key[..key.len() - before.name.len()];
            let moved = [holder, new_name.as_bytes()].concat();
            let grant = self.row_as_read(realm_id, key)?;
            if grant.expected.is_some() {
                change.remove(grant);
                change.puts.push((moved, value.clone()));
            }
        }
        Ok(())
    }

    fn take_role_name(
        &self,
        realm_id: &RealmId,
        role: &Role,
        taken: TakenName,
        change: &mut Change,
    ) -> Result<(), RbacError> {
        let id = Self::ser(&role.id)?;
        let name = self.row_as_read(realm_id, keys::encode_role_name(realm_id, &role.name))?;
        if name.expected.as_ref() == Some(&id) {
            change.conditions.push(name);
            return Ok(());
        }
        if let Some(owner) = &name.expected {
            if taken == TakenName::Refuse {
                return Err(RbacError::DuplicateRoleName);
            }
            let owner: RoleId = Self::de(owner)?;
            let last_use = self.row_as_read(realm_id, keys::encode_role_last_use(&owner))?;
            change.conditions.push(last_use);
        }
        let mut stale = self.org_rows_named(realm_id, &role.name)?;
        stale.retain(|key| change.puts.iter().all(|(moved, _)| moved != key));
        change.deletes.extend(stale);
        change.replace(name, id);
        Ok(())
    }

    pub(super) fn insert_role(&self, realm_id: &RealmId, role: &Role) -> Result<(), RbacError> {
        loop {
            let mut change = Change::default();
            self.take_role_name(realm_id, role, TakenName::Refuse, &mut change)?;
            if !role.parent_roles.is_empty() {
                self.set_parents(realm_id, None, &role.parent_roles, &mut change)?;
            }
            change
                .puts
                .push((keys::encode_role(&role.id), Self::ser(role)?));
            if self.commit(realm_id, &change)? {
                return Ok(());
            }
        }
    }

    pub(super) fn modify_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        turn: Option<&OperatorTurn>,
        edit: impl Fn(&mut Role) -> Result<(), RbacError>,
    ) -> Result<Role, RbacError> {
        loop {
            let (before, unchanged) = self.load_role_row(realm_id, role_id)?;
            let mut role = before.clone();
            edit(&mut role)?;
            if role == before {
                return Ok(role);
            }
            let mut change = Change::default();
            if role.name != before.name {
                self.release_role_name(realm_id, &before, &role.name, &mut change)?;
                self.take_role_name(realm_id, &role, TakenName::Refuse, &mut change)?;
            }
            if role.parent_roles != before.parent_roles {
                self.set_parents(realm_id, Some(&before), &role.parent_roles, &mut change)?;
            }
            change.replace(unchanged, Self::ser(&role)?);
            if self.commit_in_turn(realm_id, change, turn)? {
                return Ok(role);
            }
        }
    }

    pub(super) fn restore_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        loop {
            let mut change = Change::default();
            let row = self.row_as_read(realm_id, keys::encode_role(&role.id))?;
            let before: Option<Role> = row.expected.as_deref().map(Self::de).transpose()?;
            if before.is_some() && !overwrite {
                return Ok(ImportOutcome::Skipped);
            }
            if let Some(before) = before.as_ref().filter(|b| b.name != role.name) {
                self.release_role_name(realm_id, before, &role.name, &mut change)?;
            }
            self.take_role_name(realm_id, role, TakenName::TakeOver, &mut change)?;
            let hierarchy = self.row_as_read(realm_id, keys::ROLE_HIERARCHY.to_vec())?;
            change.replace(hierarchy, new_mark());
            change.replace(row, Self::ser(role)?);
            if self.commit(realm_id, &change)? {
                return Ok(Self::outcome(before.is_some()));
            }
        }
    }

    pub(super) fn remove_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), RbacError> {
        loop {
            let last_use = self.row_as_read(realm_id, keys::encode_role_last_use(role_id))?;
            let (role, unchanged) = self.load_role_row(realm_id, role_id)?;
            Self::refuse_yaml_managed_role(&role)?;
            if is_seed_role(&role.name) {
                return Err(RbacError::BuiltInRole { name: role.name });
            }
            let name = self.row_as_read(realm_id, keys::encode_role_name(realm_id, &role.name))?;
            let owns_name = name.expected == Some(Self::ser(role_id)?);
            let references = self.role_references(realm_id, &role, owns_name)?;
            if !cascade && !references.is_empty() {
                return Err(references.in_use());
            }
            let mut change = self.detach_role(role_id, references)?;
            change.remove(last_use);
            change.remove(unchanged);
            if owns_name {
                change.remove(name);
            }
            if self.commit_in_turn(realm_id, change, turn)? {
                return Ok(());
            }
        }
    }

    fn detach_role(
        &self,
        role_id: &RoleId,
        references: RoleReferences,
    ) -> Result<Change, RbacError> {
        let mut change = Change {
            deletes: references.org_rows,
            ..Change::default()
        };
        let now = self.clock.now();
        for (mut child, unchanged) in references.children {
            child.parent_roles.retain(|p| p != role_id);
            child.updated_at = now;
            change.replace(unchanged, Self::ser(&child)?);
        }
        for (role_idx, assignment, aid) in references.assignments {
            match assignment {
                Some(a) => change.deletes.extend(Self::assignment_keys(&a)),
                None => change
                    .deletes
                    .extend([role_idx, keys::encode_assignment(&aid)]),
            }
        }
        Ok(change)
    }

    pub(super) fn assignment_keys(a: &RoleAssignment) -> [Vec<u8>; 3] {
        [
            keys::encode_assignment(&a.id),
            match &a.subject {
                Subject::User(u) => keys::encode_assign_user(u, &a.id),
                Subject::Group(g) => keys::encode_assign_group(g, &a.id),
            },
            keys::encode_assign_role(&a.role_id, &a.id),
        ]
    }

    pub(super) fn assignment_id(
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<AssignmentId, RbacError> {
        let name = Self::ser(&(&req.subject, &req.role_id, &req.scope))?;
        Ok(AssignmentId::new(Uuid::new_v5(realm_id.as_uuid(), &name)))
    }

    pub(super) fn subject_assignment_rows(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
    ) -> Result<Vec<RowKeys>, RbacError> {
        let mut rows = Vec::new();
        for entry in self
            .store
            .scan(realm_id, prefix, &keys::prefix_end(prefix))?
        {
            let id: AssignmentId = Self::de(&entry.value)?;
            let mut row = vec![entry.key];
            if let Some(a) = self.load_assignment(realm_id, &id)? {
                row.extend(Self::assignment_keys(&a));
            }
            rows.push(row);
        }
        Ok(rows)
    }

    pub(super) fn parent_membership_rows(
        &self,
        realm_id: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<RowKeys>, RbacError> {
        let prefix = keys::gm_reverse_scan_prefix(member);
        let mut rows = Vec::new();
        for entry in self
            .store
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))?
        {
            let parent: GroupId = Self::de(&entry.value)?;
            rows.push(vec![keys::encode_gm_forward(&parent, member), entry.key]);
        }
        Ok(rows)
    }

    pub(super) fn remove_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), RbacError> {
        loop {
            let last_use = self.row_as_read(realm_id, keys::encode_group_last_use(group_id))?;
            let (group, unchanged) = self.load_group_row(realm_id, group_id)?;
            if group.yaml_managed {
                return Err(RbacError::YamlManaged { kind: "group" });
            }
            let assigned = keys::assign_group_scan_prefix(group_id);
            let mut rows = self.subject_assignment_rows(realm_id, &assigned)?;
            let as_member = GroupMember::Group(group_id.clone());
            rows.extend(self.parent_membership_rows(realm_id, &as_member)?);
            let members = keys::gm_forward_scan_prefix(group_id);
            for entry in self
                .store
                .scan(realm_id, &members, &keys::prefix_end(&members))?
            {
                let member: GroupMember = Self::de(&entry.value)?;
                rows.push(vec![entry.key, keys::encode_gm_reverse(&member, group_id)]);
            }
            while turn.is_none() && rows.len() > ROWS_PER_GROUP_DELETE {
                let part = rows.drain(..ROWS_PER_GROUP_DELETE).flatten();
                self.store
                    .write_batch(realm_id, &[], &part.collect::<RowKeys>())?;
            }
            let mut change = Change {
                deletes: rows.into_iter().flatten().collect(),
                ..Change::default()
            };
            change.remove(last_use);
            change.remove(unchanged);
            self.release_group_slug(realm_id, &group, &mut change)?;
            if self.commit_in_turn(realm_id, change, turn)? {
                return Ok(());
            }
        }
    }

    fn release_group_slug(
        &self,
        realm_id: &RealmId,
        group: &Group,
        change: &mut Change,
    ) -> Result<(), RbacError> {
        let slug = self.row_as_read(realm_id, keys::encode_group_slug(realm_id, &group.slug))?;
        if slug.expected == Some(Self::ser(&group.id)?) {
            change.remove(slug);
        }
        Ok(())
    }

    pub(super) fn insert_group(&self, realm_id: &RealmId, group: &Group) -> Result<(), RbacError> {
        let row = (keys::encode_group(&group.id), Self::ser(group)?);
        let slug = (
            keys::encode_group_slug(realm_id, &group.slug),
            Self::ser(&group.id)?,
        );
        if self.store.create_named(realm_id, row, slug)? {
            Ok(())
        } else {
            Err(RbacError::DuplicateGroupSlug)
        }
    }

    pub(super) fn stage_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let row = self.row_as_read(realm_id, keys::encode_group(&group.id))?;
        let before: Option<Group> = row.expected.as_deref().map(Self::de).transpose()?;
        if before.is_some() && !overwrite {
            return Ok(None);
        }
        if let Some(before) = before.as_ref().filter(|b| b.slug != group.slug) {
            let mut change = Change::default();
            self.release_group_slug(realm_id, before, &mut change)?;
            self.commit(realm_id, &change)?;
        }
        let slug = keys::encode_group_slug(realm_id, &group.slug);
        Ok(Some((
            vec![(row.key, Self::ser(group)?), (slug, Self::ser(&group.id)?)],
            Self::outcome(before.is_some()),
        )))
    }

    pub(super) fn modify_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        edit: impl Fn(&mut Group) -> Result<(), RbacError>,
    ) -> Result<Group, RbacError> {
        loop {
            let (before, unchanged) = self.load_group_row(realm_id, group_id)?;
            let mut group = before.clone();
            edit(&mut group)?;
            if group == before {
                return Ok(group);
            }
            let mut change = Change::default();
            if group.slug != before.slug {
                let slug =
                    self.row_as_read(realm_id, keys::encode_group_slug(realm_id, &group.slug))?;
                if slug.expected.is_some() {
                    return Err(RbacError::DuplicateGroupSlug);
                }
                self.release_group_slug(realm_id, &before, &mut change)?;
                change.replace(slug, Self::ser(group_id)?);
            }
            change.replace(unchanged, Self::ser(&group)?);
            if self.commit(realm_id, &change)? {
                return Ok(group);
            }
        }
    }

    pub(super) fn insert_member(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        loop {
            let mut change = Change::default();
            if let GroupMember::Group(child) = member {
                let hierarchy = self.row_as_read(realm_id, keys::GROUP_HIERARCHY.to_vec())?;
                change.replace(hierarchy, new_mark());
                let (_, unchanged) = self.load_group_row(realm_id, child)?;
                change.conditions.push(unchanged);
                change.mark_group_used(child);
            }
            let (_, unchanged) = self.load_group_row(realm_id, group_id)?;
            change.conditions.push(unchanged);
            change.mark_group_used(group_id);
            if let GroupMember::User(_) = member {
                let given = || self.group_conferred_permissions(realm_id, group_id);
                let rights = self.unless_it_gives_admin_rights(realm_id, given)?;
                change.conditions.extend(rights);
            }
            if let GroupMember::Group(child) = member {
                self.check_nested_group(realm_id, group_id, child)?;
            }
            change.puts.extend([
                (
                    keys::encode_gm_forward(group_id, member),
                    Self::ser(member)?,
                ),
                (
                    keys::encode_gm_reverse(member, group_id),
                    Self::ser(group_id)?,
                ),
            ]);
            if self.commit(realm_id, &change)? {
                return Ok(());
            }
        }
    }
}

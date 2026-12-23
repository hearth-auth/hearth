use uuid::Uuid;

use crate::core::RealmId;
use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::types::{
    AssignRoleRequest, AssignmentId, Group, GroupId, Role, RoleAssignment, RoleId, Subject,
};
use crate::storage::Precondition;

use super::{EmbeddedRbacEngine, RoleReferences};

type Row = (Vec<u8>, Vec<u8>);

#[derive(Default)]
struct RoleDetachment {
    conditions: Vec<Precondition>,
    puts: Vec<Row>,
    deletes: Vec<Vec<u8>>,
    subjects: Vec<Subject>,
}

impl EmbeddedRbacEngine {
    fn row_as_read(&self, realm_id: &RealmId, key: Vec<u8>) -> Result<Precondition, RbacError> {
        let expected = self.store.get(realm_id, &key)?;
        Ok(Precondition { key, expected })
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

    pub(super) fn mark_role_used(role_id: &RoleId) -> Row {
        (
            keys::encode_role_last_use(role_id),
            Uuid::new_v4().as_bytes().to_vec(),
        )
    }

    fn use_parents(
        &self,
        realm_id: &RealmId,
        parents: &[RoleId],
        conditions: &mut Vec<Precondition>,
        puts: &mut Vec<Row>,
    ) -> Result<(), RbacError> {
        for parent in parents {
            let (_, unchanged) = self.load_role_row(realm_id, parent)?;
            conditions.push(unchanged);
            puts.push(Self::mark_role_used(parent));
        }
        Ok(())
    }

    pub(super) fn insert_role(&self, realm_id: &RealmId, role: &Role) -> Result<(), RbacError> {
        loop {
            if self.load_role_id_by_name(realm_id, &role.name)?.is_some() {
                return Err(RbacError::DuplicateRoleName);
            }
            let name_key = keys::encode_role_name(realm_id, &role.name);
            let mut conditions = vec![Precondition::absent(name_key.clone())];
            let mut puts = vec![
                (keys::encode_role(&role.id), Self::ser(role)?),
                (name_key, Self::ser(&role.id)?),
            ];
            self.use_parents(realm_id, &role.parent_roles, &mut conditions, &mut puts)?;
            self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;
            if self
                .store
                .write_batch_if(realm_id, &conditions, &puts, &[])?
            {
                return Ok(());
            }
        }
    }

    pub(super) fn modify_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        change: impl Fn(&mut Role) -> Result<(), RbacError>,
    ) -> Result<Role, RbacError> {
        loop {
            let (before, unchanged) = self.load_role_row(realm_id, role_id)?;
            let mut role = before.clone();
            change(&mut role)?;
            if role == before {
                return Ok(role);
            }
            let mut puts = vec![(unchanged.key.clone(), Self::ser(&role)?)];
            let mut conditions = vec![unchanged];
            let mut deletes = Vec::new();
            if role.name != before.name {
                if self.load_role_id_by_name(realm_id, &role.name)?.is_some() {
                    return Err(RbacError::DuplicateRoleName);
                }
                let name_key = keys::encode_role_name(realm_id, &role.name);
                conditions.push(Precondition::absent(name_key.clone()));
                puts.push((name_key, Self::ser(role_id)?));
                deletes.push(keys::encode_role_name(realm_id, &before.name));
            }
            if role.parent_roles != before.parent_roles {
                self.check_role_parents_no_cycle(realm_id, role_id, &role.parent_roles)?;
                self.use_parents(realm_id, &role.parent_roles, &mut conditions, &mut puts)?;
            }
            if self
                .store
                .write_batch_if(realm_id, &conditions, &puts, &deletes)?
            {
                return Ok(role);
            }
        }
    }

    pub(super) fn remove_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<Vec<Subject>, RbacError> {
        loop {
            let last_use = self.row_as_read(realm_id, keys::encode_role_last_use(role_id))?;
            let (role, unchanged) = self.load_role_row(realm_id, role_id)?;
            Self::refuse_yaml_managed_role(&role)?;
            let references = self.role_references(realm_id, &role)?;
            if !cascade && !references.is_empty() {
                return Err(references.in_use());
            }
            let mut detached = self.detach_role(role_id, references)?;
            detached.deletes.extend([
                last_use.key.clone(),
                unchanged.key.clone(),
                keys::encode_role_name(realm_id, &role.name),
            ]);
            detached.conditions.extend([last_use, unchanged]);
            if self.store.write_batch_if(
                realm_id,
                &detached.conditions,
                &detached.puts,
                &detached.deletes,
            )? {
                return Ok(detached.subjects);
            }
        }
    }

    fn detach_role(
        &self,
        role_id: &RoleId,
        references: RoleReferences,
    ) -> Result<RoleDetachment, RbacError> {
        let mut out = RoleDetachment {
            deletes: references.org_rows,
            ..RoleDetachment::default()
        };
        let now = self.clock.now();
        for (mut child, unchanged) in references.children {
            child.parent_roles.retain(|p| p != role_id);
            child.updated_at = now;
            out.puts.push((unchanged.key.clone(), Self::ser(&child)?));
            out.conditions.push(unchanged);
        }
        for (role_idx, assignment, aid) in references.assignments {
            match assignment {
                Some(a) => {
                    out.deletes.extend(Self::assignment_keys(&a));
                    out.subjects.push(a.subject);
                }
                None => out
                    .deletes
                    .extend([role_idx, keys::encode_assignment(&aid)]),
            }
        }
        Ok(out)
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

    pub(super) fn remove_subject_assignments(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
    ) -> Result<(), RbacError> {
        for entry in self
            .store
            .scan(realm_id, prefix, &keys::prefix_end(prefix))?
        {
            let id: AssignmentId = Self::de(&entry.value)?;
            let mut deletes = vec![entry.key];
            if let Some(a) = self.load_assignment(realm_id, &id)? {
                deletes.extend(Self::assignment_keys(&a));
            }
            self.store.write_batch(realm_id, &[], &deletes)?;
        }
        Ok(())
    }

    pub(super) fn insert_group(&self, realm_id: &RealmId, group: &Group) -> Result<(), RbacError> {
        let slug_key = keys::encode_group_slug(realm_id, &group.slug);
        let stored = self.store.write_batch_if(
            realm_id,
            &[Precondition::absent(slug_key.clone())],
            &[
                (keys::encode_group(&group.id), Self::ser(group)?),
                (slug_key, Self::ser(&group.id)?),
            ],
            &[],
        )?;
        if stored {
            Ok(())
        } else {
            Err(RbacError::DuplicateGroupSlug)
        }
    }

    pub(super) fn modify_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        change: impl Fn(&mut Group) -> Result<(), RbacError>,
    ) -> Result<Group, RbacError> {
        loop {
            let (before, unchanged) = self.load_group_row(realm_id, group_id)?;
            let mut group = before.clone();
            change(&mut group)?;
            if group == before {
                return Ok(group);
            }
            let mut puts = vec![(unchanged.key.clone(), Self::ser(&group)?)];
            let mut conditions = vec![unchanged];
            let mut deletes = Vec::new();
            if group.slug != before.slug {
                if self.load_group_id_by_slug(realm_id, &group.slug)?.is_some() {
                    return Err(RbacError::DuplicateGroupSlug);
                }
                let slug_key = keys::encode_group_slug(realm_id, &group.slug);
                conditions.push(Precondition::absent(slug_key.clone()));
                puts.push((slug_key, Self::ser(group_id)?));
                deletes.push(keys::encode_group_slug(realm_id, &before.slug));
            }
            if self
                .store
                .write_batch_if(realm_id, &conditions, &puts, &deletes)?
            {
                return Ok(group);
            }
        }
    }
}

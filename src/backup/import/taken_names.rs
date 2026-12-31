use std::collections::{HashMap, HashSet};
use std::io::Read;

use tracing::warn;

use crate::core::{ImportOutcome, OrganizationId};
use crate::identity::federation::IdpConfig;
use crate::identity::{
    AgentExport, ConsentExport, FederationLinkExport, Organization, OrganizationInvitation,
    OrganizationMembership, RetiringSigningKeyExport, RevocationExport, ScimMappingExport,
};
use crate::rbac::{
    is_seed_role, Group, GroupId, GroupMember, GroupMembershipEdge, OrganizationRoleGrant,
    PermissionRecord, Role, RoleAssignment, RoleId, Scope, ScopeExport, Subject,
    UserPermissionGrant,
};

use super::{
    identity_to_backup_err, open_member, ArchiveReader, BackupError, BatchResults, Conflict,
    NdjsonRecords, RealmRestore, RestoreMode, Target,
};

#[derive(Default)]
pub(super) struct TakenNames {
    roles: HashMap<RoleId, Option<RoleId>>,
    groups: HashSet<GroupId>,
    organizations: HashSet<OrganizationId>,
}

pub(super) enum Place {
    Free,
    Same,
    Taken(&'static str),
}

pub(super) trait PlaceRecord: Clone {
    fn place(&mut self, _taken: &TakenNames) -> Place {
        Place::Free
    }
}

const ROLE_TAKEN: &str = "another role of the realm has this name";
const NO_ROLE: &str = "its role was not restored, because another role has the name";
const NO_GROUP: &str = "its group was not restored, because another group has the slug";
const NO_ORGANIZATION: &str =
    "its organization was not restored, because another organization has the slug";

impl TakenNames {
    pub(super) fn import<T: PlaceRecord>(
        &self,
        batch: &[T],
        import: impl FnOnce(&[T]) -> BatchResults,
    ) -> BatchResults {
        if self.roles.is_empty() && self.groups.is_empty() && self.organizations.is_empty() {
            return import(batch);
        }
        let mut free = Vec::with_capacity(batch.len());
        let places: Vec<Place> = batch
            .iter()
            .map(|record| {
                let mut record = record.clone();
                let place = record.place(self);
                if matches!(place, Place::Free) {
                    free.push(record);
                }
                place
            })
            .collect();
        let mut results = import(&free).into_iter();
        places
            .into_iter()
            .filter_map(|place| match place {
                Place::Free => results.next(),
                Place::Same => Some(Ok(ImportOutcome::Skipped)),
                Place::Taken(reason) => Some(Err(BackupError::Refused(reason.to_string()))),
            })
            .collect()
    }

    fn use_role(&self, role_id: &mut RoleId) -> Place {
        match self.roles.get(role_id) {
            None => Place::Free,
            Some(Some(live)) => {
                *role_id = live.clone();
                Place::Free
            }
            Some(None) => Place::Taken(NO_ROLE),
        }
    }

    fn use_group(&self, group_id: &GroupId) -> Place {
        if self.groups.contains(group_id) {
            Place::Taken(NO_GROUP)
        } else {
            Place::Free
        }
    }

    fn use_organization(&self, organization_id: &OrganizationId) -> Place {
        if self.organizations.contains(organization_id) {
            Place::Taken(NO_ORGANIZATION)
        } else {
            Place::Free
        }
    }
}

impl Place {
    fn and(self, next: impl FnOnce() -> Place) -> Place {
        match self {
            Place::Free => next(),
            place => place,
        }
    }
}

impl PlaceRecord for PermissionRecord {}
impl PlaceRecord for ScopeExport {}
impl PlaceRecord for UserPermissionGrant {}
impl PlaceRecord for ConsentExport {}
impl PlaceRecord for AgentExport {}
impl PlaceRecord for IdpConfig {}
impl PlaceRecord for FederationLinkExport {}
impl PlaceRecord for ScimMappingExport {}
impl PlaceRecord for RevocationExport {}
impl PlaceRecord for RetiringSigningKeyExport {}

impl PlaceRecord for Role {
    fn place(&mut self, taken: &TakenNames) -> Place {
        for parent in &mut self.parent_roles {
            taken.use_role(parent);
        }
        match taken.roles.get(&self.id) {
            None => Place::Free,
            Some(Some(_)) => Place::Same,
            Some(None) => Place::Taken(ROLE_TAKEN),
        }
    }
}

impl PlaceRecord for Group {
    fn place(&mut self, taken: &TakenNames) -> Place {
        if taken.groups.contains(&self.id) {
            Place::Taken("another group of the realm has this slug")
        } else {
            Place::Free
        }
    }
}

impl PlaceRecord for Organization {
    fn place(&mut self, taken: &TakenNames) -> Place {
        if taken.organizations.contains(self.id()) {
            Place::Taken("another organization of the realm has this slug")
        } else {
            Place::Free
        }
    }
}

impl PlaceRecord for RoleAssignment {
    fn place(&mut self, taken: &TakenNames) -> Place {
        taken
            .use_role(&mut self.role_id)
            .and(|| match &self.subject {
                Subject::Group(group_id) => taken.use_group(group_id),
                Subject::User(_) => Place::Free,
            })
            .and(|| match &self.scope {
                Scope::Org { org_id } => taken.use_organization(org_id),
                Scope::Realm => Place::Free,
            })
    }
}

impl PlaceRecord for GroupMembershipEdge {
    fn place(&mut self, taken: &TakenNames) -> Place {
        taken.use_group(&self.group_id).and(|| match &self.member {
            GroupMember::Group(group_id) => taken.use_group(group_id),
            GroupMember::User(_) => Place::Free,
        })
    }
}

impl PlaceRecord for OrganizationRoleGrant {
    fn place(&mut self, taken: &TakenNames) -> Place {
        self.role_id
            .as_mut()
            .map_or(Place::Free, |role_id| taken.use_role(role_id))
            .and(|| taken.use_organization(&self.org_id))
    }
}

impl PlaceRecord for OrganizationMembership {
    fn place(&mut self, taken: &TakenNames) -> Place {
        taken.use_organization(self.org_id())
    }
}

impl PlaceRecord for OrganizationInvitation {
    fn place(&mut self, taken: &TakenNames) -> Place {
        taken.use_organization(self.org_id())
    }
}

fn same_role(archived: &Role, live: &Role) -> bool {
    let grants = |role: &Role| -> HashSet<String> {
        role.permissions
            .iter()
            .map(|permission| permission.as_str().to_string())
            .collect()
    };
    is_seed_role(&archived.name)
        || (archived.parent_roles.is_empty()
            && live.parent_roles.is_empty()
            && archived.scope_kind == live.scope_kind
            && archived.status == live.status
            && grants(archived) == grants(live))
}

const NAMED_MEMBERS: [&str; 3] = ["roles.ndjson", "groups.ndjson", "organizations.ndjson"];

impl RealmRestore<'_> {
    pub(super) fn find_taken_names(
        &mut self,
        reader: &ArchiveReader,
        present: impl Fn(&str) -> bool,
    ) -> Result<(), BackupError> {
        if self.target != Target::Live {
            return Ok(());
        }
        let prefix = format!("realms/{}/", self.realm_slug);
        let paths: Vec<String> = NAMED_MEMBERS
            .iter()
            .filter(|member| present(member))
            .map(|member| format!("{prefix}{member}"))
            .collect();
        reader.visit_members_in_order(&paths, &mut |path, raw| {
            self.find_taken_names_of(path.strip_prefix(&prefix).unwrap_or(path), path, raw)
        })
    }

    fn find_taken_names_of(
        &mut self,
        name: &str,
        path: &str,
        raw: &mut dyn Read,
    ) -> Result<(), BackupError> {
        let realm_id = self.realm.id();
        let rbac = &self.importer.rbac;
        let identity = &self.importer.identity;
        let engine = |e: crate::rbac::RbacError| BackupError::Engine(e.to_string());
        let keeps_live = self.opts.mode != RestoreMode::Overwrite;
        let mut member = open_member(path, raw, self.dek)?;
        match name {
            "roles.ndjson" => {
                for role in NdjsonRecords::<Role>::new(&mut *member) {
                    let role = role?;
                    let live = rbac
                        .get_role_by_name(realm_id, &role.name)
                        .map_err(engine)?
                        .filter(|live| live.id != role.id);
                    let Some(live) = live else {
                        continue;
                    };
                    if keeps_live && rbac.get_role(realm_id, &role.id).map_err(engine)?.is_some() {
                        continue;
                    }
                    let used = same_role(&role, &live).then_some(live.id);
                    if used.is_some() {
                        self.report.conflicts.push(Conflict {
                            entity_type: "role".to_string(),
                            identifier: role.name,
                            reason: "the realm already has this role under another id; what the \
                                     archive grants with it is granted with the realm's own role"
                                .to_string(),
                        });
                    } else {
                        warn!(realm = self.realm_slug, role = %role.name, "{ROLE_TAKEN}");
                    }
                    self.taken.roles.insert(role.id, used);
                }
            }
            "groups.ndjson" => {
                for group in NdjsonRecords::<Group>::new(&mut *member) {
                    let group = group?;
                    let live = rbac
                        .get_group_by_slug(realm_id, &group.slug)
                        .map_err(engine)?;
                    if live.is_some_and(|live| live.id != group.id)
                        && !(keeps_live
                            && rbac
                                .get_group(realm_id, &group.id)
                                .map_err(engine)?
                                .is_some())
                    {
                        self.taken.groups.insert(group.id);
                    }
                }
            }
            _ => {
                for organization in NdjsonRecords::<Organization>::new(&mut *member) {
                    let organization = organization?;
                    let live = identity
                        .get_organization_by_slug(realm_id, organization.slug())
                        .map_err(|e| identity_to_backup_err(&e))?;
                    if live.is_some_and(|live| live.id() != organization.id())
                        && !(keeps_live
                            && identity
                                .get_organization(realm_id, organization.id())
                                .map_err(|e| identity_to_backup_err(&e))?
                                .is_some())
                    {
                        self.taken.organizations.insert(organization.id().clone());
                    }
                }
            }
        }
        Ok(())
    }
}

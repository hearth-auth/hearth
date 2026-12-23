use std::collections::{BTreeMap, HashMap, HashSet};

use crate::core::{OrganizationId, RealmId, UserId};
use crate::rbac::api::{AssignmentEngine, GroupEngine, RoleEngine};
use crate::rbac::error::RbacError;
use crate::rbac::types::{GroupMember, RoleId, RoleSubject};
use crate::rbac::{keys, resolve};

use super::EmbeddedRbacEngine;

impl EmbeddedRbacEngine {
    pub(super) fn count_holders_over_a_limit(
        &self,
        realm_id: &RealmId,
        roles: &[RoleId],
        max_holders: usize,
    ) -> Result<BTreeMap<(String, usize), usize>, RbacError> {
        let all = self.list_roles(realm_id, None, usize::MAX)?.items;
        let mut giving: HashSet<&RoleId> = roles.iter().collect();
        let mut names = HashSet::new();
        loop {
            let before = giving.len();
            for role in &all {
                if role.parent_roles.iter().any(|p| giving.contains(p)) {
                    giving.insert(&role.id);
                }
                if giving.contains(&role.id) {
                    names.insert(role.name.as_str());
                }
            }
            if giving.len() == before {
                break;
            }
        }

        let mut users: HashSet<UserId> = HashSet::new();
        let mut groups = Vec::new();
        for role in giving {
            for subject in self
                .list_role_members(realm_id, role, None, usize::MAX)?
                .items
            {
                match subject {
                    RoleSubject::User(user) => drop(users.insert(user)),
                    RoleSubject::Group(group) => groups.push(group),
                }
            }
        }
        let mut seen = HashSet::new();
        while let Some(group) = groups.pop() {
            if !seen.insert(group.clone()) {
                continue;
            }
            for member in self
                .list_group_members(realm_id, &group, None, usize::MAX)?
                .items
            {
                match member {
                    GroupMember::User(user) => drop(users.insert(user)),
                    GroupMember::Group(child) => groups.push(child),
                }
            }
        }
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let mut orgs_of: HashMap<UserId, HashSet<OrganizationId>> = HashMap::new();
        for key in self
            .store
            .scan_keys(realm_id, &prefix, &keys::prefix_end(&prefix))?
        {
            if let Some((org, user, role)) = Self::org_role_key_parts(&key) {
                if names.contains(role) {
                    users.insert(user.clone());
                }
                orgs_of.entry(user).or_default().insert(org);
            }
        }

        let mut over = BTreeMap::new();
        for user in users.iter().take(max_holders) {
            let mut contexts = orgs_of.remove(user).unwrap_or_default();
            contexts.extend(resolve::org_contexts(self, realm_id, user)?);
            let contexts = std::iter::once(None).chain(contexts.iter().map(Some));
            for org in contexts {
                let held = resolve::resolve_full(self, user, realm_id, org)?;
                let caps =
                    resolve::enforce_token_caps(&held.permissions, &held.roles, &held.groups);
                if let Err(RbacError::TokenSizeExceeded {
                    limit, limit_value, ..
                }) = caps
                {
                    *over.entry((limit, limit_value)).or_default() += 1;
                    break;
                }
            }
        }
        Ok(over)
    }
}

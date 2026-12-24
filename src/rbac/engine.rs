use std::sync::Arc;

use crate::core::Clock;
use crate::storage::Precondition;

use super::error::RbacError;
use super::store::RbacStore;
use super::types::{AssignmentId, Role, RoleAssignment};
use super::RbacEngine;

mod assignments;
mod conditional;
mod groups;
mod holders;
mod lifecycle;
mod lookups;
mod records;
mod removals;
mod replication;
mod resolution;
mod resolver;
mod roles;
mod staging;
mod user_grants;
mod without;

pub struct EmbeddedRbacEngine {
    store: RbacStore,
    clock: Arc<dyn Clock>,
}

struct RoleReferences {
    assignments: Vec<(Vec<u8>, Option<RoleAssignment>, AssignmentId)>,
    children: Vec<(Role, Precondition)>,
    org_rows: Vec<Vec<u8>>,
}

impl RoleReferences {
    fn is_empty(&self) -> bool {
        self.assignments.is_empty() && self.children.is_empty() && self.org_rows.is_empty()
    }

    fn in_use(&self) -> RbacError {
        RbacError::RoleInUse {
            assignments: self.assignments.len(),
            child_roles: self.children.len(),
            org_roles: self.org_rows.len(),
        }
    }
}

impl RbacEngine for EmbeddedRbacEngine {}

#[cfg(test)]
mod tests;

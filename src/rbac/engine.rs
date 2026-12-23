use std::sync::{Arc, OnceLock, Weak};

use crate::core::Clock;
use crate::storage::Precondition;

use super::error::RbacError;
use super::store::RbacStore;
use super::types::{AssignmentId, Role, RoleAssignment};
use super::{RbacEngine, SvBumper};

mod assignments;
mod conditional;
mod groups;
mod lifecycle;
mod lookups;
mod records;
mod replication;
mod resolution;
mod resolver;
mod roles;
mod staging;
mod user_grants;

pub struct EmbeddedRbacEngine {
    store: RbacStore,
    clock: Arc<dyn Clock>,
    sv_bumper: OnceLock<Weak<dyn SvBumper>>,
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

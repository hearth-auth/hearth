use std::sync::Arc;

use crate::core::Clock;

use super::store::RbacStore;
use super::types::{AssignmentId, Role, RoleAssignment};
use super::RbacEngine;

mod assignments;
mod groups;
mod holders;
mod lifecycle;
mod lookups;
mod records;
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
    assign_write_lock: std::sync::Mutex<()>,
}

struct RoleReferences {
    assignments: Vec<(Vec<u8>, Option<RoleAssignment>, AssignmentId)>,
    children: Vec<Role>,
    org_rows: Vec<Vec<u8>>,
}

impl RbacEngine for EmbeddedRbacEngine {}

#[cfg(test)]
mod tests;

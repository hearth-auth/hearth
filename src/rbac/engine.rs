use std::sync::{Arc, OnceLock, Weak};

use crate::core::Clock;

use super::store::RbacStore;
use super::types::{AssignmentId, Role, RoleAssignment};
use super::{RbacEngine, SvBumper};

mod assignments;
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

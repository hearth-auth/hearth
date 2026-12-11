pub mod agent_monitor;
pub mod backoff;
pub mod captcha;
pub mod challenge;
pub mod cidr;
pub mod detector;
pub mod device_approval;
pub mod guards;
pub mod redirect;
pub mod runtime;
pub mod sanitize;
pub mod secrets_backend;
pub mod shaper;

pub const MAX_PAGE_SIZE: usize = 1_000;

pub const MAX_SCIM_OPERATIONS: usize = 1_000;

pub const SCIM_MAX_SCAN_LIMIT: usize = 1_000;

pub const SCIM_FILTER_SCAN_LIMIT: usize = 10_000;

pub const ADMIN_USER_FILTER_WALK_LIMIT: usize = 10_000;

pub const MAX_SAML_XML_EVENTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    Open,
    Closed,
}

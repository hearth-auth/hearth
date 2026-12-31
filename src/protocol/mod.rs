#![forbid(unsafe_code)]

pub(crate) mod abuse_challenge;
pub mod admin_auth;
pub(crate) mod audit_log;
pub(crate) mod client_admin;
pub(crate) mod client_info;
pub(crate) mod cluster_admin;
pub mod convert;
#[cfg(feature = "dev-endpoints")]
pub(crate) mod dev_accounts;
pub mod error_codes;
pub mod http;
pub(crate) mod invitation_email;
pub(crate) mod magic_link_mail;
pub(crate) mod operator_turn;
pub(crate) mod password_email;
pub(crate) mod permission_preview;
pub mod proto;
pub mod redact;
pub(crate) mod role_ceiling;
pub mod scim;
pub(crate) mod sign_in_change_mail;
pub mod step_up;
pub mod tls;
pub mod web;

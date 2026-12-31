use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::validation;

pub(super) mod aat;
mod access_cut;
mod account_email;
mod actor_revocation;
mod address_proof;
mod advisory_lock;
mod agent_login;
mod agent_owner;
mod agent_rows;
mod agents;
pub(super) mod approval;
mod audit_emit;
mod audit_metadata;
mod audit_record;
mod browser_sessions;
mod bulk_import;
pub(crate) mod client_jwks;
mod client_metadata;
mod config;
mod consent;
mod construct;
mod control;
pub(super) mod cross_realm;
mod discovery;
mod dpop;
mod email_otp;
mod encoding;
mod epochs;
mod failed_sign_ins;
mod federation;
mod grant_family;
mod grant_family_revocation;
mod id_token_keys;
mod joining;
mod lock_keys;
mod magic_links;
mod memberships;
mod mfa;
mod mfa_single_use;
pub(super) mod oauth;
mod oauth_authorize;
mod oauth_clients;
mod oauth_codes;
mod oauth_device;
mod oauth_endpoints;
mod oauth_token;
mod operator_token;
mod org_write;
mod organizations;
mod orphan_audit;
mod passkey_prompt;
mod passkey_rows;
mod passkeys;
mod password_reset;
mod passwords;
mod profile;
mod prompt_none;
mod protected_resources;
mod rate_limit;
mod realm_cascade;
mod realm_restore;
mod realm_write;
mod realms;
mod record_export;
mod refresh_commit;
mod registration;
mod required_actions;
mod restore_records;
mod retired_keys;
mod saml;
mod scim_ids;
mod scim_paging;
mod scope_grant;
mod search_merge;
mod sessions;
mod sharded_cache;
mod sign_in_ways;
mod signing_keys;
mod single_use;
mod start_up_window;
mod state;
mod store;
mod token_claims;
mod token_exchange;
mod token_issue;
mod token_validation;
pub(super) mod txn;
mod unproven_sign_in;
mod user_search;
mod user_walk;
mod user_write;
mod users;
mod webhooks;
mod write_if;

pub(in crate::identity) use account_email::{
    StoredEmailChangeToken, StoredEmailReservation, StoredEmailVerification,
    EMAIL_CHANGE_TOKEN_EXPIRY_MICROS, EMAIL_VERIFY_EXPIRY_MICROS,
};
use audit_record::AuditGap;
use bulk_import::RESTORE_PIPELINE_DEPTH;
pub use config::{IdentityConfig, RateLimitConfig, SessionConfig, TokenIssuanceContext};
use encoding::{hex_encode, StackKeyBuf};
use epochs::REALM_EPOCH_WINDOWS;
use passwords::classify_phc_algorithm;
use prompt_none::{StoredPromptNoneTracker, PROMPT_NONE_MAX_PROBES, PROMPT_NONE_WINDOW_MICROS};
use rate_limit::{
    bounded_trackers, failure_count_is_forgotten, forget_failure_counts, parse_blob,
    remaining_lockout, AttemptTracker, BoundedTrackers, PasswordResetWatermark, RateTrackerBlob,
    RateTrackerLastFailure, RecentFailures,
};
pub(in crate::identity) use realms::StoredSlugReservation;
use retired_keys::KeyFamily;
use sharded_cache::ShardedEpochMap;
use signing_keys::RetiringSigningKey;
pub use start_up_window::StartUpWindow;
pub use state::EmbeddedIdentityEngine;
pub(crate) use token_claims::validate_claim_payload;
use token_validation::{
    audience_cutoff_hash_hex, AUDIENCE_CUTOFF_HASH_HEX_LEN, AUDIENCE_TOKEN_CUTOFF_PREFIX,
    CLIENT_CUTOFF_KEPT_SECS, CLIENT_TOKEN_CUTOFF_PREFIX, CLOCK_SKEW_SECS,
};

#[cfg(test)]
mod tests;

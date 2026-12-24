use super::{
    record, sweep_aat_records, sweep_actor_jtis, sweep_auth_codes, sweep_client_assertion_jtis,
    sweep_consumed_markers, sweep_delegation_parent_index, sweep_device_codes, sweep_dpop_jtis,
    sweep_email_reservations, sweep_federation_states, sweep_grant_families, sweep_jar_jtis,
    sweep_magic_links, sweep_oidc_nonces, sweep_par_requests, sweep_pending_tickets,
    sweep_revoked_jtis, sweep_saml_assertions, sweep_saml_states, sweep_session_family_index,
    sweep_session_parent_links, sweep_sessions, CleanupConfig, CleanupStats,
};
use crate::core::{RealmId, Timestamp};
use crate::storage::StorageEngine;

pub(super) fn sweep_short_lived_grants(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    config: &CleanupConfig,
    stats: &mut CleanupStats,
    errors: &mut u64,
) {
    record(
        realm_id,
        &mut stats.auth_codes_deleted,
        errors,
        "auth code",
        sweep_auth_codes(realm_id, storage, now, config.max_per_type),
    );
    record(
        realm_id,
        &mut stats.device_codes_deleted,
        errors,
        "device code",
        sweep_device_codes(realm_id, storage, now, config.max_per_type),
    );
    record(
        realm_id,
        &mut stats.pending_tickets_deleted,
        errors,
        "pending ticket",
        sweep_pending_tickets(realm_id, storage, now, config.max_per_type),
    );
    record(
        realm_id,
        &mut stats.grant_families_deleted,
        errors,
        "grant family",
        sweep_grant_families(realm_id, storage, now),
    );
    record(
        realm_id,
        &mut stats.par_requests_deleted,
        errors,
        "PAR request",
        sweep_par_requests(realm_id, storage, now, config.max_per_type),
    );
    record(
        realm_id,
        &mut stats.magic_links_deleted,
        errors,
        "magic link",
        sweep_magic_links(realm_id, storage, now),
    );
    record(
        realm_id,
        &mut stats.federation_states_deleted,
        errors,
        "federated sign-in state",
        sweep_federation_states(realm_id, storage, now),
    );
    record(
        realm_id,
        &mut stats.email_reservations_deleted,
        errors,
        "email reservation",
        sweep_email_reservations(realm_id, storage, now, config.max_per_type),
    );
}

pub(super) fn sweep_replay_sentinels(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    stats: &mut CleanupStats,
    errors: &mut u64,
) {
    record(
        realm_id,
        &mut stats.jar_jtis_deleted,
        errors,
        "JAR JTI",
        sweep_jar_jtis(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.dpop_jtis_deleted,
        errors,
        "DPoP JTI",
        sweep_dpop_jtis(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.actor_jtis_deleted,
        errors,
        "actor JTI",
        sweep_actor_jtis(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.client_assertion_jtis_deleted,
        errors,
        "client-assertion JTI",
        sweep_client_assertion_jtis(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.saml_states_deleted,
        errors,
        "SAML request-state",
        sweep_saml_states(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.saml_assertions_deleted,
        errors,
        "SAML replay-sentinel",
        sweep_saml_assertions(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.oidc_nonces_deleted,
        errors,
        "OIDC nonce replay-sentinel",
        sweep_oidc_nonces(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.consumed_markers_deleted,
        errors,
        "single-use redemption marker",
        sweep_consumed_markers(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.delegation_parent_rows_deleted,
        errors,
        "delegation parent index",
        sweep_delegation_parent_index(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.aat_records_deleted,
        errors,
        "AAT record",
        sweep_aat_records(realm_id, storage, now_secs),
    );
    record(
        realm_id,
        &mut stats.revoked_jtis_deleted,
        errors,
        "revoked-JTI blocklist",
        sweep_revoked_jtis(realm_id, storage, now_secs),
    );
}

pub(super) fn sweep_session_rows(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    stats: &mut CleanupStats,
    errors: &mut u64,
) {
    record(
        realm_id,
        &mut stats.session_family_rows_deleted,
        errors,
        "session grant-family index",
        sweep_session_family_index(realm_id, storage),
    );
    record(
        realm_id,
        &mut stats.sessions_deleted,
        errors,
        "expired session",
        sweep_sessions(realm_id, storage, now),
    );
    record(
        realm_id,
        &mut stats.session_parent_rows_deleted,
        errors,
        "session parent link",
        sweep_session_parent_links(realm_id, storage),
    );
}

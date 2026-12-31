use super::{
    ended, over, record, sweep_aat_records, sweep_actor_jtis, sweep_auth_codes,
    sweep_client_assertion_jtis, sweep_consumed_markers, sweep_delegation_parent_index,
    sweep_device_codes, sweep_dpop_jtis, sweep_email_reservations, sweep_federation_states,
    sweep_grant_families, sweep_jar_jtis, sweep_magic_links, sweep_oidc_nonces, sweep_par_requests,
    sweep_pending_tickets, sweep_revoked_jtis, sweep_saml_assertions, sweep_saml_states,
    sweep_session_family_index, sweep_session_parent_links, sweep_sessions, CleanupStats, Tally,
};
use crate::core::{RealmId, Timestamp};
use crate::storage::StorageEngine;

pub(super) fn sweep_short_lived_grants(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    stats: &mut CleanupStats,
    tally: &mut Tally,
) {
    record(
        realm_id,
        &mut stats.auth_codes_deleted,
        tally,
        "auth code",
        |limit| sweep_auth_codes(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.device_codes_deleted,
        tally,
        "device code",
        |limit| sweep_device_codes(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.pending_tickets_deleted,
        tally,
        "pending ticket",
        |limit| sweep_pending_tickets(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.grant_families_deleted,
        tally,
        "grant family",
        |limit| sweep_grant_families(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.par_requests_deleted,
        tally,
        "PAR request",
        |limit| sweep_par_requests(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.magic_links_deleted,
        tally,
        "magic link",
        |limit| sweep_magic_links(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.federation_states_deleted,
        tally,
        "federated sign-in state",
        |limit| sweep_federation_states(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.email_reservations_deleted,
        tally,
        "email reservation",
        |limit| sweep_email_reservations(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.address_links_deleted,
        tally,
        "address link",
        |limit| over::sweep_address_links(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.mail_codes_deleted,
        tally,
        "code sent by mail",
        |limit| over::sweep_mail_codes(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.slug_reservations_deleted,
        tally,
        "reserved name",
        |limit| over::sweep_slug_reservations(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.delegation_grants_deleted,
        tally,
        "delegation grant",
        |limit| over::sweep_delegation_grants(realm_id, storage, now, limit),
    );
}

pub(super) fn sweep_ended_records(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    stats: &mut CleanupStats,
    tally: &mut Tally,
) {
    record(
        realm_id,
        &mut stats.approval_records_deleted,
        tally,
        "approval request",
        |limit| ended::sweep_approval_records(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.invitations_deleted,
        tally,
        "invitation",
        |limit| ended::sweep_invitations(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.webhook_deliveries_deleted,
        tally,
        "webhook delivery",
        |limit| ended::sweep_webhook_deliveries(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.repeat_marks_deleted,
        tally,
        "idempotency key",
        |limit| ended::sweep_repeat_marks(realm_id, storage, now, limit),
    );
    let now_secs = now.as_micros() / 1_000_000;
    record(
        realm_id,
        &mut stats.transaction_ids_deleted,
        tally,
        "transaction ID",
        |limit| ended::sweep_transaction_ids(realm_id, storage, now_secs, limit),
    );
}

pub(super) fn sweep_replay_sentinels(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    stats: &mut CleanupStats,
    tally: &mut Tally,
) {
    record(
        realm_id,
        &mut stats.jar_jtis_deleted,
        tally,
        "JAR JTI",
        |limit| sweep_jar_jtis(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.dpop_jtis_deleted,
        tally,
        "DPoP JTI",
        |limit| sweep_dpop_jtis(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.actor_jtis_deleted,
        tally,
        "actor JTI",
        |limit| sweep_actor_jtis(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.client_assertion_jtis_deleted,
        tally,
        "client-assertion JTI",
        |limit| sweep_client_assertion_jtis(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.saml_states_deleted,
        tally,
        "SAML request-state",
        |limit| sweep_saml_states(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.saml_assertions_deleted,
        tally,
        "SAML replay-sentinel",
        |limit| sweep_saml_assertions(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.oidc_nonces_deleted,
        tally,
        "OIDC nonce replay-sentinel",
        |limit| sweep_oidc_nonces(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.consumed_markers_deleted,
        tally,
        "single-use redemption marker",
        |limit| sweep_consumed_markers(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.delegation_parent_rows_deleted,
        tally,
        "delegation parent index",
        |limit| sweep_delegation_parent_index(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.aat_records_deleted,
        tally,
        "AAT record",
        |limit| sweep_aat_records(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.revoked_jtis_deleted,
        tally,
        "revoked-JTI blocklist",
        |limit| sweep_revoked_jtis(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.aat_revocations_deleted,
        tally,
        "AAT revocation",
        |limit| over::sweep_aat_revocations(realm_id, storage, limit),
    );
    record(
        realm_id,
        &mut stats.mfa_nonces_deleted,
        tally,
        "MFA nonce",
        |limit| over::sweep_mfa_nonces(realm_id, storage, now_secs, limit),
    );
    record(
        realm_id,
        &mut stats.legacy_assertion_jtis_deleted,
        tally,
        "old assertion JTI",
        |limit| over::sweep_legacy_assertion_jtis(realm_id, storage, now_secs, limit),
    );
}

pub(super) fn sweep_session_rows(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    stats: &mut CleanupStats,
    tally: &mut Tally,
) {
    record(
        realm_id,
        &mut stats.session_family_rows_deleted,
        tally,
        "session grant-family index",
        |limit| sweep_session_family_index(realm_id, storage, limit),
    );
    record(
        realm_id,
        &mut stats.sessions_deleted,
        tally,
        "expired session",
        |limit| sweep_sessions(realm_id, storage, now, limit),
    );
    record(
        realm_id,
        &mut stats.session_parent_rows_deleted,
        tally,
        "session parent link",
        |limit| sweep_session_parent_links(realm_id, storage, limit),
    );
}

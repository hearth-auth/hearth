use tracing::{error, info, warn};

use crate::core::{PageRequest, RealmId, MAX_PAGE_LIMIT};
use crate::identity::clock_guard::ClockGuard;
use crate::identity::{IdentityEngine, IdentityError, Realm};

pub fn visit_realms(
    identity: &dyn IdentityEngine,
    visit: &mut dyn FnMut(&Realm),
) -> Result<(), IdentityError> {
    if let Some(system) = identity.get_realm(&RealmId::system())? {
        visit(&system);
    }
    let mut offset = 0u64;
    loop {
        let page = identity.list_realms(&PageRequest::new(offset, MAX_PAGE_LIMIT))?;
        let n = page.items.len() as u64;
        page.items.iter().for_each(&mut *visit);
        offset += n;
        if n == 0 || offset >= page.total {
            return Ok(());
        }
    }
}

pub fn sweep_all_realms(identity: &dyn IdentityEngine) {
    let mut due = Vec::new();
    if let Err(e) = visit_realms(identity, &mut |realm| {
        due.push((realm.id().clone(), realm.name().to_string(), Vec::new()));
    }) {
        error!(error = %e, "cleanup: realm enumeration failed, retrying next tick");
    }
    while !due.is_empty() {
        due.retain_mut(|(realm_id, name, kinds)| {
            *kinds = sweep_realm(identity, realm_id, name, kinds);
            !kinds.is_empty()
        });
    }
}

pub fn sweep_all_approvals(identity: &dyn IdentityEngine, guard: &ClockGuard) {
    if !guard.may_delete_by_age() {
        return;
    }
    let swept = visit_realms(identity, &mut |realm| {
        if let Err(e) = identity.sweep_approval_requests(realm.id()) {
            warn!(error = %e, realm_id = %realm.id(), "approval_sweep: failed for realm");
        }
    });
    if let Err(e) = swept {
        warn!(error = %e, "approval_sweep: realm enumeration failed, retrying next tick");
    }
}

fn sweep_realm(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    name: &str,
    only: &[&'static str],
) -> Vec<&'static str> {
    let stats = match identity.sweep_expired_kinds(realm_id, only) {
        Ok(stats) => stats,
        Err(e) => {
            warn!(realm = %name, error = %e, "cleanup: sweep failed for realm");
            return Vec::new();
        }
    };
    if stats.total_deleted() > 0 {
        info!(
            realm = %name,
            auth_codes = stats.auth_codes_deleted,
            device_codes = stats.device_codes_deleted,
            pending_tickets = stats.pending_tickets_deleted,
            grant_families = stats.grant_families_deleted,
            magic_links = stats.magic_links_deleted,
            password_links = stats.password_links_deleted,
            address_links = stats.address_links_deleted,
            mail_codes = stats.mail_codes_deleted,
            saml_states = stats.saml_states_deleted,
            federation_states = stats.federation_states_deleted,
            email_reservations = stats.email_reservations_deleted,
            slug_reservations = stats.slug_reservations_deleted,
            saml_assertions = stats.saml_assertions_deleted,
            revoked_jtis = stats.revoked_jtis_deleted,
            delegation_grants = stats.delegation_grants_deleted,
            session_family_rows = stats.session_family_rows_deleted,
            session_parent_rows = stats.session_parent_rows_deleted,
            sessions = stats.sessions_deleted,
            consumed_markers = stats.consumed_markers_deleted,
            transaction_ids = stats.transaction_ids_deleted,
            total = stats.total_deleted(),
            rate_trackers_pruned = stats.rate_trackers_pruned,
            errors = stats.errors,
            unfinished = ?stats.unfinished,
            "cleanup: swept expired entities",
        );
    }
    stats.unfinished
}

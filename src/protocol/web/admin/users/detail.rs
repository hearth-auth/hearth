use crate::audit::{AuditAction, AuditMetadata, CreateAuditEvent};
use crate::core::UserId;
use crate::protocol::web::auth::UiSession;

use super::{
    collect_realm_permissions, escape_json_for_script, format_ts, permission_names_after_denies,
    Arc, AvailableRole, OrgMembershipRow, RealmId, User, UserPermissionGrantRow, UserSessionRow,
    WebAuthnCredRow, WebState,
};

pub(super) async fn user_session_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
) -> Vec<UserSessionRow> {
    let raw_sessions = state
        .identity
        .list_sessions_by_user(realm_id, uid, &crate::core::PageRequest::new(0, 10))
        .await
        .unwrap_or_default();
    let now_micros = state.clock.now().as_micros();
    raw_sessions
        .items
        .iter()
        .map(|s| UserSessionRow {
            id: s.id().as_uuid().to_string(),
            created_at: format_ts(s.created_at()),
            created_at_iso: super::super::super::format_ts_iso(s.created_at()),
            expires_at: format_ts(s.expires_at()),
            expires_at_iso: super::super::super::format_ts_iso(s.expires_at()),
            revoked: s.is_revoked(),
            expired: s.expires_at().as_micros() <= now_micros,
            device_label: s.device_label().unwrap_or("Unknown device").to_string(),
            ip_address: s.ip_address().unwrap_or("\u{2014}").to_string(),
        })
        .collect()
}

pub(super) async fn webauthn_cred_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
) -> Vec<WebAuthnCredRow> {
    let raw_creds = state
        .identity
        .list_webauthn_credentials(realm_id, uid)
        .await
        .unwrap_or_default();
    raw_creds
        .iter()
        .map(|c| {
            let id_b64url = c.credential_id_b64url();
            let id_short = if id_b64url.len() > 16 {
                format!("{}...", &id_b64url[..16])
            } else {
                id_b64url.clone()
            };
            WebAuthnCredRow {
                id_b64url,
                id_short,
                algorithm: c.algorithm(),
                discoverable: c.discoverable(),
            }
        })
        .collect()
}

pub(super) async fn user_org_membership_rows(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
) -> Vec<OrgMembershipRow> {
    let memberships = state
        .identity
        .list_user_organizations(realm_id, uid, None, 50)
        .await
        .unwrap_or_default();
    let mut org_memberships = Vec::with_capacity(memberships.items.len());
    for m in &memberships.items {
        let (org_name, org_slug) = match state.identity.get_organization(realm_id, m.org_id()).await
        {
            Ok(Some(o)) => (o.name().to_string(), o.slug().to_string()),
            _ => ("(unknown)".to_string(), String::new()),
        };
        org_memberships.push(OrgMembershipRow {
            org_id: m.org_id().as_uuid().to_string(),
            org_name,
            org_slug,
            role: format!("{:?}", m.role()),
        });
    }
    org_memberships
}

pub(super) fn role_perms_json(available_roles: &[AvailableRole]) -> String {
    let role_perms_map: std::collections::HashMap<&str, &[String]> = available_roles
        .iter()
        .map(|r| (r.id.as_str(), r.permissions.as_slice()))
        .collect();
    escape_json_for_script(
        &serde_json::to_string(&role_perms_map).unwrap_or_else(|_| "{}".to_string()),
    )
}

pub(super) fn effective_permission_names(
    state: &Arc<WebState>,
    realm: &crate::identity::Realm,
    uid: &crate::core::UserId,
) -> Vec<String> {
    state
        .rbac
        .resolve_uncapped(uid, realm.id(), None)
        .map(|r| permission_names_after_denies(realm, r.permissions))
        .unwrap_or_default()
}

pub(super) fn grantable_permissions(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    extra_permissions: &[UserPermissionGrantRow],
    effective_permissions: &[String],
) -> Vec<String> {
    let direct_grant_set: std::collections::HashSet<&str> = extra_permissions
        .iter()
        .map(|p| p.permission.as_str())
        .collect();
    let mut role_inherited_permissions: Vec<String> = effective_permissions
        .iter()
        .filter(|p| !direct_grant_set.contains(p.as_str()))
        .cloned()
        .collect();
    role_inherited_permissions.sort_unstable();
    let role_inherited_set: std::collections::HashSet<&str> = role_inherited_permissions
        .iter()
        .map(String::as_str)
        .collect();

    collect_realm_permissions(state, realm_id)
        .into_iter()
        .filter(|p| !role_inherited_set.contains(p.as_str()))
        .collect()
}

pub(super) fn user_attribute_pairs(user: &User) -> Vec<(String, String)> {
    user.attributes()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[derive(serde::Serialize)]
struct FactorOff {
    method: &'static str,
    via: &'static str,
}

pub(super) fn audit_email_codes_off(
    state: &WebState,
    session: &UiSession,
    realm: &RealmId,
    user: &UserId,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: AuditAction::MfaDisabled,
            resource_type: "credential".to_string(),
            resource_id: user.as_uuid().to_string(),
            metadata: Some(AuditMetadata::of(&FactorOff {
                method: "email_code",
                via: "admin",
            })),
        },
    );
}

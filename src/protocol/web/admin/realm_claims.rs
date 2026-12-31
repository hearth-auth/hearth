use super::*;
use crate::identity::claims_config::{default_claim_profile, ClaimMapping};

struct ClaimMappingRow {
    built_in: bool,
    claim: String,
    source: String,
    include_in_access_token: bool,
    include_in_id_token: bool,
    include_in_userinfo: bool,
    first_party_only: bool,
    required_scopes: Vec<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/realms/claims/view.html")]
struct RealmClaimsTemplate {
    realm_name: String,
    mappings: Vec<ClaimMappingRow>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

fn claim_source_label(source: &ClaimSource) -> String {
    match source {
        ClaimSource::RolesFromAssignments => "roles_from_assignments".to_string(),
        ClaimSource::GroupsFromMemberships => "groups_from_memberships".to_string(),
        ClaimSource::EffectivePermissions => "effective_permissions".to_string(),
        ClaimSource::OrgContext => "org_context".to_string(),
        ClaimSource::CanonicalUserField { field } => format!("user.{field:?}").to_lowercase(),
        ClaimSource::UserAttribute { attribute } => format!("attribute:{attribute}"),
        ClaimSource::RoleSubset { prefix } => format!("role_subset:{prefix}"),
        ClaimSource::Constant { value } => format!("constant:{value}"),
        ClaimSource::Omit => "omit".to_string(),
    }
}

fn claim_row(mapping: &ClaimMapping, built_in: bool) -> ClaimMappingRow {
    ClaimMappingRow {
        built_in,
        claim: mapping.claim.clone(),
        source: claim_source_label(&mapping.source),
        include_in_access_token: mapping.include_in_access_token,
        include_in_id_token: mapping.include_in_id_token,
        include_in_userinfo: mapping.include_in_userinfo,
        first_party_only: mapping.first_party_only,
        required_scopes: mapping.required_scopes.clone().unwrap_or_default(),
    }
}

pub async fn admin_realm_claims(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_id = target.id().clone();

    let Ok(Some(realm)) = state.identity.get_realm(&realm_id).await else {
        return super::handlers_common::not_found_authed(&state, &session, "Realm not found.");
    };

    let configured = realm.config().claim_profile.as_ref();
    let mappings = configured
        .iter()
        .flat_map(|profile| &profile.mappings)
        .map(|mapping| claim_row(mapping, false))
        .chain(default_claim_profile().iter().map(|m| claim_row(m, true)))
        .collect();

    render(&RealmClaimsTemplate {
        realm_name: realm.name().to_string(),
        mappings,
        chrome: true,
        active: "realms",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

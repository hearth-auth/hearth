use super::*;
use crate::core::IdpId;
use crate::identity::federation::saml::certificate_ends;
use crate::identity::federation::{IdpConfig, IdpKind};
use crate::protocol::web::saml;

pub struct IdpRow {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub kind: String,
    pub issuer: String,
}

impl From<IdpConfig> for IdpRow {
    fn from(c: IdpConfig) -> Self {
        Self {
            id: c.id.as_uuid().to_string(),
            name: c.name,
            display_name: c.display_name,
            kind: c.kind.label().to_string(),
            issuer: c.issuer,
        }
    }
}

pub struct IdpDetailRow {
    pub name: String,
    pub display_name: String,
    pub kind: String,
    pub addresses: Vec<(&'static str, String)>,
    pub settings: Vec<(&'static str, String)>,
    pub scopes: Vec<String>,
}

impl From<IdpConfig> for IdpDetailRow {
    fn from(c: IdpConfig) -> Self {
        let on_off = |on: bool| if on { "Yes" } else { "No" }.to_string();
        let mut settings = vec![(
            "Lets new people in when sign-up is closed",
            on_off(c.allow_new_users),
        )];
        let mut addresses = if c.kind == IdpKind::Saml {
            let ends = certificate_ends(c.client_secret.expose_secret());
            settings.extend([
                (
                    "Sign-in from the provider's portal",
                    on_off(c.portal_sign_in),
                ),
                ("Signed sign-in requests", on_off(c.sign_authn_requests)),
                ("Certificate valid until", ends.join(", ")),
            ]);
            vec![
                ("Entity ID of the provider", c.issuer),
                ("Sign-in address", c.authorization_endpoint),
            ]
        } else {
            vec![
                ("Issuer", c.issuer),
                ("Authorization endpoint", c.authorization_endpoint),
                ("Token endpoint", c.token_endpoint),
                ("UserInfo endpoint", c.userinfo_endpoint.unwrap_or_default()),
                ("JWKS URI", c.jwks_uri.unwrap_or_default()),
                ("Client ID", c.client_id),
            ]
        };
        addresses.retain(|(_, value)| !value.is_empty());
        settings.retain(|(_, value)| !value.is_empty());
        Self {
            name: c.name,
            display_name: c.display_name,
            kind: c.kind.label().to_string(),
            addresses,
            settings,
            scopes: c.scopes,
        }
    }
}

fn provider_setup(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    realm_name: &str,
    config: &IdpConfig,
) -> Vec<(&'static str, String)> {
    if config.kind != IdpKind::Saml {
        let callback = crate::identity::federation::connector_callback_url(
            &state.federation_callback_url(realm_name),
            &config.name,
        );
        return vec![("Callback URL", callback)];
    }
    let Some(entity_id) = saml::realm_base_url_from_headers(state, headers, realm_name) else {
        return Vec::new();
    };
    let idp = form_urlencoded::byte_serialize(config.name.as_bytes()).collect::<String>();
    vec![
        ("ACS URL", format!("{entity_id}/federation/saml/acs")),
        (
            "Metadata",
            format!("{entity_id}/federation/saml/metadata?idp={idp}"),
        ),
        ("Entity ID of Hearth", entity_id),
    ]
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct IdpListParams {
    pub sort: Option<String>,
    pub dir: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/identity_providers/list.html")]
struct IdpListTemplate {
    providers: Vec<IdpRow>,
    sort_field: String,
    sort_dir: String,
    list_url: String,
    realm_name: String,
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

pub async fn admin_idp_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    DedupQuery(params): DedupQuery<IdpListParams>,
) -> Response {
    let realm_name = target.0.name().to_string();
    let sort_field_str = params.sort.clone().unwrap_or_default();
    let sort_dir_str = params.dir.clone().unwrap_or_default();
    let sort_dir = crate::identity::search::SortDir::from_param(&sort_dir_str);

    match state.identity.list_idps(target.id()).await {
        Ok(idps) => {
            let mut providers: Vec<IdpRow> = idps.into_iter().map(IdpRow::from).collect();
            match sort_field_str.as_str() {
                "kind" => providers.sort_by(|a, b| {
                    let ord = a.kind.cmp(&b.kind);
                    if sort_dir == crate::identity::search::SortDir::Desc {
                        ord.reverse()
                    } else {
                        ord
                    }
                }),
                _ if !sort_field_str.is_empty() || sort_field_str == "name" => {
                    providers.sort_by(|a, b| {
                        let ord = a.name.cmp(&b.name);
                        if sort_dir == crate::identity::search::SortDir::Desc {
                            ord.reverse()
                        } else {
                            ord
                        }
                    });
                }
                _ => {}
            }
            let list_url = format!("/ui/admin/realms/{realm_name}/identity-providers");
            render(&IdpListTemplate {
                providers,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                list_url,
                realm_name,
                chrome: true,
                active: "identity_providers",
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
        Err(e) => {
            tracing::warn!(error = %e, "list_idps failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/identity_providers/detail.html")]
struct IdpDetailTemplate {
    idp: IdpDetailRow,
    idp_id: String,
    realm_name: String,
    setup: Vec<(&'static str, String)>,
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

pub async fn admin_idp_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, id_str)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let Ok(idp_id) = id_str.parse::<IdpId>() else {
        return super::handlers_common::not_found("Identity provider not found");
    };

    let realm_name = target.0.name().to_string();
    match state.identity.get_idp(target.id(), &idp_id).await {
        Ok(Some(config)) => render(&IdpDetailTemplate {
            setup: provider_setup(&state, &headers, &realm_name, &config),
            idp_id: idp_id.as_uuid().to_string(),
            idp: IdpDetailRow::from(config),
            realm_name,
            chrome: true,
            active: "identity_providers",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }),
        Ok(None) => super::handlers_common::not_found("Identity provider not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_idp failed");
            super::handlers_common::server_error()
        }
    }
}

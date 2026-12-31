pub mod account;
pub mod account_approvals;
pub mod account_consents;
pub mod account_linked;
pub mod admin;
pub mod approval_view;
pub mod auth;
mod authorize_gate;
pub mod confirm_link;
pub mod consent_delegations;
mod consent_view;
mod continue_page;
#[cfg(feature = "dev-endpoints")]
mod dev_console;
mod device_cookie;
mod embedded_assets;
mod etag;
pub mod federation;
mod first_factor;
pub mod handlers;
pub(crate) mod handlers_common;
pub mod link_token;
pub mod mailcatcher;
pub mod mailed_code;
mod network_gate;
mod not_found;
pub mod oauth_consent;
pub mod openapi;
mod operator_limit;
pub mod passkey_prompt;
pub mod realm_resolver;
mod reauthentication;
pub mod required_action;
mod routes;
pub mod saml;
mod scope_rows;
pub mod second_factor;
pub mod secret_reveal;
pub mod security;
pub(crate) mod signed_out_page;
mod state;
mod static_assets;
pub(crate) mod templates;
#[cfg(test)]
mod tests;
pub mod themes;
mod time_format;

pub use auth::CookieSecret;
pub use embedded_assets::{
    assert_app_css_sane, assert_bytes_sane, APP_CSS_FALLBACK, APP_CSS_MIN_BYTES, APP_CSS_SENTINEL,
    HEARTH_WIDE_SVG,
};
use embedded_assets::{
    ADMIN_API_TOKENS_JS, ADMIN_JS, ADMIN_RBAC_DEBUG_JS, ADMIN_SLUG_SYNC_JS, ADMIN_USERS_IMPORT_JS,
    ADMIN_USERS_LIST_JS, ADMIN_USERS_NEW_JS, ADMIN_WEBHOOKS_NEW_JS, COMPONENTS_JS, DEV_CONSOLE_JS,
    DEV_MAIL_DETAIL_JS, FAVICON_SVG, FONT_FRAUNCES, FONT_FRAUNCES_ITALIC, FONT_JETBRAINS_MONO,
    FONT_MANROPE, HEARTH_ICON_SVG, HTMX_JS, PASSKEY_JS,
};
pub use etag::etag_for_bytes;
use etag::{etag_for, is_not_modified};
pub use mailcatcher::mailcatcher_router;
use not_found::serve_branded_404;
pub use routes::router;
pub use state::{CustomLogo, WebState, DEFAULT_LOGO_URL};
use static_assets::serve_favicon;
use time_format::{format_ts, format_ts_iso, format_ts_relative};

pub(super) const HTMX_JS: &[u8] = include_bytes!("assets/htmx.min.js");
pub(super) const ADMIN_JS: &[u8] = include_bytes!("assets/admin.js");
pub(super) const COMPONENTS_JS: &[u8] = include_bytes!("assets/components.js");
pub(super) const PASSKEY_JS: &[u8] = include_bytes!("assets/passkey.js");
pub(super) const ADMIN_SLUG_SYNC_JS: &[u8] = include_bytes!("assets/admin/slug-sync.js");
pub(super) const ADMIN_WEBHOOKS_NEW_JS: &[u8] = include_bytes!("assets/admin/webhooks-new.js");
pub(super) const ADMIN_API_TOKENS_JS: &[u8] = include_bytes!("assets/admin/api-tokens.js");
pub(super) const ADMIN_USERS_IMPORT_JS: &[u8] = include_bytes!("assets/admin/users-import.js");
pub(super) const ADMIN_USERS_LIST_JS: &[u8] = include_bytes!("assets/admin/users-list.js");
pub(super) const ADMIN_USERS_NEW_JS: &[u8] = include_bytes!("assets/admin/users-new.js");
pub(super) const ADMIN_RBAC_DEBUG_JS: &[u8] = include_bytes!("assets/admin/rbac-debug.js");
pub(super) const ADMIN_ATTR_ROWS_JS: &[u8] = include_bytes!("assets/admin/attr-rows.js");
pub(super) const DEV_MAIL_DETAIL_JS: &[u8] = include_bytes!("assets/dev/mail-detail.js");
pub(super) const DEV_CONSOLE_JS: &[u8] = include_bytes!("assets/dev/console.js");
pub(super) const FONT_FRAUNCES: &[u8] = include_bytes!("assets/fonts/fraunces-latin.woff2");
pub(super) const FONT_FRAUNCES_ITALIC: &[u8] =
    include_bytes!("assets/fonts/fraunces-italic-latin.woff2");
pub(super) const FONT_MANROPE: &[u8] = include_bytes!("assets/fonts/manrope-latin.woff2");
pub(super) const FONT_JETBRAINS_MONO: &[u8] =
    include_bytes!("assets/fonts/jetbrains-mono-latin.woff2");
pub const APP_CSS_FALLBACK: &[u8] = include_bytes!("assets/app.css");
pub(super) const FAVICON_SVG: &[u8] = include_bytes!("assets/favicon.svg");

pub const APP_CSS_SENTINEL: &[u8] = b".bg-ht-surface-raised";

pub const APP_CSS_MIN_BYTES: usize = 4_096;

pub fn assert_bytes_sane(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < APP_CSS_MIN_BYTES {
        return Err(
            "app.css is under 4 KiB — Tailwind build almost certainly failed. \
             Run: cd ui && ./tailwindcss -i input.css -o ../src/protocol/web/assets/app.css --minify",
        );
    }
    if !bytes
        .windows(APP_CSS_SENTINEL.len())
        .any(|w| w == APP_CSS_SENTINEL)
    {
        return Err(
            "app.css is missing the Hearth theme layer (no `.bg-ht-surface-raised` rule). \
             Check `ui/tailwind.config.js` content globs and safelist, then rebuild.",
        );
    }
    Ok(())
}

pub fn assert_app_css_sane() -> Result<(), &'static str> {
    assert_bytes_sane(APP_CSS_FALLBACK)
}

pub const HEARTH_WIDE_SVG: &[u8] = include_bytes!("assets/hearth-wide-web.svg");
pub(super) const HEARTH_ICON_SVG: &[u8] = include_bytes!("assets/hearth-icon.svg");

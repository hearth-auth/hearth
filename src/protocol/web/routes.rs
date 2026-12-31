use std::sync::Arc;

use axum::response::Redirect;
use axum::Router;

#[cfg(feature = "dev-endpoints")]
use super::dev_console;
use super::static_assets::serve_static;
use super::{
    account, account_approvals, account_consents, account_linked, admin, confirm_link,
    consent_delegations, continue_page, federation, handlers, link_token, network_gate,
    oauth_consent, passkey_prompt, required_action, saml, second_factor, security,
    serve_branded_404, serve_favicon, state, WebState,
};

type WebRouter = Router<Arc<WebState>>;

pub fn router(state: WebState) -> Router {
    let shared = Arc::new(state);
    let ui_routes = ui_routes(&shared);

    let tls_enabled = shared.tls_enabled;
    let hsts_on_forwarded_proto = shared.trust_forwarded_proto;
    let logo_url = shared.logo_url.clone();
    let realm_of_the_page =
        axum::middleware::from_fn_with_state(Arc::clone(&shared), state::with_realm_of_the_page);
    let web = Router::new()
        .route(
            "/ui/",
            axum::routing::get(|| async { Redirect::permanent("/ui") }),
        )
        .route("/favicon.ico", axum::routing::get(serve_favicon))
        .route("/favicon.svg", axum::routing::get(serve_favicon))
        .nest("/ui", ui_routes);
    let web = web.merge(behind_network_gate(
        required_action_routes(Router::new(), &shared),
        &shared,
    ));
    #[cfg(feature = "dev-endpoints")]
    let web = if shared.dev_mode {
        web.merge(dev_console::routes())
    } else {
        web
    };
    let web = web.route_layer(axum::middleware::from_fn_with_state(
        Arc::clone(&shared),
        passkey_prompt::offer_after_sign_in,
    ));
    web.fallback(serve_branded_404)
        .with_state(shared)
        .layer(axum::middleware::from_fn(
            crate::protocol::http::retry_after_on_503,
        ))
        .layer(realm_of_the_page)
        .layer(
            security::SecurityHeadersLayer::new(security::SecurityConfig {
                hsts_enabled: tls_enabled,
                hsts_on_forwarded_proto,
                coop_coep_enabled: true,
            })
            .with_image(&logo_url),
        )
}

fn ui_routes(shared: &Arc<WebState>) -> WebRouter {
    let routes = Router::new();
    let routes = sign_in_routes(routes, shared);
    let routes = recovery_and_registration_routes(routes, shared);
    let routes = realm_scoped_sign_in_routes(routes, shared);
    let routes = admin_sign_in_routes(routes, shared);
    let routes = provider_sign_in_routes(routes, shared);
    let routes = behind_network_gate(routes, shared);
    let routes = setup_and_home_routes(routes, shared);
    let routes = passkey_prompt_routes(routes);
    let routes = account_security_routes(routes);
    let routes = account_grant_routes(routes);
    let routes = oauth_routes(routes);
    let routes = admin_onboarding_and_operator_routes(routes);
    let routes = admin_user_routes(routes);
    let routes = admin_realm_and_rbac_routes(routes);
    let routes = admin_organization_routes(routes);
    let routes = admin_group_and_lookup_routes(routes);
    let routes = admin_application_session_and_audit_routes(routes);
    let routes = admin_settings_routes(routes);
    let routes = admin_bulk_and_webhook_routes(routes);
    let routes = if shared.agent_identity_enabled {
        admin_agent_routes(routes)
    } else {
        routes
    };
    let routes = if shared.agent_approval_enabled {
        approval_routes(routes)
    } else {
        routes
    };
    routes
        .route("/static/{*file}", axum::routing::get(serve_static))
        .with_state(Arc::clone(shared))
}

fn sign_in_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes
        .route(
            "/verify-email",
            axum::routing::get(handlers::verify_email)
                .post(handlers::verify_email_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/login",
            axum::routing::get(handlers::login_form)
                .post(handlers::login_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/login/magic-link",
            axum::routing::post(handlers::magic_link_request),
        )
        .route(
            "/login/passkey-begin",
            axum::routing::get(handlers::passkey_login_begin),
        )
        .route(
            "/login/passkey-complete",
            axum::routing::post(handlers::passkey_login_complete),
        )
        .route(
            "/mfa-challenge",
            axum::routing::get(handlers::mfa_challenge_form)
                .post(handlers::mfa_challenge_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/mfa-recovery",
            axum::routing::get(handlers::mfa_recovery_form),
        )
        .route(
            "/mfa-otp-challenge",
            axum::routing::get(handlers::mfa_otp_challenge_form)
                .post(handlers::mfa_otp_challenge_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/mfa-passkey-challenge",
            axum::routing::get(second_factor::mfa_passkey_challenge_form),
        )
        .route(
            "/mfa-passkey-challenge/begin",
            axum::routing::post(second_factor::mfa_passkey_challenge_begin),
        )
        .route(
            "/mfa-passkey-challenge/complete",
            axum::routing::post(second_factor::mfa_passkey_challenge_complete),
        )
        .route(
            "/mfa-enroll-required",
            axum::routing::get(handlers::mfa_enroll_required_form),
        )
        .route(
            "/mfa-enroll-required/activate",
            axum::routing::post(handlers::mfa_enroll_required_submit).route_layer(cont.clone()),
        )
}

fn recovery_and_registration_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    routes
        .route(
            "/forgot-password",
            axum::routing::get(handlers::forgot_password_form)
                .post(handlers::forgot_password_submit),
        )
        .route(
            "/accept-invitation",
            axum::routing::get(handlers::accept_invitation_page)
                .post(handlers::accept_invitation_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/forgot-password/sent",
            axum::routing::get(handlers::forgot_password_sent),
        )
        .route(
            "/reset-password",
            axum::routing::get(handlers::reset_password_form)
                .post(handlers::reset_password_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/magic-link",
            axum::routing::get(handlers::magic_link_page)
                .post(handlers::magic_link_redeem)
                .route_layer(link.clone()),
        )
        .route(
            "/register",
            axum::routing::get(handlers::register_form).post(handlers::register_submit),
        )
        .route(
            "/register/sent",
            axum::routing::get(handlers::register_sent),
        )
}

fn realm_scoped_sign_in_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes
        .route(
            "/realms/{realm}/login",
            axum::routing::get(handlers::login_form_scoped)
                .post(handlers::login_submit_scoped)
                .route_layer(cont.clone()),
        )
        .route(
            "/realms/{realm}/login/magic-link",
            axum::routing::post(handlers::magic_link_request_scoped),
        )
        .route(
            "/realms/{realm}/login/passkey-begin",
            axum::routing::get(handlers::passkey_login_begin_scoped),
        )
        .route(
            "/realms/{realm}/login/passkey-complete",
            axum::routing::post(handlers::passkey_login_complete_scoped),
        )
        .route(
            "/realms/{realm}/register",
            axum::routing::get(handlers::register_form_scoped)
                .post(handlers::register_submit_scoped),
        )
        .route(
            "/realms/{realm}/register/sent",
            axum::routing::get(handlers::register_sent_scoped),
        )
        .route(
            "/realms/{realm}/forgot-password",
            axum::routing::get(handlers::forgot_password_form_scoped)
                .post(handlers::forgot_password_submit_scoped),
        )
        .route(
            "/realms/{realm}/forgot-password/sent",
            axum::routing::get(handlers::forgot_password_sent_scoped),
        )
        .route(
            "/realms/{realm}/reset-password",
            axum::routing::get(handlers::reset_password_form_scoped)
                .post(handlers::reset_password_submit_scoped)
                .route_layer(link.clone()),
        )
        .route(
            "/realms/{realm}/magic-link",
            axum::routing::get(handlers::magic_link_page_scoped)
                .post(handlers::magic_link_redeem_scoped)
                .route_layer(link.clone()),
        )
        .route(
            "/realms/{realm}/change-email",
            axum::routing::get(account::change_link)
                .post(account::change_link_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/realms/{realm}/verify-email",
            axum::routing::get(handlers::verify_email_scoped)
                .post(handlers::verify_email_submit_scoped)
                .route_layer(link.clone()),
        )
        .route(
            "/realms/{realm}/accept-invitation",
            axum::routing::get(handlers::accept_invitation_page_scoped)
                .post(handlers::accept_invitation_submit_scoped)
                .route_layer(link.clone()),
        )
}

fn passkey_prompt_routes(routes: WebRouter) -> WebRouter {
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes.route(
        "/passkey-prompt",
        axum::routing::get(passkey_prompt::page)
            .post(passkey_prompt::submit)
            .route_layer(cont),
    )
}

fn behind_network_gate(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    routes.route_layer(axum::middleware::from_fn_with_state(
        Arc::clone(shared),
        network_gate::refuse_denied_networks,
    ))
}

fn admin_sign_in_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes
        .route(
            "/admin/login",
            axum::routing::get(handlers::admin_login_form)
                .post(handlers::admin_login_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/admin/login/passkey-begin",
            axum::routing::get(handlers::passkey_login_begin_admin),
        )
        .route(
            "/admin/login/passkey-complete",
            axum::routing::post(handlers::passkey_login_complete_admin),
        )
        .route(
            "/admin/change-email",
            axum::routing::get(account::admin_change_link)
                .post(account::admin_change_link_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/admin/verify-email",
            axum::routing::get(handlers::admin_verify_email)
                .post(handlers::admin_verify_email_submit)
                .route_layer(link.clone()),
        )
        .route(
            "/admin/forgot-password",
            axum::routing::get(handlers::admin_forgot_password_form)
                .post(handlers::admin_forgot_password_submit),
        )
        .route(
            "/admin/forgot-password/sent",
            axum::routing::get(handlers::admin_forgot_password_sent),
        )
        .route(
            "/admin/reset-password",
            axum::routing::get(handlers::admin_reset_password_form)
                .post(handlers::admin_reset_password_submit)
                .route_layer(link),
        )
}

fn setup_and_home_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    routes
        .route(
            "/setup",
            axum::routing::get(handlers::setup_form)
                .post(handlers::setup_submit)
                .route_layer(link),
        )
        .route("/setup/sent", axum::routing::get(handlers::setup_sent))
        .route(
            "/admin",
            axum::routing::get(|| async {
                axum::response::Redirect::temporary("/ui/admin/realms")
            }),
        )
        .route("/", axum::routing::get(handlers::dashboard))
        .route(
            "/device",
            axum::routing::get(handlers::device_approve_form).post(handlers::device_approve_submit),
        )
        .route(
            "/realms/{realm}/device",
            axum::routing::get(handlers::device_approve_form_scoped),
        )
        .route("/logout", axum::routing::post(handlers::logout_submit))
}

fn account_security_routes(routes: WebRouter) -> WebRouter {
    routes
        .route("/account", axum::routing::get(account::account_index))
        .route(
            "/account/email",
            axum::routing::get(account::email_page).post(account::email_submit),
        )
        .route(
            "/account/mailed-code",
            axum::routing::get(account::mailed_code_page),
        )
        .route(
            "/account/mailed-code/send",
            axum::routing::post(account::mailed_code_send),
        )
        .route(
            "/account/mailed-code/verify",
            axum::routing::post(account::mailed_code_verify),
        )
        .route(
            "/account/password",
            axum::routing::post(account::account_change_password),
        )
        .route(
            "/account/totp",
            axum::routing::get(account::totp_enroll_form),
        )
        .route(
            "/account/totp/activate",
            axum::routing::post(account::totp_activate),
        )
        .route(
            "/account/totp/disable",
            axum::routing::post(account::totp_disable),
        )
        .route(
            "/account/totp/recovery-codes.txt",
            axum::routing::get(account::totp_download_recovery_codes),
        )
        .route(
            "/account/totp/regenerate-codes",
            axum::routing::post(account::totp_regenerate_codes),
        )
        .route(
            "/account/passkeys/step-up-begin",
            axum::routing::post(account::passkey_step_up_begin),
        )
        .route(
            "/account/passkeys/register-begin",
            axum::routing::post(account::passkey_register_begin),
        )
        .route(
            "/account/passkeys/register-complete",
            axum::routing::post(account::passkey_register_complete),
        )
        .route(
            "/account/passkeys/{cred_id}/delete",
            axum::routing::post(account::passkey_delete),
        )
        .route(
            "/account/passkeys/{cred_id}/rename",
            axum::routing::post(account::passkey_rename),
        )
        .route(
            "/account/sessions",
            axum::routing::get(account::sessions_index),
        )
        .route(
            "/account/sessions/revoke-others",
            axum::routing::post(account::revoke_other_sessions),
        )
        .route(
            "/account/sessions/{sid}/revoke",
            axum::routing::post(account::revoke_session),
        )
}

fn account_grant_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/account/consents",
            axum::routing::get(account_consents::consents_index),
        )
        .route(
            "/account/applications",
            axum::routing::get(account_consents::account_applications),
        )
        .route(
            "/account/consents/revoke-all",
            axum::routing::post(account_consents::revoke_all_consents),
        )
        .route(
            "/account/applications/revoke-all",
            axum::routing::post(account_consents::revoke_all_consents),
        )
        .route(
            "/account/consents/{client_id}/revoke",
            axum::routing::post(account_consents::revoke_consent),
        )
        .route(
            "/account/applications/{client_id}/revoke",
            axum::routing::post(account_consents::revoke_consent),
        )
        .route(
            "/consent/delegations",
            axum::routing::get(consent_delegations::delegations_index),
        )
        .route(
            "/consent/delegations/{delegation_id}/revoke",
            axum::routing::post(consent_delegations::revoke_delegation),
        )
        .route(
            "/consent/delegations/actors/{client_id}/revoke",
            axum::routing::post(consent_delegations::revoke_actor),
        )
        .route(
            "/account/linked-accounts",
            axum::routing::get(account_linked::linked_accounts_index),
        )
        .route(
            "/account/linked-accounts/{idp_id}/unlink",
            axum::routing::post(account_linked::unlink),
        )
}

fn provider_sign_in_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    routes
        .route("/federation/begin", axum::routing::get(federation::begin))
        .route(
            "/federation/confirm-link",
            axum::routing::get(confirm_link::confirm_link_page)
                .post(confirm_link::confirm_link_submit)
                .layer(link.clone()),
        )
        .route(
            "/realms/{realm}/federation/begin",
            axum::routing::get(federation::begin_scoped),
        )
        .route(
            "/realms/{realm}/federation/callback/{idp}",
            axum::routing::get(federation::callback_scoped).post(federation::callback_scoped_post),
        )
        .route(
            "/realms/{realm}/federation/confirm-link",
            axum::routing::get(confirm_link::confirm_link_page_scoped)
                .post(confirm_link::confirm_link_submit_scoped)
                .layer(link),
        )
        .route(
            "/realms/{realm}/federation/saml/acs",
            axum::routing::post(saml::sp_acs).route_layer(axum::extract::DefaultBodyLimit::max(
                crate::protocol::http::BODY_LIMIT_SAML,
            )),
        )
        .route(
            "/realms/{realm}/federation/saml/begin",
            axum::routing::get(saml::sp_begin),
        )
}

fn oauth_routes(routes: WebRouter) -> WebRouter {
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes
        .route(
            "/realms/{realm}/federation/saml/metadata",
            axum::routing::get(saml::sp_metadata),
        )
        .route(
            "/oauth/authorize",
            axum::routing::get(oauth_consent::authorize_get),
        )
        .route(
            "/realms/{realm}/oauth/authorize",
            axum::routing::get(oauth_consent::authorize_get_scoped),
        )
        .route(
            "/oauth/consent",
            axum::routing::get(oauth_consent::consent_page)
                .post(oauth_consent::consent_submit)
                .route_layer(cont.clone()),
        )
}

fn admin_onboarding_and_operator_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/onboarding",
            axum::routing::get(admin::admin_onboarding_get),
        )
        .route(
            "/admin/onboarding/app",
            axum::routing::get(admin::admin_onboarding_app_get)
                .post(admin::admin_onboarding_app_post),
        )
        .route(
            "/admin/onboarding/invite",
            axum::routing::get(admin::admin_onboarding_invite_get)
                .post(admin::admin_onboarding_invite_post),
        )
        .route(
            "/admin/onboarding/email",
            axum::routing::get(admin::admin_onboarding_email_get),
        )
        .route(
            "/admin/onboarding/email/test",
            axum::routing::post(admin::admin_onboarding_email_test_post),
        )
        .route(
            "/admin/onboarding/complete",
            axum::routing::get(admin::admin_onboarding_complete_get),
        )
        .route(
            "/admin/admin-users",
            axum::routing::get(admin::admin_admin_users_list),
        )
        .route(
            "/admin/admin-users/new",
            axum::routing::get(admin::admin_admin_user_create_alias),
        )
        .route(
            "/admin/admin-users/import",
            axum::routing::get(admin::admin_admin_users_import_form)
                .post(admin::admin_admin_users_import_submit)
                .route_layer(axum::extract::DefaultBodyLimit::max(
                    crate::protocol::http::BODY_LIMIT_CSV_IMPORT,
                )),
        )
        .route(
            "/admin/admin-users/import/template.csv",
            axum::routing::get(admin::admin_admin_users_import_template_csv),
        )
        .route(
            "/admin/api-tokens",
            axum::routing::get(admin::admin_api_token_form).post(admin::admin_api_token_issue),
        )
        .route(
            "/admin/migrations",
            axum::routing::get(admin::admin_migrations_list),
        )
        .route(
            "/admin/migrations/orphans/resolve",
            axum::routing::post(admin::admin_migrations_orphan_resolve),
        )
        .route(
            "/admin/realms",
            axum::routing::get(admin::admin_realms_list),
        )
}

fn admin_user_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/users",
            axum::routing::get(admin::admin_users_list),
        )
        .route(
            "/admin/realms/{realm}/users/new",
            axum::routing::get(admin::admin_user_create_form).post(admin::admin_user_create_submit),
        )
        .route(
            "/admin/realms/{realm}/users/{id}",
            axum::routing::get(admin::admin_user_detail),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/edit",
            axum::routing::get(admin::admin_user_edit_form).post(admin::admin_user_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/delete",
            axum::routing::post(admin::admin_user_delete),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/reset-password",
            axum::routing::post(admin::admin_user_send_reset),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/disable-mfa",
            axum::routing::post(admin::admin_user_disable_mfa),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/turn-off-email-codes",
            axum::routing::post(admin::admin_user_turn_off_email_codes),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/reset-mfa-codes",
            axum::routing::post(admin::admin_user_reset_mfa_codes),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/sessions/{sid}/revoke",
            axum::routing::post(admin::admin_user_revoke_session),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/webauthn/{cred_id}/revoke",
            axum::routing::post(admin::admin_user_revoke_webauthn),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/roles/assign",
            axum::routing::post(admin::admin_user_assign_role),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/roles/{assignment_id}/unassign",
            axum::routing::post(admin::admin_user_unassign_role),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/permissions/grant",
            axum::routing::post(admin::admin_user_grant_permission),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/permissions/revoke",
            axum::routing::post(admin::admin_user_revoke_permission),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/consents",
            axum::routing::get(admin::admin_user_consents_list),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/applications",
            axum::routing::get(admin::admin_user_consents_list),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/consents/{client_id}/revoke",
            axum::routing::post(admin::admin_user_consent_revoke),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/applications/{client_id}/revoke",
            axum::routing::post(admin::admin_user_consent_revoke),
        )
        .route(
            "/admin/realms/{realm}/users/{id}/required-actions",
            axum::routing::patch(admin::admin_api_user_required_actions_patch),
        )
}

fn admin_realm_and_rbac_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/config",
            axum::routing::patch(admin::admin_api_realm_config_patch),
        )
        .route(
            "/admin/realms/{realm}",
            axum::routing::get(admin::admin_realm_detail),
        )
        .route(
            "/admin/realms/{realm}/delete",
            axum::routing::post(admin::admin_realm_delete),
        )
        .route(
            "/admin/realms/{realm}/admins/picker",
            axum::routing::get(admin::admin_realm_admin_picker),
        )
        .route(
            "/admin/realms/{realm}/admins/grant",
            axum::routing::post(admin::admin_realm_admin_grant),
        )
        .route(
            "/admin/realms/{realm}/admins/{uid}/revoke",
            axum::routing::post(admin::admin_realm_admin_revoke),
        )
        .route(
            "/admin/realms/{realm}/claims",
            axum::routing::get(admin::admin_realm_claims),
        )
        .route(
            "/admin/realms/{realm}/rbac/debug",
            axum::routing::get(admin::admin_rbac_debug),
        )
        .route(
            "/admin/realms/{realm}/permissions/resolve",
            axum::routing::get(admin::admin_permissions_resolve_alias),
        )
        .route(
            "/admin/realms/{realm}/rbac/token-preview",
            axum::routing::get(admin::admin_rbac_token_preview),
        )
        .route(
            "/admin/realms/{realm}/rbac/permissions",
            axum::routing::get(admin::admin_rbac_permissions),
        )
        .route(
            "/admin/realms/{realm}/rbac/roles",
            axum::routing::get(admin::admin_rbac_roles),
        )
        .route(
            "/admin/realms/{realm}/rbac/roles/new",
            axum::routing::get(admin::admin_role_create_form).post(admin::admin_role_create_submit),
        )
        .route(
            "/admin/realms/{realm}/rbac/roles/{id}",
            axum::routing::get(admin::admin_role_detail),
        )
        .route(
            "/admin/realms/{realm}/rbac/roles/{id}/edit",
            axum::routing::get(admin::admin_role_edit_form).post(admin::admin_role_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/rbac/roles/{id}/delete",
            axum::routing::post(admin::admin_role_delete),
        )
        .route(
            "/admin/realms/{realm}/rbac/scopes",
            axum::routing::get(admin::admin_rbac_scopes),
        )
}

fn admin_organization_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/organizations",
            axum::routing::get(admin::admin_orgs_list),
        )
        .route(
            "/admin/realms/{realm}/organizations/new",
            axum::routing::get(admin::admin_org_create_form).post(admin::admin_org_create_submit),
        )
        .route(
            "/admin/realms/{realm}/organizations/bulk-delete",
            axum::routing::post(admin::admin_orgs_bulk_delete),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}",
            axum::routing::get(admin::admin_org_detail),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/edit",
            axum::routing::get(admin::admin_org_edit_form).post(admin::admin_org_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/delete",
            axum::routing::post(admin::admin_org_delete),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members",
            axum::routing::post(admin::admin_org_add_member),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/picker",
            axum::routing::get(admin::admin_org_member_picker),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/remove",
            axum::routing::post(admin::admin_org_remove_member),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/role",
            axum::routing::post(admin::admin_org_update_role),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/invite",
            axum::routing::post(admin::admin_org_invite),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/status",
            axum::routing::post(admin::admin_org_status_toggle),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/invitations/{iid}/revoke",
            axum::routing::post(admin::admin_org_revoke_invite),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/invitations/{iid}/resend",
            axum::routing::post(admin::admin_org_resend_invite),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/rbac/assign",
            axum::routing::post(admin::admin_org_member_assign_role),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/rbac/{aid}/unassign",
            axum::routing::post(admin::admin_org_member_unassign_role),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/permissions/grant",
            axum::routing::post(admin::admin_org_member_grant_perm),
        )
        .route(
            "/admin/realms/{realm}/organizations/{id}/members/{uid}/permissions/revoke",
            axum::routing::post(admin::admin_org_member_revoke_perm),
        )
}

fn admin_group_and_lookup_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/groups",
            axum::routing::get(admin::admin_groups_list),
        )
        .route(
            "/admin/realms/{realm}/groups/new",
            axum::routing::get(admin::admin_group_create_form)
                .post(admin::admin_group_create_submit),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}",
            axum::routing::get(admin::admin_group_detail),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/edit",
            axum::routing::get(admin::admin_group_edit_form).post(admin::admin_group_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/delete",
            axum::routing::post(admin::admin_group_delete),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/members",
            axum::routing::post(admin::admin_group_member_add),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/members/picker",
            axum::routing::get(admin::admin_group_member_picker),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/members/{kind}/{mid}/remove",
            axum::routing::post(admin::admin_group_member_remove),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/roles/assign",
            axum::routing::post(admin::admin_group_role_assign),
        )
        .route(
            "/admin/realms/{realm}/groups/{id}/roles/{aid}/unassign",
            axum::routing::post(admin::admin_group_role_unassign),
        )
        .route(
            "/admin/realms/{realm}/api/users/search",
            axum::routing::get(admin::admin_api_user_search),
        )
        .route(
            "/admin/realms/{realm}/rbac/api/users/search",
            axum::routing::get(admin::admin_api_rbac_user_search),
        )
        .route(
            "/admin/api/config/reload",
            axum::routing::post(admin::admin_api_config_reload),
        )
        .route(
            "/admin/api/nav/realms",
            axum::routing::get(admin::admin_api_nav_realms),
        )
}

fn admin_application_session_and_audit_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/applications",
            axum::routing::get(admin::admin_apps_list),
        )
        .route(
            "/admin/realms/{realm}/applications/new",
            axum::routing::get(admin::admin_app_create_form).post(admin::admin_app_create_submit),
        )
        .route(
            "/admin/realms/{realm}/applications/{id}",
            axum::routing::get(admin::admin_app_detail),
        )
        .route(
            "/admin/realms/{realm}/applications/{id}/edit",
            axum::routing::get(admin::admin_app_edit_form).post(admin::admin_app_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/applications/{id}/delete",
            axum::routing::post(admin::admin_app_delete),
        )
        .route(
            "/admin/realms/{realm}/applications/{id}/regenerate-secret",
            axum::routing::post(admin::admin_app_regenerate_secret),
        )
        .route(
            "/admin/realms/{realm}/identity-providers",
            axum::routing::get(admin::admin_idp_list),
        )
        .route(
            "/admin/realms/{realm}/identity-providers/{id}",
            axum::routing::get(admin::admin_idp_detail),
        )
        .route(
            "/admin/realms/{realm}/sessions",
            axum::routing::get(admin::admin_sessions_list),
        )
        .route(
            "/admin/realms/{realm}/sessions/{id}/revoke",
            axum::routing::post(admin::admin_session_revoke),
        )
        .route(
            "/admin/realms/{realm}/audit",
            axum::routing::get(admin::admin_audit_list),
        )
        .route(
            "/admin/realms/{realm}/audit/verify",
            axum::routing::post(admin::admin_audit_verify_integrity),
        )
        .route(
            "/admin/realms/{realm}/audit/export",
            axum::routing::get(admin::admin_audit_export),
        )
        .route(
            "/admin/api/realms/{realm}/audit/events",
            axum::routing::get(admin::admin_api_audit_events),
        )
        .route(
            "/admin/api/realms/{realm}/audit/config",
            axum::routing::get(admin::admin_api_audit_config_get),
        )
        .route(
            "/admin/api/realms/{realm}/audit/prune",
            axum::routing::post(admin::admin_api_audit_prune),
        )
}

fn admin_settings_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/settings",
            axum::routing::get(admin::admin_system_info),
        )
        .route(
            "/admin/settings/editor",
            axum::routing::get(admin::admin_config_editor),
        )
        .route(
            "/admin/settings/editor/preview",
            axum::routing::post(admin::admin_config_editor_preview),
        )
        .route(
            "/admin/settings/editor/visual/preview",
            axum::routing::post(admin::admin_config_editor_visual_preview),
        )
        .route(
            "/admin/settings/editor/visual/validate",
            axum::routing::post(admin::admin_config_editor_visual_validate),
        )
        .route(
            "/admin/settings/editor/visual/export",
            axum::routing::post(admin::admin_config_editor_visual_export),
        )
        .route(
            "/admin/settings/editor/export",
            axum::routing::get(admin::admin_config_editor_export),
        )
        .route(
            "/admin/test-email",
            axum::routing::post(admin::admin_test_email),
        )
}

fn admin_bulk_and_webhook_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/admin/realms/{realm}/users/bulk-action",
            axum::routing::post(admin::admin_users_bulk_action),
        )
        .route(
            "/admin/realms/{realm}/users/import",
            axum::routing::get(admin::admin_users_import_form)
                .post(admin::admin_users_import_submit)
                .route_layer(axum::extract::DefaultBodyLimit::max(
                    crate::protocol::http::BODY_LIMIT_CSV_IMPORT,
                )),
        )
        .route(
            "/admin/realms/{realm}/users/import/template.csv",
            axum::routing::get(admin::admin_users_import_template_csv),
        )
        .route(
            "/admin/realms/{realm}/abuse",
            axum::routing::get(admin::admin_abuse_dashboard),
        )
        .route(
            "/admin/realms/{realm}/webhooks",
            axum::routing::get(admin::admin_webhooks_list),
        )
        .route(
            "/admin/realms/{realm}/webhooks/new",
            axum::routing::get(admin::admin_webhook_create_form)
                .post(admin::admin_webhook_create_submit),
        )
        .route(
            "/admin/realms/{realm}/webhooks/test-ping",
            axum::routing::post(admin::admin_webhook_test_ping),
        )
        .route(
            "/admin/realms/{realm}/webhooks/{id}/edit",
            axum::routing::get(admin::admin_webhook_edit_form)
                .post(admin::admin_webhook_edit_submit),
        )
        .route(
            "/admin/realms/{realm}/webhooks/{id}/delete",
            axum::routing::post(admin::admin_webhook_delete),
        )
        .route(
            "/admin/realms/{realm}/webhooks/{id}/test",
            axum::routing::post(admin::admin_webhook_test),
        )
}

fn admin_agent_routes(routes: WebRouter) -> WebRouter {
    use axum::routing::{get, post};
    routes
        .route(
            "/admin/realms/{realm}/agents",
            get(admin::admin_agents_list),
        )
        .route(
            "/admin/realms/{realm}/agents/new",
            get(admin::admin_agent_new_form).post(admin::admin_agent_new_submit),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}",
            get(admin::admin_agent_detail),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}/suspend",
            post(admin::admin_agent_suspend),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}/reactivate",
            post(admin::admin_agent_reactivate),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}/revoke",
            post(admin::admin_agent_revoke),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}/secret",
            post(admin::admin_agent_new_secret),
        )
        .route(
            "/admin/realms/{realm}/agents/{id}/delete",
            post(admin::admin_agent_delete),
        )
}

fn approval_routes(routes: WebRouter) -> WebRouter {
    routes
        .route(
            "/account/approvals",
            axum::routing::get(account_approvals::approvals_index),
        )
        .route(
            "/account/approvals/{request_id}",
            axum::routing::get(account_approvals::approval_detail),
        )
        .route(
            "/account/approvals/{request_id}/approve",
            axum::routing::post(account_approvals::approve),
        )
        .route(
            "/account/approvals/{request_id}/deny",
            axum::routing::post(account_approvals::deny),
        )
        .route(
            "/admin/realms/{realm}/approvals",
            axum::routing::get(admin::admin_approvals_queue),
        )
        .route(
            "/admin/realms/{realm}/approvals/{id}",
            axum::routing::get(admin::admin_approval_detail),
        )
        .route(
            "/admin/realms/{realm}/approvals/{id}/approve",
            axum::routing::post(admin::admin_approval_approve),
        )
        .route(
            "/admin/realms/{realm}/approvals/{id}/deny",
            axum::routing::post(admin::admin_approval_deny),
        )
}

fn required_action_routes(routes: WebRouter, shared: &Arc<WebState>) -> WebRouter {
    let link = axum::middleware::from_fn_with_state(Arc::clone(shared), link_token::stash);
    let cont = axum::middleware::from_fn(continue_page::end_form_navigation);
    routes
        .route(
            "/required-action/VERIFY_EMAIL/confirm",
            axum::routing::get(required_action::verify_email_confirm)
                .post(required_action::verify_email_confirm_submit)
                .route_layer(link)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/VERIFY_EMAIL",
            axum::routing::get(required_action::verify_email_page)
                .post(required_action::verify_email_send_again),
        )
        .route(
            "/required-action/UPDATE_PASSWORD",
            axum::routing::get(required_action::update_password_page)
                .post(required_action::update_password_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/COMPLETE_PROFILE",
            axum::routing::get(required_action::complete_profile_page)
                .post(required_action::complete_profile_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/ENROLL_EMAIL_OTP",
            axum::routing::get(required_action::enroll_email_otp_page),
        )
        .route(
            "/required-action/ENROLL_EMAIL_OTP/send",
            axum::routing::post(required_action::enroll_email_otp_send),
        )
        .route(
            "/required-action/ENROLL_EMAIL_OTP/verify",
            axum::routing::post(required_action::enroll_email_otp_verify_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/enroll-mfa",
            axum::routing::get(required_action::enroll_mfa_page)
                .post(required_action::enroll_mfa_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/enroll-mfa/mailed-code",
            axum::routing::get(required_action::mailed_code_page),
        )
        .route(
            "/required-action/enroll-mfa/mailed-code/send",
            axum::routing::post(required_action::mailed_code_send),
        )
        .route(
            "/required-action/enroll-mfa/mailed-code/verify",
            axum::routing::post(required_action::mailed_code_verify).route_layer(cont.clone()),
        )
        .route(
            "/required-action/enroll-mfa/old-code",
            axum::routing::get(required_action::old_code_form)
                .post(required_action::old_code_submit)
                .route_layer(cont.clone()),
        )
        .route(
            "/required-action/enroll-mfa/old-recovery-code",
            axum::routing::get(required_action::old_recovery_code_form),
        )
        .route(
            "/required-action/enroll-mfa/old-passkey",
            axum::routing::get(required_action::old_passkey_form),
        )
        .route(
            "/required-action/enroll-mfa/old-passkey/begin",
            axum::routing::post(required_action::old_passkey_begin),
        )
        .route(
            "/required-action/enroll-mfa/old-passkey/complete",
            axum::routing::post(required_action::old_passkey_complete),
        )
        .route(
            "/required-action/enroll-mfa/passkey/begin",
            axum::routing::post(required_action::passkey_begin),
        )
        .route(
            "/required-action/enroll-mfa/passkey/complete",
            axum::routing::post(required_action::passkey_complete),
        )
}

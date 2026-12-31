use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::core::{RealmId, UserId};
use crate::protocol::admin_auth::{
    ExportRateLimitOutcome, RateLimitOutcome, TokenRateLimitOutcome,
};
use crate::rbac::RbacError;

use super::state::AppState;

#[derive(Debug, Clone)]
pub struct AdminAuth {
    pub(crate) realm_id: RealmId,
    pub(crate) user_id: UserId,
    pub(crate) permissions: Vec<String>,
}

#[must_use = "discarding this Result bypasses authentication; bind the return value"]
pub(crate) async fn extract_admin_auth(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AdminAuth, (StatusCode, Json<serde_json::Value>)> {
    let realm_id = extract_realm_id(headers)?;

    let token = extract_access_token(headers)?;

    let claims = state
        .identity
        .validate_token(&realm_id, &token)
        .map_err(|e| {
            credential_unavailable_response(&e).unwrap_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid token"})),
                )
            })
        })?;

    let uuid_str = claims.sub.strip_prefix("user_").unwrap_or(&claims.sub);
    let user_uuid: uuid::Uuid = uuid_str.parse().map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid token"})),
        )
    })?;
    let user_id = UserId::new(user_uuid);

    let permissions = crate::protocol::admin_auth::realm_wide_permissions(
        state.rbac.as_ref(),
        &realm_id,
        &claims,
    )
    .map_err(|e| unread_rights_response(&e))?;
    let is_admin = permissions
        .iter()
        .any(|p| crate::protocol::admin_auth::is_admin_permission(p));
    if !is_admin
        || !crate::protocol::admin_auth::token_client_may_administer(
            &state.identity,
            &realm_id,
            &claims,
        )
        .await
        .map_err(|e| identity_error_to_response(&e))?
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        ));
    }

    check_admin_rate_limit(state, &user_id)?;

    Ok(AdminAuth {
        realm_id,
        user_id,
        permissions,
    })
}

pub(crate) async fn enforce_admin_dpop(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path().to_string(), |o| o.0.path().to_string());
    let method = req.method().as_str().to_string();

    let headers = req.headers();
    let proof = match dpop_proof(headers) {
        Ok(proof) => proof,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let bound = match (access_token(headers), extract_realm_id(headers)) {
        (Some((_, token)), Ok(realm_id)) => match state.identity.validate_token(&realm_id, token) {
            Ok(claims) => {
                if let Err(refusal) = check_token_scheme(headers, claims.cnf.is_some()) {
                    return refusal.into_response();
                }
                claims.cnf.as_ref().map(|cnf| {
                    let proof = proof.map(str::to_owned);
                    (token.to_owned(), realm_id, cnf.jkt.clone(), proof)
                })
            }
            Err(e) if claims_a_binding(token) => return refused_token_response(&e).into_response(),
            Err(_) => None,
        },
        _ => None,
    };
    let outcome = match bound {
        Some((token, realm_id, jkt, proof)) => {
            let htu = match issuer(&state.identity).await {
                Ok(issuer) => format!("{issuer}{path}"),
                Err(response) => return response,
            };
            Some(
                enforce_dpop_binding(
                    proof.as_deref(),
                    &state,
                    &realm_id,
                    &token,
                    &jkt,
                    &method,
                    &htu,
                )
                .await,
            )
        }
        None => None,
    };

    match outcome {
        Some(Err(rejection)) => rejection.into_response(),
        _ => next.run(req).await,
    }
}

pub(crate) fn require_cluster_operator(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !auth.realm_id.as_uuid().is_nil() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "cluster admin requires system realm"})),
        ));
    }
    require_superuser(auth, "cluster operations")
}

pub(crate) fn require_superuser(
    auth: &AdminAuth,
    purpose: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if auth.permissions.iter().any(|p| p == "hearth.admin") {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "forbidden",
            "error_description": format!("hearth.admin permission required for {purpose}")
        })),
    ))
}

pub(crate) const LIMITER_ADMIN: &str = "admin";
pub(crate) const LIMITER_TOKEN: &str = "token";
pub(crate) const LIMITER_EXPORT: &str = "export";
pub(crate) const LIMITER_LOGIN_IP: &str = "login_ip";
pub(crate) const LIMITER_SHAPER: &str = "shaper";

pub(crate) fn rate_limit_body(limiter: &str, description: &str) -> serde_json::Value {
    serde_json::json!({
        "error": "too_many_requests",
        "error_description": description,
        "limiter": limiter,
        "error_code": crate::protocol::error_codes::RATE_LIMITED,
    })
}

fn admin_rate_limit_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(rate_limit_body(LIMITER_ADMIN, "rate limit exceeded")),
    )
}

fn export_rate_limit_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error": "export_rate_limit_exceeded",
            "error_description": "export rate limit exceeded; maximum exports per hour reached",
            "limiter": LIMITER_EXPORT,
        })),
    )
}

pub(super) fn check_admin_rate_limit(
    state: &AppState,
    user_id: &UserId,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let now = state.clock.now().as_micros();

    match state.admin_rate_limiter.check(user_id, now) {
        RateLimitOutcome::Allowed => Ok(()),
        RateLimitOutcome::Exceeded => Err(admin_rate_limit_response()),
    }
}

#[must_use]
pub fn has_export_capability(permissions: &[String]) -> bool {
    permissions.iter().any(|p| p == "hearth.export")
}

pub(crate) fn check_export_capability(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !has_export_capability(&auth.permissions) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "hearth.export permission required for export operations"
            })),
        ));
    }
    Ok(())
}

pub(crate) fn require_admin_permission(
    auth: &AdminAuth,
    required: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !crate::protocol::admin_auth::grants_admin_permission(&auth.permissions, required) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": format!("{required} or hearth.admin permission required")
            })),
        ));
    }
    Ok(())
}

pub(crate) fn require_app_admin(
    auth: &AdminAuth,
    trust_level: crate::identity::ClientTrustLevel,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    require_admin_permission(auth, "hearth.clients.admin")?;
    if trust_level == crate::identity::ClientTrustLevel::FirstParty
        && !crate::protocol::admin_auth::grants_admin_permission(&auth.permissions, "hearth.admin")
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "hearth.admin permission required for a first-party app"
            })),
        ));
    }
    Ok(())
}

pub(crate) async fn require_user_admin_ceiling(
    state: &AppState,
    auth: &AdminAuth,
    realm_id: &RealmId,
    target: &UserId,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    crate::protocol::admin_auth::check_user_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        realm_id,
        target,
        &auth.permissions,
    )
    .await
    .map_err(ceiling_refusal)
}

pub(crate) fn ceiling_refusal(
    e: crate::protocol::admin_auth::UserCeilingError,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::protocol::admin_auth::UserCeilingError;
    match e {
        UserCeilingError::Exceeded => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "the target user holds admin permissions the caller lacks"
            })),
        ),
        UserCeilingError::Unresolved => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "service_unavailable",
                "error_description":
                    "could not resolve the target user's permissions; retry later"
            })),
        ),
    }
}

pub(crate) fn require_any_admin_permission(
    auth: &AdminAuth,
    accepted: &[&str],
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let permitted = auth
        .permissions
        .iter()
        .any(|p| p == "hearth.admin" || accepted.iter().any(|a| p == a));
    if !permitted {
        let list = accepted.join(", ");
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": format!("one of [{list}] or hearth.admin permission required")
            })),
        ));
    }
    Ok(())
}

pub(crate) fn check_export_rate_limit(
    state: &AppState,
    user_id: &UserId,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let now = state.clock.now().as_micros();

    match state.export_rate_limiter.check(user_id, now) {
        ExportRateLimitOutcome::Allowed => Ok(()),
        ExportRateLimitOutcome::Exceeded => Err(export_rate_limit_response()),
    }
}

pub(crate) fn emit_export_watermark(
    state: &AppState,
    realm_id: &RealmId,
    actor: &str,
    export_type: &str,
    realm_slug: Option<&str>,
    export_id: &str,
) {
    let mut metadata = serde_json::json!({
        "export_id": export_id,
        "export_type": export_type,
    });
    if let Some(slug) = realm_slug {
        metadata["realm_slug"] = serde_json::Value::String(slug.to_string());
    }
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &crate::audit::CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: actor.to_string(),
            action: crate::audit::AuditAction::RealmExportWatermarked,
            resource_type: "export".to_string(),
            resource_id: export_id.to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
        },
    );
}

pub(crate) fn token_rate_limit_outcome(outcome: &TokenRateLimitOutcome) -> Result<(), Response> {
    match outcome {
        TokenRateLimitOutcome::Allowed => Ok(()),
        TokenRateLimitOutcome::Exceeded { retry_after_secs } => {
            let retry_str = retry_after_secs.to_string();
            Err((
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", retry_str.as_str())],
                Json(rate_limit_body(LIMITER_TOKEN, "rate limit exceeded")),
            )
                .into_response())
        }
    }
}

pub(crate) fn make_ip_rate_limit_response(retry_after_secs: u32) -> Response {
    let mut body = rate_limit_body(LIMITER_LOGIN_IP, "rate limit exceeded");
    body["error_code"] = serde_json::Value::from(crate::protocol::error_codes::RATE_LIMITED);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(
            axum::http::header::RETRY_AFTER,
            retry_after_secs.to_string(),
        )],
        Json(body),
    )
        .into_response()
}

pub(crate) fn extract_realm_id(
    headers: &HeaderMap,
) -> Result<RealmId, (StatusCode, Json<serde_json::Value>)> {
    let header_value = headers
        .get("x-realm-id")
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "missing X-Realm-ID header",
                    "error_code": crate::protocol::error_codes::INVALID_INPUT,
                })),
            )
        })?
        .to_str()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid X-Realm-ID header",
                    "error_code": crate::protocol::error_codes::INVALID_INPUT,
                })),
            )
        })?;

    let uuid: uuid::Uuid = header_value.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "X-Realm-ID must be a valid UUID",
                "error_code": crate::protocol::error_codes::INVALID_INPUT,
            })),
        )
    })?;

    Ok(RealmId::new(uuid))
}
pub(crate) async fn issuer(identity: &crate::identity::IdentityFacade) -> Result<String, Response> {
    match identity.oidc_discovery().await {
        Ok(discovery) => Ok(discovery.issuer),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

pub(crate) fn identity_error_to_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::identity::IdentityError;

    if let IdentityError::RequiredActionsBlocking { actions } = err {
        let action_strs: Vec<&str> = actions
            .iter()
            .map(|a| crate::protocol::convert::identity::required_action_to_wire(*a))
            .collect();
        let error_code = crate::protocol::error_codes::for_identity_error(err);
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "required_actions_pending",
                "error_code": error_code,
                "actions": action_strs,
            })),
        );
    }

    if let IdentityError::RefreshConsentRequired = err {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "consent_required",
                "error_code": crate::protocol::error_codes::for_identity_error(err),
            })),
        );
    }

    if let IdentityError::Storage(e) = err {
        if let Some(class) = crate::storage::StorageError::retry_class_of(&**e) {
            tracing::warn!(error = %e, "request refused: temporarily unavailable (503)");
            return cluster_unavailable_response(class);
        }
    }

    let (status, message) = identity_error_status(err);

    if status == StatusCode::INTERNAL_SERVER_ERROR {
        tracing::error!(
            error = %crate::protocol::redact::LogSafeError(err),
            "request failed with an internal error"
        );
    }

    let error_code = crate::protocol::error_codes::for_identity_error(err);
    let mut body = serde_json::json!({"error": message, "error_code": error_code});
    if let IdentityError::InvalidInput { reason } | IdentityError::InvalidAttribute { reason } = err
    {
        body["error_description"] = serde_json::json!(reason);
    }
    (status, Json(body))
}

#[allow(clippy::too_many_lines)]
fn identity_error_status(err: &crate::identity::IdentityError) -> (StatusCode, &'static str) {
    use crate::identity::IdentityError;

    match err {
        IdentityError::RealmNotFound | IdentityError::UserNotFound => {
            (StatusCode::NOT_FOUND, "not found")
        }
        IdentityError::RealmSuspended => (StatusCode::FORBIDDEN, "realm suspended"),
        IdentityError::RealmRestoreRunning | IdentityError::RealmRestoreLost => (
            StatusCode::CONFLICT,
            "a restore of this realm is running; wait until it ends, or two minutes after its \
             node stopped",
        ),
        IdentityError::RealmImportUnfinished => (
            StatusCode::CONFLICT,
            "an import into this realm did not finish; run the same import again, or take the \
             realm out of hearth.yaml, reload Hearth and delete the realm",
        ),
        IdentityError::RealmNotArchived => (
            StatusCode::CONFLICT,
            "only archived realms can be permanently deleted",
        ),
        IdentityError::RealmArchived => (
            StatusCode::CONFLICT,
            "the realm is archived or being deleted; only an active or suspended realm can \
             be suspended or reinstated",
        ),
        IdentityError::YamlManagedResource { .. } => (
            StatusCode::CONFLICT,
            "this resource is declared in hearth.yaml: change or remove it there, \
             then reload Hearth",
        ),
        IdentityError::DuplicateRealmName => (StatusCode::CONFLICT, "duplicate realm name"),
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            (StatusCode::CONFLICT, "duplicate email")
        }
        IdentityError::InvalidInput { .. } => (StatusCode::BAD_REQUEST, "invalid input"),
        IdentityError::CredentialNotFound => (StatusCode::NOT_FOUND, "credential not found"),
        IdentityError::InvalidCredential { .. } => (StatusCode::UNAUTHORIZED, "invalid credential"),
        IdentityError::SessionNotFound => (StatusCode::NOT_FOUND, "session not found"),
        IdentityError::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid token"),
        IdentityError::TokenExpired => (StatusCode::UNAUTHORIZED, "token expired"),
        IdentityError::InvalidClient => (StatusCode::UNAUTHORIZED, "invalid_client"),
        IdentityError::InvalidRedirectUri => (StatusCode::BAD_REQUEST, "invalid redirect URI"),
        IdentityError::InvalidAuthorizationCode | IdentityError::InvalidGrant { .. } => {
            (StatusCode::BAD_REQUEST, "invalid_grant")
        }
        IdentityError::InvalidClientSecret => (StatusCode::UNAUTHORIZED, "invalid_client"),
        IdentityError::AuthorizationPending => (StatusCode::BAD_REQUEST, "authorization_pending"),
        IdentityError::SlowDown => (StatusCode::BAD_REQUEST, "slow_down"),
        IdentityError::DeviceCodeExpired => (StatusCode::BAD_REQUEST, "expired_token"),
        IdentityError::DeviceCodeDenied => (StatusCode::BAD_REQUEST, "access_denied"),
        IdentityError::TokenRevoked => (StatusCode::UNAUTHORIZED, "token revoked"),
        IdentityError::UnsupportedGrantType => (StatusCode::BAD_REQUEST, "unauthorized_client"),
        IdentityError::MfaRequired => (StatusCode::FORBIDDEN, "MFA verification required"),
        IdentityError::InvalidMfaCode => (StatusCode::UNAUTHORIZED, "invalid MFA code"),
        IdentityError::MfaNotEnabled => (StatusCode::BAD_REQUEST, "MFA not enabled"),
        IdentityError::MfaAlreadyEnabled => (StatusCode::CONFLICT, "MFA already enabled"),
        IdentityError::LastSignInMethod => (
            StatusCode::CONFLICT,
            "this is the last way to sign in; add another one first",
        ),
        IdentityError::WebAuthnRegistrationFailed { .. } => {
            (StatusCode::BAD_REQUEST, "webauthn registration failed")
        }
        IdentityError::WebAuthnAuthenticationFailed { .. } => {
            (StatusCode::UNAUTHORIZED, "webauthn authentication failed")
        }
        IdentityError::WebAuthnCredentialNotFound => {
            (StatusCode::NOT_FOUND, "credential not found")
        }
        IdentityError::InvalidAttestation { .. } => {
            (StatusCode::BAD_REQUEST, "invalid attestation")
        }
        IdentityError::InvalidAssertion { .. } => (StatusCode::UNAUTHORIZED, "invalid assertion"),
        IdentityError::InvalidClientAssertion { .. } => {
            (StatusCode::UNAUTHORIZED, "invalid_client")
        }
        IdentityError::Unauthorized => (StatusCode::FORBIDDEN, "forbidden"),
        IdentityError::ClientNotFound => (StatusCode::NOT_FOUND, "not found"),
        IdentityError::MagicLinkTokenInvalid => {
            (StatusCode::UNAUTHORIZED, "invalid or expired link")
        }
        IdentityError::VerificationTokenInvalid | IdentityError::RegistrationPasswordRequired => {
            (StatusCode::GONE, "invalid or expired verification link")
        }
        IdentityError::PasswordResetTokenInvalid => {
            (StatusCode::UNAUTHORIZED, "invalid or expired reset link")
        }
        IdentityError::UserNotVerified => (StatusCode::FORBIDDEN, "email not verified"),
        IdentityError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "too many requests"),
        IdentityError::OrganizationNotFound => (StatusCode::NOT_FOUND, "organization not found"),
        IdentityError::DuplicateOrgSlug => (StatusCode::CONFLICT, "duplicate organization slug"),
        IdentityError::OrganizationSuspended => (StatusCode::FORBIDDEN, "organization suspended"),
        IdentityError::AlreadyMember => (StatusCode::CONFLICT, "already a member"),
        IdentityError::NotAMember => (StatusCode::NOT_FOUND, "not a member"),
        IdentityError::LastOwner => (StatusCode::CONFLICT, "cannot remove last owner"),
        IdentityError::OrganizationAdministrator { .. } => {
            (StatusCode::FORBIDDEN, "member is an owner or administrator")
        }
        IdentityError::MemberLimitReached => {
            (StatusCode::UNPROCESSABLE_ENTITY, "member limit reached")
        }
        IdentityError::InvitationInvalid => (StatusCode::BAD_REQUEST, "invalid invitation"),
        IdentityError::InvitationRequiresSignIn => {
            (StatusCode::CONFLICT, "sign in to accept the invitation")
        }
        IdentityError::DuplicateInvitation => (StatusCode::CONFLICT, "duplicate invitation"),
        IdentityError::ReservedSlug { .. } => (StatusCode::CONFLICT, "slug_reserved"),
        IdentityError::SlugInCooldown { .. } => (StatusCode::CONFLICT, "slug_cooldown"),
        IdentityError::SystemRealmProtected { .. } => {
            (StatusCode::FORBIDDEN, "system realm is read-only")
        }
        IdentityError::RegistrationDisabled => (StatusCode::FORBIDDEN, "registration disabled"),
        IdentityError::RegistrationDomainNotAllowed { .. } => {
            (StatusCode::FORBIDDEN, "email domain not permitted")
        }
        IdentityError::RegistrationRequiresInvitation => {
            (StatusCode::FORBIDDEN, "invitation required")
        }
        IdentityError::ConsentRequired => (StatusCode::FORBIDDEN, "consent required"),
        IdentityError::RefreshConsentRequired => (StatusCode::BAD_REQUEST, "invalid_grant"),
        IdentityError::OrganizationAccessDenied => (StatusCode::FORBIDDEN, "access_denied"),
        IdentityError::ClientMismatch => (StatusCode::FORBIDDEN, "client mismatch"),
        IdentityError::ConsentTicketNotFound | IdentityError::ConsentTicketExpired => {
            (StatusCode::BAD_REQUEST, "consent ticket invalid")
        }
        IdentityError::ConsentScopeNotRequested => {
            (StatusCode::BAD_REQUEST, "scope not in original request")
        }
        IdentityError::ConsentNotFound => (StatusCode::NOT_FOUND, "consent not found"),
        IdentityError::FederationUnknownConnector => {
            (StatusCode::NOT_FOUND, "federation connector not found")
        }
        IdentityError::FederationInvalidState => {
            (StatusCode::BAD_REQUEST, "invalid federation state")
        }
        IdentityError::FederationUpstreamError { .. } => {
            (StatusCode::BAD_GATEWAY, "federation upstream error")
        }
        IdentityError::FederationTokenVerificationFailed { .. } => (
            StatusCode::UNAUTHORIZED,
            "federation token verification failed",
        ),
        IdentityError::FederationEmailNotVerified => {
            (StatusCode::FORBIDDEN, "upstream email not verified")
        }
        IdentityError::FederationIdpMixup => (StatusCode::BAD_REQUEST, "federation IdP mismatch"),
        IdentityError::FederationLinkConfirmationRequired { .. } => (
            StatusCode::CONFLICT,
            "federation link confirmation required",
        ),
        IdentityError::FederationNotLinked => {
            (StatusCode::NOT_FOUND, "external identity not linked")
        }
        IdentityError::FederationAlreadyLinked => {
            (StatusCode::CONFLICT, "external identity already linked")
        }
        IdentityError::DuplicateScimExternalId => {
            (StatusCode::CONFLICT, "SCIM externalId already in use")
        }
        IdentityError::VersionMismatch => (
            StatusCode::PRECONDITION_FAILED,
            "resource changed since the expected version",
        ),
        IdentityError::Saml(ref e) => match e {
            crate::identity::federation::saml::SamlError::MetadataFetch { .. } => {
                (StatusCode::BAD_GATEWAY, "SAML metadata fetch failed")
            }
            crate::identity::federation::saml::SamlError::UnknownIdp => {
                (StatusCode::NOT_FOUND, "SAML entity not found")
            }
            crate::identity::federation::saml::SamlError::NoSigningKey => (
                StatusCode::CONFLICT,
                "the realm has no SAML signing key yet: it gets one with its first SAML metadata",
            ),
            crate::identity::federation::saml::SamlError::NoKeyWaiting => (
                StatusCode::CONFLICT,
                "no new SAML signing key waits: use step=publish first, or step=now",
            ),
            crate::identity::federation::saml::SamlError::KeyWaiting => (
                StatusCode::CONFLICT,
                "a new SAML signing key already waits: use step=switch, or step=now",
            ),
            _ => (StatusCode::BAD_REQUEST, "invalid SAML message"),
        },
        IdentityError::SigningError { .. }
        | IdentityError::Storage(_)
        | IdentityError::Serialization { .. }
        | IdentityError::Internal { .. }
        | IdentityError::ConfigInvalid { .. }
        | IdentityError::ConfigNotApplied { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        IdentityError::RealmMoveRefused { .. } => (StatusCode::CONFLICT, "realm move refused"),
        IdentityError::TokenTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "token too large"),
        IdentityError::InvalidAttribute { .. } => (StatusCode::BAD_REQUEST, "invalid attribute"),
        IdentityError::AuthMethodNotAllowed { .. } => {
            (StatusCode::FORBIDDEN, "authentication method not permitted")
        }
        IdentityError::MfaCannotBeMet => (
            StatusCode::BAD_REQUEST,
            "MFA cannot be required here: no method in the mfa_methods of this realm satisfies it",
        ),
        IdentityError::MfaMethodNotAllowed { .. } => (
            StatusCode::FORBIDDEN,
            "mfa method not offered by this realm",
        ),
        IdentityError::PasswordExpired => (StatusCode::UNAUTHORIZED, "password expired"),
        IdentityError::PasswordReused => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "password was recently used",
        ),
        IdentityError::PasswordCompromised => {
            (StatusCode::UNPROCESSABLE_ENTITY, "password_compromised")
        }
        IdentityError::AuditFailure { .. } => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        IdentityError::WebhookNotFound => (StatusCode::NOT_FOUND, "webhook not found"),
        IdentityError::RequiredActionsBlocking { .. } => {
            (StatusCode::BAD_REQUEST, "required_actions_pending")
        }
        IdentityError::InvalidEmailOtp => (StatusCode::UNAUTHORIZED, "invalid_email_otp"),
        IdentityError::InvalidPushedAuthorizationRequest => {
            (StatusCode::BAD_REQUEST, "invalid_request")
        }
        IdentityError::InvalidDPopProof { .. } => (StatusCode::UNAUTHORIZED, "invalid_dpop_proof"),
        IdentityError::DPopProofReplay | IdentityError::DPopNonceInvalid => {
            (StatusCode::UNAUTHORIZED, "use_dpop_nonce")
        }
        IdentityError::DPopBindingMismatch | IdentityError::DPopJktBlocked => {
            (StatusCode::UNAUTHORIZED, "invalid_token")
        }
        IdentityError::JwtBearerAssertionInvalid { .. } => {
            (StatusCode::UNAUTHORIZED, "invalid_grant")
        }
        IdentityError::InvalidJar { .. } => (StatusCode::BAD_REQUEST, "invalid_request_object"),
        IdentityError::SessionLimitExceeded { .. } => {
            (StatusCode::TOO_MANY_REQUESTS, "session_limit_exceeded")
        }
        IdentityError::QuotaExceeded { .. } => (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"),
        IdentityError::EmailChangeTokenInvalid => (
            StatusCode::UNAUTHORIZED,
            "invalid or expired email-change link",
        ),
        IdentityError::SilentAuthRateLimited => {
            (StatusCode::TOO_MANY_REQUESTS, "silent_auth_rate_limited")
        }
        IdentityError::KdfOverloaded { .. } => (StatusCode::SERVICE_UNAVAILABLE, "kdf_overloaded"),
        IdentityError::AttestationPolicyViolation { .. } => {
            (StatusCode::FORBIDDEN, "attestation_policy_violation")
        }
        IdentityError::AgentNotFound => (StatusCode::NOT_FOUND, "agent not found"),
        IdentityError::AgentRevoked => (StatusCode::FORBIDDEN, "agent revoked"),
        IdentityError::AgentOwnerInactive => (StatusCode::FORBIDDEN, "agent_owner_inactive"),
        IdentityError::AgentRateLimitExceeded => {
            (StatusCode::TOO_MANY_REQUESTS, "agent_rate_limit_exceeded")
        }
        IdentityError::AgentNotReady { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        IdentityError::ProtectedResourceNotFound => {
            (StatusCode::NOT_FOUND, "protected_resource_not_found")
        }
        IdentityError::DuplicateResourceUri => (StatusCode::CONFLICT, "duplicate_resource_uri"),
        IdentityError::TokenExchangeRejected { oauth_error, .. } => {
            (StatusCode::BAD_REQUEST, *oauth_error)
        }
        IdentityError::InvalidTarget { .. } => (StatusCode::BAD_REQUEST, "invalid_target"),
        IdentityError::DelegationDepthExceeded { .. } => (StatusCode::BAD_REQUEST, "invalid_grant"),
        IdentityError::EmptyScopeIntersection | IdentityError::InvalidScope { .. } => {
            (StatusCode::BAD_REQUEST, "invalid_scope")
        }
        IdentityError::ActorTokenReplayed => (StatusCode::BAD_REQUEST, "invalid_grant"),
        IdentityError::DelegationGrantNotFound => (StatusCode::NOT_FOUND, "not_found"),
        IdentityError::ToolAccessDenied { .. } => (StatusCode::FORBIDDEN, "tool_access_denied"),
        IdentityError::ToolApprovalRequired { .. } => {
            (StatusCode::FORBIDDEN, "tool_approval_required")
        }
        IdentityError::ApprovalRequestNotFound => (StatusCode::NOT_FOUND, "not_found"),
        IdentityError::ApprovalRequestNotPending { .. } => {
            (StatusCode::CONFLICT, "approval_request_not_pending")
        }
        IdentityError::ApprovalRequestExpired => (StatusCode::GONE, "approval_request_expired"),
        IdentityError::OperatorTurnTaken => (StatusCode::CONFLICT, "conflict"),
        IdentityError::NoLongerOperator => (StatusCode::FORBIDDEN, "forbidden"),
        IdentityError::AatScopeEscalation
        | IdentityError::AatChainBroken { .. }
        | IdentityError::AatRevoked
        | IdentityError::AatExpired
        | IdentityError::AatAudienceMismatch => (StatusCode::FORBIDDEN, "aat_validation_failed"),
        IdentityError::TransactionTokenReplayed => (StatusCode::CONFLICT, "txn_token_replayed"),
        IdentityError::CrossRealmPolicyNotFound => (StatusCode::NOT_FOUND, "not_found"),
        IdentityError::CrossRealmPolicyConflict => (StatusCode::CONFLICT, "already_exists"),
        IdentityError::CrossRealmCapabilityNotAllowed { .. } => {
            (StatusCode::FORBIDDEN, "cross_realm_capability_not_allowed")
        }
    }
}

pub(crate) fn credential_unavailable_response(
    err: &crate::identity::IdentityError,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let crate::identity::IdentityError::Storage(e) = err else {
        return None;
    };
    let class = crate::storage::StorageError::retry_class_of(&**e)?;
    tracing::warn!(error = %e, "credential check refused: temporarily unavailable (503)");
    Some(cluster_unavailable_response(class))
}

pub(crate) fn cluster_unavailable_response(
    class: crate::storage::RetryClass,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::protocol::error_codes::{
        CLUSTER_UNAVAILABLE, CLUSTER_WRITE_OUTCOME_UNKNOWN, DISK_FULL, REQUEST_REPEATED,
    };
    let mut status = StatusCode::SERVICE_UNAVAILABLE;
    let (error, description, code) = match class {
        crate::storage::RetryClass::Repeated => {
            status = StatusCode::CONFLICT;
            (
                "request_repeated",
                "An earlier request with this Idempotency-Key has begun its change, so this \
                 one changed nothing. Read the current state; if a part is missing, send it \
                 with a new key.",
                REQUEST_REPEATED,
            )
        }
        crate::storage::RetryClass::OutcomeUnknown => (
            "write_outcome_unknown",
            "The write may or may not have been applied. Re-read before retrying.",
            CLUSTER_WRITE_OUTCOME_UNKNOWN,
        ),
        crate::storage::RetryClass::DiskFull => (
            "disk_full",
            "The server is almost out of disk space, so nothing was written. \
             Retry after an operator has freed space.",
            DISK_FULL,
        ),
        _ => (
            "cluster_unavailable",
            "The server cannot serve this request right now and nothing was written. \
             Retry shortly.",
            CLUSTER_UNAVAILABLE,
        ),
    };
    (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
            "error_code": code,
        })),
    )
}

pub(crate) fn unread_rights_response(err: &RbacError) -> (StatusCode, Json<serde_json::Value>) {
    tracing::warn!(error = %err, "request refused: the caller's rights could not be read (503)");
    cluster_unavailable_response(crate::storage::RetryClass::Unavailable)
}

pub(crate) fn rbac_error_to_response(err: &RbacError) -> (StatusCode, Json<serde_json::Value>) {
    if let RbacError::Storage(e) = err {
        if let Some(class) = crate::storage::StorageError::retry_class_of(&**e) {
            tracing::warn!(error = %e, "request refused: temporarily unavailable (503)");
            return cluster_unavailable_response(class);
        }
    }
    let (status, code) = match err {
        RbacError::RoleNotFound | RbacError::GroupNotFound | RbacError::AssignmentNotFound => {
            (StatusCode::NOT_FOUND, "not_found")
        }
        RbacError::DuplicateRoleName | RbacError::DuplicateGroupSlug => {
            (StatusCode::CONFLICT, "already_exists")
        }
        RbacError::InvalidPermission { .. }
        | RbacError::InvalidRoleName { .. }
        | RbacError::InvalidGroupSlug { .. }
        | RbacError::AdminRoleNeedsRealmScope { .. }
        | RbacError::RoleScopeKind { .. }
        | RbacError::NotAMemberOfTheOrganization => (StatusCode::BAD_REQUEST, "invalid_request"),
        RbacError::CycleDetected { .. } => (StatusCode::BAD_REQUEST, "cycle_detected"),
        RbacError::DepthExceeded { .. }
        | RbacError::BreadthExceeded { .. }
        | RbacError::TokenSizeExceeded { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "resource_exhausted")
        }
        RbacError::BuiltInRole { .. } => (StatusCode::CONFLICT, "built_in_role"),
        RbacError::RoleArchived => (StatusCode::CONFLICT, "role_archived"),
        RbacError::OperatorTurnTaken => (StatusCode::CONFLICT, "conflict"),
        RbacError::RoleInUse { .. } => (StatusCode::CONFLICT, "role_in_use"),
        RbacError::YamlManaged { .. } | RbacError::RoleMadeByHand { .. } => {
            (StatusCode::CONFLICT, "yaml_managed")
        }
        RbacError::ReservedNamespace { .. } => (StatusCode::FORBIDDEN, "reserved_namespace"),
        RbacError::InvalidScope { .. } => (StatusCode::BAD_REQUEST, "invalid_scope"),
        RbacError::Storage(_) | RbacError::Serialization { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    (
        status,
        Json(serde_json::json!({
            "error": code,
            "error_description": err.to_string(),
        })),
    )
}
pub(crate) fn proto_to_rest_json<T: Serialize>(value: &T) -> serde_json::Value {
    match serde_json::to_value(value) {
        Ok(mut v) => {
            int64_strings_to_numbers(&mut v);
            v
        }
        Err(e) => {
            tracing::error!(error = %e, "proto serialization failed");
            serde_json::Value::Null
        }
    }
}

const PROTO_INT64_FIELDS: &[&str] = &[
    "added_at_micros",
    "assigned_at_micros",
    "created_at",
    "created_at_micros",
    "end_time",
    "event_count",
    "exp",
    "expires_at",
    "expires_in",
    "granted_at",
    "iat",
    "interval",
    "last_refreshed_at",
    "session_ttl_micros",
    "start_time",
    "timestamp",
    "updated_at",
    "updated_at_micros",
];

const PROTO_STRING_MAP: &str = "attributes";

fn int64_strings_to_numbers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (name, field) in map.iter_mut() {
                if PROTO_INT64_FIELDS.contains(&name.as_str()) {
                    let number = field.as_str().and_then(|s| s.parse::<i64>().ok());
                    if let Some(number) = number {
                        *field = number.into();
                    }
                } else if name != PROTO_STRING_MAP {
                    int64_strings_to_numbers(field);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(int64_strings_to_numbers),
        _ => {}
    }
}

async fn enforce_dpop_binding(
    proof: Option<&str>,
    state: &AppState,
    realm_id: &RealmId,
    token: &str,
    expected_jkt: &str,
    htm: &str,
    htu: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let proof = proof.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "invalid_token",
                "error_description": "DPoP proof required for cnf-bound access token",
                "error_code": crate::protocol::error_codes::TOKEN_INVALID,
            })),
        )
    })?;

    let now_secs = state.clock.now().as_secs();

    let validated =
        crate::identity::dpop::validate_dpop_proof(proof, htm, htu, now_secs, None, Some(token))
            .map_err(|e| identity_error_to_response(&e))?;

    if validated.jkt != expected_jkt {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "invalid_token",
                "error_description": "DPoP proof key does not match token cnf.jkt binding",
                "error_code": crate::protocol::error_codes::TOKEN_INVALID,
            })),
        ));
    }

    state
        .identity
        .check_and_record_dpop_jti(realm_id, &validated.jti, now_secs)
        .await
        .map_err(|e| identity_error_to_response(&e))?;

    Ok(())
}

pub(crate) async fn extract_user_auth_claims(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<
    (UserId, std::sync::Arc<crate::identity::TokenClaims>),
    (StatusCode, Json<serde_json::Value>),
> {
    user_auth_claims(headers, state, realm_id, htm, htu).await
}

pub(crate) async fn extract_first_party_user_auth(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<UserId, (StatusCode, Json<serde_json::Value>)> {
    first_party_claims(headers, state, realm_id, htm, htu)
        .await
        .map(|(user_id, _)| user_id)
}

pub(crate) async fn extract_first_party_user_sign_in(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<(UserId, crate::identity::SignedIn, uuid::Uuid), (StatusCode, Json<serde_json::Value>)>
{
    let (user_id, claims) = first_party_claims(headers, state, realm_id, htm, htu).await?;
    let refused = |e: crate::identity::IdentityError| identity_error_to_response(&e);
    let access_generation = state
        .identity
        .access_generation(realm_id, &user_id)
        .map_err(refused)?;
    let session = match claims.sid.parse::<crate::core::SessionId>() {
        Ok(sid) => {
            let open = state.identity.get_session(realm_id, &sid);
            Some(open.map_err(refused)?.ok_or_else(invalid_token)?)
        }
        Err(_) => None,
    };
    let signed_in = session.as_ref().map_or(
        crate::identity::SignedIn {
            at: crate::core::Timestamp::from_micros(0),
            proof: crate::identity::MfaProof::None,
            sign_in: crate::identity::SignInMethod::Unknown,
        },
        crate::identity::SignedIn::from,
    );
    Ok((user_id, signed_in, access_generation))
}

async fn first_party_claims(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<
    (UserId, std::sync::Arc<crate::identity::TokenClaims>),
    (StatusCode, Json<serde_json::Value>),
> {
    let (user_id, claims) = user_auth_claims(headers, state, realm_id, htm, htu).await?;
    refuse_delegated_token(&claims)?;
    if !crate::protocol::admin_auth::token_client_may_administer(&state.identity, realm_id, &claims)
        .await
        .map_err(|e| identity_error_to_response(&e))?
    {
        return Err(third_party_token_forbidden());
    }
    Ok((user_id, claims))
}

pub(crate) fn refuse_delegated_token(
    claims: &crate::identity::TokenClaims,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if claims.act.is_none() {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "forbidden",
            "error_description": "a delegated token cannot use this endpoint"
        })),
    ))
}

pub(crate) fn third_party_token_forbidden() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "forbidden",
            "error_description": "a token issued to a third-party client cannot use this endpoint"
        })),
    )
}

pub(crate) async fn extract_user_session_auth(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<
    (UserId, std::sync::Arc<crate::identity::TokenClaims>),
    (StatusCode, Json<serde_json::Value>),
> {
    let (user_id, claims) = user_auth_claims(headers, state, realm_id, htm, htu).await?;
    if claims.sid.parse::<crate::core::SessionId>().is_err() {
        return Err(invalid_token());
    }
    Ok((user_id, claims))
}

async fn user_auth_claims(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    htm: &str,
    htu: &str,
) -> Result<
    (UserId, std::sync::Arc<crate::identity::TokenClaims>),
    (StatusCode, Json<serde_json::Value>),
> {
    let Some((_, token)) = access_token(headers) else {
        return Err(invalid_token());
    };

    let claims = validate_user_token_with_dpop(headers, state, realm_id, token, htm, htu).await?;

    let sub_str = claims.sub.strip_prefix("user_").unwrap_or(&claims.sub);
    let user_id = uuid::Uuid::parse_str(sub_str)
        .map(UserId::new)
        .map_err(|_| invalid_token())?;
    Ok((user_id, claims))
}

pub(crate) async fn validate_user_token_with_dpop(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    token: &str,
    htm: &str,
    htu: &str,
) -> Result<std::sync::Arc<crate::identity::TokenClaims>, (StatusCode, Json<serde_json::Value>)> {
    let validated = state.identity.validate_token(realm_id, token);
    bound_claims(validated, headers, state, realm_id, token, htm, htu).await
}

pub(crate) async fn validate_resource_token_with_dpop(
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    token: &str,
    htm: &str,
    htu: &str,
) -> Result<std::sync::Arc<crate::identity::TokenClaims>, (StatusCode, Json<serde_json::Value>)> {
    let validated = state
        .identity
        .validate_resource_token(realm_id, token)
        .await;
    bound_claims(validated, headers, state, realm_id, token, htm, htu).await
}

async fn bound_claims(
    validated: Result<std::sync::Arc<crate::identity::TokenClaims>, crate::identity::IdentityError>,
    headers: &HeaderMap,
    state: &AppState,
    realm_id: &RealmId,
    token: &str,
    htm: &str,
    htu: &str,
) -> Result<std::sync::Arc<crate::identity::TokenClaims>, (StatusCode, Json<serde_json::Value>)> {
    let claims = validated.map_err(|e| refused_token_response(&e))?;
    check_token_scheme(headers, claims.cnf.is_some())?;

    if let Some(ref cnf) = claims.cnf {
        let proof = dpop_proof(headers).map_err(|e| identity_error_to_response(&e))?;
        enforce_dpop_binding(proof, state, realm_id, token, &cnf.jkt, htm, htu).await?;
    }

    Ok(claims)
}

fn refused_token_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    credential_unavailable_response(err).unwrap_or_else(|| {
        let (status, Json(mut body)) = invalid_token();
        if matches!(
            err,
            crate::identity::IdentityError::TokenExpired
                | crate::identity::IdentityError::TokenRevoked
        ) {
            body["error_code"] = crate::protocol::error_codes::for_identity_error(err).into();
        }
        (status, Json(body))
    })
}

pub(crate) fn invalid_token() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_code": crate::protocol::error_codes::TOKEN_INVALID,
        })),
    )
}

pub(crate) fn token_refusal(
    headers: &HeaderMap,
    (status, Json(body)): (StatusCode, Json<serde_json::Value>),
) -> Response {
    let challenge = (status == StatusCode::UNAUTHORIZED).then(|| {
        let Some((scheme, token)) = access_token(headers) else {
            return "Bearer realm=\"hearth\"".to_string();
        };
        if scheme == TokenScheme::Bearer && !claims_a_binding(token) {
            return "Bearer realm=\"hearth\", error=\"invalid_token\"".to_string();
        }
        let error = body["error"]
            .as_str()
            .filter(|error| ["invalid_dpop_proof", "use_dpop_nonce"].contains(error))
            .unwrap_or("invalid_token");
        format!("DPoP realm=\"hearth\", error=\"{error}\", algs=\"ES256 EdDSA\"")
    });
    let mut resp = (status, Json(body)).into_response();
    if let Some(value) = challenge.and_then(|c| axum::http::HeaderValue::try_from(c).ok()) {
        resp.headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, value);
    }
    resp
}

fn claims_a_binding(token: &str) -> bool {
    crate::identity::tokens::decode_claims_unverified(token).is_ok_and(|c| c.cnf.is_some())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenScheme {
    Bearer,
    Dpop,
}

fn split_access_token(authorization: &str) -> Option<(TokenScheme, &str)> {
    let (scheme, token) = authorization.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some((TokenScheme::Bearer, token))
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Some((TokenScheme::Dpop, token))
    } else {
        None
    }
}

pub(crate) fn access_token(headers: &HeaderMap) -> Option<(TokenScheme, &str)> {
    split_access_token(headers.get("authorization")?.to_str().ok()?)
}

pub(crate) fn dpop_proof(
    headers: &HeaderMap,
) -> Result<Option<&str>, crate::identity::IdentityError> {
    let mut proofs = headers.get_all("dpop").iter();
    let (Some(proof), None) = (proofs.next(), proofs.next()) else {
        return if headers.contains_key("dpop") {
            Err(crate::identity::IdentityError::InvalidDPopProof {
                reason: "more than one DPoP header".to_string(),
            })
        } else {
            Ok(None)
        };
    };
    proof
        .to_str()
        .map(Some)
        .map_err(|_| crate::identity::IdentityError::InvalidDPopProof {
            reason: "the DPoP header is not a JWT".to_string(),
        })
}

pub(crate) fn check_token_scheme(
    headers: &HeaderMap,
    bound: bool,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let description = match (access_token(headers), bound) {
        (Some((TokenScheme::Bearer, _)), true) => {
            "a DPoP-bound access token must be sent as `Authorization: DPoP`"
        }
        (Some((TokenScheme::Dpop, _)), false) => {
            "`Authorization: DPoP` needs a DPoP-bound access token"
        }
        _ => return Ok(()),
    };
    Err((
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": description,
            "error_code": crate::protocol::error_codes::TOKEN_INVALID,
        })),
    ))
}

pub(crate) fn extract_access_token(
    headers: &HeaderMap,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = headers
        .get("authorization")
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "missing authorization header"})),
            )
        })?
        .to_str()
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "invalid authorization header"})),
            )
        })?;
    split_access_token(auth_header)
        .map(|(_, token)| token.to_string())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "invalid authorization scheme"})),
            )
        })
}

pub(crate) async fn resolve_realm_by_name(
    state: &AppState,
    name: &str,
) -> Result<RealmId, axum::response::Response> {
    match state.identity.get_realm_by_name(name).await {
        Ok(Some(realm)) => Ok(realm.id().clone()),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "realm_not_found"})),
        )
            .into_response()),
        Err(e) => {
            tracing::warn!(error = %e, realm_name = %name, "realm lookup failed");
            Err(identity_error_to_response(&e).into_response())
        }
    }
}

#[cfg(test)]
mod proto_json_tests {
    use super::proto_to_rest_json;
    use crate::protocol::proto::identity::v1 as pb;

    #[test]
    fn coerces_proto_int64_field_to_json_number() {
        let resp = pb::ClientCredentialsResponse {
            access_token: "tok".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 3600,
            scope: Some("openid".to_string()),
        };
        let v = proto_to_rest_json(&resp);
        let expires = v.get("expiresIn").or_else(|| v.get("expires_in"));
        let expires = expires.expect("expires_in field present in serialized proto");
        assert!(
            expires.is_number(),
            "int64 field must be coerced to a JSON number, got: {expires:?}"
        );
        assert_eq!(expires.as_i64(), Some(3600));
    }

    #[test]
    fn preserves_large_int64_without_precision_loss() {
        let big: i64 = 9_007_199_254_740_993;
        let v = proto_to_rest_json(&serde_json::json!({ "users": [{ "exp": big.to_string() }] }));
        assert_eq!(v["users"][0]["exp"].as_i64(), Some(big));
    }

    #[test]
    fn a_string_of_digits_stays_a_string() {
        let v = proto_to_rest_json(&serde_json::json!({
            "display_name": "007",
            "attributes": { "exp": "42" },
        }));
        assert_eq!(v["display_name"].as_str(), Some("007"));
        assert_eq!(v["attributes"]["exp"].as_str(), Some("42"));
    }

    #[test]
    fn every_int64_field_of_the_protos_is_listed() {
        let protos = [
            include_str!("../../../proto/hearth/identity/v1/identity.proto"),
            include_str!("../../../proto/hearth/identity/v1/oauth.proto"),
            include_str!("../../../proto/hearth/rbac/v1/rbac.proto"),
            include_str!("../../../proto/hearth/events/v1/audit.proto"),
        ];
        let mut declared: Vec<&str> = protos
            .iter()
            .flat_map(|proto| proto.lines())
            .filter_map(|line| {
                let mut words = line
                    .split_whitespace()
                    .skip_while(|word| *word == "optional");
                matches!(words.next(), Some("int64" | "uint64")).then(|| words.next())?
            })
            .collect();
        declared.sort_unstable();
        declared.dedup();
        assert_eq!(declared, super::PROTO_INT64_FIELDS);
    }

    #[test]
    fn leaves_non_integer_strings_untouched() {
        let v = proto_to_rest_json(&serde_json::json!({
            "token": "abc123def",
            "flag": true,
            "empty": "",
        }));
        assert_eq!(v["token"].as_str(), Some("abc123def"));
        assert_eq!(v["flag"].as_bool(), Some(true));
        assert_eq!(v["empty"].as_str(), Some(""));
    }
}

#[cfg(test)]
mod rate_limit_attribution_tests {
    use super::{
        admin_rate_limit_response, export_rate_limit_response, rate_limit_body, LIMITER_ADMIN,
        LIMITER_EXPORT, LIMITER_LOGIN_IP, LIMITER_SHAPER, LIMITER_TOKEN,
    };
    use axum::http::StatusCode;
    use axum::Json;

    #[test]
    fn admin_rate_limit_body_is_tagged_admin() {
        let (status, Json(body)) = admin_rate_limit_response();
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["limiter"].as_str(), Some(LIMITER_ADMIN));
    }

    #[test]
    fn export_rate_limit_body_is_tagged_export() {
        let (status, Json(body)) = export_rate_limit_response();
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["limiter"].as_str(), Some(LIMITER_EXPORT));
        assert_eq!(body["error"].as_str(), Some("export_rate_limit_exceeded"));
    }

    #[test]
    fn token_rate_limit_body_is_tagged_token() {
        let body = rate_limit_body(LIMITER_TOKEN, "rate limit exceeded");
        assert_eq!(body["limiter"].as_str(), Some("token"));
        assert_eq!(body["error"].as_str(), Some("too_many_requests"));
    }

    #[test]
    fn ip_login_rate_limit_body_is_tagged_login_ip() {
        let body = rate_limit_body(LIMITER_LOGIN_IP, "rate limit exceeded");
        assert_eq!(body["limiter"].as_str(), Some("login_ip"));
    }

    #[test]
    fn limiter_ids_are_distinct() {
        let ids = [
            LIMITER_ADMIN,
            LIMITER_TOKEN,
            LIMITER_EXPORT,
            LIMITER_LOGIN_IP,
            LIMITER_SHAPER,
        ];
        let unique: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "limiter ids must be distinct");
        assert!(ids.iter().all(|id| !id.is_empty()));
    }
}

#[cfg(test)]
mod cluster_unavailable_tests;

#[cfg(test)]
mod internal_error_logging_tests;

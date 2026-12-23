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

    let is_admin = claims
        .permissions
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
        permissions: claims.permissions.clone(),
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
    let bound = match (access_token(headers), extract_realm_id(headers)) {
        (Some((_, token)), Ok(realm_id)) => match state.identity.validate_token(&realm_id, token) {
            Ok(claims) => {
                if let Err(refusal) = check_token_scheme(headers, claims.cnf.is_some()) {
                    return refusal.into_response();
                }
                claims.cnf.as_ref().map(|cnf| {
                    let proof = headers.get("dpop").and_then(|v| v.to_str().ok());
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

pub(crate) async fn extract_cluster_admin_auth(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<AdminAuth, (StatusCode, Json<serde_json::Value>)> {
    let auth = extract_admin_auth(headers, state).await?;
    if !auth.realm_id.as_uuid().is_nil() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "cluster admin requires system realm"})),
        ));
    }
    require_superuser(&auth, "cluster operations")?;
    Ok(auth)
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

fn check_admin_rate_limit(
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
    user_id: &UserId,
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
            actor: user_id.as_uuid().to_string(),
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
                Json(serde_json::json!({"error": "missing X-Realm-ID header"})),
            )
        })?
        .to_str()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid X-Realm-ID header"})),
            )
        })?;

    let uuid: uuid::Uuid = header_value.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "X-Realm-ID must be a valid UUID"})),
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
    (
        status,
        Json(serde_json::json!({"error": message, "error_code": error_code})),
    )
}

#[allow(clippy::too_many_lines)]
fn identity_error_status(err: &crate::identity::IdentityError) -> (StatusCode, &'static str) {
    use crate::identity::IdentityError;

    match err {
        IdentityError::RealmNotFound | IdentityError::UserNotFound => {
            (StatusCode::NOT_FOUND, "not found")
        }
        IdentityError::RealmSuspended => (StatusCode::FORBIDDEN, "realm suspended"),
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
            "this resource is managed by hearth.yaml: it cannot be deleted, and its \
             credentials and security profile cannot be changed, at runtime",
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
        IdentityError::UnsupportedGrantType => (StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        IdentityError::MfaRequired => (StatusCode::FORBIDDEN, "MFA verification required"),
        IdentityError::InvalidMfaCode => (StatusCode::UNAUTHORIZED, "invalid MFA code"),
        IdentityError::MfaNotEnabled => (StatusCode::BAD_REQUEST, "MFA not enabled"),
        IdentityError::MfaAlreadyEnabled => (StatusCode::CONFLICT, "MFA already enabled"),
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
        IdentityError::VerificationTokenInvalid => {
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
        IdentityError::MemberLimitReached => {
            (StatusCode::UNPROCESSABLE_ENTITY, "member limit reached")
        }
        IdentityError::InvitationInvalid => (StatusCode::BAD_REQUEST, "invalid invitation"),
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
        IdentityError::FederationTokenVerificationFailed => (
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
        IdentityError::Saml(ref e) => match e {
            crate::identity::federation::saml::SamlError::MetadataFetch { .. } => {
                (StatusCode::BAD_GATEWAY, "SAML metadata fetch failed")
            }
            crate::identity::federation::saml::SamlError::UnknownIdp => {
                (StatusCode::NOT_FOUND, "SAML entity not found")
            }
            _ => (StatusCode::BAD_REQUEST, "invalid SAML message"),
        },
        IdentityError::SigningError { .. }
        | IdentityError::Storage(_)
        | IdentityError::Serialization { .. }
        | IdentityError::Internal { .. }
        | IdentityError::ConfigInvalid { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        IdentityError::TokenTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "token too large"),
        IdentityError::InvalidAttribute { .. } => (StatusCode::BAD_REQUEST, "invalid attribute"),
        IdentityError::AuthMethodNotAllowed { .. } => {
            (StatusCode::FORBIDDEN, "authentication method not permitted")
        }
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
        IdentityError::AgentRateLimitExceeded => {
            (StatusCode::TOO_MANY_REQUESTS, "agent_rate_limit_exceeded")
        }
        IdentityError::AgentCredentialNotFound => {
            (StatusCode::NOT_FOUND, "agent credential not found")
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
        IdentityError::AatScopeEscalation
        | IdentityError::AatChainBroken { .. }
        | IdentityError::AatRevoked
        | IdentityError::AatExpired
        | IdentityError::AatAudienceMismatch => (StatusCode::FORBIDDEN, "aat_validation_failed"),
        IdentityError::TransactionTokenReplayed => (StatusCode::CONFLICT, "txn_token_replayed"),
        IdentityError::CrossRealmPolicyNotFound | IdentityError::SpiffeMappingNotFound => {
            (StatusCode::NOT_FOUND, "not_found")
        }
        IdentityError::CrossRealmPolicyConflict | IdentityError::SpiffeMappingConflict => {
            (StatusCode::CONFLICT, "already_exists")
        }
        IdentityError::CrossRealmCapabilityNotAllowed { .. } => {
            (StatusCode::FORBIDDEN, "cross_realm_capability_not_allowed")
        }
        IdentityError::SpiffeIdInvalid { .. } | IdentityError::SpiffeCertInvalid { .. } => {
            (StatusCode::BAD_REQUEST, "spiffe_invalid")
        }
        IdentityError::SpiffeCertExpired => (StatusCode::UNAUTHORIZED, "spiffe_cert_expired"),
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
    use crate::protocol::error_codes::{CLUSTER_UNAVAILABLE, CLUSTER_WRITE_OUTCOME_UNKNOWN};
    let (error, description, code) = match class {
        crate::storage::RetryClass::OutcomeUnknown => (
            "write_outcome_unknown",
            "The write may or may not have been applied. Re-read before retrying.",
            CLUSTER_WRITE_OUTCOME_UNKNOWN,
        ),
        _ => (
            "cluster_unavailable",
            "The server cannot serve this request right now and nothing was written. \
             Retry shortly.",
            CLUSTER_UNAVAILABLE,
        ),
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
            "error_code": code,
        })),
    )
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
        | RbacError::InvalidGroupSlug { .. } => (StatusCode::BAD_REQUEST, "invalid_request"),
        RbacError::CycleDetected { .. } => (StatusCode::BAD_REQUEST, "cycle_detected"),
        RbacError::DepthExceeded { .. }
        | RbacError::BreadthExceeded { .. }
        | RbacError::TokenSizeExceeded { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "resource_exhausted")
        }
        RbacError::RoleArchived => (StatusCode::CONFLICT, "role_archived"),
        RbacError::RoleInUse { .. } => (StatusCode::CONFLICT, "role_in_use"),
        RbacError::YamlManaged { .. } => (StatusCode::CONFLICT, "yaml_managed"),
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
    "revoked_at",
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
                "error_description": "DPoP proof required for cnf-bound access token"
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
                "error_description": "DPoP proof key does not match token cnf.jkt binding"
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
    let (user_id, claims) = user_auth_claims(headers, state, realm_id, htm, htu).await?;
    refuse_delegated_token(&claims)?;
    if !crate::protocol::admin_auth::token_client_may_administer(&state.identity, realm_id, &claims)
        .await
        .map_err(|e| identity_error_to_response(&e))?
    {
        return Err(third_party_token_forbidden());
    }
    Ok(user_id)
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
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        ));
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
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        ));
    };

    let claims = validate_user_token_with_dpop(headers, state, realm_id, token, htm, htu).await?;

    let sub_str = claims.sub.strip_prefix("user_").unwrap_or(&claims.sub);
    let user_id = uuid::Uuid::parse_str(sub_str)
        .map(UserId::new)
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "invalid_token"})),
            )
        })?;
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
        let proof = headers.get("dpop").and_then(|v| v.to_str().ok());
        enforce_dpop_binding(proof, state, realm_id, token, &cnf.jkt, htm, htu).await?;
    }

    Ok(claims)
}

fn refused_token_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    credential_unavailable_response(err).unwrap_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_token"})),
        )
    })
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
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal_error"})),
            )
                .into_response())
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
mod cluster_unavailable_tests {
    use super::{identity_error_to_response, rbac_error_to_response};
    use crate::identity::IdentityError;
    use crate::protocol::error_codes::{CLUSTER_UNAVAILABLE, CLUSTER_WRITE_OUTCOME_UNKNOWN};
    use crate::rbac::RbacError;
    use crate::storage::{ClusterUnavailableCause, StorageError};
    use axum::http::StatusCode;

    fn outage(unknown: bool) -> StorageError {
        if unknown {
            StorageError::ClusterWriteOutcomeUnknown {
                reason: "10.1.1.1".to_string(),
            }
        } else {
            StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::LeaderBusy,
                reason: "10.1.1.1".to_string(),
            }
        }
    }

    #[test]
    fn rbac_and_identity_cluster_outages_are_503_with_stable_codes() {
        for (unknown, code) in [
            (false, CLUSTER_UNAVAILABLE),
            (true, CLUSTER_WRITE_OUTCOME_UNKNOWN),
        ] {
            let (status, body) =
                rbac_error_to_response(&RbacError::Storage(Box::new(outage(unknown))));
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body.0["error_code"], code, "{}", body.0);
            assert!(!body.0.to_string().contains("10.1.1.1"), "{}", body.0);

            let (status, body) =
                identity_error_to_response(&IdentityError::Storage(Box::new(outage(unknown))));
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body.0["error_code"], code, "{}", body.0);
            assert!(!body.0.to_string().contains("10.1.1.1"), "{}", body.0);
        }
    }

    #[test]
    fn the_unavailable_description_does_not_name_a_cluster() {
        let (status, body) = crate::protocol::http::auth::cluster_unavailable_response(
            crate::storage::RetryClass::Unavailable,
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0["error_code"], CLUSTER_UNAVAILABLE, "{}", body.0);
        let description = body.0["error_description"].as_str().unwrap_or_default();
        assert!(!description.contains("cluster"), "{description}");
        assert!(description.contains("nothing was written"), "{description}");
    }

    #[test]
    fn a_refresh_that_needs_consent_again_is_invalid_grant_with_consent_required() {
        let (status, body) = identity_error_to_response(&IdentityError::RefreshConsentRequired);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0["error"], "invalid_grant", "{}", body.0);
        assert_eq!(
            body.0["error_description"], "consent_required",
            "{}",
            body.0
        );
    }

    #[test]
    fn an_organization_the_user_cannot_use_is_access_denied() {
        let (status, body) = identity_error_to_response(&IdentityError::OrganizationAccessDenied);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body.0["error"], "access_denied", "{}", body.0);
    }
}

#[cfg(test)]
mod internal_error_logging_tests {
    use super::identity_error_to_response;
    use crate::identity::IdentityError;
    use crate::storage::StorageError;
    use axum::http::StatusCode;
    use axum::Json;

    #[derive(Clone, Default)]
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture mutex").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    fn map_capturing(err: &IdentityError) -> (StatusCode, serde_json::Value, String) {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .finish();
        let (status, Json(body)) =
            tracing::subscriber::with_default(subscriber, || identity_error_to_response(err));
        let bytes = writer.0.lock().expect("capture mutex").clone();
        (status, body, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[test]
    fn a_storage_error_500_logs_its_cause_but_not_in_the_body() {
        let err = IdentityError::Storage(Box::new(StorageError::Crypto {
            reason: "SST 000007.sst DEK unwrapping failed".to_string(),
        }));
        let (status, body, logs) = map_capturing(&err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            logs.contains("ERROR") && logs.contains("DEK unwrapping failed"),
            "the cause of a 500 must be logged at ERROR: {logs:?}"
        );
        assert_eq!(
            body["error"].as_str(),
            Some("internal error"),
            "the body stays vague"
        );
        assert!(
            !body.to_string().contains("DEK"),
            "the cause must not reach the client: {body}"
        );
    }

    #[test]
    fn an_audit_failure_500_logs_its_cause() {
        let err = IdentityError::AuditFailure {
            action: "user_deleted".to_string(),
            reason: "audit chain append refused".to_string(),
        };
        let (status, _, logs) = map_capturing(&err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            logs.contains("audit chain append refused"),
            "the cause of a 500 must be logged: {logs:?}"
        );
    }

    #[test]
    fn an_email_transport_500_is_logged_without_the_address() {
        let err = IdentityError::Internal {
            reason: format!(
                "email OTP delivery failed: {}",
                crate::identity::EmailError::Transport {
                    reason: "550 5.1.1 <alice.smith+otp@example.com>: Recipient address \
                             rejected; auth token=tok_0123456789abcdefABCDEF0123456789"
                        .to_string(),
                }
            ),
        };
        let (status, _, logs) = map_capturing(&err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            logs.contains("ERROR") && logs.contains("Recipient address rejected"),
            "the cause is still logged: {logs:?}"
        );
        assert!(
            logs.contains("Internal"),
            "the error kind is logged: {logs:?}"
        );
        for leaked in ["alice", "example.com", "tok_", "0123456789abcdef"] {
            assert!(
                !logs.contains(leaked),
                "the log must not carry {leaked:?}: {logs:?}"
            );
        }
    }

    #[test]
    fn a_client_error_is_not_logged_as_an_error() {
        let (status, _, logs) = map_capturing(&IdentityError::InvalidClient);
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            logs.is_empty(),
            "a 4xx is the client's problem, not an ERROR: {logs:?}"
        );
    }
}

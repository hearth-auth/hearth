use crate::core::{
    AgentCredentialId, AgentId, ClientId, IdpId, InvitationId, OrganizationId, RealmId,
    ResourceServerId, SessionId, UserId, WebhookId,
};

const SSV_SESSION_PREFIX: &str = "ssv:sid:";

const SSV_SEQ_KEY: &str = "ssv:seq";

const SSV_DELTA_PREFIX: &str = "ssv:delta:";

const USER_ID_PREFIX: &str = "usr:id:";

const USER_EMAIL_PREFIX: &str = "usr:email:";

const CREDENTIAL_PREFIX: &str = "cred:user:";

const CREDENTIAL_HISTORY_PREFIX: &str = "cred:history:";

const OAUTH_CLIENT_PREFIX: &str = "oauth:client:";

const OAUTH_CODE_PREFIX: &str = "oauth:code:";

const REALM_ID_PREFIX: &str = "realm:id:";

const REALM_KEY_PREFIX: &str = "realm:key:";

const REALM_NAME_PREFIX: &str = "realm:name:";

const GRANT_FAMILY_PREFIX: &str = "oauth:family:";

const SESSION_GRANT_FAMILY_PREFIX: &str = "oauth:session_fam:";

const SESSION_PARENT_PREFIX: &str = "oauth:session_parent:";

const DEVICE_CODE_PREFIX: &str = "oauth:device:";

const USER_CODE_PREFIX: &str = "oauth:ucode:";

const REVOKED_JTI_PREFIX: &str = "oauth:revjti:";

const JWT_BEARER_JTI_PREFIX: &str = "oauth:jb-jti:";

const CLIENT_ASSERTION_JTI_PREFIX: &str = "oauth:ca-jti:";

const JAR_JTI_PREFIX: &str = "oauth:jar-jti:";

const OIDC_NONCE_PREFIX: &str = "oauth:nonce:";

const OAUTH_CONSENT_PREFIX: &str = "oauth:consent:";

const OAUTH_PENDING_AUTH_PREFIX: &str = "oauth:pending_auth:";

const MFA_TOTP_PREFIX: &str = "mfa:totp:";

const MFA_DEK_KEY: &str = "mfa:dek:key";

const MFA_NONCE_PREFIX: &str = "mfa:nonce:";

const WEBAUTHN_CRED_PREFIX: &str = "webauthn:cred:";

const WEBAUTHN_DISC_PREFIX: &str = "webauthn:disc:";

const MAGIC_LINK_PREFIX: &str = "magic:link:";

const EMAIL_VERIFY_PREFIX: &str = "email:verify:";

const EMAIL_RESERVED_PREFIX: &str = "email:reserved:";

const EMAIL_CHANGE_TOKEN_PREFIX: &str = "email:change:";

const PASSWORD_RESET_PREFIX: &str = "rst:token:";

const PASSWORD_RESET_WATERMARK_PREFIX: &str = "rst:wm:";

const ORG_ID_PREFIX: &str = "org:id:";

const ORG_SLUG_PREFIX: &str = "org:slug:";

const ORGM_ORG_PREFIX: &str = "orgm:org:";

const ORGM_USER_PREFIX: &str = "orgm:user:";

const ORGI_ID_PREFIX: &str = "orgi:id:";

const ORGI_TOKEN_PREFIX: &str = "orgi:token:";

const ORGI_ORG_PREFIX: &str = "orgi:org:";

const ORGI_LIST_PREFIX: &str = "orgi:list:";

const FED_IDP_PREFIX: &str = "fed:idp:";

const FED_STATE_PREFIX: &str = "fed:state:";

const FED_CONFIRM_PREFIX: &str = "fed:confirm:";

const ATTEMPT_TRACKER_PREFIX: &str = "rl:user:";

const IP_LOGIN_TRACKER_PREFIX: &str = "rl:ip-login:";

const MFA_TRACKER_PREFIX: &str = "rl:mfa:";

const MAGIC_LINK_RL_PREFIX: &str = "rl:rml:";

const PASSWORD_RESET_RL_PREFIX: &str = "rl:rpwreset:";

const REGISTRATION_EMAIL_RL_PREFIX: &str = "rl:rreg-email:";

const PROMPT_NONE_TRACKER_PREFIX: &str = "rl:prompt_none:";

const FED_EXT_PREFIX: &str = "fed:ext:";

const FED_EXT_FWD_PREFIX: &str = "fed:ext_fwd:";

const REALM_RETIRING_KEY_PREFIX: &str = "realm:retiring:";

const REALM_SAML_KEY_PREFIX: &str = "realm:saml_key:";

const REALM_ID_TOKEN_RSA_KEY_PREFIX: &str = "realm:idtoken_rsa:";

const REALM_ID_TOKEN_RSA_RETIRING_PREFIX: &str = "realm:idtoken_rsa_retiring:";

const SAML_STATE_PREFIX: &str = "saml:state:";

const SAML_ASSERTION_PREFIX: &str = "saml:asn:";

#[allow(dead_code)]
const SCIM_EXT_USER_PREFIX: &str = "scim:ext_user:";

const SCIM_EXT_USER_FWD_PREFIX: &str = "scim:ext_user_fwd:";

const SCIM_EXT_GROUP_PREFIX: &str = "scim:ext_group:";

const SCIM_EXT_GROUP_FWD_PREFIX: &str = "scim:ext_group_fwd:";

const SESSION_ID_PREFIX: &str = "ses:id:";

const CONFIG_SNAPSHOT_KEY: &str = "config:snapshot:v1";

const SESSION_USER_PREFIX: &str = "ses:user:";

const SESSION_LIVE_PREFIX: &str = "ses:live:";

const SESSION_CREATED_PREFIX: &str = "ses:ct:";

pub(crate) fn encode_user_id(user_id: &UserId) -> Vec<u8> {
    format!("{USER_ID_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_user_email(email: &str) -> Vec<u8> {
    format!("{USER_EMAIL_PREFIX}{email}").into_bytes()
}

pub(crate) fn user_email_scan_prefix() -> Vec<u8> {
    USER_EMAIL_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_user_id_value(user_id: &UserId) -> Vec<u8> {
    user_id.as_uuid().as_bytes().to_vec()
}

pub(crate) fn decode_user_id_value(bytes: &[u8]) -> Option<UserId> {
    if let Ok(uuid) = uuid::Uuid::from_slice(bytes) {
        return Some(UserId::new(uuid));
    }
    let text = std::str::from_utf8(bytes).ok()?;
    uuid::Uuid::parse_str(text).ok().map(UserId::new)
}

pub(crate) fn decode_user_record_key(key: &[u8]) -> Option<UserId> {
    let uuid = key.strip_prefix(USER_ID_PREFIX.as_bytes())?;
    let text = std::str::from_utf8(uuid).ok()?;
    uuid::Uuid::parse_str(text).ok().map(UserId::new)
}

#[allow(dead_code)]
pub(crate) fn user_id_scan_prefix() -> Vec<u8> {
    USER_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_credential_key(user_id: &UserId) -> Vec<u8> {
    format!("{CREDENTIAL_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

const DEMO_SEED_COUNT_KEY: &str = "demo:seed:count";

pub(crate) fn encode_demo_seed_count() -> Vec<u8> {
    DEMO_SEED_COUNT_KEY.as_bytes().to_vec()
}

pub(crate) fn credential_scan_prefix() -> Vec<u8> {
    CREDENTIAL_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_credential_history_key(user_id: &UserId) -> Vec<u8> {
    format!("{CREDENTIAL_HISTORY_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_session_id(session_id: &SessionId) -> Vec<u8> {
    format!("{SESSION_ID_PREFIX}{}", session_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_user_session(user_id: &UserId, session_id: &SessionId) -> Vec<u8> {
    format!(
        "{SESSION_USER_PREFIX}{}:{}",
        user_id.as_uuid(),
        session_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_user_sessions_prefix(user_id: &UserId) -> Vec<u8> {
    format!("{SESSION_USER_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn session_id_scan_prefix() -> Vec<u8> {
    SESSION_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_live_session(session_id: &SessionId) -> Vec<u8> {
    format!("{SESSION_LIVE_PREFIX}{}", session_id.as_uuid()).into_bytes()
}

pub(crate) fn live_session_scan_prefix() -> Vec<u8> {
    SESSION_LIVE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn session_record_key_of_live(live_key: &[u8]) -> Option<Vec<u8>> {
    let uuid = live_key.strip_prefix(SESSION_LIVE_PREFIX.as_bytes())?;
    let mut key = Vec::with_capacity(SESSION_ID_PREFIX.len() + uuid.len());
    key.extend_from_slice(SESSION_ID_PREFIX.as_bytes());
    key.extend_from_slice(uuid);
    Some(key)
}

pub(crate) fn live_session_key_of_record(record_key: &[u8]) -> Option<Vec<u8>> {
    let uuid = record_key.strip_prefix(SESSION_ID_PREFIX.as_bytes())?;
    let mut key = Vec::with_capacity(SESSION_LIVE_PREFIX.len() + uuid.len());
    key.extend_from_slice(SESSION_LIVE_PREFIX.as_bytes());
    key.extend_from_slice(uuid);
    Some(key)
}

pub(crate) fn session_created_scan_prefix(dir: crate::identity::search::SortDir) -> Vec<u8> {
    let dir = match dir {
        crate::identity::search::SortDir::Asc => "a",
        crate::identity::search::SortDir::Desc => "d",
    };
    format!("{SESSION_CREATED_PREFIX}{dir}:").into_bytes()
}

pub(crate) fn encode_session_created(
    session_id: &SessionId,
    created: crate::core::Timestamp,
    dir: crate::identity::search::SortDir,
) -> Vec<u8> {
    #[allow(clippy::cast_sign_loss)]
    let time = ((created.as_micros() as u64) ^ (1 << 63)).to_be_bytes();
    let mut key = session_created_scan_prefix(dir);
    let body = key.len();
    key.extend_from_slice(&time);
    key.extend_from_slice(session_id.as_uuid().as_bytes());
    if dir == crate::identity::search::SortDir::Desc {
        for byte in &mut key[body..] {
            *byte = !*byte;
        }
    }
    key
}

pub(crate) fn session_created_keys(
    session_id: &SessionId,
    created: crate::core::Timestamp,
) -> [Vec<u8>; 2] {
    [
        encode_session_created(session_id, created, crate::identity::search::SortDir::Asc),
        encode_session_created(session_id, created, crate::identity::search::SortDir::Desc),
    ]
}

pub(crate) fn session_id_of_created_key(
    key: &[u8],
    dir: crate::identity::search::SortDir,
) -> Option<SessionId> {
    let body = key.strip_prefix(session_created_scan_prefix(dir).as_slice())?;
    let id: [u8; 16] = body.get(8..)?.try_into().ok()?;
    let id = if dir == crate::identity::search::SortDir::Desc {
        id.map(|byte| !byte)
    } else {
        id
    };
    Some(SessionId::new(uuid::Uuid::from_bytes(id)))
}

#[allow(dead_code)]
pub(crate) fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    end
}

pub(crate) fn oauth_client_scan_prefix() -> Vec<u8> {
    OAUTH_CLIENT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_oauth_client(client_id: &ClientId) -> Vec<u8> {
    format!("{OAUTH_CLIENT_PREFIX}{}", client_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_oauth_code(code_hash: &str) -> Vec<u8> {
    format!("{OAUTH_CODE_PREFIX}{code_hash}").into_bytes()
}

pub(crate) fn oauth_code_scan_prefix() -> Vec<u8> {
    OAUTH_CODE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

pub(crate) const SYSTEM_REALM_NAME: &str = "system";

pub(crate) fn is_system_realm(realm_id: &RealmId) -> bool {
    *realm_id == system_realm_id()
}

pub(crate) fn encode_realm_id(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_ID_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn realm_id_scan_prefix() -> Vec<u8> {
    REALM_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_realm_name(name: &str) -> Vec<u8> {
    format!("{REALM_NAME_PREFIX}{name}").into_bytes()
}

pub(crate) fn encode_realm_signing_key(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_global_signing_key() -> Vec<u8> {
    b"sys:global:key".to_vec()
}

pub(crate) fn legacy_oidc_rsa_scan_prefix() -> Vec<u8> {
    b"sys:oidc:rsa:".to_vec()
}

pub(crate) fn encode_realm_key_epoch(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:keygen:{}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn parse_realm_key_epoch_realm(key: &[u8]) -> Option<RealmId> {
    let uuid = std::str::from_utf8(key.strip_prefix(b"realm:keygen:")?).ok()?;
    uuid::Uuid::parse_str(uuid).ok().map(RealmId::new)
}

pub(crate) fn encode_control_epoch() -> Vec<u8> {
    b"sys:control:epoch".to_vec()
}

pub(crate) fn encode_realm_retired_signing_kid(realm_id: &RealmId, key_id: &str) -> Vec<u8> {
    format!("realm:retired:{}:ed25519:{key_id}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_realm_retired_id_token_rsa_kid(realm_id: &RealmId, key_id: &str) -> Vec<u8> {
    format!("realm:retired:{}:rs256:{key_id}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_kek_enrollment_marker() -> Vec<u8> {
    b"sys:kek:enrolled".to_vec()
}

pub(crate) fn encode_realm_retiring_key(
    realm_id: &RealmId,
    deadline_secs: u64,
    key_id: &str,
) -> Vec<u8> {
    format!(
        "{REALM_RETIRING_KEY_PREFIX}{}:{:020}:{key_id}",
        realm_id.as_uuid(),
        deadline_secs
    )
    .into_bytes()
}

pub(crate) fn realm_retiring_key_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_RETIRING_KEY_PREFIX}{}:", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn realm_signing_key_scan_prefix() -> Vec<u8> {
    REALM_KEY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn realm_retiring_key_all_scan_prefix() -> Vec<u8> {
    REALM_RETIRING_KEY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn realm_saml_key_scan_prefix() -> Vec<u8> {
    REALM_SAML_KEY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn parse_retiring_key_id(key_bytes: &[u8]) -> Option<String> {
    parse_retiring_kid_after(key_bytes, REALM_RETIRING_KEY_PREFIX)
}

pub(crate) fn parse_retiring_key_deadline(key_bytes: &[u8]) -> Option<u64> {
    parse_retiring_deadline_after(key_bytes, REALM_RETIRING_KEY_PREFIX)
}

fn parse_retiring_kid_after(key_bytes: &[u8], prefix: &str) -> Option<String> {
    let key_str = std::str::from_utf8(key_bytes).ok()?;
    let after_prefix = key_str.strip_prefix(prefix)?;
    let key_id = after_prefix.get(58..)?;
    if key_id.is_empty() {
        return None;
    }
    Some(key_id.to_string())
}

fn parse_retiring_deadline_after(key_bytes: &[u8], prefix: &str) -> Option<u64> {
    let key_str = std::str::from_utf8(key_bytes).ok()?;
    let after_prefix = key_str.strip_prefix(prefix)?;
    let after_uuid = after_prefix.get(37..)?;
    let deadline_str = after_uuid.get(..20)?;
    deadline_str.parse::<u64>().ok()
}

pub(crate) fn encode_realm_id_token_rsa_key(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_ID_TOKEN_RSA_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_realm_id_token_rsa_retiring_key(
    realm_id: &RealmId,
    deadline_secs: u64,
    key_id: &str,
) -> Vec<u8> {
    format!(
        "{REALM_ID_TOKEN_RSA_RETIRING_PREFIX}{}:{:020}:{key_id}",
        realm_id.as_uuid(),
        deadline_secs
    )
    .into_bytes()
}

pub(crate) fn realm_id_token_rsa_retiring_scan_prefix(realm_id: &RealmId) -> Vec<u8> {
    format!(
        "{REALM_ID_TOKEN_RSA_RETIRING_PREFIX}{}:",
        realm_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn realm_id_token_rsa_key_scan_prefix() -> Vec<u8> {
    REALM_ID_TOKEN_RSA_KEY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn realm_id_token_rsa_retiring_all_scan_prefix() -> Vec<u8> {
    REALM_ID_TOKEN_RSA_RETIRING_PREFIX.as_bytes().to_vec()
}

pub(crate) fn parse_id_token_rsa_retiring_deadline(key_bytes: &[u8]) -> Option<u64> {
    parse_retiring_deadline_after(key_bytes, REALM_ID_TOKEN_RSA_RETIRING_PREFIX)
}

pub(crate) fn parse_id_token_rsa_retiring_key_id(key_bytes: &[u8]) -> Option<String> {
    parse_retiring_kid_after(key_bytes, REALM_ID_TOKEN_RSA_RETIRING_PREFIX)
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn is_key_material(key: &[u8]) -> bool {
    key.starts_with(REALM_KEY_PREFIX.as_bytes())
        || key.starts_with(REALM_RETIRING_KEY_PREFIX.as_bytes())
        || key.starts_with(REALM_SAML_KEY_PREFIX.as_bytes())
        || key.starts_with(REALM_ID_TOKEN_RSA_KEY_PREFIX.as_bytes())
        || key.starts_with(REALM_ID_TOKEN_RSA_RETIRING_PREFIX.as_bytes())
        || key.starts_with(b"sys:oidc:rsa:retiring:")
        || key == b"sys:global:key"
        || key == b"sys:oidc:rsa:key"
        || key == DPOP_NONCE_SECRET_KEY.as_bytes()
}

pub(crate) fn encode_grant_family(family_id: &str) -> Vec<u8> {
    format!("{GRANT_FAMILY_PREFIX}{family_id}").into_bytes()
}

pub(crate) fn grant_family_scan_prefix() -> Vec<u8> {
    GRANT_FAMILY_PREFIX.as_bytes().to_vec()
}

const GRANT_FAMILY_REVOKED_PREFIX: &str = "oauth:family-revoked:";

pub(crate) fn encode_grant_family_revoked(family_id: &str) -> Vec<u8> {
    format!("{GRANT_FAMILY_REVOKED_PREFIX}{family_id}").into_bytes()
}

pub(crate) fn encode_device_code(device_code_hash: &str) -> Vec<u8> {
    format!("{DEVICE_CODE_PREFIX}{device_code_hash}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn device_code_scan_prefix() -> Vec<u8> {
    DEVICE_CODE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_user_code(user_code: &str) -> Vec<u8> {
    format!("{USER_CODE_PREFIX}{user_code}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn user_code_scan_prefix() -> Vec<u8> {
    USER_CODE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_mfa_totp_key(user_id: &UserId) -> Vec<u8> {
    format!("{MFA_TOTP_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn mfa_totp_scan_prefix() -> Vec<u8> {
    MFA_TOTP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn mfa_dek_key() -> Vec<u8> {
    MFA_DEK_KEY.as_bytes().to_vec()
}

pub(crate) fn encode_mfa_nonce_key(nonce: &str) -> Vec<u8> {
    format!("{MFA_NONCE_PREFIX}{nonce}").into_bytes()
}

pub(crate) fn encode_webauthn_credential(user_id: &UserId, credential_id_b64: &str) -> Vec<u8> {
    format!(
        "{WEBAUTHN_CRED_PREFIX}{}:{credential_id_b64}",
        user_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_webauthn_credentials_prefix(user_id: &UserId) -> Vec<u8> {
    format!("{WEBAUTHN_CRED_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn webauthn_credential_scan_prefix() -> Vec<u8> {
    WEBAUTHN_CRED_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_webauthn_discoverable(credential_id_b64: &str) -> Vec<u8> {
    format!("{WEBAUTHN_DISC_PREFIX}{credential_id_b64}").into_bytes()
}

pub(crate) fn encode_magic_link_token(token_hash: &str) -> Vec<u8> {
    format!("{MAGIC_LINK_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn magic_link_token_scan_prefix() -> Vec<u8> {
    MAGIC_LINK_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_email_verify_token(token_hash: &str) -> Vec<u8> {
    format!("{EMAIL_VERIFY_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_email_reserved(email: &str) -> Vec<u8> {
    format!("{EMAIL_RESERVED_PREFIX}{email}").into_bytes()
}

pub(crate) fn encode_email_change_token(token_hash: &str) -> Vec<u8> {
    format!("{EMAIL_CHANGE_TOKEN_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_password_reset_token(token_hash: &str) -> Vec<u8> {
    format!("{PASSWORD_RESET_PREFIX}{token_hash}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn password_reset_scan_prefix() -> Vec<u8> {
    PASSWORD_RESET_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_password_reset_watermark(user_id: &UserId) -> Vec<u8> {
    format!(
        "{PASSWORD_RESET_WATERMARK_PREFIX}{}",
        user_id.as_uuid().as_hyphenated()
    )
    .into_bytes()
}

pub(crate) fn encode_revoked_jti(jti: &str) -> Vec<u8> {
    format!("{REVOKED_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn revoked_jti_scan_prefix() -> Vec<u8> {
    REVOKED_JTI_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_jwt_bearer_jti(jti: &str) -> Vec<u8> {
    format!("{JWT_BEARER_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn encode_client_assertion_jti(jti: &str) -> Vec<u8> {
    format!("{CLIENT_ASSERTION_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn client_assertion_jti_scan_prefix() -> Vec<u8> {
    CLIENT_ASSERTION_JTI_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_jar_jti(jti: &str) -> Vec<u8> {
    format!("{JAR_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn jar_jti_scan_prefix() -> Vec<u8> {
    JAR_JTI_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_oidc_nonce(client_id: &ClientId, nonce: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    format!(
        "{OIDC_NONCE_PREFIX}{}:{}",
        client_id.as_uuid(),
        hex::encode(Sha256::digest(nonce.as_bytes()))
    )
    .into_bytes()
}

pub(crate) fn oidc_nonce_scan_prefix() -> Vec<u8> {
    OIDC_NONCE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_consent_key(key: &crate::identity::types::ConsentKey) -> Vec<u8> {
    let org = key.org_id.as_ref().map_or_else(
        || CONSENT_ORG_KEY_REALM.to_string(),
        |o| o.as_uuid().to_string(),
    );
    let resource = key
        .resource
        .as_ref()
        .map_or(CONSENT_RESOURCE_KEY_DEFAULT, crate::core::Uri::as_str);
    let mut out = encode_consent_prefix_for_client(&key.user_id, &key.client_id);
    out.extend_from_slice(format!("{org}:{resource}").as_bytes());
    out
}

pub(crate) fn encode_consent_prefix_for_client(user_id: &UserId, client_id: &ClientId) -> Vec<u8> {
    format!(
        "{OAUTH_CONSENT_PREFIX}{}:{}:",
        user_id.as_uuid(),
        client_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_consent_prefix_for_user(user_id: &UserId) -> Vec<u8> {
    format!("{OAUTH_CONSENT_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn oauth_consent_scan_prefix() -> Vec<u8> {
    OAUTH_CONSENT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn is_oauth_consent_key(key: &str) -> bool {
    key.starts_with(OAUTH_CONSENT_PREFIX) && key.len() > OAUTH_CONSENT_PREFIX.len()
}

pub(crate) const CONSENT_ORG_KEY_REALM: &str = "_realm";

pub(crate) const CONSENT_RESOURCE_KEY_DEFAULT: &str = "_default";

pub(crate) fn encode_pending_auth_key(ticket: &str) -> Vec<u8> {
    format!("{OAUTH_PENDING_AUTH_PREFIX}{ticket}").into_bytes()
}

pub(crate) fn oauth_pending_auth_scan_prefix() -> Vec<u8> {
    OAUTH_PENDING_AUTH_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_org_id(org_id: &OrganizationId) -> Vec<u8> {
    format!("{ORG_ID_PREFIX}{}", org_id.as_uuid()).into_bytes()
}

pub(crate) fn org_id_scan_prefix() -> Vec<u8> {
    ORG_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_org_slug(slug: &str) -> Vec<u8> {
    format!("{ORG_SLUG_PREFIX}{slug}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn org_slug_scan_prefix() -> Vec<u8> {
    ORG_SLUG_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_membership_by_org(org_id: &OrganizationId, user_id: &UserId) -> Vec<u8> {
    format!(
        "{ORGM_ORG_PREFIX}{}:user:{}",
        org_id.as_uuid(),
        user_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn membership_by_org_prefix(org_id: &OrganizationId) -> Vec<u8> {
    format!("{ORGM_ORG_PREFIX}{}:", org_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_membership_by_user(user_id: &UserId, org_id: &OrganizationId) -> Vec<u8> {
    format!(
        "{ORGM_USER_PREFIX}{}:org:{}",
        user_id.as_uuid(),
        org_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn membership_by_user_prefix(user_id: &UserId) -> Vec<u8> {
    format!("{ORGM_USER_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn membership_org_scan_prefix() -> Vec<u8> {
    ORGM_ORG_PREFIX.as_bytes().to_vec()
}

#[allow(dead_code)]
pub(crate) fn membership_user_scan_prefix() -> Vec<u8> {
    ORGM_USER_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_invitation_id(invitation_id: &InvitationId) -> Vec<u8> {
    format!("{ORGI_ID_PREFIX}{}", invitation_id.as_uuid()).into_bytes()
}

pub(crate) fn invitation_id_scan_prefix() -> Vec<u8> {
    ORGI_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_invitation_token(token_hash: &str) -> Vec<u8> {
    format!("{ORGI_TOKEN_PREFIX}{token_hash}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn invitation_token_scan_prefix() -> Vec<u8> {
    ORGI_TOKEN_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_invitation_org_email(org_id: &OrganizationId, email: &str) -> Vec<u8> {
    format!("{ORGI_ORG_PREFIX}{}:email:{email}", org_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn invitation_org_prefix(org_id: &OrganizationId) -> Vec<u8> {
    format!("{ORGI_ORG_PREFIX}{}:", org_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn invitation_org_scan_prefix() -> Vec<u8> {
    ORGI_ORG_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_invitation_list(
    org_id: &OrganizationId,
    invitation_id: &InvitationId,
) -> Vec<u8> {
    format!(
        "{ORGI_LIST_PREFIX}{}:{}",
        org_id.as_uuid(),
        invitation_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn invitation_list_prefix(org_id: &OrganizationId) -> Vec<u8> {
    format!("{ORGI_LIST_PREFIX}{}:", org_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn invitation_list_scan_prefix() -> Vec<u8> {
    ORGI_LIST_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_idp_key(idp_id: &IdpId) -> Vec<u8> {
    format!("{FED_IDP_PREFIX}{}", idp_id.as_uuid()).into_bytes()
}

pub(crate) fn fed_idp_scan_prefix() -> Vec<u8> {
    FED_IDP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_state_key(state_token: &str) -> Vec<u8> {
    format!("{FED_STATE_PREFIX}{state_token}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn fed_state_scan_prefix() -> Vec<u8> {
    FED_STATE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_confirm_key(ticket: &str) -> Vec<u8> {
    format!("{FED_CONFIRM_PREFIX}{ticket}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn fed_confirm_scan_prefix() -> Vec<u8> {
    FED_CONFIRM_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_ext_key(idp_id: &IdpId, external_sub: &str) -> Vec<u8> {
    format!("{FED_EXT_PREFIX}{}:{external_sub}", idp_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_federation_ext_prefix_for_idp(idp_id: &IdpId) -> Vec<u8> {
    format!("{FED_EXT_PREFIX}{}:", idp_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn fed_ext_scan_prefix() -> Vec<u8> {
    FED_EXT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_ext_fwd_key(user_id: &UserId, idp_id: &IdpId) -> Vec<u8> {
    format!(
        "{FED_EXT_FWD_PREFIX}{}:{}",
        user_id.as_uuid(),
        idp_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_federation_ext_fwd_prefix_for_user(user_id: &UserId) -> Vec<u8> {
    format!("{FED_EXT_FWD_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn fed_ext_fwd_scan_prefix() -> Vec<u8> {
    FED_EXT_FWD_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_federation_ext_fwd(key: &[u8]) -> Option<(UserId, IdpId)> {
    let text = std::str::from_utf8(key).ok()?;
    let rest = text.strip_prefix(FED_EXT_FWD_PREFIX)?;
    let (user_str, idp_str) = rest.split_once(':')?;
    let user = uuid::Uuid::parse_str(user_str).ok()?;
    let idp = uuid::Uuid::parse_str(idp_str).ok()?;
    Some((UserId::new(user), IdpId::new(idp)))
}

pub(crate) fn encode_scim_ext_user_key(external_id: &str) -> Vec<u8> {
    format!("{SCIM_EXT_USER_PREFIX}{external_id}").into_bytes()
}

pub(crate) fn scim_ext_user_scan_prefix() -> Vec<u8> {
    SCIM_EXT_USER_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_scim_ext_user_external_id(key: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(key).ok()?;
    let id = text.strip_prefix(SCIM_EXT_USER_PREFIX)?;
    if id.is_empty() {
        return None;
    }
    Some(id.to_string())
}

pub(crate) fn encode_scim_ext_user_fwd_key(user_id: &UserId) -> Vec<u8> {
    format!("{SCIM_EXT_USER_FWD_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn scim_ext_user_fwd_scan_prefix() -> Vec<u8> {
    SCIM_EXT_USER_FWD_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_scim_ext_group_key(external_id: &str) -> Vec<u8> {
    format!("{SCIM_EXT_GROUP_PREFIX}{external_id}").into_bytes()
}

pub(crate) fn scim_ext_group_scan_prefix() -> Vec<u8> {
    SCIM_EXT_GROUP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_scim_ext_group_external_id(key: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(key).ok()?;
    let id = text.strip_prefix(SCIM_EXT_GROUP_PREFIX)?;
    if id.is_empty() {
        return None;
    }
    Some(id.to_string())
}

pub(crate) fn encode_scim_ext_group_fwd_key(org_id: &OrganizationId) -> Vec<u8> {
    format!("{SCIM_EXT_GROUP_FWD_PREFIX}{}", org_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn scim_ext_group_fwd_scan_prefix() -> Vec<u8> {
    SCIM_EXT_GROUP_FWD_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_realm_saml_key(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_SAML_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_saml_state_key(state_token: &str) -> Vec<u8> {
    format!("{SAML_STATE_PREFIX}{state_token}").into_bytes()
}

pub(crate) fn saml_state_scan_prefix() -> Vec<u8> {
    SAML_STATE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_saml_assertion_id(idp_id: &IdpId, assertion_id: &str) -> Vec<u8> {
    format!("{SAML_ASSERTION_PREFIX}{}:{assertion_id}", idp_id.as_uuid()).into_bytes()
}

#[allow(dead_code)]
pub(crate) fn encode_saml_assertion_prefix_for_idp(idp_id: &IdpId) -> Vec<u8> {
    format!("{SAML_ASSERTION_PREFIX}{}:", idp_id.as_uuid()).into_bytes()
}

pub(crate) fn saml_assertion_scan_prefix() -> Vec<u8> {
    SAML_ASSERTION_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_session_grant_family(session_id: &SessionId, family_id: &str) -> Vec<u8> {
    format!(
        "{SESSION_GRANT_FAMILY_PREFIX}{}:{family_id}",
        session_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn encode_session_grant_family_prefix(session_id: &SessionId) -> Vec<u8> {
    format!("{SESSION_GRANT_FAMILY_PREFIX}{}:", session_id.as_uuid()).into_bytes()
}

pub(crate) fn session_grant_family_scan_prefix() -> Vec<u8> {
    SESSION_GRANT_FAMILY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_session_parent(token_session_id: &SessionId) -> Vec<u8> {
    format!("{SESSION_PARENT_PREFIX}{}", token_session_id.as_uuid()).into_bytes()
}

pub(crate) fn session_parent_scan_prefix() -> Vec<u8> {
    SESSION_PARENT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_session_parent_key(key: &[u8]) -> Option<SessionId> {
    let rest = key.strip_prefix(SESSION_PARENT_PREFIX.as_bytes())?;
    let uuid = uuid::Uuid::parse_str(std::str::from_utf8(rest).ok()?).ok()?;
    Some(SessionId::new(uuid))
}

pub(crate) fn decode_session_grant_family_id(key: &[u8]) -> Option<&str> {
    let rest = key.strip_prefix(SESSION_GRANT_FAMILY_PREFIX.as_bytes())?;
    let rest = std::str::from_utf8(rest).ok()?;
    let (_session, family_id) = rest.split_once(':')?;
    if family_id.is_empty() {
        return None;
    }
    Some(family_id)
}

const WEBHOOK_ID_PREFIX: &str = "wh:id:";

pub(crate) fn encode_webhook_id(webhook_id: &WebhookId) -> Vec<u8> {
    format!("{WEBHOOK_ID_PREFIX}{}", webhook_id.as_uuid()).into_bytes()
}

pub(crate) fn webhook_id_scan_prefix() -> Vec<u8> {
    WEBHOOK_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn config_snapshot_key() -> Vec<u8> {
    CONFIG_SNAPSHOT_KEY.as_bytes().to_vec()
}

const CONFIG_ORPHAN_PREFIX: &str = "config:orphan:";

pub(crate) fn config_orphan_key(slug: &str) -> Vec<u8> {
    format!("{CONFIG_ORPHAN_PREFIX}{slug}").into_bytes()
}

pub(crate) fn config_orphan_scan_prefix() -> Vec<u8> {
    CONFIG_ORPHAN_PREFIX.as_bytes().to_vec()
}

const CONFIG_MIGRATION_PROGRESS_PREFIX: &str = "config:migration:progress:";

pub(crate) fn config_migration_progress_key(source_slug: &str, user_id: &UserId) -> Vec<u8> {
    format!(
        "{CONFIG_MIGRATION_PROGRESS_PREFIX}{source_slug}:{}",
        user_id.as_uuid()
    )
    .into_bytes()
}

#[allow(dead_code)]
pub(crate) fn config_migration_progress_prefix(source_slug: &str) -> Vec<u8> {
    format!("{CONFIG_MIGRATION_PROGRESS_PREFIX}{source_slug}:").into_bytes()
}

pub(crate) fn config_migration_completed_key(source_slug: &str) -> Vec<u8> {
    format!("config:migration:completed:{source_slug}").into_bytes()
}

const CONFIG_MIGRATION_HISTORY_PREFIX: &str = "config:migration:hist:";

pub(crate) fn config_migration_history_key(source_slug: &str) -> Vec<u8> {
    format!("{CONFIG_MIGRATION_HISTORY_PREFIX}{source_slug}").into_bytes()
}

pub(crate) fn config_migration_history_scan_prefix() -> Vec<u8> {
    CONFIG_MIGRATION_HISTORY_PREFIX.as_bytes().to_vec()
}

const AGENT_ID_PREFIX: &str = "agt:id:";

const AGENT_OWNER_PREFIX: &str = "agt:owner:";

pub(crate) fn encode_agent_id(agent_id: &AgentId) -> Vec<u8> {
    format!("{AGENT_ID_PREFIX}{}", agent_id.as_uuid()).into_bytes()
}

pub(crate) fn agent_id_scan_prefix() -> Vec<u8> {
    AGENT_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_agent_owner_index(
    owner_tag: &str,
    owner_uuid: &str,
    agent_id: &AgentId,
) -> Vec<u8> {
    format!(
        "{AGENT_OWNER_PREFIX}{owner_tag}:{owner_uuid}:{}",
        agent_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn agent_owner_scan_prefix(owner_tag: &str, owner_uuid: &str) -> Vec<u8> {
    format!("{AGENT_OWNER_PREFIX}{owner_tag}:{owner_uuid}:").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn agent_owner_global_scan_prefix() -> Vec<u8> {
    AGENT_OWNER_PREFIX.as_bytes().to_vec()
}

const AGENT_CRED_PREFIX: &str = "agt:cred:";

pub(crate) fn encode_agent_credential(agent_id: &AgentId, cred_id: &AgentCredentialId) -> Vec<u8> {
    format!(
        "{AGENT_CRED_PREFIX}{}:{}",
        agent_id.as_uuid(),
        cred_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn agent_credential_scan_prefix(agent_id: &AgentId) -> Vec<u8> {
    format!("{AGENT_CRED_PREFIX}{}:", agent_id.as_uuid()).into_bytes()
}

const DPOP_JTI_PREFIX: &str = "agt:dpop:jti:";

const DPOP_NONCE_SECRET_KEY: &str = "agt:dpop:nonce-secret";

pub(crate) fn encode_dpop_jti(jti: &str) -> Vec<u8> {
    format!("{DPOP_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn dpop_jti_scan_prefix() -> Vec<u8> {
    DPOP_JTI_PREFIX.as_bytes().to_vec()
}

pub(crate) fn dpop_nonce_secret_key() -> Vec<u8> {
    DPOP_NONCE_SECRET_KEY.as_bytes().to_vec()
}

const DPOP_BLOCKED_JKT_PREFIX: &str = "agt:dpop:block:jkt:";

pub(crate) fn encode_blocked_dpop_jkt(jkt: &str) -> Vec<u8> {
    format!("{DPOP_BLOCKED_JKT_PREFIX}{jkt}").into_bytes()
}

pub(crate) fn blocked_dpop_jkt_scan_prefix() -> Vec<u8> {
    DPOP_BLOCKED_JKT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_attempt_tracker(user_id: &UserId) -> Vec<u8> {
    format!("{ATTEMPT_TRACKER_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn attempt_tracker_scan_prefix() -> Vec<u8> {
    ATTEMPT_TRACKER_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_ip_login_tracker(ip: &str) -> Vec<u8> {
    format!("{IP_LOGIN_TRACKER_PREFIX}{ip}").into_bytes()
}

pub(crate) fn ip_login_tracker_scan_prefix() -> Vec<u8> {
    IP_LOGIN_TRACKER_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_mfa_tracker(user_id: &UserId) -> Vec<u8> {
    format!("{MFA_TRACKER_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn mfa_tracker_scan_prefix() -> Vec<u8> {
    MFA_TRACKER_PREFIX.as_bytes().to_vec()
}

pub(crate) fn hash_rate_limit_email(email: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(email.as_bytes()))
}

pub(crate) fn encode_magic_link_rl_tracker(email: &str) -> Vec<u8> {
    format!("{MAGIC_LINK_RL_PREFIX}{}", hash_rate_limit_email(email)).into_bytes()
}

pub(crate) fn magic_link_rl_scan_prefix() -> Vec<u8> {
    MAGIC_LINK_RL_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_password_reset_rl_tracker(email: &str) -> Vec<u8> {
    format!("{PASSWORD_RESET_RL_PREFIX}{}", hash_rate_limit_email(email)).into_bytes()
}

pub(crate) fn password_reset_rl_scan_prefix() -> Vec<u8> {
    PASSWORD_RESET_RL_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_registration_email_rl_tracker(email: &str) -> Vec<u8> {
    format!(
        "{REGISTRATION_EMAIL_RL_PREFIX}{}",
        hash_rate_limit_email(email)
    )
    .into_bytes()
}

pub(crate) fn registration_email_rl_scan_prefix() -> Vec<u8> {
    REGISTRATION_EMAIL_RL_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_prompt_none_tracker(user_id: &UserId) -> Vec<u8> {
    format!("{PROMPT_NONE_TRACKER_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

const EMAIL_PENDING_OTP_PREFIX: &str = "email:pending_otp:";

const EMAIL_RESEND_COUNT_PREFIX: &str = "email:resend_count:";

pub(crate) fn encode_email_resend_count(address_hash8: &str) -> Vec<u8> {
    format!("{EMAIL_RESEND_COUNT_PREFIX}{address_hash8}").into_bytes()
}

pub(crate) fn encode_email_pending_otp(nonce: &str) -> Vec<u8> {
    format!("{EMAIL_PENDING_OTP_PREFIX}{nonce}").into_bytes()
}

const PAR_PREFIX: &str = "oauth:par:";

pub(crate) fn encode_par_request(request_uri_id: &str) -> Vec<u8> {
    format!("{PAR_PREFIX}{request_uri_id}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn par_scan_prefix() -> Vec<u8> {
    PAR_PREFIX.as_bytes().to_vec()
}

const CONSUMED_PREFIX: &str = "consumed:";

fn encode_consumed(kind: &str, id: &str) -> Vec<u8> {
    format!("{CONSUMED_PREFIX}{kind}:{id}").into_bytes()
}

pub(crate) fn encode_consumed_par(request_uri_id: &str) -> Vec<u8> {
    encode_consumed("par", request_uri_id)
}

pub(crate) fn encode_consumed_code(code_hash: &str) -> Vec<u8> {
    encode_consumed("code", code_hash)
}

pub(crate) fn encode_consumed_code_reuse(code_hash: &str) -> Vec<u8> {
    encode_consumed("codereuse", code_hash)
}

pub(crate) fn encode_consumed_device_code(device_code_hash: &str) -> Vec<u8> {
    encode_consumed("device", device_code_hash)
}

pub(crate) fn encode_consumed_magic_link(token_hash: &str) -> Vec<u8> {
    encode_consumed("magic", token_hash)
}

pub(crate) fn encode_consumed_password_reset(token_hash: &str) -> Vec<u8> {
    encode_consumed("reset", token_hash)
}

pub(crate) fn encode_consumed_email_verify(token_hash: &str) -> Vec<u8> {
    encode_consumed("verify", token_hash)
}

pub(crate) fn encode_consumed_refresh(refresh_hash: &str) -> Vec<u8> {
    encode_consumed("refresh", refresh_hash)
}

pub(crate) fn encode_consumed_saml_state(token_hash: &str) -> Vec<u8> {
    encode_consumed("saml-state", token_hash)
}

pub(crate) fn encode_consumed_federation_state(token_hash: &str) -> Vec<u8> {
    encode_consumed("fed-state", token_hash)
}

pub(crate) fn encode_consumed_confirm_link(ticket_hash: &str) -> Vec<u8> {
    encode_consumed("fed-confirm", ticket_hash)
}

pub(crate) fn encode_consumed_pending_auth(ticket_hash: &str) -> Vec<u8> {
    encode_consumed("pending-auth", ticket_hash)
}

pub(crate) fn encode_consumed_approval(request_id: &str) -> Vec<u8> {
    encode_consumed("approval", request_id)
}

pub(crate) fn encode_consumed_txn(jti: &str) -> Vec<u8> {
    encode_consumed("txn", jti)
}

pub(crate) fn encode_consumed_otp(channel: &str, nonce: &str) -> Vec<u8> {
    encode_consumed("otp", &format!("{channel}:{nonce}"))
}

pub(crate) fn encode_consumed_totp_step(user_id: &UserId, step: u64) -> Vec<u8> {
    encode_consumed("totp", &format!("{}:{step}", user_id.as_uuid()))
}

pub(crate) fn encode_consumed_recovery_code(user_id: &UserId, stored_hash_digest: &str) -> Vec<u8> {
    encode_consumed(
        "recovery",
        &format!("{}:{stored_hash_digest}", user_id.as_uuid()),
    )
}

pub(crate) fn encode_consumed_email_change(token_hash: &str) -> Vec<u8> {
    encode_consumed("email-change", token_hash)
}

pub(crate) fn encode_consumed_device_decision(device_code_hash: &str) -> Vec<u8> {
    encode_consumed("device-decision", device_code_hash)
}

pub(crate) fn encode_consumed_invitation(invitation_id: &InvitationId) -> Vec<u8> {
    encode_consumed("invitation", &invitation_id.as_uuid().to_string())
}

pub(crate) fn encode_guess_slot_prefix(kind: &str, id: &str) -> Vec<u8> {
    encode_consumed("guess", &format!("{kind}:{id}:"))
}

pub(crate) fn encode_consumed_ra_password(token_hash: &str) -> Vec<u8> {
    encode_consumed("ra-password", token_hash)
}

pub(crate) fn encode_consumed_ra_flow(flow_hash: &str) -> Vec<u8> {
    encode_consumed("ra-flow", flow_hash)
}

pub(crate) fn encode_ra_generation(user_id: &UserId) -> Vec<u8> {
    format!("ra:gen:{}", user_id.as_uuid()).into_bytes()
}

pub(crate) const RA_CONSUMED_KINDS: [&str; 2] = ["ra-flow", "ra-password"];

pub(crate) fn consumed_ra_scan_prefix(kind: &str) -> Vec<u8> {
    format!("{CONSUMED_PREFIX}{kind}:").into_bytes()
}

pub(crate) fn encode_consumed_ra(kind: &str, hash: &str) -> Vec<u8> {
    encode_consumed(kind, hash)
}

pub(crate) fn ra_generation_scan_prefix() -> Vec<u8> {
    b"ra:gen:".to_vec()
}

pub(crate) fn consumed_marker_scan_prefix() -> Vec<u8> {
    CONSUMED_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_ssv_session(session_id: &SessionId) -> Vec<u8> {
    format!("{SSV_SESSION_PREFIX}{}", session_id.as_uuid()).into_bytes()
}

pub(crate) fn ssv_seq_key() -> Vec<u8> {
    SSV_SEQ_KEY.as_bytes().to_vec()
}

pub(crate) fn encode_ssv_delta(seq: u64) -> Vec<u8> {
    format!("{SSV_DELTA_PREFIX}{seq:020}").into_bytes()
}

pub(crate) fn encode_ssv_session_prefix() -> Vec<u8> {
    SSV_SESSION_PREFIX.as_bytes().to_vec()
}

pub(crate) fn ssv_delta_scan_prefix() -> Vec<u8> {
    SSV_DELTA_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_realm_slug_reservation(slug: &str) -> Vec<u8> {
    let mut k = b"slug:realm:".to_vec();
    k.extend_from_slice(slug.as_bytes());
    k
}

pub(crate) fn encode_org_slug_reservation(realm_id: &RealmId, slug: &str) -> Vec<u8> {
    let mut k = b"slug:org:".to_vec();
    k.extend_from_slice(realm_id.as_uuid().as_bytes());
    k.push(b':');
    k.extend_from_slice(slug.as_bytes());
    k
}

const RESOURCE_SERVER_ID_PREFIX: &str = "rs:id:";

const RESOURCE_SERVER_URI_PREFIX: &str = "rs:uri:";

pub(crate) fn encode_resource_server_id(id: &ResourceServerId) -> Vec<u8> {
    format!("{RESOURCE_SERVER_ID_PREFIX}{}", id.as_uuid()).into_bytes()
}

pub(crate) fn resource_server_scan_prefix() -> Vec<u8> {
    RESOURCE_SERVER_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_resource_server_uri_index(uri: &str) -> Vec<u8> {
    use ring::digest;
    let hash = digest::digest(&digest::SHA256, uri.as_bytes());
    let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("{RESOURCE_SERVER_URI_PREFIX}{hex}").into_bytes()
}

const ACTOR_JTI_PREFIX: &str = "agt:actor:jti:";

pub(crate) fn encode_actor_jti(jti: &str) -> Vec<u8> {
    format!("{ACTOR_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn actor_jti_scan_prefix() -> Vec<u8> {
    ACTOR_JTI_PREFIX.as_bytes().to_vec()
}

const DELEGATION_GRANT_PREFIX: &str = "dgrant:id:";
const DELEGATION_GRANT_USER_PREFIX: &str = "dgrant:user:";
const DELEGATION_GRANT_PARENT_PREFIX: &str = "dgrant:parent:";

pub(crate) fn encode_delegation_grant(delegation_id: &str) -> Vec<u8> {
    format!("{DELEGATION_GRANT_PREFIX}{delegation_id}").into_bytes()
}

pub(crate) fn encode_delegation_grant_user_index(user_sub: &str, delegation_id: &str) -> Vec<u8> {
    format!("{DELEGATION_GRANT_USER_PREFIX}{user_sub}:{delegation_id}").into_bytes()
}

pub(crate) fn delegation_grant_user_prefix(user_sub: &str) -> Vec<u8> {
    format!("{DELEGATION_GRANT_USER_PREFIX}{user_sub}:").into_bytes()
}

pub(crate) fn encode_delegation_grant_parent_index(
    parent_jti: &str,
    delegation_id: &str,
) -> Vec<u8> {
    format!("{DELEGATION_GRANT_PARENT_PREFIX}{parent_jti}:{delegation_id}").into_bytes()
}

pub(crate) fn delegation_grant_parent_prefix(parent_jti: &str) -> Vec<u8> {
    format!("{DELEGATION_GRANT_PARENT_PREFIX}{parent_jti}:").into_bytes()
}

pub(crate) fn delegation_grant_parent_scan_prefix() -> Vec<u8> {
    DELEGATION_GRANT_PARENT_PREFIX.as_bytes().to_vec()
}

const APPROVAL_REQUEST_ID_PREFIX: &str = "appreq:id:";
const APPROVAL_REQUEST_LIST_PREFIX: &str = "appreq:list:";
const APPROVAL_REQUEST_PENDING_PREFIX: &str = "appreq:pending:";

pub(crate) fn encode_approval_request_id(request_id: &str) -> Vec<u8> {
    format!("{APPROVAL_REQUEST_ID_PREFIX}{request_id}").into_bytes()
}
pub(crate) fn encode_approval_request_list(request_id: &str) -> Vec<u8> {
    format!("{APPROVAL_REQUEST_LIST_PREFIX}{request_id}").into_bytes()
}
pub(crate) fn approval_request_list_scan_prefix() -> Vec<u8> {
    APPROVAL_REQUEST_LIST_PREFIX.as_bytes().to_vec()
}
pub(crate) fn encode_approval_request_pending(request_id: &str) -> Vec<u8> {
    format!("{APPROVAL_REQUEST_PENDING_PREFIX}{request_id}").into_bytes()
}
pub(crate) fn approval_request_pending_scan_prefix() -> Vec<u8> {
    APPROVAL_REQUEST_PENDING_PREFIX.as_bytes().to_vec()
}

const CAPABILITY_JTI_PREFIX: &str = "appreq:cap-jti:";

pub(crate) fn encode_capability_jti(jti: &str) -> Vec<u8> {
    format!("{CAPABILITY_JTI_PREFIX}{jti}").into_bytes()
}

const APPROVAL_WEBHOOK_OUTBOX_PREFIX: &str = "appreq:outbox:";

pub(crate) fn encode_approval_webhook_outbox(request_id: &str) -> Vec<u8> {
    format!("{APPROVAL_WEBHOOK_OUTBOX_PREFIX}{request_id}").into_bytes()
}

#[allow(dead_code)]
pub(crate) fn approval_webhook_outbox_scan_prefix() -> Vec<u8> {
    APPROVAL_WEBHOOK_OUTBOX_PREFIX.as_bytes().to_vec()
}

const AAT_REVOKED_JTI_PREFIX: &str = "aat:rev:";

pub(crate) fn encode_aat_revoked_jti(jti: &str) -> Vec<u8> {
    format!("{AAT_REVOKED_JTI_PREFIX}{jti}").into_bytes()
}

pub(crate) fn aat_revoked_jti_scan_prefix() -> Vec<u8> {
    AAT_REVOKED_JTI_PREFIX.as_bytes().to_vec()
}

const AAT_RECORD_PREFIX: &str = "aat:rec:";

pub(crate) fn encode_aat_record(jti: &str) -> Vec<u8> {
    format!("{AAT_RECORD_PREFIX}{jti}").into_bytes()
}

pub(crate) fn aat_record_scan_prefix() -> Vec<u8> {
    AAT_RECORD_PREFIX.as_bytes().to_vec()
}

const TXN_TOKEN_USED_PREFIX: &str = "txn:used:";

pub(crate) fn encode_txn_token_used(txn_id: &str) -> Vec<u8> {
    format!("{TXN_TOKEN_USED_PREFIX}{txn_id}").into_bytes()
}

const CROSS_REALM_POLICY_PREFIX: &str = "xrealm:pol:";

const CROSS_REALM_FROM_INDEX_PREFIX: &str = "xrealm:from:";

pub(crate) fn encode_cross_realm_policy(policy_id: &str) -> Vec<u8> {
    format!("{CROSS_REALM_POLICY_PREFIX}{policy_id}").into_bytes()
}

pub(crate) fn encode_cross_realm_from_index(
    source_realm_id: &crate::core::RealmId,
    policy_id: &str,
) -> Vec<u8> {
    format!(
        "{CROSS_REALM_FROM_INDEX_PREFIX}{}:{policy_id}",
        source_realm_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn cross_realm_from_scan_prefix(source_realm_id: &crate::core::RealmId) -> Vec<u8> {
    format!(
        "{CROSS_REALM_FROM_INDEX_PREFIX}{}:",
        source_realm_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn cross_realm_policy_scan_prefix() -> Vec<u8> {
    CROSS_REALM_POLICY_PREFIX.as_bytes().to_vec()
}

const SPIFFE_MAPPING_PREFIX: &str = "spiffe:map:";

const SPIFFE_AGENT_INDEX_PREFIX: &str = "spiffe:agt:";

pub(crate) fn encode_spiffe_mapping(spiffe_id: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(spiffe_id.as_bytes());
    let hex = hex::encode(hash);
    format!("{SPIFFE_MAPPING_PREFIX}{hex}").into_bytes()
}

pub(crate) fn encode_spiffe_agent_index(agent_id: &crate::core::AgentId) -> Vec<u8> {
    format!("{SPIFFE_AGENT_INDEX_PREFIX}{}", agent_id.as_uuid()).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{ClientId, IdpId, InvitationId, OrganizationId, RealmId, SessionId};
    use uuid::Uuid;

    #[test]
    fn the_user_record_prefix_is_the_one_the_storage_engine_counts() {
        assert_eq!(
            USER_ID_PREFIX.as_bytes(),
            crate::core::USER_RECORD_KEY_PREFIX
        );
        assert!(crate::core::COUNTED_KEY_PREFIXES.contains(&USER_ID_PREFIX.as_bytes()));
    }

    #[test]
    fn the_live_session_prefix_is_the_one_the_storage_engine_counts() {
        assert_eq!(
            SESSION_LIVE_PREFIX.as_bytes(),
            crate::core::LIVE_SESSION_KEY_PREFIX
        );
        assert!(crate::core::COUNTED_KEY_PREFIXES.contains(&SESSION_LIVE_PREFIX.as_bytes()));
    }

    #[test]
    fn a_live_session_key_and_its_record_key_map_to_each_other() {
        let session_id = SessionId::new(Uuid::new_v4());
        let live = encode_live_session(&session_id);
        let record = encode_session_id(&session_id);
        assert!(live.starts_with(&live_session_scan_prefix()));
        assert_eq!(session_record_key_of_live(&live), Some(record.clone()));
        assert_eq!(live_session_key_of_record(&record), Some(live.clone()));
        assert_eq!(session_record_key_of_live(&record), None);
        assert_eq!(live_session_key_of_record(&live), None);
    }

    #[test]
    fn encode_user_id_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(uuid);
        let key = encode_user_id(&user_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "usr:id:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn encode_user_email_format() {
        let key = encode_user_email("alice@example.com");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "usr:email:alice@example.com");
    }

    #[test]
    fn user_id_value_round_trips_canonically() {
        let user_id = UserId::generate();
        let encoded = encode_user_id_value(&user_id);
        assert_eq!(encoded.len(), 16, "canonical form is 16 raw UUID bytes");
        assert_eq!(
            decode_user_id_value(&encoded).expect("decodes"),
            user_id,
            "canonical encoding must round-trip"
        );
    }

    #[test]
    fn user_id_value_heals_legacy_string_form() {
        let user_id = UserId::generate();
        let legacy = user_id.as_uuid().to_string().into_bytes();
        assert_eq!(legacy.len(), 36);
        assert_eq!(
            decode_user_id_value(&legacy).expect("decodes"),
            user_id,
            "index entries from the mixed-format window must still resolve"
        );
    }

    #[test]
    fn user_id_value_rejects_garbage() {
        assert!(decode_user_id_value(b"not-a-uuid").is_none());
        assert!(decode_user_id_value(&[0xff, 0xfe, 0xfd]).is_none());
        assert!(decode_user_id_value(b"").is_none());
    }

    #[test]
    fn user_id_scan_prefix_format() {
        let prefix = user_id_scan_prefix();
        let prefix_str = std::str::from_utf8(&prefix).expect("utf8");
        assert_eq!(prefix_str, "usr:id:");
    }

    #[test]
    fn user_id_key_starts_with_scan_prefix() {
        let user_id = UserId::generate();
        let key = encode_user_id(&user_id);
        let prefix = user_id_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn prefix_end_increments_last_byte() {
        let prefix = user_id_scan_prefix();
        let end = prefix_end(&prefix);
        assert_eq!(end.last(), Some(&0x3B));
        assert!(end > prefix);
    }

    #[test]
    fn prefix_end_empty() {
        let end = prefix_end(b"");
        assert_eq!(end, [] as [u8; 0]);
    }

    #[test]
    fn encode_credential_key_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(uuid);
        let key = encode_credential_key(&user_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "cred:user:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn different_users_produce_different_keys() {
        let id1 = UserId::generate();
        let id2 = UserId::generate();
        let key1 = encode_user_id(&id1);
        let key2 = encode_user_id(&id2);
        assert_ne!(key1, key2);
    }

    #[test]
    fn different_emails_produce_different_keys() {
        let key1 = encode_user_email("alice@example.com");
        let key2 = encode_user_email("bob@example.com");
        assert_ne!(key1, key2);
    }

    #[test]
    fn rate_limit_email_keys_are_hashed_and_distinct() {
        let alice = "alice@example.com";
        let bob = "bob@example.com";
        for (a, b) in [
            (
                encode_magic_link_rl_tracker(alice),
                encode_magic_link_rl_tracker(bob),
            ),
            (
                encode_password_reset_rl_tracker(alice),
                encode_password_reset_rl_tracker(bob),
            ),
            (
                encode_registration_email_rl_tracker(alice),
                encode_registration_email_rl_tracker(bob),
            ),
        ] {
            let a_str = std::str::from_utf8(&a).expect("utf8");
            assert!(!a_str.contains(alice), "key carries the address: {a_str}");
            assert!(
                !a_str.contains("alice"),
                "key carries the local part: {a_str}"
            );
            assert_ne!(a, b, "two addresses must not share a bucket");
        }
        assert_eq!(
            encode_magic_link_rl_tracker(alice),
            encode_magic_link_rl_tracker(alice),
            "the digest must be stable across calls"
        );
    }

    #[test]
    fn encode_session_id_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let session_id = SessionId::new(uuid);
        let key = encode_session_id(&session_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "ses:id:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn encode_user_session_format() {
        let user_uuid =
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let session_uuid =
            Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(user_uuid);
        let session_id = SessionId::new(session_uuid);
        let key = encode_user_session(&user_id, &session_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(
            key_str,
            "ses:user:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn user_sessions_prefix_enables_scan() {
        let user_id = UserId::generate();
        let session_id = SessionId::generate();
        let key = encode_user_session(&user_id, &session_id);
        let prefix = encode_user_sessions_prefix(&user_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn different_sessions_produce_different_keys() {
        let id1 = SessionId::generate();
        let id2 = SessionId::generate();
        let key1 = encode_session_id(&id1);
        let key2 = encode_session_id(&id2);
        assert_ne!(key1, key2);
    }

    #[test]
    fn encode_oauth_client_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let client_id = ClientId::new(uuid);
        let key = encode_oauth_client(&client_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "oauth:client:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn encode_oauth_code_format() {
        let hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let key = encode_oauth_code(hash);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(
            key_str,
            "oauth:code:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        );
    }

    #[test]
    fn different_clients_produce_different_keys() {
        let id1 = ClientId::generate();
        let id2 = ClientId::generate();
        let key1 = encode_oauth_client(&id1);
        let key2 = encode_oauth_client(&id2);
        assert_ne!(key1, key2);
    }

    #[test]
    fn system_realm_id_is_nil_uuid() {
        let sys = system_realm_id();
        assert_eq!(*sys.as_uuid(), Uuid::nil());
    }

    #[test]
    fn system_realm_id_is_stable() {
        assert_eq!(system_realm_id(), system_realm_id());
    }

    #[test]
    fn encode_realm_id_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let realm_id = RealmId::new(uuid);
        let key = encode_realm_id(&realm_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "realm:id:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn realm_id_key_starts_with_scan_prefix() {
        let realm_id = RealmId::generate();
        let key = encode_realm_id(&realm_id);
        let prefix = realm_id_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_realm_signing_key_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let realm_id = RealmId::new(uuid);
        let key = encode_realm_signing_key(&realm_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "realm:key:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn encode_mfa_totp_key_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(uuid);
        let key = encode_mfa_totp_key(&user_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "mfa:totp:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn encode_webauthn_credential_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(uuid);
        let key = encode_webauthn_credential(&user_id, "cred123");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(
            key_str,
            "webauthn:cred:550e8400-e29b-41d4-a716-446655440000:cred123"
        );
    }

    #[test]
    fn webauthn_credential_prefix_enables_scan() {
        let user_id = UserId::generate();
        let key = encode_webauthn_credential(&user_id, "credABC");
        let prefix = encode_webauthn_credentials_prefix(&user_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_webauthn_discoverable_format() {
        let key = encode_webauthn_discoverable("abc123");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "webauthn:disc:abc123");
    }

    #[test]
    fn different_realms_produce_different_keys() {
        let id1 = RealmId::generate();
        let id2 = RealmId::generate();
        assert_ne!(encode_realm_id(&id1), encode_realm_id(&id2));
        assert_ne!(
            encode_realm_signing_key(&id1),
            encode_realm_signing_key(&id2)
        );
    }

    #[test]
    fn encode_org_id_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let org_id = OrganizationId::new(uuid);
        let key = encode_org_id(&org_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "org:id:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn org_id_key_starts_with_scan_prefix() {
        let org_id = OrganizationId::generate();
        let key = encode_org_id(&org_id);
        let prefix = org_id_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_org_slug_format() {
        let key = encode_org_slug("acme-corp");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "org:slug:acme-corp");
    }

    #[test]
    fn membership_by_org_format() {
        let org_id = OrganizationId::generate();
        let user_id = UserId::generate();
        let key = encode_membership_by_org(&org_id, &user_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert!(key_str.starts_with("orgm:org:"));
        assert!(key_str.contains(":user:"));
    }

    #[test]
    fn membership_by_org_starts_with_prefix() {
        let org_id = OrganizationId::generate();
        let user_id = UserId::generate();
        let key = encode_membership_by_org(&org_id, &user_id);
        let prefix = membership_by_org_prefix(&org_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn membership_by_user_format() {
        let org_id = OrganizationId::generate();
        let user_id = UserId::generate();
        let key = encode_membership_by_user(&user_id, &org_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert!(key_str.starts_with("orgm:user:"));
        assert!(key_str.contains(":org:"));
    }

    #[test]
    fn membership_by_user_starts_with_prefix() {
        let org_id = OrganizationId::generate();
        let user_id = UserId::generate();
        let key = encode_membership_by_user(&user_id, &org_id);
        let prefix = membership_by_user_prefix(&user_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_invitation_id_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let inv_id = InvitationId::new(uuid);
        let key = encode_invitation_id(&inv_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "orgi:id:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn invitation_id_starts_with_scan_prefix() {
        let inv_id = InvitationId::generate();
        let key = encode_invitation_id(&inv_id);
        let prefix = invitation_id_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_invitation_token_format() {
        let key = encode_invitation_token("abc123def456");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "orgi:token:abc123def456");
    }

    #[test]
    fn encode_invitation_org_email_format() {
        let org_id = OrganizationId::generate();
        let key = encode_invitation_org_email(&org_id, "alice@example.com");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert!(key_str.starts_with("orgi:org:"));
        assert!(key_str.ends_with(":email:alice@example.com"));
    }

    #[test]
    fn invitation_list_starts_with_prefix() {
        let org_id = OrganizationId::generate();
        let inv_id = InvitationId::generate();
        let key = encode_invitation_list(&org_id, &inv_id);
        let prefix = invitation_list_prefix(&org_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_consent_key_format() {
        let user_id = UserId::new(
            uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid"),
        );
        let client_id = ClientId::new(
            uuid::Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid"),
        );
        let org = crate::core::OrganizationId::new(
            uuid::Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").expect("valid"),
        );
        let realm_row = crate::identity::types::ConsentKey {
            user_id: user_id.clone(),
            client_id: client_id.clone(),
            org_id: None,
            resource: None,
        };
        assert_eq!(
            String::from_utf8(encode_consent_key(&realm_row)).expect("valid"),
            "oauth:consent:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000:_realm:_default"
        );
        let org_row = crate::identity::types::ConsentKey {
            org_id: Some(org),
            resource: Some(
                crate::core::Uri::try_from("https://mcp.acme.com".to_string()).expect("valid"),
            ),
            ..realm_row
        };
        let key = String::from_utf8(encode_consent_key(&org_row)).expect("valid");
        assert!(key.ends_with(":770e8400-e29b-41d4-a716-446655440000:https://mcp.acme.com"));
        assert!(key
            .as_bytes()
            .starts_with(&encode_consent_prefix_for_client(&user_id, &client_id)));
        assert!(key
            .as_bytes()
            .starts_with(&encode_consent_prefix_for_user(&user_id)));
        assert!(key.as_bytes().starts_with(&oauth_consent_scan_prefix()));
    }

    #[test]
    fn different_users_produce_different_consent_prefixes() {
        let u1 = UserId::generate();
        let u2 = UserId::generate();
        assert_ne!(
            encode_consent_prefix_for_user(&u1),
            encode_consent_prefix_for_user(&u2)
        );
    }

    #[test]
    fn encode_pending_auth_key_format() {
        let key = encode_pending_auth_key("ticket-abc-123");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "oauth:pending_auth:ticket-abc-123");
    }

    #[test]
    fn pending_auth_key_starts_with_scan_prefix() {
        let key = encode_pending_auth_key("t1");
        let prefix = oauth_pending_auth_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_idp_key_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let idp_id = IdpId::new(uuid);
        let key = encode_idp_key(&idp_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "fed:idp:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn idp_key_starts_with_scan_prefix() {
        let key = encode_idp_key(&IdpId::generate());
        assert!(key.starts_with(&fed_idp_scan_prefix()));
    }

    #[test]
    fn encode_federation_state_key_format() {
        let key = encode_federation_state_key("state-token-abc");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "fed:state:state-token-abc");
    }

    #[test]
    fn federation_state_key_starts_with_scan_prefix() {
        let key = encode_federation_state_key("xyz");
        assert!(key.starts_with(&fed_state_scan_prefix()));
    }

    #[test]
    fn encode_federation_confirm_key_format() {
        let key = encode_federation_confirm_key("ticket-uuid-1");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(key_str, "fed:confirm:ticket-uuid-1");
    }

    #[test]
    fn federation_confirm_key_starts_with_scan_prefix() {
        let key = encode_federation_confirm_key("t");
        assert!(key.starts_with(&fed_confirm_scan_prefix()));
    }

    #[test]
    fn encode_federation_ext_key_format() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let idp_id = IdpId::new(uuid);
        let key = encode_federation_ext_key(&idp_id, "google-sub-12345");
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(
            key_str,
            "fed:ext:550e8400-e29b-41d4-a716-446655440000:google-sub-12345"
        );
    }

    #[test]
    fn federation_ext_key_starts_with_idp_prefix() {
        let idp_id = IdpId::generate();
        let key = encode_federation_ext_key(&idp_id, "sub-abc");
        let prefix = encode_federation_ext_prefix_for_idp(&idp_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn federation_ext_key_starts_with_realm_scan_prefix() {
        let key = encode_federation_ext_key(&IdpId::generate(), "sub");
        assert!(key.starts_with(&fed_ext_scan_prefix()));
    }

    #[test]
    fn different_idps_produce_disjoint_ext_prefixes() {
        let p1 = encode_federation_ext_prefix_for_idp(&IdpId::generate());
        let p2 = encode_federation_ext_prefix_for_idp(&IdpId::generate());
        assert_ne!(p1, p2);
        assert!(!p1.starts_with(&p2));
        assert!(!p2.starts_with(&p1));
    }

    #[test]
    fn encode_federation_ext_fwd_key_format() {
        let user_uuid =
            Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let idp_uuid = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let user_id = UserId::new(user_uuid);
        let idp_id = IdpId::new(idp_uuid);
        let key = encode_federation_ext_fwd_key(&user_id, &idp_id);
        let key_str = std::str::from_utf8(&key).expect("utf8");
        assert_eq!(
            key_str,
            "fed:ext_fwd:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn federation_ext_fwd_key_starts_with_user_prefix() {
        let user_id = UserId::generate();
        let idp_id = IdpId::generate();
        let key = encode_federation_ext_fwd_key(&user_id, &idp_id);
        let prefix = encode_federation_ext_fwd_prefix_for_user(&user_id);
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn federation_ext_fwd_key_starts_with_realm_scan_prefix() {
        let key = encode_federation_ext_fwd_key(&UserId::generate(), &IdpId::generate());
        assert!(key.starts_with(&fed_ext_fwd_scan_prefix()));
    }

    #[test]
    fn different_users_produce_disjoint_ext_fwd_prefixes() {
        let p1 = encode_federation_ext_fwd_prefix_for_user(&UserId::generate());
        let p2 = encode_federation_ext_fwd_prefix_for_user(&UserId::generate());
        assert_ne!(p1, p2);
        assert!(!p1.starts_with(&p2));
        assert!(!p2.starts_with(&p1));
    }

    #[test]
    fn federation_prefixes_do_not_overlap_with_legacy_prefixes() {
        let fed = fed_idp_scan_prefix();
        let legacy_prefixes = [
            user_id_scan_prefix(),
            session_id_scan_prefix(),
            oauth_client_scan_prefix(),
            oauth_consent_scan_prefix(),
            oauth_pending_auth_scan_prefix(),
            org_id_scan_prefix(),
        ];
        for p in &legacy_prefixes {
            assert!(!fed.starts_with(p));
            assert!(!p.starts_with(&fed));
        }
    }

    #[test]
    fn fed_ext_fwd_decoder_inverts_encoder() {
        let user =
            UserId::new(Uuid::parse_str("3f2504e0-4f89-41d3-9a0c-0305e82c3301").expect("uuid"));
        let idp =
            IdpId::new(Uuid::parse_str("9c858901-8a57-4791-81fe-4c455b099bc9").expect("uuid"));
        let encoded = encode_federation_ext_fwd_key(&user, &idp);
        let (decoded_user, decoded_idp) =
            decode_federation_ext_fwd(&encoded).expect("decoder must invert the encoder");
        assert_eq!(decoded_user, user);
        assert_eq!(decoded_idp, idp);

        assert!(decode_federation_ext_fwd(&encode_federation_ext_key(&idp, "sub-123")).is_none());
        assert!(decode_federation_ext_fwd(b"fed:ext_fwd:not-a-uuid:also-not").is_none());
    }

    #[test]
    fn scim_external_id_decoders_invert_encoders() {
        for raw in ["ext-1", "urn:ietf:params:scim:x", "with spaces"] {
            let encoded = encode_scim_ext_user_key(raw);
            assert_eq!(
                decode_scim_ext_user_external_id(&encoded).as_deref(),
                Some(raw)
            );
            let encoded = encode_scim_ext_group_key(raw);
            assert_eq!(
                decode_scim_ext_group_external_id(&encoded).as_deref(),
                Some(raw)
            );
        }
        assert!(decode_scim_ext_user_external_id(b"scim:ext_user:").is_none());
        assert!(decode_scim_ext_user_external_id(b"usr:id:whatever").is_none());
    }

    #[test]
    fn retiring_key_decoders_invert_encoder() {
        let realm =
            RealmId::new(Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("uuid"));
        let encoded = encode_realm_retiring_key(&realm, 1_764_000_000, "kid-abc");
        assert_eq!(parse_retiring_key_deadline(&encoded), Some(1_764_000_000));
        assert_eq!(parse_retiring_key_id(&encoded).as_deref(), Some("kid-abc"));
        assert!(parse_retiring_key_id(b"realm:key:whatever").is_none());
    }

    #[test]
    fn id_token_rsa_key_layout_is_disjoint_from_every_other_key_family() {
        let realm =
            RealmId::new(Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("uuid"));
        assert_eq!(
            encode_realm_id_token_rsa_key(&realm),
            b"realm:idtoken_rsa:11111111-2222-3333-4444-555555555555".to_vec()
        );

        let retiring = encode_realm_id_token_rsa_retiring_key(&realm, 1_764_000_000, "kid-rsa");
        assert_eq!(
            parse_id_token_rsa_retiring_deadline(&retiring),
            Some(1_764_000_000)
        );
        assert_eq!(
            parse_id_token_rsa_retiring_key_id(&retiring).as_deref(),
            Some("kid-rsa")
        );
        assert!(retiring.starts_with(&realm_id_token_rsa_retiring_scan_prefix(&realm)));

        assert!(parse_retiring_key_deadline(&retiring).is_none());
        let ed_retiring = encode_realm_retiring_key(&realm, 1_764_000_000, "kid-ed");
        assert!(parse_id_token_rsa_retiring_deadline(&ed_retiring).is_none());

        let in_range = |key: &[u8], prefix: &[u8]| key >= prefix && key < &prefix_end(prefix)[..];
        let active = encode_realm_id_token_rsa_key(&realm);
        assert!(in_range(&active, &realm_id_token_rsa_key_scan_prefix()));
        assert!(!in_range(&retiring, &realm_id_token_rsa_key_scan_prefix()));
        assert!(in_range(
            &retiring,
            &realm_id_token_rsa_retiring_all_scan_prefix()
        ));
        for other in [
            realm_id_scan_prefix(),
            realm_signing_key_scan_prefix(),
            realm_retiring_key_all_scan_prefix(),
            realm_saml_key_scan_prefix(),
            legacy_oidc_rsa_scan_prefix(),
        ] {
            assert!(!in_range(&active, &other));
            assert!(!in_range(&retiring, &other));
        }
        assert!(is_key_material(&active));
        assert!(is_key_material(&retiring));
    }
}

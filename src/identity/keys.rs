pub(crate) use crate::core::encode_realm_id;
use crate::core::{
    AgentId, ClientId, IdpId, InvitationId, OrganizationId, RealmId, ResourceServerId, SessionId,
    UserId, WebhookId,
};
pub(crate) use crate::storage::prefix_scan_end as prefix_end;

const USER_ID_PREFIX: &str = "usr:id:";

const USER_EMAIL_PREFIX: &str = "usr:email:";

const CREDENTIAL_PREFIX: &str = "cred:user:";

const CREDENTIAL_HISTORY_PREFIX: &str = "cred:history:";

const OAUTH_CLIENT_PREFIX: &str = "oauth:client:";

const OAUTH_CODE_PREFIX: &str = "oauth:code:";

const REALM_KEY_PREFIX: &str = "realm:key:";

const REALM_NAME_PREFIX: &str = "realm:name:";

const GRANT_FAMILY_PREFIX: &str = "oauth:family:";

const SESSION_GRANT_FAMILY_PREFIX: &str = "oauth:session_fam:";

const SESSION_PARENT_PREFIX: &str = "oauth:session_parent:";

const SESSION_CHILD_PREFIX: &str = "oauth:session_child:";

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
const NEWEST_MAGIC_LINK_PREFIX: &str = "magic:newest:";

const EMAIL_VERIFY_PREFIX: &str = "email:verify:";

const EMAIL_RESERVED_PREFIX: &str = "email:reserved:";

const FORMER_EMAIL_PREFIX: &str = "email:former:";

const EMAIL_CHANGE_TOKEN_PREFIX: &str = "email:change:";

const PASSWORD_RESET_PREFIX: &str = "rst:token:";

const PASSWORD_RESET_WATERMARK_PREFIX: &str = "rst:wm:";
const LEFT_WAITING_PREFIX: &str = "usr:lw:";
const LINK_MARK_PREFIX: &str = "usr:link_mark:";
const SIGN_IN_REMOVAL_PREFIX: &str = "usr:sign_in_removal:";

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

const CLIENT_METADATA_READS_PREFIX: &str = "rl:client_metadata:";
const PROMPT_NONE_TRACKER_PREFIX: &str = "rl:prompt_none:";

const FED_EXT_PREFIX: &str = "fed:ext:";

const FED_EXT_FWD_PREFIX: &str = "fed:ext_fwd:";

const REALM_RETIRING_KEY_PREFIX: &str = "realm:retiring:";

const REALM_SAML_KEY_PREFIX: &str = "realm:saml_key:";

const REALM_ID_TOKEN_RSA_KEY_PREFIX: &str = "realm:idtoken_rsa:";

const REALM_ID_TOKEN_RSA_RETIRING_PREFIX: &str = "realm:idtoken_rsa_retiring:";

const SAML_STATE_PREFIX: &str = "saml:state:";

const SAML_ASSERTION_PREFIX: &str = "saml:asn:";

const SCIM_EXT_USER_PREFIX: &str = "scim:ext_user:";

const SCIM_EXT_USER_FWD_PREFIX: &str = "scim:ext_user_fwd:";

const SCIM_EXT_GROUP_PREFIX: &str = "scim:ext_group:";

const SCIM_EXT_GROUP_FWD_PREFIX: &str = "scim:ext_group_fwd:";

const SESSION_ID_PREFIX: &str = "ses:id:";

const CONFIG_SNAPSHOT_KEY: &str = "config:snapshot:v1";

const SESSION_USER_PREFIX: &str = "ses:user:";

const SESSION_LATEST_PREFIX: &str = "ses:latest:";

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

pub(crate) fn user_id_scan_prefix() -> Vec<u8> {
    USER_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn rows_of_user(user_id: &UserId) -> [Vec<u8>; 11] {
    [
        encode_credential_key(user_id),
        encode_credential_history_key(user_id),
        encode_password_reset_watermark(user_id),
        encode_left_waiting(user_id),
        encode_access_generation(user_id),
        encode_link_mark(user_id),
        encode_sign_in_removal(user_id),
        encode_latest_session(user_id),
        encode_client_metadata_reads(user_id),
        encode_prompt_none_tracker(user_id),
        encode_mfa_guesses(user_id),
    ]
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

pub(crate) fn credential_history_scan_prefix() -> Vec<u8> {
    CREDENTIAL_HISTORY_PREFIX.as_bytes().to_vec()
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

pub(crate) fn encode_latest_session(user_id: &UserId) -> Vec<u8> {
    format!("{SESSION_LATEST_PREFIX}{}", user_id.as_uuid()).into_bytes()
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
    let time = (created.as_micros().cast_unsigned() ^ (1 << 63)).to_be_bytes();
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
    RealmId::system()
}

pub(crate) const SYSTEM_REALM_NAME: &str = "system";

pub(crate) fn is_system_realm(realm_id: &RealmId) -> bool {
    *realm_id == system_realm_id()
}

pub(crate) fn realm_id_scan_prefix() -> Vec<u8> {
    crate::core::REALM_ID_PREFIX.as_bytes().to_vec()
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

pub(crate) fn web_cookie_secret_key() -> Vec<u8> {
    b"sys:web:cookie_secret".to_vec()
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

pub(crate) fn device_code_scan_prefix() -> Vec<u8> {
    DEVICE_CODE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_user_code(user_code: &str) -> Vec<u8> {
    format!("{USER_CODE_PREFIX}{user_code}").into_bytes()
}

pub(crate) fn encode_mfa_totp_key(user_id: &UserId) -> Vec<u8> {
    format!("{MFA_TOTP_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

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

pub(crate) fn encode_newest_magic_link(email: &str) -> Vec<u8> {
    format!("{NEWEST_MAGIC_LINK_PREFIX}{}", hash_rate_limit_email(email)).into_bytes()
}

pub(crate) fn newest_magic_link_scan_prefix() -> Vec<u8> {
    NEWEST_MAGIC_LINK_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_email_verify_token(token_hash: &str) -> Vec<u8> {
    format!("{EMAIL_VERIFY_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_email_reserved(email: &str) -> Vec<u8> {
    format!("{EMAIL_RESERVED_PREFIX}{email}").into_bytes()
}

pub(crate) fn email_reserved_scan_prefix() -> Vec<u8> {
    EMAIL_RESERVED_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_former_email(user_id: &UserId, email: &str) -> Vec<u8> {
    [former_email_prefix(user_id), email.as_bytes().to_vec()].concat()
}

pub(crate) fn former_email_prefix(user_id: &UserId) -> Vec<u8> {
    format!("{FORMER_EMAIL_PREFIX}{}:", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_email_change_token(token_hash: &str) -> Vec<u8> {
    format!("{EMAIL_CHANGE_TOKEN_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_password_reset_token(token_hash: &str) -> Vec<u8> {
    format!("{PASSWORD_RESET_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_password_reset_watermark(user_id: &UserId) -> Vec<u8> {
    format!(
        "{PASSWORD_RESET_WATERMARK_PREFIX}{}",
        user_id.as_uuid().as_hyphenated()
    )
    .into_bytes()
}

pub(crate) fn encode_left_waiting(user_id: &UserId) -> Vec<u8> {
    format!("{LEFT_WAITING_PREFIX}{}", user_id.as_uuid().as_hyphenated()).into_bytes()
}

pub(crate) fn encode_link_mark(user_id: &UserId) -> Vec<u8> {
    format!("{LINK_MARK_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_sign_in_removal(user_id: &UserId) -> Vec<u8> {
    format!("{SIGN_IN_REMOVAL_PREFIX}{}", user_id.as_uuid()).into_bytes()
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

pub(crate) fn encode_invitation_id(invitation_id: &InvitationId) -> Vec<u8> {
    format!("{ORGI_ID_PREFIX}{}", invitation_id.as_uuid()).into_bytes()
}

pub(crate) fn invitation_id_scan_prefix() -> Vec<u8> {
    ORGI_ID_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_invitation_token(token_hash: &str) -> Vec<u8> {
    format!("{ORGI_TOKEN_PREFIX}{token_hash}").into_bytes()
}

pub(crate) fn encode_invitation_org_email(org_id: &OrganizationId, email: &str) -> Vec<u8> {
    format!("{ORGI_ORG_PREFIX}{}:email:{email}", org_id.as_uuid()).into_bytes()
}

pub(crate) fn invitation_org_email_prefix() -> Vec<u8> {
    ORGI_ORG_PREFIX.as_bytes().to_vec()
}

pub(crate) fn is_invitation_to(key: &[u8], email: &str) -> bool {
    key.get(ORGI_ORG_PREFIX.len() + uuid::fmt::Hyphenated::LENGTH..)
        == Some(format!(":email:{email}").as_bytes())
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

pub(crate) fn encode_idp_key(idp_id: &IdpId) -> Vec<u8> {
    format!("{FED_IDP_PREFIX}{}", idp_id.as_uuid()).into_bytes()
}

pub(crate) fn fed_idp_scan_prefix() -> Vec<u8> {
    FED_IDP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_state_key(state_token: &str) -> Vec<u8> {
    format!("{FED_STATE_PREFIX}{state_token}").into_bytes()
}

pub(crate) fn encode_federation_confirm_key(ticket: &str) -> Vec<u8> {
    format!("{FED_CONFIRM_PREFIX}{ticket}").into_bytes()
}

pub(crate) fn fed_state_scan_prefix() -> Vec<u8> {
    FED_STATE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn fed_confirm_scan_prefix() -> Vec<u8> {
    FED_CONFIRM_PREFIX.as_bytes().to_vec()
}

pub(crate) fn encode_federation_ext_key(idp_id: &IdpId, external_sub: &str) -> Vec<u8> {
    format!("{FED_EXT_PREFIX}{}:{external_sub}", idp_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_federation_ext_prefix_for_idp(idp_id: &IdpId) -> Vec<u8> {
    format!("{FED_EXT_PREFIX}{}:", idp_id.as_uuid()).into_bytes()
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

pub(crate) fn encode_session_child_prefix(parent: &SessionId) -> Vec<u8> {
    format!("{SESSION_CHILD_PREFIX}{}:", parent.as_uuid()).into_bytes()
}

pub(crate) fn encode_session_child(parent: &SessionId, token_session: &SessionId) -> Vec<u8> {
    let mut key = encode_session_child_prefix(parent);
    key.extend_from_slice(token_session.as_uuid().to_string().as_bytes());
    key
}

pub(crate) fn session_child_scan_prefix() -> Vec<u8> {
    SESSION_CHILD_PREFIX.as_bytes().to_vec()
}

pub(crate) fn decode_session_child_key(key: &[u8]) -> Option<SessionId> {
    let rest = key.strip_prefix(SESSION_CHILD_PREFIX.as_bytes())?;
    let (_parent, token_session) = std::str::from_utf8(rest).ok()?.split_once(':')?;
    Some(SessionId::new(uuid::Uuid::parse_str(token_session).ok()?))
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

pub(crate) fn config_applied_files_key() -> Vec<u8> {
    b"config:applied_files".to_vec()
}

const CONFIG_ORPHAN_PREFIX: &str = "config:orphan:";

pub(crate) fn config_orphan_key(slug: &str) -> Vec<u8> {
    format!("{CONFIG_ORPHAN_PREFIX}{slug}").into_bytes()
}

pub(crate) fn config_orphan_scan_prefix() -> Vec<u8> {
    CONFIG_ORPHAN_PREFIX.as_bytes().to_vec()
}

const CONFIG_MIGRATION_PROGRESS_PREFIX: &str = "config:migration:progress:";

pub(crate) fn config_migration_progress_prefix(source_slug: &str) -> Vec<u8> {
    format!("{CONFIG_MIGRATION_PROGRESS_PREFIX}{source_slug}:").into_bytes()
}

pub(crate) fn config_migration_progress_key(source_slug: &str, user_id: &UserId) -> Vec<u8> {
    format!(
        "{CONFIG_MIGRATION_PROGRESS_PREFIX}{source_slug}:{}",
        user_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn realm_move_copy_key(user_id: &UserId) -> Vec<u8> {
    format!("realm_move:copy:{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn config_migration_destination_key(source_slug: &str) -> Vec<u8> {
    format!("config:migration:destination:{source_slug}").into_bytes()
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

const AGENT_CRED_PREFIX: &str = "agt:cred:";

pub(crate) fn agent_credential_scan_prefix(agent_id: &AgentId) -> Vec<u8> {
    format!("{AGENT_CRED_PREFIX}{}:", agent_id.as_uuid()).into_bytes()
}

const DPOP_JTI_PREFIX: &str = "agt:dpop:jti:";

const DPOP_NONCE_SECRET_KEY: &str = "agt:dpop:nonce-secret";

pub(crate) fn encode_dpop_jti(jti: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    format!(
        "{DPOP_JTI_PREFIX}{}",
        hex::encode(Sha256::digest(jti.as_bytes()))
    )
    .into_bytes()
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

const MFA_GUESSES_PREFIX: &str = "mfa:guesses:";

pub(crate) fn encode_mfa_guesses(user_id: &UserId) -> Vec<u8> {
    format!("{MFA_GUESSES_PREFIX}{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn mfa_guesses_scan_prefix() -> Vec<u8> {
    MFA_GUESSES_PREFIX.as_bytes().to_vec()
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

pub(crate) fn encode_client_metadata_reads(user_id: &UserId) -> Vec<u8> {
    format!("{CLIENT_METADATA_READS_PREFIX}{}", user_id.as_uuid()).into_bytes()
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

pub(crate) fn encode_consumed_passkey_challenge(challenge_hash: &str) -> Vec<u8> {
    encode_consumed("passkey", challenge_hash)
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

pub(crate) fn encode_access_generation(user_id: &UserId) -> Vec<u8> {
    format!("ses:access_gen:{}", user_id.as_uuid()).into_bytes()
}

pub(crate) fn encode_realm_access_generation() -> Vec<u8> {
    b"ses:access_gen_realm".to_vec()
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
    let hex: String = hex::encode(hash.as_ref());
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

#[cfg(test)]
mod tests;

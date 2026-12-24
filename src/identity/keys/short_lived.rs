use super::{
    encode_approval_request_id, encode_capability_jti, DELEGATION_GRANT_PREFIX,
    EMAIL_CHANGE_TOKEN_PREFIX, EMAIL_PENDING_OTP_PREFIX, EMAIL_RESEND_COUNT_PREFIX,
    EMAIL_VERIFY_PREFIX, JWT_BEARER_JTI_PREFIX, MFA_NONCE_PREFIX, PASSWORD_RESET_PREFIX,
};
use crate::core::{InvitationId, UserId};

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

pub(crate) fn email_pending_otp_scan_prefix() -> Vec<u8> {
    EMAIL_PENDING_OTP_PREFIX.as_bytes().to_vec()
}

pub(crate) fn email_resend_count_scan_prefix() -> Vec<u8> {
    EMAIL_RESEND_COUNT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn email_verify_scan_prefix() -> Vec<u8> {
    EMAIL_VERIFY_PREFIX.as_bytes().to_vec()
}

pub(crate) fn email_change_scan_prefix() -> Vec<u8> {
    EMAIL_CHANGE_TOKEN_PREFIX.as_bytes().to_vec()
}

pub(crate) fn password_reset_scan_prefix() -> Vec<u8> {
    PASSWORD_RESET_PREFIX.as_bytes().to_vec()
}

pub(crate) fn mfa_nonce_scan_prefix() -> Vec<u8> {
    MFA_NONCE_PREFIX.as_bytes().to_vec()
}

pub(crate) fn jwt_bearer_jti_scan_prefix() -> Vec<u8> {
    JWT_BEARER_JTI_PREFIX.as_bytes().to_vec()
}

pub(crate) fn delegation_grant_scan_prefix() -> Vec<u8> {
    DELEGATION_GRANT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn slug_reservation_scan_prefix() -> Vec<u8> {
    b"slug:".to_vec()
}

pub(crate) fn approval_request_id_scan_prefix() -> Vec<u8> {
    encode_approval_request_id("")
}

pub(crate) fn capability_jti_scan_prefix() -> Vec<u8> {
    encode_capability_jti("")
}

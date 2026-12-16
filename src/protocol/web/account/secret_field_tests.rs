use super::*;
use crate::core::secrets::assert_zeroize_on_drop;

#[test]
fn change_password_form_is_zeroized_and_redacted() {
    let form: ChangePasswordForm = serde_urlencoded::from_str(
        "current_password=CANARY-cur&new_password=CANARY-new&confirm_password=CANARY-cfm",
    )
    .expect("form parses");
    assert_zeroize_on_drop(&form.current_password);
    assert_zeroize_on_drop(&form.new_password);
    assert_zeroize_on_drop(&form.confirm_password);
    assert_eq!(form.new_password.expose(), "CANARY-new");
    let dbg = format!("{form:?}");
    assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
}

#[test]
fn activate_totp_form_password_is_zeroized() {
    let form: ActivateTotpForm =
        serde_urlencoded::from_str("code=123456&password=CANARY-pw").expect("form parses");
    assert_zeroize_on_drop(&form.password);
    assert_eq!(form.password.expose(), "CANARY-pw");
}

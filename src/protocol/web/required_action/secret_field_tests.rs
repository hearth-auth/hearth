use super::*;
use crate::core::secrets::assert_zeroize_on_drop;

#[test]
fn update_password_form_is_zeroized_and_redacted() {
    let form: UpdatePasswordForm = serde_urlencoded::from_str(
        "current_password=CANARY-cur&new_password=CANARY-new&confirm_password=CANARY-cfm",
    )
    .expect("form parses");
    assert_zeroize_on_drop(&form.current_password);
    assert_zeroize_on_drop(&form.new_password);
    assert_zeroize_on_drop(&form.confirm_password);
    assert_eq!(form.confirm_password.expose(), "CANARY-cfm");
    let dbg = format!("{form:?}");
    assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
}

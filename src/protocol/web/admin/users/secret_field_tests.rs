use super::*;

#[test]
fn create_user_form_password_is_zeroized_and_redacted() {
    let form: CreateUserForm =
        serde_urlencoded::from_str("email=a%40b.test&password=CANARY-pw").expect("form parses");
    crate::core::secrets::assert_zeroize_on_drop(&form.password);
    assert_eq!(form.password.expose(), "CANARY-pw");
    let dbg = format!("{form:?}");
    assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
}

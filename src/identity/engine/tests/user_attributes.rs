use super::bulk_import::{import_context, import_request};
use super::*;

fn accepted(attributes: &[(&str, &str)]) -> bool {
    let attributes = attributes
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    match EmbeddedIdentityEngine::validate_user_attributes(&attributes) {
        Ok(()) => true,
        Err(IdentityError::InvalidAttribute { .. }) => false,
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn imported_attributes_have_limits_on_the_key_and_the_value() {
    let long = |n: usize| "a".repeat(n);
    for (key, value, expected) in [
        ("", "v", false),
        ("k", "", true),
        ("Az09_-.", "v", true),
        ("a_b", "v", true),
        ("a-b", "v", true),
        ("a.b", "v", true),
        ("a b", "v", false),
        ("a:b", "v", false),
        ("\u{e9}", "v", false),
        (&long(64), "v", true),
        (&long(65), "v", false),
        (&long(80), "v", false),
        ("k", &long(1024), true),
        ("k", &long(1025), false),
        ("k", &long(1100), false),
    ] {
        assert_eq!(
            accepted(&[(key, value)]),
            expected,
            "a key of {} and a value of {} bytes: {key}",
            key.len(),
            value.len()
        );
    }
}

#[test]
fn imported_attributes_have_a_limit_of_16_kib_together() {
    let value = "v".repeat(1022);
    let keys: Vec<String> = (10..26).map(|n| n.to_string()).collect();
    let mut attributes: Vec<(&str, &str)> = keys
        .iter()
        .map(|key| (key.as_str(), value.as_str()))
        .collect();
    assert!(accepted(&attributes), "16 KiB exactly");
    attributes.push(("z", ""));
    assert!(!accepted(&attributes), "one byte more");
    attributes.push(("zz", &value));
    assert!(!accepted(&attributes), "a lot more");
}

#[test]
fn an_import_refuses_attributes_over_the_limits_and_stores_the_others() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let with = |email: &str, value: String| ImportUserRequest {
        attributes: BTreeMap::from([("team".to_string(), value)]),
        ..import_request(email)
    };
    let results = engine.import_users(
        &realm,
        &[
            with("good@example.com", "core".to_string()),
            with("bad@example.com", "v".repeat(1025)),
        ],
        &import_context(),
    );

    let good = results[0].as_ref().expect("import");
    assert_eq!(
        good.attributes().get("team").map(String::as_str),
        Some("core")
    );
    assert!(matches!(
        results[1],
        Err(IdentityError::InvalidAttribute { .. })
    ));
}

#[test]
fn a_new_user_keeps_the_attributes_of_the_request() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let attributes = BTreeMap::from([("team".to_string(), "core".to_string())]);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "attributes@example.com".to_string(),
                display_name: "Someone".to_string(),
                attributes: attributes.clone(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");
    let stored = engine
        .get_user(&realm, user.id())
        .expect("get user")
        .expect("the user exists");
    assert_eq!(stored.attributes(), &attributes);
}

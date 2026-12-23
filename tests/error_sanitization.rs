#[test]
fn storage_error_display_contains_sensitive_detail_not_forwarded() {
    use hearth::storage::StorageError;

    let err = StorageError::HostKeyMismatch {
        affected_realms: vec!["realm-alpha".into(), "realm-beta".into()],
    };
    let msg = err.to_string();
    assert!(
        msg.contains("realm-alpha"),
        "HostKeyMismatch Display must include realm names for logs: {msg}"
    );
    assert!(
        msg.to_lowercase().contains("affected"),
        "HostKeyMismatch Display contains sensitive detail that must not reach clients: {msg}"
    );

    let err = StorageError::DeserializationFailed {
        reason: "unexpected byte at offset 42 in key /realm/abc123".into(),
    };
    let msg = err.to_string();
    assert!(
        msg.contains("offset 42"),
        "DeserializationFailed Display includes internal offset detail (correct for logs): {msg}"
    );
    assert!(
        msg.to_lowercase().contains("deserialization failed"),
        "DeserializationFailed Display contains a STORAGE_LEAK_PATTERN term: {msg}"
    );
}

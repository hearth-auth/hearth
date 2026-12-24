use hearth::config::Config;

pub(crate) fn resolve_previous_kek(
    current: Option<&hearth::identity::key_encryption::StorageKek>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    parse_previous_kek(
        std::env::var(hearth::identity::kek_rotation::PREVIOUS_KEK_ENV),
        current,
    )
    .map_err(Into::into)
}

fn parse_previous_kek(
    read: Result<String, std::env::VarError>,
    current: Option<&hearth::identity::key_encryption::StorageKek>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, String> {
    use subtle::ConstantTimeEq as _;
    let name = hearth::identity::kek_rotation::PREVIOUS_KEK_ENV;
    let hex = match read {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is set but is not valid UTF-8"));
        }
    };
    let Some(current) = current else {
        return Err(format!(
            "{name} is set, but there is no HEARTH_KEK or security.key_encryption_key to \
             rotate to"
        ));
    };
    let bytes = hex::decode(&hex).map_err(|_| format!("{name} is not valid hex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{name} must be exactly 64 hex characters (32 bytes)"))?;
    if arr == [0_u8; 32] {
        return Err(format!("{name} must not be the all-zero key"));
    }
    if bool::from(arr.ct_eq(current.as_bytes())) {
        return Err(format!(
            "{name} is equal to HEARTH_KEK: set HEARTH_KEK to the new key and {name} to the \
             old one"
        ));
    }
    Ok(Some(hearth::identity::key_encryption::StorageKek::new(arr)))
}

pub(crate) fn resolve_storage_kek(
    config_kek: Option<&str>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    let hex_opt = match std::env::var("HEARTH_KEK") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => config_kek.map(str::to_string),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(
                "HEARTH_KEK is set but is not valid UTF-8 — it must be 64 hex characters \
                        (openssl rand -hex 32)"
                    .into(),
            );
        }
    };
    let Some(hex) = hex_opt else {
        return Ok(None);
    };
    if hex == "0".repeat(64) {
        return Err(
            "security.key_encryption_key / HEARTH_KEK must not be the all-zero key \
                    — generate a random 32-byte (64 hex char) value"
                .into(),
        );
    }
    let bytes = hex::decode(&hex)
        .map_err(|e| format!("security.key_encryption_key / HEARTH_KEK is not valid hex: {e}"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        "security.key_encryption_key / HEARTH_KEK must be exactly 64 hex characters \
         (32 bytes / AES-256)"
            .to_string()
    })?;
    Ok(Some(hearth::identity::key_encryption::StorageKek::new(arr)))
}

pub(crate) fn resolve_cli_kek(
    config_path: Option<&std::path::Path>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    if std::env::var_os("HEARTH_KEK").is_some() {
        return resolve_storage_kek(None);
    }
    let Some(path) = config_path else {
        return Ok(None);
    };
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let kek = config.security.key_encryption_key.clone();
    resolve_storage_kek(kek.as_deref())
}

pub(crate) fn read_only_kek(
    storage: &dyn hearth::storage::StorageEngine,
    config_path: Option<&std::path::Path>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    let kek = resolve_cli_kek(config_path)?;
    let wrapped = hearth::identity::kek_rotation::holds_wrapped_key(storage)?;
    Ok(kek.filter(|_| wrapped))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod previous_kek {
        use super::super::parse_previous_kek;
        use hearth::identity::key_encryption::StorageKek;
        use std::env::VarError;

        fn current() -> StorageKek {
            StorageKek::new([0x5a_u8; 32])
        }

        #[test]
        fn an_unset_previous_kek_is_none() {
            assert!(matches!(
                parse_previous_kek(Err(VarError::NotPresent), Some(&current())),
                Ok(None)
            ));
        }

        #[test]
        fn a_valid_previous_kek_is_returned() {
            let got = parse_previous_kek(Ok("42".repeat(32)), Some(&current()))
                .expect("valid")
                .expect("some");
            assert_eq!(got.as_bytes(), &[0x42_u8; 32]);
        }

        #[test]
        fn a_previous_kek_without_a_current_kek_is_refused() {
            let err = parse_previous_kek(Ok("42".repeat(32)), None).expect_err("no current");
            assert!(err.contains("HEARTH_KEK"), "{err}");
        }

        #[test]
        fn a_previous_kek_equal_to_the_current_kek_is_refused() {
            let err = parse_previous_kek(Ok("5a".repeat(32)), Some(&current())).expect_err("equal");
            assert!(err.contains("equal"), "{err}");
        }

        #[test]
        fn a_malformed_or_all_zero_previous_kek_is_refused_without_its_value() {
            for bad in ["zz".repeat(32), "42".repeat(16), "0".repeat(64)] {
                let err =
                    parse_previous_kek(Ok(bad.clone()), Some(&current())).expect_err("malformed");
                assert!(err.contains("HEARTH_PREVIOUS_KEK"), "{err}");
                assert!(
                    !err.contains(&bad),
                    "the message must not hold the value: {err}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_hearth_kek_is_an_error_not_a_missing_key() {
        use std::os::unix::ffi::OsStrExt;
        std::env::set_var(
            "HEARTH_KEK",
            std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
        );
        let config_kek = "11".repeat(32);
        let result = resolve_storage_kek(Some(&config_kek));
        let cli_result = resolve_cli_kek(None);
        std::env::remove_var("HEARTH_KEK");

        let Err(err) = result else {
            panic!("a non-UTF-8 HEARTH_KEK must not fall back to the YAML key");
        };
        assert!(err.to_string().contains("HEARTH_KEK"), "got: {err}");
        assert!(
            cli_result.is_err(),
            "the CLI path must refuse it too, not resolve to no KEK"
        );
    }
}

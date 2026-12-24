use super::error::ConfigError;

const V3: &str = "3.0.0";

const V5: &str = "5.0.0";

#[derive(Debug, Clone, Copy)]
pub struct RemovedKey {
    pub path: &'static str,
    pub feature: &'static str,
    pub removed_in: &'static str,
    pub replacement: Option<&'static str>,
}

pub const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "realms.*.organizations",
        feature: "declaring organizations in the file",
        removed_in: V5,
        replacement: Some(
            "organizations are data: create and change them in the console or with \
             /admin/organizations. Those that exist stay as they are",
        ),
    },
    RemovedKey {
        path: "realms.*.archive_drop",
        feature: "deleting a realm through the file",
        removed_in: V5,
        replacement: Some(
            "remove the realm from the file, reload, then run `hearth realm delete <name>`",
        ),
    },
    RemovedKey {
        path: "realms.*.rotate_signing_key",
        feature: "rotating a signing key through the file",
        removed_in: V5,
        replacement: Some("run `hearth realm rotate-signing-key <name> --grace-period 7d`"),
    },
    RemovedKey {
        path: "token.signing_key_rotation_grace_period",
        feature: "the grace period of a rotation through the file",
        removed_in: V5,
        replacement: Some(
            "give it to the command: `hearth realm rotate-signing-key <name> --grace-period 7d`",
        ),
    },
    RemovedKey {
        path: "realms.*.migrate_from",
        feature: "moving the users of a realm through the file",
        removed_in: V5,
        replacement: Some(
            "start without it, then run `hearth realm move-users <source> --to <destination>`",
        ),
    },
    RemovedKey {
        path: "realms.*.copy_from",
        feature: "copying the users of a realm through the file",
        removed_in: V5,
        replacement: Some(
            "start without it, then run `hearth realm copy-users <source> --to <destination>`",
        ),
    },
    RemovedKey {
        path: "realms.*.migrate",
        feature: "the options of a move or copy through the file",
        removed_in: V5,
        replacement: Some("give them to the command: `--without-organizations`, `--skip-existing`"),
    },
    RemovedKey {
        path: "realms.*.saml_service_providers",
        feature: "the SAML IdP side (Hearth issuing assertions to service providers)",
        removed_in: V3,
        replacement: Some(
            "Hearth stays a SAML service provider; connect applications to Hearth over OpenID \
             Connect",
        ),
    },
    RemovedKey {
        path: "server.grpc_port",
        feature: "the public gRPC API",
        removed_in: V3,
        replacement: Some("use the REST admin API under /admin"),
    },
    RemovedKey {
        path: "server.grpc_bind_address",
        feature: "the public gRPC API",
        removed_in: V3,
        replacement: Some("use the REST admin API under /admin"),
    },
    RemovedKey {
        path: "server.grpc_allow_plaintext",
        feature: "the public gRPC API",
        removed_in: V3,
        replacement: Some("use the REST admin API under /admin"),
    },
    RemovedKey {
        path: "security.grpc",
        feature: "the public gRPC API",
        removed_in: V3,
        replacement: Some("use the REST admin API under /admin"),
    },
    RemovedKey {
        path: "security.risk_scorer",
        feature: "the risk scorer (adaptive step-up MFA)",
        removed_in: V3,
        replacement: Some("MFA is a realm policy; set auth.mfa_required"),
    },
    RemovedKey {
        path: "sms",
        feature: "SMS one-time-code MFA",
        removed_in: V3,
        replacement: Some("use a passkey, TOTP or recovery codes as the second factor"),
    },
    RemovedKey {
        path: "security.outbound_volume_shield.sms_soft_cap",
        feature: "SMS one-time-code MFA",
        removed_in: V3,
        replacement: Some("use a passkey, TOTP or recovery codes as the second factor"),
    },
    RemovedKey {
        path: "security.outbound_volume_shield.sms_hard_cap",
        feature: "SMS one-time-code MFA",
        removed_in: V3,
        replacement: Some("use a passkey, TOTP or recovery codes as the second factor"),
    },
    RemovedKey {
        path: "security.cross_realm_aggregation_cap.sms_realm_soft_cap",
        feature: "SMS one-time-code MFA",
        removed_in: V3,
        replacement: Some("use a passkey, TOTP or recovery codes as the second factor"),
    },
    RemovedKey {
        path: "security.cross_realm_aggregation_cap.sms_realm_hard_cap",
        feature: "SMS one-time-code MFA",
        removed_in: V3,
        replacement: Some("use a passkey, TOTP or recovery codes as the second factor"),
    },
    RemovedKey {
        path: "realms.*.fapi_profile",
        feature: "the FAPI 2.0 profile",
        removed_in: V3,
        replacement: Some(
            "to require sender-constrained tokens, set dpop_bound_access_tokens: true on the \
             application",
        ),
    },
    RemovedKey {
        path: "realms.*.applications.*.profile",
        feature: "the FAPI 2.0 profile",
        removed_in: V3,
        replacement: Some(
            "to require sender-constrained tokens, set dpop_bound_access_tokens: true on the \
             application",
        ),
    },
    RemovedKey {
        path: "realms.*.oauth_clients.*.profile",
        feature: "the FAPI 2.0 profile",
        removed_in: V3,
        replacement: Some(
            "to require sender-constrained tokens, set dpop_bound_access_tokens: true on the \
             application",
        ),
    },
    RemovedKey {
        path: "security.tarpit",
        feature: "the A-17 login tarpit",
        removed_in: V3,
        replacement: Some(
            "use the per-IP and per-account rate limits and the CAPTCHA challenge \
             (security.captcha)",
        ),
    },
    RemovedKey {
        path: "security.ip_reputation",
        feature: "IP reputation",
        removed_in: V3,
        replacement: Some(
            "use the per-IP and per-account rate limits and the CAPTCHA challenge \
             (security.captcha)",
        ),
    },
    RemovedKey {
        path: "security.providers",
        feature: "the abuse signal-provider block (bot signals and email reputation)",
        removed_in: V3,
        replacement: Some(
            "use the per-IP and per-account rate limits and the CAPTCHA challenge \
             (security.captcha)",
        ),
    },
    RemovedKey {
        path: "oidc.enforce_nonces",
        feature: "the nonce switch, which had no effect",
        removed_in: V5,
        replacement: Some("remove the key"),
    },
    RemovedKey {
        path: "oidc.require_pkce_for_confidential_clients",
        feature: "the global PKCE switch",
        removed_in: V5,
        replacement: Some(
            "remove the key: PKCE is always required. For one confidential application, set \
             require_pkce: false on it",
        ),
    },
];

pub(crate) fn removed_key_issue(yaml: &str, table: &[RemovedKey]) -> Option<ConfigError> {
    if table.is_empty() {
        return None;
    }
    let root: serde_norway::Value = serde_norway::from_str(yaml).ok()?;
    let mut found = Vec::new();
    for removed in table {
        let segments: Vec<&str> = removed.path.split('.').collect();
        let mut keys = Vec::new();
        find_paths(&root, &segments, String::new(), &mut keys);
        found.extend(keys.into_iter().map(|key| ConfigError::RemovedKey {
            key,
            feature: removed.feature,
            removed_in: removed.removed_in,
            replacement: removed.replacement,
        }));
    }
    if found.len() > 1 {
        return Some(ConfigError::RemovedKeys(found));
    }
    found.pop()
}

fn find_paths(
    value: &serde_norway::Value,
    segments: &[&str],
    prefix: String,
    found: &mut Vec<String>,
) {
    let Some((head, rest)) = segments.split_first() else {
        found.push(prefix);
        return;
    };
    let join = |name: &str| {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}.{name}")
        }
    };
    match value {
        serde_norway::Value::Mapping(map) => {
            for (k, v) in map {
                if let Some(name) = k.as_str().filter(|name| *head == "*" || head == name) {
                    find_paths(v, rest, join(name), found);
                }
            }
        }
        serde_norway::Value::Sequence(items) if *head == "*" => {
            for (i, v) in items.iter().enumerate() {
                find_paths(v, rest, join(&i.to_string()), found);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[RemovedKey] = &[
        RemovedKey {
            path: "sms",
            feature: "SMS OTP",
            removed_in: V3,
            replacement: Some("use passkeys or TOTP"),
        },
        RemovedKey {
            path: "server.grpc_port",
            feature: "the public gRPC API",
            removed_in: V3,
            replacement: None,
        },
        RemovedKey {
            path: "realms.*.saml_service_providers",
            feature: "the SAML IdP side",
            removed_in: V3,
            replacement: None,
        },
        RemovedKey {
            path: "realms.*.clients.*.profile",
            feature: "the FAPI 2.0 profile",
            removed_in: V3,
            replacement: None,
        },
    ];

    fn issue(yaml: &str) -> String {
        let err = removed_key_issue(yaml, FIXTURE).expect("a removed key must be reported");
        assert!(
            matches!(err, ConfigError::RemovedKey { .. }),
            "expected RemovedKey, got {err:?}"
        );
        err.to_string()
    }

    #[test]
    fn top_level_key_names_key_feature_version_and_replacement() {
        let msg = issue("sms:\n  transport: twilio\n");
        assert!(msg.contains("'sms'"), "got: {msg}");
        assert!(msg.contains("SMS OTP"), "got: {msg}");
        assert!(msg.contains("3.0.0"), "got: {msg}");
        assert!(msg.contains("use passkeys or TOTP"), "got: {msg}");
    }

    #[test]
    fn key_with_null_value_is_still_reported() {
        let msg = issue("sms:\n");
        assert!(msg.contains("'sms'"), "got: {msg}");
    }

    #[test]
    fn nested_key_is_reported_by_full_path() {
        let msg = issue("server:\n  port: 8420\n  grpc_port: 9090\n");
        assert!(msg.contains("'server.grpc_port'"), "got: {msg}");
        assert!(msg.contains("gRPC"), "got: {msg}");
    }

    #[test]
    fn wildcard_segment_reports_the_concrete_name() {
        let msg = issue("realms:\n  acme:\n    saml_service_providers: []\n");
        assert!(
            msg.contains("'realms.acme.saml_service_providers'"),
            "got: {msg}"
        );
    }

    #[test]
    fn wildcard_matches_sequence_elements() {
        let yaml = "realms:\n  acme:\n    clients:\n      - id: web\n      - id: bank\n        profile: fapi2\n";
        let msg = issue(yaml);
        assert!(
            msg.contains("'realms.acme.clients.1.profile'"),
            "got: {msg}"
        );
    }

    #[test]
    fn kept_keys_are_not_reported() {
        let yaml = "server:\n  port: 8420\nrealms:\n  acme:\n    clients:\n      - id: web\n";
        assert!(removed_key_issue(yaml, FIXTURE).is_none());
    }

    #[test]
    fn prefix_of_a_removed_path_is_not_reported() {
        assert!(removed_key_issue("server:\n  port: 8420\n", FIXTURE).is_none());
        assert!(removed_key_issue("server:\n  grpc_port_note: x\n", FIXTURE).is_none());
    }

    #[test]
    fn invalid_yaml_is_left_to_the_typed_parse() {
        assert!(removed_key_issue("server: [unclosed", FIXTURE).is_none());
    }

    #[test]
    fn production_table_paths_are_well_formed() {
        for key in REMOVED_KEYS {
            assert!(!key.path.is_empty(), "empty path in REMOVED_KEYS");
            assert!(
                key.path.split('.').all(|s| !s.is_empty()),
                "malformed path {:?}",
                key.path
            );
            assert!(!key.feature.is_empty(), "no feature for {:?}", key.path);
        }
    }
}

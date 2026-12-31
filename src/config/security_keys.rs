use super::types::ValidationIssue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sensitivity {
    Value,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Consumer {
    At(&'static str),
    None,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SecurityKey {
    pub path: &'static str,
    pub consumer: Consumer,
    pub sensitivity: Sensitivity,
}

const fn key(path: &'static str, consumer: &'static str) -> SecurityKey {
    SecurityKey {
        path,
        consumer: Consumer::At(consumer),
        sensitivity: Sensitivity::Value,
    }
}

const fn secret(path: &'static str, consumer: &'static str) -> SecurityKey {
    SecurityKey {
        path,
        consumer: Consumer::At(consumer),
        sensitivity: Sensitivity::Secret,
    }
}

#[cfg(test)]
const fn unwired(path: &'static str) -> SecurityKey {
    SecurityKey {
        path,
        consumer: Consumer::None,
        sensitivity: Sensitivity::Value,
    }
}

pub(crate) const SECURITY_KEYS: &[SecurityKey] = &[
    key(
        "security.adaptive_backoff.durations",
        "src/abuse/backoff.rs (AdaptiveBackoffStore, via DeviceApprovalGuard)",
    ),
    key(
        "security.adaptive_backoff.offense_cooldown",
        "src/abuse/backoff.rs (AdaptiveBackoffStore, via DeviceApprovalGuard)",
    ),
    key(
        "security.allowed_hosts",
        "src/protocol/http/state.rs (host allowlist middleware)",
    ),
    key(
        "security.allowed_return_to_origins",
        "src/protocol/web/state.rs (WebState::allowed_return_to_origins)",
    ),
    key(
        "security.backup.export_rate_limit",
        "src/cli/serve/guards.rs (ExportRateLimiter wiring), src/protocol/http/auth.rs",
    ),
    key(
        "security.backup.tokens",
        "src/cli/serve/router.rs and src/cli/config_cmd.rs (BackupTokens), src/protocol/http/admin/backup.rs",
    ),
    secret(
        "security.backup.verify_key",
        "src/cli/serve/guards.rs (backup manifest verification), src/cli/backup.rs (backup restore)",
    ),
    key(
        "security.captcha.challenge_threshold",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/challenge.rs (IpChallengeStore, A-16)",
    ),
    key(
        "security.captcha.challenge_ttl_secs",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/challenge.rs (IpChallengeStore, A-16)",
    ),
    key(
        "security.captcha.kdf_pressure",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/runtime.rs (AbuseGuards, A-54)",
    ),
    key(
        "security.captcha.provider",
        "src/abuse/captcha/turnstile.rs, src/cli/serve/guards.rs",
    ),
    key(
        "security.captcha.window_secs",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/challenge.rs (IpChallengeStore, A-16)",
    ),
    key(
        "security.cross_realm_aggregation_cap.alert_threshold",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (CrossRealmAggregationCap, A-50)",
    ),
    key(
        "security.cross_realm_aggregation_cap.email_realm_hard_cap",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (CrossRealmAggregationCap, A-50)",
    ),
    key(
        "security.cross_realm_aggregation_cap.email_realm_soft_cap",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (CrossRealmAggregationCap, A-50)",
    ),
    key(
        "security.cross_realm_aggregation_cap.enabled",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (CrossRealmAggregationCap, A-50)",
    ),
    key(
        "security.cross_realm_aggregation_cap.window",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (CrossRealmAggregationCap, A-50)",
    ),
    key(
        "security.captcha.turnstile.site_key",
        "src/abuse/captcha/turnstile.rs",
    ),
    secret(
        "security.captcha.turnstile.secret_key",
        "src/abuse/captcha/turnstile.rs",
    ),
    key(
        "security.captcha.turnstile.verify_url",
        "src/abuse/captcha/turnstile.rs",
    ),
    key(
        "security.device_cookies.deny_list_capacity",
        "src/protocol/web/device_cookie.rs (DeviceCookies, A-53)",
    ),
    key(
        "security.device_cookies.enabled",
        "src/protocol/web/device_cookie.rs (DeviceCookies, A-53)",
    ),
    key(
        "security.device_cookies.max_failures",
        "src/protocol/web/device_cookie.rs (DeviceCookies, A-53)",
    ),
    key(
        "security.device_cookies.ttl_days",
        "src/protocol/web/device_cookie.rs (DeviceCookies, A-53)",
    ),
    key(
        "security.distributed_attack_detector.enabled",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (DistributedAttackDetector, A-3)",
    ),
    key(
        "security.distributed_attack_detector.ip_per_username_threshold",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (DistributedAttackDetector, A-3)",
    ),
    key(
        "security.distributed_attack_detector.username_per_ip_threshold",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (DistributedAttackDetector, A-3)",
    ),
    key(
        "security.distributed_attack_detector.window",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (DistributedAttackDetector, A-3)",
    ),
    secret(
        "security.dpop_nonce_secret",
        "src/cli/serve/guards.rs (DPoP nonce HMAC key)",
    ),
    key(
        "security.http2.max_concurrent_streams",
        "src/protocol/http/limits.rs (both accept loops)",
    ),
    key(
        "security.http2.max_pending_reset_streams",
        "src/protocol/http/limits.rs (both accept loops)",
    ),
    key(
        "security.jwks_rps_limit",
        "src/protocol/admin_auth.rs (JwksRateLimiter), src/cli/serve/guards.rs",
    ),
    secret("security.key_encryption_key", "src/storage/kek.rs"),
    key(
        "security.load_test_unthrottled",
        "src/cli/serve/guards.rs (loopback-gated)",
    ),
    key(
        "security.max_act_chain_depth",
        "src/identity/engine/agents.rs, src/identity/engine/token_issue.rs (act-chain ceiling), src/identity/engine/token_exchange.rs (actor chain depth), src/cli/serve/identity.rs",
    ),
    key(
        "security.login_providers.allowed_networks",
        "src/cli/serve/identity.rs (install_login_provider_policy) -> src/webhook/outbound_policy.rs",
    ),
    key(
        "security.login_providers.ca_file",
        "src/cli/serve/identity.rs (install_login_provider_policy) -> src/webhook/outbound_policy.rs",
    ),
    key(
        "security.outbound_volume_shield.email_hard_cap",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (OutboundVolumeShield, A-4)",
    ),
    key(
        "security.outbound_volume_shield.email_soft_cap",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (OutboundVolumeShield, A-4)",
    ),
    key(
        "security.outbound_volume_shield.enabled",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (OutboundVolumeShield, A-4)",
    ),
    key(
        "security.outbound_volume_shield.window",
        "src/config/abuse.rs (build_abuse_guards), src/abuse/detector.rs (OutboundVolumeShield, A-4)",
    ),
    key(
        "security.password.kdf.admin_max_in_flight",
        "src/config/validate.rs::resolve_admin_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.admin_max_queue_wait_ms",
        "src/config/validate.rs::resolve_admin_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.max_in_flight",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.max_queue_wait_ms",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.nice",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.pressure_window_secs",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.retry_after_seconds",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    key(
        "security.password.kdf.trusted_max_queue_wait_ms",
        "src/config/validate.rs::resolve_kdf_gate -> src/identity/kdf_gate.rs",
    ),
    secret(
        "security.password.pepper.key_hex",
        "src/config/validate.rs::resolve_pepper -> src/identity/credentials.rs",
    ),
    secret(
        "security.password.pepper.previous_key_hex",
        "src/config/validate.rs::resolve_pepper -> src/identity/credentials.rs",
    ),
    key(
        "security.password.pepper.previous_version",
        "src/config/validate.rs::resolve_pepper -> src/identity/credentials.rs",
    ),
    key(
        "security.password.pepper.version",
        "src/config/validate.rs::resolve_pepper -> src/identity/credentials.rs",
    ),
    key(
        "security.rate_limiting.admin_per_minute",
        "src/protocol/admin_auth.rs (AdminRateLimiter), src/cli/serve/guards.rs",
    ),
    key(
        "security.rate_limiting.login_per_account.lockout_seconds",
        "src/cli/serve/identity.rs (account lockout policy)",
    ),
    key(
        "security.rate_limiting.login_per_account.max_failures",
        "src/cli/serve/identity.rs (account lockout policy)",
    ),
    key(
        "security.rate_limiting.login_per_ip.max_attempts",
        "src/cli/serve/identity.rs (per-IP login limiter)",
    ),
    key(
        "security.rate_limiting.login_per_ip.window_seconds",
        "src/cli/serve/identity.rs (per-IP login limiter)",
    ),
    key(
        "security.rate_limiting.registration_per_hour",
        "src/identity/engine/registration.rs (per-IP registration limiter), src/cli/serve/identity.rs",
    ),
    key(
        "security.rate_limiting.token_per_minute",
        "src/protocol/admin_auth.rs (TokenRateLimiter), src/cli/serve/guards.rs",
    ),
    key("security.request_shaper.ip_rps", "src/abuse/shaper.rs"),
    key("security.request_shaper.realm_rps", "src/abuse/shaper.rs"),
    key(
        "security.reserved_slugs",
        "src/identity/engine/organizations.rs, src/identity/engine/realms.rs (slug reservation)",
    ),
    key(
        "security.slug_cooldown_days",
        "src/identity/keys.rs (slug reservation key TTL), src/cli/serve/identity.rs",
    ),
    key(
        "security.system_realm_audit_retention_days",
        "src/audit/engine.rs (retention of the system realm), src/cli/serve/identity.rs",
    ),
    key("security.tls.crl_paths", "src/protocol/tls.rs"),
    key(
        "security.tls.min_version",
        "src/protocol/tls.rs, src/cli/tls.rs",
    ),
];

pub(crate) const SECRET_KEYS_OUTSIDE_SECURITY: &[&str] = &[
    "metrics.bearer_token",
    "email.smtp.password",
    "email.sendgrid.api_key",
    "email.mailgun.api_key",
    "email.postmark.server_token",
    "email.mailtrap.api_key",
    "realms.*.scim.bearer_token",
    "realms.*.applications.*.client_secret",
    "realms.*.oauth_clients.*.client_secret",
    "realms.*.federation.providers.*.client_secret",
    "realms.*.federation.providers[].client_secret",
];

const AUTH_KEYS: &[SecurityKey] = &[
    key(
        "auth.session_ttl",
        "src/config/types/realm_conversion.rs -> src/identity/engine/sessions.rs (create_session reads \
         RealmConfig::session_ttl_micros)",
    ),
    key(
        "auth.password_memory_cost",
        "src/config/types/realm_conversion.rs -> src/cli/serve/identity.rs (base_credential_config)",
    ),
    key(
        "auth.password_time_cost",
        "src/config/types/realm_conversion.rs -> src/cli/serve/identity.rs (base_credential_config)",
    ),
    key(
        "auth.mfa_required",
        "src/config/types/realm_conversion.rs -> src/identity/engine/sessions.rs (create_session)",
    ),
    key(
        "auth.mfa_methods",
        "src/config/types/realm_conversion.rs -> src/identity/engine/mfa.rs (require_mfa_method gates \
         TOTP, WebAuthn, SMS-OTP and email-OTP enrolment and presentation)",
    ),
    key(
        "auth.passkey_requires_mfa",
        "src/config/types/realm_conversion.rs -> src/protocol/web/handlers/passkey_login.rs",
    ),
    key(
        "auth.session_max_concurrent",
        "src/config/types/realm_conversion.rs -> src/identity/engine/sessions.rs (max_concurrent_sessions)",
    ),
    key(
        "auth.session_over_limit_policy",
        "src/config/types/realm_conversion.rs -> src/identity/engine/sessions.rs (session_over_limit_policy)",
    ),
    key(
        "auth.session_absolute_timeout_secs",
        "src/config/types/realm_conversion.rs -> src/identity/types/session.rs (absolute_deadline)",
    ),
    key(
        "auth.session_idle_timeout_secs",
        "src/config/types/realm_conversion.rs -> src/identity/types/session.rs (idle_deadline)",
    ),
    key(
        "auth.webauthn_required",
        "src/config/types/realm_conversion.rs -> src/identity/engine/sessions.rs (create_session, use-time via \
         MfaProof::satisfies_webauthn_required) + src/protocol/web/required_action.rs \
         (inject_enroll_mfa_if_needed, enrolment-time)",
    ),
    key(
        "auth.passkey_prompt",
        "src/config/types/realm.rs (passkey_prompt) -> src/identity/passkey_prompt.rs (prompt_due)",
    ),
    key(
        "auth.passkey_prompt_interval_days",
        "src/config/types/realm.rs (passkey_prompt) -> src/identity/passkey_prompt.rs (prompt_due)",
    ),
    key(
        "auth.webauthn_resident_key",
        "src/config/types/realm_conversion.rs -> src/protocol/web/account.rs",
    ),
    key(
        "auth.webauthn_user_verification",
        "src/config/types/realm_conversion.rs -> src/protocol/web/handlers/passkey_login.rs",
    ),
];

pub(crate) fn registered_paths() -> impl Iterator<Item = &'static str> {
    SECURITY_KEYS.iter().chain(AUTH_KEYS.iter()).map(|k| k.path)
}

const MAPS_WITH_OWN_NAMES: &[&str] = &["security.backup.tokens"];

fn lookup_any(path: &str) -> Option<&'static SecurityKey> {
    lookup_in(SECURITY_KEYS, path).or_else(|| lookup_in(AUTH_KEYS, path))
}

fn lookup_in<'a>(registry: &'a [SecurityKey], path: &str) -> Option<&'a SecurityKey> {
    registry.iter().find(|k| {
        let rest = path.strip_prefix(k.path);
        rest.is_some_and(|rest| {
            rest.is_empty() || MAPS_WITH_OWN_NAMES.contains(&k.path) && rest.starts_with('.')
        })
    })
}

fn collect_leaves(prefix: &str, value: &serde_norway::Value, out: &mut Vec<(String, String)>) {
    match value {
        serde_norway::Value::Mapping(map) => {
            for (k, v) in map {
                let Some(name) = k.as_str() else { continue };
                let path = if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{prefix}.{name}")
                };
                match v {
                    serde_norway::Value::Mapping(_) => collect_leaves(&path, v, out),
                    other => out.push((path, scalar_text(other))),
                }
            }
        }
        other => out.push((prefix.to_string(), scalar_text(other))),
    }
}

fn scalar_text(value: &serde_norway::Value) -> String {
    match value {
        serde_norway::Value::String(s) => s.clone(),
        serde_norway::Value::Null => String::new(),
        other => format!("{other:?}"),
    }
}

pub(crate) fn liveness_issues(yaml: &str) -> Vec<ValidationIssue> {
    let mut issues = liveness_issues_against(SECURITY_KEYS, yaml);
    issues.extend(liveness_issues_in_block(AUTH_KEYS, yaml, "auth"));
    issues
}

fn liveness_issues_against(registry: &[SecurityKey], yaml: &str) -> Vec<ValidationIssue> {
    liveness_issues_in_block(registry, yaml, "security")
}

fn liveness_issues_in_block(
    registry: &[SecurityKey],
    yaml: &str,
    block: &str,
) -> Vec<ValidationIssue> {
    let Ok(root) = serde_norway::from_str::<serde_norway::Value>(yaml) else {
        return Vec::new();
    };
    let serde_norway::Value::Mapping(top) = &root else {
        return Vec::new();
    };
    let Some(section) = top
        .iter()
        .find(|(k, _)| k.as_str() == Some(block))
        .map(|(_, v)| v)
    else {
        return Vec::new();
    };
    if !matches!(section, serde_norway::Value::Mapping(_)) {
        return Vec::new();
    }

    let mut leaves = Vec::new();
    collect_leaves(block, section, &mut leaves);

    let mut issues = Vec::new();
    for (path, _) in &leaves {
        match lookup_in(registry, path) {
            None => issues.push(ValidationIssue {
                field: path.clone(),
                reason: format!(
                    "is not a registered configuration key. Every key under `{block}:` must \
                     name the module that consumes it in `src/config/security_keys.rs`; a key \
                     nobody reads is a control the operator believes is on and is not."
                ),
            }),
            Some(k) if k.consumer == Consumer::None => issues.push(ValidationIssue {
                field: path.clone(),
                reason: "is parsed but no code reads it, so setting it has no effect. Remove \
                         the key from your config; it is tracked in \
                         `src/config/security_keys.rs` and will start working once a consumer \
                         is wired."
                    .to_string(),
            }),
            Some(_) => {}
        }
    }
    issues
}

pub(crate) fn empty_secret_issues(yaml: &str) -> Vec<ValidationIssue> {
    let Ok(root) = serde_norway::from_str::<serde_norway::Value>(yaml) else {
        return Vec::new();
    };
    let mut leaves = Vec::new();
    collect_leaves("", &root, &mut leaves);

    let mut issues = Vec::new();
    for (path, text) in &leaves {
        if !text.is_empty() {
            continue;
        }
        let is_secret = lookup_any(path).is_some_and(|k| k.sensitivity == Sensitivity::Secret)
            || SECRET_KEYS_OUTSIDE_SECURITY
                .iter()
                .any(|pat| matches_pattern(pat, path));
        if is_secret {
            issues.push(ValidationIssue {
                field: path.clone(),
                reason: "must not be the empty string. An empty expected secret compares equal \
                         to a caller that supplied none, so the credential check passes for \
                         everyone. Remove the key to disable the check, or set a real value."
                    .to_string(),
            });
        }
    }
    issues
}

fn matches_pattern(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('.').collect();
    let seg: Vec<&str> = path.split('.').collect();
    if pat.len() != seg.len() {
        return false;
    }
    pat.iter()
        .zip(seg.iter())
        .all(|(p, s)| *p == "*" || p.trim_end_matches("[]") == *s)
}

#[must_use]
pub fn security_key_liveness_issues(yaml: &str) -> Vec<ValidationIssue> {
    liveness_issues(yaml)
}

pub fn registered_security_key_paths() -> impl Iterator<Item = &'static str> {
    registered_paths()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn registry_covers_every_security_leaf() {
        let source = concat!(
            include_str!("types.rs"),
            include_str!("types/security.rs"),
            include_str!("types/realm.rs")
        );
        let mut derived = derive_leaves(source, "SecurityYaml", "security");
        derived.extend(derive_leaves(source, "AuthConfig", "auth"));
        let registered: BTreeSet<&str> = registered_paths().collect();
        let derived_refs: BTreeSet<&str> = derived.iter().map(String::as_str).collect();

        let missing: Vec<&&str> = derived_refs.difference(&registered).collect();
        assert!(
            missing.is_empty(),
            "these `security:` / `auth:` keys exist in types.rs but are not registered in \
             SECURITY_KEYS / AUTH_KEYS — add each one with the module that consumes it: \
             {missing:?}"
        );

        let stale: Vec<&&str> = registered.difference(&derived_refs).collect();
        assert!(
            stale.is_empty(),
            "these registry entries no longer match a field in types.rs (renamed or \
             removed?): {stale:?}"
        );
    }

    #[test]
    fn every_registered_consumer_still_exists() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut failures: Vec<String> = Vec::new();
        for k in SECURITY_KEYS.iter().chain(AUTH_KEYS.iter()) {
            let Consumer::At(consumer) = k.consumer else {
                continue;
            };
            let field = k.path.rsplit('.').next().unwrap_or(k.path);
            let mut named_any = false;
            let mut named_outside_config = false;
            let mut mentions_field = false;
            for token in consumer.split_whitespace() {
                let file = token.trim_matches(|c: char| !c.is_ascii_graphic());
                let file = file.split("::").next().unwrap_or(file);
                let is_rust_source = std::path::Path::new(file)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
                if !file.starts_with("src/") || !is_rust_source {
                    continue;
                }
                named_any = true;
                if !file.starts_with("src/config/") {
                    named_outside_config = true;
                }
                let path = repo_root.join(file);
                assert!(
                    path.exists(),
                    "{}: registered consumer {file} does not exist",
                    k.path
                );
                let body = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("{}: reading {file}: {e}", k.path));
                if strip_tests(&strip_comments(&body)).contains(field) {
                    mentions_field = true;
                }
            }
            if !named_any {
                failures.push(format!(
                    "{}: the consumer entry names no `src/**.rs` file",
                    k.path
                ));
            } else if !named_outside_config {
                failures.push(format!(
                    "{}: the consumer entry names only files under `src/config/`. Every key is \
                     declared in `src/config/types.rs` and checked in `src/config/validate.rs`, \
                     so naming those is not evidence that anything reads the resolved value — \
                     name the module that acts on it",
                    k.path
                ));
            } else if !mentions_field {
                failures.push(format!(
                    "{}: no registered consumer file mentions `{field}` in live, non-test code \
                     (comments and `#[cfg(test)]` blocks are stripped before this check) — the \
                     key may have lost its consumer",
                    k.path
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} registered key(s) have no live consumer:\n  {}",
            failures.len(),
            failures.join("\n  ")
        );
    }

    #[test]
    fn every_registered_consumer_is_reachable_from_main() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let sources = live_sources(&repo_root.join("src"));
        let reachable = reachable_from_main(&sources);
        assert!(
            reachable.len() > 10,
            "the reachability walk found only {} files from `src/main.rs`; the graph is \
             broken and every assertion below would pass vacuously",
            reachable.len()
        );

        for k in SECURITY_KEYS.iter().chain(AUTH_KEYS.iter()) {
            let Consumer::At(consumer) = k.consumer else {
                continue;
            };
            let files = consumer_files(consumer);
            assert!(
                files.iter().any(|f| reachable.contains(f)),
                "{}: no registered consumer file is reachable from `fn main` \
                 ({files:?}). Nothing in the live call graph refers to any symbol these \
                 files define, so the key's consumer is dead code and setting the key does \
                 nothing",
                k.path
            );
        }
    }

    #[test]
    fn unwired_key_is_refused_only_when_explicitly_set() {
        let registry = &[
            unwired("security.jwks_rps_limit"),
            key("security.slug_cooldown_days", "src/config/reconcile.rs"),
        ];

        let set = "security:\n  jwks_rps_limit: 60\n";
        let issues = liveness_issues_against(registry, set);
        assert_eq!(
            issues.len(),
            1,
            "expected exactly one issue, got {issues:?}"
        );
        assert_eq!(issues[0].field, "security.jwks_rps_limit");
        assert!(
            issues[0].reason.contains("no code reads it"),
            "the operator must be told the key is dead, not merely unknown: {issues:?}"
        );

        let other = "security:\n  slug_cooldown_days: 30\n";
        assert!(
            liveness_issues_against(registry, other).is_empty(),
            "a registered, wired key must not be flagged"
        );

        assert!(
            liveness_issues_against(registry, "storage:\n  data_dir: \"/tmp/x\"\n").is_empty(),
            "a compiled-in default must never be flagged"
        );
    }

    #[test]
    fn the_shipped_registry_has_no_unwired_keys() {
        let dead: Vec<_> = SECURITY_KEYS
            .iter()
            .filter(|k| k.consumer == Consumer::None)
            .map(|k| k.path)
            .collect();
        assert!(
            dead.is_empty(),
            "these security keys parse but nothing reads them: {dead:?}"
        );
    }

    #[test]
    fn unknown_security_key_is_refused() {
        let issues = liveness_issues("security:\n  totally_made_up: true\n");
        assert_eq!(issues.len(), 1);
        assert!(issues[0]
            .reason
            .contains("not a registered configuration key"));
    }

    #[test]
    fn empty_secret_is_reported_and_empty_tunable_is_not() {
        let issues = empty_secret_issues("metrics:\n  bearer_token: \"\"\n");
        assert_eq!(issues.len(), 1, "got {issues:?}");
        assert_eq!(issues[0].field, "metrics.bearer_token");

        assert!(
            empty_secret_issues("server:\n  bind_address: \"\"\n").is_empty(),
            "a non-secret empty value is not this check's business"
        );
    }

    #[test]
    fn an_empty_key_of_any_mail_service_is_refused() {
        for key in [
            "smtp.password",
            "sendgrid.api_key",
            "mailgun.api_key",
            "postmark.server_token",
            "mailtrap.api_key",
        ] {
            let (service, name) = key.split_once('.').expect("service");
            let issues = empty_secret_issues(&format!("email: {{ {service}: {{ {name}: '' }} }}"));
            let fields: Vec<_> = issues.into_iter().map(|issue| issue.field).collect();
            assert_eq!(fields, [format!("email.{key}")]);
        }
    }

    #[test]
    fn wildcard_patterns_match_a_realm_scoped_secret() {
        assert!(matches_pattern(
            "realms.*.scim.bearer_token",
            "realms.acme.scim.bearer_token"
        ));
        assert!(!matches_pattern(
            "realms.*.scim.bearer_token",
            "realms.acme.scim.other"
        ));
    }

    fn consumer_files(consumer: &str) -> Vec<String> {
        consumer
            .split_whitespace()
            .filter_map(|token| {
                let file = token.trim_matches(|c: char| !c.is_ascii_graphic());
                let file = file.split("::").next().unwrap_or(file);
                let is_rust = std::path::Path::new(file)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
                (file.starts_with("src/") && is_rust).then(|| file.to_string())
            })
            .collect()
    }

    fn strip_comments(src: &str) -> String {
        let b: Vec<char> = src.chars().collect();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                '/' if i + 1 < b.len() && b[i + 1] == '/' => {
                    while i < b.len() && b[i] != '\n' {
                        i += 1;
                    }
                }
                '/' if i + 1 < b.len() && b[i + 1] == '*' => {
                    i += 2;
                    while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                        i += 1;
                    }
                    i = (i + 2).min(b.len());
                    out.push(' ');
                }
                'r' if i + 1 < b.len() && (b[i + 1] == '"' || b[i + 1] == '#') => {
                    let start = i;
                    i += 1;
                    let mut hashes = 0;
                    while i < b.len() && b[i] == '#' {
                        hashes += 1;
                        i += 1;
                    }
                    if i >= b.len() || b[i] != '"' {
                        out.push(b[start]);
                        i = start + 1;
                        continue;
                    }
                    i += 1;
                    while i < b.len() {
                        if b[i] == '"' && b[i + 1..].iter().take(hashes).all(|c| *c == '#') {
                            i += 1 + hashes;
                            break;
                        }
                        i += 1;
                    }
                    out.extend(&b[start..i.min(b.len())]);
                }
                '"' => {
                    let start = i;
                    i += 1;
                    while i < b.len() && b[i] != '"' {
                        i += if b[i] == '\\' { 2 } else { 1 };
                    }
                    i = (i + 1).min(b.len());
                    out.extend(&b[start..i]);
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        out
    }

    fn strip_tests(src: &str) -> String {
        const MARKER: &str = "#[cfg(test)]";
        let mut out = src.to_string();
        while let Some(at) = out.find(MARKER) {
            let rest = &out[at + MARKER.len()..];
            let Some(end) = cfg_item_end(rest) else {
                out.truncate(at);
                break;
            };
            out.replace_range(at..at + MARKER.len() + end, "");
        }
        out
    }

    fn cfg_item_end(rest: &str) -> Option<usize> {
        let mut depth = 0usize;
        for (i, c) in rest.char_indices() {
            match c {
                ';' if depth == 0 => return Some(i + 1),
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn live_sources(dir: &std::path::Path) -> std::collections::BTreeMap<String, String> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut out = std::collections::BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let Ok(body) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    let Ok(rel) = path.strip_prefix(root) else {
                        continue;
                    };
                    out.insert(
                        rel.to_string_lossy().replace('\\', "/"),
                        strip_tests(&strip_comments(&body)),
                    );
                }
            }
        }
        out
    }

    const GENERIC_SYMBOLS: &[&str] = &[
        "new", "default", "from", "into", "run", "get", "set", "build", "init", "next", "name",
        "path", "value", "state", "config", "error", "Error", "Config", "State", "Value", "Result",
        "tests", "main", "len", "push", "insert", "check", "parse", "clone", "Builder", "Request",
        "Response", "Handler", "Entry", "Key", "Id",
    ];

    fn symbol_defs(
        sources: &std::collections::BTreeMap<String, String>,
    ) -> std::collections::HashMap<String, Vec<String>> {
        const KINDS: &[&str] = &[
            "fn ", "struct ", "enum ", "trait ", "const ", "static ", "type ", "union ",
        ];
        let mut defs: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for (file, body) in sources {
            for line in body.lines() {
                let t = line.trim_start();
                for kind in KINDS {
                    let Some(rest) = t
                        .find(kind)
                        .filter(|i| *i < 40)
                        .map(|i| &t[i + kind.len()..])
                    else {
                        continue;
                    };
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if name.len() >= 4 && !GENERIC_SYMBOLS.contains(&name.as_str()) {
                        defs.entry(name).or_default().push(file.clone());
                    }
                    break;
                }
            }
        }
        defs
    }

    fn identifiers(body: &str) -> std::collections::HashSet<&str> {
        body.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|t| t.len() >= 4)
            .collect()
    }

    fn reachable_from_main(
        sources: &std::collections::BTreeMap<String, String>,
    ) -> std::collections::BTreeSet<String> {
        let defs = symbol_defs(sources);
        let mut reached: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut frontier = vec!["src/main.rs".to_string()];
        reached.insert("src/main.rs".to_string());
        while let Some(file) = frontier.pop() {
            let Some(body) = sources.get(&file) else {
                continue;
            };
            for ident in identifiers(body) {
                let Some(owners) = defs.get(ident) else {
                    continue;
                };
                for owner in owners {
                    if reached.insert(owner.clone()) {
                        frontier.push(owner.clone());
                    }
                }
            }
        }
        reached
    }

    fn derive_leaves(source: &str, root_struct: &str, prefix: &str) -> Vec<String> {
        let lines: Vec<&str> = source.lines().collect();
        let mut structs: std::collections::HashMap<String, Vec<(String, String)>> =
            std::collections::HashMap::new();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("pub struct ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let mut fields = Vec::new();
            for body in &lines[i + 1..] {
                if body.starts_with('}') {
                    break;
                }
                let b = body.trim();
                let Some(decl) = b.strip_prefix("pub ") else {
                    continue;
                };
                let Some(stripped) = decl.strip_suffix(',') else {
                    continue;
                };
                let Some((field, ty)) = stripped.split_once(": ") else {
                    continue;
                };
                if field.contains(' ') {
                    continue;
                }
                fields.push((field.to_string(), ty.to_string()));
            }
            structs.insert(name, fields);
        }

        fn walk(
            structs: &std::collections::HashMap<String, Vec<(String, String)>>,
            ty: &str,
            prefix: &str,
            out: &mut Vec<String>,
            depth: usize,
        ) {
            if depth > 6 {
                return;
            }
            let Some(fields) = structs.get(ty) else {
                return;
            };
            for (field, field_ty) in fields {
                let inner = field_ty
                    .strip_prefix("Option<")
                    .and_then(|s| s.strip_suffix('>'))
                    .unwrap_or(field_ty);
                let base: String = inner
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let path = format!("{prefix}.{field}");
                if structs.contains_key(&base) {
                    walk(structs, &base, &path, out, depth + 1);
                } else {
                    out.push(path);
                }
            }
        }

        let mut out = Vec::new();
        walk(&structs, root_struct, prefix, &mut out, 0);
        assert!(
            !out.is_empty(),
            "derive_leaves found no fields on `{root_struct}` — the struct was renamed or the \
             parser no longer matches its declaration, which would make every assertion built \
             on it pass vacuously"
        );
        out
    }
}

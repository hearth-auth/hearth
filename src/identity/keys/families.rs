use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    Swept(&'static str),
    WithItsOwner(&'static str),
    Never(&'static str),
}

use Ends::{Never, Swept, WithItsOwner};

const USER: Ends = WithItsOwner("the user");
const CLIENT: Ends = WithItsOwner("the client");
const AGENT: Ends = WithItsOwner("the agent");
const ORGANIZATION: Ends = WithItsOwner("the organization");
const REALM: Ends = WithItsOwner("the realm");
const PROVIDER: Ends = WithItsOwner("the identity provider");
const ROLE_OR_GROUP: Ends = WithItsOwner("the role, group, permission or scope");
const SETTING: Ends = Never("one row that is rewritten");

const KEY_FAMILIES: &[(&str, Ends)] = &[
    ("aat:rec:", Swept("sweep_aat_records")),
    ("aat:rev:", Swept("sweep_aat_revocations")),
    ("agt:actor:jti:", Swept("sweep_actor_jtis")),
    ("agt:cred:", AGENT),
    (
        "agt:dpop:block:jkt:",
        Never("a block lasts until an administrator lifts it"),
    ),
    ("agt:dpop:jti:", Swept("sweep_dpop_jtis")),
    ("agt:dpop:nonce-secret", REALM),
    ("agt:id:", AGENT),
    ("agt:owner:", AGENT),
    ("appreq:asked:", Swept("sweep_approval_requests")),
    ("appreq:cap-jti:", Swept("sweep_approval_records")),
    ("appreq:id:", Swept("sweep_approval_records")),
    ("appreq:indexed-by-user", SETTING),
    ("appreq:list:", Swept("sweep_approval_records")),
    ("appreq:notice:", Swept("sweep_approval_requests")),
    ("appreq:outbox:", Swept("sweep_approval_requests")),
    ("appreq:pending:", Swept("sweep_approval_requests")),
    ("appreq:user:", Swept("sweep_approval_records")),
    ("audit:action:", Swept("prune_realm_audit")),
    ("audit:actor:", Swept("prune_realm_audit")),
    ("audit:anchor:", REALM),
    ("audit:chain:head", REALM),
    ("audit:config:retention", REALM),
    ("audit:evt:", Swept("prune_realm_audit")),
    ("audit:hmac:key", REALM),
    ("audit:restored:", Swept("prune_realm_audit")),
    ("cleanup:time", SETTING),
    ("config:applied_files", SETTING),
    (
        "config:migration:destination:",
        Never("one row per moved realm of the file"),
    ),
    (
        "config:migration:hist:",
        Never("the record of a finished move of a realm"),
    ),
    (
        "config:migration:progress:",
        WithItsOwner("the move of the realm"),
    ),
    ("config:orphan:", WithItsOwner("the entry of the file")),
    ("config:snapshot:v1", SETTING),
    ("consumed:", Swept("sweep_consumed_markers")),
    ("cred:history:", USER),
    ("cred:user:", USER),
    ("demo:seed:count", SETTING),
    ("dgrant:id:", Swept("sweep_delegation_grants")),
    ("dgrant:parent:", Swept("sweep_delegation_parent_index")),
    ("dgrant:stopped:", USER),
    ("dgrant:user:", Swept("sweep_delegation_grants")),
    ("email:change:", Swept("sweep_address_links")),
    ("email:former:", USER),
    ("email:pending_otp:", Swept("sweep_mail_codes")),
    ("email:resend_count:", Swept("sweep_mail_codes")),
    ("email:reserved:", Swept("sweep_email_reservations")),
    ("email:verify:", Swept("sweep_address_links")),
    ("fed:confirm:", Swept("sweep_federation_states")),
    ("fed:ext:", USER),
    ("fed:ext_fwd:", USER),
    ("fed:idp:", PROVIDER),
    ("fed:state:", Swept("sweep_federation_states")),
    ("magic:link:", Swept("sweep_magic_links")),
    ("magic:newest:", Swept("sweep_magic_links")),
    ("mfa:dek:key", SETTING),
    ("mfa:guesses:", Swept("forget_old_mfa_guesses")),
    ("mfa:nonce:", Swept("sweep_mfa_nonces")),
    ("mfa:totp:", USER),
    ("oauth:ca-jti:", Swept("sweep_client_assertion_jtis")),
    ("oauth:client:", CLIENT),
    ("oauth:code:", Swept("sweep_auth_codes")),
    ("oauth:consent:", USER),
    ("oauth:device:", Swept("sweep_device_codes")),
    ("oauth:family-revoked:", Swept("sweep_grant_families")),
    ("oauth:family:", Swept("sweep_grant_families")),
    ("oauth:jar-jti:", Swept("sweep_jar_jtis")),
    ("oauth:jb-jti:", Swept("sweep_legacy_assertion_jtis")),
    ("oauth:nonce:", Swept("sweep_oidc_nonces")),
    ("oauth:par:", Swept("sweep_par_requests")),
    ("oauth:pending_auth:", Swept("sweep_pending_tickets")),
    ("oauth:revjti:", Swept("sweep_revoked_jtis")),
    ("oauth:session_child:", Swept("sweep_session_parent_links")),
    ("oauth:session_fam:", Swept("sweep_session_family_index")),
    ("oauth:session_parent:", Swept("sweep_session_parent_links")),
    ("oauth:ucode:", Swept("sweep_device_codes")),
    ("org:id:", ORGANIZATION),
    ("org:slug:", ORGANIZATION),
    ("orgi:id:", Swept("sweep_invitations")),
    ("orgi:list:", Swept("sweep_invitations")),
    ("orgi:org:", Swept("sweep_invitations")),
    ("orgi:token:", Swept("sweep_invitations")),
    ("orgm:org:", USER),
    ("orgm:user:", USER),
    ("ra:gen:", USER),
    ("rba:", REALM),
    ("rba:assign:group:", ROLE_OR_GROUP),
    ("rba:assign:pri:", USER),
    ("rba:assign:role:", ROLE_OR_GROUP),
    ("rba:assign:user:", USER),
    ("rba:first_administrator", SETTING),
    ("rba:gm:group:", ROLE_OR_GROUP),
    ("rba:gm:member:", ROLE_OR_GROUP),
    ("rba:group:", ROLE_OR_GROUP),
    ("rba:group:slug:", ROLE_OR_GROUP),
    ("rba:group_use:", ROLE_OR_GROUP),
    ("rba:hierarchy:group", SETTING),
    ("rba:hierarchy:role", SETTING),
    ("rba:operator_turn", SETTING),
    ("rba:org_role:", ORGANIZATION),
    ("rba:perm:", ROLE_OR_GROUP),
    ("rba:res_scope:", ROLE_OR_GROUP),
    ("rba:rights", SETTING),
    ("rba:role:", ROLE_OR_GROUP),
    ("rba:role:name:", ROLE_OR_GROUP),
    ("rba:role_use:", ROLE_OR_GROUP),
    ("rba:scope:", ROLE_OR_GROUP),
    ("rba:user_perm:", USER),
    ("rba:user_perm:by_perm:", USER),
    ("realm:id:", REALM),
    ("realm:idtoken_rsa:", REALM),
    ("realm:idtoken_rsa_retiring:", Swept("sweep_retiring_keys")),
    ("realm:key:", REALM),
    ("realm:keygen:", REALM),
    ("realm:name:", REALM),
    (
        "realm:retired:",
        Never("a restore must not bring a retired key back"),
    ),
    ("realm:retiring:", Swept("sweep_retiring_keys")),
    ("realm:saml_key:", REALM),
    ("realm_move:copy:", USER),
    ("req:done:", Swept("sweep_repeat_marks")),
    ("rl:", Swept("sweep_rate_tracker_rows")),
    ("rl:audit_owed:", Swept("pay_owed_rows")),
    ("rl:client_metadata:", USER),
    ("rl:ip-login:", Swept("sweep_rate_tracker_rows")),
    ("rl:mfa:", Swept("sweep_rate_tracker_rows")),
    ("rl:prompt_none:", USER),
    ("rl:rml:", Swept("sweep_rate_tracker_rows")),
    ("rl:rpwreset:", Swept("sweep_rate_tracker_rows")),
    ("rl:rreg-email:", Swept("sweep_rate_tracker_rows")),
    ("rl:user:", Swept("forget_attempt_failures")),
    ("rs:id:", WithItsOwner("the protected resource")),
    ("rs:uri:", WithItsOwner("the protected resource")),
    ("rst:token:", Swept("sweep_password_links")),
    ("rst:wm:", USER),
    ("saml:asn:", Swept("sweep_saml_assertions")),
    ("saml:state:", Swept("sweep_saml_states")),
    ("scim:ext_group:", ORGANIZATION),
    ("scim:ext_group_fwd:", ORGANIZATION),
    ("scim:ext_user:", USER),
    ("scim:ext_user_fwd:", USER),
    ("ses:access_gen:", USER),
    ("ses:access_gen_realm", SETTING),
    ("ses:ct:", Swept("sweep_sessions")),
    ("ses:id:", Swept("sweep_sessions")),
    ("ses:latest:", USER),
    ("ses:live:", Swept("sweep_sessions")),
    ("ses:user:", Swept("sweep_sessions")),
    ("slug:", Swept("sweep_slug_reservations")),
    ("slug:org:", Swept("sweep_slug_reservations")),
    ("slug:realm:", Swept("sweep_slug_reservations")),
    ("sys:control:epoch", SETTING),
    ("sys:global:key", SETTING),
    ("sys:kek:enrolled", SETTING),
    ("sys:oidc:rsa:", Swept("purge_legacy_oidc_rsa_keys")),
    ("sys:oidc:rsa:key", Swept("purge_legacy_oidc_rsa_keys")),
    (
        "sys:oidc:rsa:retiring:",
        Swept("purge_legacy_oidc_rsa_keys"),
    ),
    ("sys:web:cookie_secret", SETTING),
    ("txn:used:", Swept("sweep_transaction_ids")),
    ("usr:email:", USER),
    ("usr:id:", USER),
    ("usr:link_mark:", USER),
    ("usr:lw:", USER),
    ("usr:passkey_prompt:", USER),
    ("usr:sign_in_removal:", USER),
    ("usr:sort:", USER),
    ("usr:srch:doc:", USER),
    ("usr:srch:fwd:", USER),
    ("usr:srch:gen", SETTING),
    ("usr:srch:ob:", Swept("merge_search_outbox")),
    ("usr:srch:p:", USER),
    ("usr:srch:seq", SETTING),
    ("webauthn:cred:", USER),
    ("webauthn:disc:", USER),
    ("wh:dlv:", Swept("sweep_webhook_deliveries")),
    ("wh:id:", WithItsOwner("the webhook")),
    ("wh:pending:", WithItsOwner("the webhook")),
    ("wh:sub:", WithItsOwner("the webhook")),
    ("xrealm:from:", WithItsOwner("the policy")),
    ("xrealm:pol:", WithItsOwner("the policy")),
];

const KEY_SOURCES: [&str; 8] = [
    include_str!("../keys.rs"),
    include_str!("short_lived.rs"),
    include_str!("../user_index.rs"),
    include_str!("../search_index.rs"),
    include_str!("../../core/keyspace.rs"),
    include_str!("../../rbac/keys.rs"),
    include_str!("../../webhook/keys.rs"),
    include_str!("../../audit/keys.rs"),
];

fn key_family(literal: &str) -> Option<&str> {
    let family = literal.split('{').next()?;
    let (first, _) = family.split_once(':')?;
    let is_name = |c: char| c.is_ascii_lowercase() || c == '_';
    (!first.is_empty() && first.chars().all(is_name)).then_some(family)
}

fn families_in(source: &str) -> BTreeSet<&str> {
    let code = source.split("#[cfg(test)]").next().unwrap_or_default();
    let literals = code.split('"').skip(1).step_by(2);
    literals.filter_map(key_family).collect()
}

#[test]
fn every_kind_of_key_says_who_deletes_it() {
    let listed: BTreeSet<&str> = KEY_FAMILIES.iter().map(|(family, _)| *family).collect();
    let written: BTreeSet<&str> = KEY_SOURCES.iter().flat_map(|s| families_in(s)).collect();

    let unlisted: Vec<_> = written.difference(&listed).collect();
    assert_eq!(
        unlisted,
        Vec::<&&str>::new(),
        "a new kind of key belongs into `KEY_FAMILIES` with who deletes it; a row that ends by \
         itself also needs a sweep in `src/identity/cleanup`"
    );
    let gone: Vec<_> = listed.difference(&written).collect();
    assert_eq!(gone, Vec::<&&str>::new(), "no code writes these any more");
}

#[test]
fn a_new_kind_of_key_is_noticed() {
    let source = "const A: &str = \"new:kind:\"; format!(\"other:{id}\"); \"not a key\"";
    assert_eq!(families_in(source), BTreeSet::from(["new:kind:", "other:"]));
}

#[test]
fn every_named_sweep_exists() {
    let sweeps = [
        include_str!("../cleanup.rs"),
        include_str!("../cleanup/over.rs"),
        include_str!("../cleanup/ended.rs"),
        include_str!("../audit_prune.rs"),
        include_str!("../../audit/engine/owed.rs"),
        include_str!("../engine/store.rs"),
        include_str!("../engine/retired_keys.rs"),
        include_str!("../engine/mfa_single_use.rs"),
        include_str!("../engine/approval.rs"),
        include_str!("../engine/oauth.rs"),
        include_str!("../engine/search_merge.rs"),
    ];
    let missing: Vec<&str> = KEY_FAMILIES
        .iter()
        .filter_map(|(_, ends)| match ends {
            Swept(sweep) => Some(*sweep),
            WithItsOwner(_) | Never(_) => None,
        })
        .filter(|sweep| !sweeps.iter().any(|s| s.contains(&format!("fn {sweep}("))))
        .collect();
    assert_eq!(missing, Vec::<&str>::new());
}

use super::*;

fn trusted_proxy_issues(entries: &[&str]) -> Vec<ValidationIssue> {
    let list = entries
        .iter()
        .map(|e| format!("\"{e}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let yaml = "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nserver:\n  bind_address: \"0.0.0.0\"\n  trust_forwarded_proto: true\n  \
           trusted_proxies: ["
        + &list
        + "]\nstorage:\n  data_dir: \"/tmp/hea-g3\"\n";
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field.starts_with("server.trusted_proxies"))
        .collect()
}

#[test]
fn cidr_trusted_proxies_are_accepted() {
    let issues = trusted_proxy_issues(&["10.42.0.0/16", "2001:db8:42::/48", "10.0.0.7"]);
    assert!(issues.is_empty(), "valid ranges and addresses: {issues:?}");
}

#[test]
fn a_malformed_trusted_proxy_is_refused() {
    for bad in [
        "proxy.internal",
        "10.0.0.0/",
        "10.0.0.0/+8",
        "10.0.0.0/33",
        "10.0.0.7:443",
    ] {
        let issues = trusted_proxy_issues(&[bad]);
        assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
        assert_eq!(issues[0].field, "server.trusted_proxies[0]");
        assert!(
            issues[0].reason.contains(bad),
            "reason names the entry: {issues:?}"
        );
    }
}

#[test]
fn a_trusted_proxy_cidr_with_host_bits_is_refused_and_the_network_named() {
    let issues = trusted_proxy_issues(&["10.0.0.1", "10.42.1.7/16"]);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].field, "server.trusted_proxies[1]");
    assert!(
        issues[0].reason.contains("10.42.0.0/16"),
        "the refusal must name the network form; got: {}",
        issues[0].reason
    );
}

#[test]
fn catch_all_and_overly_broad_trusted_proxies_are_refused() {
    for bad in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0",
        "::",
        "0.0.0.0/8",
        "8.0.0.0/7",
        "2000::/3",
    ] {
        let issues = trusted_proxy_issues(&[bad]);
        assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
    }
}

fn peer_address_issues(addr: &str) -> Vec<ValidationIssue> {
    let yaml = format!(
        "cluster:\n  node_id: 1\n  experimental_opt_in: true\n  \
         peer_address: \"{addr}\"\n  peers:\n    \
         - id: 2\n      address: \"hearth-2.internal:8421\"\n  \
         tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
         tls_key_path: \"/etc/hearth/peer.key\"\n  \
         tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
    );
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field.starts_with("cluster."))
        .collect()
}

fn wildcard_issues(node_id: u64, extra: &str, own: &str, peer: &str) -> Vec<String> {
    let yaml = format!(
        "cluster:\n  node_id: {node_id}\n  experimental_opt_in: true\n{extra}  \
         peer_address: \"{own}\"\n  peers:\n    \
         - id: 2\n      address: \"{peer}\"\n  \
         tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
         tls_key_path: \"/etc/hearth/peer.key\"\n  \
         tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
    );
    Config::from_yaml_str_unchecked(&yaml)
        .expect("parses")
        .validate_all()
        .into_iter()
        .filter(|i| i.field.starts_with("cluster."))
        .map(|i| format!("{}: {}", i.field, i.reason))
        .collect()
}

#[test]
fn a_wildcard_that_would_become_a_dial_address_is_refused() {
    let peer = "10.0.0.2:8421";
    for wildcard in ["0.0.0.0:8421", "[::]:8421", "[::ffff:0.0.0.0]:8421"] {
        let issues = wildcard_issues(1, "", wildcard, peer);
        assert_eq!(issues.len(), 1, "{wildcard}: {issues:?}");
        assert!(
            issues[0].starts_with("cluster.peer_address: ") && issues[0].contains("dial"),
            "{issues:?}"
        );
        let issues = wildcard_issues(1, "", "10.0.0.1:8421", wildcard);
        assert_eq!(issues.len(), 1, "peer {wildcard}: {issues:?}");
        assert!(
            issues[0].starts_with("cluster.peers[0].address: "),
            "{issues:?}"
        );

        let not_the_initialiser = wildcard_issues(3, "", wildcard, peer);
        assert!(not_the_initialiser.is_empty(), "{not_the_initialiser:?}");
        let joining = wildcard_issues(1, "  join_existing: true\n", wildcard, peer);
        assert!(joining.is_empty(), "{joining:?}");
    }
}

fn cluster_opt_in_issues(extra: &str) -> Vec<ValidationIssue> {
    let yaml = format!(
        "cluster:\n  node_id: 1\n{extra}  peer_address: \"10.0.0.1:8421\"\n  peers:\n    \
         - id: 2\n      address: \"hearth-2.internal:8421\"\n  \
         tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
         tls_key_path: \"/etc/hearth/peer.key\"\n  \
         tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
    );
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field == "cluster.experimental_opt_in")
        .collect()
}

#[test]
fn a_cluster_without_the_experimental_opt_in_is_refused() {
    for extra in ["", "  experimental_opt_in: false\n"] {
        let issues = cluster_opt_in_issues(extra);
        assert_eq!(issues.len(), 1, "{extra:?} must be refused: {issues:?}");
        let reason = &issues[0].reason;
        assert!(
            reason.contains("experimental") && reason.contains("docs/guides/clustering.md"),
            "the reason says why and where to read: {reason}"
        );
    }
    let issues = cluster_opt_in_issues("  experimental_opt_in: true\n");
    assert!(issues.is_empty(), "the opt-in is accepted: {issues:?}");
}

#[test]
fn a_peer_address_that_cannot_be_bound_is_refused() {
    for good in ["10.0.0.1:8421", "[::1]:8421", "[fd00::7]:7443"] {
        let issues = peer_address_issues(good);
        assert!(issues.is_empty(), "'{good}' is bindable: {issues:?}");
    }
    for bad in [
        "n1:7443",
        "hearth-1.internal:8421",
        "10.0.0.1",
        "::1:8421",
        "",
    ] {
        let issues = peer_address_issues(bad);
        assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
        assert_eq!(issues[0].field, "cluster.peer_address");
        assert!(
            issues[0].reason.contains(&format!("'{bad}'")),
            "the reason names the value: {issues:?}"
        );
    }
}

#[test]
fn a_loopback_cidr_is_refused_on_a_public_listener() {
    let issues = trusted_proxy_issues(&["127.0.0.0/8"]);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0].reason.contains("loopback"), "{issues:?}");
}

#[test]
fn validation_agrees_with_the_runtime_parser() {
    for entry in [
        "10.0.0.7",
        "10.42.0.0/16",
        "2001:db8::/32",
        "::ffff:10.0.0.7",
        "10.0.0.7/8",
        "0.0.0.0/0",
        "10.0.0.0/08",
        "junk",
        " 10.0.0.7",
    ] {
        let validated = trusted_proxy_issues(&[entry]).is_empty();
        let parsed = crate::core::TrustedProxies::parse([entry]).is_ok();
        assert_eq!(
            validated, parsed,
            "'{entry}': validate={validated} runtime={parsed}"
        );
    }
}

fn cidr_policy_issues(allow: &[&str], deny: &[&str]) -> Vec<ValidationIssue> {
    let list = |v: &[&str]| {
        v.iter()
            .map(|e| format!("\"{e}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let yaml = format!(
        "realms:\n  acme:\n    security:\n      cidr_policy:\n        allow: [{}]\n        \
         deny: [{}]\n",
        list(allow),
        list(deny)
    );
    Config::from_yaml_str_unchecked(&yaml)
        .expect("parses")
        .validate_all()
        .into_iter()
        .filter(|i| i.field.contains("cidr_policy"))
        .collect()
}

#[test]
fn cidr_policy_entries_the_runtime_refuses_are_refused_naming_realm_and_entry() {
    let issues = cidr_policy_issues(
        &["10.0.0.0/8", "10.1.2.255/24"],
        &["198.51.100.0/+24", "fe80::1%eth0"],
    );
    let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "realms.acme.security.cidr_policy.allow[1]",
            "realms.acme.security.cidr_policy.deny[0]",
            "realms.acme.security.cidr_policy.deny[1]",
        ],
        "{issues:?}"
    );
    assert!(issues[0].reason.contains("'10.1.2.255/24'"), "{issues:?}");
    assert!(
        issues[0].reason.contains("10.1.2.0/24"),
        "host bits: the refusal names the network form; got {}",
        issues[0].reason
    );
    assert!(
        issues[1].reason.contains("'198.51.100.0/+24'"),
        "{issues:?}"
    );
}

#[test]
fn cidr_policy_accepts_broad_ranges_and_bare_addresses() {
    let issues = cidr_policy_issues(
        &["10.0.0.0/8", "2001:db8::/32", "192.0.2.7", "::/0"],
        &["0.0.0.0/0", "198.51.100.0/24"],
    );
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn cidr_policy_validation_agrees_with_the_runtime_parser() {
    for entry in [
        "10.0.0.0/8",
        "192.0.2.7",
        "0.0.0.0/0",
        "::/0",
        "::ffff:192.0.2.0/120",
        "10.1.2.255/24",
        "10.0.0.0/+8",
        "10.0.0.0/08",
        "[2001:db8::]/32",
        "10.0.0.0:443/8",
        "fe80::1%eth0",
        "junk",
    ] {
        let validated = cidr_policy_issues(&[entry], &[]).is_empty();
        let parsed = crate::abuse::cidr::parse_entry(entry).is_ok();
        assert_eq!(
            validated, parsed,
            "'{entry}': validate={validated} runtime={parsed}"
        );
    }
}

#[test]
fn a_plain_ip_trusted_proxy_is_still_accepted() {
    let yaml = "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nserver:\n  trusted_proxies: [\"10.0.0.1\", \"2001:db8::1\"]\n\
           storage:\n  data_dir: \"/tmp/hea-26-24b\"\n";
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    let issues = config.validate_all();
    assert!(
        !issues
            .iter()
            .any(|i| i.field.starts_with("server.trusted_proxies")),
        "a list of plain IPv4 and IPv6 addresses must be accepted: {issues:?}"
    );
}

#[test]
fn trust_forwarded_proto_without_trusted_proxies_is_refused_in_production() {
    let yaml = "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nserver:\n  trust_forwarded_proto: true\n\
           storage:\n  data_dir: \"/tmp/hea-19-12\"\n";
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    let issues = config.validate_all();
    let hit = issues
        .iter()
        .find(|i| i.field == "server.trust_forwarded_proto")
        .unwrap_or_else(|| {
            panic!("trust_forwarded_proto with no trusted_proxies must be refused: {issues:?}")
        });
    assert!(
        hit.reason.contains("trusted_proxies"),
        "the refusal must name the key that fixes it; got: {}",
        hit.reason
    );
    assert!(config.validate().is_err(), "validate() must refuse it too");
}

#[test]
fn trust_forwarded_proto_with_trusted_proxies_is_accepted() {
    let yaml = "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nserver:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"10.0.0.1\"]\n\
           storage:\n  data_dir: \"/tmp/hea-19-12b\"\n";
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    let issues = config.validate_all();
    assert!(
        !issues
            .iter()
            .any(|i| i.field == "server.trust_forwarded_proto"),
        "a proxy list makes the header trustworthy; got {issues:?}"
    );
}

#[test]
fn empty_trusted_proxies_warns_for_every_listener() {
    for bind_address in ["0.0.0.0", "127.0.0.1"] {
        let mut server = ServerConfig {
            bind_address: bind_address.to_string(),
            trusted_proxies: Vec::new(),
            ..ServerConfig::default()
        };
        let warnings = super::deferred_server_warnings(&server);
        assert_eq!(warnings.len(), 1, "{bind_address}: {warnings:?}");
        assert!(
            warnings[0].contains("server.trusted_proxies") && warnings[0].contains("429"),
            "{bind_address}: {}",
            warnings[0]
        );
        server.trusted_proxies = vec!["10.0.0.7".to_string()];
        assert_eq!(
            super::deferred_server_warnings(&server),
            [] as [std::string::String; 0],
            "{bind_address}"
        );
    }
}

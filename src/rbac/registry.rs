use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::{ClaimMapping, ClaimProfile, ClaimSource, RealmId};

use super::chain::chain_levels;
use super::resolve::MAX_ROLE_DEPTH;
use super::types::{PermissionDefinition, ProtectedResource, Role, RoleId, ScopeBundle};

pub const TIER2_CLAIMS: &[&str] = &[
    "employee_id",
    "department",
    "cost_center",
    "tenant_id",
    "org_id",
    "oid",
    "roles",
    "groups",
    "permissions",
];

pub const TIER1_CLAIMS: &[&str] = &[
    "iss",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "sub",
    "tid",
    "permissions",
    "scope",
    "sid",
    "oid",
    "nonce",
    "auth_time",
    "acr",
    "amr",
    "azp",
    "at_hash",
    "c_hash",
    "s_hash",
    "client_id",
    "cnf",
    "act",
    "actor",
    "email_verified",
    "phone_number_verified",
];

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    InvalidPermissionName {
        name: String,
        reason: String,
    },
    InvalidScopeBundleName {
        name: String,
        reason: String,
    },
    UndeclaredPermissionInRole {
        role_name: String,
        permission: String,
    },
    UndeclaredPermissionInBundle {
        bundle_name: String,
        permission: String,
    },
    DuplicateClientSlug {
        slug: String,
        clients: Vec<String>,
    },
    UnknownAllowedClient {
        claim: String,
        slug: String,
    },
    EmptyScopeBundle {
        bundle_name: String,
    },
    UndeclaredParentRole {
        role_name: String,
        parent_id: String,
    },
    RoleParentCycle {
        role_name: String,
    },
    RoleParentDepthExceeded {
        role_name: String,
        limit: usize,
    },
    ForbiddenClaimTarget {
        claim: String,
    },
    InvalidClaimName {
        claim: String,
        reason: String,
    },
    InvalidRealmConfigField {
        field: String,
        value: String,
        reason: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPermissionName { name, reason } => {
                write!(f, "invalid permission name {name:?}: {reason}")
            }
            Self::InvalidScopeBundleName { name, reason } => {
                write!(f, "invalid scope bundle name {name:?}: {reason}")
            }
            Self::UndeclaredPermissionInRole {
                role_name,
                permission,
            } => {
                write!(
                    f,
                    "role {role_name:?} references undeclared permission {permission:?}"
                )
            }
            Self::UndeclaredPermissionInBundle {
                bundle_name,
                permission,
            } => {
                write!(
                    f,
                    "bundle {bundle_name:?} references undeclared permission {permission:?}"
                )
            }
            Self::DuplicateClientSlug { slug, clients } => {
                write!(
                    f,
                    "managed clients {clients:?} share the slug {slug:?}; slugs must be unique"
                )
            }
            Self::UnknownAllowedClient { claim, slug } => {
                write!(
                    f,
                    "claim {claim:?}: allowed_clients entry {slug:?} is not the slug of a \
                     managed client (applications / oauth_clients) of this realm"
                )
            }
            Self::EmptyScopeBundle { bundle_name } => {
                write!(f, "bundle {bundle_name:?} grants no permissions")
            }
            Self::UndeclaredParentRole {
                role_name,
                parent_id,
            } => {
                write!(
                    f,
                    "role {role_name:?} has undeclared parent role ID {parent_id:?}"
                )
            }
            Self::RoleParentCycle { role_name } => {
                write!(f, "cycle detected in parent chain of role {role_name:?}")
            }
            Self::RoleParentDepthExceeded { role_name, limit } => {
                write!(
                    f,
                    "role {role_name:?} parent chain exceeds depth limit of {limit}"
                )
            }
            Self::ForbiddenClaimTarget { claim } => {
                write!(
                    f,
                    "claim mapper target {claim:?} is a Tier 1 (reserved) claim name"
                )
            }
            Self::InvalidClaimName { claim, reason } => {
                write!(f, "invalid custom claim name {claim:?}: {reason}")
            }
            Self::InvalidRealmConfigField {
                field,
                value,
                reason,
            } => {
                write!(
                    f,
                    "invalid realm config field {field:?}: value {value:?} is not accepted; {reason}"
                )
            }
        }
    }
}

impl std::error::Error for RegistryError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeKind {
    OidcStandard,
    Permission,
    Bundle,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RealmPermissionRegistry {
    #[serde(default)]
    pub permissions: Vec<PermissionDefinition>,
    #[serde(default)]
    pub roles: Vec<Role>,
    #[serde(default)]
    pub scopes: Vec<ScopeBundle>,
    #[serde(default)]
    pub protected_resources: Vec<ProtectedResource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_profile: Option<ClaimProfile>,
}

fn allowed_sources(mapping: &ClaimMapping) -> Result<(), &'static str> {
    match (mapping.claim.as_str(), &mapping.source) {
        (
            "roles",
            ClaimSource::RolesFromAssignments | ClaimSource::RoleSubset { .. } | ClaimSource::Omit,
        )
        | ("groups", ClaimSource::GroupsFromMemberships | ClaimSource::Omit) => Ok(()),
        ("roles", _) => Err("roles_from_assignments, role_subset, omit"),
        ("groups", _) => Err("groups_from_memberships, omit"),
        _ => Ok(()),
    }
}

impl RealmPermissionRegistry {
    pub fn validate(&self) -> Result<(), Vec<RegistryError>> {
        let mut errors: Vec<RegistryError> = Vec::new();

        let mut declared_perms: HashSet<&str> =
            self.permissions.iter().map(|p| p.name.as_str()).collect();
        for (name, _desc) in super::seed::SEED_PERMISSIONS {
            declared_perms.insert(name);
        }

        let role_ids: HashSet<&RoleId> = self.roles.iter().map(|r| &r.id).collect();

        let resource_bundles = self.protected_resources.iter().flat_map(|r| &r.scopes);
        for bundle in self.scopes.iter().chain(resource_bundles) {
            if let Err(reason) = validate_bundle_name(&bundle.name) {
                errors.push(RegistryError::InvalidScopeBundleName {
                    name: bundle.name.clone(),
                    reason,
                });
            }
            if bundle.permissions.is_empty() {
                errors.push(RegistryError::EmptyScopeBundle {
                    bundle_name: bundle.name.clone(),
                });
            }
            for perm in &bundle.permissions {
                if !declared_perms.contains(perm.as_str()) {
                    errors.push(RegistryError::UndeclaredPermissionInBundle {
                        bundle_name: bundle.name.clone(),
                        permission: perm.to_string(),
                    });
                }
            }
        }

        let mut has_undeclared_parent = false;
        for role in &self.roles {
            for perm in &role.permissions {
                if !declared_perms.contains(perm.as_str()) {
                    errors.push(RegistryError::UndeclaredPermissionInRole {
                        role_name: role.name.clone(),
                        permission: perm.to_string(),
                    });
                }
            }
            for parent_id in &role.parent_roles {
                if !role_ids.contains(parent_id) {
                    errors.push(RegistryError::UndeclaredParentRole {
                        role_name: role.name.clone(),
                        parent_id: parent_id.to_string(),
                    });
                    has_undeclared_parent = true;
                }
            }
        }

        if !has_undeclared_parent {
            let cycle_errors = detect_role_cycles(&self.roles);
            errors.extend(cycle_errors);
        }

        if let Some(profile) = &self.claim_profile {
            for mapping in &profile.mappings {
                if TIER1_CLAIMS.contains(&mapping.claim.as_str()) {
                    errors.push(RegistryError::ForbiddenClaimTarget {
                        claim: mapping.claim.clone(),
                    });
                } else if let Err(allowed) = allowed_sources(mapping) {
                    errors.push(RegistryError::InvalidClaimName {
                        claim: mapping.claim.clone(),
                        reason: format!(
                            "it may only hold what the user has; allowed sources: {allowed}"
                        ),
                    });
                } else if !TIER2_CLAIMS.contains(&mapping.claim.as_str()) {
                    if let Err(reason) = validate_tier3_claim_name(&mapping.claim) {
                        errors.push(RegistryError::InvalidClaimName {
                            claim: mapping.claim.clone(),
                            reason,
                        });
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PermissionRegistry {
    #[serde(default)]
    pub realms: BTreeMap<RealmId, RealmPermissionRegistry>,
}

pub fn classify_scope_string(scope: &str) -> Option<ScopeKind> {
    match scope {
        "openid" | "profile" | "email" | "address" | "phone" | "offline_access" => {
            Some(ScopeKind::OidcStandard)
        }
        _ if scope.contains('.') && !scope.contains(':') => Some(ScopeKind::Permission),
        _ if scope.contains(':') && !scope.contains('.') => Some(ScopeKind::Bundle),
        _ => None,
    }
}

pub fn is_oidc_standard_scope(scope: &str) -> bool {
    classify_scope_string(scope) == Some(ScopeKind::OidcStandard)
}

pub fn validate_bundle_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("bundle name must not be empty".to_string());
    }
    if name.len() > 128 {
        return Err("bundle name exceeds 128 chars".to_string());
    }
    if name.contains('.') {
        return Err(
            "bundle name must not contain '.' (use ':' as separator; '.' is the permission namespace)"
                .to_string(),
        );
    }
    if !name.contains(':') {
        return Err(
            "bundle name must contain at least one ':' separator (e.g. 'read:docs')".to_string(),
        );
    }
    let segments: Vec<&str> = name.split(':').collect();
    for (i, segment) in segments.into_iter().enumerate() {
        if segment.is_empty() {
            return Err(format!("bundle name has empty segment at index {i}"));
        }
        for c in segment.chars() {
            if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err(format!(
                    "segment {i} of bundle name contains invalid character '{c}' \
                     (allowed: A-Za-z0-9 _ -)"
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_tier3_claim_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("claim name must not be empty".to_string());
    }

    if let Some(rest) = name.strip_prefix("https://") {
        if name.len() > 256 {
            return Err("HTTPS-namespaced claim name exceeds 256 chars".to_string());
        }
        if rest.is_empty() {
            return Err(
                "HTTPS-namespaced claim name must have a host after 'https://'".to_string(),
            );
        }
        if let Some(c) = rest.chars().find(|&c| !is_claim_uri_char(c)) {
            return Err(format!(
                "HTTPS-namespaced claim name contains invalid character {c:?} \
                 (allowed: A-Za-z0-9 -._~:/?#[]@!$&'()*+,;=%)"
            ));
        }
        return Ok(());
    }

    if name.starts_with("http://") {
        return Err(
            "claim namespace must use 'https://' (HTTP is rejected for security)".to_string(),
        );
    }

    if name.len() > 64 {
        return Err("short-form claim name exceeds 64 chars".to_string());
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        Some(c) => {
            return Err(format!(
                "short-form claim name must start with a lowercase ASCII letter, got '{c}'"
            ));
        }
        None => return Err("claim name must not be empty".to_string()),
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(format!(
                "short-form claim name contains invalid character '{c}' \
                 (allowed: a-z 0-9 _)"
            ));
        }
    }
    Ok(())
}

fn is_claim_uri_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c)
}

pub(crate) fn declared_roles_too_deep(
    declared: &HashMap<&str, HashSet<&str>>,
) -> Vec<RegistryError> {
    let all = declared.len() + super::seed::SEED_ROLES.len();
    let mut too_deep: Vec<RegistryError> = declared
        .iter()
        .filter(|(_, parents)| {
            let Ok(above) = chain_levels::<_, Infallible>((*parents).clone(), all, |name| {
                Ok(declared.get(name).map_or_else(
                    || super::seed::seed_role_parents(name).to_vec(),
                    |parents| parents.iter().copied().collect(),
                ))
            });
            above.len() > MAX_ROLE_DEPTH && above.len() <= all
        })
        .map(|(name, _)| RegistryError::RoleParentDepthExceeded {
            role_name: (*name).to_string(),
            limit: MAX_ROLE_DEPTH,
        })
        .collect();
    too_deep.sort_by_key(ToString::to_string);
    too_deep
}

fn detect_role_cycles(roles: &[Role]) -> Vec<RegistryError> {
    let parents: HashMap<&RoleId, &[RoleId]> = roles
        .iter()
        .map(|r| (&r.id, r.parent_roles.as_slice()))
        .collect();
    let mut cycles = Vec::new();
    let mut too_deep = Vec::new();
    for role in roles {
        let first = role.parent_roles.iter().collect();
        let Ok(above) = chain_levels::<_, Infallible>(first, roles.len(), |id| {
            Ok(parents
                .get(id)
                .copied()
                .unwrap_or_default()
                .iter()
                .collect())
        });
        let role_name = role.name.clone();
        if above.iter().any(|level| level.contains(&role.id)) {
            cycles.push(RegistryError::RoleParentCycle { role_name });
        } else if above.len() > MAX_ROLE_DEPTH {
            too_deep.push(RegistryError::RoleParentDepthExceeded {
                role_name,
                limit: MAX_ROLE_DEPTH,
            });
        }
    }
    if cycles.is_empty() {
        too_deep
    } else {
        cycles
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Timestamp;
    use crate::rbac::types::RoleScopeKind;
    use uuid::Uuid;

    fn perm(name: &str) -> crate::rbac::Permission {
        crate::rbac::Permission::new(name).expect("valid perm in test")
    }

    fn pdef(name: &str) -> PermissionDefinition {
        PermissionDefinition {
            name: perm(name),
            display_name: name.to_string(),
            description: None,
            category: None,
        }
    }

    fn simple_role(name: &str) -> Role {
        Role {
            id: RoleId::generate(),
            realm_id: crate::core::RealmId::new(Uuid::nil()),
            name: name.to_string(),
            description: None,
            permissions: vec![],
            parent_roles: vec![],
            scope_kind: RoleScopeKind::Realm,
            status: crate::rbac::RoleStatus::Active,
            yaml_managed: false,
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        }
    }

    #[test]
    fn bundle_name_valid() {
        assert!(validate_bundle_name("read:docs").is_ok());
        assert!(validate_bundle_name("mcp:tools:invoke").is_ok());
        assert!(validate_bundle_name("a-b:c_d").is_ok());
    }

    #[test]
    fn bundle_name_no_colon() {
        assert!(validate_bundle_name("readdocs").is_err());
    }

    #[test]
    fn bundle_name_has_dot() {
        assert!(validate_bundle_name("read.docs").is_err());
    }

    #[test]
    fn bundle_name_empty() {
        assert!(validate_bundle_name("").is_err());
    }

    #[test]
    fn bundle_name_empty_segment() {
        assert!(validate_bundle_name("read::docs").is_err());
        assert!(validate_bundle_name(":docs").is_err());
    }

    #[test]
    fn tier1_list_contains_required_claims() {
        for claim in &["iss", "sub", "oid", "permissions", "email_verified", "act"] {
            assert!(TIER1_CLAIMS.contains(claim), "{claim} must be Tier 1");
        }
    }

    #[test]
    fn tier2_list_contains_known_claims() {
        for claim in &[
            "employee_id",
            "department",
            "roles",
            "groups",
            "permissions",
            "oid",
        ] {
            assert!(TIER2_CLAIMS.contains(claim), "{claim} must be Tier 2");
        }
    }

    #[test]
    fn tier3_short_form_valid() {
        validate_tier3_claim_name("department").expect("'department' is a valid tier-3 claim name");
        validate_tier3_claim_name("employee_id")
            .expect("'employee_id' is a valid tier-3 claim name");
        validate_tier3_claim_name("cost_center2")
            .expect("'cost_center2' is a valid tier-3 claim name");
        validate_tier3_claim_name("a").expect("'a' is a valid tier-3 claim name");
    }

    #[test]
    fn tier3_https_namespaced_valid() {
        validate_tier3_claim_name("https://acme.com/department")
            .expect("HTTPS-namespaced department claim must be valid");
        validate_tier3_claim_name("https://example.com/custom/claim")
            .expect("HTTPS-namespaced custom claim must be valid");
    }

    #[test]
    fn tier3_http_rejected() {
        let err = validate_tier3_claim_name("http://acme.com/department")
            .expect_err("HTTP-namespaced claim must be rejected");
        assert!(err.contains("https://"), "got: {err}");
    }

    #[test]
    fn tier3_short_form_uppercase_rejected() {
        let err = validate_tier3_claim_name("Department")
            .expect_err("uppercase-starting claim name must be rejected");
        assert!(err.contains("lowercase ASCII letter"), "got: {err}");
        let err = validate_tier3_claim_name("DEPARTMENT")
            .expect_err("all-caps claim name must be rejected");
        assert!(err.contains("lowercase ASCII letter"), "got: {err}");
    }

    #[test]
    fn tier3_short_form_starts_with_digit_rejected() {
        let err = validate_tier3_claim_name("1department")
            .expect_err("digit-starting claim name must be rejected");
        assert!(err.contains("lowercase ASCII letter"), "got: {err}");
    }

    #[test]
    fn tier3_short_form_hyphen_rejected() {
        let err = validate_tier3_claim_name("my-claim")
            .expect_err("hyphen in short-form claim name must be rejected");
        assert!(err.contains("invalid character"), "got: {err}");
    }

    #[test]
    fn tier3_empty_rejected() {
        let err = validate_tier3_claim_name("").expect_err("empty claim name must be rejected");
        assert!(err.contains("empty"), "got: {err}");
    }

    #[test]
    fn tier3_exceeds_64_chars_rejected() {
        let long = "a".repeat(65);
        let err = validate_tier3_claim_name(&long)
            .expect_err("claim name exceeding 64 chars must be rejected");
        assert!(err.contains("64"), "got: {err}");
    }

    #[test]
    fn tier3_https_exceeds_256_chars_rejected() {
        let long = format!("https://acme.com/{}", "x".repeat(300));
        let err = validate_tier3_claim_name(&long)
            .expect_err("HTTPS claim name exceeding 256 chars must be rejected");
        assert!(err.contains("256"), "got: {err}");
    }

    #[test]
    fn classify_oidc_scopes() {
        assert_eq!(
            classify_scope_string("openid"),
            Some(ScopeKind::OidcStandard)
        );
        assert_eq!(
            classify_scope_string("profile"),
            Some(ScopeKind::OidcStandard)
        );
    }

    #[test]
    fn classify_permission() {
        assert_eq!(
            classify_scope_string("docs.read"),
            Some(ScopeKind::Permission)
        );
    }

    #[test]
    fn classify_bundle() {
        assert_eq!(classify_scope_string("read:docs"), Some(ScopeKind::Bundle));
    }

    #[test]
    fn classify_unknown() {
        assert_eq!(classify_scope_string("bare_word"), None);
    }

    #[test]
    fn empty_registry_is_valid() {
        assert!(RealmPermissionRegistry::default().validate().is_ok());
    }

    #[test]
    fn registry_with_declared_perms_is_valid() {
        let reg = RealmPermissionRegistry {
            permissions: vec![pdef("docs.read")],
            roles: vec![{
                let mut r = simple_role("viewer");
                r.permissions = vec![perm("docs.read")];
                r
            }],
            scopes: vec![ScopeBundle {
                name: "read:docs".to_string(),
                display_name: "Read docs".to_string(),
                description: None,
                permissions: vec![perm("docs.read")],
            }],
            ..Default::default()
        };
        assert!(reg.validate().is_ok());
    }

    #[test]
    fn role_with_undeclared_perm_fails() {
        let reg = RealmPermissionRegistry {
            permissions: vec![pdef("docs.read")],
            roles: vec![{
                let mut r = simple_role("viewer");
                r.permissions = vec![perm("docs.write")];
                r
            }],
            ..Default::default()
        };
        let errs = reg.validate().expect_err("should fail");
        assert!(errs
            .iter()
            .any(|e| matches!(e, RegistryError::UndeclaredPermissionInRole { .. })));
    }
}

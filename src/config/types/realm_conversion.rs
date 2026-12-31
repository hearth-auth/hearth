use sha2::{Digest, Sha256};

use super::realm::passkey_prompt;
use super::realm_settings::RealmFileSettings;
use super::{
    parse_duration_to_micros, AttributeTypeYaml, AuthConfig, DcrPolicyYaml, LinkModeYaml,
    RealmAuthYaml, RealmYamlConfig, RegistrationPolicyYaml, WebAuthnAttestationYaml,
};
use crate::identity::email::EmailBranding;
use crate::rbac::{
    EmbeddedRbacEngine, Permission, PermissionDefinition, ProtectedResource, Role, RoleId,
    RoleScopeKind, ScopeBundle,
};

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex::encode(digest)
}

impl RealmYamlConfig {
    pub(crate) fn managed_client_ids(
        &self,
        realm_name: &str,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> std::collections::HashMap<String, crate::core::ClientId> {
        let mut by_slug: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        if let Some(apps) = self.applications.as_ref().or(self.oauth_clients.as_ref()) {
            for (key, app) in apps {
                let slug = app.slug.clone().unwrap_or_else(|| key.clone());
                by_slug.entry(slug).or_default().push(key.clone());
            }
        }
        let mut ids = std::collections::HashMap::new();
        for (slug, mut keys) in by_slug {
            if let [key] = keys.as_slice() {
                let id = crate::config::reconcile::deterministic_client_id(realm_name, key);
                ids.insert(slug, id);
            } else {
                keys.sort();
                errors.push(crate::rbac::RegistryError::DuplicateClientSlug {
                    slug,
                    clients: keys,
                });
            }
        }
        ids
    }

    pub fn to_realm_config(
        &self,
        realm_name: &str,
        global: &AuthConfig,
        global_branding: Option<&EmailBranding>,
    ) -> Result<crate::identity::RealmConfig, Vec<crate::rbac::RegistryError>> {
        use crate::rbac::registry::RegistryError;

        let session_over_limit_policy = self.session_over_limit_policy(global)?;
        let ttls = RealmTokenTtls::of(self.auth.as_ref());

        let mut errors: Vec<RegistryError> = Vec::new();
        ttls.check_caps(&mut errors);
        let permissions = self.permission_definitions(&mut errors);
        let scopes = self.scope_bundles(&mut errors);
        let roles = self.domain_roles(&mut errors);
        self.check_protected_resources(&mut errors);
        let protected_resources = self.domain_protected_resources(&mut errors);
        let managed_clients = self.managed_client_ids(realm_name, &mut errors);
        let claim_profile = self.claim_profile(&managed_clients, &mut errors);
        let groups = self.domain_groups(&mut errors);
        let file = RealmFileSettings::of(self, &mut errors);

        if !errors.is_empty() {
            return Err(errors);
        }

        let registry = crate::rbac::registry::RealmPermissionRegistry {
            permissions: permissions.clone(),
            roles: roles.clone(),
            scopes: scopes.clone(),
            protected_resources: protected_resources.clone(),
            claim_profile: claim_profile.clone(),
        };
        registry.validate()?;

        let settings = RealmAuthSettings::of(self, global, global_branding);
        Ok(crate::identity::RealmConfig {
            session_ttl_micros: settings.session_ttl_micros,
            password_memory_cost: settings.password_memory_cost,
            password_time_cost: settings.password_time_cost,
            email_branding: settings.email_branding,
            web_theme_css: None,
            web_theme_name: self.web_theme_name(),
            mfa_required: settings.mfa_required.into(),
            mfa_methods: settings.mfa_methods,
            allowed_auth_methods: settings.allowed_auth_methods,
            password_policy: settings.password_policy,
            access_token_ttl_micros: ttls.access_token_ttl_micros,
            refresh_token_ttl_micros: ttls.refresh_token_ttl_micros,
            password_reset_token_ttl_micros: ttls.password_reset_token_ttl_micros,
            magic_link_ttl_micros: ttls.magic_link_ttl_micros_parsed,
            set_password_token_ttl_micros: ttls.set_password_token_ttl_micros,
            device_code_ttl_secs: ttls.device_code_ttl_secs_parsed,
            max_failed_logins: settings.max_failed_logins,
            lockout_duration_micros: settings.lockout_duration_micros,
            passkey_requires_mfa: settings.passkey_requires_mfa,
            webauthn_required: settings.webauthn_required,
            passkey_prompt: Some(passkey_prompt(self.auth.as_ref(), global)),
            webauthn_resident_key: settings.webauthn_resident_key,
            webauthn_user_verification: settings.webauthn_user_verification,
            webauthn_attestation: settings.webauthn_attestation_policy,
            registration_policy: settings.registration_policy,
            dcr_policy: settings.dcr_policy,
            client_id_metadata_documents: self
                .auth
                .as_ref()
                .and_then(|a| a.dcr.as_ref())
                .is_some_and(|d| d.client_id_metadata_documents),
            federation_link_mode: self
                .federation
                .as_ref()
                .and_then(|f| f.link_existing_accounts)
                .map(LinkModeYaml::to_domain),
            permissions,
            roles,
            scopes,
            protected_resources,
            claim_profile,
            groups,
            scim_bearer_token_hash: settings.scim_bearer_token_hash,
            logo_url: file.logo_file,
            primary_color: file.primary_color,
            email_templates: file.email_templates,
            attribute_definitions: self.attribute_definitions_domain(),
            default_required_actions: self
                .auth
                .as_ref()
                .map(|a| a.default_required_actions.clone())
                .unwrap_or_default(),
            breach_check: file.breach_check,
            email_otp_expiry_seconds: file.email_code_ttl_secs,
            email_otp_max_attempts: file.email_code_max_attempts,
            max_concurrent_sessions: settings.max_concurrent_sessions,
            session_over_limit_policy,
            idle_timeout_secs: settings.idle_timeout_secs,
            absolute_timeout_secs: settings.absolute_timeout_secs,
            cidr_policy: self.cidr_policy_domain(),
            quotas: self.quota_config(),
            mfa_required_roles: file.mfa_required_roles,
            audit_retention_days: self.audit.as_ref().and_then(|a| a.retention_days),
            tool_groups: self
                .tool_registry
                .as_ref()
                .map(|r| r.groups.clone())
                .unwrap_or_default(),
        })
    }

    fn session_over_limit_policy(
        &self,
        global: &AuthConfig,
    ) -> Result<crate::identity::SessionLimitPolicy, Vec<crate::rbac::RegistryError>> {
        use crate::rbac::registry::RegistryError;

        let raw_policy = self
            .session_over_limit_policy
            .as_deref()
            .or(global.session_over_limit_policy.as_deref());
        let policy = match raw_policy {
            None | Some("reject_new") => raw_policy
                .map_or_else(crate::identity::SessionLimitPolicy::default, |_| {
                    crate::identity::SessionLimitPolicy::RejectNew
                }),
            Some("evict_oldest") => crate::identity::SessionLimitPolicy::EvictOldest,
            Some(unknown) => {
                return Err(vec![RegistryError::InvalidRealmConfigField {
                    field: "session_over_limit_policy".to_string(),
                    value: unknown.to_string(),
                    reason: "must be \"reject_new\" or \"evict_oldest\"".to_string(),
                }]);
            }
        };
        Ok(policy)
    }

    fn permission_definitions(
        &self,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> Vec<PermissionDefinition> {
        use crate::rbac::registry::RegistryError;

        self.permissions
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter_map(
                |permission| match Permission::new(permission.name.clone()) {
                    Ok(name) => Some(PermissionDefinition {
                        name,
                        display_name: permission.display_name,
                        description: permission.description,
                        category: permission.category,
                    }),
                    Err(reason) => {
                        errors.push(RegistryError::InvalidPermissionName {
                            name: permission.name,
                            reason,
                        });
                        None
                    }
                },
            )
            .collect()
    }

    fn scope_bundles(&self, errors: &mut Vec<crate::rbac::RegistryError>) -> Vec<ScopeBundle> {
        use crate::rbac::registry::RegistryError;

        self.scopes
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|bundle| ScopeBundle {
                name: bundle.name,
                display_name: bundle.display_name,
                description: bundle.description,
                permissions: bundle
                    .permissions
                    .into_iter()
                    .filter_map(|permission| match Permission::new(permission.clone()) {
                        Ok(p) => Some(p),
                        Err(reason) => {
                            errors.push(RegistryError::InvalidPermissionName {
                                name: permission,
                                reason,
                            });
                            None
                        }
                    })
                    .collect(),
            })
            .collect()
    }

    fn domain_roles(&self, errors: &mut Vec<crate::rbac::RegistryError>) -> Vec<Role> {
        use crate::rbac::registry::RegistryError;
        use std::collections::HashMap;
        use uuid::Uuid;

        let yaml_roles = self.roles.clone().unwrap_or_default();
        let name_to_id: HashMap<String, RoleId> = yaml_roles
            .iter()
            .map(|r| (r.name.clone(), RoleId::generate()))
            .collect();

        errors.extend(crate::rbac::declared_roles_too_deep(
            &yaml_roles
                .iter()
                .map(|r| {
                    (
                        r.name.as_str(),
                        r.parents.iter().map(String::as_str).collect(),
                    )
                })
                .collect(),
        ));

        let mut seen = std::collections::HashSet::new();
        yaml_roles
            .into_iter()
            .map(|role| {
                let mut refuse = |key: &str, value: &str, reason: &str| {
                    errors.push(RegistryError::InvalidRealmConfigField {
                        field: format!("roles.{}.{key}", role.name),
                        value: value.to_string(),
                        reason: reason.to_string(),
                    });
                };
                if let Err(e) = EmbeddedRbacEngine::check_declared_role_name(&role.name) {
                    refuse("name", &role.name, &e.to_string());
                }
                if !seen.insert(role.name.clone()) {
                    refuse("name", &role.name, "the role is declared twice");
                }
                let scope_kind = match role.scope_kind.as_deref() {
                    Some("organization") => RoleScopeKind::Organization,
                    Some("any") => RoleScopeKind::Any,
                    None | Some("realm") => RoleScopeKind::Realm,
                    Some(other) => {
                        refuse("scope_kind", other, "use realm, organization or any");
                        RoleScopeKind::Realm
                    }
                };
                for parent in &role.parents {
                    if !name_to_id.contains_key(parent) && !crate::rbac::is_seed_role(parent) {
                        refuse(
                            "parents",
                            parent,
                            "the file declares no such role, and Hearth has no built-in role of \
                             this name; declare it too",
                        );
                    }
                }
                for permission in role.permissions.iter().filter(|p| p.starts_with("hearth.")) {
                    let reason = if permission == "hearth.sv_feed" {
                        "this permission was removed in Hearth 5.0.0; take it out of the role"
                    } else {
                        "only the built-in roles of Hearth may hold a hearth.* permission"
                    };
                    refuse("permissions", permission, reason);
                }

                let id = name_to_id[role.name.as_str()].clone();

                let role_permissions: Vec<Permission> = role
                    .permissions
                    .into_iter()
                    .filter_map(|permission| match Permission::new(permission.clone()) {
                        Ok(p) => Some(p),
                        Err(reason) => {
                            errors.push(RegistryError::InvalidPermissionName {
                                name: permission,
                                reason,
                            });
                            None
                        }
                    })
                    .collect();

                let parent_roles: Vec<RoleId> = role
                    .parents
                    .into_iter()
                    .filter_map(|parent_name| name_to_id.get(parent_name.as_str()).cloned())
                    .collect();

                Role {
                    id,
                    realm_id: crate::core::RealmId::new(Uuid::nil()),
                    name: role.name,
                    description: role.description,
                    permissions: role_permissions,
                    parent_roles,
                    scope_kind,
                    status: crate::rbac::RoleStatus::Active,
                    yaml_managed: true,
                    created_at: crate::core::Timestamp::from_micros(0),
                    updated_at: crate::core::Timestamp::from_micros(0),
                }
            })
            .collect()
    }

    fn check_protected_resources(&self, errors: &mut Vec<crate::rbac::RegistryError>) {
        use crate::rbac::registry::RegistryError;

        let mut seen_uris: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (i, resource) in self
            .protected_resources
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let uri = resource.resource_uri.as_str();
            let canonical = crate::core::Uri::try_from(uri.to_string())
                .ok()
                .filter(|_| uri == uri.trim());
            match canonical {
                None => errors.push(RegistryError::InvalidRealmConfigField {
                    field: format!("protected_resources[{i}].resource_uri"),
                    value: uri.to_string(),
                    reason: "must be an absolute URI with a scheme and host, no userinfo, no \
                             fragment and no surrounding whitespace (RFC 8707 resource indicator)"
                        .to_string(),
                }),
                Some(canonical) => {
                    if !seen_uris.insert(canonical.as_str().to_string()) {
                        errors.push(RegistryError::InvalidRealmConfigField {
                            field: format!("protected_resources[{i}].resource_uri"),
                            value: uri.to_string(),
                            reason: format!(
                                "declared more than once in this realm (canonical form `{}`)",
                                canonical.as_str()
                            ),
                        });
                    }
                }
            }
            let bundle_names: Vec<String> =
                resource.scopes.iter().map(|b| b.name.clone()).collect();
            if let Err(reason) = crate::identity::mcp::validate_mcp_scope_vocabulary(&bundle_names)
            {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: format!("protected_resources[{i}].scopes"),
                    value: bundle_names.join(" "),
                    reason,
                });
            }
        }
    }

    fn domain_protected_resources(
        &self,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> Vec<ProtectedResource> {
        use crate::rbac::registry::RegistryError;

        self.protected_resources
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|resource| ProtectedResource {
                resource_uri: crate::core::Uri::try_from(resource.resource_uri.clone())
                    .map_or(resource.resource_uri, |uri| uri.as_str().to_string()),
                display_name: resource.display_name,
                scopes: resource
                    .scopes
                    .into_iter()
                    .map(|bundle| ScopeBundle {
                        name: bundle.name,
                        display_name: bundle.display_name,
                        description: bundle.description,
                        permissions: bundle
                            .permissions
                            .into_iter()
                            .filter_map(|permission| match Permission::new(permission.clone()) {
                                Ok(p) => Some(p),
                                Err(reason) => {
                                    errors.push(RegistryError::InvalidPermissionName {
                                        name: permission,
                                        reason,
                                    });
                                    None
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    fn claim_profile(
        &self,
        managed_clients: &std::collections::HashMap<String, crate::core::ClientId>,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> Option<crate::identity::claims_config::ClaimProfile> {
        use crate::rbac::registry::RegistryError;

        self.claims
            .as_ref()
            .map(|claims| crate::identity::claims_config::ClaimProfile {
                mappings: claims
                    .mappings
                    .iter()
                    .filter_map(|m| match m.to_domain(managed_clients) {
                        Ok(mapping) => Some(mapping),
                        Err(slug) => {
                            errors.push(RegistryError::UnknownAllowedClient {
                                claim: m.claim.clone(),
                                slug,
                            });
                            None
                        }
                    })
                    .collect(),
                updated_at: None,
            })
    }

    fn domain_groups(
        &self,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> Vec<crate::rbac::Group> {
        let mut slugs = std::collections::HashSet::new();
        for (i, group) in self.groups.iter().flatten().enumerate() {
            let slug = group.slug();
            let refused = if group.name.trim().is_empty() {
                Some(("name", "a group needs a name"))
            } else if slug.is_empty() {
                Some((
                    "slug",
                    "must not be empty; leave the key out to make one from the name",
                ))
            } else if !slugs.insert(slug.clone()) {
                Some(("slug", "two groups of this realm have the same slug"))
            } else {
                None
            };
            if let Some((key, reason)) = refused {
                errors.push(crate::rbac::RegistryError::InvalidRealmConfigField {
                    field: format!("groups[{i}].{key}"),
                    value: slug,
                    reason: reason.to_string(),
                });
            }
        }
        self.groups
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|g| crate::rbac::Group {
                id: crate::rbac::GroupId::generate(),
                realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
                name: g.name.clone(),
                slug: g.slug(),
                description: g.description.clone(),
                created_at: crate::core::Timestamp::from_micros(0),
                updated_at: crate::core::Timestamp::from_micros(0),
                yaml_managed: true,
            })
            .collect()
    }

    fn web_theme_name(&self) -> Option<String> {
        self.web
            .as_ref()
            .and_then(|w| w.theme.as_ref())
            .map(|t| t.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn attribute_definitions_domain(&self) -> Option<crate::identity::AttributeDefinitions> {
        self.attribute_definitions
            .as_ref()
            .map(|defs| crate::identity::AttributeDefinitions {
                users: defs
                    .users
                    .iter()
                    .map(|d| crate::identity::AttributeDefinition {
                        key: d.key.clone(),
                        label: d.label.clone(),
                        type_: match d.type_ {
                            AttributeTypeYaml::String => crate::identity::AttributeType::String,
                            AttributeTypeYaml::Number => crate::identity::AttributeType::Number,
                            AttributeTypeYaml::Boolean => crate::identity::AttributeType::Boolean,
                            AttributeTypeYaml::Enum => crate::identity::AttributeType::Enum,
                        },
                        required: d.required,
                        description: d.description.clone(),
                        enum_values: d.enum_values.clone(),
                    })
                    .collect(),
                organizations: defs
                    .organizations
                    .iter()
                    .map(|d| crate::identity::AttributeDefinition {
                        key: d.key.clone(),
                        label: d.label.clone(),
                        type_: match d.type_ {
                            AttributeTypeYaml::String => crate::identity::AttributeType::String,
                            AttributeTypeYaml::Number => crate::identity::AttributeType::Number,
                            AttributeTypeYaml::Boolean => crate::identity::AttributeType::Boolean,
                            AttributeTypeYaml::Enum => crate::identity::AttributeType::Enum,
                        },
                        required: d.required,
                        description: d.description.clone(),
                        enum_values: d.enum_values.clone(),
                    })
                    .collect(),
            })
    }

    fn cidr_policy_domain(&self) -> Option<crate::identity::CidrPolicy> {
        self.security
            .as_ref()
            .and_then(|s| s.cidr_policy.as_ref())
            .map(|p| crate::identity::CidrPolicy {
                allow: p.allow.clone(),
                deny: p.deny.clone(),
            })
            .filter(|p| !p.is_empty())
    }

    fn quota_config(&self) -> Option<crate::identity::RealmQuotaConfig> {
        self.quotas
            .as_ref()
            .map(|q| crate::identity::RealmQuotaConfig {
                max_users: q.users,
                max_orgs: q.orgs,
                max_clients: q.clients,
                max_agents: q.agents,
                max_sessions: q.sessions,
                max_audit_rows: q.audit_rows,
                max_disk_bytes: q.disk_bytes,
            })
    }
}

struct RealmTokenTtls {
    access_token_ttl_micros: Option<i64>,
    refresh_token_ttl_micros: Option<i64>,
    password_reset_token_ttl_micros: Option<i64>,
    magic_link_ttl_micros_parsed: Option<i64>,
    set_password_token_ttl_micros: Option<i64>,
    device_code_ttl_secs_parsed: Option<i64>,
    allow_unsafe_ttl: bool,
}

impl RealmTokenTtls {
    fn of(auth: Option<&RealmAuthYaml>) -> Self {
        let access_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.access_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let refresh_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.refresh_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let password_reset_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.password_reset_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let magic_link_ttl_micros_parsed = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.magic_link_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let set_password_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.set_password_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let device_code_ttl_secs_parsed = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.device_code_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok())
            .map(|us| us / 1_000_000);

        let allow_unsafe_ttl = auth
            .and_then(|a| a.token.as_ref())
            .is_some_and(|t| t.allow_unsafe_ttl);
        Self {
            access_token_ttl_micros,
            refresh_token_ttl_micros,
            password_reset_token_ttl_micros,
            magic_link_ttl_micros_parsed,
            set_password_token_ttl_micros,
            device_code_ttl_secs_parsed,
            allow_unsafe_ttl,
        }
    }

    fn check_caps(&self, errors: &mut Vec<crate::rbac::RegistryError>) {
        use crate::rbac::registry::RegistryError;

        const PASSWORD_RESET_TTL_CAP_MICROS: i64 = 3_600 * 1_000_000;
        const MAGIC_LINK_TTL_CAP_MICROS: i64 = 1_800 * 1_000_000;
        const SET_PASSWORD_TTL_CAP_MICROS: i64 = 7 * 24 * 3_600 * 1_000_000;

        if let Some(pr_ttl) = self.password_reset_token_ttl_micros {
            if pr_ttl > PASSWORD_RESET_TTL_CAP_MICROS && !self.allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                field: "auth.token.password_reset_token_ttl".to_string(),
                value: format!("{pr_ttl}µs"),
                reason: "exceeds 1h hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                    .to_string(),
            });
            }
        }
        if let Some(sp_ttl) = self.set_password_token_ttl_micros {
            if sp_ttl > SET_PASSWORD_TTL_CAP_MICROS && !self.allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                field: "auth.token.set_password_token_ttl".to_string(),
                value: format!("{sp_ttl}µs"),
                reason: "exceeds 7d hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                    .to_string(),
            });
            }
        }
        if let Some(ml_ttl) = self.magic_link_ttl_micros_parsed {
            if ml_ttl > MAGIC_LINK_TTL_CAP_MICROS && !self.allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                field: "auth.token.magic_link_ttl".to_string(),
                value: format!("{ml_ttl}µs"),
                reason: "exceeds 30m hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                    .to_string(),
            });
            }
        }
        const DEVICE_CODE_TTL_CAP_SECS: i64 = 1_800;
        if let Some(dc_ttl) = self.device_code_ttl_secs_parsed {
            if dc_ttl > DEVICE_CODE_TTL_CAP_SECS && !self.allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                field: "auth.token.device_code_ttl".to_string(),
                value: format!("{dc_ttl}s"),
                reason: "exceeds 30m hard cap (HSEC-008); set auth.token.allow_unsafe_ttl: true to override"
                    .to_string(),
            });
            }
        }
    }
}

struct RealmAuthSettings {
    session_ttl_micros: Option<i64>,
    max_concurrent_sessions: Option<u32>,
    idle_timeout_secs: Option<u32>,
    absolute_timeout_secs: Option<u32>,
    password_memory_cost: Option<u32>,
    password_time_cost: Option<u32>,
    email_branding: Option<EmailBranding>,
    scim_bearer_token_hash: Option<String>,
    mfa_required: Option<bool>,
    mfa_methods: Option<Vec<String>>,
    allowed_auth_methods: Option<Vec<String>>,
    passkey_requires_mfa: Option<bool>,
    password_policy: Option<crate::identity::PasswordPolicy>,
    webauthn_required: Option<bool>,
    webauthn_resident_key: Option<String>,
    webauthn_user_verification: Option<String>,
    webauthn_attestation_policy: Option<crate::identity::WebAuthnAttestationPolicy>,
    max_failed_logins: Option<u32>,
    lockout_duration_micros: Option<i64>,
    registration_policy: Option<crate::identity::RegistrationPolicy>,
    dcr_policy: Option<crate::identity::DcrPolicy>,
}

impl RealmAuthSettings {
    fn of(
        realm: &RealmYamlConfig,
        global: &AuthConfig,
        global_branding: Option<&EmailBranding>,
    ) -> Self {
        let session_ttl_micros = realm
            .session_ttl
            .as_deref()
            .or(global.session_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let max_concurrent_sessions = realm
            .session_max_concurrent
            .or(global.session_max_concurrent);
        let idle_timeout_secs = realm
            .session_idle_timeout_secs
            .or(global.session_idle_timeout_secs);
        let absolute_timeout_secs = realm
            .session_absolute_timeout_secs
            .or(global.session_absolute_timeout_secs);

        let password_memory_cost = realm.password_memory_cost.or(global.password_memory_cost);
        let password_time_cost = realm.password_time_cost.or(global.password_time_cost);

        let email_branding = realm
            .email
            .as_ref()
            .and_then(|e| e.branding.clone())
            .or_else(|| global_branding.cloned());

        let auth = realm.auth.as_ref();
        let scim_bearer_token_hash = realm
            .scim
            .as_ref()
            .and_then(|s| s.bearer_token.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sha256_hex);

        let mfa_required = Some(
            auth.and_then(|a| a.mfa_required)
                .or(global.mfa_required)
                .unwrap_or(true),
        );
        let mfa_methods = auth
            .and_then(|a| a.mfa_methods.clone())
            .or_else(|| global.mfa_methods.clone());
        let allowed_auth_methods = auth.and_then(|a| a.allowed_auth_methods.clone());
        let passkey_requires_mfa = auth
            .and_then(|a| a.passkey_requires_mfa)
            .or(global.passkey_requires_mfa);

        let password_policy = password_policy_domain(auth);

        let webauthn_attestation_policy = auth
            .and_then(|a| a.webauthn_attestation.as_ref())
            .map(WebAuthnAttestationYaml::to_domain);

        let max_failed_logins = auth
            .and_then(|a| a.rate_limit.as_ref())
            .and_then(|r| r.max_failed_logins);

        let lockout_duration_micros = auth
            .and_then(|a| a.rate_limit.as_ref())
            .and_then(|r| r.lockout_duration.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let registration_policy = auth
            .and_then(|a| a.registration.as_ref())
            .map(RegistrationPolicyYaml::to_domain);

        let dcr_policy = auth
            .and_then(|a| a.dcr.as_ref())
            .map(DcrPolicyYaml::to_domain);

        Self {
            session_ttl_micros,
            max_concurrent_sessions,
            idle_timeout_secs,
            absolute_timeout_secs,
            password_memory_cost,
            password_time_cost,
            email_branding,
            scim_bearer_token_hash,
            mfa_required,
            mfa_methods,
            allowed_auth_methods,
            passkey_requires_mfa,
            password_policy,
            webauthn_required: auth
                .and_then(|a| a.webauthn_required)
                .or(global.webauthn_required),
            webauthn_resident_key: auth
                .and_then(|a| a.webauthn_resident_key.clone())
                .or_else(|| global.webauthn_resident_key.clone()),
            webauthn_user_verification: auth
                .and_then(|a| a.webauthn_user_verification.clone())
                .or_else(|| global.webauthn_user_verification.clone()),
            webauthn_attestation_policy,
            max_failed_logins,
            lockout_duration_micros,
            registration_policy,
            dcr_policy,
        }
    }
}

fn password_policy_domain(auth: Option<&RealmAuthYaml>) -> Option<crate::identity::PasswordPolicy> {
    auth.and_then(|a| a.password_policy.as_ref())
        .map(|pp| crate::identity::PasswordPolicy {
            min_length: pp.min_length,
            require_uppercase: pp.require_uppercase,
            require_number: pp.require_number,
            require_special: pp.require_special,
            not_username: pp.not_username,
            not_email: pp.not_email,
            history_depth: pp.history_depth,
            max_age_days: pp.max_age_days,
        })
}

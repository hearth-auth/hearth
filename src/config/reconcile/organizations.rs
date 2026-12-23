use std::collections::HashMap;

use tracing::info;

use crate::config::OrganizationYamlConfig;
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::{
    CreateOrganizationRequest, IdentityEngine, Organization, OrganizationConfig,
    OrganizationStatus, UpdateOrganizationRequest,
};

use super::{OrgReconcileAction, OrgReconcileEntry, ReconcileReport};

pub(super) struct DesiredOrg<'a> {
    slug: &'a str,
    org_cfg: &'a OrganizationYamlConfig,
    yaml_config: OrganizationConfig,
    description: String,
}

impl<'a> DesiredOrg<'a> {
    pub(super) fn new(slug: &'a str, org_cfg: &'a OrganizationYamlConfig) -> Self {
        let yaml_config = OrganizationConfig {
            max_members: org_cfg.config.as_ref().and_then(|c| c.max_members),
            mfa_required: org_cfg
                .config
                .as_ref()
                .and_then(|c| c.mfa_required)
                .unwrap_or(false)
                .into(),
        };
        let description = org_cfg.description.clone().unwrap_or_default();
        Self {
            slug,
            org_cfg,
            yaml_config,
            description,
        }
    }
}

pub(super) fn update_existing_organization(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredOrg<'_>,
    existing: &Organization,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let DesiredOrg {
        slug,
        org_cfg,
        yaml_config,
        description,
    } = desired;
    let was_archived = existing.status() == OrganizationStatus::Archived;
    let name_changed = existing.name() != org_cfg.name;
    let desc_changed = existing.description() != description;
    let config_changed = existing.config() != &yaml_config;

    if was_archived || name_changed || desc_changed || config_changed {
        engine.update_organization(
            realm_id,
            existing.id(),
            &UpdateOrganizationRequest {
                name: if name_changed {
                    Some(org_cfg.name.clone())
                } else {
                    None
                },
                description: if desc_changed {
                    Some(description)
                } else {
                    None
                },
                config: if config_changed {
                    Some(yaml_config)
                } else {
                    None
                },
                status: if was_archived {
                    Some(OrganizationStatus::Active)
                } else {
                    None
                },
                attributes: None,
                only_from_status: was_archived.then_some(OrganizationStatus::Archived),
            },
        )?;
        if was_archived {
            info!(
                realm = realm_name,
                org = slug,
                "restored archived organization from YAML"
            );
            report.organizations.push(OrgReconcileEntry {
                realm: realm_name.to_string(),
                slug: slug.to_string(),
                action: OrgReconcileAction::Restored,
            });
        } else {
            info!(
                realm = realm_name,
                org = slug,
                "updated organization from YAML"
            );
            report.organizations.push(OrgReconcileEntry {
                realm: realm_name.to_string(),
                slug: slug.to_string(),
                action: OrgReconcileAction::Updated,
            });
        }
    }
    Ok(())
}

pub(super) fn create_organization(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    desired: DesiredOrg<'_>,
    report: &mut ReconcileReport,
) -> Result<Organization, IdentityError> {
    let DesiredOrg {
        slug,
        org_cfg,
        yaml_config,
        description,
    } = desired;
    let organization = engine.create_organization(
        realm_id,
        &CreateOrganizationRequest {
            name: org_cfg.name.clone(),
            slug: slug.to_string(),
            description: Some(description),
            config: Some(yaml_config),
            attributes: std::collections::BTreeMap::new(),
        },
    )?;
    info!(
        realm = realm_name,
        org = slug,
        "created organization from YAML"
    );
    report.organizations.push(OrgReconcileEntry {
        realm: realm_name.to_string(),
        slug: slug.to_string(),
        action: OrgReconcileAction::Created,
    });
    Ok(organization)
}

pub(super) fn archive_removed_organizations(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    orgs: &HashMap<String, OrganizationYamlConfig>,
    report: &mut ReconcileReport,
) -> Result<(), IdentityError> {
    let yaml_slugs: std::collections::HashSet<&str> = orgs.keys().map(String::as_str).collect();
    {
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut offset = 0u64;
        loop {
            let page = engine
                .list_organizations(realm_id, &crate::core::PageRequest::new(offset, batch))?;
            let n = page.items.len() as u64;
            for org in &page.items {
                if org.status() == OrganizationStatus::Archived {
                    continue;
                }
                if !yaml_slugs.contains(org.slug()) {
                    engine.update_organization(
                        realm_id,
                        org.id(),
                        &UpdateOrganizationRequest {
                            status: Some(OrganizationStatus::Archived),
                            ..UpdateOrganizationRequest::default()
                        },
                    )?;
                    info!(
                        realm = realm_name,
                        org = org.slug(),
                        "archived organization removed from YAML"
                    );
                    report.organizations.push(OrgReconcileEntry {
                        realm: realm_name.to_string(),
                        slug: org.slug().to_string(),
                        action: OrgReconcileAction::Archived,
                    });
                }
            }
            if n == 0 || offset + n >= page.total {
                break;
            }
            offset += n;
        }
    }
    Ok(())
}

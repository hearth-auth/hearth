use std::collections::HashSet;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{
    ProtectedResource, ProtectedResourceReconcileReport, RegisterProtectedResourceRequest,
    UpdateProtectedResourceRequest,
};
use crate::storage::{existing_or_created, Precondition};

use super::{audit_metadata, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn store_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &RegisterProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_realm_to_configure(realm_id)?;
        let canonical = Self::validate_protected_resource_request(request)?;
        let uri_key = keys::encode_resource_server_uri_index(canonical.as_str());
        if self
            .storage
            .get(realm_id, &uri_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateResourceUri);
        }
        let now = self.clock.now();
        let id = crate::core::ResourceServerId::generate();
        let resource = ProtectedResource {
            id: id.clone(),
            realm_id: realm_id.clone(),
            resource_uri: canonical.as_str().to_string(),
            display_name: request.display_name.clone(),
            scopes: request.scopes.clone(),
            required_claims: request.required_claims.clone(),
            introspection_client_id: request.introspection_client_id.clone(),
            created_at: now,
            updated_at: now,
        };
        let primary_key = keys::encode_resource_server_id(&id);
        let bytes = serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let unused = [Precondition::absent(uri_key.clone())];
        let rows = [
            (primary_key, bytes),
            (uri_key, id.as_uuid().as_bytes().to_vec()),
        ];
        if !self.write_if(realm_id, &unused, &rows, &[])? {
            return Err(IdentityError::DuplicateResourceUri);
        }
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(
                &audit_metadata::ResourceServerRegistered {
                    resource_id: id.as_uuid().to_string(),
                    resource_uri: canonical.as_str(),
                    display_name: &request.display_name,
                },
            )),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceRegistered,
            "protected_resource",
            &id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    pub(super) fn load_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<Option<ProtectedResource>, IdentityError> {
        let key = keys::encode_resource_server_id(resource_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let resource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(resource))
    }

    pub(super) fn protected_resource_by_uri(
        &self,
        realm_id: &RealmId,
        canonical_uri: &str,
    ) -> Result<Option<ProtectedResource>, IdentityError> {
        let uri_key = keys::encode_resource_server_uri_index(canonical_uri);
        let stored = self
            .storage
            .get(realm_id, &uri_key)
            .map_err(Self::storage_err)?;
        let Some(id) = stored.and_then(|bytes| uuid::Uuid::from_slice(&bytes).ok()) else {
            return Ok(None);
        };
        self.load_protected_resource(realm_id, &crate::core::ResourceServerId::new(id))
    }

    pub(super) fn load_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<ProtectedResource>, IdentityError> {
        let prefix = keys::resource_server_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut resources = Vec::with_capacity(entries.len());
        for entry in entries {
            let r =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            resources.push(r);
        }
        Ok(resources)
    }

    pub(super) fn apply_protected_resource_update(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
        request: &UpdateProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_realm_to_configure(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let mut resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if let Some(name) = &request.display_name {
            resource.display_name.clone_from(name);
        }
        if let Some(scopes) = &request.scopes {
            crate::identity::mcp::validate_mcp_scope_vocabulary(scopes)
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
            resource.scopes.clone_from(scopes);
        }
        if let Some(claims) = &request.required_claims {
            resource.required_claims.clone_from(claims);
        }
        if let Some(client) = &request.introspection_client_id {
            resource.introspection_client_id.clone_from(client);
        }
        resource.updated_at = self.clock.now();
        let new_bytes =
            serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &new_bytes)
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: None,
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceUpdated,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    pub(super) fn remove_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_realm_to_configure(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let canonical =
            crate::core::Uri::try_from(resource.resource_uri.clone()).map_err(|_| {
                IdentityError::Internal {
                    reason: "stored protected resource has an invalid resource_uri".to_string(),
                }
            })?;
        self.revoke_resource_tokens(realm_id, &canonical)?;
        let uri_key = keys::encode_resource_server_uri_index(&resource.resource_uri);
        self.storage
            .write_batch(realm_id, &[], &[key, uri_key])
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::ResourceServerRemoved {
                resource_id: resource_id.as_uuid().to_string(),
                resource_uri: &resource.resource_uri,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceDeleted,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(crate) fn declared_resource_uris(
        declared: &[RegisterProtectedResourceRequest],
    ) -> Result<Vec<String>, IdentityError> {
        let mut canonical: Vec<String> = Vec::with_capacity(declared.len());
        let mut declared_uris: HashSet<String> = HashSet::with_capacity(declared.len());
        for request in declared {
            let uri = Self::validate_protected_resource_request(request)?;
            if !declared_uris.insert(uri.as_str().to_string()) {
                return Err(IdentityError::InvalidInput {
                    reason: format!(
                        "protected resource resource_uri `{}` is declared more than once",
                        uri.as_str()
                    ),
                });
            }
            canonical.push(uri.as_str().to_string());
        }
        Ok(canonical)
    }

    pub(super) fn reconcile_declared_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[RegisterProtectedResourceRequest],
    ) -> Result<ProtectedResourceReconcileReport, IdentityError> {
        let canonical = Self::declared_resource_uris(declared)?;
        let declared_uris: HashSet<&str> = canonical.iter().map(String::as_str).collect();

        let existing = self.list_protected_resources(realm_id)?;
        let mut report = ProtectedResourceReconcileReport::default();

        for resource in &existing {
            if !declared_uris.contains(resource.resource_uri.as_str()) {
                match self.delete_protected_resource(realm_id, &resource.id) {
                    Ok(()) => report.removed.push(resource.resource_uri.clone()),
                    Err(IdentityError::ProtectedResourceNotFound) => {}
                    Err(refused) => return Err(refused),
                }
            }
        }

        for (request, uri) in declared.iter().zip(&canonical) {
            let (current, created) = existing_or_created(
                || self.protected_resource_by_uri(realm_id, uri),
                || self.register_protected_resource(realm_id, request),
            )?;
            if created {
                report.registered.push(uri.clone());
                continue;
            }
            let drifted = current.display_name != request.display_name
                || current.scopes != request.scopes
                || current.required_claims != request.required_claims
                || current.introspection_client_id != request.introspection_client_id;
            if drifted {
                self.update_protected_resource(
                    realm_id,
                    &current.id,
                    &UpdateProtectedResourceRequest {
                        display_name: Some(request.display_name.clone()),
                        scopes: Some(request.scopes.clone()),
                        required_claims: Some(request.required_claims.clone()),
                        introspection_client_id: Some(request.introspection_client_id.clone()),
                    },
                )?;
                report.updated.push(uri.clone());
            }
        }
        Ok(report)
    }
}

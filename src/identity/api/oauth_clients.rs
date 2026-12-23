use std::sync::Arc;

use crate::core::{ClientId, PageRequest, PagedResult, RealmId, UserId};
use crate::identity::federation::FederationHttpTransport;
use crate::identity::{
    DeclaredClient, IdentityError, OAuthClient, RegisterClientRequest, UpdateClientRequest,
};

pub trait ClientEngine: Send + Sync {
    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn client_of_metadata_document(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        url: &str,
        http: &Arc<dyn FederationHttpTransport>,
    ) -> Result<OAuthClient, IdentityError>;

    fn verify_client_assertion(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError>;

    fn list_clients(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<OAuthClient>, IdentityError>;

    fn get_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError>;

    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn authenticate_confidential_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn mark_client_declared(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
    ) -> Result<(), IdentityError>;

    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        declared: &DeclaredClient,
    ) -> Result<OAuthClient, IdentityError>;

    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError>;

    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError>;

    fn remove_client_for_import(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError>;
}

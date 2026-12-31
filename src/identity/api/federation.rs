use crate::core::{OrganizationId, RealmId, UserId};
use crate::identity::{federation, IdentityError, Organization, User};

pub trait FederationEngine: Send + Sync {
    fn register_idp(&self, config: &federation::IdpConfig) -> Result<(), IdentityError>;

    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<federation::IdpConfig>, IdentityError>;

    fn list_idps(&self, realm_id: &RealmId) -> Result<Vec<federation::IdpConfig>, IdentityError>;

    fn disable_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    fn is_administrator(&self, realm_id: &RealmId, user_id: &UserId)
        -> Result<bool, IdentityError>;

    fn put_federation_state(&self, bag: &federation::StateBag) -> Result<(), IdentityError>;

    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<federation::StateBag, IdentityError>;

    fn put_confirm_link_ticket(
        &self,
        ticket: &federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError>;

    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    fn get_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<federation::StateBag, IdentityError>;

    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<federation::ConfirmLinkTicket, IdentityError>;

    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        issuer: &str,
        external_sub: &str,
    ) -> Result<(), IdentityError>;

    fn link_confirmed_identity(
        &self,
        ticket: &federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError>;

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError>;

    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError>;

    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError>;

    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<std::sync::Arc<crate::identity::tokens::RsaSigningKey>, IdentityError>;

    fn saml_signing_certificates(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Vec<Vec<u8>>, IdentityError>;

    fn replace_saml_signing_key(
        &self,
        realm_id: &RealmId,
        step: crate::identity::SamlKeyStep,
    ) -> Result<Vec<u8>, IdentityError>;

    fn put_saml_state(&self, bag: &federation::saml::SamlStateBag) -> Result<(), IdentityError>;

    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<federation::saml::SamlStateBag, IdentityError>;

    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError>;

    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError>;

    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError>;

    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError>;

    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError>;

    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError>;

    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<Organization>, IdentityError>;
}

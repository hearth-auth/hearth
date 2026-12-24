use crate::core::{RealmId, UserId};
use crate::identity::{
    ConsentGrant, ConsentKey, ConsentListEntry, ConsentPreview, ConsentRecord, IdentityError,
};

pub trait ConsentEngine: Send + Sync {
    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError>;

    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError>;

    fn consent_preview(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<ConsentPreview, IdentityError>;

    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError>;

    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        actor: &crate::audit::Actor,
    ) -> Result<usize, IdentityError>;

    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError>;
}

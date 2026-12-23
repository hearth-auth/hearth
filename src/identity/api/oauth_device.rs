use crate::core::{RealmId, UserId};
use crate::identity::{
    oidc, DeviceAuthorizationRequest, DeviceAuthorizationResponse, IdentityError,
    OidcTokenResponse, SignedIn,
};

pub trait DeviceFlowEngine: Send + Sync {
    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &DeviceAuthorizationRequest,
    ) -> Result<DeviceAuthorizationResponse, IdentityError>;

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        signed_in: SignedIn,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<oidc::PendingDeviceAuthorization>, IdentityError>;

    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &crate::core::ClientId,
        dpop_jkt: Option<&str>,
        resource: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError>;
}

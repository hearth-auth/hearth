use std::borrow::Borrow;

use crate::identity::{
    ra_token, types, CleartextPassword, CodeChallengeMethod, CompleteAuthenticationParams,
    InvitationAcceptor, MailedCodeUse, MfaProof, OrganizationId, OrganizationRole, RealmId,
    RealmStatus, RegisterUserRequest, RequiredAction, ResponseMode, SignInMethod, SignedIn,
    Timestamp, UserStatus, VerificationOrigin,
};

pub(super) trait Carried {
    type Owned: Send + 'static;
    type Lent<'a>;
    fn own(self) -> Self::Owned;
    fn lend(owned: &Self::Owned) -> Self::Lent<'_>;
}

impl<T: ToOwned + ?Sized + 'static> Carried for &T
where
    T::Owned: Send + 'static,
{
    type Owned = T::Owned;
    type Lent<'a> = &'a T;

    fn own(self) -> T::Owned {
        self.to_owned()
    }

    fn lend(owned: &T::Owned) -> &T {
        owned.borrow()
    }
}

impl<T: ToOwned + ?Sized + 'static> Carried for Option<&T>
where
    T::Owned: Send + 'static,
{
    type Owned = Option<T::Owned>;
    type Lent<'a> = Option<&'a T>;

    fn own(self) -> Option<T::Owned> {
        self.map(ToOwned::to_owned)
    }

    fn lend(owned: &Option<T::Owned>) -> Option<&T> {
        owned.as_ref().map(Borrow::borrow)
    }
}

macro_rules! carried_by_move {
    ($($secret:ty),* $(,)?) => {
        $(
            impl Carried for $secret {
                type Owned = $secret;
                type Lent<'a> = &'a $secret;

                fn own(self) -> $secret {
                    self
                }

                fn lend(owned: &$secret) -> &$secret {
                    owned
                }
            }
        )*
    };
}

carried_by_move!(CleartextPassword, InvitationAcceptor, RegisterUserRequest);

pub(super) struct OwnedAuthenticationParams {
    credential_id: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
    origin: String,
}

impl Carried for CompleteAuthenticationParams<'_> {
    type Owned = OwnedAuthenticationParams;
    type Lent<'a> = CompleteAuthenticationParams<'a>;

    fn own(self) -> OwnedAuthenticationParams {
        OwnedAuthenticationParams {
            credential_id: self.credential_id.to_vec(),
            client_data_json: self.client_data_json.to_vec(),
            authenticator_data: self.authenticator_data.to_vec(),
            signature: self.signature.to_vec(),
            user_handle: self.user_handle.map(<[u8]>::to_vec),
            origin: self.origin.to_owned(),
        }
    }

    fn lend(owned: &OwnedAuthenticationParams) -> CompleteAuthenticationParams<'_> {
        CompleteAuthenticationParams {
            credential_id: &owned.credential_id,
            client_data_json: &owned.client_data_json,
            authenticator_data: &owned.authenticator_data,
            signature: &owned.signature,
            user_handle: owned.user_handle.as_deref(),
            origin: &owned.origin,
        }
    }
}

macro_rules! carried_by_value {
    ($($value:ty),* $(,)?) => {
        $(
            impl Carried for $value {
                type Owned = $value;
                type Lent<'a> = $value;

                fn own(self) -> $value {
                    self
                }

                #[allow(clippy::clone_on_copy)]
                fn lend(owned: &$value) -> $value {
                    owned.clone()
                }
            }
        )*
    };
}

carried_by_value!(
    uuid::Uuid,
    Option<RealmStatus>,
    bool,
    u32,
    u64,
    usize,
    i64,
    Option<i64>,
    Option<String>,
    Vec<String>,
    Timestamp,
    UserStatus,
    std::time::Duration,
    MailedCodeUse,
    MfaProof,
    SignedIn,
    Option<CodeChallengeMethod>,
    Option<OrganizationId>,
    Option<RealmId>,
    Option<ResponseMode>,
    Option<crate::identity::search::RealmSortField>,
    Option<(crate::core::SessionId, crate::core::RealmId)>,
    Option<crate::identity::search::UserSortField>,
    Option<types::ApprovalRequestStatus>,
    OrganizationRole,
    SignInMethod,
    Vec<RequiredAction>,
    VerificationOrigin,
    crate::identity::federation::FederatedAddress,
    crate::identity::SamlKeyStep,
    crate::identity::search::SessionStatusFilter,
    crate::identity::search::SortDir,
    crate::identity::search::UserSortField,
    crate::identity::search::UserWalk,
    ra_token::OidcParams,
    types::RestoreRunId,
);

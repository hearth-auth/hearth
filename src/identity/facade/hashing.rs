use std::sync::Arc;

use super::{admitted_for_hashing, off_thread, Carried, IdentityFacade};
use crate::identity::{
    CleartextPassword, CreateUserRequest, IdentityError, RealmId, Timestamp, User, UserId,
    UserStatus,
};

identity_facade! {
    hot_path {}
    blocking {}
    hashing {
        fn create_user_with_password(
            realm_id: &RealmId,
            request: &CreateUserRequest,
            password: CleartextPassword,
            status: UserStatus,
        ) -> Result<User, IdentityError>;
        fn set_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<(), IdentityError>;
        fn verify_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<bool, IdentityError>;
        fn verify_password_from_known_device(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
            known_since: Timestamp,
        ) -> Result<bool, IdentityError>;
        fn verify_totp_enrollment(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn verify_recovery_code(
            realm_id: &RealmId,
            user_id: &UserId,
            code: &str,
        ) -> Result<(), IdentityError>;
        fn check_new_password(
            realm_id: &RealmId,
            user_id: &UserId,
            password: CleartextPassword,
        ) -> Result<(), IdentityError>;
        fn confirm_totp_replacement(
            realm_id: &RealmId,
            user_id: &UserId,
            access_generation: uuid::Uuid,
            code: &str,
        ) -> Result<uuid::Uuid, IdentityError>;
        fn regenerate_recovery_codes(
            realm_id: &RealmId,
            user_id: &UserId,
        ) -> Result<Vec<String>, IdentityError>;
    }
    infallible {}
    own_error {}
    effect_only {}
}

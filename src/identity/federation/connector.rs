use crate::core::Timestamp;
use crate::identity::federation::types::{ExternalIdentity, IdpKind, StateBag};
use crate::identity::IdentityError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeUrl(pub String);

impl AuthorizeUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub trait IdpConnector: Send + Sync {
    fn kind(&self) -> IdpKind;

    fn display_name(&self) -> &str;

    fn begin(&self, state: &StateBag) -> Result<AuthorizeUrl, IdentityError>;

    fn exchange(
        &self,
        code: &str,
        state: &StateBag,
        now: Timestamp,
    ) -> Result<ExternalIdentity, IdentityError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorize_url_round_trip() {
        let u = AuthorizeUrl("https://accounts.google.com/o/oauth2/v2/auth?...".to_string());
        assert!(u.as_str().starts_with("https://accounts.google.com"));
    }

    #[test]
    fn trait_is_object_safe() {
        fn assert_object_safe(_: &dyn IdpConnector) {}
        struct Stub;
        impl IdpConnector for Stub {
            fn kind(&self) -> IdpKind {
                IdpKind::Oidc
            }
            fn display_name(&self) -> &'static str {
                "Stub"
            }
            fn begin(&self, _state: &StateBag) -> Result<AuthorizeUrl, IdentityError> {
                Ok(AuthorizeUrl("https://x".to_string()))
            }
            fn exchange(
                &self,
                _code: &str,
                _state: &StateBag,
                _now: Timestamp,
            ) -> Result<ExternalIdentity, IdentityError> {
                unreachable!()
            }
        }
        assert_object_safe(&Stub);
    }
}

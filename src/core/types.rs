use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    Created,
    Skipped,
    Overwritten,
}

pub type ExportVisitor<'a, T> = dyn FnMut(T) -> std::ops::ControlFlow<()> + 'a;

macro_rules! define_id_type {
    (
        $(#[$meta:meta])*
        $name:ident, $prefix:literal
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub struct $name(Uuid);

        impl $name {
            pub fn new(id: Uuid) -> Self {
                Self(id)
            }

            pub fn generate() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let uuid_part = s.strip_prefix($prefix).unwrap_or(s);
                Uuid::parse_str(uuid_part).map(Self)
            }
        }
    };
}

define_id_type!(RealmId, "realm_");

impl RealmId {
    #[must_use]
    pub fn system() -> Self {
        Self(Uuid::nil())
    }
}

define_id_type!(UserId, "user_");

define_id_type!(SessionId, "session_");

define_id_type!(ClientId, "client_");

define_id_type!(AuditEventId, "audit_");

define_id_type!(OrganizationId, "org_");

define_id_type!(InvitationId, "inv_");

define_id_type!(IdpId, "idp_");

define_id_type!(WebhookId, "wh_");

define_id_type!(AgentId, "agt_");

define_id_type!(AgentCredentialId, "acred_");

define_id_type!(WebhookDeliveryId, "whd_");

define_id_type!(ResourceServerId, "rs_");

#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Uri(String);

#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum UriError {
    #[error("invalid resource URI: {0}")]
    InvalidUri(String),
}

impl Uri {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn storage_hash(&self) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(self.0.as_bytes());
        let digest = hasher.finalize();
        hex::encode(&digest[..6])
    }

    fn canonicalize(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.contains('#') {
            return None;
        }
        let (scheme, rest) = trimmed.split_once("://")?;
        let mut scheme_chars = scheme.chars();
        let scheme_ok = scheme_chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && scheme_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !scheme_ok {
            return None;
        }
        let scheme = scheme.to_ascii_lowercase();
        let (hier, query) = match rest.split_once('?') {
            Some((hier, query)) => (hier, Some(query)),
            None => (rest, None),
        };
        let (authority, path) = match hier.find('/') {
            Some(pos) => hier.split_at(pos),
            None => (hier, ""),
        };
        if authority.contains('@') {
            return None;
        }
        let mut authority = authority.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => Some(":443"),
            "http" => Some(":80"),
            _ => None,
        };
        if let Some(port) = default_port {
            if let Some(stripped) = authority.strip_suffix(port) {
                authority.truncate(stripped.len());
            }
        }
        if let Some(stripped) = authority.strip_suffix(':') {
            authority.truncate(stripped.len());
        }
        if authority.is_empty() {
            return None;
        }
        let path = path.trim_end_matches('/');
        let mut out = format!("{scheme}://{authority}{path}");
        if let Some(query) = query.filter(|q| !q.is_empty()) {
            out.push('?');
            out.push_str(query);
        }
        Some(out)
    }
}

impl TryFrom<String> for Uri {
    type Error = UriError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        match Self::canonicalize(&s) {
            Some(canonical) => Ok(Self(canonical)),
            None => Err(UriError::InvalidUri(s)),
        }
    }
}

impl std::fmt::Display for Uri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn realm_id_creation_and_accessor() {
        let uuid = Uuid::new_v4();
        let id = RealmId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);
    }

    #[test]
    fn realm_id_equality_and_hashing() {
        let uuid = Uuid::new_v4();
        let id1 = RealmId::new(uuid);
        let id2 = RealmId::new(uuid);
        assert_eq!(id1, id2);

        let mut set = HashSet::new();
        set.insert(id1.clone());
        assert!(set.contains(&id2));

        let other = RealmId::generate();
        assert!(!set.contains(&other));
    }

    #[test]
    fn realm_id_display_is_the_bare_uuid() {
        let id = RealmId::generate();
        assert_eq!(format!("{id}"), id.as_uuid().to_string());
    }

    #[test]
    fn every_id_displays_bare_and_parses_both_forms() {
        fn check<T>(make: fn(Uuid) -> T, legacy_prefix: &str)
        where
            T: fmt::Display + FromStr + PartialEq + fmt::Debug + Serialize,
        {
            let uuid = Uuid::new_v4();
            let id = make(uuid);
            let bare = uuid.to_string();
            assert_eq!(id.to_string(), bare, "{legacy_prefix} Display");
            assert_eq!(
                serde_json::to_string(&id).expect("serialize"),
                format!("\"{bare}\""),
                "{legacy_prefix} serde"
            );
            assert!(
                T::from_str(&bare).ok() == Some(make(uuid)),
                "{legacy_prefix} bare"
            );
            assert!(
                T::from_str(&format!("{legacy_prefix}{bare}")).ok() == Some(make(uuid)),
                "{legacy_prefix} prefixed"
            );
            assert!(T::from_str("not-a-uuid").is_err(), "{legacy_prefix} junk");
        }
        check(RealmId::new, "realm_");
        check(UserId::new, "user_");
        check(SessionId::new, "session_");
        check(ClientId::new, "client_");
        check(AuditEventId::new, "audit_");
        check(OrganizationId::new, "org_");
        check(InvitationId::new, "inv_");
        check(IdpId::new, "idp_");
        check(WebhookId::new, "wh_");
        check(AgentId::new, "agt_");
        check(AgentCredentialId::new, "acred_");
        check(WebhookDeliveryId::new, "whd_");
        check(ResourceServerId::new, "rs_");
    }

    #[test]
    fn realm_id_serde_round_trip() {
        let id = RealmId::generate();
        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: RealmId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn user_id_basics() {
        let uuid = Uuid::new_v4();
        let id = UserId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);

        let display = format!("{id}");
        assert_eq!(display, uuid.to_string());

        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: UserId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn session_id_basics() {
        let uuid = Uuid::new_v4();
        let id = SessionId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);

        let display = format!("{id}");
        assert_eq!(display, uuid.to_string());

        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: SessionId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn organization_id_basics() {
        let uuid = Uuid::new_v4();
        let id = OrganizationId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);

        let display = format!("{id}");
        assert_eq!(display, uuid.to_string());

        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: OrganizationId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn invitation_id_basics() {
        let uuid = Uuid::new_v4();
        let id = InvitationId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);

        let display = format!("{id}");
        assert_eq!(display, uuid.to_string());

        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: InvitationId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn idp_id_basics() {
        let uuid = Uuid::new_v4();
        let id = IdpId::new(uuid);
        assert_eq!(*id.as_uuid(), uuid);

        let display = format!("{id}");
        assert_eq!(display, uuid.to_string());

        let json = serde_json::to_string(&id).expect("serialize");
        let deserialized: IdpId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, deserialized);
    }

    #[test]
    fn idp_id_generate_is_unique() {
        let id1 = IdpId::generate();
        let id2 = IdpId::generate();
        assert_ne!(id1, id2);
    }

    #[test]
    fn uri_valid_construction() {
        let uri = Uri::try_from("https://api.example.com/resource".to_string())
            .expect("valid URI should parse");
        assert_eq!(uri.as_str(), "https://api.example.com/resource");
    }

    #[test]
    fn uri_rejects_empty() {
        assert!(Uri::try_from("".to_string()).is_err());
    }

    #[test]
    fn uri_rejects_relative() {
        assert!(Uri::try_from("/relative/path".to_string()).is_err());
    }

    #[test]
    fn uri_rejects_fragment() {
        assert!(Uri::try_from("https://api.example.com#admin".to_string()).is_err());
    }

    #[test]
    fn uri_is_canonical_at_construction() {
        for (raw, canonical) in [
            (
                "HTTPS://API.Example.COM/Path",
                "https://api.example.com/Path",
            ),
            (
                "https://api.example.com:443/data",
                "https://api.example.com/data",
            ),
            (
                "http://api.example.com:80/data",
                "http://api.example.com/data",
            ),
            (
                "http://api.example.com:443/data",
                "http://api.example.com:443/data",
            ),
            (
                "https://api.example.com:80/data",
                "https://api.example.com:80/data",
            ),
            ("https://api.example.com/v1/", "https://api.example.com/v1"),
            ("https://api.example.com/", "https://api.example.com"),
            ("https://api.example.com", "https://api.example.com"),
            (
                "https://api.example.com/MyFiles",
                "https://api.example.com/MyFiles",
            ),
            (
                "https://Api.Example.com/v1/?b=2&a=1",
                "https://api.example.com/v1?b=2&a=1",
            ),
            ("  https://api.example.com/x  ", "https://api.example.com/x"),
        ] {
            let uri = Uri::try_from(raw.to_string()).expect("valid URI");
            assert_eq!(uri.as_str(), canonical, "{raw:?}");
        }
    }

    #[test]
    fn uri_spelling_variants_share_a_storage_hash_and_a_query_does_not() {
        let hash = |s: &str| Uri::try_from(s.to_string()).expect("valid").storage_hash();
        assert_eq!(
            hash("https://api.example.com/v1"),
            hash("HTTPS://API.EXAMPLE.COM:443/v1/")
        );
        assert_ne!(
            hash("https://api.example.com/v1?tenant=a"),
            hash("https://api.example.com/v1?tenant=b")
        );
        assert_ne!(
            hash("https://api.example.com/v1"),
            hash("http://api.example.com/v1")
        );
    }

    #[test]
    fn uri_rejects_missing_scheme_host_or_userinfo() {
        for bad in [
            "://api.example.com",
            "https://",
            "https:///path",
            "https://user@api.example.com",
        ] {
            assert!(Uri::try_from(bad.to_string()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn uri_deserialize_canonicalizes_and_validates() {
        let uri: Uri = serde_json::from_str("\"HTTPS://API.example.com:443/\"").expect("valid");
        assert_eq!(uri.as_str(), "https://api.example.com");
        assert!(serde_json::from_str::<Uri>("\"/relative\"").is_err());
    }

    #[test]
    fn uri_storage_hash_is_stable() {
        let uri = Uri::try_from("https://api.example.com/data".to_string()).expect("valid URI");
        let hash1 = uri.storage_hash();
        let hash2 = uri.storage_hash();
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 12);
    }

    #[test]
    fn uri_serde_round_trip() {
        let uri = Uri::try_from("https://api.example.com".to_string()).expect("valid URI");
        let json = serde_json::to_string(&uri).expect("serialize");
        let deserialized: Uri = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(uri, deserialized);
    }
}

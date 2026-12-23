use crate::identity::{IdentityError, Realm};

use super::WebState;

#[derive(Debug)]
pub enum Unresolved {
    NotFound,
    MustChoose(Vec<Realm>),
    Storage(IdentityError),
}

fn is_sane_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| !(c == '/' || c == '\\' || c.is_whitespace() || c.is_control()))
}

pub async fn resolve(state: &WebState, path_realm: Option<&str>) -> Result<Realm, Unresolved> {
    if let Some(name) = path_realm {
        if !is_sane_name(name) {
            return Err(Unresolved::NotFound);
        }
        return match state.identity.get_realm_by_name(name).await {
            Ok(Some(realm)) => Ok(realm),
            Ok(None) => Err(Unresolved::NotFound),
            Err(e) => {
                tracing::warn!(error = %e, realm_name = %name, "resolve: get_realm_by_name failed");
                Err(Unresolved::Storage(e))
            }
        };
    }

    let inventory = match state
        .identity
        .list_realms(&crate::core::PageRequest::new(0, 2))
        .await
    {
        Ok(page) => page.items,
        Err(e) => {
            tracing::warn!(error = %e, "resolve: list_realms failed");
            return Err(Unresolved::Storage(e));
        }
    };

    if inventory.len() == 1 {
        return Ok(inventory.into_iter().next().expect("len == 1"));
    }

    if let Some(name) = state.default_realm_name.as_deref() {
        return match state.identity.get_realm_by_name(name).await {
            Ok(Some(realm)) => Ok(realm),
            Ok(None) => {
                tracing::warn!(
                    realm_name = %name,
                    "resolve: default_realm_name points to nonexistent realm"
                );
                fetch_picker(state).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "resolve: default realm lookup failed");
                Err(Unresolved::Storage(e))
            }
        };
    }

    fetch_picker(state).await
}

async fn fetch_picker(state: &WebState) -> Result<Realm, Unresolved> {
    match state
        .identity
        .list_realms(&crate::core::PageRequest::new(0, 100))
        .await
    {
        Ok(page) => Err(Unresolved::MustChoose(page.items)),
        Err(e) => {
            tracing::warn!(error = %e, "resolve: picker list_realms failed");
            Err(Unresolved::Storage(e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sane_name_accepts_normal_names() {
        assert!(is_sane_name("default"));
        assert!(is_sane_name("acme-corp"));
        assert!(is_sane_name("Realm_42"));
    }

    #[test]
    fn is_sane_name_rejects_path_traversal_and_control() {
        assert!(!is_sane_name(""));
        assert!(!is_sane_name("a/b"));
        assert!(!is_sane_name("a\\b"));
        assert!(!is_sane_name("has space"));
        assert!(!is_sane_name("tab\there"));
        assert!(!is_sane_name("new\nline"));
    }

    #[test]
    fn is_sane_name_caps_length() {
        assert!(is_sane_name(&"a".repeat(128)));
        assert!(!is_sane_name(&"a".repeat(129)));
    }
}

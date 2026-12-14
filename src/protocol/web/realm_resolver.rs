use crate::identity::Realm;

use super::WebState;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Resolved {
    Realm(Realm),
    NotFound,
    MustChoose(Vec<Realm>),
    Storage,
}

fn is_sane_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| !(c == '/' || c == '\\' || c.is_whitespace() || c.is_control()))
}

#[must_use]
pub async fn resolve(state: &WebState, path_realm: Option<&str>) -> Resolved {
    if let Some(name) = path_realm {
        if !is_sane_name(name) {
            return Resolved::NotFound;
        }
        return match state.identity.get_realm_by_name(name).await {
            Ok(Some(realm)) => Resolved::Realm(realm),
            Ok(None) => Resolved::NotFound,
            Err(e) => {
                tracing::warn!(error = %e, realm_name = %name, "resolve: get_realm_by_name failed");
                Resolved::Storage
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
            return Resolved::Storage;
        }
    };

    if inventory.len() == 1 {
        return Resolved::Realm(inventory.into_iter().next().expect("len == 1"));
    }

    if let Some(name) = state.default_realm_name.as_deref() {
        return match state.identity.get_realm_by_name(name).await {
            Ok(Some(realm)) => Resolved::Realm(realm),
            Ok(None) => {
                tracing::warn!(
                    realm_name = %name,
                    "resolve: default_realm_name points to nonexistent realm"
                );
                fetch_picker(state).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "resolve: default realm lookup failed");
                Resolved::Storage
            }
        };
    }

    fetch_picker(state).await
}

async fn fetch_picker(state: &WebState) -> Resolved {
    match state
        .identity
        .list_realms(&crate::core::PageRequest::new(0, 100))
        .await
    {
        Ok(page) => Resolved::MustChoose(page.items),
        Err(e) => {
            tracing::warn!(error = %e, "resolve: picker list_realms failed");
            Resolved::Storage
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

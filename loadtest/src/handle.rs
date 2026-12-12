use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::params::SeedParams;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeededSession {
    pub user_id: String,
    pub session_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SeededToken {
    pub user_email: String,
    pub access_token: String,
    pub revoked: bool,
}

impl std::fmt::Debug for SeededToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeededToken")
            .field("user_email", &self.user_email)
            .field("access_token", &"<redacted>")
            .field("revoked", &self.revoked)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeededUser {
    pub id: String,
    pub email: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SeededRealm {
    pub realm_id: String,
    #[serde(default)]
    pub realm_name: String,
    pub client_id: String,
    #[serde(default)]
    pub cc_client_id: String,
    #[serde(default)]
    pub cc_client_secret: String,
    pub users: Vec<SeededUser>,
    pub tokens: Vec<SeededToken>,
    #[serde(default)]
    pub sessions: Vec<SeededSession>,
}

impl std::fmt::Debug for SeededRealm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeededRealm")
            .field("realm_id", &self.realm_id)
            .field("realm_name", &self.realm_name)
            .field("client_id", &self.client_id)
            .field("cc_client_id", &self.cc_client_id)
            .field("cc_client_secret", &"<redacted>")
            .field("users", &self.users)
            .field("tokens", &self.tokens)
            .field("sessions", &self.sessions)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SeedHandle {
    pub target_host: String,
    pub seed: u64,
    pub dataset_shape: String,
    #[serde(default)]
    pub admin_token: String,
    pub realms: Vec<SeededRealm>,
}

impl std::fmt::Debug for SeedHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHandle")
            .field("target_host", &self.target_host)
            .field("seed", &self.seed)
            .field("dataset_shape", &self.dataset_shape)
            .field("admin_token", &"<redacted>")
            .field("realms", &self.realms)
            .finish()
    }
}

impl SeedHandle {
    #[must_use]
    pub fn new(params: &SeedParams) -> Self {
        Self {
            target_host: params.target_host.clone(),
            seed: params.seed,
            dataset_shape: params.dataset_shape_summary(),
            admin_token: String::new(),
            realms: Vec::new(),
        }
    }

    #[must_use]
    pub fn total_tokens(&self) -> usize {
        self.realms.iter().map(|r| r.tokens.len()).sum()
    }

    #[must_use]
    pub fn total_revoked(&self) -> usize {
        self.realms
            .iter()
            .flat_map(|r| &r.tokens)
            .filter(|t| t.revoked)
            .count()
    }

    #[must_use]
    pub fn total_sessions(&self) -> usize {
        self.realms.iter().map(|r| r.sessions.len()).sum()
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn write_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = self
            .to_json()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_owner_only(path, &json)?;
        restrict_permissions(path)?;
        Ok(())
    }
}

#[cfg(unix)]
fn write_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn write_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    std::fs::write(path, contents)
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_handle() -> SeedHandle {
        SeedHandle {
            target_host: "http://127.0.0.1:8420".into(),
            seed: 1,
            dataset_shape: "realms=1 users/realm=2".into(),
            admin_token: "ADMIN-BOOTSTRAP-TOKEN".into(),
            realms: vec![SeededRealm {
                realm_id: "realm-uuid".into(),
                realm_name: "dev-realm".into(),
                client_id: "client-uuid".into(),
                cc_client_id: "cc-client-uuid".into(),
                cc_client_secret: "SUPER-SECRET-CLIENT-SECRET".into(),
                users: vec![SeededUser {
                    id: "user-uuid".into(),
                    email: "loaduser@loadtest.test".into(),
                }],
                tokens: vec![
                    SeededToken {
                        user_email: "loaduser@loadtest.test".into(),
                        access_token: "SUPER-SECRET-TOKEN".into(),
                        revoked: false,
                    },
                    SeededToken {
                        user_email: "loaduser@loadtest.test".into(),
                        access_token: "ANOTHER-SECRET".into(),
                        revoked: true,
                    },
                ],
                sessions: vec![SeededSession {
                    user_id: "user-uuid".into(),
                    session_id: "session-uuid".into(),
                }],
            }],
        }
    }

    #[test]
    fn token_debug_redacts_the_secret() {
        let t = SeededToken {
            user_email: "u@loadtest.test".into(),
            access_token: "SUPER-SECRET-TOKEN".into(),
            revoked: false,
        };
        let dbg = format!("{t:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(
            !dbg.contains("SUPER-SECRET-TOKEN"),
            "Debug must not reveal the token: {dbg}"
        );
    }

    #[test]
    fn handle_debug_does_not_leak_tokens() {
        let dbg = format!("{:?}", sample_handle());
        assert!(!dbg.contains("SUPER-SECRET-TOKEN"));
        assert!(!dbg.contains("ANOTHER-SECRET"));
        assert!(
            !dbg.contains("ADMIN-BOOTSTRAP-TOKEN"),
            "Debug must not reveal the admin token: {dbg}"
        );
        assert!(
            !dbg.contains("SUPER-SECRET-CLIENT-SECRET"),
            "Debug must not reveal the confidential client secret: {dbg}"
        );
    }

    #[test]
    fn client_credentials_secret_roundtrips_in_json_but_redacts_in_debug() {
        let h = sample_handle();
        let json = h.to_json().expect("serialize");
        assert!(
            json.contains("SUPER-SECRET-CLIENT-SECRET"),
            "JSON must carry the plaintext client secret for the harness"
        );
        assert!(json.contains("cc-client-uuid"));
        let back: SeedHandle = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.realms[0].cc_client_id, "cc-client-uuid");
        assert_eq!(
            back.realms[0].cc_client_secret,
            "SUPER-SECRET-CLIENT-SECRET"
        );
    }

    #[test]
    fn json_roundtrips_and_counts_are_correct() {
        let h = sample_handle();
        assert_eq!(h.total_tokens(), 2);
        assert_eq!(h.total_revoked(), 1);
        assert_eq!(h.total_sessions(), 1);
        let json = h.to_json().expect("serialize");
        let back: SeedHandle = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.total_tokens(), 2);
        assert_eq!(back.total_sessions(), 1);
        assert_eq!(back.realms[0].realm_id, "realm-uuid");
        assert_eq!(back.realms[0].realm_name, "dev-realm");
        assert_eq!(back.realms[0].sessions[0].session_id, "session-uuid");
        assert_eq!(back.admin_token, "ADMIN-BOOTSTRAP-TOKEN");
        assert!(json.contains("SUPER-SECRET-TOKEN"));
        assert!(json.contains("ADMIN-BOOTSTRAP-TOKEN"));
    }

    #[test]
    fn sessions_default_on_old_handle_deserialization() {
        let old_json = r#"{
            "target_host": "http://127.0.0.1:8420",
            "seed": 1,
            "dataset_shape": "realms=1 users/realm=1",
            "realms": [{
                "realm_id": "old-realm",
                "client_id": "old-client",
                "users": [],
                "tokens": []
            }]
        }"#;
        let h: SeedHandle = serde_json::from_str(old_json).expect("deserialize old handle");
        assert_eq!(h.total_sessions(), 0, "sessions defaults to empty");
        assert!(
            h.admin_token.is_empty(),
            "admin_token defaults to empty on old handles"
        );
        assert!(
            h.realms[0].cc_client_id.is_empty() && h.realms[0].cc_client_secret.is_empty(),
            "confidential-client fields default to empty on pre-HEA-2003 handles"
        );
        assert!(
            h.realms[0].realm_name.is_empty(),
            "realm_name defaults to empty on pre-HEA-2006 handles"
        );
    }

    #[test]
    fn write_to_creates_owner_only_file() {
        let dir = std::env::temp_dir().join(format!("hearth-loadtest-test-{}", std::process::id()));
        let path = dir.join("seed-handle.json");
        sample_handle().write_to(&path).expect("write handle");
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "handle must be 0600, got {:o}",
                mode & 0o777
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn write_to_tightens_a_preexisting_loose_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("hearth-loadtest-test-loose-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("seed-handle.json");
        std::fs::write(&path, "{}").expect("pre-create");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen perms");

        sample_handle().write_to(&path).expect("rewrite handle");

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "rewrite must tighten a loose pre-existing handle, got {:o}",
            mode & 0o777
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

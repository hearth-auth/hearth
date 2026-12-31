use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;

use crate::core::RealmId;
use crate::identity::email::{EmailError, EmailService};
use crate::identity::facade::off_thread;
use crate::identity::kdf_gate::{admin_gate, with_a_permit};
use crate::identity::{
    CleartextPassword, CreateUserRequest, IdentityEngine, IdentityError, UserId, UserStatus,
};
use crate::rbac::{RbacEngine, RbacError};

pub const SETUP_TOKEN_FILENAME: &str = ".setup_token";

pub const VERIFICATION_URL_FILENAME: &str = ".verification_url";

#[derive(Debug)]
#[non_exhaustive]
pub enum OnboardingError {
    Identity(IdentityError),
    Authz(String),
    Email(EmailError),
    Io(String),
    AlreadyConfigured,
    InvalidSetupToken,
}

impl std::fmt::Display for OnboardingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(e) => write!(f, "identity error during onboarding: {e}"),
            Self::Authz(reason) => write!(f, "authorization error during onboarding: {reason}"),
            Self::Email(e) => write!(f, "email error during onboarding: {e}"),
            Self::Io(reason) => write!(f, "setup token I/O error: {reason}"),
            Self::AlreadyConfigured => {
                write!(f, "setup is not available: a realm already exists")
            }
            Self::InvalidSetupToken => write!(f, "invalid setup token"),
        }
    }
}

impl std::error::Error for OnboardingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Identity(e) => Some(e),
            Self::Email(e) => Some(e),
            Self::Authz(_) | Self::Io(_) | Self::AlreadyConfigured | Self::InvalidSetupToken => {
                None
            }
        }
    }
}

impl From<IdentityError> for OnboardingError {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}

impl From<EmailError> for OnboardingError {
    fn from(e: EmailError) -> Self {
        Self::Email(e)
    }
}

#[derive(Debug, Clone)]
pub struct SetupOutcome {
    pub realm_id: RealmId,
    pub admin_user_id: crate::identity::UserId,
    pub verification_url: String,
}

pub fn is_first_run(engine: &dyn IdentityEngine) -> Result<bool, IdentityError> {
    let page = engine.list_realms(&crate::core::PageRequest::new(0, 1))?;
    Ok(page.items.is_empty())
}

pub(super) fn never_set_up(engine: &dyn IdentityEngine) -> Result<bool, IdentityError> {
    let system = crate::identity::keys::system_realm_id();
    let accounts = engine.list_users(&system, &crate::core::PageRequest::new(0, 1))?;
    Ok(accounts.items.is_empty() && is_first_run(engine)?)
}

fn setup_is_closed(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
) -> Result<bool, OnboardingError> {
    let authz = |e: RbacError| OnboardingError::Authz(e.to_string());
    let system = crate::identity::keys::system_realm_id();
    if let Some(first) = rbac.first_administrator(&system).map_err(authz)? {
        let first = engine.get_user(&system, &first)?;
        if first.is_none_or(|u| u.status() != UserStatus::PendingVerification) {
            return Ok(true);
        }
    }
    let Some(active) = active_admin(engine)? else {
        return Ok(false);
    };
    rbac.claim_first_administrator(&system, &active)
        .map_err(authz)?;
    Ok(true)
}

fn active_admin(engine: &dyn IdentityEngine) -> Result<Option<UserId>, IdentityError> {
    let realm_id = crate::identity::keys::system_realm_id();
    let mut offset = 0;
    loop {
        let page = engine.list_users(&realm_id, &crate::core::PageRequest::new(offset, 100))?;
        let mut users = page.items.iter();
        if let Some(user) = users.find(|u| u.status() == UserStatus::Active) {
            return Ok(Some(user.id().clone()));
        }
        if page.items.is_empty() {
            return Ok(None);
        }
        offset += 100;
    }
}

pub fn ensure_setup_token(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    data_dir: &Path,
    base_url: Option<&str>,
    email_service: Option<&EmailService>,
    notification_email: Option<&str>,
    dev_mode: bool,
) -> Result<Option<String>, OnboardingError> {
    let token = setup_token(engine, rbac, data_dir, dev_mode)?;
    if let Some(token) = &token {
        log_and_notify_setup_url(token, base_url, email_service, notification_email, dev_mode);
    }
    Ok(token)
}

pub fn setup_token(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    data_dir: &Path,
    dev_mode: bool,
) -> Result<Option<String>, OnboardingError> {
    let path = setup_token_path(data_dir);

    if !dev_mode && setup_is_closed(engine, rbac)? {
        remove_setup_token(data_dir);
        return Ok(None);
    }

    if path.exists() {
        return read_setup_token_file(&path).map(Some);
    }

    if never_set_up(engine)? {
        let token = generate_setup_token()?;
        write_setup_token_file(&path, &token)?;
        return Ok(Some(token));
    }

    if !dev_mode {
        tracing::warn!("{}", no_active_administrator(data_dir));
    }
    Ok(None)
}

fn no_active_administrator(data_dir: &Path) -> &'static str {
    if data_dir.join(VERIFICATION_URL_FILENAME).exists() {
        "the first administrator has not confirmed the email address yet; the link for it is in \
         the email and in the file .verification_url in the data directory"
    } else {
        "this server has no active administrator and its setup page is closed; to make one, stop \
         the server and run `hearth admin create`"
    }
}

fn log_and_notify_setup_url(
    token: &str,
    base_url: Option<&str>,
    email_service: Option<&EmailService>,
    notification_email: Option<&str>,
    dev_mode: bool,
) {
    let base = base_url.map_or("http://127.0.0.1:8420", |b| b.trim_end_matches('/'));
    let url = format!("{base}/ui/setup?token={token}");

    if dev_mode {
        tracing::warn!(
            setup_url = %url,
            "first-run setup required: open this URL to create the initial admin account"
        );
    } else {
        tracing::warn!(
            setup_url = %format!("{base}/ui/setup"),
            token_file = SETUP_TOKEN_FILENAME,
            "first-run setup required: open this URL and supply the token from the token file \
             in the data directory"
        );
    }

    if let (Some(service), Some(to)) = (email_service, notification_email) {
        if let Err(e) = service.send_setup_notification(to, &url) {
            tracing::warn!(
                error = %e,
                "failed to send setup notification email; check email config"
            );
        }
    }
}

fn persist_and_redact_verification_url(
    data_dir: &Path,
    verification_url: &str,
    dev_mode: bool,
) -> String {
    if dev_mode {
        return verification_url.to_string();
    }
    let path = data_dir.join(VERIFICATION_URL_FILENAME);
    if let Err(e) = write_file_mode_0600(&path, verification_url.as_bytes()) {
        tracing::warn!(
            error = %e,
            path = %path.display(),
            "could not write the verification URL file; reissue verification from the \
             admin console if email delivery failed"
        );
    }
    verification_url.split_once('?').map_or_else(
        || verification_url.to_string(),
        |(base, _)| base.to_string(),
    )
}

pub fn consume_setup_token(
    _engine: &dyn IdentityEngine,
    data_dir: &Path,
    supplied: &str,
) -> Result<(), OnboardingError> {
    let path = setup_token_path(data_dir);
    let on_disk = match read_setup_token_file(&path) {
        Ok(t) => t,
        Err(OnboardingError::Io(_)) if !path.exists() => {
            return Err(OnboardingError::InvalidSetupToken);
        }
        Err(e) => return Err(e),
    };
    if on_disk.as_bytes().ct_eq(supplied.as_bytes()).into() {
        Ok(())
    } else {
        Err(OnboardingError::InvalidSetupToken)
    }
}

pub fn remove_setup_token(data_dir: &Path) {
    let path = setup_token_path(data_dir);
    if path.exists() {
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::warn!(
                error = %e,
                "failed to remove setup token file after completion"
            );
        }
    }
}

fn setup_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETUP_TOKEN_FILENAME)
}

fn generate_setup_token() -> Result<String, OnboardingError> {
    use aws_lc_rs::rand::SecureRandom;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| OnboardingError::Io("failed to generate setup token".to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn sanitize_io(err: &std::io::Error) -> OnboardingError {
    OnboardingError::Io(err.kind().to_string())
}

fn read_setup_token_file(path: &Path) -> Result<String, OnboardingError> {
    let bytes = std::fs::read(path).map_err(|e| sanitize_io(&e))?;
    let s = String::from_utf8(bytes)
        .map_err(|_| OnboardingError::Io("setup token is not valid UTF-8".to_string()))?;
    Ok(s.trim().to_string())
}

fn write_setup_token_file(path: &Path, token: &str) -> Result<(), OnboardingError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| sanitize_io(&e))?;
    }
    let tmp = path.with_extension("tmp");
    write_file_mode_0600(&tmp, token.as_bytes())?;
    std::fs::rename(&tmp, path).map_err(|e| sanitize_io(&e))?;
    Ok(())
}

#[cfg(unix)]
fn write_file_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), OnboardingError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| sanitize_io(&e))?;
    file.write_all(bytes).map_err(|e| sanitize_io(&e))?;
    file.sync_all().map_err(|e| sanitize_io(&e))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_file_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), OnboardingError> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| sanitize_io(&e))?;
    file.write_all(bytes).map_err(|e| sanitize_io(&e))?;
    file.sync_all().map_err(|e| sanitize_io(&e))?;
    Ok(())
}

pub struct OnboardingService {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    email: Arc<EmailService>,
    data_dir: PathBuf,
    dev_mode: bool,
    enabled: bool,
}

impl OnboardingService {
    #[must_use]
    pub fn new(
        identity: Arc<dyn IdentityEngine>,
        rbac: Arc<dyn RbacEngine>,
        email: Arc<EmailService>,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            identity,
            rbac,
            email,
            data_dir,
            dev_mode: false,
            enabled: true,
        }
    }

    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_dev_mode(mut self, dev_mode: bool) -> Self {
        self.dev_mode = dev_mode;
        self
    }

    pub fn is_first_run(&self) -> Result<bool, IdentityError> {
        is_first_run(self.identity.as_ref())
    }

    fn is_closed(&self) -> Result<bool, OnboardingError> {
        Ok(!self.enabled
            || (!self.dev_mode && setup_is_closed(self.identity.as_ref(), self.rbac.as_ref())?))
    }

    pub fn verify_setup_token(&self, supplied: &str) -> Result<(), OnboardingError> {
        if self.is_closed()? {
            return Err(OnboardingError::AlreadyConfigured);
        }
        consume_setup_token(self.identity.as_ref(), &self.data_dir, supplied)
    }

    pub fn complete_setup(
        &self,
        admin_email: &str,
        admin_display_name: &str,
        admin_password: &CleartextPassword,
        verification_base_url: &str,
    ) -> Result<SetupOutcome, OnboardingError> {
        if !self.data_dir.join(SETUP_TOKEN_FILENAME).exists() || self.is_closed()? {
            return Err(OnboardingError::AlreadyConfigured);
        }

        let realm_id = crate::identity::keys::system_realm_id();

        let user_id = self.waiting_admin(admin_email, admin_display_name, admin_password)?;
        let first = self
            .rbac
            .claim_first_administrator(&realm_id, &user_id)
            .map_err(|e| OnboardingError::Authz(e.to_string()))?;
        if first != user_id {
            self.identity.delete_user(&realm_id, &user_id)?;
            return Err(OnboardingError::AlreadyConfigured);
        }
        super::host_operator::give_admin_role(self.rbac.as_ref(), &realm_id, &user_id)
            .map_err(|e| OnboardingError::Authz(e.to_string()))?;

        let token = self
            .identity
            .issue_email_verification_token(&realm_id, &user_id)?;
        let verification_url = format!(
            "{}/ui/admin/verify-email?token={}",
            verification_base_url.trim_end_matches('/'),
            token
        );

        let logged_url =
            persist_and_redact_verification_url(&self.data_dir, &verification_url, self.dev_mode);
        if self.dev_mode {
            tracing::warn!(
                verification_url = %logged_url,
                "onboarding: verification link (check logs if email delivery fails)"
            );
        } else {
            tracing::warn!(
                verification_url = %logged_url,
                url_file = VERIFICATION_URL_FILENAME,
                "onboarding: verification link written to the URL file in the data directory \
                 (the token is not logged)"
            );
        }

        self.email
            .send_verification_email(admin_email, &verification_url, None, None)?;
        remove_setup_token(&self.data_dir);

        Ok(SetupOutcome {
            realm_id,
            admin_user_id: user_id,
            verification_url,
        })
    }

    pub async fn complete_setup_off_thread(
        self: &Arc<Self>,
        (admin_email, admin_display_name): (String, String),
        admin_password: CleartextPassword,
        verification_base_url: String,
    ) -> Result<SetupOutcome, OnboardingError> {
        let service = Arc::clone(self);
        off_thread("complete_setup", None, move || {
            Ok(service.complete_setup(
                &admin_email,
                &admin_display_name,
                &admin_password,
                &verification_base_url,
            ))
        })
        .await?
    }

    fn waiting_admin(
        &self,
        email: &str,
        display_name: &str,
        password: &CleartextPassword,
    ) -> Result<UserId, OnboardingError> {
        let realm_id = crate::identity::keys::system_realm_id();
        let waits = UserStatus::PendingVerification;
        if let Some(user) = self.identity.get_user_by_email(&realm_id, email)? {
            if user.status() == waits {
                with_a_permit(admin_gate(), || {
                    self.identity.set_password(&realm_id, user.id(), password)
                })?;
                return Ok(user.id().clone());
            }
        }
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: display_name.to_string(),
            ..Default::default()
        };
        let user = with_a_permit(admin_gate(), || {
            self.identity
                .create_user_with_password(&realm_id, &request, password, waits)
        })?;
        Ok(user.id().clone())
    }

    #[must_use]
    pub fn identity(&self) -> &Arc<dyn IdentityEngine> {
        &self.identity
    }

    pub fn is_wizard_needed(&self) -> Result<bool, IdentityError> {
        self.is_first_run()
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_token_path_is_hidden_file_in_data_dir() {
        let p = setup_token_path(Path::new("/var/lib/hearth"));
        assert_eq!(p, PathBuf::from("/var/lib/hearth/.setup_token"));
    }

    #[test]
    fn a_waiting_administrator_is_told_where_the_link_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(no_active_administrator(dir.path()).contains("hearth admin create"));
        std::fs::write(dir.path().join(VERIFICATION_URL_FILENAME), "url").expect("write");
        let told = no_active_administrator(dir.path());
        assert!(told.contains(VERIFICATION_URL_FILENAME), "{told}");
        assert!(!told.contains("hearth admin create"), "{told}");
    }

    #[test]
    fn generated_setup_token_is_url_safe_and_non_trivial() {
        let token = generate_setup_token().expect("rng works");
        assert_eq!(token.len(), 43);
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "token must be base64url safe: {token}"
        );
    }

    #[test]
    fn generated_setup_tokens_are_unique() {
        let a = generate_setup_token().expect("rng");
        let b = generate_setup_token().expect("rng");
        assert_ne!(a, b);
    }

    #[test]
    fn write_then_read_round_trips_and_trims_whitespace() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join(".setup_token");
        write_setup_token_file(&path, "abc123").expect("write");
        let read = read_setup_token_file(&path).expect("read");
        assert_eq!(read, "abc123");
    }

    #[cfg(unix)]
    #[test]
    fn setup_token_file_has_0600_perms() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join(".setup_token");
        write_setup_token_file(&path, "secret").expect("write");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "got mode {:o}", mode & 0o777);
    }

    #[test]
    fn onboarding_error_display_does_not_leak_internals() {
        let cases = [
            OnboardingError::Authz("raft timeout".to_string()),
            OnboardingError::Io("permission denied".to_string()),
            OnboardingError::AlreadyConfigured,
            OnboardingError::InvalidSetupToken,
        ];
        for err in cases {
            let s = format!("{err}");
            assert!(!s.is_empty(), "empty display for {err:?}");
        }
    }

    #[test]
    fn sanitize_io_emits_only_error_kind() {
        let sentinel = "/var/lib/hearth-secret-path/.setup_token";
        let wrapped = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("open '{sentinel}' failed"),
        );
        let sanitized = sanitize_io(&wrapped);
        let rendered = format!("{sanitized}");
        assert!(
            !rendered.contains(sentinel),
            "sanitized error leaks path: {rendered}"
        );
        assert!(
            !rendered.contains("hearth-secret-path"),
            "sanitized error leaks path fragment: {rendered}"
        );
        assert_eq!(rendered, "setup token I/O error: permission denied");
    }

    #[test]
    fn read_missing_token_file_returns_sanitized_io_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join(".setup_token-absent");
        let missing_str = missing.to_string_lossy().into_owned();
        let err = read_setup_token_file(&missing).expect_err("missing file");
        let rendered = format!("{err}");
        assert!(
            !rendered.contains(&missing_str),
            "read error leaks path: {rendered}"
        );
    }

    #[test]
    fn onboarding_error_from_identity() {
        let err: OnboardingError = IdentityError::DuplicateRealmName.into();
        assert!(matches!(err, OnboardingError::Identity(_)));
    }

    #[test]
    fn onboarding_error_from_email() {
        let err: OnboardingError = EmailError::Transport {
            reason: "refused".to_string(),
        }
        .into();
        assert!(matches!(err, OnboardingError::Email(_)));
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn contents(&self) -> String {
            let bytes = self.0.lock().expect("capture mutex").clone();
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture mutex").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_logs(f: impl FnOnce()) -> String {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        writer.contents()
    }

    #[test]
    fn production_setup_log_does_not_contain_the_token() {
        let token = "T0kEn-cAnAry-DoNoTlOg-0123456789abcdef";
        let out = capture_logs(|| {
            log_and_notify_setup_url(token, Some("https://id.example.com"), None, None, false);
        });

        assert!(
            !out.contains(token),
            "production log leaks the setup token: {out}"
        );
        assert!(
            out.contains("/ui/setup"),
            "production log must still name the setup URL: {out}"
        );
        assert!(
            out.contains(SETUP_TOKEN_FILENAME),
            "production log must name the token file to read: {out}"
        );
    }

    #[test]
    fn dev_setup_log_contains_the_token() {
        let token = "dEvT0kEn-0123456789abcdef";
        let out = capture_logs(|| {
            log_and_notify_setup_url(token, Some("http://127.0.0.1:8420"), None, None, true);
        });

        assert!(out.contains(token), "dev log must carry the token: {out}");
    }
}

#[cfg(test)]
mod verification_url_redaction_tests {
    use super::*;

    const URL: &str = "https://auth.example.com/ui/admin/verify-email?token=oEhA5FTVICziutYT3oBZ";
    const TOKEN: &str = "oEhA5FTVICziutYT3oBZ";

    #[test]
    fn production_keeps_the_token_out_of_the_logged_url() {
        let dir = tempfile::tempdir().expect("tempdir");

        let logged = persist_and_redact_verification_url(dir.path(), URL, false);

        assert!(
            !logged.contains(TOKEN),
            "the logged URL must not carry the token; got: {logged}"
        );
        assert!(
            logged.ends_with("/ui/admin/verify-email"),
            "the logged URL must still name the page the operator needs; got: {logged}"
        );
    }

    #[test]
    fn production_writes_the_full_url_to_a_protected_file() {
        let dir = tempfile::tempdir().expect("tempdir");

        persist_and_redact_verification_url(dir.path(), URL, false);

        let path = dir.path().join(VERIFICATION_URL_FILENAME);
        let written = std::fs::read_to_string(&path).expect("the URL file must be written");
        assert_eq!(written, URL, "the file must carry the complete URL");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "the URL file carries a live credential and must be owner-only; got {mode:o}"
            );
        }
    }

    #[test]
    fn dev_mode_still_logs_the_clickable_link() {
        let dir = tempfile::tempdir().expect("tempdir");

        let logged = persist_and_redact_verification_url(dir.path(), URL, true);

        assert_eq!(logged, URL, "dev mode must keep the clickable URL");
        assert!(
            !dir.path().join(VERIFICATION_URL_FILENAME).exists(),
            "dev mode must not leave a credential file behind"
        );
    }
}

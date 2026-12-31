use crate::audit::ChainBreaks;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("checksum mismatch for {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error(
        "archive member '{path}' has {size} bytes; at most {limit} are accepted — the archive \
         was not written by Hearth or was changed after it was written"
    )]
    MemberTooLarge { path: String, size: u64, limit: u64 },

    #[error(
        "the archive has a PAX header, which Hearth never writes — pack the archive again with \
         `tar --format=gnu`"
    )]
    PaxHeader,

    #[error(
        "the manifest would have {size} bytes; at most {limit} are accepted on restore — back up \
         fewer realms in one archive"
    )]
    TooManyRealms { size: u64, limit: u64 },

    #[error("manifest.json not found in archive")]
    ManifestNotFound,

    #[error("unsupported archive format version: {0}")]
    UnsupportedVersion(u32),

    #[error("{0}")]
    Refused(String),

    #[error("export engine error: {0}")]
    Engine(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error(
        "unrecognized archive member '{path}' — this Hearth version cannot fully \
         restore this backup; refusing to proceed rather than silently drop data"
    )]
    UnrecognizedMember { path: String },

    #[error(
        "archive is incomplete: {count} file(s) listed in manifest.json are missing from the \
         archive ({paths}). The archive has been truncated, edited, or repacked since it was \
         written; it cannot be restored without silently losing the data those files held."
    )]
    MissingMembers { count: usize, paths: String },

    #[error(
        "archive member '{path}' is in the archive twice; the archive was changed after it was \
         written, or an older Hearth wrote it from two realms with a similar name"
    )]
    DuplicateMember { path: String },

    #[error(
        "archive member '{path}' is not listed in manifest.json — its contents cannot be \
         verified against anything. The archive was modified after it was written."
    )]
    UnchecksummedMember { path: String },

    #[error(
        "backup archive has no restorable signing key for realm '{slug}' — restoring \
         would generate a NEW key and invalidate every JWT and session issued before \
         the backup. Re-export the realm with encryption enabled (set HEARTH_MASTER_KEY \
         or pass `--encrypt` to `hearth backup create`) so the signing key round-trips, \
         or pass `--allow-missing-signing-key` to `hearth backup restore` to proceed \
         anyway with a freshly generated key."
    )]
    SigningKeyMissing { slug: String },

    #[error(
        "backup archive has clients that receive RS256 ID tokens in realm '{slug}' but no \
         restorable RS256 ID-token signing key — restoring would generate a NEW key and \
         invalidate every ID token issued before the backup. Re-export the realm with \
         encryption enabled so the key round-trips, or pass `--allow-missing-signing-key` \
         to `hearth backup restore` to proceed anyway with a freshly generated key."
    )]
    IdTokenSigningKeyMissing { slug: String },

    #[error(
        "backup archive contains realm '{slug}', which is outside the caller's realm — \
         a restore may only write the realm the caller is authenticated for"
    )]
    RealmNotPermitted { slug: String },

    #[error(
        "realm '{name}' limits what the operators of the server may do: only its own \
         administrators, or a token made on the server with `hearth admin token`, may restore \
         an archive into it"
    )]
    RealmLimitsOperators { name: String },

    #[error(
        "realm '{slug}' already exists — `mode=overwrite` will not replace a live realm. \
         Overwriting required deleting it first, and a deletion that is still running races \
         the restore and destroys the realm. Delete the realm explicitly, wait for the \
         deletion to finish, then restore with the default `skip` mode; or restore into an \
         instance where this realm is absent."
    )]
    RealmExists { slug: String },

    #[error(
        "this archive already restored {names}, and `mode=overwrite` changed nothing there: what \
         changed since the restore is kept. To go back to the state of the backup, delete the \
         realm, wait until it is gone, then restore the archive again.{system}"
    )]
    AlreadyRestored { names: String, system: &'static str },

    #[error(
        "the audit log of realm '{slug}' in this archive does not match its own hashes: the chain \
         breaks {} time(s), at {breaks}. Nothing was restored. An older Hearth could split the \
         chain itself; a changed or removed event looks the same. To restore the events as they \
         are, run `hearth backup restore` with --accept-broken-audit-chain",
        breaks.count()
    )]
    BrokenAuditChain { slug: String, breaks: ChainBreaks },

    #[error(
        "the target already has a realm named '{name}' with another id ({realm_id}), so the \
         archived realm cannot be restored next to it. Restore into an empty data directory \
         before the server first starts, or delete the existing realm first."
    )]
    RealmNameTaken { name: String, realm_id: String },

    #[error(
        "realm '{name}' of the archive has a setting that Hearth does not accept: {reason}. \
         Nothing was restored"
    )]
    RealmSettings { name: String, reason: String },

    #[error(
        "realm '{name}' is being deleted; finish the delete with DELETE /admin/realms/{{id}}, \
         wait until the realm is gone, then restore"
    )]
    RealmBeingDeleted { name: String },

    #[error(
        "another restore of realm '{name}' is running, on this node or on another one; wait \
         until it ends. A restore that was killed on another node blocks the next one for two \
         minutes."
    )]
    RestoreRunning { name: String },

    #[error(
        "realm '{name}' holds part of a restore of another archive that did not finish. Restore \
         the same archive as before to finish it, or start over with this one with `--mode \
         overwrite` (`mode=overwrite` over HTTP), which first clears what the unfinished restore \
         wrote."
    )]
    UnfinishedRestoreOfAnotherArchive { name: String },

    #[error(
        "this restore lost realm '{name}': another restore took it over, or the realm was \
         deleted or changed meanwhile. The realm stays closed until a restore completes."
    )]
    RestoreLost { name: String },

    #[error(
        "refusing to restore: no backup verify key is configured, so the archive's origin \
         cannot be authenticated. Set `security.backup.verify_key` to the base64url Ed25519 \
         public key your archives are signed with (`hearth backup keygen` creates a pair; \
         `hearth backup create --sign-key` or `hearth backup sign` signs an archive), or pass \
         `--verify-key` to `hearth backup restore`. To restore an archive whose origin you have \
         verified out of band, pass `--allow-unsigned` to `hearth backup restore`; the HTTP \
         restore endpoint has no such override outside dev mode."
    )]
    VerifyKeyNotConfigured,

    #[error(
        "refusing to restore: the archive is unsigned but a backup verify key is configured. \
         If you trust its origin, sign it with the matching private key (`hearth backup sign \
         --input <archive> --key-file <key.pem>`) and restore again."
    )]
    SignatureMissing,

    #[error(
        "refusing to restore: the archive's manifest signature is invalid ({0}) — it was \
         modified after signing or signed with a key other than the configured verify key"
    )]
    SignatureInvalid(String),

    #[error("invalid backup signing key: {0}")]
    SigningKeyInvalid(String),
}

impl BackupError {
    pub fn from_read(e: std::io::Error) -> Self {
        if !e
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<BackupError>)
        {
            return BackupError::Io(e);
        }
        match e
            .into_inner()
            .map(<dyn std::error::Error + Send + Sync>::downcast::<BackupError>)
        {
            Some(Ok(backup)) => *backup,
            _ => BackupError::Io(std::io::Error::other("archive member read failed")),
        }
    }
}

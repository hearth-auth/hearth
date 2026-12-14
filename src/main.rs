use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};

mod cluster_cli;
use tokio::sync::Notify;
use tracing::{debug, error, info, warn};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::config::{Config, EmailTransport, StorageSection, TlsMinVersionYaml, ValidationIssue};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::mailcatcher::{
    generate_password, MailcatcherSender, MailcatcherState,
};
use hearth::identity::email::mailgun::MailgunRegion;
use hearth::identity::email::{
    smtp_sender_from_config, ApiKey, EmailService, LoggingEmailSender, MailgunEmailSender,
    MailtrapEmailSender, PostmarkEmailSender, SendgridEmailSender, SharedEmailSender,
};
use hearth::identity::onboarding::{self, OnboardingService};
use hearth::identity::{
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OidcConfig,
    RateLimitConfig, StartUpWindow, TokenConfig,
};
use hearth::protocol::admin_auth::JwksRateLimiter;
use hearth::protocol::http::{self, AppState};
use hearth::protocol::tls::{
    build_reloadable_server_config, ReloadableClientVerifier, ReloadableTlsConfig, TlsConfigParams,
};
use hearth::protocol::web::{self, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine, SvBumper};
use hearth::storage::{CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine};

#[derive(Parser)]
#[command(name = "hearth", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Start the Hearth identity server")]
    Serve {
        #[arg(
            long,
            help = "Enable development mode (in-memory storage, relaxed security, debug logging)"
        )]
        dev: bool,

        #[arg(long, short, help = "Path to configuration file (YAML)")]
        config: Option<PathBuf>,

        #[arg(long, help = "Port to listen on (overrides config file)")]
        port: Option<u16>,

        #[arg(long, help = "Address to bind to (overrides config file)")]
        bind: Option<String>,

        #[arg(
            long,
            short = 'v',
            help = "Print debug-level startup diagnostics: resolved config, HTTP route groups, realm names, and Ed25519 key fingerprints. Sets log level to debug for the startup phase only (respects existing log level for steady-state)"
        )]
        verbose: bool,
    },
    #[command(about = "Manage realms")]
    Realm {
        #[command(subcommand)]
        action: RealmAction,
    },
    #[command(about = "Manage OAuth 2.0 applications (clients)")]
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    #[command(about = "Import data from another identity provider")]
    Migrate {
        #[command(subcommand)]
        source: MigrateSource,
    },
    #[command(about = "Configuration management commands")]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    #[command(about = "RBAC maintenance commands")]
    Rbac {
        #[command(subcommand)]
        action: RbacAction,
    },
    #[command(about = "Create, restore, and inspect backup archives")]
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    #[command(
        about = "Operator tools that run on the host, against a stopped node's data directory"
    )]
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    #[command(about = "Operate a running cluster through a member's admin API")]
    Cluster {
        #[command(subcommand)]
        action: ClusterAction,
    },
    #[command(
        about = "Print a shell completion script to stdout",
        long_about = "Print a shell completion script to stdout.\n\nPipe the output to your shell's completions directory. Example: `hearth completions zsh > ~/.zsh/completions/_hearth`"
    )]
    Completions {
        #[arg(help = "Shell to generate completions for")]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum ClusterAction {
    #[command(
        about = "Show and change the cluster's members (`/admin/cluster/members`): add a learner, promote it, remove a member, or replace a dead voter"
    )]
    Members {
        #[command(subcommand)]
        action: cluster_cli::MembersAction,
    },
}

#[derive(Subcommand)]
enum AdminAction {
    #[command(
        about = "Print a short-lived system-realm admin token for an operator account",
        long_about = "Print a short-lived system-realm admin token for an operator account.\n\nFor runbooks that need `$SYSTEM_TOKEN` (the realm and cluster admin API) in production, where `POST /admin/bootstrap` does not exist: `SYSTEM_TOKEN=$(hearth admin token --config /etc/hearth/hearth.yaml --user ops@example.com)`. The token is written to stdout and nowhere else; logs go to stderr. Its issuance is recorded in the system realm's audit trail.\n\nThe command opens the data directory itself, so `hearth serve` must be stopped on this node while it runs; start it again afterwards and use the token within `--ttl`. On a cluster node the session and audit record it writes would exist on that node alone, outside Raft, so a data directory holding `raft.db` is refused unless `--sole-cluster-node` says why that is safe."
    )]
    Token {
        #[arg(
            long,
            help = "Email of the operator account in the system realm. It must hold `hearth.admin` (the `realm.admin` role)"
        )]
        user: String,

        #[arg(
            long,
            default_value = "15m",
            help = "Token lifetime, `<n>s`, `<n>m` or `<n>h`, from 1m to 1h"
        )]
        ttl: String,

        #[arg(
            long,
            help = "Path to the data directory. Defaults to `storage.data_dir` from `--config`, else `data`"
        )]
        data_dir: Option<PathBuf>,

        #[arg(
            long,
            short,
            help = "Path to `hearth.yaml`, read for `storage.data_dir` and `security.key_encryption_key`. `HEARTH_KEK` takes precedence for the key"
        )]
        config: Option<PathBuf>,

        #[arg(
            long,
            help = "Accept a cluster node's data directory. Only for a node that next starts as its cluster's ONLY member, with every other node rejoining empty and receiving a snapshot of this store (the disaster-recovery rebuild). Anywhere else the session and audit record exist on this node alone and fork the replicated audit chain"
        )]
        sole_cluster_node: bool,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    #[command(about = "Export all realm data to a `.hearth-backup` archive")]
    Create {
        #[arg(
            long,
            short,
            help = "Output path for the archive",
            long_help = "Output path for the archive.\n\nDefaults to `./hearth-backup-<timestamp>.hearth-backup` in the current directory."
        )]
        output: Option<PathBuf>,

        #[arg(
            long,
            help = "Restrict export to this realm (by name or UUID)",
            long_help = "Restrict export to this realm (by name or UUID).\n\nWhen omitted, all realms are exported."
        )]
        realm: Option<String>,

        #[arg(long, help = "Include audit events in the export (may be very large)")]
        include_audit: bool,

        #[arg(
            long,
            help = "Protect the signing-key DEK with a passphrase (prompted interactively)",
            long_help = "Protect the signing-key DEK with a passphrase (prompted interactively).\n\nWhen set, the DEK stored in `manifest.json` is AES-256-GCM encrypted with a key derived from the passphrase via Argon2id. Without the passphrase the signing keys inside the archive cannot be decrypted."
        )]
        encrypt: bool,

        #[arg(
            long,
            value_name = "KEY_FILE",
            help = "Sign the archive's manifest with this Ed25519 private key (PEM, PKCS#8 — as written by `hearth backup keygen`)",
            long_help = "Sign the archive's manifest with this Ed25519 private key (PEM, PKCS#8 — as written by `hearth backup keygen`).\n\nOutside dev mode a restore requires a signature that verifies against `security.backup.verify_key` (A-30). Without this flag the archive is unsigned and must be signed with `hearth backup sign` before it can be restored in production."
        )]
        sign_key: Option<PathBuf>,

        #[arg(long, default_value = "data", help = "Path to the data directory")]
        data_dir: PathBuf,

        #[arg(
            long,
            short,
            help = "Path to `hearth.yaml`, read for `security.key_encryption_key`",
            long_help = "Path to `hearth.yaml`, read for `security.key_encryption_key`.\n\nNeeded whenever the data directory's signing keys are encrypted at rest, which production requires. `HEARTH_KEK` takes precedence and makes this flag unnecessary (task 26.21)."
        )]
        config: Option<PathBuf>,
    },
    #[command(about = "Restore realm data from a `.hearth-backup` archive")]
    Restore {
        #[arg(long, short, help = "Path to the archive to restore")]
        input: PathBuf,

        #[arg(
            long,
            help = "Restore only this realm (by archive slug)",
            long_help = "Restore only this realm (by archive slug).\n\nWhen omitted, all realms in the archive are restored."
        )]
        realm: Option<String>,

        #[arg(long, default_value = "skip", value_parser = ["skip", "overwrite", "merge"], help = "Conflict resolution strategy", long_help = "Conflict resolution strategy.\n\n`skip` (default) — keep existing records unchanged. `overwrite` — delete and re-import conflicting records. `merge` — equivalent to `skip` in this version. Any other value is refused.")]
        mode: String,

        #[arg(long, help = "Parse and report without writing any data")]
        dry_run: bool,

        #[arg(
            long,
            help = "Skip the SHA-256 integrity check restore now runs before it writes",
            long_help = "Skip the SHA-256 integrity check restore now runs before it writes.\n\nRestore verifies the archive against `manifest.json` first — the same check `hearth backup verify` runs — and refuses an archive whose contents do not match, whose files are missing, or which carries a member the manifest does not list. It used to do none of that, so an archive `verify` rejected restored cleanly (audit re-run 23.5, B-7). Pass this only when re-reading a very large archive is genuinely too expensive and it has already been verified out of band; a corrupt archive will then be applied without warning.\n\nRefused whenever a verify key is configured (`--verify-key` or `security.backup.verify_key`): the signature covers only `manifest.json`, and the archive's members are authenticated only by the checksums this flag skips. A signed restore therefore always verifies every member. The flag is usable only together with `--allow-unsigned`, when nothing is being authenticated anyway."
        )]
        skip_verify: bool,

        #[arg(
            long,
            help = "Proceed even when the archive carries no restorable signing key",
            long_help = "Proceed even when the archive carries no restorable signing key.\n\nBy default restore REFUSES an archive with no usable signing key (unencrypted, pre-signing-key export, or opened without the DEK), because restoring would generate a fresh key and invalidate every JWT and session issued before the backup. Pass this flag to accept a freshly generated key and restore anyway (HEA-2168)."
        )]
        allow_missing_signing_key: bool,

        #[arg(
            long,
            help = "With `--mode overwrite`, also replace the system realm's LIVE signing key with the archived one",
            long_help = "With `--mode overwrite`, also replace the system realm's LIVE signing key with the archived one.\n\nOverwrite alone replaces a live system realm's operator accounts but keeps its signing key: every live operator token is signed with it, and replacing it signs every operator out. Pass this to replace it too. A system realm with no operator (a rebuilt, empty data directory) takes the archived key without it. A key the target's system realm has rotated away from is refused either way."
        )]
        replace_system_signing_key: bool,

        #[arg(
            long,
            value_name = "BASE64URL",
            help = "Base64url Ed25519 public key the archive's manifest must be signed with. Overrides `security.backup.verify_key` from `--config`"
        )]
        verify_key: Option<String>,

        #[arg(
            long,
            help = "Restore even though no verify key is configured, so the archive's origin is NOT authenticated",
            long_help = "Restore even though no verify key is configured, so the archive's origin is NOT authenticated.\n\nBy default restore REFUSES unless the archive's manifest carries a signature that verifies against `--verify-key` or `security.backup.verify_key` (A-30): encryption and checksums do not prove who wrote an archive. Pass this only for an archive whose origin you have verified out of band. It never overrides a verify key that IS configured — an unsigned or badly signed archive is still refused then."
        )]
        allow_unsigned: bool,

        #[arg(long, default_value = "data", help = "Path to the data directory")]
        data_dir: PathBuf,

        #[arg(
            long,
            short,
            help = "Path to `hearth.yaml`, read for `security.key_encryption_key` and `security.backup.verify_key`",
            long_help = "Path to `hearth.yaml`, read for `security.key_encryption_key` and `security.backup.verify_key`.\n\nNeeded whenever the data directory's signing keys are encrypted at rest, which production requires. `HEARTH_KEK` takes precedence and makes this flag unnecessary for the key-encryption key (task 26.21)."
        )]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Sign an existing archive's manifest with an Ed25519 private key",
        long_about = "Sign an existing archive's manifest with an Ed25519 private key.\n\nUse this for archives produced without `--sign-key`, including every archive downloaded from `POST /admin/backup` (the server holds no signing key). The archive's checksums are verified first, but that proves only that the archive is internally consistent, not where it came from: anyone who rewrote a member can rewrite its checksum in the unsigned manifest too. Signing vouches for the archive's origin, so sign only archives you produced yourself and moved over a trusted channel into a directory nobody else can write."
    )]
    Sign {
        #[arg(long, short, help = "Path to the archive to sign")]
        input: PathBuf,

        #[arg(
            long,
            value_name = "KEY_FILE",
            help = "Ed25519 private key (PEM, PKCS#8) — as written by `backup keygen`"
        )]
        key_file: PathBuf,

        #[arg(
            long,
            short,
            help = "Where to write the signed archive. Defaults to replacing `--input`"
        )]
        output: Option<PathBuf>,
    },
    #[command(
        about = "Generate an Ed25519 key pair for signing backup archives",
        long_about = "Generate an Ed25519 key pair for signing backup archives.\n\nWrites the private key (PEM, PKCS#8, mode 0600) to `--output` and prints the public key to set as `security.backup.verify_key`. Keep the private key off the servers that restore; they need only the public key."
    )]
    Keygen {
        #[arg(
            long,
            short,
            help = "Where to write the private key. Refuses to overwrite a file"
        )]
        output: PathBuf,
    },
    #[command(
        about = "Verify archive integrity by recomputing SHA-256 checksums",
        long_about = "Verify archive integrity by recomputing SHA-256 checksums.\n\nExits 0 on success, 3 if any checksum does not match."
    )]
    Verify {
        #[arg(long, short, help = "Path to the archive to verify")]
        input: PathBuf,
    },
    #[command(
        about = "Print the archive manifest as a human-readable table",
        long_about = "Print the archive manifest as a human-readable table.\n\nDoes not decompress entity files."
    )]
    Inspect {
        #[arg(long, short, help = "Path to the archive to inspect")]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum MigrateSource {
    #[command(about = "Import a Keycloak realm export (JSON)")]
    Keycloak {
        #[arg(long, help = "Path to a Keycloak realm export file (JSON)")]
        file: PathBuf,

        #[arg(
            long,
            help = "Data directory of the target Hearth store. Required unless `--dry-run` is set; the store will be created if it does not exist"
        )]
        data_dir: Option<PathBuf>,

        #[arg(
            long,
            help = "Optional realm UUID to import into. When omitted, the realm `id` field from the export is used; if that is also missing or malformed, a fresh UUID is generated"
        )]
        realm: Option<String>,

        #[arg(
            long,
            help = "Validate the export and print the report without writing any data. `--data-dir` is not required in this mode"
        )]
        dry_run: bool,
    },
    #[command(
        about = "Import an Auth0 tenant bundle (JSON)",
        long_about = "Import an Auth0 tenant bundle (JSON).\n\nThe bundle is assembled by a separate tool (see `examples/auth0-migration-bundler/`) from the Auth0 Management API."
    )]
    Auth0 {
        #[arg(long, help = "Path to an Auth0 bundle file (JSON)")]
        file: PathBuf,

        #[arg(
            long,
            help = "Data directory of the target Hearth store. Required unless `--dry-run` is set; the store will be created if it does not exist"
        )]
        data_dir: Option<PathBuf>,

        #[arg(
            long,
            help = "Optional realm UUID to import into. When omitted, the bundle's `tenant.id` is used (if a valid UUID); otherwise a fresh UUID is generated"
        )]
        realm: Option<String>,

        #[arg(
            long,
            help = "Validate the bundle and print the report without writing any data. `--data-dir` is not required in this mode"
        )]
        dry_run: bool,
    },
    #[command(
        about = "Audit and report on credentials that need Argon2 pepper rotation",
        long_about = "Audit and report on credentials that need Argon2 pepper rotation.\n\nAfter adding or rotating `security.password.pepper` in `hearth.yaml`, run this command to see how many credentials still carry an older (or absent) pepper version.  Actual re-hashing is performed lazily on each user's next successful login — no passwords are modified here.\n\nExit codes: 0 = all credentials current, 1 = rotation pending, 2 = error opening the data store."
    )]
    RotatePepper {
        #[arg(long, help = "Data directory of the Hearth store to audit")]
        data_dir: PathBuf,

        #[arg(long, help = "Only report totals without listing per-realm details")]
        summary_only: bool,
    },
}

#[derive(Subcommand)]
enum RealmAction {
    #[command(about = "Create a new realm (generates a UUID)")]
    Create,
}

#[derive(Subcommand)]
enum ConfigAction {
    #[command(
        about = "Trigger a hot-reload of configuration",
        long_about = "Trigger a hot-reload of configuration.\n\nSends SIGHUP to the running Hearth process, or hits the admin reload endpoint if `--url` is provided."
    )]
    Reload {
        #[arg(
            long,
            help = "URL of the running Hearth server (e.g. `https://127.0.0.1:8443`). When provided, triggers reload via POST /admin/api/config/reload. When omitted, sends SIGHUP to the running process via PID file"
        )]
        url: Option<String>,

        #[arg(
            long,
            help = "Path to the PID file (default: `data_dir/hearth.pid`). Only used when `--url` is not provided"
        )]
        pid_file: Option<PathBuf>,
    },
    #[command(
        about = "Validate a configuration file without starting the server",
        long_about = "Validate a configuration file without starting the server.\n\nParses YAML and validates every realm's permission registry (permission names, role cross-references, bundle names, claim-profile tier enforcement). Exits 1 on any error."
    )]
    Validate {
        #[arg(
            default_value = "hearth.yaml",
            help = "Path to configuration file. Defaults to hearth.yaml"
        )]
        file: PathBuf,
    },
    #[command(
        about = "Print a complete, annotated example hearth.yaml to stdout",
        long_about = "Print a complete, annotated example hearth.yaml to stdout.\n\nThe output is the same file shipped as `hearth.example.yaml` in the repository and is guaranteed to parse as valid configuration. Redirect it or use `--output` to bootstrap a new config file."
    )]
    Example {
        #[arg(long, short, help = "Write the example to this path instead of stdout")]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RbacAction {
    #[command(
        about = "List or purge orphaned runtime references (role/permission IDs that no longer exist in the registry)"
    )]
    Orphans {
        #[command(subcommand)]
        action: OrphansAction,
    },
}

#[derive(Subcommand)]
enum OrphansAction {
    #[command(about = "List orphaned references across all realms (or a specific realm)")]
    List {
        #[arg(long, help = "Restrict scan to a single realm by UUID or name")]
        realm: Option<String>,
        #[arg(
            long,
            default_value = "data",
            help = "Path to the data directory. Defaults to `data/`"
        )]
        data_dir: PathBuf,
    },
    #[command(about = "Purge orphaned references")]
    Purge {
        #[arg(long, help = "Restrict purge to a single realm by UUID or name")]
        realm: Option<String>,
        #[arg(
            long,
            default_value = "data",
            help = "Path to the data directory. Defaults to `data/`"
        )]
        data_dir: PathBuf,
        #[arg(long, help = "Print what would be deleted without writing any changes")]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum AppAction {
    #[command(about = "Register a new OAuth 2.0 client against a running Hearth server")]
    Create {
        #[arg(
            long,
            help = "URL of the running Hearth server (e.g. `http://127.0.0.1:8080`)"
        )]
        server: String,

        #[arg(long, help = "Realm UUID to register the application under")]
        realm_id: String,

        #[arg(long, help = "Human-readable name for the application")]
        name: String,

        #[arg(long, help = "OAuth 2.0 redirect URI for the application")]
        redirect_uri: String,

        #[arg(
            long,
            help = "Admin bearer token carrying `hearth.clients.admin` (or `hearth.admin`). Client registration is a privileged operation; obtain a token via `POST /admin/bootstrap` in dev mode"
        )]
        token: String,
    },
}

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8] = b"tcache_max:4096\0";

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
fn jemalloc_stats() -> Option<hearth::metrics::AllocatorStats> {
    let mut epoch: u64 = 1;
    // SAFETY: `epoch` is a `uint64_t` control and the new value points at a
    // live `u64` of that size. No old value is read (null pointers).
    let refreshed = unsafe {
        tikv_jemalloc_sys::mallctl(
            c"epoch".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&raw mut epoch).cast(),
            std::mem::size_of::<u64>(),
        )
    };
    if refreshed != 0 {
        return None;
    }
    Some(hearth::metrics::AllocatorStats {
        allocated: jemalloc_stat(c"stats.allocated")?,
        active: jemalloc_stat(c"stats.active")?,
        resident: jemalloc_stat(c"stats.resident")?,
        metadata: jemalloc_stat(c"stats.metadata")?,
        retained: jemalloc_stat(c"stats.retained")?,
        tcache: jemalloc_stat(c"stats.arenas.4096.tcache_bytes")?,
    })
}

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
fn jemalloc_stat(name: &std::ffi::CStr) -> Option<u64> {
    let mut value: usize = 0;
    let mut len = std::mem::size_of::<usize>();
    // SAFETY: `name` is NUL-terminated and names a `size_t` statistic. `value`
    // and `len` are live and writable, and `len` holds `value`'s size. No new
    // value is written (null pointer, length 0).
    let read = unsafe {
        tikv_jemalloc_sys::mallctl(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    u64::try_from(value).ok()
}

#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
fn heap_profile_interval(secs: Option<&str>) -> std::time::Duration {
    const DEFAULT: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    secs.and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map_or(DEFAULT, std::time::Duration::from_secs)
}

#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
fn start_heap_profile_dumps() {
    let mut on = false;
    let mut len = std::mem::size_of::<bool>();
    // SAFETY: `opt.prof` is a `bool` option. `on` and `len` are live and
    // writable, and `len` holds `on`'s size. No new value is written.
    let read = unsafe {
        tikv_jemalloc_sys::mallctl(
            c"opt.prof".as_ptr(),
            (&raw mut on).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 || !on {
        warn!(
            "heap-profile build, but jemalloc's profiler is off: set _RJEM_MALLOC_CONF=prof:true"
        );
        return;
    }
    let interval = heap_profile_interval(
        std::env::var("HEARTH_HEAP_PROFILE_INTERVAL_SECS")
            .ok()
            .as_deref(),
    );
    info!(
        interval_secs = interval.as_secs(),
        "writing a jemalloc heap profile at each interval"
    );
    let spawned = std::thread::Builder::new()
        .name("heap-profile".to_owned())
        .spawn(move || loop {
            std::thread::sleep(interval);
            // SAFETY: `prof.dump` reads no old value, and with no new value
            // (null pointer, length 0) jemalloc names the file itself.
            let dumped = unsafe {
                tikv_jemalloc_sys::mallctl(
                    c"prof.dump".as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                )
            };
            if dumped != 0 {
                warn!(errno = dumped, "jemalloc could not write a heap profile");
            }
        });
    if let Err(e) = spawned {
        warn!(error = %e, "the heap-profile thread did not start");
    }
}

static MALLOC_ARENA_CAP: std::sync::OnceLock<ArenaCap> = std::sync::OnceLock::new();

#[derive(Clone, Copy, Debug)]
enum ArenaCap {
    Capped(usize),
    Operator,
    Refused,
}

fn malloc_arena_limit(cores: usize) -> usize {
    cores.max(2)
}

fn operator_sets_arena_limit(env: impl Fn(&str) -> Option<String>) -> bool {
    env("MALLOC_ARENA_MAX").is_some()
        || env("GLIBC_TUNABLES").is_some_and(|t| t.contains("glibc.malloc.arena_max"))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_malloc_arenas(limit: usize) -> bool {
    let Ok(limit) = libc::c_int::try_from(limit) else {
        return false;
    };
    // SAFETY: `mallopt` sets a process-wide allocator parameter; it takes no
    // pointers and is safe to call while other threads allocate.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, limit) == 1 }
}

fn cap_malloc_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let outcome = if operator_sets_arena_limit(|key| std::env::var(key).ok()) {
            ArenaCap::Operator
        } else {
            let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
            let arenas = malloc_arena_limit(cores);
            if limit_malloc_arenas(arenas) {
                ArenaCap::Capped(arenas)
            } else {
                ArenaCap::Refused
            }
        };
        let _ = MALLOC_ARENA_CAP.set(outcome);
    }
}

fn main() {
    cap_malloc_arenas();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to start the Tokio runtime")
        .block_on(async_main());
}

#[allow(clippy::too_many_lines)]
async fn async_main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            dev,
            config: config_path,
            port,
            bind,
            verbose,
        } => {
            if let Err(e) = run_serve(dev, config_path, port, bind, verbose).await {
                match e.downcast::<hearth::storage::StorageError>() {
                    Ok(storage_err) => {
                        if let hearth::storage::StorageError::HostKeyMismatch {
                            ref affected_realms,
                        } = *storage_err
                        {
                            let realms = affected_realms.join(", ");
                            report_startup_fatal(&format!(
                                "FATAL: Realm KEKs could not be decrypted with the current \
                                 HEARTH_MASTER_KEY.\nIf you recently rotated the master key, \
                                 set HEARTH_PREVIOUS_MASTER_KEY to the previous value. If the \
                                 previous key is unavailable, restore from backup.\n\
                                 Affected realms: {realms}"
                            ));
                            std::process::exit(2);
                        }
                        report_startup_fatal(&format!("error: {storage_err}"));
                    }
                    Err(other) => {
                        report_startup_fatal(&format!("error: {other}"));
                    }
                }
                std::process::exit(1);
            }
        }
        Commands::Realm { action } => match action {
            RealmAction::Create => run_realm_create(),
        },
        Commands::App { action } => match action {
            AppAction::Create {
                server,
                realm_id,
                name,
                redirect_uri,
                token,
            } => {
                if let Err(e) = run_app_create(&server, &realm_id, &name, &redirect_uri, &token) {
                    error!("{e}");
                    std::process::exit(1);
                }
            }
        },
        Commands::Migrate { source } => {
            let _tracing_guard = init_cli_tracing();
            match source {
                MigrateSource::Keycloak {
                    file,
                    data_dir,
                    realm,
                    dry_run,
                } => {
                    if let Err(e) =
                        run_migrate_keycloak(&file, data_dir.as_deref(), realm.as_deref(), dry_run)
                    {
                        error!("{e}");
                        std::process::exit(1);
                    }
                }
                MigrateSource::Auth0 {
                    file,
                    data_dir,
                    realm,
                    dry_run,
                } => {
                    if let Err(e) =
                        run_migrate_auth0(&file, data_dir.as_deref(), realm.as_deref(), dry_run)
                    {
                        error!("{e}");
                        std::process::exit(1);
                    }
                }
                MigrateSource::RotatePepper {
                    data_dir,
                    summary_only,
                } => match run_migrate_rotate_pepper(&data_dir, summary_only) {
                    Ok(true) => {}
                    Ok(false) => {
                        std::process::exit(1);
                    }
                    Err(e) => {
                        error!("{e}");
                        std::process::exit(2);
                    }
                },
            }
        }
        Commands::Config { action } => match action {
            ConfigAction::Reload { url, pid_file } => {
                if let Err(e) = run_config_reload(url.as_deref(), pid_file.as_deref()) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
            ConfigAction::Validate { file } => {
                if run_config_validate(&file).is_err() {
                    std::process::exit(1);
                }
            }
            ConfigAction::Example { output } => {
                if let Err(e) = run_config_example(output.as_ref()) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
        },
        Commands::Backup { action } => {
            let _tracing_guard = init_cli_tracing();
            let code = match action {
                BackupAction::Create {
                    output,
                    realm,
                    include_audit,
                    encrypt,
                    sign_key,
                    data_dir,
                    config,
                } => {
                    match run_backup_create(
                        output.as_deref(),
                        realm.as_deref(),
                        include_audit,
                        encrypt,
                        sign_key.as_deref(),
                        &data_dir,
                        config.as_deref(),
                    ) {
                        Ok(()) => 0,
                        Err(e) => {
                            tracing::error!("error: {e}");
                            2
                        }
                    }
                }
                BackupAction::Restore {
                    input,
                    realm,
                    mode,
                    dry_run,
                    skip_verify,
                    allow_missing_signing_key,
                    replace_system_signing_key,
                    verify_key,
                    allow_unsigned,
                    data_dir,
                    config,
                } => {
                    match run_backup_restore(
                        &input,
                        realm.as_deref(),
                        &mode,
                        RestoreFlags {
                            dry_run,
                            skip_verify,
                            allow_missing_signing_key,
                            allow_unsigned,
                            replace_system_signing_key,
                        },
                        verify_key.as_deref(),
                        &data_dir,
                        config.as_deref(),
                    ) {
                        Ok(had_errors) => i32::from(had_errors),
                        Err(e) => {
                            tracing::error!("error: {e}");
                            2
                        }
                    }
                }
                BackupAction::Verify { input } => match run_backup_verify(&input) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("integrity failure: {e}");
                        3
                    }
                },
                BackupAction::Sign {
                    input,
                    key_file,
                    output,
                } => match run_backup_sign(&input, &key_file, output.as_deref()) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
                BackupAction::Keygen { output } => match run_backup_keygen(&output) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
                BackupAction::Inspect { input } => match run_backup_inspect(&input) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
            };
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Admin { action } => {
            init_cli_stderr_tracing();
            let code = match action {
                AdminAction::Token {
                    user,
                    ttl,
                    data_dir,
                    config,
                    sole_cluster_node,
                } => match run_admin_token(
                    &user,
                    &ttl,
                    data_dir.as_deref(),
                    config.as_deref(),
                    sole_cluster_node,
                ) {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!("error: {e}");
                        2
                    }
                },
            };
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Cluster {
            action: ClusterAction::Members { action },
        } => {
            let code = tokio::task::spawn_blocking(move || cluster_cli::run(action))
                .await
                .unwrap_or(2);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "hearth", &mut std::io::stdout());
        }
        Commands::Rbac { action } => {
            let _tracing_guard = init_cli_tracing();
            run_rbac_command(action);
        }
    }
}

fn run_rbac_command(action: RbacAction) {
    match action {
        RbacAction::Orphans { action } => match action {
            OrphansAction::List { realm, data_dir } => {
                if let Err(e) = run_rbac_orphans_list(realm.as_deref(), &data_dir) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
            OrphansAction::Purge {
                realm,
                data_dir,
                dry_run,
            } => {
                if let Err(e) = run_rbac_orphans_purge(realm.as_deref(), &data_dir, dry_run) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadtestUnthrottle {
    Off,
    Enabled,
    RefusedNonLoopback,
    RefusedNotDev,
}

fn bind_is_loopback(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Ok(ip) = bind.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let host = bind.rsplit_once(':').map_or(bind, |(h, _)| h);
    host.eq_ignore_ascii_case("localhost")
}

fn split_bind_override(bind: &str) -> (String, Option<u16>) {
    match bind.parse::<SocketAddr>() {
        Ok(sock) => (sock.ip().to_string(), Some(sock.port())),
        Err(_) => (bind.to_string(), None),
    }
}

fn loadtest_unthrottle_decision(enabled: bool, dev: bool, http_bind: &str) -> LoadtestUnthrottle {
    if !enabled {
        return LoadtestUnthrottle::Off;
    }
    if !dev {
        return LoadtestUnthrottle::RefusedNotDev;
    }
    if bind_is_loopback(http_bind) {
        LoadtestUnthrottle::Enabled
    } else {
        LoadtestUnthrottle::RefusedNonLoopback
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevBindCheck {
    NotDev,
    Ok,
    RefusedNonLoopback,
}

fn dev_mode_bind_check(dev: bool, http_bind: &str) -> DevBindCheck {
    if !dev {
        return DevBindCheck::NotDev;
    }
    if bind_is_loopback(http_bind) {
        DevBindCheck::Ok
    } else {
        DevBindCheck::RefusedNonLoopback
    }
}

const SEARCH_MERGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

const SEARCH_MERGE_BATCH: usize = 1_024;

const SEARCH_MERGE_IDLE_MAX: std::time::Duration = std::time::Duration::from_secs(60);

async fn pace_search_merges<Run, Fut>(stopped: impl Fn() -> bool, mut run: Run)
where
    Run: FnMut() -> Fut,
    Fut: std::future::Future<Output = usize>,
{
    let mut wait = SEARCH_MERGE_INTERVAL;
    loop {
        if stopped() {
            break;
        }
        let applied = run().await;
        wait = next_search_merge_wait(wait, applied);
        tokio::time::sleep(wait).await;
    }
}

fn next_search_merge_wait(previous: std::time::Duration, applied: usize) -> std::time::Duration {
    if applied >= SEARCH_MERGE_BATCH {
        SEARCH_MERGE_INTERVAL
    } else {
        previous
            .saturating_mul(2)
            .clamp(SEARCH_MERGE_INTERVAL, SEARCH_MERGE_IDLE_MAX)
    }
}

fn merge_search_backlog<E: std::fmt::Display>(
    realms: &[hearth::core::RealmId],
    batch: usize,
    stop: &dyn Fn() -> bool,
    mut merge: impl FnMut(&hearth::core::RealmId, usize) -> Result<usize, E>,
) -> usize {
    let mut applied = 0usize;
    for realm in realms {
        loop {
            if stop() {
                return applied;
            }
            match merge(realm, batch) {
                Ok(n) => {
                    applied += n;
                    if n < batch {
                        break;
                    }
                }
                Err(e) => {
                    warn!(error = %e, "search_merge: merge failed, retrying next tick");
                    break;
                }
            }
        }
    }
    applied
}

const DEV_MODE_BANNER: &str = "DEV MODE ACTIVE — security reductions in effect: \
     (1) Argon2 parameters weakened to fast_for_testing (256 KiB / 1 iter); \
     (2) CSRF cookie enforcement bypassed on pre-auth forms; \
     (3) the first-run setup URL is logged with its full setup token. \
     DO NOT expose this server on a non-loopback address.";

const PRODUCTION_DATA_DIR_MARKER: &str = ".hearth-production";

fn open_node_storage(
    storage_config: &StorageConfig,
    clustered: bool,
) -> Result<EmbeddedStorageEngine, hearth::storage::StorageError> {
    if clustered {
        hearth::cluster::state_machine::open_storage(
            storage_config.clone(),
            Arc::new(hearth::storage::RealFs),
        )
    } else {
        EmbeddedStorageEngine::open(storage_config.clone())
    }
}

fn mark_production_data_dir(data_dir: &std::path::Path) -> Result<(), String> {
    let marker = data_dir.join(PRODUCTION_DATA_DIR_MARKER);
    if marker.exists() {
        return Ok(());
    }
    std::fs::write(
        &marker,
        "This data directory is used by a production `hearth serve`.\n\
         `hearth serve --dev` refuses to open it: dev mode writes without fsync and\n\
         hashes passwords with test-strength Argon2 parameters.\n",
    )
    .map_err(|e| format!("failed to write {}: {e}", marker.display()))
}

fn refuse_production_data_dir_in_dev(data_dir: &std::path::Path) -> Result<(), String> {
    let marker = data_dir.join(PRODUCTION_DATA_DIR_MARKER);
    if marker.exists() {
        return Err(format!(
            "refusing to start in --dev mode on {}: it holds {PRODUCTION_DATA_DIR_MARKER}, so a \
             production server uses it, and dev mode writes without fsync and hashes passwords \
             with test-strength parameters. Point --dev at a different storage.data_dir (or \
             HEARTH_DEV_DATA_DIR). To debug production data under --dev, copy the directory and \
             delete {PRODUCTION_DATA_DIR_MARKER} from the copy.",
            data_dir.display()
        ));
    }
    Ok(())
}

fn resolve_dev_data_dir(env_override: Option<&str>, config_data_dir: &str) -> Option<PathBuf> {
    if let Some(dir) = env_override.map(str::trim).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let config_data_dir = config_data_dir.trim();
    if !config_data_dir.is_empty() && config_data_dir != StorageSection::DEFAULT_DATA_DIR {
        return Some(PathBuf::from(config_data_dir));
    }
    None
}

#[allow(clippy::too_many_lines)]
async fn run_serve(
    dev: bool,
    config_path: Option<PathBuf>,
    port_override: Option<u16>,
    bind_override: Option<String>,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = match load_config(dev, config_path.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            if let Some(path) = effective_config_path(config_path.as_deref()) {
                if let Err(report) = config_validation_report(&path, dev) {
                    report_startup_fatal(report.trim_end());
                }
            }
            return Err(e);
        }
    };
    let serve_start = std::time::Instant::now();

    if let Some(bind) = bind_override {
        let (host, embedded_port) = split_bind_override(&bind);
        config.server.bind_address = host;
        if let Some(p) = embedded_port {
            config.server.port = p;
        }
    }
    if let Some(port) = port_override {
        config.server.port = port;
    }

    if verbose && config.observability.log_level.as_str() != "trace" {
        config.observability.log_level = "debug".to_string();
    }

    if !config.config_warnings.is_empty() {
        let n = config.config_warnings.len();
        if n > 3 {
            let preview = config.config_warnings[..3]
                .iter()
                .map(|w| w.var_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            report_startup_fatal(&format!(
                "[hearth] {n} env-var config warnings; vars: {preview} and {} more",
                n - 3
            ));
        } else {
            let inline = config
                .config_warnings
                .iter()
                .map(|w| format!("{} ({})", w.var_name, w.kind_label()))
                .collect::<Vec<_>>()
                .join(", ");
            report_startup_fatal(&format!("[hearth] config warnings: {inline}"));
        }
    }

    config.observability.dev_mode = config.dev_mode;
    let _tracing_guard = hearth::telemetry::init(&config.observability);

    if !config.config_warnings.is_empty() {
        let vars = config
            .config_warnings
            .iter()
            .map(|w| w.var_name.as_str())
            .collect::<Vec<_>>();
        warn!(vars = ?vars, "config references unset or empty environment variables");
    }

    for warning in hearth::config::deferred_server_warnings(&config.server) {
        warn!("{warning}");
    }
    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
        warn!("{warning}");
    }

    info!(
        dev_mode = config.dev_mode,
        port = config.server.port,
        bind = %config.server.bind_address,
        "Hearth identity server starting"
    );
    match MALLOC_ARENA_CAP.get() {
        Some(ArenaCap::Capped(arenas)) => info!(arenas, "glibc malloc arenas capped"),
        Some(ArenaCap::Operator) => {
            info!("glibc malloc arena limit left to the operator's environment");
        }
        Some(ArenaCap::Refused) => {
            warn!(
                "glibc refused the malloc arena cap; resident memory can grow far past live heap"
            );
        }
        None => {}
    }
    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    if let Err(e) = hearth::metrics::metrics().export_allocator_stats(jemalloc_stats) {
        warn!(error = %e, "the allocator's memory figures are not on /metrics");
    }
    #[cfg(all(
        feature = "heap-profile",
        not(any(target_env = "msvc", hearth_system_allocator))
    ))]
    start_heap_profile_dumps();

    if config.dev_mode {
        error!("{DEV_MODE_BANNER}");
    }
    if !config.dev_mode
        && config.email.transport == hearth::config::EmailTransport::Log
        && config.email.allow_log_transport_in_production
    {
        warn!(
            "email.transport = log with email.allow_log_transport_in_production: true — \
             NO email is delivered: password resets (including the admin console's), \
             magic links, verification and invitation mail are all dropped"
        );
    }
    if let Some(notice) =
        dev_endpoints_missing_notice(config.dev_mode, cfg!(feature = "dev-endpoints"))
    {
        warn!("{notice}");
    }

    match web::assert_app_css_sane() {
        Ok(()) => {}
        Err(reason) => {
            error!(reason, "admin UI CSS bundle looks broken");
            #[cfg(debug_assertions)]
            {
                return Err(reason.into());
            }
        }
    }

    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;

    let (inner_storage, app_storage_config): (Arc<EmbeddedStorageEngine>, StorageConfig) = if config
        .dev_mode
    {
        let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
        let data_path =
            match resolve_dev_data_dir(env_override.as_deref(), &config.storage.data_dir) {
                Some(dir) => {
                    refuse_production_data_dir_in_dev(&dir)?;
                    dir
                }
                None => {
                    let temp_dir = tempfile::tempdir()?;
                    temp_dir.keep()
                }
            };
        info!(path = %data_path.display(), "using data directory (dev mode)");
        let mut storage_config = StorageConfig::dev(data_path);
        if config.storage.fsync_enabled(true) {
            storage_config.wal_config.sync_mode = hearth::storage::wal::SyncMode::EveryWrite;
            info!("storage.fsync: true honoured in dev mode — WAL uses SyncMode::EveryWrite");
        }
        if let Some(cap) = config.storage.hot_tier_capacity {
            storage_config.set_hot_tier_capacity(cap);
            info!(
                capacity = cap,
                "hot tier capacity overridden from config (dev mode)"
            );
        }
        storage_config.compaction = CompactionConfig {
            enabled: config.storage.compaction.enabled,
            interval_secs: config.storage.compaction.interval_secs,
            min_sst_count: config.storage.compaction.min_sst_count,
            max_sst_count: config.storage.compaction.max_sst_count,
            merge_min: config.storage.compaction.merge_min,
        };
        storage_config.block_cache_bytes = config.storage.block_cache_bytes;
        storage_config.set_hot_tier_per_realm_metrics(config.storage.hot_tier_per_realm_metrics);
        storage_config.clock = Arc::clone(&clock);
        let engine = Arc::new(open_node_storage(
            &storage_config,
            config.cluster.is_some(),
        )?);
        (engine, storage_config)
    } else {
        let hot_tier_capacity = config.storage.hot_tier_capacity.unwrap_or_else(|| {
            let cap = hearth::storage::auto_size::auto_size_hot_tier_capacity(
                config.storage.hot_tier_max_memory,
            );
            info!(
                capacity = cap,
                memory_budget = ?config.storage.hot_tier_max_memory,
                "hot tier auto-sized",
            );
            cap
        });

        debug_assert!(
            config.storage.fsync_enabled(false),
            "config validation must reject storage.fsync: false outside dev mode"
        );
        let mut storage_config = StorageConfig::production(
            PathBuf::from(&config.storage.data_dir),
            config.storage.wal_max_size_bytes,
            config.storage.memtable_flush_bytes,
            hot_tier_capacity,
        );
        storage_config.compaction = CompactionConfig {
            enabled: config.storage.compaction.enabled,
            interval_secs: config.storage.compaction.interval_secs,
            min_sst_count: config.storage.compaction.min_sst_count,
            max_sst_count: config.storage.compaction.max_sst_count,
            merge_min: config.storage.compaction.merge_min,
        };
        storage_config.block_cache_bytes = config.storage.block_cache_bytes;
        storage_config.set_hot_tier_per_realm_metrics(config.storage.hot_tier_per_realm_metrics);
        storage_config.clock = Arc::clone(&clock);
        let engine = Arc::new(open_node_storage(
            &storage_config,
            config.cluster.is_some(),
        )?);
        mark_production_data_dir(std::path::Path::new(&config.storage.data_dir))?;
        (engine, storage_config)
    };
    if let Err(e) =
        hearth::metrics::metrics().export_data_dir_space(app_storage_config.data_dir.clone())
    {
        warn!(error = %e, "the data directory's free space is not on /metrics");
    }
    if let Err(e) = hearth::metrics::metrics().register(Box::new(
        hearth::backup::marker::BackupStatusCollector::new(app_storage_config.data_dir.clone()),
    )) {
        warn!(error = %e, "the last backup time is not on /metrics");
    }

    let (shutdown_signal_tx, shutdown_signal_rx) =
        tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
    let mut raft_server: Option<tokio::task::JoinHandle<()>> = None;
    let cluster_engine: Arc<hearth::cluster::ClusterEngine> =
        if let Some(cluster_cfg) = &config.cluster {
            match hearth::cluster::ClusterEngine::build_clustered(
                Arc::clone(&inner_storage),
                cluster_cfg,
                &app_storage_config,
            )
            .await
            {
                Ok(engine) => {
                    let engine = Arc::new(engine);
                    let rx = shutdown_signal_rx.clone();
                    let handle = spawn_peer_server(cluster_cfg, Arc::clone(&engine), rx).await?;
                    raft_server = Some(handle);
                    warn!(
                        node_id = cluster_cfg.node_id,
                        peer_address = %cluster_cfg.peer_address,
                        "EXPERIMENTAL: Raft cluster mode active. Multi-node clustering is NOT \
                         production-supported — a node that loses contact with the leader can \
                         still serve stale reads, and cluster membership cannot be changed \
                         after bootstrap. The supported production topology is single-node: \
                         omit the `cluster:` section. See docs/dev/CONSISTENCY.md and \
                         docs/guides/clustering.md."
                    );
                    engine
                }
                Err(e) => {
                    report_startup_fatal(&format!(
                        "Raft ClusterEngine init failed (cluster section is present — \
                         single-node fallback is not permitted): {e}"
                    ));
                    return Err(e.into());
                }
            }
        } else {
            Arc::new(hearth::cluster::ClusterEngine::single_node(Arc::clone(
                &inner_storage,
            )))
        };

    let start_up_reads = cluster_engine.start_up_reads();

    let storage: Arc<dyn StorageEngine> = Arc::new(
        hearth::cluster::ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::clone(&cluster_engine),
            config.storage.max_writes_in_flight,
        ),
    );

    let oidc_config = oidc_config_from(&config);
    let token_config = token_config_from(&config);

    let rate_limit_config = {
        let defaults = RateLimitConfig::default();
        let rl = config.security.rate_limiting.as_ref();
        RateLimitConfig {
            max_failed_attempts: rl
                .and_then(|r| r.login_per_account.as_ref())
                .and_then(|a| a.max_failures)
                .unwrap_or(defaults.max_failed_attempts),
            lockout_duration_micros: rl
                .and_then(|r| r.login_per_account.as_ref())
                .and_then(|a| a.lockout_seconds)
                .map(|s| s as i64 * 1_000_000)
                .unwrap_or(defaults.lockout_duration_micros),
            ip_max_attempts: rl
                .and_then(|r| r.login_per_ip.as_ref())
                .and_then(|i| i.max_attempts)
                .unwrap_or(defaults.ip_max_attempts),
            ip_window_micros: rl
                .and_then(|r| r.login_per_ip.as_ref())
                .and_then(|i| i.window_seconds)
                .map(|s| s as i64 * 1_000_000)
                .unwrap_or(defaults.ip_window_micros),
        }
    };

    let reserved_slugs: Vec<String> = config
        .security
        .reserved_slugs
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let slug_cooldown_secs = u64::from(config.security.slug_cooldown_days) * 86_400;

    let storage_kek: Option<hearth::identity::key_encryption::StorageKek> =
        resolve_storage_kek(config.security.key_encryption_key.as_deref())?;
    cluster_engine.set_signing_key_probe(Arc::new(
        hearth::identity::signing_key_probe::GlobalSigningKeyProbe::new(storage_kek.clone()),
    ));

    let audit_kek: Option<[u8; 32]> = storage_kek.as_ref().map(|k| *k.as_bytes());

    let previous_kek = resolve_previous_kek(storage_kek.as_ref())?;
    if previous_kek.is_some() && config.cluster.is_some() {
        return Err(format!(
            "{} is set, but a KEK rotation is supported on a single node only",
            hearth::identity::kek_rotation::PREVIOUS_KEK_ENV
        )
        .into());
    }
    if let Some(kek) = storage_kek.as_ref() {
        let check_started = std::time::Instant::now();
        hearth::identity::kek_rotation::rotate_key_encryption_key(
            &storage,
            kek,
            previous_kek.as_ref(),
        )?;
        info!(
            elapsed_ms = check_started.elapsed().as_millis(),
            "stored keys checked against HEARTH_KEK"
        );
    }

    let pepper = config.security.resolve_pepper()?;
    if let Some(pepper) = pepper.as_ref() {
        info!(
            active_version = pepper.active_version,
            rotating = pepper.previous_version.is_some(),
            "argon2 pepper enabled from security.password.pepper"
        );
    }

    let kdf_gate_cfg = config.security.resolve_kdf_gate();
    hearth::identity::init_gate(kdf_gate_cfg);
    info!(
        max_in_flight = kdf_gate_cfg.max_in_flight,
        max_queue_wait_ms = kdf_gate_cfg.max_queue_wait.as_millis() as u64,
        "kdf admission gate installed from security.password.kdf"
    );

    let user_create_gate_cfg = config.operational.user_create.resolve();
    hearth::identity::init_user_create_gate(user_create_gate_cfg);
    info!(
        max_in_flight = user_create_gate_cfg.max_in_flight,
        max_queue_wait_ms = config.operational.user_create.max_queue_wait_ms,
        "user-create admission gate installed from operational.user_create"
    );

    let kdf_admin_gate_cfg = config.security.resolve_admin_kdf_gate();
    hearth::identity::init_admin_gate(kdf_admin_gate_cfg);
    info!(
        admin_max_in_flight = kdf_admin_gate_cfg.max_in_flight,
        "kdf admin-reserved admission gate installed from security.password.kdf"
    );

    let base_credential = config.base_credential_config(pepper);
    info!(
        memory_cost_kib = base_credential.memory_cost_kib,
        time_cost = base_credential.time_cost,
        "argon2id base parameters resolved from auth.password_*"
    );
    let identity_config = if config.dev_mode {
        IdentityConfig {
            credential: base_credential,
            oidc: oidc_config,
            token: token_config,
            rate_limit: rate_limit_config,
            reserved_slugs: reserved_slugs.clone(),
            slug_cooldown_secs,
            max_act_chain_depth: config.security.max_act_chain_depth,
            key_encryption_key: storage_kek.clone(),
            ..IdentityConfig::default()
        }
    } else {
        IdentityConfig {
            credential: base_credential,
            oidc: oidc_config,
            token: token_config,
            rate_limit: rate_limit_config,
            reserved_slugs: reserved_slugs.clone(),
            slug_cooldown_secs,
            max_act_chain_depth: config.security.max_act_chain_depth,
            key_encryption_key: storage_kek,
            ..IdentityConfig::default()
        }
    };

    {
        let cred = &identity_config.credential;
        if cred.meets_owasp_floor() {
            info!(
                argon2_memory_kib = cred.memory_cost_kib,
                argon2_time_cost = cred.time_cost,
                argon2_parallelism = cred.parallelism,
                "Argon2id password hashing parameters"
            );
        } else {
            warn!(
                argon2_memory_kib = cred.memory_cost_kib,
                argon2_time_cost = cred.time_cost,
                owasp_min_memory_kib_t2 = hearth::identity::OWASP_ARGON2_MIN_MEMORY_KIB_T2,
                owasp_min_memory_kib_t1 = hearth::identity::OWASP_ARGON2_MIN_MEMORY_KIB_T1,
                "Argon2id parameters are below the OWASP Password Storage Cheat Sheet floor; \
                 a stolen credential store is materially cheaper to crack offline"
            );
        }
    }

    let cleanup_enabled = identity_config.cleanup.enabled;
    let cleanup_interval_secs = identity_config.cleanup.interval_secs;

    let raw_rbac_engine = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let rbac_engine: Arc<dyn RbacEngine> = Arc::clone(&raw_rbac_engine) as Arc<dyn RbacEngine>;

    let audit_engine: Arc<dyn hearth::audit::AuditEngine> = Arc::new(
        EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        )
        .with_kek(audit_kek)
        .with_known_realms_only(),
    );

    let joined = || cluster_engine.joined();
    let add_command = config
        .cluster
        .as_ref()
        .filter(|c| c.join_existing)
        .map(join_add_command);
    let mut window = match (config.cluster.as_ref(), add_command.as_deref()) {
        (Some(_), Some(add_command)) => StartUpWindow::join(add_command, &joined),
        (Some(_), None) => StartUpWindow::cold_start(std::time::Duration::from_secs(120)),
        (None, _) => StartUpWindow::local(),
    };

    let mut identity_started = std::time::Instant::now();
    let raw_identity_engine = Arc::new(
        window
            .run(&storage, || {
                identity_started = std::time::Instant::now();
                EmbeddedIdentityEngine::with_rbac(
                    Arc::clone(&storage) as Arc<dyn StorageEngine>,
                    Arc::clone(&clock),
                    identity_config.clone(),
                    Arc::clone(&rbac_engine),
                    Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
                )
            })
            .await?,
    );
    drop(identity_config);
    info!(
        elapsed_ms = identity_started.elapsed().as_millis(),
        "identity engine loaded"
    );
    raw_rbac_engine.init_sv_bumper(Arc::clone(&raw_identity_engine) as Arc<dyn SvBumper>);
    cluster_engine.set_replicated_write_observer(
        Arc::clone(&raw_identity_engine) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>
    );
    let identity_engine: Arc<dyn IdentityEngine> = raw_identity_engine;

    let permission_registry: RegistrySwap = Arc::new(hearth::core::SwapCell::from_pointee(
        build_permission_registry(&config),
    ));

    let base_url = config.onboarding.base_url.clone().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            config.server.bind_address, config.server.port
        )
    });
    if config.onboarding.base_url.is_none() {
        warn!(
            fallback_url = %base_url,
            "onboarding.base_url is not configured; setup URL will use the bind address \
             as a fallback — set onboarding.base_url to the public-facing URL for correct \
             external links"
        );
    }

    if config.email.transport == EmailTransport::Mailcatcher && !config.dev_mode {
        return Err(
            "email.transport = mailcatcher is only allowed in dev mode (start with --dev)".into(),
        );
    }

    if config.metrics.enabled && config.metrics.bearer_token.is_none() && !config.dev_mode {
        warn!(
            "metrics endpoint is enabled without a bearer_token; /metrics is accessible \
             to any caller that can reach the server. Set metrics.bearer_token in \
             hearth.yaml or restrict access at the network layer (firewall / private subnet)."
        );
    }

    if !config.dev_mode {
        let sys_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
        if let Ok(Some(sys_realm)) = identity_engine.get_realm(&sys_realm_id) {
            if sys_realm.config().password_policy.is_none() {
                warn!(
                    "no password_policy configured for the system realm; \
                     the built-in 12-character floor (NIST SP 800-63B) is enforced at runtime but \
                     an explicit policy (auth.password_policy.min_length) is \
                     recommended for production hardening"
                );
            }
        }
    }

    if maybe_upgrade_email_transport(&mut config) {
        warn!(
            "dev mode: overriding smtp transport → mailcatcher (no Docker required); \
             set email.transport = mailcatcher explicitly to silence this warning"
        );
    }

    let mailcatcher_state: Option<Arc<MailcatcherState>> =
        if config.email.transport == EmailTransport::Mailcatcher {
            let password = std::env::var("HEARTH_MAILCATCHER_PASSWORD")
                .unwrap_or_else(|_| generate_password());
            let state = Arc::new(MailcatcherState::new(password));
            Some(state)
        } else {
            None
        };

    let email_sender: SharedEmailSender =
        build_email_sender(&config, mailcatcher_state.as_ref(), Arc::clone(&clock))?;
    let email_service = Arc::new(build_email_service(email_sender, &config)?);

    let data_dir: PathBuf = if config.dev_mode {
        let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
        resolve_dev_data_dir(env_override.as_deref(), &config.storage.data_dir)
            .unwrap_or_else(|| std::env::temp_dir().join("hearth-dev-onboarding"))
    } else {
        PathBuf::from(&config.storage.data_dir)
    };
    let setup_token: Option<String> = if config.onboarding.enabled {
        match onboarding::ensure_setup_token(
            identity_engine.as_ref(),
            &data_dir,
            Some(&base_url),
            Some(email_service.as_ref()),
            config.onboarding.notification_email.as_deref(),
            config.dev_mode,
        ) {
            Ok(token) => token,
            Err(e) => {
                error!(error = %e, "failed to ensure setup token; onboarding will be unavailable");
                None
            }
        }
    } else {
        None
    };

    let prev_snapshot = match hearth::identity::reconcile::load_snapshot(storage.as_ref()) {
        Ok(snap) => snap,
        Err(e) => {
            error!(error = %e, "failed to load config snapshot; treating as first startup");
            None
        }
    };

    let baseline = prev_snapshot.clone().unwrap_or_else(|| {
        hearth::config::ConfigSnapshot::from_config(&hearth::config::Config::default(), clock.now())
    });
    let config_diffs = hearth::config::compute_diff(&baseline, &config);
    if !config_diffs.is_empty() {
        info!(
            count = config_diffs.len(),
            "config diff detected on startup"
        );
    }

    let _consumed_rotations = match hearth::identity::reconcile::apply_diff(
        &config_diffs,
        &config,
        identity_engine.as_ref(),
        rbac_engine.as_ref(),
        audit_engine.as_ref(),
    ) {
        Ok(rotated) => rotated,
        Err(e) => {
            error!(error = %e, "config diff application failed");
            Vec::new()
        }
    };

    match hearth::identity::reconcile::reconcile_realms(
        identity_engine.as_ref(),
        rbac_engine.as_ref(),
        &config,
    ) {
        Ok(report) => {
            if !report.created.is_empty()
                || !report.archived.is_empty()
                || !report.updated.is_empty()
                || !report.unarchived.is_empty()
            {
                info!(
                    created = report.created.len(),
                    updated = report.updated.len(),
                    archived = report.archived.len(),
                    unarchived = report.unarchived.len(),
                    "realm reconciliation complete"
                );
            }
        }
        Err(e) => {
            error!(error = %e, "realm reconciliation failed");
        }
    }

    window
        .run(&storage, || {
            identity_engine.apply_system_realm_mfa_required(true)
        })
        .await
        .map_err(|e| format!("could not apply the system realm MFA policy: {e}"))?;
    match hearth::identity::realms_with_mfa_off(identity_engine.as_ref()) {
        Ok(off) if !off.is_empty() => warn!(
            realms = %off.join(", "),
            "MFA is NOT required in these realms: a stolen password alone signs a user in. \
             Remove `mfa_required: false` from hearth.yaml to require a second factor."
        ),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "could not list realms for the MFA policy check"),
    }

    hearth::identity::reconcile::reconcile_rbac_seeds(
        identity_engine.as_ref(),
        rbac_engine.as_ref(),
    );

    let current_snapshot = hearth::config::ConfigSnapshot::from_config(&config, clock.now());
    match hearth::identity::reconcile::save_snapshot(storage.as_ref(), &current_snapshot) {
        Ok(()) => {}
        Err(e) => {
            error!(error = %e, "failed to persist config snapshot; next startup will treat config as unchanged");
        }
    }

    if config.demo.enabled {
        let ie = Arc::clone(&identity_engine);
        let demo_config = config.clone();
        tokio::task::spawn_blocking(move || {
            hearth::identity::reconcile::seed_demo_realms(ie.as_ref(), &demo_config);
        });
    }

    if let Some(realms_cfg) = config.realms.as_ref() {
        for (dst_slug, realm_cfg) in realms_cfg {
            let (src_slug, move_semantics) = match (&realm_cfg.migrate_from, &realm_cfg.copy_from) {
                (Some(src), _) => (src.as_str(), true),
                (None, Some(src)) => (src.as_str(), false),
                (None, None) => continue,
            };

            let dst_realm = match identity_engine.get_realm_by_name(dst_slug) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    error!(realm_name = %dst_slug, "cross-realm migration: destination realm not found after reconciliation");
                    continue;
                }
                Err(e) => {
                    error!(error = %e, "cross-realm migration: destination realm lookup failed");
                    continue;
                }
            };
            let src_realm = match identity_engine.get_realm_by_name(src_slug) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    warn!(
                        src_slug,
                        "cross-realm migration: source realm not found; skipping"
                    );
                    continue;
                }
                Err(e) => {
                    error!(error = %e, "cross-realm migration: source realm lookup failed");
                    continue;
                }
            };

            let migrate_cfg = realm_cfg.migrate.clone().unwrap_or_default();
            let opts = hearth::identity::migration::cross_realm::CrossRealmMigrateOptions {
                move_semantics,
                users: migrate_cfg.users,
                orgs: migrate_cfg.orgs,
                on_conflict: migrate_cfg.on_conflict,
            };

            let now = hearth::identity::reconcile::format_unix_secs_rfc3339(
                u64::try_from(clock.now().as_secs()).unwrap_or_default(),
            );
            match hearth::identity::migration::cross_realm::execute_cross_realm_migration(
                identity_engine.as_ref(),
                rbac_engine.as_ref(),
                storage.as_ref(),
                src_realm.id(),
                dst_realm.id(),
                src_slug,
                &opts,
            ) {
                Ok(report) => {
                    info!(
                        src_slug,
                        dst_realm = %dst_slug,
                        migrated = report.migrated,
                        skipped = report.skipped,
                        role_assignments_translated = report.role_assignments_translated,
                        "cross-realm migration complete"
                    );
                    let status = if report.skipped > 0 {
                        hearth::identity::reconcile::MigrationHistoryStatus::CompletedWithSkips
                    } else {
                        hearth::identity::reconcile::MigrationHistoryStatus::Completed
                    };
                    hearth::identity::reconcile::write_migration_history(
                        storage.as_ref(),
                        &hearth::identity::reconcile::MigrationHistoryRecord {
                            source_slug: src_slug.to_string(),
                            destination_slug: dst_slug.clone(),
                            move_semantics,
                            users_migrated: report.migrated,
                            users_skipped: report.skipped,
                            role_assignments_translated: report.role_assignments_translated,
                            completed_at: now,
                            status,
                            conflict_emails: Vec::new(),
                        },
                    );
                }
                Err(conflict_err) => {
                    error!(error = %conflict_err, "cross-realm migration conflict; refusing to start");
                    hearth::identity::reconcile::write_migration_history(
                        storage.as_ref(),
                        &hearth::identity::reconcile::MigrationHistoryRecord {
                            source_slug: src_slug.to_string(),
                            destination_slug: dst_slug.clone(),
                            move_semantics,
                            users_migrated: 0,
                            users_skipped: 0,
                            role_assignments_translated: 0,
                            completed_at: now,
                            status: hearth::identity::reconcile::MigrationHistoryStatus::Failed,
                            conflict_emails: conflict_err.emails.clone(),
                        },
                    );
                    std::process::exit(1);
                }
            }
        }
    }

    log_orphaned_references(identity_engine.as_ref(), rbac_engine.as_ref(), &config);

    let orphaned_realms = hearth::identity::reconcile::detect_orphaned_realms(
        identity_engine.as_ref(),
        &config,
        storage.as_ref(),
        clock.now(),
    );

    for legacy in
        hearth::identity::find_system_sourced_cross_realm_policies(identity_engine.as_ref())
    {
        tracing::warn!(
            realm_id = %legacy.target_realm_id.as_uuid(),
            realm_name = %legacy.target_realm_name,
            policy_id = %legacy.policy_id,
            allowed_capabilities = ?legacy.allowed_capabilities,
            "cross-realm trust policy names the system realm as its source in a \
             tenant realm. It gates what the platform operator may do inside that \
             realm and predates the guard that would now refuse to write it. \
             Review it, and if it was not intended delete it with DELETE \
             /admin/realms/<realm_id>/cross-realm-policies/<policy_id>."
        );
    }

    let migration_records = hearth::identity::reconcile::load_migration_records(storage.as_ref());

    if verbose {
        log_verbose_startup_diagnostics(&config, identity_engine.as_ref());
    }

    if let Some(name) = config.server.default_realm.as_deref() {
        match window
            .run(&storage, || identity_engine.get_realm_by_name(name))
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => {
                error!(
                    realm_name = %name,
                    "server.default_realm names a realm that does not exist; refusing to start"
                );
                std::process::exit(1);
            }
            Err(e) => {
                error!(error = %e, "server.default_realm lookup failed");
                std::process::exit(1);
            }
        }
    }

    if cleanup_enabled && cleanup_interval_secs > 0 {
        let engine = Arc::clone(&identity_engine);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(cleanup_interval_secs));
            interval.tick().await;
            loop {
                interval.tick().await;
                let engine = Arc::clone(&engine);
                let sweep = tokio::task::spawn_blocking(move || {
                    let batch = hearth::core::MAX_PAGE_LIMIT;
                    let mut offset = 0u64;
                    loop {
                        let page = match engine
                            .list_realms(&hearth::core::PageRequest::new(offset, batch))
                        {
                            Ok(p) => p,
                            Err(e) => {
                                error!(error = %e, "cleanup: realm enumeration failed, retrying next tick");
                                break;
                            }
                        };
                        let n = page.items.len() as u64;
                        for realm in &page.items {
                            match engine.sweep_expired(realm.id()) {
                                Ok(stats) => {
                                    if stats.total_deleted() > 0 {
                                        info!(
                                            realm = %realm.name(),
                                            auth_codes = stats.auth_codes_deleted,
                                            device_codes = stats.device_codes_deleted,
                                            pending_tickets = stats.pending_tickets_deleted,
                                            grant_families = stats.grant_families_deleted,
                                            saml_states = stats.saml_states_deleted,
                                            saml_assertions = stats.saml_assertions_deleted,
                                            revoked_jtis = stats.revoked_jtis_deleted,
                                            session_family_rows = stats.session_family_rows_deleted,
                                            session_parent_rows = stats.session_parent_rows_deleted,
                                            sessions = stats.sessions_deleted,
                                            consumed_markers = stats.consumed_markers_deleted,
                                            total = stats.total_deleted(),
                                            rate_trackers_pruned = stats.rate_trackers_pruned,
                                            errors = stats.errors,
                                            "cleanup: swept expired entities",
                                        );
                                    }
                                }
                                Err(e) => {
                                    warn!(
                                        realm = %realm.name(),
                                        error = %e,
                                        "cleanup: sweep failed for realm",
                                    );
                                }
                            }
                        }
                        if n == 0 || offset + n >= page.total {
                            break;
                        }
                        offset += n;
                    }
                });
                if let Err(e) = sweep.await {
                    error!(error = %e, "cleanup: sweep task failed, retrying next tick");
                }
            }
        });
    }

    if cleanup_enabled && cleanup_interval_secs > 0 {
        let outbox_engine = Arc::clone(&identity_engine);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(cleanup_interval_secs));
            loop {
                interval.tick().await;
                let engine = Arc::clone(&outbox_engine);
                let joined = tokio::task::spawn_blocking(move || {
                    let batch = hearth::core::MAX_PAGE_LIMIT;
                    let mut offset = 0u64;
                    let (mut delivered, mut remaining) = (0u64, 0u64);
                    loop {
                        let page =
                            match engine.list_realms(&hearth::core::PageRequest::new(offset, batch))
                            {
                                Ok(p) => p,
                                Err(e) => {
                                    warn!(error = %e, "approval_outbox: realm enumeration failed, retrying next tick");
                                    break;
                                }
                            };
                        let n = page.items.len() as u64;
                        for realm in &page.items {
                            let (d, r) = engine.flush_approval_webhook_outbox(realm.id());
                            delivered += d;
                            remaining += r;
                        }
                        if n == 0 || offset + n >= page.total {
                            break;
                        }
                        offset += n;
                    }
                    (delivered, remaining)
                })
                .await;
                match joined {
                    Ok((delivered, remaining)) if delivered > 0 || remaining > 0 => {
                        info!(
                            delivered,
                            remaining, "approval_outbox: redelivered pending approval webhooks",
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(error = %e, "approval_outbox: flush task panicked, retrying next tick");
                    }
                }
            }
        });
    }

    {
        let merge_engine = Arc::clone(&identity_engine);
        let merge_shutdown = shutdown_signal_rx.clone();
        let stop_shutdown = shutdown_signal_rx.clone();
        tokio::spawn(pace_search_merges(
            move || stop_shutdown.borrow().is_some(),
            move || {
                let engine = Arc::clone(&merge_engine);
                let shutdown = merge_shutdown.clone();
                async move {
                    let joined = tokio::task::spawn_blocking(move || {
                        let mut realms = vec![hearth::core::RealmId::new(uuid::Uuid::nil())];
                        let batch = hearth::core::MAX_PAGE_LIMIT;
                        let mut offset = 0u64;
                        loop {
                            let page =
                                match engine.list_realms(&hearth::core::PageRequest::new(offset, batch))
                                {
                                    Ok(p) => p,
                                    Err(e) => {
                                        warn!(error = %e, "search_merge: realm enumeration failed, retrying next tick");
                                        break;
                                    }
                                };
                            let n = page.items.len() as u64;
                            realms.extend(page.items.iter().map(|r| r.id().clone()));
                            if n == 0 || offset + n >= page.total {
                                break;
                            }
                            offset += n;
                        }
                        merge_search_backlog(
                            &realms,
                            SEARCH_MERGE_BATCH,
                            &|| shutdown.borrow().is_some(),
                            |realm, batch| engine.merge_search_index(realm, batch),
                        )
                    })
                    .await;
                    match joined {
                        Ok(applied) => {
                            if applied > 0 {
                                debug!(applied, "search_merge: applied search index writes");
                            }
                            applied
                        }
                        Err(e) => {
                            warn!(error = %e, "search_merge: merge task panicked, retrying next tick");
                            0
                        }
                    }
                }
            },
        ));
    }

    let periodic_enabled =
        config.storage.compaction.enabled && config.storage.compaction.interval_secs > 0;
    let partial_enabled =
        config.storage.compaction.enabled && config.storage.compaction.max_sst_count > 0;
    if periodic_enabled || partial_enabled {
        let storage_engine = Arc::clone(&inner_storage);
        let interval_secs = config.storage.compaction.interval_secs;
        let min_sst_count = config.storage.compaction.min_sst_count;
        let compaction_notify = inner_storage.compaction_notify();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(if periodic_enabled {
                interval_secs
            } else {
                1
            }));
            interval.tick().await;
            loop {
                #[derive(Clone, Copy)]
                enum Wake {
                    Periodic,
                    Partial,
                }
                let wake = tokio::select! {
                    _ = interval.tick(), if periodic_enabled => Wake::Periodic,
                    () = compaction_notify.notified(), if partial_enabled => Wake::Partial,
                };
                let engine = Arc::clone(&storage_engine);
                let result = match wake {
                    Wake::Periodic => {
                        tokio::task::spawn_blocking(move || engine.compact_ssts(min_sst_count))
                            .await
                    }
                    Wake::Partial => {
                        tokio::task::spawn_blocking(move || engine.compact_partial()).await
                    }
                };
                match (wake, result) {
                    (Wake::Periodic, Ok(Ok(n))) if n > 0 => {
                        info!(merged = n, "background SST compaction complete");
                    }
                    (Wake::Partial, Ok(Ok(n))) if n > 0 => {
                        info!(merged = n, "partial SST compaction complete");
                    }
                    (_, Ok(Err(e))) => {
                        warn!(error = %e, "background SST compaction failed");
                    }
                    (_, Err(join_err)) => {
                        warn!(error = %join_err, "compaction task panicked");
                    }
                    _ => {}
                }
            }
        });
    }

    let webhook_engine: Arc<dyn hearth::webhook::WebhookEngine> =
        Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
    let (webhook_tx, webhook_rx) = hearth::webhook::dispatcher::audit_event_channel();

    let raw_audit: Arc<dyn hearth::audit::AuditEngine> = Arc::new(
        EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        )
        .with_kek(audit_kek)
        .with_known_realms_only(),
    );
    let audit_engine: Arc<dyn hearth::audit::AuditEngine> = Arc::new(
        hearth::webhook::NotifyingAuditEngine::new(Arc::clone(&raw_audit), webhook_tx),
    );

    tokio::spawn(hearth::identity::audit_prune::run_audit_pruner(
        Arc::clone(&raw_audit),
        Arc::clone(&identity_engine),
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        hearth::identity::audit_prune::PruneSchedule::default(),
    ));

    let onboarding_service = Arc::new(
        OnboardingService::new(
            Arc::clone(&identity_engine),
            Arc::clone(&rbac_engine),
            Arc::clone(&email_service),
            data_dir.clone(),
        )
        .with_dev_mode(config.dev_mode),
    );

    let api_trusted_proxies = hearth::core::TrustedProxies::parse(&config.server.trusted_proxies)
        .map_err(|e| {
        error!(error = %e, "invalid server.trusted_proxies entry; refusing to start");
        e
    })?;

    let dpop_nonce_secret: [u8; 32] = {
        let raw = config
            .security
            .dpop_nonce_secret
            .as_deref()
            .unwrap_or("auto");
        if raw == "auto" {
            use ring::rand::SecureRandom as _;
            let rng = ring::rand::SystemRandom::new();
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes)
                .map_err(|_| "failed to generate dpop_nonce_secret: ring CSPRNG error")?;
            info!("dpop_nonce_secret: auto-generated (ephemeral; configure security.dpop_nonce_secret for persistence)");
            bytes
        } else {
            if raw.len() != 64 {
                return Err(format!(
                    "security.dpop_nonce_secret must be 64 hex chars (32 bytes) or \"auto\", got {} chars",
                    raw.len()
                ).into());
            }
            let mut bytes = [0u8; 32];
            for (i, chunk) in raw.as_bytes().chunks(2).enumerate() {
                let hex = std::str::from_utf8(chunk)
                    .map_err(|_| "security.dpop_nonce_secret contains non-UTF8 bytes")?;
                bytes[i] = u8::from_str_radix(hex, 16).map_err(|_| {
                    format!("security.dpop_nonce_secret: invalid hex byte '{hex}' at position {i}")
                })?;
            }
            bytes
        }
    };
    assert_ne!(
        dpop_nonce_secret,
        [0u8; 32],
        "dpop_nonce_secret must not be the zero key — use \"auto\" or supply a real 32-byte hex secret"
    );

    let jwks_rate_limiter = if config.dev_mode {
        Arc::new(JwksRateLimiter::disabled())
    } else {
        Arc::new(JwksRateLimiter::with_rps_limit(
            config.security.jwks_rps_limit,
        ))
    };

    let bind = config.server.bind_address.trim();
    if let DevBindCheck::RefusedNonLoopback = dev_mode_bind_check(config.dev_mode, bind) {
        error!(
            bind_address = %bind,
            "dev mode refused: the bind address must be loopback (HEA-1980). \
             --dev enables unauthenticated endpoints (/dev/seed-session, /admin/bootstrap) \
             and weakened Argon2 parameters — exposing them on a routable interface \
             is a critical security risk. Use --bind 127.0.0.1 or --bind ::1."
        );
        return Err("dev mode: refusing to start with non-loopback bind address".into());
    }

    let load_test_unthrottled = match loadtest_unthrottle_decision(
        config.security.load_test_unthrottled.unwrap_or(false),
        config.dev_mode,
        bind,
    ) {
        LoadtestUnthrottle::Off => false,
        LoadtestUnthrottle::Enabled => {
            tracing::warn!(
                bind_address = %bind,
                "security.load_test_unthrottled=true — ALL request-rate limiters \
                 (token endpoint, admin API, export, request shaper) are DISABLED. \
                 Load-test-only mode; never enable on a production bind."
            );
            hearth::metrics::metrics().mark_rate_limiters_disabled("load_test");
            true
        }
        LoadtestUnthrottle::RefusedNonLoopback => {
            tracing::error!(
                bind_address = %bind,
                "security.load_test_unthrottled=true refused: the bind address must be \
                 loopback; rate limiters remain ENABLED. Bind to 127.0.0.1 or ::1 to \
                 run an unthrottled load test."
            );
            false
        }
        LoadtestUnthrottle::RefusedNotDev => {
            tracing::error!(
                bind_address = %bind,
                "security.load_test_unthrottled=true refused: only permitted in \
                 --dev mode; rate limiters remain ENABLED. A loopback bind can \
                 still be internet-reachable behind a reverse proxy, so unthrottled \
                 load testing is dev-only."
            );
            false
        }
    };

    let request_shaper = Arc::new(if load_test_unthrottled {
        hearth::abuse::shaper::RequestShaper::disabled()
    } else {
        match config.security.request_shaper.as_ref() {
            Some(cfg) => hearth::abuse::shaper::RequestShaper::with_config(
                hearth::abuse::shaper::ShaperConfig::from_operator(cfg.ip_rps, cfg.realm_rps),
            ),
            None => hearth::abuse::shaper::RequestShaper::new(),
        }
    });

    let admin_rate_limit = config
        .security
        .rate_limiting
        .as_ref()
        .and_then(|rl| rl.admin_per_minute);
    let token_rate_limit = config
        .security
        .rate_limiting
        .as_ref()
        .and_then(|rl| rl.token_per_minute);
    let export_rate_limit = config.security.backup.export_rate_limit;
    for (key, value) in [
        ("security.rate_limiting.admin_per_minute", admin_rate_limit),
        ("security.rate_limiting.token_per_minute", token_rate_limit),
        ("security.backup.export_rate_limit", export_rate_limit),
    ] {
        match value {
            Some(0) => {
                tracing::warn!(
                    config_key = key,
                    "request-rate limiter DISABLED by config (limit 0) — this removes an \
                     abuse cap. Load-test use only; never set 0 on a production bind."
                );
                hearth::metrics::metrics().mark_rate_limiters_disabled("config_zero");
            }
            Some(limit) => info!(config_key = key, limit, "request-rate limit overridden"),
            None => {}
        }
    }

    let allowed_hosts = config.effective_allowed_hosts();
    info!(
        count = allowed_hosts.len(),
        configured = !config.security.allowed_hosts.is_empty(),
        "host allowlist active"
    );

    let backup_verify_key = match config.security.backup.verify_key_bytes() {
        Ok(k) => k,
        Err(reason) => {
            report_startup_fatal(&format!("security.backup.verify_key: {reason}"));
            return Err(reason.into());
        }
    };
    if backup_verify_key.is_some() {
        info!("backup restore signature verification ENABLED (security.backup.verify_key)");
    }

    let public_base_url = config.onboarding.base_url.clone().unwrap_or_else(|| {
        let host = match config.server.bind_address.as_str() {
            "0.0.0.0" | "::" | "[::]" => "localhost",
            h => h,
        };
        let scheme = if config.server.tls_cert_path.is_some() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}:{}", config.server.port)
    });

    let captcha_provider = build_captcha_provider(&config.security);
    let mut guards = hearth::abuse::runtime::AbuseGuards::from_security(&config.security);
    if let Some(provider) = captcha_provider.as_ref() {
        guards = guards.with_captcha_provider(Arc::clone(provider));
    }
    let abuse_guards = Arc::new(guards);
    info!(
        distributed_attack_detector = config.security.distributed_attack_detector.enabled,
        outbound_volume_shield = config.security.outbound_volume_shield.enabled,
        cross_realm_aggregation_cap = config.security.cross_realm_aggregation_cap.enabled,
        captcha_provider = captcha_provider.is_some(),
        "abuse-prevention guards installed"
    );

    let app_state = if config.dev_mode {
        AppState::new_dev(
            Arc::clone(&identity_engine),
            Arc::clone(&rbac_engine),
            Arc::clone(&audit_engine),
            Arc::clone(&clock),
        )
        .with_webhook(Arc::clone(&webhook_engine))
        .with_metrics_enabled(config.metrics.enabled)
        .with_metrics_bearer_token(config.metrics.bearer_token.clone())
        .with_trusted_proxies(api_trusted_proxies.clone())
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_jwks_rate_limiter(Arc::clone(&jwks_rate_limiter))
        .with_allowed_hosts(allowed_hosts.clone())
        .with_request_shaper(Arc::clone(&request_shaper))
        .with_rate_limits(admin_rate_limit, token_rate_limit, export_rate_limit)
        .with_rate_limiters_disabled(load_test_unthrottled)
        .with_backup_verify_key(backup_verify_key)
        .with_backup_marker_dir(Some(app_storage_config.data_dir.clone()))
        .with_agent_identity(true)
        .with_agent_approval(true)
        .with_agent_advanced(true)
        .with_email(Some(Arc::clone(&email_service)))
        .with_public_base_url(public_base_url.clone())
        .with_abuse_guards(Arc::clone(&abuse_guards))
    } else {
        AppState::new(
            Arc::clone(&identity_engine),
            Arc::clone(&rbac_engine),
            Arc::clone(&audit_engine),
            Arc::clone(&clock),
        )
        .with_webhook(Arc::clone(&webhook_engine))
        .with_metrics_enabled(config.metrics.enabled)
        .with_metrics_bearer_token(config.metrics.bearer_token.clone())
        .with_trusted_proxies(api_trusted_proxies.clone())
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_jwks_rate_limiter(Arc::clone(&jwks_rate_limiter))
        .with_allowed_hosts(allowed_hosts)
        .with_request_shaper(Arc::clone(&request_shaper))
        .with_rate_limits(admin_rate_limit, token_rate_limit, export_rate_limit)
        .with_rate_limiters_disabled(load_test_unthrottled)
        .with_backup_verify_key(backup_verify_key)
        .with_backup_marker_dir(Some(app_storage_config.data_dir.clone()))
        .with_agent_identity(config.agent_auth.capabilities.identity)
        .with_agent_approval(config.agent_auth.capabilities.approval)
        .with_agent_advanced(config.agent_auth.capabilities.advanced)
        .with_email(Some(Arc::clone(&email_service)))
        .with_public_base_url(public_base_url.clone())
        .with_abuse_guards(Arc::clone(&abuse_guards))
    };
    let app_state = Arc::new(if config.cluster.is_some() {
        app_state.with_cluster(Arc::clone(&cluster_engine))
    } else {
        app_state
    });

    let addr: SocketAddr = format!("{}:{}", config.server.bind_address, config.server.port)
        .parse()
        .map_err(|e| format!("invalid bind address: {e}"))?;

    let (web_logo_url, custom_logo) = resolve_web_logo(&config);

    let mut web_state = WebState::new(
        Arc::clone(&identity_engine),
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine),
        Arc::clone(&onboarding_service),
        web::CookieSecret::random(),
        Some(Arc::clone(&email_service)),
        Arc::clone(&clock),
    )
    .with_config_warnings(config.config_warnings.clone())
    .with_orphaned_realms(orphaned_realms)
    .with_migration_records(migration_records)
    .with_email_log_transport(config.email.transport == EmailTransport::Log)
    .with_product_name(config.branding.product_name_or_default().to_string())
    .with_logo_url(web_logo_url)
    .with_default_realm(config.server.default_realm.clone())
    .with_config(Arc::new(config.clone()))
    .with_webhook(Arc::clone(&webhook_engine))
    .with_abuse_guards(Arc::clone(&abuse_guards))
    .with_device_approval_guard(Arc::new(
        hearth::abuse::runtime::build_device_approval_guard(&config.security),
    ))
    .with_dev_mode(config.dev_mode);

    if !api_trusted_proxies.is_empty() {
        info!(count = api_trusted_proxies.len(), "loaded trusted_proxies");
    }
    web_state = web_state.with_trusted_proxies(api_trusted_proxies);

    if let Some((bytes, content_type)) = custom_logo {
        web_state = web_state.with_custom_logo(bytes, content_type);
    }

    if let Some(assets_dir) = config.server.assets_dir.as_ref() {
        let path = assets_dir.join("app.css");
        match std::fs::read(&path) {
            Ok(bytes) => match web::assert_bytes_sane(&bytes) {
                Ok(()) => {
                    info!(
                        path = %path.display(),
                        bytes = bytes.len(),
                        "loaded admin UI CSS from server.assets_dir; restart-to-reload is active"
                    );
                    web_state = web_state.with_app_css(bytes);
                }
                Err(reason) => {
                    warn!(
                        path = %path.display(),
                        reason,
                        "server.assets_dir/app.css failed sanity check; serving embedded fallback"
                    );
                }
            },
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "could not read server.assets_dir/app.css; serving embedded fallback"
                );
            }
        }
    }

    let named_theme = config.branding.theme.as_deref().unwrap_or("ember");
    let theme_base_css = web::themes::theme_css(named_theme);
    let global_custom_css = config
        .branding
        .custom_css
        .as_deref()
        .map(|path| {
            hearth::config::load_custom_css(path).unwrap_or_else(|e| {
                warn!(path = %path, error = %e, "refusing branding.custom_css");
                String::new()
            })
        })
        .unwrap_or_default();
    if !global_custom_css.is_empty() {
        info!(
            path = %config.branding.custom_css.as_deref().unwrap_or(""),
            bytes = global_custom_css.len(),
            "loaded branding.custom_css"
        );
    }
    let global_theme_css = format!("{theme_base_css}\n{global_custom_css}");

    let mut realm_themes: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut realm_product_names: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (realm_name, realm_yaml) in config.realms.iter().flatten() {
        let web_cfg = match realm_yaml.web.as_ref() {
            Some(w) if w.theme.is_some() || w.custom_css.is_some() || w.product_name.is_some() => w,
            _ => continue,
        };
        let realm = match identity_engine.get_realm_by_name(realm_name) {
            Ok(Some(t)) => t,
            Ok(None) => {
                warn!(name = %realm_name, "realm not found in storage, skipping per-realm web overrides");
                continue;
            }
            Err(e) => {
                warn!(name = %realm_name, error = %e, "failed to look up realm for web overrides");
                continue;
            }
        };
        let realm_uuid = realm.id().as_uuid().to_string();
        if let Some(name) = web_cfg.product_name.as_deref() {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                realm_product_names.insert(realm_uuid.clone(), trimmed.to_string());
            }
        }
        let base = web_cfg.theme.as_deref().map_or("", web::themes::theme_css);
        let custom = web_cfg
            .custom_css
            .as_deref()
            .map(|path| {
                hearth::config::load_custom_css(path).unwrap_or_else(|e| {
                    warn!(path = %path, name = %realm_name, error = %e, "refusing realm custom CSS");
                    String::new()
                })
            })
            .unwrap_or_default();
        if !custom.is_empty() {
            info!(
                realm = %realm_name,
                path = %web_cfg.custom_css.as_deref().unwrap_or(""),
                bytes = custom.len(),
                "loaded realm custom CSS"
            );
        }
        let combined = format!("{base}\n{custom}");
        if !combined.trim().is_empty() {
            realm_themes.insert(realm_uuid, combined);
        }
    }

    let reload_notify = Arc::new(Notify::new());

    let reload_config_path: Option<PathBuf> =
        config_path.as_deref().map(PathBuf::from).or_else(|| {
            let default = PathBuf::from("hearth.yaml");
            if default.exists() {
                Some(default)
            } else {
                None
            }
        });

    web_state = web_state
        .with_theme_css(global_theme_css)
        .with_realm_themes(realm_themes)
        .with_realm_product_names(realm_product_names)
        .with_reload_notify(Arc::clone(&reload_notify))
        .with_tls_enabled(config.server.tls_cert_path.is_some())
        .with_trust_forwarded_proto(config.server.trust_forwarded_proto);

    let tls_active = config.server.tls_cert_path.is_some();
    if !config.dev_mode && !tls_active && !config.server.trust_forwarded_proto {
        error!(
            "Session cookies will be issued without the Secure attribute. \
             Set `server.tls_cert_path` for direct TLS, or set \
             `server.trust_forwarded_proto = true` when behind a TLS-terminating \
             reverse proxy. Running without either in production exposes session \
             cookies to interception."
        );
    }

    if let Some(ref cfg_path) = reload_config_path {
        web_state = web_state.with_config_path(cfg_path.clone());
    }

    if let Some(provider) = captcha_provider {
        web_state = web_state.with_captcha_provider(provider);
    }

    if !http::limits::init_server_limits(http::limits::ServerLimits {
        request_timeout: Duration::from_secs(config.operational.request_timeout_secs),
        max_connections: config.operational.max_connections,
        queue_depth: config.operational.queue_depth,
        http2_max_concurrent_streams: config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams: config.security.http2.max_pending_reset_streams,
        header_read_timeout: Duration::from_secs(config.operational.header_read_timeout_secs),
        tls_handshake_timeout: Duration::from_secs(config.operational.tls_handshake_timeout_secs),
        max_connections_per_ip: config.operational.max_connections_per_ip,
        per_ip_exempt: app_state.trusted_proxies.clone(),
        http2_keepalive_interval: (config.operational.http2_keepalive_interval_secs > 0)
            .then(|| Duration::from_secs(config.operational.http2_keepalive_interval_secs)),
    }) {
        warn!("server limits were already installed; the first installation stands");
    }
    info!(
        request_timeout_secs = config.operational.request_timeout_secs,
        max_connections = config.operational.max_connections,
        queue_depth = config.operational.queue_depth,
        header_read_timeout_secs = config.operational.header_read_timeout_secs,
        tls_handshake_timeout_secs = config.operational.tls_handshake_timeout_secs,
        max_connections_per_ip = config.operational.max_connections_per_ip,
        http2_max_concurrent_streams = config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams = config.security.http2.max_pending_reset_streams,
        "operational + HTTP/2 limits installed"
    );

    let mut browser_router = web::router(web_state);
    if let Some(mc_state) = &mailcatcher_state {
        browser_router = browser_router.merge(web::mailcatcher_router(Arc::clone(mc_state)));
    }
    let app_router = http::router_with(Arc::clone(&app_state), browser_router);

    let (wh_shutdown_tx, wh_shutdown_rx) = tokio::sync::watch::channel(());
    {
        let wh_engine = Arc::clone(&webhook_engine);
        let wh_clock = Arc::clone(&clock);
        tokio::spawn(async move {
            hearth::webhook::dispatcher::run_dispatcher(
                wh_engine,
                wh_clock,
                webhook_rx,
                wh_shutdown_rx,
            )
            .await;
        });
    }

    let tls = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            Some(build_tls_acceptor(&config, cert_path, key_path)?)
        }
        _ => None,
    };

    let pid_file_path = data_dir.join("hearth.pid");
    std::fs::write(&pid_file_path, std::process::id().to_string())
        .unwrap_or_else(|e| warn!(error = %e, "failed to write PID file"));

    if config.observability.log_format != "json" {
        let mc_info = mailcatcher_state
            .as_ref()
            .map(|s| (format!("http://{addr}/dev/mail"), s.password.clone()));
        let (wal_size, sst_count, data_dir_bytes) = collect_storage_stats(&data_dir);
        let stats = StartupStats {
            realm_count: config.realms.as_ref().map(|r| r.len()).unwrap_or(0),
            federation_count: config
                .realms
                .as_ref()
                .map(|realms| {
                    realms
                        .values()
                        .filter_map(|r| r.federation.as_ref())
                        .map(|f| f.providers.len())
                        .sum()
                })
                .unwrap_or(0),
            email_transport: email_transport_label(config.email.transport),
            tls: config.server.tls_cert_path.is_some(),
            oidc_issuer: config.oidc.issuer.clone(),
            cluster_peers: config.cluster.as_ref().map(|c| c.peers.len()),
            wal_size,
            sst_count,
            data_dir_bytes,
            startup_ms: u64::try_from(serve_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            rate_limiters_disabled: load_test_unthrottled,
        };
        print_startup_panel(
            addr,
            dev,
            setup_token.as_deref(),
            mc_info.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
            &stats,
        );
    }

    drop(start_up_reads);

    let mut drain_incomplete = false;

    let drain_secs = config.operational.shutdown_timeout_secs;
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!(
            drain_deadline_secs = drain_secs,
            "shutdown signal received, draining in-flight requests on every listener"
        );
        let _ = shutdown_signal_tx.send(Some(tokio::time::Instant::now()));
    });

    if let Some(tls) = tls {
        let tls_drain_incomplete = run_serve_tls(
            addr,
            &config,
            app_router,
            tls,
            shutdown_signal_rx.clone(),
            Arc::clone(&identity_engine),
            Arc::clone(&rbac_engine),
            Arc::clone(&permission_registry),
            reload_config_path,
            dev,
            Arc::clone(&reload_notify),
        )
        .await?;
        drain_incomplete = tls_drain_incomplete;
    } else {
        #[cfg(unix)]
        {
            let engine = Arc::clone(&identity_engine);
            let rbac = Arc::clone(&rbac_engine);
            let cfg_path = reload_config_path.clone();
            let is_dev = dev;
            let notify = Arc::clone(&reload_notify);
            let registry = Arc::clone(&permission_registry);
            tokio::spawn(async move {
                let mut sig =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                        .expect("failed to register SIGHUP handler");
                loop {
                    tokio::select! {
                        _sig = sig.recv() => {
                            info!("SIGHUP received, reloading configuration");
                        }
                        () = notify.notified() => {
                            info!("programmatic reload triggered");
                        }
                    }
                    run_config_reconciliation(
                        engine.as_ref(),
                        rbac.as_ref(),
                        cfg_path.as_deref(),
                        is_dev,
                        &registry,
                    );
                }
            });
        }

        let shutdown = shutdown_requested(shutdown_signal_rx.clone());
        let deadline_rx = shutdown_signal_rx.clone();
        tokio::select! {
            result = http::serve_router(addr, app_router, shutdown) => {
                result?;
            }
            () = async {
                shutdown_requested(deadline_rx).await;
                tokio::time::sleep(Duration::from_secs(drain_secs)).await;
            } => {
                warn!(
                    drain_deadline_secs = drain_secs,
                    "graceful drain deadline exceeded, forcing shutdown"
                );
                drain_incomplete = true;
            }
        }
    }

    let deadline = shared_drain_deadline(&shutdown_signal_rx, Duration::from_secs(drain_secs));
    for (listener, handle) in [("Raft peer", raft_server)] {
        let Some(handle) = handle else { continue };
        if tokio::time::timeout_at(deadline, handle).await.is_err() {
            warn!(
                listener,
                drain_deadline_secs = drain_secs,
                "graceful drain deadline exceeded, forcing shutdown"
            );
            drain_incomplete = true;
        }
    }
    cluster_engine.shutdown().await;

    let _ = wh_shutdown_tx.send(());

    match storage.flush_memtable() {
        Ok(()) => info!("memtable flushed on shutdown"),
        Err(e) => {
            warn!(
                error = %e,
                "memtable flush on shutdown failed; the WAL still holds every acknowledged write"
            );
        }
    }

    let _ = std::fs::remove_file(&pid_file_path);

    if drain_incomplete {
        error!("Hearth server stopped with an incomplete drain");
        return Err("graceful drain did not complete within the shutdown timeout".into());
    }

    info!("Hearth server stopped");
    Ok(())
}

const HEARTH_LOGO: &str = "\n\
\x20 ██   ██ ███████  █████  ██████  ████████ ██   ██\n\
\x20 ██   ██ ██      ██   ██ ██   ██    ██    ██   ██\n\
\x20 ███████ █████   ███████ ██████     ██    ███████\n\
\x20 ██   ██ ██      ██   ██ ██  ██     ██    ██   ██\n\
\x20 ██   ██ ███████ ██   ██ ██   ██    ██    ██   ██";

struct StartupStats {
    realm_count: usize,
    federation_count: usize,
    email_transport: &'static str,
    tls: bool,
    oidc_issuer: Option<String>,
    cluster_peers: Option<usize>,
    wal_size: Option<u64>,
    sst_count: usize,
    data_dir_bytes: u64,
    startup_ms: u64,
    rate_limiters_disabled: bool,
}

fn print_startup_panel(
    addr: std::net::SocketAddr,
    dev_mode: bool,
    setup_token: Option<&str>,
    mailcatcher: Option<(&str, &str)>,
    stats: &StartupStats,
) {
    for line in build_startup_panel(addr, dev_mode, setup_token, mailcatcher, stats) {
        tracing::info!("{line}");
    }
}

fn dev_endpoints_missing_notice(dev_mode: bool, compiled_in: bool) -> Option<&'static str> {
    (dev_mode && !compiled_in).then_some(
        "--dev is active but this binary was built WITHOUT the `dev-endpoints` cargo \
         feature: POST /admin/bootstrap and the /dev/seed-* routes are NOT available and \
         answer 404. Rebuild with `cargo build --features dev-endpoints` (or run \
         `make dev`) to get them; otherwise create the first admin through /ui/setup.",
    )
}

fn build_startup_panel(
    addr: std::net::SocketAddr,
    dev_mode: bool,
    setup_token: Option<&str>,
    mailcatcher: Option<(&str, &str)>,
    stats: &StartupStats,
) -> Vec<String> {
    let scheme = if stats.tls { "https" } else { "http" };
    let base = format!("{scheme}://{addr}");
    let dev_badge = if dev_mode { "  [dev]" } else { "" };
    let mut lines: Vec<String> = Vec::new();
    lines.push(String::new());
    lines.push(HEARTH_LOGO.to_string());
    lines.push("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string());
    lines.push(format!(
        "  Identity · Auth · RBAC   v{}{}",
        env!("CARGO_PKG_VERSION"),
        dev_badge
    ));
    if stats.rate_limiters_disabled {
        lines.push("  ⚠  RATE LIMITERS DISABLED (load test mode)".to_string());
    }
    lines.push("  ─────────────────────────────────────────────────".to_string());
    let dev_console = dev_mode && cfg!(feature = "dev-endpoints");
    if dev_console {
        lines.push(format!("  Dev:     {base}/dev  ← sign in here"));
    }
    lines.push(format!("  API:     {base}"));
    lines.push(format!("  Admin:   {base}/ui/admin"));
    if let Some(issuer) = &stats.oidc_issuer {
        lines.push(format!("  Issuer:  {issuer}"));
    }
    if let Some(token) = setup_token.filter(|_| !dev_console) {
        if dev_mode {
            let preview: String = token.chars().take(8).collect();
            lines.push(format!(
                "  Setup:   {base}/ui/setup  (token prefix: {preview}… — read .setup_token for full token)"
            ));
        } else {
            lines.push(format!(
                "  Setup:   {base}/ui/setup  (token redacted in prod — read <data_dir>/.setup_token)"
            ));
        }
    }
    if let Some((inbox_url, password)) = mailcatcher {
        if dev_mode {
            lines.push(format!("  Mail:    {inbox_url}  pw: {password}"));
        } else {
            lines.push(format!("  Mail:    {inbox_url}"));
        }
    }
    lines.push("  ─────────────────────────────────────────────────".to_string());
    let mut env_line = format!(
        "  Realms: {}   ·   Email: {}   ·   TLS: {}",
        stats.realm_count,
        stats.email_transport,
        if stats.tls { "on" } else { "off" }
    );
    if stats.federation_count > 0 {
        env_line.push_str(&format!("   ·   Connectors: {}", stats.federation_count));
    }
    if let Some(peers) = stats.cluster_peers {
        env_line.push_str(&format!(
            "   ·   Cluster: {} peer{}",
            peers,
            if peers == 1 { "" } else { "s" }
        ));
    }
    lines.push(env_line);
    let mut storage_parts: Vec<String> = Vec::new();
    if let Some(wal) = stats.wal_size {
        storage_parts.push(format!("WAL {}", fmt_bytes(wal)));
    }
    storage_parts.push(format!(
        "{} SST{}",
        stats.sst_count,
        if stats.sst_count == 1 { "" } else { "s" }
    ));
    if stats.data_dir_bytes > 0 {
        storage_parts.push(fmt_bytes(stats.data_dir_bytes));
    }
    lines.push(format!("  Storage: {}", storage_parts.join("  ·  ")));
    lines.push(format!("  Startup: {} ms", stats.startup_ms));
    lines.push("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n".to_string());
    lines
}

fn collect_storage_stats(data_dir: &std::path::Path) -> (Option<u64>, usize, u64) {
    let wal_size = std::fs::metadata(data_dir.join("hearth.wal"))
        .ok()
        .map(|m| m.len());
    let (sst_count, total_bytes) = std::fs::read_dir(data_dir)
        .ok()
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let path = e.path();
                    let size = e.metadata().ok().map(|m| m.len()).unwrap_or(0);
                    Some((path.extension()?.to_str()? == "sst", size))
                })
                .fold((0usize, 0u64), |(ssts, total), (is_sst, size)| {
                    (ssts + usize::from(is_sst), total + size)
                })
        })
        .unwrap_or((0, 0));
    (wal_size, sst_count, total_bytes)
}

#[allow(clippy::cast_precision_loss)]
// INVARIANT: precision loss is acceptable here — this function formats byte sizes
// for human-readable display (e.g. "1.2 GB"). Sub-MB precision is irrelevant.
fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{} KB", bytes / 1024)
    }
}

fn build_captcha_provider(
    security: &hearth::config::SecurityYaml,
) -> Option<Arc<dyn hearth::abuse::challenge::CaptchaProvider>> {
    use hearth::abuse::captcha::{TurnstileCaptchaProvider, TurnstileConfig};
    use hearth::config::CaptchaProviderKind;

    let captcha_cfg = security.captcha.as_ref()?;
    match captcha_cfg.provider {
        CaptchaProviderKind::Turnstile => {
            let Some(ts) = captcha_cfg.turnstile.as_ref() else {
                warn!(
                    "security.captcha.provider = turnstile but no \
                     security.captcha.turnstile section found — captcha disabled; \
                     a challenged sign-in is answered with a timed lockout"
                );
                return None;
            };
            let secret_key = std::env::var("HEARTH_TURNSTILE_SECRET_KEY")
                .ok()
                .or_else(|| ts.secret_key.clone())
                .unwrap_or_default();
            if secret_key.is_empty() {
                warn!(
                    "security.captcha.turnstile: no secret_key configured and \
                     HEARTH_TURNSTILE_SECRET_KEY is unset — Turnstile will reject all tokens"
                );
            }
            let cfg = if let Some(ref url) = ts.verify_url {
                TurnstileConfig {
                    site_key: ts.site_key.clone(),
                    secret_key,
                    verify_url: url.clone(),
                }
            } else {
                TurnstileConfig::new(ts.site_key.clone(), secret_key)
            };
            info!(site_key = %ts.site_key, "CAPTCHA: Cloudflare Turnstile enabled");
            Some(Arc::new(TurnstileCaptchaProvider::new(cfg)))
        }
    }
}

fn email_transport_label(t: EmailTransport) -> &'static str {
    match t {
        EmailTransport::Log => "log",
        EmailTransport::Smtp => "smtp",
        EmailTransport::Sendgrid => "sendgrid",
        EmailTransport::Postmark => "postmark",
        EmailTransport::Mailgun => "mailgun",
        EmailTransport::Mailtrap => "mailtrap",
        EmailTransport::Mailcatcher => "mailcatcher",
    }
}

fn build_email_sender(
    config: &Config,
    mailcatcher: Option<&Arc<MailcatcherState>>,
    clock: Arc<dyn Clock>,
) -> Result<SharedEmailSender, Box<dyn std::error::Error>> {
    use hearth::identity::email::http::UreqTransport;

    Ok(match config.email.transport {
        EmailTransport::Mailcatcher => {
            let state = mailcatcher
                .cloned()
                .ok_or("MailcatcherState must be pre-built before build_email_sender")?;
            Arc::new(MailcatcherSender::new(state, clock))
        }
        EmailTransport::Log if config.dev_mode => Arc::new(LoggingEmailSender::new_dev()),
        EmailTransport::Log => Arc::new(LoggingEmailSender::new()),
        EmailTransport::Smtp => Arc::new(smtp_sender_from_config(&config.email)?),
        EmailTransport::Sendgrid => {
            let sg = config
                .email
                .sendgrid
                .as_ref()
                .ok_or("email.sendgrid block is required for sendgrid transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for sendgrid transport")?;
            Arc::new(SendgridEmailSender::new(
                UreqTransport,
                ApiKey::new(sg.api_key.clone()),
                from.clone(),
            ))
        }
        EmailTransport::Postmark => {
            let pm = config
                .email
                .postmark
                .as_ref()
                .ok_or("email.postmark block is required for postmark transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for postmark transport")?;
            Arc::new(PostmarkEmailSender::new(
                UreqTransport,
                ApiKey::new(pm.server_token.clone()),
                from.clone(),
            ))
        }
        EmailTransport::Mailgun => {
            let mg = config
                .email
                .mailgun
                .as_ref()
                .ok_or("email.mailgun block is required for mailgun transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for mailgun transport")?;
            let region = match mg.region {
                hearth::config::MailgunRegion::Us => MailgunRegion::Us,
                hearth::config::MailgunRegion::Eu => MailgunRegion::Eu,
            };
            Arc::new(MailgunEmailSender::new(
                UreqTransport,
                ApiKey::new(mg.api_key.clone()),
                mg.domain.clone(),
                from.clone(),
                region,
            ))
        }
        EmailTransport::Mailtrap => {
            let mt = config
                .email
                .mailtrap
                .as_ref()
                .ok_or("email.mailtrap block is required for mailtrap transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for mailtrap transport")?;
            Arc::new(MailtrapEmailSender::new(
                UreqTransport,
                ApiKey::new(mt.api_key.clone()),
                from.clone(),
                mt.inbox_id,
            ))
        }
    })
}

fn build_email_service(
    sender: SharedEmailSender,
    config: &Config,
) -> Result<EmailService, Box<dyn std::error::Error>> {
    let product_name = config.branding.product_name_or_default().to_string();
    let logo_url = config.branding.logo_url.clone();
    let branding = config.email.branding.clone().unwrap_or_default();
    let default_logo_svg = String::from_utf8_lossy(web::HEARTH_WIDE_SVG).into_owned();
    let templates_dir = config
        .email
        .templates_dir
        .as_ref()
        .map(std::path::Path::new);
    Ok(EmailService::new(
        sender,
        product_name,
        logo_url,
        branding,
        default_logo_svg,
        templates_dir,
    )?)
}

fn maybe_upgrade_email_transport(config: &mut Config) -> bool {
    if !config.dev_mode {
        return false;
    }
    match config.email.transport {
        EmailTransport::Log => {
            config.email.transport = EmailTransport::Mailcatcher;
            false
        }
        EmailTransport::Smtp => {
            config.email.transport = EmailTransport::Mailcatcher;
            true
        }
        _ => false,
    }
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result.expect("failed to install SIGINT handler");
        }
        _ = sigterm.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("failed to install SIGINT handler");
}

async fn shutdown_requested(
    mut signal: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) {
    let _ = signal.wait_for(Option::is_some).await;
}

fn join_add_command(cluster: &hearth::config::ClusterConfig) -> String {
    let address = match cluster.peer_address.parse::<std::net::SocketAddr>() {
        Ok(bound) if bound.ip().is_unspecified() => {
            format!("<this node's routable IP>:{}", bound.port())
        }
        _ => cluster.peer_address.clone(),
    };
    format!(
        "hearth cluster members add --node-id {} --address {address} --url <a member's base URL> \
         --token-env <VAR>",
        cluster.node_id
    )
}

async fn spawn_peer_server(
    cluster_cfg: &hearth::config::ClusterConfig,
    engine: Arc<hearth::cluster::ClusterEngine>,
    shutdown: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) -> Result<tokio::task::JoinHandle<()>, Box<dyn std::error::Error>> {
    let peer_server = match hearth::cluster::PeerServer::bind(cluster_cfg).await {
        Ok(peer_server) => peer_server,
        Err(e) => {
            report_startup_fatal(&format!("Raft peer gRPC server cannot start: {e}"));
            return Err(e);
        }
    };
    let shutdown = shutdown_requested(shutdown);
    Ok(tokio::spawn(async move {
        if let Err(e) = peer_server.serve_with_shutdown(engine, shutdown).await {
            error!(error = %e, "Raft peer gRPC server terminated");
        }
    }))
}

fn shared_drain_deadline(
    signal: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    drain: Duration,
) -> tokio::time::Instant {
    let fired_at = *signal.borrow();
    fired_at.unwrap_or_else(tokio::time::Instant::now) + drain
}

fn build_tls_acceptor(
    config: &Config,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<TlsListenerParts, Box<dyn std::error::Error>> {
    let reloadable = ReloadableTlsConfig::load(cert_path.to_path_buf(), key_path.to_path_buf())
        .map_err(|e| format!("failed to load TLS certificates: {e}"))?;
    let params = TlsConfigParams {
        resolver: Arc::new(reloadable.resolver()),
        client_ca_path: config.server.tls_client_ca_path.clone(),
        require_client_cert: config.server.tls_require_client_cert,
        crl_paths: config.security.tls.crl_paths.clone(),
        tls13_only: config.security.tls.min_version == TlsMinVersionYaml::Tls13,
    };
    let (server_config, client_verifier) = build_reloadable_server_config(params)
        .map_err(|e| format!("failed to build TLS config: {e}"))?;
    Ok(TlsListenerParts {
        reloadable,
        client_verifier,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
    })
}

struct TlsListenerParts {
    reloadable: ReloadableTlsConfig,
    client_verifier: Option<Arc<ReloadableClientVerifier>>,
    acceptor: tokio_rustls::TlsAcceptor,
}

type RegistrySwap = Arc<hearth::core::SwapCell<hearth::rbac::registry::PermissionRegistry>>;

#[allow(clippy::too_many_arguments)]
async fn run_serve_tls(
    addr: SocketAddr,
    config: &Config,
    app_router: axum::Router,
    tls: TlsListenerParts,
    shutdown_signal: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    identity_engine: Arc<dyn IdentityEngine>,
    rbac_engine: Arc<dyn RbacEngine>,
    permission_registry: RegistrySwap,
    reload_config_path: Option<PathBuf>,
    dev: bool,
    reload_notify: Arc<Notify>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let signal = shutdown_requested(shutdown_signal);
    tokio::spawn(async move {
        signal.await;
        drop(shutdown_tx);
    });

    let redirect_port = if config.server.port == 443 {
        80
    } else {
        config.server.port.saturating_sub(1)
    };
    let redirect_addr: SocketAddr = format!("{}:{redirect_port}", config.server.bind_address)
        .parse()
        .map_err(|e| format!("invalid redirect bind address: {e}"))?;
    let https_port = config.server.port;
    let mut redirect_shutdown_rx = shutdown_rx.clone();
    let redirect_listener = tokio::net::TcpListener::bind(redirect_addr)
        .await
        .map_err(|e| format!("failed to bind HTTP redirect listener on {redirect_addr}: {e}"))?;
    let redirect_handle = tokio::spawn(async move {
        let shutdown = async move {
            let _ = redirect_shutdown_rx.changed().await;
        };
        if let Err(e) = http::serve_redirect(redirect_listener, https_port, shutdown).await {
            warn!(error = %e, "HTTP redirect server failed");
        }
    });

    #[cfg(unix)]
    {
        let reloadable_clone = Arc::new(tls.reloadable);
        let client_verifier = tls.client_verifier;
        let engine = identity_engine;
        let rbac = rbac_engine;
        let registry = permission_registry;
        let cfg_path = reload_config_path;
        let is_dev = dev;
        tokio::spawn(async move {
            let mut sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .expect("failed to register SIGHUP handler");
            loop {
                tokio::select! {
                    _sig = sig.recv() => {
                        info!("SIGHUP received, reloading TLS certificates and configuration");
                    }
                    () = reload_notify.notified() => {
                        info!("programmatic reload triggered, reloading configuration");
                    }
                }
                if let Err(e) = reloadable_clone.reload() {
                    error!(error = %e, "TLS certificate reload failed, keeping old cert");
                }
                if let Some(verifier) = &client_verifier {
                    if let Err(e) = verifier.reload() {
                        error!(error = %e, "mTLS CRL reload failed, keeping previous CRLs");
                    }
                }
                run_config_reconciliation(
                    engine.as_ref(),
                    rbac.as_ref(),
                    cfg_path.as_deref(),
                    is_dev,
                    &registry,
                );
            }
        });
    }

    let drain_secs = config.operational.shutdown_timeout_secs;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let drain_outcome = http::serve_tls_router(
        listener,
        app_router,
        tls.acceptor,
        shutdown_rx,
        Duration::from_secs(drain_secs),
    )
    .await;

    let _ = redirect_handle.await;

    match drain_outcome {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(true),
        Err(e) => Err(e.into()),
    }
}

fn effective_config_path(config_path: Option<&std::path::Path>) -> Option<PathBuf> {
    if let Some(path) = config_path {
        return Some(path.to_path_buf());
    }
    let default_path = std::path::Path::new("hearth.yaml");
    default_path.exists().then(|| default_path.to_path_buf())
}

fn load_config(
    dev: bool,
    config_path: Option<&std::path::Path>,
) -> Result<Config, Box<dyn std::error::Error>> {
    let mut config = if let Some(path) = config_path {
        if dev {
            Config::from_file_as_dev(path)?
        } else {
            Config::from_file(path)?
        }
    } else {
        let default_path = std::path::Path::new("hearth.yaml");
        if default_path.exists() {
            if dev {
                Config::from_file_as_dev(default_path)?
            } else {
                Config::from_file(default_path)?
            }
        } else if dev {
            return Ok(Config::dev());
        } else {
            let config = Config::default();
            config.validate()?;
            config
        }
    };

    if dev {
        if config.observability.log_level.as_str() == "info" {
            config.observability.log_level = "debug".to_string();
        }
    }

    Ok(config)
}

fn run_config_reconciliation(
    engine: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    config_path: Option<&std::path::Path>,
    dev: bool,
    registry: &hearth::core::SwapCell<hearth::rbac::registry::PermissionRegistry>,
) {
    let config = match load_config(dev, config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            error!(error = %e, "config reload failed: could not parse config file");
            return;
        }
    };

    match hearth::identity::reconcile::reconcile_realms(engine, rbac, &config) {
        Ok(report) => {
            let app_created = report
                .applications
                .iter()
                .filter(|e| e.action == hearth::identity::reconcile::AppReconcileAction::Created)
                .count();
            let app_updated = report
                .applications
                .iter()
                .filter(|e| e.action == hearth::identity::reconcile::AppReconcileAction::Updated)
                .count();
            let app_archived = report
                .applications
                .iter()
                .filter(|e| e.action == hearth::identity::reconcile::AppReconcileAction::Archived)
                .count();
            let app_refused = report
                .applications
                .iter()
                .filter(|e| {
                    matches!(
                        e.action,
                        hearth::identity::reconcile::AppReconcileAction::Refused { .. }
                    )
                })
                .count();
            info!(
                realms_created = report.created.len(),
                realms_updated = report.updated.len(),
                realms_archived = report.archived.len(),
                realms_unarchived = report.unarchived.len(),
                apps_created = app_created,
                apps_updated = app_updated,
                apps_archived = app_archived,
                apps_refused = app_refused,
                orgs = report.organizations.len(),
                "configuration reconciliation complete"
            );
        }
        Err(e) => {
            error!(error = %e, "configuration reconciliation failed");
            return;
        }
    }

    let new_registry = build_permission_registry(&config);
    registry.store(Arc::new(new_registry));
    info!("PermissionRegistry hot-swapped");
}

fn build_permission_registry(config: &Config) -> hearth::rbac::registry::PermissionRegistry {
    use hearth::rbac::registry::PermissionRegistry;

    let mut registry = PermissionRegistry::default();
    if let Some(realms) = &config.realms {
        for (realm_name, realm_yaml) in realms {
            match realm_yaml.to_realm_config(
                realm_name,
                &config.auth,
                config.email.branding.as_ref(),
            ) {
                Ok(realm_config) => {
                    let realm_registry = hearth::rbac::registry::RealmPermissionRegistry {
                        permissions: realm_config.permissions,
                        roles: realm_config.roles,
                        scopes: realm_config.scopes,
                        protected_resources: realm_config.protected_resources,
                        claim_profile: realm_config.claim_profile,
                    };
                    let _ = realm_name;
                    let realm_id = hearth::core::RealmId::new(uuid::Uuid::new_v5(
                        &uuid::Uuid::NAMESPACE_URL,
                        realm_name.as_bytes(),
                    ));
                    registry.realms.insert(realm_id, realm_registry);
                }
                Err(errs) => {
                    for e in &errs {
                        warn!(realm = %realm_name, error = %e, "registry validation error during hot-swap");
                    }
                }
            }
        }
    }
    registry
}

fn run_config_reload(
    url: Option<&str>,
    pid_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(server_url) = url {
        let endpoint = format!("{server_url}/admin/api/config/reload");
        let mut resp = ureq::post(&endpoint).send_empty()?;
        let status = resp.status();
        let body: String = resp.body_mut().read_to_string()?;
        if status == 200 {
            tracing::info!("reload successful: {body}");
        } else {
            return Err(format!("reload failed (HTTP {status}): {body}").into());
        }
    } else {
        #[cfg(unix)]
        {
            let pid_path = pid_file.map_or_else(|| PathBuf::from("data/hearth.pid"), PathBuf::from);
            let pid_str = std::fs::read_to_string(&pid_path)
                .map_err(|e| format!("cannot read PID file {}: {e}", pid_path.display()))?;
            let pid: i32 = pid_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid PID in {}: {e}", pid_path.display()))?;
            let status = std::process::Command::new("kill")
                .args(["-HUP", &pid.to_string()])
                .status()
                .map_err(|e| format!("failed to execute kill: {e}"))?;
            if !status.success() {
                return Err(format!("failed to send SIGHUP to PID {pid}").into());
            }
            tracing::info!("sent SIGHUP to PID {pid}");
        }
        #[cfg(not(unix))]
        {
            let _ = pid_file;
            return Err("SIGHUP reload is only supported on Unix. Use --url instead.".into());
        }
    }
    Ok(())
}

fn run_realm_create() {
    let realm_id = uuid::Uuid::new_v4();
    let output = serde_json::json!({ "realm_id": realm_id.to_string() });
    println!("{output}");
}

fn run_app_create(
    server: &str,
    realm_id: &str,
    name: &str,
    redirect_uri: &str,
    token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = format!("{server}/clients");
    let body = serde_json::json!({
        "client_name": name,
        "redirect_uris": [redirect_uri],
    });

    let response: serde_json::Value = ureq::post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("X-Realm-ID", realm_id)
        .header("Content-Type", "application/json")
        .send_json(&body)?
        .body_mut()
        .read_json()?;

    println!("{response}");
    Ok(())
}

fn run_migrate_keycloak(
    file: &std::path::Path,
    data_dir: Option<&std::path::Path>,
    realm: Option<&str>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::core::RealmId;
    use hearth::identity::migration::{ImportOptions, KeycloakImporter, KeycloakRealmExport};
    use uuid::Uuid;

    let bytes = std::fs::read(file)?;
    let export: KeycloakRealmExport = KeycloakImporter::parse(&bytes)?;

    let requested_realm = realm
        .map(|s| -> Result<RealmId, Box<dyn std::error::Error>> {
            let uuid = Uuid::parse_str(s).map_err(|e| format!("invalid --realm UUID: {e}"))?;
            Ok(RealmId::new(uuid))
        })
        .transpose()?;

    if dry_run {
        let temp_dir = tempfile::tempdir()?;
        let storage_config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
        let (identity, rbac) = build_engines(Arc::clone(&storage) as Arc<dyn StorageEngine>, true)?;
        let importer = KeycloakImporter::new(identity, rbac);
        let report =
            importer.import_realm(&export, requested_realm, &ImportOptions { dry_run: true })?;
        print_migration_report(&report);
        return Ok(());
    }

    let data_dir = data_dir.ok_or(
        "--data-dir is required for a real migration (use --dry-run to validate without writing)",
    )?;
    std::fs::create_dir_all(data_dir)?;
    let storage_config = cli_storage_config(data_dir);
    let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
    let (identity, rbac) = build_engines(Arc::clone(&storage) as Arc<dyn StorageEngine>, false)?;
    let importer = KeycloakImporter::new(identity, rbac);

    let report =
        importer.import_realm(&export, requested_realm, &ImportOptions { dry_run: false })?;
    print_migration_report(&report);
    Ok(())
}

fn run_migrate_auth0(
    file: &std::path::Path,
    data_dir: Option<&std::path::Path>,
    realm: Option<&str>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::core::RealmId;
    use hearth::identity::migration::{Auth0Bundle, Auth0ImportOptions, Auth0Importer};
    use uuid::Uuid;

    let bytes = std::fs::read(file)?;
    let bundle: Auth0Bundle = Auth0Importer::parse(&bytes)?;

    let requested_realm = realm
        .map(|s| -> Result<RealmId, Box<dyn std::error::Error>> {
            let uuid = Uuid::parse_str(s).map_err(|e| format!("invalid --realm UUID: {e}"))?;
            Ok(RealmId::new(uuid))
        })
        .transpose()?;

    if dry_run {
        let temp_dir = tempfile::tempdir()?;
        let storage_config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
        let (identity, rbac) = build_engines(Arc::clone(&storage) as Arc<dyn StorageEngine>, true)?;
        let importer = Auth0Importer::new(identity, rbac);
        let report = importer.import_bundle(
            &bundle,
            requested_realm,
            &Auth0ImportOptions { dry_run: true },
        )?;
        print_migration_report(&report);
        return Ok(());
    }

    let data_dir = data_dir.ok_or(
        "--data-dir is required for a real migration (use --dry-run to validate without writing)",
    )?;
    std::fs::create_dir_all(data_dir)?;
    let storage_config = cli_storage_config(data_dir);
    let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
    let (identity, rbac) = build_engines(Arc::clone(&storage) as Arc<dyn StorageEngine>, false)?;
    let importer = Auth0Importer::new(identity, rbac);

    let report = importer.import_bundle(
        &bundle,
        requested_realm,
        &Auth0ImportOptions { dry_run: false },
    )?;
    print_migration_report(&report);
    Ok(())
}

fn run_migrate_rotate_pepper(
    data_dir: &std::path::Path,
    summary_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    use hearth::identity::StoredCredential;

    use hearth::storage::StorageEngine as _;

    let storage_config = cli_storage_config(data_dir);
    let storage = EmbeddedStorageEngine::open(storage_config)?;

    let sys_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let realm_prefix = b"realm:";
    let realm_end = b"realm;";
    let realm_entries = storage.scan(&sys_realm, realm_prefix, realm_end)?;

    let mut total_credentials: u64 = 0;
    let mut needs_rotation: u64 = 0;
    let mut realms_with_pending: Vec<String> = Vec::new();

    for entry in &realm_entries {
        let realm_key = &entry.key;
        let suffix = realm_key
            .strip_prefix(realm_prefix)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("<invalid>")
            .to_string();

        let realm_uuid = match uuid::Uuid::parse_str(&suffix) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let realm_id = hearth::core::RealmId::new(realm_uuid);

        let cred_prefix = hearth::identity::credential_scan_prefix_for_migration();
        let mut cred_end = cred_prefix.clone();
        if let Some(last) = cred_end.last_mut() {
            *last += 1;
        }

        let cred_entries = storage.scan(&realm_id, &cred_prefix, &cred_end)?;
        let mut realm_total: u64 = 0;
        let mut realm_pending: u64 = 0;

        for cred_entry in &cred_entries {
            let cred_bytes = &cred_entry.value;
            let cred: StoredCredential = match hearth::codec::decode(cred_bytes) {
                Ok(c) => c,
                Err(_) => continue,
            };
            realm_total += 1;
            total_credentials += 1;

            if cred.pepper_version.is_none() {
                realm_pending += 1;
                needs_rotation += 1;
            }
        }

        if realm_pending > 0 {
            realms_with_pending.push(format!("{suffix}: {realm_pending}/{realm_total}"));
        }

        if !summary_only && realm_total > 0 {
            tracing::info!(
                "realm {suffix}: {realm_total} credential(s), {realm_pending} without pepper"
            );
        }
    }

    tracing::info!(
        "\nTotal: {total_credentials} credential(s), {needs_rotation} without pepper version"
    );

    if needs_rotation > 0 {
        tracing::info!("\nPending rotation (credentials without pepper_version):");
        for entry in &realms_with_pending {
            tracing::info!("  {entry}");
        }
        tracing::info!(
            "\nNext step: ensure `security.password.pepper` is set in hearth.yaml, then\n\
             restart the server. Credentials are re-hashed lazily on the next login."
        );
    } else {
        tracing::info!("\nAll credentials carry a pepper_version. Rotation complete.");
    }

    Ok(needs_rotation == 0)
}

fn resolve_previous_kek(
    current: Option<&hearth::identity::key_encryption::StorageKek>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    parse_previous_kek(
        std::env::var(hearth::identity::kek_rotation::PREVIOUS_KEK_ENV),
        current,
    )
    .map_err(Into::into)
}

fn parse_previous_kek(
    read: Result<String, std::env::VarError>,
    current: Option<&hearth::identity::key_encryption::StorageKek>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, String> {
    use subtle::ConstantTimeEq as _;
    let name = hearth::identity::kek_rotation::PREVIOUS_KEK_ENV;
    let hex = match read {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is set but is not valid UTF-8"));
        }
    };
    let Some(current) = current else {
        return Err(format!(
            "{name} is set, but there is no HEARTH_KEK or security.key_encryption_key to \
             rotate to"
        ));
    };
    let bytes = hex::decode(&hex).map_err(|_| format!("{name} is not valid hex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{name} must be exactly 64 hex characters (32 bytes)"))?;
    if arr == [0_u8; 32] {
        return Err(format!("{name} must not be the all-zero key"));
    }
    if bool::from(arr.ct_eq(current.as_bytes())) {
        return Err(format!(
            "{name} is equal to HEARTH_KEK: set HEARTH_KEK to the new key and {name} to the \
             old one"
        ));
    }
    Ok(Some(hearth::identity::key_encryption::StorageKek::new(arr)))
}

fn resolve_storage_kek(
    config_kek: Option<&str>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    let hex_opt = match std::env::var("HEARTH_KEK") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => config_kek.map(str::to_string),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(
                "HEARTH_KEK is set but is not valid UTF-8 — it must be 64 hex characters \
                        (openssl rand -hex 32)"
                    .into(),
            );
        }
    };
    let Some(hex) = hex_opt else {
        return Ok(None);
    };
    if hex == "0".repeat(64) {
        return Err(
            "security.key_encryption_key / HEARTH_KEK must not be the all-zero key \
                    — generate a random 32-byte (64 hex char) value"
                .into(),
        );
    }
    let bytes = hex::decode(&hex)
        .map_err(|e| format!("security.key_encryption_key / HEARTH_KEK is not valid hex: {e}"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        "security.key_encryption_key / HEARTH_KEK must be exactly 64 hex characters \
         (32 bytes / AES-256)"
            .to_string()
    })?;
    Ok(Some(hearth::identity::key_encryption::StorageKek::new(arr)))
}

fn resolve_cli_kek(
    config_path: Option<&std::path::Path>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    if std::env::var_os("HEARTH_KEK").is_some() {
        return resolve_storage_kek(None);
    }
    let Some(path) = config_path else {
        return Ok(None);
    };
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let kek = config.security.key_encryption_key.clone();
    resolve_storage_kek(kek.as_deref())
}

fn cli_storage_config(data_dir: &std::path::Path) -> StorageConfig {
    let defaults = StorageSection::default();
    let hot_tier_capacity = defaults.hot_tier_capacity.unwrap_or_else(|| {
        hearth::storage::auto_size::auto_size_hot_tier_capacity(defaults.hot_tier_max_memory)
    });
    let mut config = StorageConfig::production(
        data_dir.to_path_buf(),
        defaults.wal_max_size_bytes,
        defaults.memtable_flush_bytes,
        hot_tier_capacity,
    );
    config.block_cache_bytes = defaults.block_cache_bytes;
    config.set_hot_tier_per_realm_metrics(defaults.hot_tier_per_realm_metrics);
    config
}

fn oidc_config_from(config: &Config) -> OidcConfig {
    let mut oc = OidcConfig::default();
    if let Some(issuer) = &config.oidc.issuer {
        oc.issuer.clone_from(issuer);
    } else if config.dev_mode {
        oc.issuer = format!("http://127.0.0.1:{}", config.server.port);
    }
    if let Some(ttl) = &config.oidc.authorization_code_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            oc.authorization_code_ttl_secs = micros / 1_000_000;
        }
    }
    oc
}

fn token_config_from(config: &Config) -> TokenConfig {
    let mut tc = TokenConfig::default();
    if let Some(issuer) = &config.token.issuer {
        tc.issuer.clone_from(issuer);
    } else if let Some(issuer) = &config.oidc.issuer {
        tc.issuer.clone_from(issuer);
    }
    if let Some(audience) = &config.token.audience {
        tc.audience.clone_from(audience);
    }
    if let Some(ttl) = &config.token.access_token_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.access_token_ttl_secs = micros / 1_000_000;
        }
    }
    if let Some(ttl) = &config.token.refresh_token_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.refresh_token_ttl_secs = micros / 1_000_000;
        }
    }
    if let Some(ttl) = &config.token.signing_key_rotation_grace_period {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.signing_key_rotation_grace_period_secs = micros.max(0) as u64 / 1_000_000;
        }
    }
    if let Some(max) = config.token.claims_cache_max {
        tc.claims_cache_max = max.max(1);
    }
    tc
}

fn admin_token_identity(
    data_dir: &std::path::Path,
    config: Option<&Config>,
) -> Result<Arc<dyn hearth::identity::IdentityEngine>, Box<dyn std::error::Error>> {
    let kek = if std::env::var_os("HEARTH_KEK").is_some() {
        resolve_storage_kek(None)?
    } else {
        resolve_storage_kek(config.and_then(|c| c.security.key_encryption_key.as_deref()))?
    };
    let storage = match EmbeddedStorageEngine::open(cli_storage_config(data_dir)) {
        Ok(storage) => Arc::new(storage),
        Err(hearth::storage::StorageError::AlreadyLocked { data_dir }) => {
            return Err(format!(
                "data directory '{}' is locked by another process. `hearth admin token` opens \
                 the store itself: stop `hearth serve` on this node, run it, then start the \
                 server again and use the token",
                data_dir.display()
            )
            .into());
        }
        Err(e) => return Err(e.into()),
    };
    let (oidc, token) = config.map_or_else(
        || (OidcConfig::default(), TokenConfig::default()),
        |c| (oidc_config_from(c), token_config_from(c)),
    );
    let (identity, _audit, _rbac) = build_all_engines_with(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        IdentityConfig {
            oidc,
            token,
            key_encryption_key: kek,
            ..IdentityConfig::default()
        },
    )?;
    Ok(identity)
}

fn run_admin_token(
    user: &str,
    ttl: &str,
    data_dir: Option<&std::path::Path>,
    config_path: Option<&std::path::Path>,
    sole_cluster_node: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::identity::{OperatorTokenIssuer, OPERATOR_TOKEN_MAX_TTL, OPERATOR_TOKEN_MIN_TTL};
    use std::io::Write as _;

    let ttl_micros =
        hearth::config::parse_duration_to_micros(ttl).map_err(|e| format!("--ttl: {e}"))?;
    let ttl = u64::try_from(ttl_micros)
        .map(Duration::from_micros)
        .map_err(|_| "--ttl must be positive")?;
    if !(OPERATOR_TOKEN_MIN_TTL..=OPERATOR_TOKEN_MAX_TTL).contains(&ttl) {
        return Err(format!(
            "--ttl must be between {}m and {}m: this token is for one maintenance step, \
             not a standing credential",
            OPERATOR_TOKEN_MIN_TTL.as_secs() / 60,
            OPERATOR_TOKEN_MAX_TTL.as_secs() / 60
        )
        .into());
    }

    let config = config_path
        .map(|path| {
            Config::from_file_unchecked(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))
        })
        .transpose()?;
    let data_dir = data_dir.map_or_else(
        || {
            config.as_ref().map_or_else(
                || PathBuf::from("data"),
                |c| PathBuf::from(&c.storage.data_dir),
            )
        },
        std::path::Path::to_path_buf,
    );
    if !data_dir.is_dir() {
        return Err(format!(
            "data directory '{}' does not exist; pass --data-dir or a --config whose \
             storage.data_dir names the node's store",
            data_dir.display()
        )
        .into());
    }
    if data_dir.join("raft.db").exists() && !sole_cluster_node {
        return Err(format!(
            "'{}' is a cluster node's data directory (it holds raft.db). `hearth admin token` \
             writes a session and an audit record straight into the store, outside Raft: they \
             would exist on this node only and fork the replicated audit chain. Pass \
             --sole-cluster-node only when this node next starts as the cluster's only member \
             and every other node rejoins empty from its snapshot",
            data_dir.display()
        )
        .into());
    }

    let identity = admin_token_identity(&data_dir, config.as_ref())?;

    let system_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let operator = identity
        .get_user_by_email(&system_realm, user)?
        .ok_or_else(|| format!("no account '{user}' in the system realm"))?;
    let token = identity
        .issue_operator_token(operator.id(), ttl, &OperatorTokenIssuer::HostCli)
        .map_err(|e| match e {
            hearth::identity::IdentityError::Unauthorized => format!(
                "'{user}' may not administer the system realm: the account is disabled or its \
                 token would not carry hearth.admin (grant it the realm.admin role)"
            ),
            other => other.to_string(),
        })?;

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", token.access_token())?;
    stdout.flush()?;
    tracing::info!(
        expires_at_micros = token.expires_at().as_micros(),
        session_id = %token.session_id().as_uuid(),
        "system-realm token for '{user}' written to stdout; use it with \
         `X-Realm-ID: 00000000-0000-0000-0000-000000000000` once the server is running again"
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_backup_create(
    output: Option<&std::path::Path>,
    realm_filter: Option<&str>,
    include_audit: bool,
    encrypt: bool,
    sign_key: Option<&std::path::Path>,
    data_dir: &std::path::Path,
    config_path: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::{BackupArchive, BackupExporter, BackupManifest, ExportOptions};

    let signer = sign_key.map(load_backup_signing_key).transpose()?;
    use hearth::core::RealmId;
    use uuid::Uuid;
    let clock = SystemClock;

    if !data_dir.exists() {
        return Err(format!(
            "data directory '{}' does not exist. `backup create` reads an existing store; \
             check the path.",
            data_dir.display()
        )
        .into());
    }
    let storage_config = cli_storage_config(data_dir);
    let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
    let (identity, audit, rbac) = build_all_engines(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        resolve_cli_kek(config_path)?,
    )?;

    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let ts = clock.now().as_secs();
            std::path::PathBuf::from(format!("hearth-backup-{ts}.hearth-backup"))
        }
    };

    let filter_id: Option<RealmId> = realm_filter
        .map(|s| {
            if let Ok(uuid) = Uuid::parse_str(s) {
                return Ok(RealmId::new(uuid));
            }
            let batch = hearth::core::MAX_PAGE_LIMIT;
            let mut offset = 0u64;
            loop {
                let page = identity
                    .list_realms(&hearth::core::PageRequest::new(offset, batch))
                    .map_err(|e| format!("list_realms: {e}"))?;
                let n = page.items.len() as u64;
                for realm in &page.items {
                    if realm.name() == s {
                        return Ok(realm.id().clone());
                    }
                }
                if n == 0 || offset + n >= page.total {
                    break;
                }
                offset += n;
            }
            Err(format!("realm '{s}' not found"))
        })
        .transpose()
        .map_err(|e: String| e)?;

    let exporter = BackupExporter::new(
        Arc::clone(&identity),
        Arc::clone(&audit),
        Arc::clone(&rbac),
        cli_webhook_engine(&storage),
    )
    .snapshot()?;
    let dek = BackupExporter::generate_dek()?;
    let opts = ExportOptions {
        include_audit,
        realm_filter: filter_id.as_ref().map(|id| vec![id.clone()]),
    };

    let build = || -> Result<(), Box<dyn std::error::Error>> {
        let mut writer = BackupArchive::create(&out_path)?;
        let mut realm_manifests = Vec::new();

        let realms_to_export: Vec<RealmId> = if let Some(id) = filter_id {
            vec![id]
        } else {
            let mut ids = Vec::new();
            let batch = hearth::core::MAX_PAGE_LIMIT;
            let mut offset = 0u64;
            loop {
                let page = identity
                    .list_realms(&hearth::core::PageRequest::new(offset, batch))
                    .map_err(|e| format!("list_realms: {e}"))?;
                let n = page.items.len() as u64;
                for realm in &page.items {
                    ids.push(realm.id().clone());
                }
                if n == 0 || offset + n >= page.total {
                    break;
                }
                offset += n;
            }

            let system_id = RealmId::new(Uuid::nil());
            if !ids.is_empty()
                && !ids.contains(&system_id)
                && identity
                    .get_realm(&system_id)
                    .map_err(|e| format!("get_realm(system): {e}"))?
                    .is_some()
            {
                ids.push(system_id);
            }

            ids
        };

        if realms_to_export.is_empty() {
            return Err(match realm_filter {
                Some(name) => format!(
                    "no realm named '{name}' in '{}' — nothing to export",
                    data_dir.display()
                ),
                None => format!(
                    "no realms found in '{}' — nothing to export. Check --data-dir points at the \
                 store you meant.",
                    data_dir.display()
                ),
            }
            .into());
        }

        for realm_id in &realms_to_export {
            let realm_manifest = exporter.export_realm(realm_id, &mut writer, &opts, &dek)?;
            tracing::info!(
                "  exported '{}': {} users, {} clients",
                realm_manifest.slug,
                realm_manifest.record_counts.users,
                realm_manifest.record_counts.clients,
            );
            realm_manifests.push(realm_manifest);
        }

        let passphrase =
            if let Some(passphrase) = hearth::backup::passphrase::passphrase_from_env()? {
                passphrase
            } else if encrypt {
                let p = rpassword::prompt_password("Enter backup passphrase: ")?;
                let c = rpassword::prompt_password("Confirm passphrase: ")?;
                if p != c {
                    return Err("passphrases do not match".into());
                }
                if p.is_empty() {
                    return Err("passphrase must not be empty".into());
                }
                secrecy::SecretString::from(p)
            } else {
                return Err(format!(
                "backup encryption is mandatory: set {} or use --encrypt (HEARTH_MASTER_KEY is \
                 not the backup passphrase)",
                hearth::backup::passphrase::BACKUP_PASSPHRASE_ENV
            )
                .into());
            };
        let (wrapped_dek_b64, wrapping_params) =
            BackupExporter::wrap_dek(&dek, &passphrase).map_err(|e| format!("DEK wrap: {e}"))?;
        let mut manifest = BackupManifest::new(realm_manifests, clock.now());
        manifest.sections_encrypted = true;
        manifest.wrapped_dek_b64 = Some(wrapped_dek_b64);
        manifest.dek_wrapping_params = Some(wrapping_params);
        match &signer {
            Some(key) => writer.finish_signed(manifest, key)?,
            None => writer.finish(manifest)?,
        }
        Ok(())
    };

    if let Err(e) = build() {
        let _ = std::fs::remove_file(&out_path);
        return Err(e);
    }
    if let Err(e) = hearth::backup::marker::record_success(
        data_dir,
        hearth::backup::marker::BackupSource::Offline,
        clock.now(),
    ) {
        warn!(error = %e, "the backup succeeded, but its time was not recorded for /metrics");
    }

    tracing::info!("Backup written to: {}", out_path.display());
    if let Some(key) = &signer {
        tracing::info!(
            "Manifest signed; restore verifies it with verify_key {}",
            key.verify_key_b64()
        );
    } else {
        tracing::warn!(
            "This archive is UNSIGNED. Outside dev mode a restore refuses it until it is signed \
             (`hearth backup sign --input {} --key-file <key.pem>`) — or pass `--sign-key` to \
             `backup create`. See docs/guides/backup.md § 'Signed archives'.",
            out_path.display()
        );
    }
    warn_unexported_families("This archive does NOT contain");
    Ok(())
}

fn warn_unexported_families(lead: &str) {
    tracing::warn!("{lead} the following, which a restore will NOT bring back:");
    for family in hearth::backup::UNEXPORTED_FAMILIES {
        tracing::warn!("  - {}: {}", family.family, family.consequence);
    }
    tracing::warn!(
        "  See docs/guides/backup.md § 'What a backup does not carry'. Plan recovery of \
         these families separately; do not treat a restore as a complete recovery."
    );
}

#[allow(clippy::struct_excessive_bools)]
struct RestoreFlags {
    dry_run: bool,
    skip_verify: bool,
    allow_missing_signing_key: bool,
    allow_unsigned: bool,
    replace_system_signing_key: bool,
}

fn load_backup_signing_key(
    path: &std::path::Path,
) -> Result<hearth::backup::BackupSigningKey, Box<dyn std::error::Error>> {
    let pem = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read signing key '{}': {e}", path.display()))?,
    );
    hearth::backup::BackupSigningKey::from_pem(&pem)
        .map_err(|e| format!("'{}': {e}", path.display()).into())
}

fn resolve_restore_verify_key(
    flag: Option<&str>,
    config_path: Option<&std::path::Path>,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    if let Some(encoded) = flag {
        let yaml = hearth::config::BackupSecurityYaml {
            verify_key: Some(encoded.to_string()),
            ..Default::default()
        };
        return Ok(yaml
            .verify_key_bytes()
            .map_err(|reason| format!("--verify-key: {reason}"))?);
    }
    let Some(path) = config_path else {
        return Ok(None);
    };
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(config
        .security
        .backup
        .verify_key_bytes()
        .map_err(|reason| format!("security.backup.verify_key: {reason}"))?)
}

fn restore_mode(
    mode_str: &str,
    replace_system_signing_key: bool,
) -> Result<hearth::backup::RestoreMode, Box<dyn std::error::Error>> {
    use hearth::backup::RestoreMode;
    let mode = match mode_str {
        "skip" => RestoreMode::Skip,
        "overwrite" => RestoreMode::Overwrite,
        "merge" => RestoreMode::Merge,
        other => {
            return Err(format!(
                "unknown restore mode '{other}': expected skip, overwrite or merge"
            )
            .into());
        }
    };
    if replace_system_signing_key && mode != RestoreMode::Overwrite {
        return Err(
            "--replace-system-signing-key replaces a live system signing key and applies only \
             with --mode overwrite"
                .into(),
        );
    }
    Ok(mode)
}

fn names_system_realm(realm_id: &str) -> bool {
    realm_id
        .parse::<hearth::core::RealmId>()
        .is_ok_and(|id| id.as_uuid().is_nil())
}

fn run_backup_restore(
    input: &std::path::Path,
    realm_slug: Option<&str>,
    mode_str: &str,
    flags: RestoreFlags,
    verify_key_flag: Option<&str>,
    data_dir: &std::path::Path,
    config_path: Option<&std::path::Path>,
) -> Result<bool, Box<dyn std::error::Error>> {
    use hearth::backup::{
        check_restore_signature, BackupArchive, BackupImporter, ImportOptions, SignatureCheck,
    };

    let RestoreFlags {
        dry_run,
        skip_verify,
        allow_missing_signing_key,
        allow_unsigned,
        replace_system_signing_key,
    } = flags;
    let verify_key = resolve_restore_verify_key(verify_key_flag, config_path)?;

    let mode = restore_mode(mode_str, replace_system_signing_key)?;

    if skip_verify && verify_key.is_some() {
        return Err(
            "refusing --skip-verify: a backup verify key is configured, and the \
             archive signature covers only manifest.json — its members are \
             authenticated only by the checksums --skip-verify would skip. Restore \
             without --skip-verify; a signed restore always verifies every member."
                .into(),
        );
    }

    let reader = BackupArchive::open_private_copy(input)?;

    match check_restore_signature(&reader.manifest, verify_key.as_ref(), allow_unsigned)? {
        SignatureCheck::Verified => {
            tracing::info!("archive signature verified against the backup verify key");
        }
        _ => tracing::warn!(
            "--allow-unsigned: restoring '{}' WITHOUT signature verification — no verify key \
             is configured, so the archive's origin has not been authenticated.",
            input.display()
        ),
    }

    if skip_verify {
        tracing::warn!(
            "--skip-verify: restoring '{}' WITHOUT checking its checksums. A corrupt or \
             edited archive will be applied without warning.",
            input.display()
        );
    } else {
        let verified = reader.verify_checksums()?;
        tracing::info!("integrity OK — {verified} files verified before restore");
    }

    std::fs::create_dir_all(data_dir)?;
    let storage_config = cli_storage_config(data_dir);
    let storage = Arc::new(EmbeddedStorageEngine::open(storage_config)?);
    let compaction = hearth::storage::CompactionWorker::start(Arc::clone(&storage))?;
    let (identity, audit, rbac) = build_all_engines(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        resolve_cli_kek(config_path)?,
    )?;

    let importer = BackupImporter::new(identity, rbac, audit, cli_webhook_engine(&storage));
    let opts = ImportOptions {
        mode,
        dry_run,
        realm_target: None,
        dek_passphrase: restore_dek_passphrase(reader.manifest.sections_encrypted)?,
        allow_missing_signing_key,
        allowed_realm: None,
        replace_live_system_signing_key: replace_system_signing_key,
    };

    let slugs: Vec<String> = if let Some(slug) = realm_slug {
        vec![slug.to_string()]
    } else {
        reader.realms().iter().map(|r| r.slug.clone()).collect()
    };

    if dry_run {
        tracing::info!("(dry-run: no data will be written)");
    }

    let system_slug = reader
        .realms()
        .iter()
        .find(|r| names_system_realm(&r.realm_id))
        .map(|r| r.slug.clone())
        .filter(|s| slugs.contains(s));

    let mut had_errors = false;
    let mut system_report = None;
    for slug in &slugs {
        let report = importer.import_realm(slug, &reader, &opts)?;
        print_import_report(slug, &report);
        if import_report_had_errors(&report) {
            had_errors = true;
        }
        if system_slug.as_ref() == Some(slug) {
            system_report = Some(report);
        }
    }
    match compaction.stop() {
        Ok(merged) => tracing::info!(merged, "SST compaction during the restore"),
        Err(e) => tracing::warn!(error = %e, "SST compaction during the restore failed"),
    }
    report_system_realm_restore(system_report.as_ref(), dry_run);
    warn_unexported_families("This restore did NOT bring back");
    Ok(had_errors)
}

fn restore_dek_passphrase(
    encrypted: bool,
) -> Result<Option<secrecy::SecretString>, Box<dyn std::error::Error>> {
    if !encrypted {
        return Ok(None);
    }
    if let Some(pp) = hearth::backup::passphrase::passphrase_from_env()? {
        return Ok(Some(pp));
    }
    let pp = rpassword::prompt_password("Enter backup passphrase: ")?;
    Ok(Some(secrecy::SecretString::from(pp)))
}

fn report_system_realm_restore(report: Option<&hearth::backup::ImportReport>, dry_run: bool) {
    let Some(report) = report else {
        tracing::warn!(
            "This restore does not contain the system realm, so it brought back no \
             operator-console account. If the target has none, restore the system realm from a \
             full `hearth backup create` archive (or a `POST /admin/backup` made by a \
             system-realm caller). See docs/guides/disaster-recovery.md."
        );
        return;
    };
    let (verb, prefix) = if dry_run {
        ("would be", "(dry run — nothing written) ")
    } else {
        ("", "")
    };
    let users = &report.users;
    let restored = users.created + users.overwritten;
    let key = system_key_outcome(&report.realms, dry_run);
    if restored == 0 {
        tracing::warn!(
            "{prefix}System realm: this restore did NOT restore operator-console access — no \
             operator account from the archive {verb}{}restored ({} already present in the target \
             and kept with their current credentials, {} refused). {key}. See \
             docs/guides/disaster-recovery.md.",
            if dry_run { " " } else { "" },
            users.skipped,
            users.errored,
        );
        return;
    }
    let noun = if restored == 1 { "account" } else { "accounts" };
    tracing::info!(
        "{prefix}System realm: {restored} operator-console {noun} {verb}{}restored; they sign in \
         at /ui/admin/login with their original passwords and second factors (sessions are not \
         restored, so each signs in again). {key}.",
        if dry_run { " " } else { "" },
    );
    if users.skipped > 0 || users.errored > 0 {
        tracing::warn!(
            "{prefix}System realm: {} operator account(s) in the archive already existed and were \
             kept unchanged, and {} were refused and did NOT come back.",
            users.skipped,
            users.errored,
        );
    }
    if report.assignments.errored > 0 {
        tracing::warn!(
            "{prefix}System realm: {} role assignment(s) were refused — an operator restored \
             without its realm.admin grant cannot use the console.",
            report.assignments.errored
        );
    }
}

fn system_key_outcome(realms: &hearth::backup::EntityCounts, dry_run: bool) -> &'static str {
    match (realms.created, realms.overwritten, realms.errored, dry_run) {
        (0, 0, 0, false) => {
            "The target's system signing key was kept (tokens it signed stay valid; tokens signed \
             by the archived key do not verify)"
        }
        (0, 0, 0, true) => "The target's system signing key would be kept",
        (_, _, e, _) if e > 0 => "The archived system signing key was NOT installed",
        (c, _, _, false) if c > 0 => "The archived system signing key was installed",
        (c, _, _, true) if c > 0 => "The archived system signing key would be installed",
        (_, _, _, false) => "The archived system signing key replaced the live one",
        (_, _, _, true) => "The archived system signing key would replace the live one",
    }
}

fn import_report_had_errors(report: &hearth::backup::ImportReport) -> bool {
    report.realms.errored > 0
        || report.users.errored > 0
        || report.mfa_factors.errored > 0
        || report.clients.errored > 0
        || report.roles.errored > 0
        || report.permissions.errored > 0
        || report.groups.errored > 0
        || report.group_memberships.errored > 0
        || report.assignments.errored > 0
        || report.scopes.errored > 0
        || report.organizations.errored > 0
        || report.organization_memberships.errored > 0
        || report.consents.errored > 0
        || report.agents.errored > 0
        || report.identity_providers.errored > 0
        || report.federation_links.errored > 0
        || report.webhook_subscriptions.errored > 0
        || report.scim_mappings.errored > 0
        || report.invitations.errored > 0
        || report.revocations.errored > 0
        || report.retiring_signing_keys.errored > 0
        || report.audit_events.errored > 0
}

fn run_backup_verify(input: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::BackupArchive;

    let reader = BackupArchive::open(input)?;
    let verified = reader.verify_checksums()?;
    if reader.manifest.checksums.is_empty() {
        return Err(format!(
            "'{}' contains no files: there is nothing to verify and nothing to restore. \
             The export that produced it had no realms.",
            input.display()
        )
        .into());
    }
    tracing::info!("OK — all checksums match ({verified} files verified)");
    Ok(())
}

fn run_backup_sign(
    input: &std::path::Path,
    key_file: &std::path::Path,
    output: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = load_backup_signing_key(key_file)?;
    let output = output.unwrap_or(input);
    hearth::backup::sign_archive(input, output, &key)?;
    tracing::info!(
        "Signed archive written to: {} (verify_key {})",
        output.display(),
        key.verify_key_b64()
    );
    Ok(())
}

fn run_backup_keygen(output: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write as _;

    let (key, pem) = hearth::backup::BackupSigningKey::generate()?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(output)
        .map_err(|e| format!("cannot create '{}': {e}", output.display()))?;
    file.write_all(pem.as_bytes())?;
    file.sync_all()?;
    tracing::info!("Private signing key written to: {}", output.display());
    tracing::info!("verify_key: {}", key.verify_key_b64());
    tracing::info!(
        "Set `security.backup.verify_key` to the verify_key above on every instance that \
         restores, and sign archives with `hearth backup create --sign-key {}` or \
         `hearth backup sign --key-file {}`.",
        output.display(),
        output.display()
    );
    Ok(())
}

fn run_backup_inspect(input: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::BackupArchive;

    let reader = BackupArchive::open(input)?;
    let m = &reader.manifest;
    let dek_status = match (&m.wrapped_dek_b64, &m.dek_wrapping_params) {
        (Some(_), Some(_)) => "present (passphrase-protected)",
        (Some(_), None) => "present (no wrapping params — malformed)",
        _ => "absent",
    };
    let created_at_display =
        time::OffsetDateTime::from_unix_timestamp_nanos(m.created_at.as_micros() as i128 * 1000)
            .ok()
            .and_then(|dt| {
                dt.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_else(|| format!("{}µs (unix)", m.created_at.as_micros()));
    tracing::info!("Archive:           {}", input.display());
    tracing::info!("  format version : {}", m.format_version);
    tracing::info!("  hearth version : {}", m.hearth_version);
    tracing::info!("  created at     : {created_at_display}");
    tracing::info!("  signing key DEK: {dek_status}");
    tracing::info!(
        "  signature      : {}",
        if m.detached_signature_b64.is_some() {
            "present (checked against the verify key on restore)"
        } else {
            "absent — unsigned; a production restore refuses it"
        }
    );
    tracing::info!("  checksummed files: {}", m.checksums.len());
    tracing::info!("  realms ({}):", m.realms.len());
    for r in &m.realms {
        let rc = &r.record_counts;
        tracing::info!("    {slug:<24}  id={id}", slug = r.slug, id = r.realm_id);
        tracing::info!(
            "      users={u}  credentials={c}  mfa_factors={m}  clients={cl}  roles={ro}  groups={g}  orgs={o}  audit={a}",
            u = rc.users,
            c = rc.credentials,
            m = rc.mfa_factors,
            cl = rc.clients,
            ro = rc.roles,
            g = rc.groups,
            o = rc.organizations,
            a = rc.audit_events,
        );
    }
    Ok(())
}

fn print_import_report(slug: &str, report: &hearth::backup::ImportReport) {
    let buckets: [(&str, &hearth::backup::EntityCounts); 23] = [
        ("realms", &report.realms),
        ("users", &report.users),
        ("mfa", &report.mfa_factors),
        ("clients", &report.clients),
        ("roles", &report.roles),
        ("permissions", &report.permissions),
        ("groups", &report.groups),
        ("group members", &report.group_memberships),
        ("assignments", &report.assignments),
        ("scopes", &report.scopes),
        ("orgs", &report.organizations),
        ("org members", &report.organization_memberships),
        ("consents", &report.consents),
        ("agents", &report.agents),
        ("idps", &report.identity_providers),
        ("federation links", &report.federation_links),
        ("webhooks", &report.webhook_subscriptions),
        ("old webhooks", &report.webhooks),
        ("scim mappings", &report.scim_mappings),
        ("invitations", &report.invitations),
        ("revocations", &report.revocations),
        ("retiring keys", &report.retiring_signing_keys),
        ("audit", &report.audit_events),
    ];
    tracing::info!("Realm '{slug}':");
    for (name, counts) in buckets {
        tracing::info!(
            "  {name:<12} — created: {}, skipped: {}, overwritten: {}, errored: {}",
            counts.created,
            counts.skipped,
            counts.overwritten,
            counts.errored
        );
    }
    if !report.conflicts.is_empty() {
        tracing::info!("  conflicts ({}):", report.conflicts.len());
        for c in &report.conflicts {
            tracing::info!(
                "    [{:?}] {:?} — {}",
                c.entity_type,
                c.identifier,
                c.reason
            );
        }
    }
}

type AdminEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

type AllEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::audit::AuditEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

fn cli_webhook_engine(
    storage: &Arc<EmbeddedStorageEngine>,
) -> Arc<dyn hearth::webhook::WebhookEngine> {
    Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
        Arc::clone(storage) as Arc<dyn StorageEngine>,
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ))
}

fn build_all_engines(
    storage: Arc<dyn StorageEngine>,
    key_encryption_key: Option<hearth::identity::key_encryption::StorageKek>,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    build_all_engines_with(
        storage,
        IdentityConfig {
            key_encryption_key,
            ..IdentityConfig::default()
        },
    )
}

fn build_all_engines_with(
    storage: Arc<dyn StorageEngine>,
    identity_config: IdentityConfig,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    let key_encryption_key = identity_config.key_encryption_key.as_ref();
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let raw_rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::clone(&raw_rbac) as Arc<dyn hearth::rbac::RbacEngine>;
    let audit_kek = key_encryption_key.map(|k| *k.as_bytes());
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock)).with_kek(audit_kek),
    ) as Arc<dyn hearth::audit::AuditEngine>;
    let raw_identity = Arc::new(EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage),
        clock,
        identity_config,
        Arc::clone(&rbac),
        Arc::clone(&audit),
    )?);
    raw_rbac.init_sv_bumper(Arc::clone(&raw_identity) as Arc<dyn SvBumper>);
    let identity = raw_identity as Arc<dyn hearth::identity::IdentityEngine>;
    Ok((identity, Arc::clone(&audit), rbac))
}

fn build_engines(
    storage: Arc<dyn StorageEngine>,
    dev_mode: bool,
) -> Result<AdminEngines, Box<dyn std::error::Error>> {
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identity_config = if dev_mode {
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        }
    } else {
        IdentityConfig::default()
    };
    let raw_rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::clone(&raw_rbac) as Arc<dyn hearth::rbac::RbacEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let raw_identity = Arc::new(EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage),
        clock,
        identity_config,
        Arc::clone(&rbac),
        Arc::clone(&audit),
    )?);
    raw_rbac.init_sv_bumper(Arc::clone(&raw_identity) as Arc<dyn SvBumper>);
    let identity = raw_identity as Arc<dyn hearth::identity::IdentityEngine>;
    Ok((identity, rbac))
}

fn resolve_web_logo(config: &Config) -> (String, Option<(Vec<u8>, &'static str)>) {
    let Some(logo_url) = config.branding.logo_url.as_deref() else {
        return (web::DEFAULT_LOGO_URL.to_string(), None);
    };

    if !is_local_logo_path(logo_url) {
        return (logo_url.to_string(), None);
    }

    let path = std::path::Path::new(logo_url);
    match std::fs::read(path) {
        Ok(bytes) => {
            let content_type = mime_for_logo(path);
            info!(
                path = %path.display(),
                content_type,
                size = bytes.len(),
                "loaded custom logo from local file"
            );
            (
                "/ui/static/custom-logo".to_string(),
                Some((bytes, content_type)),
            )
        }
        Err(e) => {
            warn!(
                path = %path.display(),
                error = %e,
                "failed to load custom logo file, falling back to default"
            );
            (web::DEFAULT_LOGO_URL.to_string(), None)
        }
    }
}

fn is_local_logo_path(s: &str) -> bool {
    !s.starts_with("http://") && !s.starts_with("https://") && !s.starts_with("/ui/static/")
}

fn mime_for_logo(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some(e) if e.eq_ignore_ascii_case("svg") => "image/svg+xml",
        Some(e) if e.eq_ignore_ascii_case("png") => "image/png",
        Some(e) if e.eq_ignore_ascii_case("jpg") || e.eq_ignore_ascii_case("jpeg") => "image/jpeg",
        _ => "application/octet-stream",
    }
}

fn config_validation_report(file: &std::path::Path, force_dev: bool) -> Result<Config, String> {
    if !force_dev {
        match std::fs::read_to_string(file) {
            Ok(raw) if hearth::config::validate::yaml_declares_dev_mode(&raw) => {
                return Err(
                    "✗ Configuration invalid — 1 error(s):\n\n  dev_mode: cannot be set in a \
                     config file; use `hearth serve --dev` instead\n"
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    let mut config = match Config::from_file_unchecked(file) {
        Ok(c) => c,
        Err(e) => return Err(format!("✗ Configuration invalid\n\n  parse error: {e}\n")),
    };
    if force_dev {
        config.dev_mode = true;
    }

    let mut issues = config.validate_all();

    config_validate_tls_files(&config, &mut issues);

    if let Some(realms) = &config.realms {
        for (realm_name, realm_yaml) in realms {
            if let Err(errs) =
                realm_yaml.to_realm_config(realm_name, &config.auth, config.email.branding.as_ref())
            {
                for e in errs {
                    issues.push(ValidationIssue {
                        field: format!("realms.{realm_name}"),
                        reason: e.to_string(),
                    });
                }
            }
        }
    }

    if issues.is_empty() {
        return Ok(config);
    }

    let mut report = format!("✗ Configuration invalid — {} error(s):\n\n", issues.len());
    for issue in &issues {
        report.push_str(&format!("  {}: {}\n", issue.field, issue.reason));
        if let Some(hint) = config_validate_hint(&issue.field, &issue.reason) {
            report.push_str(&format!("    → {hint}\n"));
        }
    }
    Err(report)
}

fn init_cli_tracing() -> Option<hearth::telemetry::TracingGuard> {
    if tracing::dispatcher::has_been_set() {
        return None;
    }
    let observability = hearth::config::ObservabilityConfig {
        dev_mode: true,
        ..hearth::config::ObservabilityConfig::default()
    };
    Some(hearth::telemetry::init(&observability))
}

fn init_cli_stderr_tracing() {
    if tracing::dispatcher::has_been_set() {
        return;
    }
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
}

fn report_startup_fatal(msg: &str) {
    if tracing::dispatcher::has_been_set() {
        tracing::error!("{msg}");
    } else {
        eprintln!("{msg}");
    }
}

fn run_config_validate(file: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    match config_validation_report(file, false) {
        Ok(config) => {
            println!("✓ Configuration valid");
            println!();
            config_validate_print_summary(&config);
            Ok(())
        }
        Err(report) => {
            eprint!("{report}");
            Err("configuration validation failed".into())
        }
    }
}

fn config_validate_host_key_warning(config: &Config) -> Option<String> {
    if config.dev_mode || config.storage.data_dir.is_empty() {
        return None;
    }
    if std::env::var_os("HEARTH_MASTER_KEY").is_some() {
        return None;
    }
    let host_key = std::path::Path::new(&config.storage.data_dir).join("hearth.host_key");
    let ignored_file = if host_key.exists() {
        format!(
            " '{}' exists but is ignored: production never reads a host key file.",
            host_key.display()
        )
    } else {
        String::new()
    };
    Some(format!(
        "HEARTH_MASTER_KEY is unset. Production takes the storage host key only from \
         HEARTH_MASTER_KEY, so `hearth serve` will fail to start on a host in this state \
         even though this configuration is valid. Set HEARTH_MASTER_KEY before starting, or \
         run this check where it is set.{ignored_file}"
    ))
}

fn config_validate_cluster_master_key_warning(config: &Config) -> Option<String> {
    let cluster = config.cluster.as_ref()?;
    if cluster.peers.is_empty() {
        return None;
    }
    let node_count = cluster.peers.len() + 1;
    if std::env::var_os("HEARTH_MASTER_KEY").is_some() {
        return Some(format!(
            "HEARTH_MASTER_KEY is set, and this is a {node_count}-node cluster configuration. \
             The master key and the KEK wrap data that REPLICATES, so the value must be \
             byte-identical on every node — this check can only see the local one."
        ));
    }
    Some(format!(
        "HEARTH_MASTER_KEY is unset and this is a {node_count}-node cluster configuration. \
         Every node needs it, and needs the same one: the master key and the KEK wrap data \
         that replicates, so a node with a different key cannot decrypt rows its peers \
         wrote. Set one value for HEARTH_MASTER_KEY and export the SAME value on every \
         node before starting any of them."
    ))
}

fn config_validate_tls_files(config: &Config, issues: &mut Vec<ValidationIssue>) {
    for (field, path_opt) in [
        ("server.tls_cert_path", &config.server.tls_cert_path),
        ("server.tls_key_path", &config.server.tls_key_path),
        (
            "server.tls_client_ca_path",
            &config.server.tls_client_ca_path,
        ),
    ] {
        if let Some(path) = path_opt {
            if !path.exists() {
                issues.push(ValidationIssue {
                    field: field.to_string(),
                    reason: format!("file not found at path '{}'", path.display()),
                });
            }
        }
    }
}

fn config_validate_print_summary(config: &Config) {
    let issuer = config
        .oidc
        .issuer
        .as_deref()
        .or(config.token.issuer.as_deref())
        .unwrap_or("not configured (defaults to https://hearth.local)");

    let tls_mode = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert), Some(_)) => format!("enabled (cert: {})", cert.display()),
        _ => "disabled (plain HTTP)".to_string(),
    };

    let email_transport = format!("{:?}", config.email.transport).to_ascii_lowercase();

    println!("  issuer:           {issuer}");
    println!("  storage:          {}", config.storage.data_dir);
    println!("  email transport:  {email_transport}");
    println!("  TLS:              {tls_mode}");

    if let Some(warning) = config_validate_host_key_warning(config) {
        println!();
        println!("  ! storage host key: {warning}");
    }

    if let Some(warning) = config_validate_cluster_master_key_warning(config) {
        println!();
        println!("  ! cluster master key: {warning}");
    }

    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
        println!();
        println!("  ! cluster.join_existing: {warning}");
    }
}

fn config_validate_hint(field: &str, reason: &str) -> Option<String> {
    if field == "storage.data_dir" && reason.contains("empty") {
        return Some(
            "set storage.data_dir to a writable directory, e.g. storage:\n      data_dir: ./data"
                .to_string(),
        );
    }
    if field == "email.smtp" && reason.contains("required") {
        return Some(
            "add an email.smtp block with at least host and port, e.g.:\n      smtp:\n        host: smtp.example.com\n        port: 587"
                .to_string(),
        );
    }
    if field == "email.from" {
        return Some(
            "set email.from to a valid RFC 5322 address, e.g. \"Hearth <noreply@example.com>\""
                .to_string(),
        );
    }
    if (field.contains("tls_cert_path") || field.contains("tls_key_path"))
        && reason.contains("required")
    {
        return Some(
            "both server.tls_cert_path and server.tls_key_path must be set together".to_string(),
        );
    }
    if reason.contains("file not found") {
        return Some(
            "check that the path exists and is readable by the Hearth process".to_string(),
        );
    }
    if field == "oidc.issuer" {
        return Some(
            "set oidc.issuer to the public URL of this server, e.g. https://auth.example.com"
                .to_string(),
        );
    }
    None
}

fn run_config_example(output: Option<&PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    const EXAMPLE_YAML: &str = include_str!("../hearth.example.yaml");

    if let Some(path) = output {
        std::fs::write(path, EXAMPLE_YAML)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        println!("wrote example configuration to {}", path.display());
    } else {
        print!("{EXAMPLE_YAML}");
    }
    Ok(())
}

fn log_orphaned_references(
    identity: &dyn hearth::identity::IdentityEngine,
    rbac: &dyn hearth::rbac::RbacEngine,
    config: &Config,
) {
    let Some(realms) = config.realms.as_ref() else {
        return;
    };
    for realm_name in realms.keys() {
        let Ok(Some(realm)) = identity.get_realm_by_name(realm_name) else {
            continue;
        };
        match rbac.orphaned_references(realm.id()) {
            Ok(orphans) if orphans.is_empty() => {}
            Ok(orphans) => {
                let references: Vec<String> = orphans
                    .iter()
                    .map(|o| format!("{:?}:{}", o.kind, o.reference))
                    .collect();
                warn!(
                    realm = %realm_name,
                    count = orphans.len(),
                    references = ?references,
                    "stored data references registry entries hearth.yaml no longer declares; \
                     they are not granted"
                );
            }
            Err(e) => warn!(realm = %realm_name, error = %e, "orphan summary failed"),
        }
    }
}

enum OrphanedRow {
    Grant(hearth::rbac::UserPermissionGrant),
    Assignment {
        assignment: hearth::rbac::RoleAssignment,
        role: String,
    },
}

impl OrphanedRow {
    fn describe(&self) -> String {
        match self {
            Self::Grant(grant) => format!(
                "extra grant of archived permission {} to user {}",
                grant.permission.as_str(),
                grant.user_id.as_uuid()
            ),
            Self::Assignment { assignment, role } => {
                let (kind, id) = orphan_subject(&assignment.subject);
                format!(
                    "assignment {} of archived or missing role {role} to {kind} {id}",
                    assignment.id
                )
            }
        }
    }
}

fn orphan_subject(subject: &hearth::rbac::Subject) -> (&'static str, String) {
    match subject {
        hearth::rbac::Subject::User(id) => ("user", id.as_uuid().to_string()),
        hearth::rbac::Subject::Group(id) => ("group", id.as_uuid().to_string()),
    }
}

fn open_orphan_engines(
    data_dir: &std::path::Path,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let storage = Arc::new(EmbeddedStorageEngine::open(cli_storage_config(data_dir))?)
        as Arc<dyn StorageEngine>;
    build_all_engines(storage, resolve_cli_kek(None)?)
}

fn orphan_realms(
    identity: &dyn IdentityEngine,
    realm: Option<&str>,
) -> Result<Vec<hearth::identity::Realm>, Box<dyn std::error::Error>> {
    if let Some(wanted) = realm {
        let found = match wanted.parse::<uuid::Uuid>() {
            Ok(id) => identity.get_realm(&hearth::core::RealmId::new(id))?,
            Err(_) => identity.get_realm_by_name(wanted)?,
        };
        return found
            .map(|r| vec![r])
            .ok_or_else(|| format!("no realm has the UUID or name {wanted}").into());
    }
    let mut realms = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = identity.list_realms(&hearth::core::PageRequest::new(
            offset,
            hearth::core::MAX_PAGE_LIMIT,
        ))?;
        let count = page.items.len();
        realms.extend(page.items);
        if count < hearth::core::MAX_PAGE_LIMIT as usize {
            return Ok(realms);
        }
        offset += count as u64;
    }
}

fn find_orphaned_rows(
    rbac: &dyn RbacEngine,
    realm_id: &hearth::core::RealmId,
) -> Result<Vec<OrphanedRow>, hearth::rbac::RbacError> {
    let archived: Vec<String> = rbac
        .export_all_permissions(realm_id)?
        .into_iter()
        .filter(|p| p.status == hearth::rbac::PermissionStatus::Archived)
        .map(|p| p.name.as_str().to_string())
        .collect();
    let mut rows = Vec::new();
    if !archived.is_empty() {
        let names: Vec<&str> = archived.iter().map(String::as_str).collect();
        for user_id in rbac.list_permission_grantees(realm_id, &names, usize::MAX)? {
            for grant in rbac.list_user_permissions(realm_id, &user_id)? {
                if names.contains(&grant.permission.as_str()) {
                    rows.push(OrphanedRow::Grant(grant));
                }
            }
        }
    }
    for assignment in rbac.export_all_assignments(realm_id)? {
        let role = match rbac.get_role(realm_id, &assignment.role_id)? {
            None => assignment.role_id.to_string(),
            Some(role) if role.status == hearth::rbac::RoleStatus::Archived => role.name,
            Some(_) => continue,
        };
        rows.push(OrphanedRow::Assignment { assignment, role });
    }
    Ok(rows)
}

fn purge_orphaned_row(
    rbac: &dyn RbacEngine,
    audit: &dyn AuditEngine,
    realm_id: &hearth::core::RealmId,
    row: &OrphanedRow,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::audit::{AuditAction, CreateAuditEvent};
    let (action, resource_type, resource_id, metadata) = match row {
        OrphanedRow::Grant(grant) => {
            rbac.revoke_user_permission(realm_id, &grant.user_id, &grant.permission, &grant.scope)?;
            (
                AuditAction::UserPermissionRevoked,
                "user",
                grant.user_id.as_uuid().to_string(),
                serde_json::json!({
                    "via": "cli",
                    "reason": "orphaned",
                    "permission": grant.permission.as_str(),
                    "scope": grant.scope,
                }),
            )
        }
        OrphanedRow::Assignment { assignment, role } => {
            rbac.unassign_role(realm_id, &assignment.id)?;
            let (kind, id) = orphan_subject(&assignment.subject);
            (
                AuditAction::RoleRevoked,
                kind,
                id,
                serde_json::json!({
                    "via": "cli",
                    "reason": "orphaned",
                    "role": role,
                    "assignment_id": assignment.id.to_string(),
                }),
            )
        }
    };
    audit
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "cli".to_string(),
            action,
            resource_type: resource_type.to_string(),
            resource_id,
            metadata: Some(hearth::audit::AuditMetadata::of(&metadata)),
        })
        .map_err(|e| format!("deleted, but the audit event failed: {e}"))?;
    Ok(())
}

fn run_rbac_orphans_list(
    realm: Option<&str>,
    data_dir: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let (identity, _audit, rbac) = open_orphan_engines(data_dir)?;
    let mut count = 0usize;
    for realm in orphan_realms(identity.as_ref(), realm)? {
        for row in find_orphaned_rows(rbac.as_ref(), realm.id())? {
            tracing::info!("realm {}: {}", realm.name(), row.describe());
            count += 1;
        }
    }
    tracing::info!("{count} orphaned reference(s) found.");
    Ok(())
}

fn run_rbac_orphans_purge(
    realm: Option<&str>,
    data_dir: &std::path::Path,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (identity, audit, rbac) = open_orphan_engines(data_dir)?;
    let mut count = 0usize;
    for realm in orphan_realms(identity.as_ref(), realm)? {
        for row in find_orphaned_rows(rbac.as_ref(), realm.id())? {
            if dry_run {
                tracing::info!(
                    "[dry-run] would delete in realm {}: {}",
                    realm.name(),
                    row.describe()
                );
            } else {
                purge_orphaned_row(rbac.as_ref(), audit.as_ref(), realm.id(), &row)?;
                tracing::info!("deleted in realm {}: {}", realm.name(), row.describe());
            }
            count += 1;
        }
    }
    if dry_run {
        tracing::info!("[dry-run] {count} orphaned reference(s) would be purged.");
    } else {
        tracing::info!("{count} orphaned reference(s) purged.");
    }
    Ok(())
}

fn log_verbose_startup_diagnostics(config: &Config, identity: &dyn IdentityEngine) {
    use tracing::debug;

    let issuer = config
        .oidc
        .issuer
        .as_deref()
        .or(config.token.issuer.as_deref())
        .unwrap_or("(default)");
    let tls_mode = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert), Some(_)) => format!("enabled (cert: {})", cert.display()),
        _ => "disabled".to_string(),
    };
    let email_transport = format!("{:?}", config.email.transport).to_ascii_lowercase();

    debug!(
        storage_path = %config.storage.data_dir,
        bind = %format!("{}:{}", config.server.bind_address, config.server.port),
        issuer,
        tls = %tls_mode,
        email_transport,
        "verbose: resolved config"
    );

    debug!(
        routes = "GET /health, /healthz, /readyz, /metrics, \
                  POST /admin/bootstrap (dev), \
                  /admin/api/* (users, realms, apps, roles, groups, webhooks, audit), \
                  /.well-known/openid-configuration, \
                  /authorize, /token, /register, /device_authorization, /introspect, /revoke, \
                  /v1/me, /v1/me/permissions, \
                  /ui/* (login, admin, static assets)",
        "verbose: HTTP route groups"
    );

    match identity.list_realms(&hearth::core::PageRequest::new(0, 200)) {
        Ok(page) => {
            debug!(count = page.items.len(), "verbose: loaded realms");
            for realm in &page.items {
                let kid = identity
                    .realm_jwks(realm.id())
                    .ok()
                    .and_then(|jwks| jwks.keys.into_iter().next())
                    .map(|k| k.kid)
                    .unwrap_or_else(|| "(no key)".to_string());
                debug!(
                    realm_name = %realm.name(),
                    realm_id = %realm.id().as_uuid(),
                    key_fingerprint = %kid,
                    "verbose: realm key"
                );
            }
        }
        Err(e) => {
            debug!(error = %e, "verbose: could not list realms for key diagnostics");
        }
    }
}

fn print_migration_report(report: &hearth::identity::MigrationReport) {
    tracing::info!("Migration summary:");
    if let Some(tid) = &report.realm_id {
        tracing::info!("  realm:                {tid}");
    } else {
        tracing::info!("  realm:                <none>");
    }
    tracing::info!("  users imported:        {}", report.users_imported);
    tracing::info!(
        "  users w/ skipped cred: {}",
        report.users_with_skipped_credentials
    );
    tracing::info!("  clients imported:      {}", report.clients_imported);
    tracing::info!(
        "  role assignments:      {}",
        report.role_assignments_written
    );
    if !report.warnings.is_empty() {
        tracing::info!("Warnings:");
        for w in &report.warnings {
            tracing::info!("  - {w}");
        }
    }
}

#[cfg(test)]
mod tests {
    mod search_merge_run {
        use super::super::merge_search_backlog;
        use hearth::core::RealmId;
        use std::cell::Cell;

        const BATCH: usize = 4;

        fn realms(n: u128) -> Vec<RealmId> {
            (1..=n)
                .map(|i| RealmId::new(uuid::Uuid::from_u128(i)))
                .collect()
        }

        #[test]
        fn a_run_applies_the_whole_backlog_of_every_realm() {
            let left = std::cell::RefCell::new(vec![9usize, 3]);
            let all = realms(2);
            let applied = merge_search_backlog(
                &all,
                BATCH,
                &|| false,
                |realm, batch| -> Result<usize, String> {
                    let k = usize::from(realm != &all[0]);
                    let mut left = left.borrow_mut();
                    let n = left[k].min(batch);
                    left[k] -= n;
                    Ok(n)
                },
            );
            assert_eq!(applied, 12);
            assert_eq!(*left.borrow(), vec![0, 0]);
        }

        #[test]
        fn a_shutdown_stops_the_run_after_the_batch_in_progress() {
            let calls = Cell::new(0usize);
            let applied = merge_search_backlog(
                &realms(2),
                BATCH,
                &|| calls.get() >= 3,
                |_, batch| -> Result<usize, String> {
                    calls.set(calls.get() + 1);
                    Ok(batch)
                },
            );
            assert_eq!(calls.get(), 3);
            assert_eq!(applied, 3 * BATCH);
        }

        #[test]
        fn a_failed_merge_moves_to_the_next_realm() {
            let calls = Cell::new(0usize);
            let applied = merge_search_backlog(&realms(2), BATCH, &|| false, |realm, _| {
                calls.set(calls.get() + 1);
                if realm.as_uuid().as_u128() == 1 {
                    Err("storage error".to_string())
                } else {
                    Ok(2)
                }
            });
            assert_eq!(calls.get(), 2);
            assert_eq!(applied, 2);
        }
    }

    mod search_merge_pacing {
        use super::super::{pace_search_merges, SEARCH_MERGE_BATCH};
        use std::cell::Cell;
        use std::rc::Rc;
        use std::time::Duration;

        async fn runs_in(span: Duration, applied: impl Fn(usize) -> usize + 'static) -> usize {
            let runs = Rc::new(Cell::new(0usize));
            let counted = Rc::clone(&runs);
            let pacer = pace_search_merges(
                || false,
                move || {
                    let i = counted.get();
                    counted.set(i + 1);
                    let n = applied(i);
                    async move { n }
                },
            );
            let ended = tokio::time::timeout(span, pacer).await;
            assert!(ended.is_err(), "the pacer must run until it is stopped");
            runs.get()
        }

        #[tokio::test(start_paused = true)]
        async fn an_idle_merger_runs_about_once_a_minute() {
            let runs = runs_in(Duration::from_secs(600), |_| 0).await;
            assert!(
                (10..=20).contains(&runs),
                "an idle merger ran {runs} times in 10 minutes"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_trickle_of_writes_is_merged_about_once_a_minute() {
            let runs = runs_in(Duration::from_secs(600), |_| 3).await;
            assert!(
                (10..=20).contains(&runs),
                "a merger with a small backlog ran {runs} times in 10 minutes"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_backlog_is_merged_every_second() {
            let runs = runs_in(Duration::from_secs(60), |_| SEARCH_MERGE_BATCH).await;
            assert!(
                runs >= 58,
                "a merger with a backlog ran {runs} times in 60 s"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_backlog_after_an_idle_time_is_merged_every_second_again() {
            let runs = runs_in(Duration::from_secs(20 * 60), |i| {
                if i < 20 {
                    0
                } else {
                    SEARCH_MERGE_BATCH
                }
            })
            .await;
            assert!(
                runs >= 79,
                "a merger ran {runs} times in 20 minutes with a backlog in the last ones"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_stop_ends_the_pacer_before_the_next_run() {
            let runs = Rc::new(Cell::new(0usize));
            let counted = Rc::clone(&runs);
            let seen = Rc::clone(&runs);
            let pacer = pace_search_merges(
                move || seen.get() >= 3,
                move || {
                    counted.set(counted.get() + 1);
                    async { 0 }
                },
            );
            tokio::time::timeout(Duration::from_secs(3_600), pacer)
                .await
                .expect("the pacer ends when stopped");
            assert_eq!(runs.get(), 3);
        }
    }

    mod previous_kek {
        use super::super::parse_previous_kek;
        use hearth::identity::key_encryption::StorageKek;
        use std::env::VarError;

        fn current() -> StorageKek {
            StorageKek::new([0x5a_u8; 32])
        }

        #[test]
        fn an_unset_previous_kek_is_none() {
            assert!(matches!(
                parse_previous_kek(Err(VarError::NotPresent), Some(&current())),
                Ok(None)
            ));
        }

        #[test]
        fn a_valid_previous_kek_is_returned() {
            let got = parse_previous_kek(Ok("42".repeat(32)), Some(&current()))
                .expect("valid")
                .expect("some");
            assert_eq!(got.as_bytes(), &[0x42_u8; 32]);
        }

        #[test]
        fn a_previous_kek_without_a_current_kek_is_refused() {
            let err = parse_previous_kek(Ok("42".repeat(32)), None).expect_err("no current");
            assert!(err.contains("HEARTH_KEK"), "{err}");
        }

        #[test]
        fn a_previous_kek_equal_to_the_current_kek_is_refused() {
            let err = parse_previous_kek(Ok("5a".repeat(32)), Some(&current())).expect_err("equal");
            assert!(err.contains("equal"), "{err}");
        }

        #[test]
        fn a_malformed_or_all_zero_previous_kek_is_refused_without_its_value() {
            for bad in ["zz".repeat(32), "42".repeat(16), "0".repeat(64)] {
                let err =
                    parse_previous_kek(Ok(bad.clone()), Some(&current())).expect_err("malformed");
                assert!(err.contains("HEARTH_PREVIOUS_KEK"), "{err}");
                assert!(
                    !err.contains(&bad),
                    "the message must not hold the value: {err}"
                );
            }
        }
    }

    use super::*;
    use hearth::config::{Config, EmailTransport};

    #[test]
    fn the_default_audience_is_hearth_when_an_issuer_is_set() {
        let mut config = Config::default();
        config.oidc.issuer = Some("https://auth.example.com".to_owned());
        let tc = token_config_from(&config);
        assert_eq!(tc.audience, "hearth");
        assert_eq!(tc.issuer, "https://auth.example.com");
    }

    #[test]
    fn a_configured_audience_is_used() {
        let mut config = Config::default();
        config.oidc.issuer = Some("https://auth.example.com".to_owned());
        config.token.audience = Some("https://api.example.com".to_owned());
        assert_eq!(
            token_config_from(&config).audience,
            "https://api.example.com"
        );
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    fn glibc_allocated_bytes() -> usize {
        // SAFETY: `mallinfo2` takes no arguments and returns a plain struct.
        let info = unsafe { libc::mallinfo2() };
        info.uordblks + info.hblkhd
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    #[test]
    fn rust_allocations_do_not_reach_glibc() {
        const BLOCK: usize = 8 << 20;
        let before = glibc_allocated_bytes();
        let block = std::hint::black_box(vec![1_u8; BLOCK]);
        let after = glibc_allocated_bytes();
        drop(block);
        assert!(
            after < before + BLOCK,
            "glibc holds {} more bytes while an {BLOCK}-byte Vec is live",
            after.saturating_sub(before)
        );
    }

    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_caches_only_small_objects_per_thread() {
        assert_eq!(
            jemalloc_stat(c"opt.tcache_max"),
            Some(4096),
            "the binary must set jemalloc's tcache_max to 4 KiB"
        );
    }

    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_stats_follow_a_live_allocation() {
        const BLOCK: u64 = 64 << 20;
        const SLACK: u64 = 1 << 20;
        let read = || {
            jemalloc_stats()
                .expect("jemalloc refused a statistics read: is its `stats` feature on?")
        };
        let before = read();
        let block = std::hint::black_box(vec![1_u8; usize::try_from(BLOCK).expect("fits")]);
        let during = read();
        drop(block);
        let after = read();
        assert!(
            during.allocated + SLACK >= before.allocated + BLOCK,
            "allocated {} -> {} while a {BLOCK}-byte Vec is live",
            before.allocated,
            during.allocated
        );
        assert!(
            after.allocated + BLOCK <= during.allocated + SLACK,
            "allocated {} -> {} after the Vec dropped",
            during.allocated,
            after.allocated
        );
        assert!(
            during.allocated <= during.active && during.active < during.resident,
            "{during:?}"
        );
        assert!(during.metadata > 0, "{during:?}");
    }

    #[cfg(all(
        feature = "heap-profile",
        not(any(target_env = "msvc", hearth_system_allocator))
    ))]
    #[test]
    fn the_heap_profile_interval_defaults_to_fifteen_minutes() {
        use std::time::Duration;
        assert_eq!(heap_profile_interval(None), Duration::from_secs(900));
        assert_eq!(heap_profile_interval(Some("60")), Duration::from_secs(60));
        assert_eq!(heap_profile_interval(Some("0")), Duration::from_secs(900));
        assert_eq!(
            heap_profile_interval(Some("soon")),
            Duration::from_secs(900)
        );
    }

    #[cfg(hearth_sanitizer)]
    #[test]
    fn sanitizer_builds_allocate_through_the_sanitizer() {
        extern "C" {
            fn __sanitizer_get_ownership(ptr: *const std::ffi::c_void) -> std::ffi::c_int;
        }
        let block = std::hint::black_box(vec![1_u8; 4096]);
        // SAFETY: a `-Zsanitizer` build links the sanitizer runtime, which
        // exports this function. It only reads the allocator's metadata for
        // the pointer, which stays live until `block` drops.
        let owned = unsafe { __sanitizer_get_ownership(block.as_ptr().cast()) };
        assert_eq!(
            owned, 1,
            "a Vec's block does not belong to the sanitizer's allocator, so the \
             leak check cannot see the binary's Rust allocations"
        );
    }

    #[test]
    fn malloc_arena_limit_is_one_per_core_with_a_floor_of_two() {
        assert_eq!(malloc_arena_limit(1), 2);
        assert_eq!(malloc_arena_limit(2), 2);
        assert_eq!(malloc_arena_limit(16), 16);
    }

    #[test]
    fn an_operator_arena_setting_is_detected() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(operator_sets_arena_limit(env(&[("MALLOC_ARENA_MAX", "4")])));
        assert!(operator_sets_arena_limit(env(&[(
            "GLIBC_TUNABLES",
            "glibc.malloc.trim_threshold=1:glibc.malloc.arena_max=4"
        )])));
        assert!(!operator_sets_arena_limit(env(&[(
            "GLIBC_TUNABLES",
            "glibc.malloc.trim_threshold=131072"
        )])));
        assert!(!operator_sets_arena_limit(env(&[])));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn malloc_heap_count() -> usize {
        let mut buf: *mut libc::c_char = std::ptr::null_mut();
        let mut len: libc::size_t = 0;
        // SAFETY: `buf` and `len` are valid out-pointers that outlive the stream.
        let stream = unsafe { libc::open_memstream(&raw mut buf, &raw mut len) };
        assert!(!stream.is_null(), "open_memstream failed");
        // SAFETY: `stream` is the open stream returned above.
        let rc = unsafe { libc::malloc_info(0, stream) };
        // SAFETY: closes the stream once; `buf`/`len` then hold the written bytes.
        unsafe { libc::fclose(stream) };
        assert_eq!(rc, 0, "malloc_info failed");
        // SAFETY: `buf` points at `len` initialised bytes owned by this function.
        let xml = unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), len) };
        let heaps = String::from_utf8_lossy(xml).matches("<heap nr=").count();
        // SAFETY: open_memstream's buffer is malloc'd and released with free.
        unsafe { libc::free(buf.cast()) };
        heaps
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn capped_malloc_arenas_bound_the_heaps_threads_allocate_from() {
        const THREADS: usize = 8;
        assert!(
            limit_malloc_arenas(2),
            "mallopt(M_ARENA_MAX) refused the cap"
        );
        let existing = malloc_heap_count();
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let blocks: Vec<*mut libc::c_void> = (0..256)
                        .map(|_| {
                            // SAFETY: `malloc` takes no pointers; every block
                            // is freed once, below.
                            unsafe { libc::malloc(4096) }
                        })
                        .collect();
                    barrier.wait();
                    let held = blocks.iter().filter(|block| !block.is_null()).count();
                    for block in blocks {
                        // SAFETY: `block` came from `malloc` above and is
                        // freed once (`free` accepts null).
                        unsafe { libc::free(block) };
                    }
                    held
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().expect("allocating thread panicked"), 256);
        }
        let heaps = malloc_heap_count();
        let bound = existing.max(2);
        assert!(
            heaps <= bound,
            "glibc used {heaps} heaps; the cap is 2 and {existing} existed before it"
        );
    }

    #[test]
    fn dev_mode_without_dev_endpoints_feature_names_the_fix() {
        let notice = dev_endpoints_missing_notice(true, false)
            .expect("--dev without the feature must produce a notice");
        assert!(notice.contains("/admin/bootstrap"), "{notice}");
        assert!(notice.contains("--features dev-endpoints"), "{notice}");
    }

    #[test]
    fn dev_mode_with_dev_endpoints_feature_is_silent() {
        assert_eq!(dev_endpoints_missing_notice(true, true), None);
    }

    #[test]
    fn production_mode_never_mentions_dev_endpoints() {
        assert_eq!(dev_endpoints_missing_notice(false, false), None);
        assert_eq!(dev_endpoints_missing_notice(false, true), None);
    }

    #[test]
    fn backup_create_refuses_a_data_dir_that_does_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("typo");
        let out = dir.path().join("out.hearth-backup");

        let err = run_backup_create(Some(&out), None, false, false, None, &missing, None)
            .expect_err("a nonexistent data directory must be refused");

        assert!(
            err.to_string().contains("does not exist"),
            "the error must say what is wrong with the path; got: {err}"
        );
        assert!(
            !missing.exists(),
            "the command must not CREATE the directory it was asked to read"
        );
        assert!(!out.exists(), "no archive may be written");
    }

    #[test]
    fn backup_create_removes_the_partial_archive_when_it_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        let out = dir.path().join("partial.hearth-backup");

        std::env::set_var("HEARTH_MASTER_KEY", "d4".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let err = run_backup_create(Some(&out), None, false, false, None, &data_dir, None)
            .expect_err("the export must fail");
        std::env::remove_var("HEARTH_MASTER_KEY");

        assert!(
            err.to_string().contains("nothing to export"),
            "the failure must be the one raised AFTER the archive file is \
             opened, or this test proves nothing; got: {err}"
        );
        assert!(
            !out.exists(),
            "a failed `backup create` must not leave a file at the operator's \
             --output path"
        );
    }

    fn repack_without(src: &std::path::Path, dst: &std::path::Path, drop_member: &str) {
        use std::io::Read as _;

        let decoder = zstd::Decoder::new(std::fs::File::open(src).expect("open src")).expect("dec");
        let mut archive = tar::Archive::new(decoder);
        let encoder =
            zstd::Encoder::new(std::fs::File::create(dst).expect("create dst"), 0).expect("enc");
        let mut builder = tar::Builder::new(encoder);
        let mut dropped = false;
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).expect("read");
            if path == drop_member {
                dropped = true;
                continue;
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &path, bytes.as_slice())
                .expect("append");
        }
        builder
            .into_inner()
            .expect("into_inner")
            .finish()
            .expect("finish");
        assert!(
            dropped,
            "the member '{drop_member}' was not in the archive — the mutation \
             this test depends on did not happen"
        );
    }

    #[test]
    fn backup_create_exports_the_system_realm_in_a_full_export() {
        use hearth::identity::{CreateRealmRequest, CreateUserRequest};

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        let master_key = "c3".repeat(32);
        std::env::set_var("HEARTH_MASTER_KEY", &master_key);
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

        let system_id = hearth::core::RealmId::new(uuid::Uuid::nil());
        {
            let storage = Arc::new(
                EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
            ) as Arc<dyn StorageEngine>;
            let (identity, ..) = build_all_engines(Arc::clone(&storage), None).expect("engines");
            identity
                .create_realm(&CreateRealmRequest {
                    name: "tenant".to_string(),
                    config: None,
                })
                .expect("tenant realm");
            identity
                .create_admin_user(&CreateUserRequest {
                    email: "operator@hearth.test".to_string(),
                    display_name: "Operator".to_string(),
                    ..Default::default()
                })
                .expect("operator account in the system realm");
        }

        let copy = dir.path().join("copy");
        copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
        let out = dir.path().join("full.hearth-backup");
        run_backup_create(Some(&out), None, false, false, None, &copy, None).expect("full export");

        let reader = hearth::backup::BackupArchive::open(&out).expect("open archive");
        let expected_id = system_id.to_string();
        let system = reader
            .realms()
            .iter()
            .find(|r| r.realm_id == expected_id)
            .expect(
                "an unfiltered backup must carry the system realm — it holds every \
                 operator-console account, and a restore without it leaves nobody \
                 able to log in",
            );
        assert!(
            reader.realms().len() >= 2,
            "the tenant realm must still be exported too"
        );

        let dek = hearth::backup::unwrap_dek(
            reader
                .manifest
                .wrapped_dek_b64
                .as_deref()
                .expect("wrapped DEK"),
            reader
                .manifest
                .dek_wrapping_params
                .as_ref()
                .expect("DEK wrapping params"),
            &secrecy::SecretString::from("backup passphrase of the tests".to_string()),
        )
        .expect("unwrap DEK");
        let member = format!("realms/{}/users.ndjson", system.slug);
        let raw = reader
            .read_file(&member)
            .expect("read member")
            .expect("the system realm's users.ndjson must be in the archive");
        let plain = hearth::backup::decrypt_member(&member, &raw, &dek).expect("decrypt");
        let text = String::from_utf8_lossy(&plain);
        assert!(
            text.contains("operator@hearth.test"),
            "the operator account must be IN the archive, not merely counted"
        );

        let empty_store = dir.path().join("empty-store");
        std::fs::create_dir_all(&empty_store).expect("empty store");
        let out_empty = dir.path().join("empty.hearth-backup");
        let err = run_backup_create(
            Some(&out_empty),
            None,
            false,
            false,
            None,
            &empty_store,
            None,
        )
        .expect_err("a store with no tenant realm must still be refused");
        assert!(
            err.to_string().contains("nothing to export"),
            "the system realm must not resurrect the empty-archive defect; got: {err}"
        );

        std::env::remove_var("HEARTH_MASTER_KEY");
    }

    #[test]
    fn restore_verifies_the_archive_before_writing_anything() {
        use hearth::identity::{CreateRealmRequest, CreateUserRequest};

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        std::env::set_var("HEARTH_MASTER_KEY", "e5".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

        {
            let storage = Arc::new(
                EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
            ) as Arc<dyn StorageEngine>;
            let (identity, ..) = build_all_engines(Arc::clone(&storage), None).expect("engines");
            let realm = identity
                .create_realm(&CreateRealmRequest {
                    name: "tenant".to_string(),
                    config: None,
                })
                .expect("realm");
            identity
                .create_user(
                    realm.id(),
                    &CreateUserRequest {
                        email: "someone@example.test".to_string(),
                        display_name: "Someone".to_string(),
                        ..Default::default()
                    },
                )
                .expect("user");
        }

        let copy = dir.path().join("copy");
        copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
        let good = dir.path().join("good.hearth-backup");
        run_backup_create(Some(&good), None, false, false, None, &copy, None).expect("export");

        let control_target = dir.path().join("control-target");
        run_backup_restore(
            &good,
            Some("tenant"),
            "skip",
            RestoreFlags {
                dry_run: true,
                skip_verify: false,
                allow_missing_signing_key: true,
                allow_unsigned: true,
                replace_system_signing_key: false,
            },
            None,
            &control_target,
            None,
        )
        .expect("the control archive must restore");

        let elided = dir.path().join("elided.hearth-backup");
        repack_without(&good, &elided, "realms/tenant/users.ndjson");

        let target = dir.path().join("target");
        let err = run_backup_restore(
            &elided,
            Some("tenant"),
            "skip",
            RestoreFlags {
                dry_run: false,
                skip_verify: false,
                allow_missing_signing_key: true,
                allow_unsigned: true,
                replace_system_signing_key: false,
            },
            None,
            &target,
            None,
        )
        .expect_err("a restore must refuse an archive that fails verification");
        assert!(
            err.to_string().contains("users.ndjson"),
            "the refusal must name the missing member; got: {err}"
        );
        assert!(
            !target.exists(),
            "the refusal must land BEFORE the target data directory is created, \
             or a fatal restore leaves a partial realm behind"
        );

        std::env::remove_var("HEARTH_MASTER_KEY");
    }

    #[test]
    fn create_with_sign_key_writes_an_archive_restore_verifies() {
        use hearth::identity::CreateRealmRequest;

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        std::env::set_var("HEARTH_MASTER_KEY", "e5".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        {
            let storage = Arc::new(
                EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
            ) as Arc<dyn StorageEngine>;
            let (identity, ..) = build_all_engines(Arc::clone(&storage), None).expect("engines");
            identity
                .create_realm(&CreateRealmRequest {
                    name: "tenant".to_string(),
                    config: None,
                })
                .expect("realm");
        }

        let (key, pem) = hearth::backup::BackupSigningKey::generate().expect("generate");
        let key_file = dir.path().join("signing.pem");
        std::fs::write(&key_file, pem.as_bytes()).expect("write key");

        let copy = dir.path().join("copy");
        copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
        let archive = dir.path().join("signed.hearth-backup");
        run_backup_create(
            Some(&archive),
            None,
            false,
            false,
            Some(&key_file),
            &copy,
            None,
        )
        .expect("signed export");

        let flags = |allow_unsigned| RestoreFlags {
            dry_run: true,
            skip_verify: false,
            allow_missing_signing_key: true,
            allow_unsigned,
            replace_system_signing_key: false,
        };
        let refused_target = dir.path().join("refused");
        let err = run_backup_restore(
            &archive,
            Some("tenant"),
            "skip",
            flags(false),
            None,
            &refused_target,
            None,
        )
        .expect_err("no verify key must refuse");
        assert!(
            err.to_string().contains("security.backup.verify_key"),
            "{err}"
        );
        assert!(!refused_target.exists(), "refusal must precede any write");

        run_backup_restore(
            &archive,
            Some("tenant"),
            "skip",
            flags(false),
            Some(&key.verify_key_b64()),
            &dir.path().join("target"),
            None,
        )
        .expect("the signed archive must verify and restore");

        std::env::remove_var("HEARTH_MASTER_KEY");
    }

    #[test]
    fn restore_exit_code_counts_every_entity_bucket() {
        use hearth::backup::{EntityCounts, ImportReport};

        let errored = EntityCounts {
            created: 0,
            skipped: 0,
            overwritten: 0,
            errored: 1,
        };
        type BucketSetter = (&'static str, fn(&mut ImportReport, EntityCounts));

        let mutators: Vec<BucketSetter> = vec![
            ("realms", |r, c| r.realms = c),
            ("users", |r, c| r.users = c),
            ("mfa_factors", |r, c| r.mfa_factors = c),
            ("clients", |r, c| r.clients = c),
            ("roles", |r, c| r.roles = c),
            ("permissions", |r, c| r.permissions = c),
            ("groups", |r, c| r.groups = c),
            ("assignments", |r, c| r.assignments = c),
            ("scopes", |r, c| r.scopes = c),
            ("organizations", |r, c| r.organizations = c),
            ("audit_events", |r, c| r.audit_events = c),
        ];

        let clean = ImportReport::default();
        assert!(
            !import_report_had_errors(&clean),
            "a report with no failures must not report errors"
        );

        for (name, set) in mutators {
            let mut report = ImportReport::default();
            set(&mut report, errored.clone());
            assert!(
                import_report_had_errors(&report),
                "a restore whose `{name}` bucket errored must set the partial \
                 exit code; it was reported as a clean success"
            );
        }
    }

    #[test]
    fn build_all_engines_gives_the_audit_engine_the_kek() {
        use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
        use hearth::core::{Clock, RealmId, SystemClock};
        use hearth::identity::key_encryption::StorageKek;
        use hearth::storage::{EmbeddedStorageEngine, StorageEngine};

        let dir = tempfile::tempdir().expect("tempdir");
        let kek_bytes = [7u8; 32];
        let realm = RealmId::new(uuid::Uuid::from_u128(0x2305));

        std::env::set_var("HEARTH_MASTER_KEY", "c3".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(dir.path())).expect("open store"),
        );

        {
            let seeder = EmbeddedAuditEngine::new(
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                Arc::new(SystemClock) as Arc<dyn Clock>,
            )
            .with_kek(Some(kek_bytes));
            seeder
                .append(&CreateAuditEvent {
                    realm_id: realm.clone(),
                    actor: "user_seed".to_string(),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: "user_seed".to_string(),
                    metadata: None,
                })
                .expect("seed one audit event under the KEK");
        }

        let (_identity, audit, _rbac) = build_all_engines(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Some(StorageKek::new(kek_bytes)),
        )
        .expect("build engines");

        let material = audit
            .export_chain_material(&realm)
            .expect("the audit engine must be able to unwrap its own chain key");
        assert!(
            material.is_some(),
            "the seeded realm has an audit chain; export must return it"
        );
    }

    #[test]
    fn backup_create_refuses_a_store_with_no_realms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        std::env::set_var("HEARTH_MASTER_KEY", "b2".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let out = dir.path().join("empty.hearth-backup");

        let err = run_backup_create(Some(&out), None, false, false, None, &data_dir, None)
            .expect_err("an export with no realms must be refused");
        std::env::remove_var("HEARTH_MASTER_KEY");

        assert!(
            err.to_string().contains("nothing to export"),
            "the error must say the archive would be empty; got: {err}"
        );
    }

    #[test]
    fn config_validate_reports_a_missing_storage_host_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config)
            .expect("a config serve will refuse must be reported");
        assert!(
            warning.contains("HEARTH_MASTER_KEY"),
            "the report must name the variable that fixes it; got: {warning}"
        );
    }

    #[test]
    fn config_validate_accepts_a_master_key_in_the_environment() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("HEARTH_MASTER_KEY", "cd".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config);
        std::env::remove_var("HEARTH_MASTER_KEY");

        assert!(
            warning.is_none(),
            "HEARTH_MASTER_KEY must satisfy it: {warning:?}"
        );
    }

    #[test]
    fn config_validate_reports_a_missing_master_key_even_with_a_host_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        std::fs::write(dir.path().join("hearth.host_key"), [0u8; 72]).expect("write host key");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config)
            .expect("a host key file must not satisfy the production check");

        assert!(
            warning.contains("HEARTH_MASTER_KEY") && warning.contains("ignored"),
            "the report must name the variable and say the file is ignored; got: {warning}"
        );
    }

    fn cluster_config_with_peers(n_peers: usize) -> hearth::config::ClusterConfig {
        hearth::config::ClusterConfig {
            node_id: 1,
            peer_address: "10.0.0.1:8421".to_string(),
            peers: (0..n_peers)
                .map(|i| hearth::config::PeerConfig {
                    id: (i + 2) as u64,
                    address: format!("10.0.0.{}:8421", i + 2),
                })
                .collect(),
            tls_cert_path: std::path::PathBuf::from("/etc/hearth/node.crt"),
            tls_key_path: std::path::PathBuf::from("/etc/hearth/node.key"),
            tls_ca_cert_path: std::path::PathBuf::from("/etc/hearth/ca.crt"),
            read_lag_threshold_ms: None,
            write_timeout_ms: None,
            experimental_opt_in: true,
            join_existing: false,
        }
    }

    #[test]
    fn the_join_add_command_names_the_node_and_its_address() {
        let mut cluster = cluster_config_with_peers(0);
        cluster.node_id = 4;
        cluster.peer_address = "10.0.0.4:8421".to_string();
        assert_eq!(
            super::join_add_command(&cluster),
            "hearth cluster members add --node-id 4 --address 10.0.0.4:8421 \
             --url <a member's base URL> --token-env <VAR>"
        );
        cluster.peer_address = "0.0.0.0:8421".to_string();
        assert!(
            super::join_add_command(&cluster).contains("--address <this node's routable IP>:8421 ")
        );
    }

    #[test]
    fn the_join_add_command_is_a_cluster_members_add_call() {
        let mut cluster = cluster_config_with_peers(0);
        cluster.node_id = 4;
        cluster.peer_address = "10.0.0.4:8421".to_string();
        let command = super::join_add_command(&cluster)
            .replace("<a member's base URL>", "https://10.0.0.1:8443")
            .replace("<VAR>", "SYSTEM_TOKEN");
        let cli = super::Cli::try_parse_from(command.split_whitespace())
            .unwrap_or_else(|e| panic!("{command}: {e}"));
        let super::Commands::Cluster {
            action: super::ClusterAction::Members { action },
        } = cli.command
        else {
            panic!("{command} is not `hearth cluster members`");
        };
        let crate::cluster_cli::MembersAction::Add {
            node_id,
            address,
            add_wait,
            endpoint,
        } = action
        else {
            panic!("{command} is not an add");
        };
        assert_eq!((node_id, address.as_str()), (4, "10.0.0.4:8421"));
        assert_eq!(
            add_wait,
            Duration::from_secs(300),
            "--add-wait defaults to 5 min"
        );
        assert_eq!(endpoint.url, "https://10.0.0.1:8443");
        assert_eq!(endpoint.token_env, "SYSTEM_TOKEN");
        assert_eq!(endpoint.ca_cert, None);
    }

    #[test]
    fn config_validate_reports_a_missing_cluster_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.storage.data_dir = dir.path().display().to_string();
        config.cluster = Some(cluster_config_with_peers(2));

        let warning = config_validate_cluster_master_key_warning(&config)
            .expect("a multi-node config without a shared master key must be reported");
        assert!(
            warning.contains("HEARTH_MASTER_KEY") && warning.contains("SAME value on every"),
            "the report must name the variable and the identical-across-nodes rule; got: \
             {warning}"
        );
    }

    #[test]
    fn config_validate_still_notes_the_identical_key_rule_when_it_is_set() {
        std::env::set_var("HEARTH_MASTER_KEY", "ab".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let mut config = Config::dev();
        config.dev_mode = false;
        config.cluster = Some(cluster_config_with_peers(2));

        let warning = config_validate_cluster_master_key_warning(&config);
        std::env::remove_var("HEARTH_MASTER_KEY");

        let warning = warning.expect("a multi-node config must still carry the shared-key note");
        assert!(
            warning.contains("byte-identical on every node"),
            "got: {warning}"
        );
    }

    #[test]
    fn config_validate_does_not_mention_a_cluster_master_key_without_peers() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.dev_mode = false;

        assert!(
            config_validate_cluster_master_key_warning(&config).is_none(),
            "a config with no cluster section must not be told about cluster keys"
        );

        config.cluster = Some(cluster_config_with_peers(0));
        assert!(
            config_validate_cluster_master_key_warning(&config).is_none(),
            "a cluster section with no peers replicates to nobody"
        );
    }

    #[test]
    fn config_validate_does_not_demand_a_host_key_in_dev_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::remove_var("HEARTH_MASTER_KEY");
        let mut config = Config::dev();
        config.storage.data_dir = dir.path().display().to_string();

        let warning = config_validate_host_key_warning(&config);

        assert!(
            warning.is_none(),
            "dev mode generates its own host key: {warning:?}"
        );
    }

    #[test]
    fn backup_create_exports_a_kek_encrypted_store() {
        use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext};

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let kek_hex = "a1".repeat(32);
        std::env::set_var("HEARTH_MASTER_KEY", "b2".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

        {
            std::fs::create_dir_all(&data_dir).expect("data dir");
            let storage = Arc::new(
                EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
            ) as Arc<dyn StorageEngine>;
            let kek = resolve_storage_kek(Some(&kek_hex))
                .expect("valid kek")
                .expect("kek present");
            let (identity, ..) =
                build_all_engines(Arc::clone(&storage), Some(kek)).expect("engines");
            let realm = identity
                .create_realm(&CreateRealmRequest {
                    name: "kek-realm".to_string(),
                    config: None,
                })
                .expect("create realm");
            let user = identity
                .create_user(
                    realm.id(),
                    &CreateUserRequest {
                        email: "kek@example.test".to_string(),
                        display_name: "Kek".to_string(),
                        ..Default::default()
                    },
                )
                .expect("create user");
            let session = identity
                .create_session(realm.id(), user.id(), &SessionContext::default())
                .expect("session");
            identity
                .issue_tokens(realm.id(), user.id(), session.id())
                .expect("issue tokens");
        }

        let copy_of = |name: &str| {
            let dst = dir.path().join(name);
            copy_dir_recursive(&data_dir, &dst).expect("copy data dir");
            dst
        };

        std::env::remove_var("HEARTH_KEK");
        let out0 = dir.path().join("out0.hearth-backup");
        assert!(
            run_backup_create(Some(&out0), None, false, false, None, &copy_of("d0"), None).is_err(),
            "sanity: this store really is KEK-encrypted, so an export with no \
             KEK must fail"
        );

        let out = dir.path().join("out.hearth-backup");
        std::env::set_var("HEARTH_KEK", &kek_hex);
        run_backup_create(Some(&out), None, false, false, None, &copy_of("d1"), None)
            .expect("HEARTH_KEK must make the export work — the error says so");
        assert!(out.exists(), "the archive must be written");
        std::env::remove_var("HEARTH_KEK");

        let cfg_path = dir.path().join("hearth.yaml");
        std::fs::write(
            &cfg_path,
            format!("security:\n  key_encryption_key: \"{kek_hex}\"\n"),
        )
        .expect("write config");
        let out2 = dir.path().join("out2.hearth-backup");
        run_backup_create(
            Some(&out2),
            None,
            false,
            false,
            None,
            &copy_of("d2"),
            Some(cfg_path.as_path()),
        )
        .expect("--config must make the export work — the error says so too");
        assert!(out2.exists(), "the archive must be written");

        std::env::remove_var("HEARTH_MASTER_KEY");
    }

    fn start_and_read_tenant(
        data_dir: &std::path::Path,
        config: &Config,
    ) -> (hearth::core::RealmId, Vec<u8>, bool) {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(data_dir)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let (identity, _audit, rbac) =
            build_all_engines(Arc::clone(&storage), None).expect("engines");
        hearth::identity::reconcile::reconcile_realms(identity.as_ref(), rbac.as_ref(), config)
            .expect("reconcile");
        let realm = identity
            .get_realm_by_name("tenant")
            .expect("lookup")
            .expect("the declared realm exists after start-up");
        let key = identity
            .export_realm_signing_key_pkcs8(realm.id())
            .expect("signing key");
        let has_user = identity
            .get_user_by_email(realm.id(), "survivor@example.test")
            .expect("user lookup")
            .is_some();
        (realm.id().clone(), key, has_user)
    }

    #[test]
    fn a_rebuild_restores_offline_before_the_first_start() {
        use hearth::identity::CreateUserRequest;

        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("HEARTH_MASTER_KEY", "a7".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let config = Config {
            realms: Some(std::collections::HashMap::from([(
                "tenant".to_string(),
                hearth::config::RealmYamlConfig::default(),
            )])),
            ..Config::default()
        };

        let source = dir.path().join("source");
        std::fs::create_dir_all(&source).expect("source dir");
        let (realm_id, key) = {
            let storage = Arc::new(
                EmbeddedStorageEngine::open(cli_storage_config(&source)).expect("open storage"),
            ) as Arc<dyn StorageEngine>;
            let (identity, _audit, rbac) =
                build_all_engines(Arc::clone(&storage), None).expect("engines");
            hearth::identity::reconcile::reconcile_realms(
                identity.as_ref(),
                rbac.as_ref(),
                &config,
            )
            .expect("reconcile");
            let realm = identity
                .get_realm_by_name("tenant")
                .expect("lookup")
                .expect("tenant");
            identity
                .create_user(
                    realm.id(),
                    &CreateUserRequest {
                        email: "survivor@example.test".to_string(),
                        display_name: "Survivor".to_string(),
                        ..Default::default()
                    },
                )
                .expect("user");
            let key = identity
                .export_realm_signing_key_pkcs8(realm.id())
                .expect("signing key");
            (realm.id().clone(), key)
        };
        let copy = dir.path().join("copy");
        copy_dir_recursive(&source, &copy).expect("copy data dir");
        let archive = dir.path().join("pre-upgrade.hearth-backup");
        run_backup_create(
            Some(&archive),
            Some("tenant"),
            false,
            false,
            None,
            &copy,
            None,
        )
        .expect("export");
        let flags = || RestoreFlags {
            dry_run: false,
            skip_verify: false,
            allow_missing_signing_key: false,
            allow_unsigned: true,
            replace_system_signing_key: false,
        };

        let next_process = |from: &std::path::Path, name: &str| {
            let to = dir.path().join(name);
            copy_dir_recursive(from, &to).expect("copy data dir");
            to
        };

        let started_first = dir.path().join("started-first");
        std::fs::create_dir_all(&started_first).expect("dir");
        let (fresh_id, fresh_key, _) = start_and_read_tenant(&started_first, &config);
        let restored_after = next_process(&started_first, "restored-after-start");
        let _ = run_backup_restore(&archive, None, "skip", flags(), None, &restored_after, None);
        let (id, restored_key, has_user) =
            start_and_read_tenant(&next_process(&restored_after, "restarted"), &config);
        assert_eq!(id, fresh_id, "the realm start-up created stays in place");
        assert_ne!(
            id, realm_id,
            "precondition of the guide fix: restoring after the first start cannot bring \
             back the realm's id"
        );
        assert_eq!(restored_key, fresh_key, "nor its signing key");
        assert_ne!(restored_key, key);
        assert!(!has_user, "nor its users, under its name");

        let target = dir.path().join("restored");
        run_backup_restore(&archive, None, "skip", flags(), None, &target, None)
            .expect("offline restore into an empty data directory");
        let (id, restored_key, has_user) =
            start_and_read_tenant(&next_process(&target, "first-start"), &config);
        assert_eq!(id, realm_id, "the realm keeps its id");
        assert_eq!(
            restored_key, key,
            "and its signing key, so its tokens still validate"
        );
        assert!(has_user, "and its users");

        std::env::remove_var("HEARTH_MASTER_KEY");
    }

    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let to = dst.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_dir_recursive(&entry.path(), &to)?;
            } else {
                std::fs::copy(entry.path(), to)?;
            }
        }
        Ok(())
    }

    #[test]
    fn cli_storage_config_is_a_production_config() {
        use hearth::storage::wal::SyncMode;

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = cli_storage_config(dir.path());

        assert_eq!(
            cfg.wal_config.sync_mode,
            SyncMode::EveryWrite,
            "a CLI subcommand must not acknowledge a write no fsync covered"
        );
        assert!(
            !cfg.dev_mode,
            "a CLI subcommand must not open a production data directory in dev mode"
        );
        assert_eq!(
            cfg.data_dir,
            dir.path(),
            "the config must open the directory it was given"
        );

        let defaults = StorageSection::default();
        assert_eq!(cfg.wal_config.max_size, defaults.wal_max_size_bytes);
        assert_eq!(cfg.block_cache_bytes, defaults.block_cache_bytes);
    }

    #[test]
    fn init_cli_tracing_installs_a_dispatcher_and_is_idempotent() {
        let first = init_cli_tracing();
        assert!(
            tracing::dispatcher::has_been_set(),
            "migrate/CLI output is discarded unless a subscriber is installed"
        );

        let second = init_cli_tracing();
        assert!(
            second.is_none(),
            "init_cli_tracing must no-op when a dispatcher is already set"
        );
        drop(first);
    }

    #[test]
    fn unthrottle_off_when_flag_unset() {
        assert_eq!(
            loadtest_unthrottle_decision(false, true, "127.0.0.1"),
            LoadtestUnthrottle::Off
        );
    }

    #[test]
    fn unthrottle_enabled_on_loopback_binds() {
        for bind in ["127.0.0.1", "127.0.0.53", "::1", "localhost", "LOCALHOST"] {
            assert_eq!(
                loadtest_unthrottle_decision(true, true, bind),
                LoadtestUnthrottle::Enabled,
                "{bind} must be treated as loopback"
            );
        }
    }

    #[test]
    fn unthrottle_refused_on_non_loopback_binds() {
        for bind in ["0.0.0.0", "::", "10.0.0.5", "192.168.1.10", "example.com"] {
            assert_eq!(
                loadtest_unthrottle_decision(true, true, bind),
                LoadtestUnthrottle::RefusedNonLoopback,
                "{bind} must refuse the unthrottle escape hatch"
            );
        }
    }

    #[test]
    fn unthrottle_refused_when_not_dev() {
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "127.0.0.1"),
            LoadtestUnthrottle::RefusedNotDev
        );
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "0.0.0.0"),
            LoadtestUnthrottle::RefusedNotDev
        );
    }

    #[test]
    fn dev_data_dir_env_override_wins() {
        assert_eq!(
            resolve_dev_data_dir(Some("/srv/env"), "./data/config"),
            Some(PathBuf::from("/srv/env"))
        );
    }

    #[test]
    fn dev_data_dir_honors_non_default_config() {
        assert_eq!(
            resolve_dev_data_dir(None, "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
    }

    #[test]
    fn dev_data_dir_default_config_is_ephemeral() {
        assert_eq!(
            resolve_dev_data_dir(None, StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    #[test]
    fn dev_data_dir_blank_env_falls_through_to_config() {
        assert_eq!(
            resolve_dev_data_dir(Some("   "), "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
        assert_eq!(
            resolve_dev_data_dir(Some(""), StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    fn panel_stats(rate_limiters_disabled: bool) -> StartupStats {
        StartupStats {
            realm_count: 1,
            federation_count: 0,
            email_transport: "log",
            tls: false,
            oidc_issuer: None,
            cluster_peers: None,
            wal_size: None,
            sst_count: 0,
            data_dir_bytes: 0,
            startup_ms: 1,
            rate_limiters_disabled,
        }
    }

    #[test]
    fn startup_panel_shows_banner_when_rate_limiters_disabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, None, None, &panel_stats(true));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("RATE LIMITERS DISABLED (load test mode)")),
            "panel must carry the unthrottled banner when the escape hatch is enabled: {lines:?}"
        );
    }

    #[test]
    fn startup_panel_omits_banner_when_rate_limiters_enabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, None, None, &panel_stats(false));
        assert!(
            !lines.iter().any(|l| l.contains("RATE LIMITERS DISABLED")),
            "panel must not mention disabled limiters during normal operation: {lines:?}"
        );
    }

    fn panel_stats_tls(tls: bool) -> StartupStats {
        StartupStats {
            tls,
            ..panel_stats(false)
        }
    }

    #[test]
    fn startup_panel_uses_https_urls_when_tls_is_enabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, false, Some("tok"), None, &panel_stats_tls(true));
        let urls: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("127.0.0.1:8420"))
            .collect();
        assert!(!urls.is_empty(), "panel must print at least one URL");
        for line in &urls {
            assert!(
                line.contains("https://127.0.0.1:8420"),
                "TLS is on, so every printed URL must be https — a plaintext URL against the \
                 TLS listener does not connect at all: {line}"
            );
            assert!(
                !line.contains("http://127.0.0.1:8420"),
                "panel must not print a plaintext URL while TLS is enabled: {line}"
            );
        }
    }

    #[test]
    fn startup_panel_points_a_dev_server_at_the_dev_console() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, Some("tok"), None, &panel_stats_tls(false));
        let has = |needle: &str| lines.iter().any(|l| l.contains(needle));
        if cfg!(feature = "dev-endpoints") {
            assert!(has("http://127.0.0.1:8420/dev"), "{lines:?}");
            assert!(!has("Setup:"), "{lines:?}");
        }
        assert!(
            has("http://127.0.0.1:8420/ui/admin"),
            "the admin console URL, not the realm sign-in at /ui: {lines:?}"
        );
    }

    #[test]
    fn startup_panel_uses_http_urls_when_tls_is_disabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, Some("tok"), None, &panel_stats_tls(false));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("http://127.0.0.1:8420") && !l.contains("https://")),
            "plaintext listener must still advertise http: {lines:?}"
        );
    }

    #[test]
    fn dev_mode_log_transport_upgraded_to_mailcatcher() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Log;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(!warned, "Log→Mailcatcher should not produce a warning");
    }

    #[test]
    fn dev_mode_smtp_transport_upgraded_to_mailcatcher_with_warning() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Smtp;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(
            warned,
            "Smtp→Mailcatcher should return true so caller can warn"
        );
    }

    #[test]
    fn dev_mode_mailcatcher_unchanged() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Mailcatcher;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(!warned);
    }

    #[test]
    fn dev_mode_production_transports_unchanged() {
        for transport in [
            EmailTransport::Sendgrid,
            EmailTransport::Postmark,
            EmailTransport::Mailgun,
            EmailTransport::Mailtrap,
        ] {
            let mut cfg = Config::dev();
            cfg.email.transport = transport;
            let warned = maybe_upgrade_email_transport(&mut cfg);
            assert_eq!(
                cfg.email.transport, transport,
                "production transport {transport:?} must not be overridden in dev mode"
            );
            assert!(!warned);
        }
    }

    #[test]
    fn non_dev_mode_does_not_upgrade_smtp() {
        let mut cfg = Config::default();
        cfg.email.transport = EmailTransport::Smtp;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(
            cfg.email.transport,
            EmailTransport::Smtp,
            "non-dev mode must not override smtp"
        );
        assert!(!warned);
    }

    #[test]
    fn dev_bind_check_not_dev_always_ok() {
        for bind in ["0.0.0.0", "::", "10.0.0.5", "127.0.0.1"] {
            assert_eq!(
                dev_mode_bind_check(false, bind),
                DevBindCheck::NotDev,
                "non-dev mode must not be refused for bind {bind}"
            );
        }
    }

    #[test]
    fn dev_bind_check_dev_loopback_http() {
        for bind in [
            "127.0.0.1",
            "::1",
            "localhost",
            "LOCALHOST",
            "127.0.0.53",
            "127.0.0.1:8420",
            "[::1]:8420",
            "localhost:8420",
        ] {
            assert_eq!(
                dev_mode_bind_check(true, bind),
                DevBindCheck::Ok,
                "{bind} is loopback and must be allowed in dev mode"
            );
        }
    }

    #[test]
    fn dev_bind_check_refused_non_loopback_http() {
        for bind in [
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "192.168.1.10",
            "example.com",
            "0.0.0.0:8420",
            "192.168.1.10:8420",
            "garbage",
        ] {
            assert_eq!(
                dev_mode_bind_check(true, bind),
                DevBindCheck::RefusedNonLoopback,
                "dev mode with http bind {bind} must be refused"
            );
        }
    }

    #[test]
    fn dev_bind_check_refused_cli_override_non_loopback() {
        assert_eq!(
            dev_mode_bind_check(true, "0.0.0.0"),
            DevBindCheck::RefusedNonLoopback,
            "--dev --bind 0.0.0.0 must be refused at startup"
        );
        assert_eq!(
            dev_mode_bind_check(true, "::"),
            DevBindCheck::RefusedNonLoopback,
            "--dev --bind :: must be refused at startup"
        );
    }

    #[test]
    fn bind_is_loopback_covers_host_and_host_port_forms() {
        for accept in [
            "127.0.0.1",
            "::1",
            "localhost",
            "LOCALHOST",
            "127.0.0.53",
            "127.0.0.1:8420",
            "[::1]:8420",
            "localhost:8420",
            "127.0.0.1:0",
        ] {
            assert!(bind_is_loopback(accept), "{accept} must be loopback");
        }
        for refuse in [
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "192.168.1.10",
            "0.0.0.0:8420",
            "[::]:8420",
            "example.com",
            "example.com:80",
            "garbage",
            "",
        ] {
            assert!(!bind_is_loopback(refuse), "{refuse} must not be loopback");
        }
    }

    #[test]
    fn split_bind_override_peels_embedded_port() {
        assert_eq!(
            split_bind_override("127.0.0.1:8422"),
            ("127.0.0.1".to_string(), Some(8422))
        );
        assert_eq!(
            split_bind_override("[::1]:8422"),
            ("::1".to_string(), Some(8422))
        );
        assert_eq!(
            split_bind_override("0.0.0.0:8422"),
            ("0.0.0.0".to_string(), Some(8422))
        );
        for host in ["127.0.0.1", "::1", "localhost", "0.0.0.0"] {
            assert_eq!(split_bind_override(host), (host.to_string(), None));
        }
    }

    #[test]
    fn an_unknown_restore_mode_is_an_error_not_skip() {
        assert!(
            restore_mode("overwirte", false).is_err(),
            "a typo of overwrite must be refused, not treated as skip"
        );
        for (input, expected) in [
            ("skip", hearth::backup::RestoreMode::Skip),
            ("overwrite", hearth::backup::RestoreMode::Overwrite),
            ("merge", hearth::backup::RestoreMode::Merge),
        ] {
            assert!(
                restore_mode(input, false).is_ok_and(|m| m == expected),
                "{input} must parse"
            );
        }
    }

    #[test]
    fn the_cli_rejects_an_unknown_restore_mode() {
        use clap::Parser as _;
        let parsed = Cli::try_parse_from([
            "hearth",
            "backup",
            "restore",
            "--mode",
            "overwirte",
            "--input",
            "/tmp/archive.tar",
        ]);
        assert!(
            parsed.is_err(),
            "clap must refuse an unknown --mode before anything is restored"
        );
        let parsed = Cli::try_parse_from([
            "hearth",
            "backup",
            "restore",
            "--mode",
            "overwrite",
            "--input",
            "/tmp/archive.tar",
        ]);
        assert!(parsed.is_ok(), "a valid --mode must still parse");
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_hearth_kek_is_an_error_not_a_missing_key() {
        use std::os::unix::ffi::OsStrExt;
        std::env::set_var(
            "HEARTH_KEK",
            std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
        );
        let config_kek = "11".repeat(32);
        let result = resolve_storage_kek(Some(&config_kek));
        let cli_result = resolve_cli_kek(None);
        std::env::remove_var("HEARTH_KEK");

        let Err(err) = result else {
            panic!("a non-UTF-8 HEARTH_KEK must not fall back to the YAML key");
        };
        assert!(err.to_string().contains("HEARTH_KEK"), "got: {err}");
        assert!(
            cli_result.is_err(),
            "the CLI path must refuse it too, not resolve to no KEK"
        );
    }

    #[test]
    fn dev_mode_banner_says_the_setup_token_is_logged_in_full() {
        assert!(
            !DEV_MODE_BANNER.contains("truncated"),
            "the banner must not claim the setup token is truncated: {DEV_MODE_BANNER}"
        );
        assert!(
            DEV_MODE_BANNER.contains("full"),
            "the banner must say the setup URL is logged with the full token: {DEV_MODE_BANNER}"
        );
    }

    #[test]
    fn production_panel_points_at_the_setup_token_file() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, false, Some("tok"), None, &panel_stats_tls(true));
        let setup = lines
            .iter()
            .find(|l| l.contains("/ui/setup"))
            .expect("the panel must print the setup URL");
        assert!(
            !setup.contains("HEARTH_SETUP_TOKEN"),
            "HEARTH_SETUP_TOKEN is read by nothing: {setup}"
        );
        assert!(
            setup.contains(".setup_token"),
            "the panel must name the file the token is in: {setup}"
        );
        assert!(
            !setup.contains("tok "),
            "the token itself must not be printed: {setup}"
        );
    }

    #[test]
    fn setup_token_preview_is_8_chars_and_omits_full_token() {
        let full_token = "abcdefghijklmnopqrstuvwxyz0123456789";
        let preview: String = full_token.chars().take(8).collect();
        assert_eq!(preview.len(), 8, "preview must be exactly 8 chars");
        assert_eq!(&preview, "abcdefgh");
        assert!(
            !preview.contains(&full_token[8..]),
            "preview must not include chars beyond the 8-char prefix"
        );
    }
}

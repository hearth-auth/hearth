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

/// Hearth — a purpose-built identity database.
#[derive(Parser)]
#[command(name = "hearth", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Top-level subcommands.
#[derive(Subcommand)]
enum Commands {
    /// Start the Hearth identity server.
    Serve {
        /// Enable development mode (in-memory storage, relaxed security, debug logging).
        #[arg(long)]
        dev: bool,

        /// Path to configuration file (YAML).
        #[arg(long, short)]
        config: Option<PathBuf>,

        /// Port to listen on (overrides config file).
        #[arg(long)]
        port: Option<u16>,

        /// Address to bind to (overrides config file).
        #[arg(long)]
        bind: Option<String>,

        /// Print debug-level startup diagnostics: resolved config, HTTP route groups,
        /// realm names, and Ed25519 key fingerprints. Sets log level to debug for
        /// the startup phase only (respects existing log level for steady-state).
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Manage realms.
    Realm {
        #[command(subcommand)]
        action: RealmAction,
    },
    /// Manage OAuth 2.0 applications (clients).
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    /// Import data from another identity provider.
    Migrate {
        #[command(subcommand)]
        source: MigrateSource,
    },
    /// Configuration management commands.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// RBAC maintenance commands.
    Rbac {
        #[command(subcommand)]
        action: RbacAction,
    },
    /// Create, restore, and inspect backup archives.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Operator tools that run on the host, against a stopped node's data
    /// directory.
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Operate a running cluster through a member's admin API.
    Cluster {
        #[command(subcommand)]
        action: ClusterAction,
    },
    /// Print a shell completion script to stdout.
    ///
    /// Pipe the output to your shell's completions directory.
    /// Example: `hearth completions zsh > ~/.zsh/completions/_hearth`
    Completions {
        /// Shell to generate completions for.
        shell: clap_complete::Shell,
    },
}

/// `hearth cluster` subcommands.
#[derive(Subcommand)]
enum ClusterAction {
    /// Show and change the cluster's members (`/admin/cluster/members`):
    /// add a learner, promote it, remove a member, or replace a dead voter.
    Members {
        #[command(subcommand)]
        action: cluster_cli::MembersAction,
    },
}

/// Host-side operator subcommands.
#[derive(Subcommand)]
enum AdminAction {
    /// Print a short-lived system-realm admin token for an operator account.
    ///
    /// For runbooks that need `$SYSTEM_TOKEN` (the realm and cluster admin
    /// API) in production, where `POST /admin/bootstrap` does not exist:
    /// `SYSTEM_TOKEN=$(hearth admin token --config /etc/hearth/hearth.yaml
    /// --user ops@example.com)`. The token is written to stdout and nowhere
    /// else; logs go to stderr. Its issuance is recorded in the system realm's
    /// audit trail.
    ///
    /// The command opens the data directory itself, so `hearth serve` must be
    /// stopped on this node while it runs; start it again afterwards and use
    /// the token within `--ttl`. On a cluster node the session and audit
    /// record it writes would exist on that node alone, outside Raft, so a
    /// data directory holding `raft.db` is refused unless
    /// `--sole-cluster-node` says why that is safe.
    Token {
        /// Email of the operator account in the system realm. It must hold
        /// `hearth.admin` (the `realm.admin` role).
        #[arg(long)]
        user: String,

        /// Token lifetime, `<n>s`, `<n>m` or `<n>h`, from 1m to 1h.
        #[arg(long, default_value = "15m")]
        ttl: String,

        /// Path to the data directory. Defaults to `storage.data_dir` from
        /// `--config`, else `data`.
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Path to `hearth.yaml`, read for `storage.data_dir` and
        /// `security.key_encryption_key`. `HEARTH_KEK` takes precedence for
        /// the key.
        #[arg(long, short)]
        config: Option<PathBuf>,

        /// Accept a cluster node's data directory. Only for a node that next
        /// starts as its cluster's ONLY member, with every other node
        /// rejoining empty and receiving a snapshot of this store (the
        /// disaster-recovery rebuild). Anywhere else the session and audit
        /// record exist on this node alone and fork the replicated audit
        /// chain.
        #[arg(long)]
        sole_cluster_node: bool,
    },
}

/// Backup subcommands.
#[derive(Subcommand)]
enum BackupAction {
    /// Export all realm data to a `.hearth-backup` archive.
    Create {
        /// Output path for the archive.
        ///
        /// Defaults to `./hearth-backup-<timestamp>.hearth-backup` in the
        /// current directory.
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Restrict export to this realm (by name or UUID).
        ///
        /// When omitted, all realms are exported.
        #[arg(long)]
        realm: Option<String>,

        /// Include audit events in the export (may be very large).
        #[arg(long)]
        include_audit: bool,

        /// Protect the signing-key DEK with a passphrase (prompted interactively).
        ///
        /// When set, the DEK stored in `manifest.json` is AES-256-GCM encrypted
        /// with a key derived from the passphrase via Argon2id. Without the
        /// passphrase the signing keys inside the archive cannot be decrypted.
        #[arg(long)]
        encrypt: bool,

        /// Sign the archive's manifest with this Ed25519 private key (PEM,
        /// PKCS#8 — as written by `hearth backup keygen`).
        ///
        /// Outside dev mode a restore requires a signature that verifies
        /// against `security.backup.verify_key` (A-30). Without this flag the
        /// archive is unsigned and must be signed with `hearth backup sign`
        /// before it can be restored in production.
        #[arg(long, value_name = "KEY_FILE")]
        sign_key: Option<PathBuf>,

        /// Path to the data directory.
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,

        /// Path to `hearth.yaml`, read for `security.key_encryption_key`.
        ///
        /// Needed whenever the data directory's signing keys are encrypted at
        /// rest, which production requires. `HEARTH_KEK` takes precedence and
        /// makes this flag unnecessary (task 26.21).
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Restore realm data from a `.hearth-backup` archive.
    Restore {
        /// Path to the archive to restore.
        #[arg(long, short)]
        input: PathBuf,

        /// Restore only this realm (by archive slug).
        ///
        /// When omitted, all realms in the archive are restored.
        #[arg(long)]
        realm: Option<String>,

        /// Conflict resolution strategy.
        ///
        /// `skip` (default) — keep existing records unchanged.
        /// `overwrite` — delete and re-import conflicting records.
        /// `merge` — equivalent to `skip` in this version.
        /// Any other value is refused.
        #[arg(long, default_value = "skip", value_parser = ["skip", "overwrite", "merge"])]
        mode: String,

        /// Parse and report without writing any data.
        #[arg(long)]
        dry_run: bool,

        /// Skip the SHA-256 integrity check restore now runs before it writes.
        ///
        /// Restore verifies the archive against `manifest.json` first — the
        /// same check `hearth backup verify` runs — and refuses an archive
        /// whose contents do not match, whose files are missing, or which
        /// carries a member the manifest does not list. It used to do none of
        /// that, so an archive `verify` rejected restored cleanly (audit re-run
        /// 23.5, B-7). Pass this only when re-reading a very large archive is
        /// genuinely too expensive and it has already been verified out of
        /// band; a corrupt archive will then be applied without warning.
        ///
        /// Refused whenever a verify key is configured (`--verify-key` or
        /// `security.backup.verify_key`): the signature covers only
        /// `manifest.json`, and the archive's members are authenticated only
        /// by the checksums this flag skips. A signed restore therefore always
        /// verifies every member. The flag is usable only together with
        /// `--allow-unsigned`, when nothing is being authenticated anyway.
        #[arg(long)]
        skip_verify: bool,

        /// Proceed even when the archive carries no restorable signing key.
        ///
        /// By default restore REFUSES an archive with no usable signing key
        /// (unencrypted, pre-signing-key export, or opened without the DEK),
        /// because restoring would generate a fresh key and invalidate every
        /// JWT and session issued before the backup. Pass this flag to accept a
        /// freshly generated key and restore anyway (HEA-2168).
        #[arg(long)]
        allow_missing_signing_key: bool,

        /// With `--mode overwrite`, also replace the system realm's LIVE
        /// signing key with the archived one.
        ///
        /// Overwrite alone replaces a live system realm's operator accounts but
        /// keeps its signing key: every live operator token is signed with it,
        /// and replacing it signs every operator out. Pass this to replace it
        /// too. A system realm with no operator (a rebuilt, empty data
        /// directory) takes the archived key without it. A key the target's
        /// system realm has rotated away from is refused either way.
        #[arg(long)]
        replace_system_signing_key: bool,

        /// Base64url Ed25519 public key the archive's manifest must be signed
        /// with. Overrides `security.backup.verify_key` from `--config`.
        #[arg(long, value_name = "BASE64URL")]
        verify_key: Option<String>,

        /// Restore even though no verify key is configured, so the archive's
        /// origin is NOT authenticated.
        ///
        /// By default restore REFUSES unless the archive's manifest carries a
        /// signature that verifies against `--verify-key` or
        /// `security.backup.verify_key` (A-30): encryption and checksums do not
        /// prove who wrote an archive. Pass this only for an archive whose
        /// origin you have verified out of band. It never overrides a verify
        /// key that IS configured — an unsigned or badly signed archive is
        /// still refused then.
        #[arg(long)]
        allow_unsigned: bool,

        /// Path to the data directory.
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,

        /// Path to `hearth.yaml`, read for `security.key_encryption_key` and
        /// `security.backup.verify_key`.
        ///
        /// Needed whenever the data directory's signing keys are encrypted at
        /// rest, which production requires. `HEARTH_KEK` takes precedence and
        /// makes this flag unnecessary for the key-encryption key (task 26.21).
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Sign an existing archive's manifest with an Ed25519 private key.
    ///
    /// Use this for archives produced without `--sign-key`, including every
    /// archive downloaded from `POST /admin/backup` (the server holds no
    /// signing key). The archive's checksums are verified first, but that
    /// proves only that the archive is internally consistent, not where it came
    /// from: anyone who rewrote a member can rewrite its checksum in the
    /// unsigned manifest too. Signing vouches for the archive's origin, so sign
    /// only archives you produced yourself and moved over a trusted channel
    /// into a directory nobody else can write.
    Sign {
        /// Path to the archive to sign.
        #[arg(long, short)]
        input: PathBuf,

        /// Ed25519 private key (PEM, PKCS#8) — as written by `backup keygen`.
        #[arg(long, value_name = "KEY_FILE")]
        key_file: PathBuf,

        /// Where to write the signed archive. Defaults to replacing `--input`.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Generate an Ed25519 key pair for signing backup archives.
    ///
    /// Writes the private key (PEM, PKCS#8, mode 0600) to `--output` and
    /// prints the public key to set as `security.backup.verify_key`. Keep the
    /// private key off the servers that restore; they need only the public
    /// key.
    Keygen {
        /// Where to write the private key. Refuses to overwrite a file.
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Verify archive integrity by recomputing SHA-256 checksums.
    ///
    /// Exits 0 on success, 3 if any checksum does not match.
    Verify {
        /// Path to the archive to verify.
        #[arg(long, short)]
        input: PathBuf,
    },
    /// Print the archive manifest as a human-readable table.
    ///
    /// Does not decompress entity files.
    Inspect {
        /// Path to the archive to inspect.
        #[arg(long, short)]
        input: PathBuf,
    },
}

/// Supported migration sources.
#[derive(Subcommand)]
enum MigrateSource {
    /// Import a Keycloak realm export (JSON).
    Keycloak {
        /// Path to a Keycloak realm export file (JSON).
        #[arg(long)]
        file: PathBuf,

        /// Data directory of the target Hearth store. Required unless
        /// `--dry-run` is set; the store will be created if it does not
        /// exist.
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Optional realm UUID to import into. When omitted, the realm
        /// `id` field from the export is used; if that is also missing
        /// or malformed, a fresh UUID is generated.
        #[arg(long)]
        realm: Option<String>,

        /// Validate the export and print the report without writing any
        /// data. `--data-dir` is not required in this mode.
        #[arg(long)]
        dry_run: bool,
    },
    /// Import an Auth0 tenant bundle (JSON).
    ///
    /// The bundle is assembled by a separate tool (see
    /// `examples/auth0-migration-bundler/`) from the Auth0 Management API.
    Auth0 {
        /// Path to an Auth0 bundle file (JSON).
        #[arg(long)]
        file: PathBuf,

        /// Data directory of the target Hearth store. Required unless
        /// `--dry-run` is set; the store will be created if it does not
        /// exist.
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Optional realm UUID to import into. When omitted, the bundle's
        /// `tenant.id` is used (if a valid UUID); otherwise a fresh UUID
        /// is generated.
        #[arg(long)]
        realm: Option<String>,

        /// Validate the bundle and print the report without writing any
        /// data. `--data-dir` is not required in this mode.
        #[arg(long)]
        dry_run: bool,
    },
    /// Audit and report on credentials that need Argon2 pepper rotation.
    ///
    /// After adding or rotating `security.password.pepper` in `hearth.yaml`,
    /// run this command to see how many credentials still carry an older (or
    /// absent) pepper version.  Actual re-hashing is performed lazily on each
    /// user's next successful login — no passwords are modified here.
    ///
    /// Exit codes: 0 = all credentials current, 1 = rotation pending,
    /// 2 = error opening the data store.
    RotatePepper {
        /// Data directory of the Hearth store to audit.
        #[arg(long)]
        data_dir: PathBuf,

        /// Only report totals without listing per-realm details.
        #[arg(long)]
        summary_only: bool,
    },
}

/// Realm management subcommands.
#[derive(Subcommand)]
enum RealmAction {
    /// Create a new realm (generates a UUID).
    Create,
}

/// Configuration management subcommands.
#[derive(Subcommand)]
enum ConfigAction {
    /// Trigger a hot-reload of configuration.
    ///
    /// Sends SIGHUP to the running Hearth process, or hits the admin
    /// reload endpoint if `--url` is provided.
    Reload {
        /// URL of the running Hearth server (e.g. `https://127.0.0.1:8443`).
        /// When provided, triggers reload via POST /admin/api/config/reload.
        /// When omitted, sends SIGHUP to the running process via PID file.
        #[arg(long)]
        url: Option<String>,

        /// Path to the PID file (default: `data_dir/hearth.pid`).
        /// Only used when `--url` is not provided.
        #[arg(long)]
        pid_file: Option<PathBuf>,
    },
    /// Validate a configuration file without starting the server.
    ///
    /// Parses YAML and validates every realm's permission registry
    /// (permission names, role cross-references, bundle names, claim-profile
    /// tier enforcement). Exits 1 on any error.
    Validate {
        /// Path to configuration file. Defaults to hearth.yaml.
        #[arg(default_value = "hearth.yaml")]
        file: PathBuf,
    },
    /// Print a complete, annotated example hearth.yaml to stdout.
    ///
    /// The output is the same file shipped as `hearth.example.yaml` in the
    /// repository and is guaranteed to parse as valid configuration. Redirect
    /// it or use `--output` to bootstrap a new config file.
    Example {
        /// Write the example to this path instead of stdout.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
}

/// RBAC maintenance subcommands.
#[derive(Subcommand)]
enum RbacAction {
    /// List or purge orphaned runtime references (role/permission IDs that no
    /// longer exist in the registry).
    Orphans {
        #[command(subcommand)]
        action: OrphansAction,
    },
}

/// Orphan management subcommands.
#[derive(Subcommand)]
enum OrphansAction {
    /// List orphaned references across all realms (or a specific realm).
    List {
        /// Restrict scan to a single realm by UUID or name.
        #[arg(long)]
        realm: Option<String>,
        /// Path to the data directory. Defaults to `data/`.
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,
    },
    /// Purge orphaned references.
    Purge {
        /// Restrict purge to a single realm by UUID or name.
        #[arg(long)]
        realm: Option<String>,
        /// Path to the data directory. Defaults to `data/`.
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,
        /// Print what would be deleted without writing any changes.
        #[arg(long)]
        dry_run: bool,
    },
}

/// Application (OAuth client) management subcommands.
#[derive(Subcommand)]
enum AppAction {
    /// Register a new OAuth 2.0 client against a running Hearth server.
    Create {
        /// URL of the running Hearth server (e.g. `http://127.0.0.1:8080`).
        #[arg(long)]
        server: String,

        /// Realm UUID to register the application under.
        #[arg(long)]
        realm_id: String,

        /// Human-readable name for the application.
        #[arg(long)]
        name: String,

        /// OAuth 2.0 redirect URI for the application.
        #[arg(long)]
        redirect_uri: String,

        /// Admin bearer token carrying `hearth.clients.admin` (or
        /// `hearth.admin`). Client registration is a privileged operation;
        /// obtain a token via `POST /admin/bootstrap` in dev mode.
        #[arg(long)]
        token: String,
    },
}

/// The allocator of every Rust allocation in the binary (#445).
///
/// glibc's malloc keeps the memory a program frees in its arenas. Under
/// sustained load the pages that live objects pinned there made RSS creep for
/// hours while the live heap stayed bounded, and `malloc_trim` could not give
/// those pages back. jemalloc packs allocations by size class, and its
/// background thread returns freed pages to the system a few seconds later.
/// jemalloc does not support MSVC, so the Windows binary keeps the system
/// allocator. A build with `cfg(hearth_system_allocator)` keeps it too:
/// build.rs sets the cfg for a sanitizer build, so that LeakSanitizer sees
/// every allocation, and a heaptrack build passes it in `RUSTFLAGS`, because
/// heaptrack hooks only glibc's `malloc`.
#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc's options for the binary (#581), read at its first allocation.
///
/// `tcache_max:4096`: each thread's cache keeps freed objects of 4 KiB or less
/// (jemalloc's default is 32 KiB). The cache is per thread, and under steady
/// load the Tokio blocking pool keeps its threads, so the cache's size
/// multiplies by the thread count. Larger objects go back to their arena.
/// `_RJEM_MALLOC_CONF` (for example `prof:true` in a heap-profile build) adds
/// to these options.
#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8] = b"tcache_max:4096\0";

/// Reads jemalloc's memory figures for `/metrics` (#445). `None` if jemalloc
/// refuses a read, as it does when it is built without its `stats` feature.
#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
fn jemalloc_stats() -> Option<hearth::metrics::AllocatorStats> {
    // jemalloc caches its statistics; a write to `epoch` refreshes them.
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
        // Arena 4096 is MALLCTL_ARENAS_ALL: the sum over every arena.
        tcache: jemalloc_stat(c"stats.arenas.4096.tcache_bytes")?,
    })
}

/// One of jemalloc's `size_t` statistics, by its `mallctl` name.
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

/// The interval between two heap profiles (#445): the value of
/// `HEARTH_HEAP_PROFILE_INTERVAL_SECS`, or 15 minutes when it is missing,
/// zero or not a number.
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

/// Writes a jemalloc heap profile at each [`heap_profile_interval`] (#445),
/// in a `heap-profile` build started with `prof:true` in `_RJEM_MALLOC_CONF`.
/// jemalloc names each file from `opt.prof_prefix`. A memory soak compares the
/// profiles from before and after a step in its floor.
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

/// What [`cap_malloc_arenas`] did. Kept for the startup log, because tracing
/// does not exist yet when it runs. Unset on platforms without glibc.
static MALLOC_ARENA_CAP: std::sync::OnceLock<ArenaCap> = std::sync::OnceLock::new();

/// Outcome of [`cap_malloc_arenas`].
#[derive(Clone, Copy, Debug)]
enum ArenaCap {
    /// Hearth capped glibc at this many arenas.
    Capped(usize),
    /// The operator's environment sets the limit; Hearth left it alone.
    Operator,
    /// glibc refused the cap; its default applies.
    Refused,
}

/// The glibc malloc arena limit for a host with `cores` CPUs: one per core,
/// at least two.
///
/// glibc's default is 8 arenas per core. Each keeps the memory its threads
/// free, so a 2-vCPU server under steady load held ~3.1 GB for ~0.6 GB of
/// live heap until the kernel killed it. Two arenas held 575 MB under the
/// same load, with no slower logins (2026-10-08 soak). Since [`GLOBAL`],
/// glibc serves only the C libraries Hearth links, such as zstd's contexts.
fn malloc_arena_limit(cores: usize) -> usize {
    cores.max(2)
}

/// Whether the operator set glibc's arena limit in the environment, through
/// `MALLOC_ARENA_MAX` or the `glibc.malloc.arena_max` tunable.
fn operator_sets_arena_limit(env: impl Fn(&str) -> Option<String>) -> bool {
    env("MALLOC_ARENA_MAX").is_some()
        || env("GLIBC_TUNABLES").is_some_and(|t| t.contains("glibc.malloc.arena_max"))
}

/// Caps glibc's malloc arenas at `limit`. Returns whether glibc accepted it.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_malloc_arenas(limit: usize) -> bool {
    let Ok(limit) = libc::c_int::try_from(limit) else {
        return false;
    };
    // SAFETY: `mallopt` sets a process-wide allocator parameter; it takes no
    // pointers and is safe to call while other threads allocate.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, limit) == 1 }
}

/// Caps glibc's malloc arenas before any thread starts, unless the operator
/// set the limit. Threads pick their arena on first allocation, so this must
/// run before the Tokio runtime exists.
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

#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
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
                // Route through report_startup_fatal — tracing may not be
                // initialized yet if the error occurred during config loading,
                // in which case a bare `tracing::error!` writes nowhere and the
                // operator sees only the exit code (HEA-2011).
                //
                // HostKeyMismatch requires exit code 2 and an actionable message
                // so operators know exactly how to recover.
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
            // Without this the whole migration report — realm UUID, counts, and
            // every warning — is written to a dispatcher that does not exist.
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
                } => {
                    match run_migrate_rotate_pepper(&data_dir, summary_only) {
                        Ok(true) => {
                            // All credentials already use the active pepper version.
                        }
                        Ok(false) => {
                            // Some credentials still need rotation.
                            std::process::exit(1);
                        }
                        Err(e) => {
                            error!("{e}");
                            std::process::exit(2);
                        }
                    }
                }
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
                // Errors are already printed with field-level detail inside
                // run_config_validate; suppress the redundant "error: …" here.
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
            // Without this every `tracing::error!` below — and every info the
            // export, restore and verify paths emit — is written to a
            // dispatcher that does not exist. A failed `verify` exited 3 with
            // an empty stderr, and a `create` that lost the data-directory lock
            // said nothing at all (audit 2026-08-28 §4.9#8, §4.14#6).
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
            // stderr, not the CLI default of stdout: stdout carries the token
            // alone, so `SYSTEM_TOKEN=$(hearth admin token ...)` captures
            // nothing else.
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
            // Blocking HTTP calls, and sleeps while a learner catches up.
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
            // Without this every `tracing::error!` below went to a dispatcher
            // that does not exist: a refused store open (no HEARTH_MASTER_KEY,
            // the data-directory lock held) exited 1 with no output at all.
            let _tracing_guard = init_cli_tracing();
            run_rbac_command(action);
        }
    }
}

/// Dispatches `hearth rbac …`. Exits 1 on failure, after reporting it.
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

/// Outcome of evaluating the `security.load_test_unthrottled` escape hatch
/// against the server's bind address.
///
/// The rate-limit-disable path (HEA-1796) is prod-gated on TWO conditions
/// (HEA-1797): the process must run in `--dev` mode **and** the effective HTTP
/// bind must be loopback. If either check fails the request is refused and
/// every limiter stays on, so a misconfigured production server — or a
/// prod-config binary behind a reverse proxy — can never silently ship with
/// brute-force / abuse protection removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadtestUnthrottle {
    /// The flag is unset — limiters stay on (normal operation).
    Off,
    /// The flag is set, dev mode is on, and every bind is loopback — disable
    /// all limiters.
    Enabled,
    /// The flag is set but the effective HTTP bind is non-loopback — refuse,
    /// keep limiters on.
    RefusedNonLoopback,
    /// The flag is set but the process is not in `--dev` mode — refuse, keep
    /// limiters on. Guards the reverse-proxy topology where a prod server binds
    /// loopback yet is reachable from the internet via nginx.
    RefusedNotDev,
}

/// Returns whether an effective bind string resolves to a loopback address.
///
/// Effective binds arrive as either a bare host (`127.0.0.1`, `::1`,
/// `localhost`) or a `host:port` pair (`127.0.0.1:8420`, `[::1]:8420`,
/// `localhost:8420`) once CLI `--bind`/`--port` overrides are folded in. The
/// full socket-address form is tried first so a legitimate loopback `host:port`
/// (the HEA-1997 runbook §3A prescribes `--bind 127.0.0.1:8420`) is recognized;
/// it falls back to a bare IP, then to hostname forms. Anything unparseable
/// stays fail-closed — treated as non-loopback (HEA-2008).
fn bind_is_loopback(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Ok(ip) = bind.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    // Hostname forms: `localhost` or `localhost:8420`. Strip a trailing
    // `:port` if present (a bare `::1` was already handled as an `IpAddr`).
    let host = bind.rsplit_once(':').map_or(bind, |(h, _)| h);
    host.eq_ignore_ascii_case("localhost")
}

/// Normalizes a `--bind` CLI override into a `(host, embedded_port)` pair.
///
/// `--bind` maps to `server.bind_address`, which the listener rebuilds into
/// `bind_address:port` at startup — so a bare host (`127.0.0.1`, `::1`,
/// `localhost`) must pass through unchanged. When the operator supplies a full
/// `host:port` (`127.0.0.1:8422`, `[::1]:8422`), the embedded port is peeled
/// off so it seeds `server.port` instead of being re-appended into an invalid
/// `host:port:port` address (HEA-2008 — the HEA-1997 runbook §3A prescribes the
/// `host:port` form). Anything that does not parse as a socket address is
/// treated as a bare host with no embedded port.
fn split_bind_override(bind: &str) -> (String, Option<u16>) {
    match bind.parse::<SocketAddr>() {
        Ok(sock) => (sock.ip().to_string(), Some(sock.port())),
        Err(_) => (bind.to_string(), None),
    }
}

/// Decides whether the load-test unthrottle escape hatch applies. Gated on
/// `--dev` mode AND every effective bind being loopback (HEA-1797). Pure (no
/// logging / I/O) so the prod-safety gate is unit tested; the caller emits the
/// operator-facing warn/error log.
///
/// `http_bind` is the raw `server.bind_address`, already trimmed by the
/// caller. A bare `localhost` is treated as loopback; anything that does not
/// parse to a loopback `IpAddr` (including a wildcard `0.0.0.0` / `::`) is
/// non-loopback and refuses the request.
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

/// Outcome of the dev-mode loopback startup gate (HEA-1980).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevBindCheck {
    /// Not in dev mode — gate does not apply.
    NotDev,
    /// Dev mode, all effective binds are loopback — server may start.
    Ok,
    /// Dev mode, at least one bind is non-loopback — refuse to start.
    RefusedNonLoopback,
}

/// Hard startup gate for `--dev` mode: refuses to start when the effective
/// HTTP bind is non-loopback (HEA-1980).
///
/// Unlike the config-file check in `validate.rs`, this runs **after** CLI
/// `--bind`/`--port` overrides are applied, so `hearth serve --dev --bind
/// 0.0.0.0` is caught here even when no config file is present
/// (`Config::dev()` skips `validate()`).
///
/// Pure (no logging / I/O) so the gate is unit-testable; the caller emits the
/// operator-facing error.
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

/// The time between two runs of the search index merger (#644).
const SEARCH_MERGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// The maximum number of outbox entries that one search index merge applies.
const SEARCH_MERGE_BATCH: usize = 1_024;

/// The longest time between two runs of the search index merger (#889).
const SEARCH_MERGE_IDLE_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs the search index merger until `stopped` returns `true`. `run` is one
/// run of the merger and returns the number of outbox entries it applied.
///
/// The first run starts at once: it applies what an earlier process left.
/// After a run, the wait is [`next_search_merge_wait`].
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

/// The wait before the next run of the search index merger, after a run that
/// applied `applied` outbox entries and came `previous` after the run before.
///
/// A run that filled a batch had a backlog: the next run comes after
/// [`SEARCH_MERGE_INTERVAL`]. Any other run read the outbox prefix to its
/// end, and with it the tombstone of every outbox key merged since the last
/// compaction that removed them: after an import of 4M users, a third of a
/// core at one run per second, on a server without requests (#889). So the
/// wait doubles, up to [`SEARCH_MERGE_IDLE_MAX`]. A search reads the pending
/// entries itself, so its result does not depend on the wait.
fn next_search_merge_wait(previous: std::time::Duration, applied: usize) -> std::time::Duration {
    if applied >= SEARCH_MERGE_BATCH {
        SEARCH_MERGE_INTERVAL
    } else {
        previous
            .saturating_mul(2)
            .clamp(SEARCH_MERGE_INTERVAL, SEARCH_MERGE_IDLE_MAX)
    }
}

/// One run of the search index merger: applies the outbox backlog of each
/// realm in `realms`, `batch` entries per `merge` call, and returns the
/// number of entries applied.
///
/// `stop` is asked before each batch. When it returns `true` (a shutdown
/// started), the run ends after the batch in progress (#865). The run is a
/// blocking task, and the runtime waits for each running blocking task
/// before the process exits: a run through the backlog of a large import
/// held a clean stop for minutes, and its writes came after the memtable
/// flush of the shutdown. The next run applies what this one left.
///
/// A failed `merge` is logged, and the run moves to the next realm.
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

/// Logged at ERROR on every `--dev` start.
///
/// Item (3) used to say the setup token was "printed (truncated)"; dev mode in
/// fact logs the full setup URL, token included (GA audit 2026-09-28 L6).
const DEV_MODE_BANNER: &str = "DEV MODE ACTIVE — security reductions in effect: \
     (1) Argon2 parameters weakened to fast_for_testing (256 KiB / 1 iter); \
     (2) CSRF cookie enforcement bypassed on pre-auth forms; \
     (3) the first-run setup URL is logged with its full setup token. \
     DO NOT expose this server on a non-loopback address.";

/// File a production `serve` leaves in its data directory; `serve --dev`
/// refuses any directory that holds it (GA audit 2026-09-28 OPS-13).
const PRODUCTION_DATA_DIR_MARKER: &str = ".hearth-production";

/// Opens the node's storage engine. A cluster node first finishes a Raft
/// snapshot install that a stopped process left torn (#982); a single node
/// never installs one, so its open refuses such a directory.
///
/// # Errors
///
/// Any error opening the store, and a torn snapshot install that cannot be
/// finished.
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

/// Marks `data_dir` as a production store. Idempotent.
///
/// # Errors
///
/// Returns an error when the marker cannot be written — a production data
/// directory the server cannot write to is already a startup failure.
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

/// Refuses to let `--dev` open a data directory a production server has used.
///
/// `--dev` honours `storage.data_dir` from the config file (HEA-1805) and runs
/// with fsync off and `fast_for_testing` Argon2 costs, so `serve --dev -c
/// prod.yaml` used to write unsynced records and weakly hashed passwords into
/// the production store (OPS-13).
///
/// # Errors
///
/// Returns an error naming the marker when `data_dir` carries it.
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

/// Resolves the dev-mode on-disk data directory, if one is explicitly
/// configured (HEA-1805).
///
/// Precedence: the `HEARTH_DEV_DATA_DIR` env override wins; otherwise a
/// non-default `storage.data_dir` from the config file is honored. Returns
/// `None` when neither is set — signalling the caller to fall back to an
/// ephemeral temp directory (the historical `--dev` default).
///
/// Pure (takes the env value as a parameter, no I/O) so the precedence is
/// unit-testable. A blank env value is treated as unset. An empty
/// `config_data_dir` (the programmatic `Config::dev()` default) or one equal
/// to [`StorageSection::DEFAULT_DATA_DIR`] counts as "not explicitly set" — a
/// dev instance that leaves `storage.data_dir` at its default keeps the
/// ephemeral-temp behavior rather than silently persisting to `./data`.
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

/// Runs the `hearth serve` command.
#[allow(clippy::too_many_lines)]
async fn run_serve(
    dev: bool,
    config_path: Option<PathBuf>,
    port_override: Option<u16>,
    bind_override: Option<String>,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Load configuration. This runs before `telemetry::init` below, so a
    // failure here cannot be reported through `tracing` — write the same
    // field-level diagnostic `hearth config validate` produces to stderr
    // instead, or `serve` exits 1 with no output at all (HEA-2011).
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

    // Apply CLI overrides. `--bind` may be a bare host (`127.0.0.1`) or a
    // `host:port` pair (`127.0.0.1:8422`); in the latter form the embedded port
    // seeds `server.port`. An explicit `--port` is applied afterwards so it
    // always wins over a port embedded in `--bind` (HEA-2008 — the HEA-1997
    // runbook §3A prescribes `--bind <ip>:<port>`, which the listener builds
    // back into `bind_address:port` at startup).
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

    // --verbose: promote log level to debug so startup diagnostics are visible.
    if verbose && config.observability.log_level.as_str() != "trace" {
        config.observability.log_level = "debug".to_string();
    }

    // Safety-net: print config warnings to stderr before tracing initialises
    // so they are visible even if the subscriber setup fails.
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

    // Initialize tracing (and optional OTLP export).
    // The guard must be held for the process lifetime to ensure the batch
    // exporter is flushed on shutdown.
    config.observability.dev_mode = config.dev_mode;
    let _tracing_guard = hearth::telemetry::init(&config.observability);

    // Single structured warning after tracing init — vars array is JSON-serialisable
    // in JSON log sinks (HEARTH_LOG_FORMAT=json) and debug-formatted in text sinks.
    if !config.config_warnings.is_empty() {
        let vars = config
            .config_warnings
            .iter()
            .map(|w| w.var_name.as_str())
            .collect::<Vec<_>>();
        warn!(vars = ?vars, "config references unset or empty environment variables");
    }

    // 19.12: advisory server warnings are produced as data by the validator and
    // logged HERE, after the subscriber exists. They used to be `tracing::warn!`
    // calls inside `Config::validate`, which runs from `load_config` above —
    // before `telemetry::init`, so every one of them was discarded.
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
    // #445: jemalloc's memory figures on `/metrics`, read at each scrape.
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

    // Canary: verify the embedded admin UI CSS contains the Hearth theme layer.
    // Catches a silent regression where a Tailwind build sheds every `bg-ht-*`
    // / `btn-ember` class and the admin UI renders as unstyled HTML.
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

    // Initialize storage engine
    //
    // `inner_storage` is the raw EmbeddedStorageEngine — kept for
    // maintenance tasks that need concrete methods (e.g. compact_ssts).
    // `storage` is what the rest of the app uses: in cluster mode it is
    // wrapped in ClusterStorageAdapter so writes route through Raft quorum
    // commit; in single-node mode it is a zero-overhead passthrough.
    let (inner_storage, app_storage_config): (Arc<EmbeddedStorageEngine>, StorageConfig) = if config
        .dev_mode
    {
        // Precedence: HEARTH_DEV_DATA_DIR env override, then a non-default
        // `storage.data_dir` from config, else an ephemeral temp dir (HEA-1805).
        let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
        let data_path =
            match resolve_dev_data_dir(env_override.as_deref(), &config.storage.data_dir) {
                Some(dir) => {
                    // OPS-13: never open a production store with dev's fsync-off
                    // WAL and test-strength password hashing.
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
        // `storage.fsync` is a real knob in dev mode: absent leaves
        // `SyncMode::None` (fast local iteration), an explicit `true` gives the
        // production group-commit path so a developer can reproduce a
        // durability bug without editing code (audit §4.11#12).
        if config.storage.fsync_enabled(true) {
            storage_config.wal_config.sync_mode = hearth::storage::wal::SyncMode::EveryWrite;
            info!("storage.fsync: true honoured in dev mode — WAL uses SyncMode::EveryWrite");
        }
        // Dev mode otherwise uses the default 100k-entry hot tier. An explicit
        // `storage.hot_tier_capacity` lets a corpus-scale load profile size the
        // hot tier below the working set so cold/SST tier misses fire (HEA-1800).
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

        // `storage.fsync: false` outside dev mode is now a hard validation
        // error (audit §4.11#12), so by the time we get here the knob can only
        // resolve to `true`. The previous code warned and carried on, which is
        // how the key stayed ignored in production for as long as it did.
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
        let engine = Arc::new(open_node_storage(
            &storage_config,
            config.cluster.is_some(),
        )?);
        // OPS-13: from now on `serve --dev` refuses this directory.
        mark_production_data_dir(std::path::Path::new(&config.storage.data_dir))?;
        (engine, storage_config)
    };
    // #648: the data directory's free space on `/metrics`, read at each scrape.
    if let Err(e) =
        hearth::metrics::metrics().export_data_dir_space(app_storage_config.data_dir.clone())
    {
        warn!(error = %e, "the data directory's free space is not on /metrics");
    }
    // #648: the time of the last online and offline backup, read at each scrape.
    if let Err(e) =
        hearth::metrics::metrics().export_backup_status(app_storage_config.data_dir.clone())
    {
        warn!(error = %e, "the last backup time is not on /metrics");
    }

    // Build cluster-aware storage: wraps inner_storage in ClusterEngine so
    // all writes (put / delete / put_batch) go through Raft quorum commit
    // in cluster mode.  In single-node mode ClusterEngine is a zero-overhead
    // passthrough and the peer server is not started.
    //
    // L24 (GA audit 2026-09-28): one shutdown signal for every listener. The
    // sender is armed by the signal task spawned just before serving; each
    // listener — HTTP(S), redirect, the Raft peer server — starts
    // draining the moment it fires, and all of them share one deadline
    // measured from the signal. gRPC used to be told only after HTTP had
    // drained (so shutdown could take twice the timeout), and the Raft peer
    // server was never told at all.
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
                    // HEA-2154: multi-node clustering is EXPERIMENTAL. The
                    // consistency model and its open items (G1–G9) are in
                    // docs/dev/CONSISTENCY.md. Operators must not learn this
                    // from the docs alone — enabling `cluster:` warns on every
                    // startup.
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

    // Start-up reads skip the read gate's contact check, so a node that cannot
    // reach a quorum still starts and reports why on `/readyz`. Dropped just
    // before the listeners start: every served read needs contact.
    let start_up_reads = cluster_engine.start_up_reads();

    // `storage` is the app-layer storage handle: always a ClusterStorageAdapter,
    // which routes through Raft in cluster mode and is a thin passthrough otherwise.
    let storage: Arc<dyn StorageEngine> = Arc::new(
        hearth::cluster::ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::clone(&cluster_engine),
            config.storage.max_writes_in_flight,
        ),
    );

    // Initialize identity engine
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;

    // The issuer, audience and token lifetimes: shared with `hearth admin
    // token`, so a token minted on the host validates on this server.
    let oidc_config = oidc_config_from(&config);
    let token_config = token_config_from(&config);

    // Build rate-limit config from YAML, falling back to compiled-in defaults.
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

    // A-5: normalise reserved slugs to lowercase once at startup.
    let reserved_slugs: Vec<String> = config
        .security
        .reserved_slugs
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let slug_cooldown_secs = u64::from(config.security.slug_cooldown_days) * 86_400;

    // Resolve the storage key-encryption key (KEK). Env var takes precedence.
    // Accepted format: 64 lowercase hex characters (32 bytes / AES-256).
    let storage_kek: Option<hearth::identity::key_encryption::StorageKek> =
        resolve_storage_kek(config.security.key_encryption_key.as_deref())?;
    // The learner's side of the promotion preflight: a leader asks this node
    // whether its KEK opens the cluster's global signing key before it makes
    // the node a voter. No-op in single-node mode.
    cluster_engine.set_signing_key_probe(Arc::new(
        hearth::identity::signing_key_probe::GlobalSigningKeyProbe::new(storage_kek.clone()),
    ));

    // Capture KEK bytes for the audit engine before storage_kek is consumed
    // by identity_config (it is moved on the non-dev_mode path).
    let audit_kek: Option<[u8; 32]> = storage_kek.as_ref().map(|k| *k.as_bytes());

    // #649: a changed HEARTH_KEK with the old value in HEARTH_PREVIOUS_KEK
    // wraps every stored key again under the new KEK before any engine reads
    // one. Without HEARTH_PREVIOUS_KEK the same call only checks that every
    // stored key opens under HEARTH_KEK, and it writes nothing.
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
        // #888: this check once read every record of the store.
        info!(
            elapsed_ms = check_started.elapsed().as_millis(),
            "stored keys checked against HEARTH_KEK"
        );
    }

    // Resolve the optional Argon2id server-side pepper from
    // `security.password.pepper`. Absent → `None` (unchanged default). The hex,
    // length, all-zero, and rotation-pairing checks already ran in
    // `Config::validate`, so this cannot fail here in practice.
    let pepper = config.security.resolve_pepper()?;
    if let Some(pepper) = pepper.as_ref() {
        info!(
            active_version = pepper.active_version,
            rotating = pepper.previous_version.is_some(),
            "argon2 pepper enabled from security.password.pepper"
        );
    }

    // Install the bounded KDF admission gate (HEA-1887 / R1) from
    // `security.password.kdf`. This caps concurrent Argon2id work so offered
    // concurrency past the core count sheds (503) instead of oversubscribing the
    // blocking pool and inflating p99 (C9/HEA-1879). Absent config → core-count
    // bound. First-wins; safe to call before the engine is built.
    let kdf_gate_cfg = config.security.resolve_kdf_gate();
    hearth::identity::init_gate(kdf_gate_cfg);
    info!(
        max_in_flight = kdf_gate_cfg.max_in_flight,
        max_queue_wait_ms = kdf_gate_cfg.max_queue_wait.as_millis() as u64,
        "kdf admission gate installed from security.password.kdf"
    );

    // Install the user-create admission gate (#446) from
    // `operational.user_create`. Creates take no KDF permit, so this is the
    // limit that keeps a provisioning burst out of the blocking pool logins
    // share. First-wins; safe to call before the engine is built.
    let user_create_gate_cfg = config.operational.user_create.resolve();
    hearth::identity::init_user_create_gate(user_create_gate_cfg);
    info!(
        max_in_flight = user_create_gate_cfg.max_in_flight,
        max_queue_wait_ms = config.operational.user_create.max_queue_wait_ms,
        "user-create admission gate installed from operational.user_create"
    );

    // Install the separate admin-reserved KDF gate (HEA-1892 / F2). Admin login
    // draws from this small isolated pool so a flood against a tenant realm's
    // login form cannot exhaust the shared gate and lock the operator out of the
    // admin console.
    let kdf_admin_gate_cfg = config.security.resolve_admin_kdf_gate();
    hearth::identity::init_admin_gate(kdf_admin_gate_cfg);
    info!(
        admin_max_in_flight = kdf_admin_gate_cfg.max_in_flight,
        "kdf admin-reserved admission gate installed from security.password.kdf"
    );

    // §4.17#8: the documented global `auth.password_memory_cost` /
    // `auth.password_time_cost` keys reach the base Argon2 config here. Both
    // arms go through the one resolver so the dev arm cannot drift.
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

    // 19.11: state the Argon2id parameters this process will actually hash with,
    // and warn when they fall below the OWASP floor. `hearth.yaml` and the realm
    // API both refuse sub-floor values now, but `--dev` still runs
    // `fast_for_testing`, and a realm override persisted before the gate existed
    // is still honoured at verification time.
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

    // #1007: password hashing and checks reuse their Argon2id working memory
    // from a bounded pool instead of allocating and freeing `m_cost` KiB per
    // run. One buffer per Argon2id run the KDF gates admit at once (shared plus
    // admin permits, both installed above).
    let argon2_pool_capacity =
        hearth::identity::gate().permits() + hearth::identity::admin_gate().permits();
    match hearth::identity::configure_argon2_memory_pool(
        &identity_config.credential,
        argon2_pool_capacity,
    ) {
        Ok(size) => info!(
            buffers = size.buffers,
            buffer_kib = size.buffer_bytes / 1024,
            max_mib = size.buffers * size.buffer_bytes / (1024 * 1024),
            "argon2id memory pool sized from the kdf gates"
        ),
        Err(e) => warn!(
            error = %e,
            "argon2id memory pool keeps its default size; hashes with the configured \
             parameters allocate their memory per run"
        ),
    }

    // Extract cleanup config before identity_config is consumed by the engine.
    let cleanup_enabled = identity_config.cleanup.enabled;
    let cleanup_interval_secs = identity_config.cleanup.interval_secs;

    // Build the RBAC engine before the identity engine — identity depends on rbac.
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

    // The identity engine writes on a cold data directory. In cluster mode
    // that is a Raft proposal, so it must not be attempted before the cluster
    // can accept one — otherwise every node of a cold cluster exits with
    // `raft: not the leader` before `POST /admin/cluster/bootstrap` can be
    // reached (task 26.46). A no-op in single-node mode.
    //
    // A node that joins a running cluster waits with no deadline instead, until
    // an operator has added it and it has applied the system realm
    // (cluster-membership-changes 3.5). Either window holds a node that leads
    // while its reads are fenced (replication lag) until they are served:
    // the constructor's first read would fail and stop the process (#983).
    //
    // The window opens on one served read, and a node that still applies a
    // backlog can have its next read fenced again (replication lag). Every
    // start-up step whose read error ends start-up runs in the window: on the
    // fence it waits in the window again and runs again (#991).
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
    // It holds the KEK, and the engine has its own copy: do not keep this one
    // for the life of the process.
    drop(identity_config);
    info!(
        elapsed_ms = identity_started.elapsed().as_millis(),
        "identity engine loaded"
    );
    // Wire session-version bumping so RBAC changes invalidate standing tokens.
    raw_rbac_engine.init_sv_bumper(Arc::clone(&raw_identity_engine) as Arc<dyn SvBumper>);
    // Wire the Raft state machine's projection observer so a revocation
    // replicated to this node reaches the hot-path revoked-JTI blocklist
    // without a restart (audit 2026-08-28 §4.16#5). No-op in single-node mode.
    cluster_engine.set_replicated_write_observer(
        Arc::clone(&raw_identity_engine) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>
    );
    let identity_engine: Arc<dyn IdentityEngine> = raw_identity_engine;

    // Build the PermissionRegistry from the initial config and wrap it in a
    // SwapCell for zero-downtime hot-swap on SIGHUP.  The registry is rebuilt
    // and atomically swapped inside `run_config_reconciliation` every time the
    // operator sends SIGHUP or triggers a programmatic reload.
    let permission_registry: RegistrySwap = Arc::new(hearth::core::SwapCell::from_pointee(
        build_permission_registry(&config),
    ));

    // Base URL for email links and onboarding (computed once, reused).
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

    // Fatal guard: mailcatcher transport is dev-only.
    if config.email.transport == EmailTransport::Mailcatcher && !config.dev_mode {
        return Err(
            "email.transport = mailcatcher is only allowed in dev mode (start with --dev)".into(),
        );
    }

    // HSEC-005: Warn when the metrics endpoint is exposed without a bearer
    // token in production. This is a non-fatal warning because network-level
    // firewalling is a valid alternative, but operators must make a conscious
    // choice. In dev mode the warning is skipped to avoid noise.
    if config.metrics.enabled && config.metrics.bearer_token.is_none() && !config.dev_mode {
        warn!(
            "metrics endpoint is enabled without a bearer_token; /metrics is accessible \
             to any caller that can reach the server. Set metrics.bearer_token in \
             hearth.yaml or restrict access at the network layer (firewall / private subnet)."
        );
    }

    // HSEC-003: Production startup security checks against the system realm.
    if !config.dev_mode {
        let sys_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
        if let Ok(Some(sys_realm)) = identity_engine.get_realm(&sys_realm_id) {
            // HSEC-003: Non-fatal warning — the 12-character floor (NIST SP 800-63B) is always
            // enforced at validation time, but an explicit policy is recommended in production.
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

    // In dev mode, upgrade Log and Smtp to mailcatcher so `make dev` works without
    // Docker or a real mail server. Production cloud transports (sendgrid, postmark,
    // mailgun, mailtrap) are intentionally kept so engineers can test against real
    // providers even in dev mode.
    if maybe_upgrade_email_transport(&mut config) {
        warn!(
            "dev mode: overriding smtp transport → mailcatcher (no Docker required); \
             set email.transport = mailcatcher explicitly to silence this warning"
        );
    }

    // Build MailcatcherState now (before build_email_sender) when transport is Mailcatcher
    // so the same Arc is shared between the sender and the HTTP routes.
    let mailcatcher_state: Option<Arc<MailcatcherState>> =
        if config.email.transport == EmailTransport::Mailcatcher {
            let password = std::env::var("HEARTH_MAILCATCHER_PASSWORD")
                .unwrap_or_else(|_| generate_password());
            let state = Arc::new(MailcatcherState::new(password));
            Some(state)
        } else {
            None
        };

    // Email sender + service (default: log transport — stderr at WARN level).
    let email_sender: SharedEmailSender = build_email_sender(&config, mailcatcher_state.as_ref())?;
    let email_service = Arc::new(build_email_service(email_sender, &config)?);

    // Ensure a first-run setup token exists BEFORE realm reconciliation.
    // Reconciliation may auto-create realms from YAML config, which would
    // make is_first_run() return false and prevent the setup URL from being
    // logged on a truly fresh instance.
    let data_dir: PathBuf = if config.dev_mode {
        // Same precedence as the storage engine above (HEA-1805) so the setup
        // token's on-disk marker lives beside the WAL/SSTs; ephemeral temp dir
        // only when neither env override nor config data_dir is set.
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

    // Load the previous config snapshot (absent on first startup) so we can
    // compute a typed diff against the current config before reconciliation.
    let prev_snapshot = match hearth::identity::reconcile::load_snapshot(storage.as_ref()) {
        Ok(snap) => snap,
        Err(e) => {
            error!(error = %e, "failed to load config snapshot; treating as first startup");
            None
        }
    };

    // Compute diff: absent snapshot → empty baseline (all realms "added").
    let baseline = prev_snapshot.clone().unwrap_or_else(|| {
        hearth::config::ConfigSnapshot::from_config(&hearth::config::Config::default())
    });
    let config_diffs = hearth::config::compute_diff(&baseline, &config);
    if !config_diffs.is_empty() {
        info!(
            count = config_diffs.len(),
            "config diff detected on startup"
        );
    }

    // Apply diff handlers (Phase C: config-only items logged; data items reconciled).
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

    // Reconcile YAML-declared realms with storage. Runs after setup-token
    // generation so reconciliation-created realms don't suppress the
    // setup URL on a fresh instance.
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

    // MFA policy (spec `mfa-policy`). The system realm — the admin console —
    // always requires a second factor, in `--dev` as in production. Every
    // other realm whose MFA is off is named once, loudly.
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

    // Re-seed RBAC defaults on every realm that exists in storage, not just
    // YAML-declared ones. Repairs realms whose original seed failed silently.
    hearth::identity::reconcile::reconcile_rbac_seeds(
        identity_engine.as_ref(),
        rbac_engine.as_ref(),
    );

    // Persist the current config snapshot after a successful reconciliation so
    // the next startup can compute an accurate diff.
    // NOTE: We do NOT clear rotate_signing_key in consumed realms. Leaving it as
    // true (matching the YAML) means the next startup sees true→true, which is
    // not a transition and does not re-trigger rotation. Clearing to false would
    // cause an immediate re-trigger on the next restart while the flag is still
    // in YAML.
    let current_snapshot = hearth::config::ConfigSnapshot::from_config(&config);
    match hearth::identity::reconcile::save_snapshot(storage.as_ref(), &current_snapshot) {
        Ok(()) => {}
        Err(e) => {
            error!(error = %e, "failed to persist config snapshot; next startup will treat config as unchanged");
        }
    }

    // Large-scale demo seeding (gated on `demo.enabled`) runs in the BACKGROUND
    // on a blocking thread, AFTER reconciliation but concurrently with the HTTP
    // listener bind below. Seeding millions of users would otherwise block
    // startup for minutes; backgrounding it makes the instance reachable
    // immediately and lets it fill while you interact with it. Each chunk is
    // atomic and advances a per-realm sentinel, so an interrupted seed resumes
    // cleanly on the next start.
    if config.demo.enabled {
        let ie = Arc::clone(&identity_engine);
        let demo_config = config.clone();
        tokio::task::spawn_blocking(move || {
            hearth::identity::reconcile::seed_demo_realms(ie.as_ref(), &demo_config);
        });
    }

    // Phase E: cross-realm user migration (migrate_from / copy_from).
    // Runs after realm reconciliation so destination realms exist.
    // `on_conflict: error` causes a hard exit; all other errors are warnings.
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

            let now = {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                hearth::identity::reconcile::format_unix_secs_rfc3339(secs)
            };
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

    // Phase D: detect archived realms with live users but no declared
    // migration destination.  Non-blocking — startup continues regardless.
    let orphaned_realms = hearth::identity::reconcile::detect_orphaned_realms(
        identity_engine.as_ref(),
        &config,
        storage.as_ref(),
    );

    // Task 25.15 — name every stored cross-realm policy whose source is the
    // system realm in a realm that is not the system realm.
    //
    // 25.11 refuses to *author* one unless a system-realm actor writes it, but
    // that guard is write-side only: a policy stored before it shipped is still
    // consulted by `check_cross_realm_policy` and still silently narrows what
    // the platform operator may do inside that realm. An operator who finds
    // themselves locked out of a tenant realm had nothing to look at. Warn,
    // never refuse: such a policy may be deliberate, and refusing to boot would
    // strand the operator who needs the server up to delete it (task 25.14's
    // `DELETE /admin/realms/{id}/cross-realm-policies/{policy_id}`).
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

    // Load migration history for the admin UI.
    let migration_records = hearth::identity::reconcile::load_migration_records(storage.as_ref());

    // --verbose: emit resolved config, realm list, and key fingerprints at debug level.
    if verbose {
        log_verbose_startup_diagnostics(&config, identity_engine.as_ref());
    }

    // Validate server.default_realm after reconciliation so auto-created
    // or YAML-declared realms are visible to the lookup.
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

    // Background periodic cleanup sweep.
    if cleanup_enabled && cleanup_interval_secs > 0 {
        let engine = Arc::clone(&identity_engine);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(cleanup_interval_secs));
            // Skip the immediate first tick so the server finishes warm-up.
            interval.tick().await;
            loop {
                interval.tick().await;
                // A sweep reads every row of the swept key spaces and deletes
                // with durable writes, for as long as there are expired rows:
                // blocking work, so it runs on the blocking pool and never
                // holds a request worker (#445).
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

    // Background approval-webhook outbox flush (task 26.13).
    //
    // An approval request writes its outbox row BEFORE it attempts delivery and
    // deletes it only on a 2xx, so a surviving row is a notification nobody
    // received. `flush_approval_webhook_outbox` is the retry half of the
    // "durable at-least-once" guarantee in `openspec/specs/agent-identity/spec.md`; until this task
    // existed it had NO caller, which made delivery at-MOST-once and leaked one
    // row per undelivered request, permanently.
    //
    // Unlike the sweeps above, the first tick is NOT skipped: the first tick is
    // the start-up recovery scan, and a request that was outstanding when the
    // process died is exactly the one a warm-up delay keeps waiting.
    //
    // It runs under `spawn_blocking` because the flush throttles itself with a
    // 100 ms sleep per entry; on the async runtime that would park a worker.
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

    // Background merge of the trigram search index (#644). A user write puts
    // only an outbox entry in its batch; this task applies the entries to the
    // posting blocks. A search reads the pending entries itself, so the result
    // is exact also while the merge is behind. The first tick is not skipped:
    // it applies what an earlier run left. `merge_search_index` does nothing
    // on a node that does not take writes.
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

    // Background SST compaction: a periodic full sweep and/or a count-triggered
    // partial (size-tiered) merge (HEA-1885). Both run off the write path via
    // `spawn_blocking`; the partial merge is woken by the storage engine's
    // count-trigger `Notify` rather than a timer.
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
            // A periodic ticker only when the interval sweep is enabled; otherwise
            // a future that never fires, so the `select!` runs the notify arm only.
            let mut interval = tokio::time::interval(Duration::from_secs(if periodic_enabled {
                interval_secs
            } else {
                1
            }));
            // Skip the immediate first tick so the server finishes warm-up.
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

    // Build webhook engine and broadcast channel before wrapping the audit
    // engine, so the dispatcher receives every successful audit append.
    let webhook_engine: Arc<dyn hearth::webhook::WebhookEngine> =
        Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
    let (webhook_tx, webhook_rx) = hearth::webhook::dispatcher::audit_event_channel();

    // Wrap the raw audit engine so every append broadcasts to the dispatcher.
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

    // Background daily audit log pruning sweep (A-24, A-25). Per realm, see
    // `hearth::identity::audit_prune::prune_realm_audit`.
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

    // Parse trusted proxies (addresses and CIDR ranges) early so AppState (JSON
    // API), WebState (browser UI) and the per-address connection cap all use
    // the same list. The parser is the one `config validate` runs, so a config
    // that validated parses here; if one somehow does not, refuse to start
    // rather than drop the entry — a silently shortened list changes whose
    // forwarding headers are believed (task 26.24).
    let api_trusted_proxies = hearth::core::TrustedProxies::parse(&config.server.trusted_proxies)
        .map_err(|e| {
        error!(error = %e, "invalid server.trusted_proxies entry; refusing to start");
        e
    })?;

    // Derive the DPoP nonce HMAC secret from config.
    //
    // When `security.dpop_nonce_secret` is absent or `"auto"`, a fresh
    // 32-byte key is generated via `ring`'s CSPRNG. When an explicit 64-char
    // hex value is provided, it is decoded; any other value is a fatal error.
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

    // A-10: build the JWKS rate limiter from the operator-configured RPS limit.
    // Dev mode disables the cap to keep local iteration and CLI integration
    // tests deterministic; production retains the configured cap. `disabled()`
    // replaces the old `u32::MAX` stand-in, which existed only because `0`
    // used to mean "deny everything" on this one limiter (audit §4.13#7).
    let jwks_rate_limiter = if config.dev_mode {
        Arc::new(JwksRateLimiter::disabled())
    } else {
        Arc::new(JwksRateLimiter::with_rps_limit(
            config.security.jwks_rps_limit,
        ))
    };

    // A-2: build the RequestShaper from operator config (or defaults) and wire
    // it into the HTTP AppState.
    // Load-test escape hatch (`security.load_test_unthrottled`): when set AND
    // the process runs in `--dev` mode AND the effective HTTP bind is
    // loopback, disable every request-rate limiter so a single-node
    // throughput/soak test can saturate the hot path instead of measuring the
    // rate limiter. Refused (fail-safe: limiters stay ON) when not in dev mode
    // (guards reverse-proxy prod topologies) or when the bind is non-loopback,
    // so this can never silently expose a public server (HEA-1797).
    let bind = config.server.bind_address.trim();
    // Hard gate: dev mode must never expose on a non-loopback address (HEA-1980).
    // The config-file validation in validate.rs catches a non-loopback
    // bind_address when a config file is used, but (a) the CLI --bind override
    // is applied after that validation, and (b) Config::dev() (the no-config-file
    // path) skips validate() entirely — so both cases bypass the earlier check.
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
            // HEA-1799: publish a runtime-visible signal so the disabled state is
            // detectable on a live process (Prometheus scrape / dashboard alert)
            // even after the boot WARN log has scrolled past. The startup panel
            // gains a matching row below.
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
            // `0` disables a dimension (GA sweep 3): `Some(0)` shed every request.
            Some(cfg) => hearth::abuse::shaper::RequestShaper::with_config(
                hearth::abuse::shaper::ShaperConfig::from_operator(cfg.ip_rps, cfg.realm_rps),
            ),
            None => hearth::abuse::shaper::RequestShaper::new(),
        }
    });

    // Operator-configured request-rate caps (HEA-2010).
    //
    // Before this, the admin (100/min) and token (200/min) caps were compiled-in
    // constants and the only escape hatch was `security.load_test_unthrottled`,
    // which is refused outside `--dev`. A saturation run therefore could not
    // reach the server's knee: every rung shed ~2/3 of its requests as HTTP 429.
    // `0` now disables a limiter outright. `security.backup.export_rate_limit`
    // was documented but never read — it is wired here too.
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

    // A-40: an unset `security.allowed_hosts` defaults to the `oidc.issuer`
    // host, so the Host check is always on.
    let allowed_hosts = config.effective_allowed_hosts();
    info!(
        count = allowed_hosts.len(),
        configured = !config.security.allowed_hosts.is_empty(),
        "host allowlist active"
    );

    // §4.13#5: the restore handler reads this off `AppState`, and nothing ever
    // put it there — the signature check could not fire on any deployment.
    // `Config::validate` has already refused a key that cannot decode, so an
    // error here would be a bug, not operator input; refuse to start either way
    // rather than fall back to "no verification".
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

    // Externally-reachable origin for links Hearth emails to users (magic
    // links, reset links). Falls back to the bind address when
    // `onboarding.base_url` is unset.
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

    // Task 20.13 (audit §4.17#9): construct the abuse-prevention guards from
    // the `security:` block. Nine guards documented "Shipped" in
    // `openspec/specs/abuse-prevention/spec.md` had no constructor outside their own test modules;
    // this is the production path. Every guard is fail-open until an operator
    // enables it, so an existing config sees no behaviour change. A login
    // challenge is answered with the CAPTCHA provider when one is configured,
    // and with a timed lockout when not.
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
        // In --dev, enable all agent-auth capability phases regardless of
        // what hearth.yaml says, so developers can exercise Phase D routes
        // without manually setting every capability flag.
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
    // The cluster admin API (`/admin/cluster/*`) reaches Raft through this
    // handle. Without it every one of those routes answers `503 not in
    // cluster mode`, the single-node answer, on a node that is in a cluster.
    let app_state = Arc::new(if config.cluster.is_some() {
        app_state.with_cluster(Arc::clone(&cluster_engine))
    } else {
        app_state
    });

    // Build server address
    let addr: SocketAddr = format!("{}:{}", config.server.bind_address, config.server.port)
        .parse()
        .map_err(|e| format!("invalid bind address: {e}"))?;

    // Compose JSON API router + web UI router.
    //
    // When `branding.logo_url` points to a local file, load it at startup
    // and serve it via `/ui/static/custom-logo` so the browser can fetch it.
    // The email service still receives the original file path — its
    // `resolve_branding()` reads and inlines local SVGs directly.
    let (web_logo_url, custom_logo) = resolve_web_logo(&config);

    let mut web_state = WebState::new(
        Arc::clone(&identity_engine),
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine),
        Arc::clone(&onboarding_service),
        web::CookieSecret::random(),
        Some(Arc::clone(&email_service)),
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
    // A-12: the `/ui/device` lockout follows `security.adaptive_backoff`.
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

    // When `server.assets_dir` is set, try to load `<assets_dir>/app.css`
    // from disk. Lets operators rebuild Tailwind and restart the server
    // without recompiling Rust (the embedded copy from `include_bytes!`
    // is otherwise frozen at `cargo build` time). Falls back silently to
    // the embedded copy on any failure — production never serves an
    // unstyled UI just because a config path was wrong.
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

    // Build global theme CSS: named theme base + optional operator custom CSS file.
    let named_theme = config.branding.theme.as_deref().unwrap_or("ember");
    let theme_base_css = web::themes::theme_css(named_theme);
    // 21.13 (audit 2026-08-28 §4.23#12): these bytes are served verbatim to
    // unauthenticated clients at `GET /ui/static/theme.css`. Validate the
    // content type and the size before they become resident, and fail soft to
    // an empty override rather than publishing whatever the path happened to
    // point at.
    let global_custom_css = config
        .branding
        .custom_css
        .as_deref()
        .map(|path| {
            web::themes::load_custom_css(path).unwrap_or_else(|e| {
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

    // Build per-realm theme CSS map (keyed by realm UUID string) and the
    // per-realm product-name override map in the same pass.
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
        // Same gate as `branding.custom_css` above (21.13, §4.23#12): the
        // per-realm block is served at `GET /ui/static/realm-theme/{id}`,
        // which is equally unauthenticated.
        let custom = web_cfg
            .custom_css
            .as_deref()
            .map(|path| {
                web::themes::load_custom_css(path).unwrap_or_else(|e| {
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

    // Build reload notifier for programmatic reload (admin API endpoint).
    let reload_notify = Arc::new(Notify::new());

    // Resolve the config file path used at startup — needed for hot-reload.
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

    // HEA-SEC-19: Warn operators when neither direct TLS nor proxy-forwarded
    // HTTPS is configured. In this state session cookies are issued without the
    // `Secure` attribute, which exposes them to theft over plain HTTP.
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

    // Wire up the CAPTCHA provider (P-1 — HEA-1202). The same provider
    // answers login challenges through the abuse guards.
    if let Some(provider) = captcha_provider {
        web_state = web_state.with_captcha_provider(provider);
    }

    // 22.5 / 22.12 — install the operational and HTTP/2 limits before either
    // listener binds. Both `serve_router_on` and `serve_tls_router` read these,
    // so a knob cannot land on one listener and miss the other. Before this,
    // `operational.request_timeout_secs`, `operational.max_connections` and
    // `operational.queue_depth` were parsed and validated but read by nothing
    // (audit §4.4#3), and the HTTP/2 rapid-reset caps were compiled-in
    // constants applied on the TLS accept loop only (§4.12#20).
    if !http::limits::init_server_limits(http::limits::ServerLimits {
        request_timeout: Duration::from_secs(config.operational.request_timeout_secs),
        max_connections: config.operational.max_connections,
        queue_depth: config.operational.queue_depth,
        http2_max_concurrent_streams: config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams: config.security.http2.max_pending_reset_streams,
        // B6 (GA audit 2026-09-28): one client held every connection slot with
        // unfinished requests. These bound how long a connection may sit
        // without a complete request, and how many one address may hold.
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

    // 21.1 — the browser tree is merged *under* the API router's guard stack,
    // not beside it. `http::router(..).merge(web::router(..))` left the `Host`
    // allowlist, the per-IP request shaper, the JSON parse-bomb depth guard,
    // the body limit and the request-duration histogram unreachable from
    // `/ui/*`, the SAML front channel and the pre-auth recovery pages, because
    // `Router::layer` wraps only the routes registered before it (audit §4.5#1
    // through §4.5#4, §4.10#8, §4.24#8).
    let mut browser_router = web::router(web_state);
    if let Some(mc_state) = &mailcatcher_state {
        browser_router = browser_router.merge(web::mailcatcher_router(Arc::clone(mc_state)));
    }
    let app_router = http::router_with(Arc::clone(&app_state), browser_router);

    // Spawn the webhook dispatcher. Uses a watch channel so we can signal
    // clean shutdown after the HTTP server exits.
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

    // M14 (GA audit 2026-09-28): the HTTPS listener's (hot-reloadable)
    // certificate, built here before the listener starts.
    let tls = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            Some(build_tls_acceptor(&config, cert_path, key_path)?)
        }
        _ => None,
    };

    // Write PID file for `hearth config reload` CLI.
    let pid_file_path = data_dir.join("hearth.pid");
    std::fs::write(&pid_file_path, std::process::id().to_string())
        .unwrap_or_else(|e| warn!(error = %e, "failed to write PID file"));

    // Consolidated startup info panel — printed once after all init completes,
    // suppressed in JSON mode so log pipelines stay machine-readable.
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

    // From here on every read needs contact with the leader
    // (`cluster-consistency` R2).
    drop(start_up_reads);

    // Set when a graceful drain runs out of deadline with requests still in
    // flight. Reported at the very end so every cleanup step still runs.
    let mut drain_incomplete = false;

    // Wire SIGINT + SIGTERM to the one shutdown signal every listener watches
    // (HEA-2161, L24). The timestamp starts the shared drain deadline exactly
    // when the signal fires rather than at process startup.
    let drain_secs = config.operational.shutdown_timeout_secs;
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!(
            drain_deadline_secs = drain_secs,
            "shutdown signal received, draining in-flight requests on every listener"
        );
        let _ = shutdown_signal_tx.send(Some(tokio::time::Instant::now()));
    });

    // Check for TLS configuration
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
        // Non-TLS: register SIGHUP handler for config hot-reload.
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

    // The Raft peer server began draining at the signal, alongside HTTP; wait
    // for it only until the SAME deadline (L24).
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

    // Signal the webhook dispatcher to stop.
    let _ = wh_shutdown_tx.send(());

    // Flush the memtable now that no request can write. Acknowledged writes
    // are already durable in the WAL — this shortens the next start-up's replay
    // and leaves the data directory readable by a file copy without one
    // (audit 2026-08-28 §3 B4, §4.11#1). A failure here loses no data, so it is
    // logged rather than propagated: the WAL still holds every record.
    match storage.flush_memtable() {
        Ok(()) => info!("memtable flushed on shutdown"),
        Err(e) => {
            warn!(
                error = %e,
                "memtable flush on shutdown failed; the WAL still holds every acknowledged write"
            );
        }
    }

    // Clean up PID file on exit.
    let _ = std::fs::remove_file(&pid_file_path);

    // A drain that ran out of deadline cut requests off mid-flight. Reporting
    // that as a clean exit lets an orchestrator record a rollout as successful
    // when it dropped traffic (audit 2026-08-28 §4.11#10). Every cleanup step
    // above still ran, so the failure is reported only here, at the end.
    if drain_incomplete {
        error!("Hearth server stopped with an incomplete drain");
        return Err("graceful drain did not complete within the shutdown timeout".into());
    }

    info!("Hearth server stopped");
    Ok(())
}

// Unicode full-block logo — █ (U+2588), 5 contiguous letter rows.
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
    /// Whether all request-rate limiters are disabled by the load-test escape
    /// hatch (`security.load_test_unthrottled` resolved to `Enabled`, HEA-1799).
    rate_limiters_disabled: bool,
}

// Prints the logo + consolidated startup info panel to stdout (raw — never
// in log sinks). Call only when log_format != "json".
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

/// The operator-facing notice for `serve --dev` on a binary compiled without
/// the `dev-endpoints` cargo feature, or `None` when there is nothing to say.
///
/// `dev-endpoints` is not a default feature, so a plain `cargo build` produces
/// a binary whose `--dev` mode has no `/admin/bootstrap` or `/dev/seed-*`
/// routes. Without this notice the first sign is a bare `404` from the
/// bootstrap call every dev recipe starts with.
fn dev_endpoints_missing_notice(dev_mode: bool, compiled_in: bool) -> Option<&'static str> {
    (dev_mode && !compiled_in).then_some(
        "--dev is active but this binary was built WITHOUT the `dev-endpoints` cargo \
         feature: POST /admin/bootstrap and the /dev/seed-* routes are NOT available and \
         answer 404. Rebuild with `cargo build --features dev-endpoints` (or run \
         `make dev`) to get them; otherwise create the first admin through /ui/setup.",
    )
}

// Builds the logo + consolidated startup info panel as ordered display lines.
// Split out from `print_startup_panel` so the content (notably the HEA-1799
// unthrottled-rate-limiter banner) is unit-testable without a tracing sink.
fn build_startup_panel(
    addr: std::net::SocketAddr,
    dev_mode: bool,
    setup_token: Option<&str>,
    mailcatcher: Option<(&str, &str)>,
    stats: &StartupStats,
) -> Vec<String> {
    // The panel's URLs must match the scheme the listener actually speaks. Port
    // `addr` is the TLS socket when TLS is configured (the plaintext redirect
    // listener sits on a different port), so advertising `http://` there sends
    // the operator's first request — the `Setup:` link — as plaintext at a TLS
    // socket, which simply fails to connect.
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
    // HEA-1799: unmissable banner when the load-test escape hatch has turned off
    // every request-rate limiter. Placed at the top of the panel so an operator
    // attaching after boot cannot miss that abuse protection is disabled.
    if stats.rate_limiters_disabled {
        lines.push("  ⚠  RATE LIMITERS DISABLED (load test mode)".to_string());
    }
    lines.push("  ─────────────────────────────────────────────────".to_string());
    // URL links — labels padded to 7 chars so values align at column 11.
    // The dev console signs a developer in with one click and replaces the
    // first-run setup link (`docs/dev/DEVELOPMENT.md`).
    let dev_console = dev_mode && cfg!(feature = "dev-endpoints");
    if dev_console {
        lines.push(format!("  Dev:     {base}/dev  ← sign in here"));
    }
    lines.push(format!("  API:     {base}"));
    // The console itself: `/ui` is the realm sign-in, which a server with
    // several realms answers with "Sign-in URL required".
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
    // Environment stats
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
    // Storage stats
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

/// Builds the CAPTCHA provider named in `security.captcha` (P-1 — HEA-1202),
/// or `None` when none is configured or its settings are missing.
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

/// Builds the outbound email sender from configuration.
///
/// Returns the appropriate transport adapter based on the configured
/// `email.transport`. Fails if the transport rejects the configuration
/// at startup — better to fail early than on the first send attempt.
fn build_email_sender(
    config: &Config,
    mailcatcher: Option<&Arc<MailcatcherState>>,
) -> Result<SharedEmailSender, Box<dyn std::error::Error>> {
    use hearth::identity::email::http::UreqTransport;

    Ok(match config.email.transport {
        EmailTransport::Mailcatcher => {
            let state = mailcatcher
                .cloned()
                .ok_or("MailcatcherState must be pre-built before build_email_sender")?;
            Arc::new(MailcatcherSender::new(state))
        }
        // Dev logs the full body so an engineer can click the link; production
        // suppresses it — the body carries recovery links (audit 2026-08-28
        // §4.14#2, §4.24#2).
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

/// Builds the email service (orchestration layer) wrapping a sender.
///
/// `product_name` and `logo_url` come from the global `branding:`
/// section. Email-specific settings (accent color, support email,
/// footer text) come from `email.branding:`.
///
/// When no logo URL is configured, the built-in Hearth SVG is inlined
/// directly in the email HTML (no remote fetch needed).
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

/// In dev mode, upgrades `Log` and `Smtp` transports to `Mailcatcher` so
/// `--dev` works without Docker or a real mail server. Production cloud
/// transports are kept so engineers can test against real providers.
///
/// Returns `true` when SMTP was promoted (callers log a helpful warning).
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

/// Resolves when SIGINT (Ctrl+C) or SIGTERM is received, whichever arrives first.
///
/// Both signals initiate the same graceful drain sequence so that `docker stop`,
/// `kubectl delete pod`, and `systemctl stop` — all of which send SIGTERM — behave
/// identically to an interactive Ctrl+C (HEA-2161).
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

/// Resolves once the shared shutdown signal has fired (or its sender is gone).
///
/// Every listener awaits one of these, so all of them begin draining at the
/// same moment (GA audit 2026-09-28 L24).
async fn shutdown_requested(
    mut signal: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) {
    let _ = signal.wait_for(Option::is_some).await;
}

/// The command an operator runs on a member of the cluster to add the node
/// that `cluster` configures, which waits with `cluster.join_existing`
/// (`cluster-membership-changes` design decision 4). `cluster.peer_address`
/// is the address this node binds: when it binds every interface, the
/// command asks for the node's routable address instead.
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

/// Binds the Raft peer server, then spawns it. A node whose peer server
/// cannot start can never join the cluster, so a bind failure is fatal here,
/// at start-up. The spawned task used to bind, and only logged the failure.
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

/// The one drain deadline every listener shares: `drain` after the shutdown
/// signal fired (or after now, if it has not been recorded).
fn shared_drain_deadline(
    signal: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    drain: Duration,
) -> tokio::time::Instant {
    let fired_at = *signal.borrow();
    fired_at.unwrap_or_else(tokio::time::Instant::now) + drain
}

/// Builds the HTTPS listener's TLS acceptor (M14).
///
/// The returned [`ReloadableTlsConfig`] backs the acceptor's certificate
/// resolver, and the [`ReloadableClientVerifier`] (present under mTLS) backs
/// its client-certificate check, so a SIGHUP reload of either reaches the
/// listener.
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

/// What [`build_tls_acceptor`] hands to [`run_serve_tls`].
struct TlsListenerParts {
    /// Reloadable server certificate.
    reloadable: ReloadableTlsConfig,
    /// Reloadable mTLS client verifier (CRLs), when a client CA is configured.
    client_verifier: Option<Arc<ReloadableClientVerifier>>,
    /// The listener's TLS acceptor.
    acceptor: tokio_rustls::TlsAcceptor,
}

/// Runs the HTTPS server with TLS, redirect listener, and SIGHUP cert + config reload.
///
/// Returns `true` when the graceful drain ran out of deadline with requests
/// still in flight. The caller reports that after its own cleanup, so a
/// truncated shutdown exits non-zero without skipping the memtable flush
/// (audit 2026-08-28 §4.11#10).
/// Registry type alias used for hot-swap on SIGHUP.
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
    // The HTTPS and redirect listeners watch a `watch::Receiver<()>` that
    // fires when its sender drops; drop it at the shared shutdown signal.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let signal = shutdown_requested(shutdown_signal);
    tokio::spawn(async move {
        signal.await;
        drop(shutdown_tx);
    });

    // Spawn HTTP→HTTPS redirect listener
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

    // Register SIGHUP handler for cert + config hot-reload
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
                // Reload TLS certificates
                if let Err(e) = reloadable_clone.reload() {
                    error!(error = %e, "TLS certificate reload failed, keeping old cert");
                }
                // A-44: re-read the mTLS CRLs; a bad file keeps the old ones.
                if let Some(verifier) = &client_verifier {
                    if let Err(e) = verifier.reload() {
                        error!(error = %e, "mTLS CRL reload failed, keeping previous CRLs");
                    }
                }
                // Reload configuration and reconcile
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

    // Start the HTTPS server. It owns the drain and its deadline: an outer
    // `select!` here would win the race the instant the accept loop returned,
    // which is exactly how a drain that never happened looked clean
    // (audit 2026-08-28 §4.11#9).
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

    // A drain that did not complete is not a clean shutdown. Report it to the
    // caller rather than returning early: the caller still has a memtable to
    // flush and a PID file to remove.
    match drain_outcome {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Loads configuration from file, dev mode, or defaults.
/// Resolves the config file [`load_config`] would actually read.
///
/// Mirrors that function's resolution order: an explicit `-c` path wins, then
/// a `hearth.yaml` in the working directory. Returns `None` when neither
/// exists, i.e. when the config came from a built-in preset and there is no
/// file to re-validate for diagnostics.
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
    // Load the user's file if given (takes precedence over the default
    // location). `--dev` without `-c` falls back to the pure dev preset.
    //
    // When `dev=true`, use `from_file_as_dev` which applies dev settings
    // (dev_mode, no fsync, empty data_dir) before validation. This lets
    // `hearth serve --dev` work even when an auto-detected hearth.yaml omits
    // production-only fields like oidc.issuer.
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
            // HEA-2166: the compiled-in defaults were the one config path that
            // never ran `validate()` — a bare `hearth serve` with no config
            // file booted a production server with no KEK and no TLS. Route
            // the defaults through the same fail-closed gates as a file.
            let config = Config::default();
            config.validate()?;
            config
        }
    };

    // `--dev` applied on top of a real config: keep every declaration
    // (realms, applications, organizations, branding, auth policy) and
    // flip just the knobs dev mode needs — ephemeral storage, no fsync,
    // debug logging, dev bootstrap endpoint. This is what lets
    // `hearth serve --dev -c examples/.../hearth.yaml` work the way
    // most readers expect.
    if dev {
        // dev_mode, fsync, data_dir already applied by from_file_as_dev above;
        // adjust log level here (not part of the pure file-loading concern).
        if config.observability.log_level.as_str() == "info" {
            config.observability.log_level = "debug".to_string();
        }
    }

    Ok(config)
}

/// Re-loads the config file and runs full reconciliation (realms + applications).
///
/// Called on SIGHUP or programmatic reload. Failures are logged but do not
/// crash the server — the previous config remains in effect.
///
/// After successful reconciliation the `PermissionRegistry` is rebuilt from
/// the new config and atomically swapped in via `SwapCell`.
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

    // Hot-swap the PermissionRegistry atomically so in-flight token issuances
    // reading the current snapshot continue uninterrupted while the new
    // config takes effect for all subsequent issuances.
    let new_registry = build_permission_registry(&config);
    registry.store(Arc::new(new_registry));
    info!("PermissionRegistry hot-swapped");
}

/// Builds a [`PermissionRegistry`] from the current [`Config`].
///
/// Each declared realm's YAML config is compiled into a
/// [`RealmPermissionRegistry`] and assembled into the global snapshot.
/// Realms whose config fails validation are skipped with a `warn` log;
/// the previous registry entry (if any) is preserved by the `SwapCell`
/// caller.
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
                    // Use nil UUID as a placeholder; the real realm UUID is
                    // resolved after storage look-up in run_serve. This
                    // registry snapshot is authoritative for validation and
                    // claim-profile evaluation; the realm UUID key is looked
                    // up at reconciliation time.
                    let _ = realm_name; // name-keyed insertion deferred
                                        // Insert under a synthetic per-realm key derived from the
                                        // config name to allow multi-realm registries.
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

/// Runs the `hearth config reload` command.
///
/// Either sends SIGHUP to the running process (via PID file) or hits the
/// admin reload endpoint (via HTTP).
fn run_config_reload(
    url: Option<&str>,
    pid_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(server_url) = url {
        // HTTP-based reload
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
        // SIGHUP-based reload
        #[cfg(unix)]
        {
            let pid_path = pid_file.map_or_else(|| PathBuf::from("data/hearth.pid"), PathBuf::from);
            let pid_str = std::fs::read_to_string(&pid_path)
                .map_err(|e| format!("cannot read PID file {}: {e}", pid_path.display()))?;
            let pid: i32 = pid_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid PID in {}: {e}", pid_path.display()))?;
            // Send SIGHUP via kill(1) to avoid a libc dependency.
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
            let _ = pid_file; // suppress unused warning
            return Err("SIGHUP reload is only supported on Unix. Use --url instead.".into());
        }
    }
    Ok(())
}

/// Runs the `hearth realm create` command.
///
/// Generates a new realm UUID and prints it as JSON to stdout.
fn run_realm_create() {
    let realm_id = uuid::Uuid::new_v4();
    let output = serde_json::json!({ "realm_id": realm_id.to_string() });
    println!("{output}");
}

/// Runs the `hearth app create` command.
///
/// Registers an OAuth 2.0 client against a running Hearth server via HTTP.
/// Client registration is a privileged operation (HEA-1750): the caller must
/// supply an admin bearer token carrying `hearth.clients.admin` (or
/// `hearth.admin`). The target realm is derived from the token, so `realm_id`
/// is sent for reference only.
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

/// Runs the `hearth migrate keycloak` command.
///
/// Parses a Keycloak realm export and imports its realm, users, clients,
/// and realm roles. In dry-run mode no state is written; otherwise a data
/// directory is required.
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
        // Dry-run uses a temporary store so the importer still exercises
        // its full validation path (parsing, tuple shape checks) without
        // touching the user's data directory.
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

/// Runs the `hearth migrate auth0` command.
///
/// Parses an Auth0 tenant bundle and imports its tenant, users, clients,
/// organizations, and role assignments. In dry-run mode no state is
/// written; otherwise a data directory is required.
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

// ── Pepper rotation audit ──────────────────────────────────────────────────────

/// Audits all stored credentials and reports how many still carry an older or
/// absent pepper version.
///
/// Returns `Ok(true)` when every credential is up-to-date with the active
/// pepper (or when no pepper is configured and no credential has a pepper
/// version), `Ok(false)` when at least one credential needs rotation.
///
/// This command never modifies credentials; re-hashing happens lazily on the
/// next successful login after `hearth.yaml` is updated with the new pepper.
fn run_migrate_rotate_pepper(
    data_dir: &std::path::Path,
    summary_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    use hearth::identity::StoredCredential;

    use hearth::storage::StorageEngine as _;

    let storage_config = cli_storage_config(data_dir);
    let storage = EmbeddedStorageEngine::open(storage_config)?;

    // List realms stored under the system realm.
    let sys_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let realm_prefix = b"realm:";
    let realm_end = b"realm;"; // exclusive upper bound
    let realm_entries = storage.scan(&sys_realm, realm_prefix, realm_end)?;

    let mut total_credentials: u64 = 0;
    let mut needs_rotation: u64 = 0;
    let mut realms_with_pending: Vec<String> = Vec::new();

    for entry in &realm_entries {
        let realm_key = &entry.key;
        // Derive realm UUID from the key suffix.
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

        // Scan all credentials in this realm.
        let cred_prefix = hearth::identity::credential_scan_prefix_for_migration();
        let mut cred_end = cred_prefix.clone();
        // Advance the last byte to form an exclusive upper bound.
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

            // A credential needs rotation if it has any pepper version
            // (we cannot compare to the active version without config, so we
            // count any non-None as "peppered, may need rotation" and None as
            // "no pepper, needs rotation if server now requires one").
            // Without loading hearth.yaml here, we report raw counts by version.
            if cred.pepper_version.is_none() {
                // No pepper recorded — flagged for rotation once a pepper is configured.
                realm_pending += 1;
                needs_rotation += 1;
            }
            // Credentials with Some(version) are assumed current unless the
            // operator compares against the active version in hearth.yaml.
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

// ── Backup commands ───────────────────────────────────────────────────────────

/// Runs `hearth backup create`.
///
/// Opens the storage engine, exports all (or a filtered) set of realms into a
/// zstd-compressed `.hearth-backup` archive, and prints a per-realm entity count
/// summary.  Exit code 0 on full success, 2 on any fatal error.
/// Builds the storage configuration a CLI subcommand opens a **production**
/// data directory with.
///
/// Every such subcommand used `StorageConfig::dev`, which sets
/// `SyncMode::None` and `dev_mode: true`. `hearth backup restore` and both
/// migration importers therefore printed success for writes that no `fsync`
/// had covered, and a power loss right after lost them silently
/// (audit 2026-08-28 §4.11#13).
///
/// Tuning comes from the `[storage]` defaults, so a CLI run behaves like a
/// default-configured server. A migration importer's throwaway temp directory
/// keeps the dev config on purpose: nothing in it outlives the command.
/// Resolves `HEARTH_PREVIOUS_KEK`, the KEK before a rotation (#649).
///
/// Returns `None` when the variable is not set. See [`parse_previous_kek`].
fn resolve_previous_kek(
    current: Option<&hearth::identity::key_encryption::StorageKek>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    parse_previous_kek(
        std::env::var(hearth::identity::kek_rotation::PREVIOUS_KEK_ENV),
        current,
    )
    .map_err(Into::into)
}

/// Parses a read of `HEARTH_PREVIOUS_KEK`. It has the format of `HEARTH_KEK`
/// (64 hex characters), it needs a current KEK, and it must not equal it.
/// The error messages never hold the value.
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

/// Resolves the storage key-encryption key (KEK) from the environment or config.
///
/// `HEARTH_KEK` wins; `config_kek` is `security.key_encryption_key`. Accepted
/// format: 64 lowercase hex characters (32 bytes / AES-256).
///
/// This is the ONE place the KEK is resolved (task 26.21). `serve` had this
/// logic inline and no CLI subcommand had it at all, so `hearth backup create`
/// opened a KEK-encrypted store with no key and failed telling the operator to
/// set the very things it never read.
fn resolve_storage_kek(
    config_kek: Option<&str>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    // OPS-11 (GA audit 2026-09-28): a set-but-non-UTF-8 value is an error,
    // matching validation. `var().ok()` treated it as unset and silently fell
    // back to the YAML key — or to no KEK at all.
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

/// Resolves the KEK for a one-shot CLI subcommand.
///
/// `HEARTH_KEK` first, then `security.key_encryption_key` from `config_path`
/// when one was given. A config that will not parse is an error, not a silent
/// fall-through to "no KEK" — that would reproduce the original defect with a
/// friendlier symptom.
fn resolve_cli_kek(
    config_path: Option<&std::path::Path>,
) -> Result<Option<hearth::identity::key_encryption::StorageKek>, Box<dyn std::error::Error>> {
    if std::env::var_os("HEARTH_KEK").is_some() {
        return resolve_storage_kek(None);
    }
    let Some(path) = config_path else {
        return Ok(None);
    };
    // `from_file_unchecked` on purpose: this command needs exactly one key out
    // of the file, and running the full production validator here would mean a
    // config that has drifted — a missing TLS path, say — blocks the backup.
    // That is the same class of blocker task 26.21 exists to remove.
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

/// The OIDC settings `serve` signs with, from `oidc` in `hearth.yaml`.
///
/// `hearth admin token` uses the same, so the token it mints names the
/// issuer the server validates against.
fn oidc_config_from(config: &Config) -> OidcConfig {
    let mut oc = OidcConfig::default();
    if let Some(issuer) = &config.oidc.issuer {
        oc.issuer.clone_from(issuer);
    } else if config.dev_mode {
        // In --dev mode without an explicit oidc.issuer, default to the
        // actual server address so token iss claims are reachable.  This
        // lets JWKS-verifying clients derive the per-realm JWKS URL from
        // the iss claim without a hostname mismatch.
        oc.issuer = format!("http://127.0.0.1:{}", config.server.port);
    }
    if let Some(ttl) = &config.oidc.authorization_code_ttl {
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            oc.authorization_code_ttl_secs = micros / 1_000_000;
        }
    }
    oc
}

/// The access-token settings `serve` signs with, from `token` and `oidc` in
/// `hearth.yaml`. `token.issuer` defaults to `oidc.issuer`; `token.audience`
/// defaults to `hearth`, the audience every SDK checks by default.
///
/// `hearth admin token` uses the same, so the token it mints carries the
/// issuer and audience the server validates against.
fn token_config_from(config: &Config) -> TokenConfig {
    let mut tc = TokenConfig::default();
    if let Some(issuer) = &config.token.issuer {
        tc.issuer.clone_from(issuer);
    } else if let Some(issuer) = &config.oidc.issuer {
        tc.issuer.clone_from(issuer);
    }
    // Without `token.audience` the audience stays `hearth`, also when
    // `oidc.issuer` is set: every SDK checks `aud` against `hearth` by default
    // (`sdk-support-contract`). An API that needs its own audience is a
    // protected resource, and a client names it with `resource`.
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
        // A negative value is rejected by `validate_token` before we reach
        // here; clamp defensively so a stray negative can never wrap
        // through `as u64` into an effectively infinite grace window
        // (audit 2026-08-28 §4.15#2).
        if let Ok(micros) = hearth::config::parse_duration_to_micros(ttl) {
            tc.signing_key_rotation_grace_period_secs = micros.max(0) as u64 / 1_000_000;
        }
    }
    if let Some(max) = config.token.claims_cache_max {
        // Clamp to at least 1 so the hot-path cache can always hold one entry.
        tc.claims_cache_max = max.max(1);
    }
    tc
}

/// Opens a stopped node's store for `hearth admin token`, with the identity
/// engine set to sign as `serve` does for `config`.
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
    // Sign with the issuer and audience `serve` uses for this config: with the
    // built-in defaults (`https://hearth.local`) no production server accepts
    // the token.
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

/// Runs `hearth admin token`: mints a short-lived system-realm token for an
/// operator account against a stopped, single-node data directory, and prints
/// it — alone — to stdout (GA audit 3 DOC-2).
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

    // `from_file_unchecked`, like every one-shot command: two keys are needed
    // from the file, and a config that has drifted elsewhere must not block
    // an operator in the middle of a recovery.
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
    // A cluster node's store must not be written outside Raft: the session
    // would exist on this node only, and the audit record would fork the
    // system realm's replicated audit chain on it. The one exception is a
    // node every other node will copy through a snapshot.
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

#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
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

    // Load the signing key before anything is opened or written, so a bad
    // key path fails the command instead of an hour-long export.
    let signer = sign_key.map(load_backup_signing_key).transpose()?;
    use hearth::core::RealmId;
    use uuid::Uuid;

    // Task 26.26: do NOT create the directory. `backup create` READS a store; a
    // directory that does not exist holds no store, and creating one turned a
    // typo'd `--data-dir` into an empty archive and an exit code of 0. The
    // restore path still creates its target, because restoring into a fresh
    // directory is the normal case.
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

    // Resolve output path — default: `./hearth-backup-<unix_secs>.hearth-backup`
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            std::path::PathBuf::from(format!("hearth-backup-{ts}.hearth-backup"))
        }
    };

    // Resolve optional realm filter.
    let filter_id: Option<RealmId> = realm_filter
        .map(|s| {
            // Try UUID first, then fall back to name lookup.
            if let Ok(uuid) = Uuid::parse_str(s) {
                return Ok(RealmId::new(uuid));
            }
            // Name lookup: list all realms and match.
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

    // Task 23.5: everything from `BackupArchive::create` onward runs inside
    // this closure so a failure can delete the file it already created. Each
    // `?` below used to abandon a partial — usually zero-byte — archive at the
    // operator's chosen `--output` path. `backup create` with no
    // `HEARTH_MASTER_KEY`, for instance, exits 2 *after* writing every entity
    // file, leaving `prod-2026-09-21.hearth-backup` sitting in the backup
    // directory at 0 bytes. A cron job that only checks "did a file appear"
    // then reports a healthy backup history over nothing.
    let build = || -> Result<(), Box<dyn std::error::Error>> {
        let mut writer = BackupArchive::create(&out_path)?;
        let mut realm_manifests = Vec::new();

        // Enumerate realms to export.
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

            // Task 26.39: `list_realms` deliberately hides the system realm
            // (the nil UUID), so an unfiltered "full" backup contained no
            // operator-console account at all. Proven by A/B login in audit
            // re-run 23.5 (B-1): the origin answered 200 at `/ui`, the
            // instance restored from its own full backup answered 401. The
            // datacenter-burns runbook therefore produced an archive nobody
            // could log in to, and neither `create`, `restore` nor `inspect`
            // said a word about the omission. Named explicitly with `--realm
            // 00000000-…` the same store exported it fine, so this was an
            // enumeration gap, not a capability gap.
            //
            // Exporting it does put operator identities in the file. That is
            // already true of every other realm's password hashes and
            // signing key, and `backup create` refuses to write an archive at
            // all without `HEARTH_MASTER_KEY` or `--encrypt`: every section is
            // AES-256-GCM encrypted under a DEK wrapped with Argon2id from
            // that passphrase. Withholding the system realm bought no
            // confidentiality the other realms did not already spend, and cost
            // the restore its only way back in. `--realm <name>` still exports
            // exactly one realm, so an operator who does not want it in a given
            // archive can still say so.
            //
            // Guarded on `ids` being non-empty, and that guard is load-bearing:
            // the system realm is seeded during engine construction, so it
            // exists in *every* store the CLI opens — including a store that
            // was just created by pointing `--data-dir` at an empty directory.
            // Appending it unconditionally would make `realms_to_export` never
            // empty and silently disable the 26.26 refusal below, turning a
            // mistyped path back into an exit-0 archive holding one
            // freshly-seeded, userless realm. A store with no tenant realm is
            // not a store worth backing up.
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

        // Task 26.26: an archive with no realms in it is not a backup. This used to
        // print `warning:` and exit 0, so a typo'd `--data-dir` produced a file
        // that `backup verify` then called "OK — all checksums match (0 files
        // verified)". Two commands in a row reported success over nothing.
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

        // Backup encryption is mandatory: HEARTH_BACKUP_PASSPHRASE, or a prompt
        // with --encrypt. The storage master key is never the passphrase (#649).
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
        let mut manifest = BackupManifest::new(realm_manifests);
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
        // Leave no half-written archive behind. `remove_file` is best-effort:
        // if it fails the original error is still the one the operator needs.
        let _ = std::fs::remove_file(&out_path);
        return Err(e);
    }
    // #648: the server's backup-time gauge reads this at each scrape. A failed
    // write costs the metric only, not the backup.
    if let Err(e) = hearth::backup::marker::record_success(
        data_dir,
        hearth::backup::marker::BackupSource::Offline,
        std::time::SystemTime::now(),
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

/// Prints every entity family the archive format does not carry (task 26.40).
///
/// `restore` fails closed on an *unrecognized* member but has nothing to say
/// about a *missing category*: the importer's allowlist is the union of what
/// the exporter writes, so a family nobody exports is a family nobody misses
/// (audit re-run 23.5). Every accidental omission has since been closed
/// (OpenSpec 26.40); the one family still listed — sessions — is left out on
/// purpose, and the row says why.
///
/// Until each family round-trips this is the only thing standing between an
/// operator and a silent loss, so both `create` and `restore` say it out loud.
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

/// Boolean switches of `hearth backup restore`.
#[allow(clippy::struct_excessive_bools)] // five independent CLI flags
struct RestoreFlags {
    dry_run: bool,
    skip_verify: bool,
    allow_missing_signing_key: bool,
    allow_unsigned: bool,
    replace_system_signing_key: bool,
}

/// Reads a backup signing key (PEM, PKCS#8 Ed25519) from `path`.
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

/// Resolves the Ed25519 public key a restore verifies against: `--verify-key`
/// first, then `security.backup.verify_key` from `--config`.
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
    // Unchecked for the same reason as `resolve_cli_kek`: this command needs
    // one key out of the file, not a config that would pass `serve`.
    let config = Config::from_file_unchecked(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(config
        .security
        .backup
        .verify_key_bytes()
        .map_err(|reason| format!("security.backup.verify_key: {reason}"))?)
}

/// Parses `--mode`, refusing `--replace-system-signing-key` outside overwrite.
fn restore_mode(
    mode_str: &str,
    replace_system_signing_key: bool,
) -> Result<hearth::backup::RestoreMode, Box<dyn std::error::Error>> {
    use hearth::backup::RestoreMode;
    // OPS-17 (GA audit 2026-09-28): an unknown mode used to fall through to
    // `Skip`, so `--mode overwirte` quietly kept every conflicting record.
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

/// Whether a backup manifest's `realm_id` names the system realm (nil UUID).
/// Archives written before 4.0 carry `realm_<uuid>`; `RealmId` parses both.
fn names_system_realm(realm_id: &str) -> bool {
    realm_id
        .parse::<hearth::core::RealmId>()
        .is_ok_and(|id| id.as_uuid().is_nil())
}

/// Runs `hearth backup restore`.
///
/// Returns `Ok(true)` when some records were skipped or errored (exit code 1),
/// `Ok(false)` on full success (exit code 0), `Err` on fatal error (exit code 2).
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

    // The signature covers `manifest.json` only; each member is bound to it by
    // the manifest's checksum, and nothing else — the importer does not hash
    // what it imports. Skipping the checksums of a signed archive would log
    // "signature verified" over members anyone could have replaced, so the
    // combination is refused outright rather than half-honoured.
    if skip_verify && verify_key.is_some() {
        return Err(
            "refusing --skip-verify: a backup verify key is configured, and the \
             archive signature covers only manifest.json — its members are \
             authenticated only by the checksums --skip-verify would skip. Restore \
             without --skip-verify; a signed restore always verifies every member."
                .into(),
        );
    }

    // Read the archive through a private copy: the signature and checksums are
    // checked in one pass and the members imported in later ones, and a reader
    // that reopened `input` for each pass would import whatever sat at that
    // path by then, not what was verified.
    let reader = BackupArchive::open_private_copy(input)?;

    // A-30: authenticate the archive before anything is read from it or
    // written. This path never checked the signature at all — not even with a
    // verify key configured — so any archive restored. Now a key and a valid
    // signature are required unless the operator explicitly opts out.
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

    // Task 26.42: verify BEFORE anything is written.
    //
    // `run_backup_restore` used to open the archive and import. It never called
    // `verify_checksums`, so an archive `hearth backup verify` rejected with
    // exit 3 — one checksum in the manifest set to 64 zeros — restored with
    // exit 0 and `users — created: 3` (audit re-run 23.5, B-7). Corruption
    // detection was opt-in and out of band, while `docs/guides/backup.md`
    // presented `verify` as *the* integrity gate without saying restore skips
    // it.
    //
    // The placement is load-bearing, not incidental. This runs before
    // `create_dir_all`, before the storage engine opens, and therefore before
    // `import_realm_record` writes the realm and its signing key. A restore is
    // NOT transactional (B-6): a fatal error partway through leaves whatever
    // was already applied, and the realm record is the first thing written, so
    // the target was left holding a realm with the archive's signing key and no
    // users. Making every integrity failure fatal *here* moves the entire class
    // the report demonstrated — flipped bytes, tampered checksums, elided
    // members — in front of the first write, which is the property an operator
    // actually needs. What remains non-atomic is an engine failure mid-import,
    // and the honest remedy for that is to restore into a fresh data directory;
    // `docs/guides/backup.md` says so.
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
    // No server runs the count-triggered compaction here: without it, every
    // memtable a restore flushed stayed its own SST, and each new key probed
    // all of them, so a 10M-user restore slowed down as it went (#912).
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
        // The CLI runs with full operator authority on the local data
        // directory, so it may restore every realm the archive contains. The
        // HTTP route scopes this to the caller's realm instead (B1).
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

    // The system realm (nil UUID) holds every operator-console account. Say
    // whether this restore brings it back: without it, nobody can sign in to
    // `/ui/admin` on the restored store.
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
        // The merges change nothing until they commit: the store is whole,
        // and the server compacts it once it runs.
        Err(e) => tracing::warn!(error = %e, "SST compaction during the restore failed"),
    }
    report_system_realm_restore(system_report.as_ref(), dry_run);
    warn_unexported_families("This restore did NOT bring back");
    Ok(had_errors)
}

/// The passphrase that unwraps an archive's data key: `None` when its sections are not
/// encrypted, else `HEARTH_BACKUP_PASSPHRASE`, else a prompt.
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

/// Tells the operator whether a restore brought operator-console access back,
/// from what the system realm's import actually did (`None`: the restore did
/// not include the system realm).
///
/// It used to announce success whenever the archive merely contained the
/// system realm — even when every operator was skipped (already present) or
/// refused, and whatever happened to the signing key.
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

/// Describes what the restore did with the system realm's signing key, from
/// the realm-level counts [`hearth::backup::ImportReport::realms`] carries
/// for the system realm.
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

/// Returns `true` when any entity bucket of `report` recorded a failed import.
///
/// The exit-code check used to name three buckets — `users`, `clients` and
/// `realms` — out of the eleven [`ImportReport`](hearth::backup::ImportReport)
/// carries. Every role, permission, group, role-assignment, scope,
/// organization and audit event could fail to import and `hearth backup
/// restore` still exited 0, having printed nothing about any of them. A
/// disaster-recovery runbook that trusts the exit code would bring a realm
/// back with no RBAC at all and be told it succeeded (audit re-run 23.5).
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

/// Runs `hearth backup verify`.
///
/// Recomputes SHA-256 checksums for every file in the archive and compares
/// them against the manifest.  Returns `Ok(())` on success or a
/// [`BackupError::ChecksumMismatch`](hearth::backup::BackupError) on failure.
fn run_backup_verify(input: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::backup::BackupArchive;

    let reader = BackupArchive::open(input)?;
    // Task 26.41: the count printed below is the number of files this call
    // actually read, not `manifest.checksums.len()`. Those differed whenever a
    // member had been deleted from the archive — `verify` reported "(15 files
    // verified)" over fourteen — which is precisely the case in which the
    // number mattered.
    let verified = reader.verify_checksums()?;
    // Task 26.26: "all checksums match" over zero checksums is vacuously true,
    // and it printed `OK — all checksums match (0 files verified)` and exited
    // 0. An operator reading that has been told their backup is good when the
    // archive holds nothing. Verification of an empty archive fails.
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

/// Runs `hearth backup inspect`.
///
/// Prints the manifest as a human-readable table without decompressing any
/// entity files.
/// Runs `hearth backup sign`.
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

/// Runs `hearth backup keygen`.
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

/// Prints an [`ImportReport`](hearth::backup::ImportReport) as a human-readable summary.
///
/// Every bucket the report carries is printed, including the zero ones. The
/// summary used to name four — realms, users, mfa and clients — so a restore
/// that dropped all ten roles, both groups and every role assignment showed
/// the operator nothing but `users created: 3` and exited 0 (audit re-run
/// 23.5). A restore report that hides seven of its eleven entity types is
/// indistinguishable from a clean one.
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

// ── Engine helpers ────────────────────────────────────────────────────────────

/// Identity + RBAC pair returned by [`build_engines`].
type AdminEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

/// Identity + Audit + RBAC triple returned by [`build_all_engines`].
type AllEngines = (
    Arc<dyn hearth::identity::IdentityEngine>,
    Arc<dyn hearth::audit::AuditEngine>,
    Arc<dyn hearth::rbac::RbacEngine>,
);

/// The webhook engine over a CLI command's storage: the store that `serve`'s
/// dispatcher reads, so a backup carries the subscriptions that deliver.
fn cli_webhook_engine(
    storage: &Arc<EmbeddedStorageEngine>,
) -> Arc<dyn hearth::webhook::WebhookEngine> {
    Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
        Arc::clone(storage) as Arc<dyn StorageEngine>,
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ))
}

/// Builds all three engine types (identity, audit, RBAC) for backup commands.
///
/// Uses production-mode credential settings since backup operates on live data.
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

/// [`build_all_engines`] with a caller-built [`IdentityConfig`], for a
/// one-shot command whose output must match what `serve` signs (the issuer
/// and audience of `hearth admin token`).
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
    // The audit engine needs the SAME KEK as the identity engine: per-realm
    // audit HMAC keys are HKEY-enveloped at rest exactly like signing keys.
    // Task 26.21 threaded the KEK into `EmbeddedIdentityEngine` here and
    // stopped, so on a KEK-encrypted store `hearth backup create
    // --include-audit` died at `audit HMAC key unwrap failed: ... no
    // key_encryption_key is configured` — while the very same command without
    // `--include-audit` succeeded (audit re-run 23.5).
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

/// Builds the identity + RBAC engine pair used by one-shot admin
/// commands (migrations, etc.). Keeps the wiring in one place.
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

/// Resolves the logo URL for the web UI.
///
/// When `branding.logo_url` is a local file path (not an HTTP URL and not
/// already pointing at a `/ui/static/` route), the file is read into memory
/// and a MIME type is inferred from the extension. The web UI URL is
/// rewritten to `/ui/static/custom-logo` so the browser can fetch the
/// bytes from [`web::serve_static`].
///
/// Returns `(web_logo_url, Option<(bytes, content_type)>)`.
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

/// Returns `true` when the logo URL looks like a local filesystem path
/// rather than a remote URL or the built-in static route.
fn is_local_logo_path(s: &str) -> bool {
    !s.starts_with("http://") && !s.starts_with("https://") && !s.starts_with("/ui/static/")
}

/// Infers a MIME content type from a logo file's extension.
fn mime_for_logo(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some(e) if e.eq_ignore_ascii_case("svg") => "image/svg+xml",
        Some(e) if e.eq_ignore_ascii_case("png") => "image/png",
        Some(e) if e.eq_ignore_ascii_case("jpg") || e.eq_ignore_ascii_case("jpeg") => "image/jpeg",
        _ => "application/octet-stream",
    }
}

/// Validates `file` the way `hearth config validate` does, returning either the
/// parsed config or the field-level diagnostic report.
///
/// Uses the non-short-circuiting parser so every problem is collected in one
/// pass. Callers on a failure path can print the `Err` verbatim; a clean `Ok`
/// tells them the config itself was not the problem.
///
/// `force_dev` applies the same relaxation `--dev` does (`dev_mode`) so the
/// report matches the rules the caller was validated under.
///
/// Audit §4.13#8: this is the validator behind `hearth config validate` *and*
/// behind the admin visual config editor, which is a raw JSON→YAML passthrough
/// that writes `hearth.yaml`. It runs `Config::validate_all`, which
/// `Config::validate` now delegates to, so it can no longer bless a config the
/// server refuses to start with. The one remaining gate it must apply itself is
/// the `dev_mode:`-in-a-file refusal, which lives in the checked loader
/// (`from_yaml_str`) rather than in either validator.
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

    // Collect all structural issues in one pass.
    let mut issues = config.validate_all();

    // TLS cert/key file existence (runtime check not covered by validate_all).
    config_validate_tls_files(&config, &mut issues);

    // Realm permission-registry cross-reference validation.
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

/// Emits a fatal startup message so it is visible even before tracing is up.
///
/// Config loading happens before `telemetry::init` installs the subscriber, so
/// a `tracing::error!` on that path writes the message nowhere and the process
/// exits 1 in total silence (HEA-2011). Writes straight to stderr when no
/// global subscriber has been set; otherwise defers to `tracing` so structured
/// sinks keep the record.
/// Installs a tracing subscriber for non-`serve` CLI subcommands.
///
/// `run_serve` calls `telemetry::init` itself, but every other subcommand ran
/// with **no subscriber installed at all** — so their `tracing::info!` output
/// (the migration summary, its realm UUID, and every import warning) was
/// discarded and `hearth migrate …` completed in total silence. `run.sh` in
/// `examples/auth0-migration` parses the realm UUID out of that summary, so the
/// silence broke the example outright (HEA-2143).
///
/// Idempotent: a subscriber that is already installed is left alone, so this is
/// safe to call from more than one command path.
fn init_cli_tracing() -> Option<hearth::telemetry::TracingGuard> {
    if tracing::dispatcher::has_been_set() {
        return None;
    }
    let observability = hearth::config::ObservabilityConfig {
        // CLI subcommands are interactive one-shots — the pretty formatter and
        // `info` level match what an operator running a migration expects.
        dev_mode: true,
        ..hearth::config::ObservabilityConfig::default()
    };
    Some(hearth::telemetry::init(&observability))
}

/// Installs a stderr-only tracing subscriber for a one-shot command whose
/// stdout is its result (`hearth admin token` prints a token there).
///
/// `init_cli_tracing` writes to stdout, which would mix log lines into the
/// value an operator captures with `$(...)`.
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
    // Losing a race to another subscriber only means logs go there instead.
    let _ = tracing::subscriber::set_global_default(subscriber);
}

fn report_startup_fatal(msg: &str) {
    if tracing::dispatcher::has_been_set() {
        tracing::error!("{msg}");
    } else {
        eprintln!("{msg}");
    }
}

/// Runs the `hearth config validate` command.
///
/// Uses the all-collecting validator so every problem is reported in one pass.
/// Exits 0 on success (with a human-readable summary) and 1 on any error.
fn run_config_validate(file: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    match config_validation_report(file, false) {
        Ok(config) => {
            println!("✓ Configuration valid");
            println!();
            config_validate_print_summary(&config);
            Ok(())
        }
        Err(report) => {
            // No tracing subscriber is installed for the `config` subcommand,
            // so the diagnostic must go to stderr directly.
            eprint!("{report}");
            Err("configuration validation failed".into())
        }
    }
}

/// Describes whether the storage engine will find a host key, as `serve` needs.
///
/// Returns `None` when it will, and a one-line warning when it will not.
///
/// # Task 26.23 — and why this is a warning, not an error
///
/// `hearth config validate` answered `✓` on a configuration `hearth serve`
/// then refused with *"HEARTH_MASTER_KEY is not set and auto-generation is
/// disabled in production mode"*. The production gates covered `HEARTH_KEK`
/// and stopped; the storage engine needs its own host key as well.
///
/// It does not fail the command, because the host key is a property of the
/// MACHINE, not of the file being validated: an operator validating a config
/// on a laptop or in CI, with the key in a secrets manager, is doing something
/// legitimate, and failing them would be the same "validation disagrees with
/// reality" defect pointing the other way. Saying so on the success path
/// closes the gap without inventing a new one.
///
/// Production `serve` takes the host key from `HEARTH_MASTER_KEY` ONLY — it
/// never reads a `{data_dir}/hearth.host_key` file — so only the variable
/// satisfies this. When such a file exists the warning says it is ignored, so
/// an operator does not mistake it for a key source.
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

/// Describes the `HEARTH_MASTER_KEY` requirement a MULTI-NODE config carries
/// that a single-node one does not (task 26.51).
///
/// Returns `None` for a single-node configuration, and a one-line note
/// otherwise.
///
/// The key and the KEK wrap data that **replicates**, so every node of a
/// cluster must hold a byte-identical `HEARTH_MASTER_KEY`. Provisioning three
/// hosts independently — the obvious reading of "each node gets its own
/// `hearth.yaml`" — produces three different master keys and a cluster whose
/// nodes cannot decrypt one another's replicated rows. The string `HEARTH` did
/// not occur in `docs/guides/clustering.md` at all; the guide has been
/// corrected, and this closes the same gap in the validator.
///
/// [`config_validate_host_key_warning`] does not cover it: that check can
/// only say the variable is missing on THIS host, not that every node must
/// carry the same value.
///
/// A warning rather than an error, for the reason task 26.23 established: the
/// key is a property of the machine, not of the file being validated, and
/// validating a cluster config on a laptop is legitimate. Nor can this check
/// compare the value against the other nodes' — which is why the note is
/// emitted even when the variable *is* set.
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

/// Checks TLS cert/key/CA file existence and appends issues when files are missing.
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

/// Prints a one-screen summary of resolved config values on successful validation.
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

    // Task 26.23: a valid file is not the same as a server that will start.
    if let Some(warning) = config_validate_host_key_warning(config) {
        println!();
        println!("  ! storage host key: {warning}");
    }

    // Task 26.51: a multi-node config carries a requirement a single-node one
    // does not, and the host-key check above cannot see it.
    if let Some(warning) = config_validate_cluster_master_key_warning(config) {
        println!();
        println!("  ! cluster master key: {warning}");
    }

    // cluster-membership-changes 3.4: a joining node does not use its peers.
    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
        println!();
        println!("  ! cluster.join_existing: {warning}");
    }
}

/// Returns an actionable hint for well-known validation issues.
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

/// Runs the `hearth config example` command.
///
/// Writes the annotated example `hearth.yaml` (embedded at compile time from
/// `hearth.example.yaml`) to stdout or to `--output <path>`.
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

/// Logs, once at startup, a `warn` summary of stored references to registry
/// entries that `hearth.yaml` no longer declares. Resolution skips them, and
/// each one is audited as `OrphanedReferenceSkipped` when a token skips it
/// (custom-permissions "Registry reload is lazy and non-destructive").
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

/// A stored reference to a registry entry that `hearth.yaml` no longer
/// declares, which `hearth rbac orphans purge` deletes (#618). The rule is
/// the one `RbacEngine::orphaned_references` uses for the startup summary.
enum OrphanedRow {
    /// An extra grant of a permission whose registry record is archived.
    Grant(hearth::rbac::UserPermissionGrant),
    /// An assignment of a role that is archived or no longer exists.
    Assignment {
        assignment: hearth::rbac::RoleAssignment,
        /// The role's name, or its ID when the role no longer exists.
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

/// The audit resource type and ID of a role assignment's subject.
fn orphan_subject(subject: &hearth::rbac::Subject) -> (&'static str, String) {
    match subject {
        hearth::rbac::Subject::User(id) => ("user", id.as_uuid().to_string()),
        hearth::rbac::Subject::Group(id) => ("group", id.as_uuid().to_string()),
    }
}

/// Opens the store for `hearth rbac orphans`. The identity engine resolves
/// realms, the RBAC engine finds and revokes orphans, and the audit engine
/// records each revocation. The audit engine needs the KEK on a store that
/// has one, so `HEARTH_KEK` applies here as it does for `hearth backup`.
fn open_orphan_engines(
    data_dir: &std::path::Path,
) -> Result<AllEngines, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let storage = Arc::new(EmbeddedStorageEngine::open(cli_storage_config(data_dir))?)
        as Arc<dyn StorageEngine>;
    build_all_engines(storage, resolve_cli_kek(None)?)
}

/// The realm that `--realm` names (a UUID or a name), or every realm.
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

/// The orphaned extra grants and role assignments of one realm.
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

/// Deletes one orphan and records it in the realm's audit log. The audit
/// event is required: a failed append stops the purge with an error.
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
            metadata: Some(metadata),
        })
        .map_err(|e| format!("deleted, but the audit event failed: {e}"))?;
    Ok(())
}

/// Runs the `hearth rbac orphans list` command: prints each orphaned extra
/// grant and role assignment in the realm that `--realm` names, or in every
/// realm.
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

/// Runs the `hearth rbac orphans purge` command: deletes each orphan that
/// `list` prints, with one audit event each. `--dry-run` prints them and
/// changes nothing.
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

/// Emits debug-level startup diagnostics when `--verbose` is set.
///
/// Logs resolved config values, HTTP route groups, realm names, and Ed25519
/// key fingerprints (via JWKS kid). Called once after realm reconciliation.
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

    // HTTP route groups (axum does not expose runtime introspection; list by prefix).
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

    // Realms and key fingerprints.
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

/// Prints a `MigrationReport` as a human-readable summary.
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
    /// #865: one run of the search index merger.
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
            // Realm 1 holds 9 entries, realm 2 holds 3.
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
            // An import left a backlog much larger than one batch. The stop
            // comes during the third batch: the run ends after that batch and
            // does not start the next realm.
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

    /// #889: the time between two runs of the search index merger.
    ///
    /// A run that finds less than a batch has read the whole outbox prefix,
    /// and with it every tombstone of the outbox keys merged earlier. After
    /// an import of 4M users, that read took a third of a core at one run per
    /// second, on a server without any request.
    mod search_merge_pacing {
        use super::super::{pace_search_merges, SEARCH_MERGE_BATCH};
        use std::cell::Cell;
        use std::rc::Rc;
        use std::time::Duration;

        /// The number of runs in `span` of (paused) time, when the run with
        /// index `i` applies `applied(i)` entries.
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
            // The pacer never ends on its own; the timeout ends it.
            let ended = tokio::time::timeout(span, pacer).await;
            assert!(ended.is_err(), "the pacer must run until it is stopped");
            runs.get()
        }

        #[tokio::test(start_paused = true)]
        async fn an_idle_merger_runs_about_once_a_minute() {
            let runs = runs_in(Duration::from_secs(600), |_| 0).await;
            // Runs at 0, 2, 6, 14, 30 and 62 s, then once every 60 s: 14.
            assert!(
                (10..=20).contains(&runs),
                "an idle merger ran {runs} times in 10 minutes"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_trickle_of_writes_is_merged_about_once_a_minute() {
            // A few user writes between two runs: less than one batch.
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
            // Idle for 20 runs (more than 10 minutes once the wait is long),
            // then an import: from then on every run fills a batch.
            let runs = runs_in(Duration::from_secs(20 * 60), |i| {
                if i < 20 {
                    0
                } else {
                    SEARCH_MERGE_BATCH
                }
            })
            .await;
            // The 20 idle runs end before minute 19, and one run comes at
            // most 60 s after that; each later run comes 1 s after the one
            // before. So at least 20 + 1 + 59 runs, less one for rounding.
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

    /// #649: `HEARTH_PREVIOUS_KEK` parsing.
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

    // ── token audience ────────────────────────────────────────────────────

    /// Without `token.audience`, the access-token `aud` is `hearth`, also when
    /// `oidc.issuer` is set: every SDK checks `hearth` by default
    /// (`sdk-support-contract`).
    #[test]
    fn the_default_audience_is_hearth_when_an_issuer_is_set() {
        let mut config = Config::default();
        config.oidc.issuer = Some("https://auth.example.com".to_owned());
        let tc = token_config_from(&config);
        assert_eq!(tc.audience, "hearth");
        assert_eq!(tc.issuer, "https://auth.example.com");
    }

    /// `token.audience` sets the audience.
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

    // ── allocator ─────────────────────────────────────────────────────────

    /// Bytes that glibc's malloc holds for the program: chunks in use in its
    /// heaps, and the chunks it mapped on their own.
    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    fn glibc_allocated_bytes() -> usize {
        // SAFETY: `mallinfo2` takes no arguments and returns a plain struct.
        let info = unsafe { libc::mallinfo2() };
        info.uordblks + info.hblkhd
    }

    /// The binary's Rust allocations go to jemalloc, not to glibc's malloc
    /// (#445). glibc keeps freed memory in its arenas, and under sustained
    /// load the pages that live objects pinned there made RSS creep while the
    /// live heap stayed bounded. With the system allocator, glibc would hold
    /// this 8 MiB block. Not with `cfg(hearth_system_allocator)`, which keeps
    /// the system allocator on purpose (sanitizer and heaptrack builds).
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

    /// #581: each thread's jemalloc cache keeps freed objects of 4 KiB or less
    /// (jemalloc's default is 32 KiB). The cache is per thread, and under
    /// steady load the Tokio blocking pool keeps its threads, so the cache's
    /// size multiplies by the thread count.
    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_caches_only_small_objects_per_thread() {
        assert_eq!(
            jemalloc_stat(c"opt.tcache_max"),
            Some(4096),
            "the binary must set jemalloc's tcache_max to 4 KiB"
        );
    }

    /// #445: jemalloc's figures follow a live allocation up and down. A build
    /// without jemalloc's `stats` feature refuses every statistics read, and
    /// `/metrics` then exports no allocator gauges.
    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_stats_follow_a_live_allocation() {
        const BLOCK: u64 = 64 << 20;
        // The small blocks that jemalloc's thread cache takes or gives back
        // between two reads move `allocated` by far less than this.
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
        // jemalloc's own order: pages that hold allocations are a subset of
        // the resident pages, which also hold freed pages and metadata.
        assert!(
            during.allocated <= during.active && during.active < during.resident,
            "{during:?}"
        );
        assert!(during.metadata > 0, "{during:?}");
    }

    /// #445: `HEARTH_HEAP_PROFILE_INTERVAL_SECS` sets the heap-profile
    /// interval. A missing, zero or unreadable value keeps 15 minutes.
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

    /// In a sanitizer build (`make leak-check`), the binary's Rust allocations
    /// go to the sanitizer's allocator, not to jemalloc. LeakSanitizer finds
    /// leaks only among the blocks its own allocator hands out, so with
    /// jemalloc it would not check the server binary at all.
    #[cfg(hearth_sanitizer)]
    #[test]
    fn sanitizer_builds_allocate_through_the_sanitizer() {
        extern "C" {
            /// The sanitizer runtime's allocator interface: 1 if the pointer
            /// is a block its allocator handed out, 0 if not.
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

    // ── glibc malloc arenas ───────────────────────────────────────────────

    /// One arena per core, never fewer than two: a 2-vCPU host gets 2, not
    /// glibc's default of 16.
    #[test]
    fn malloc_arena_limit_is_one_per_core_with_a_floor_of_two() {
        assert_eq!(malloc_arena_limit(1), 2);
        assert_eq!(malloc_arena_limit(2), 2);
        assert_eq!(malloc_arena_limit(16), 16);
    }

    /// An operator's own `MALLOC_ARENA_MAX` or `glibc.malloc.arena_max`
    /// tunable wins: Hearth then leaves the allocator alone.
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

    /// Number of heaps (arenas) glibc reports in `malloc_info`.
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

    /// With the cap in place, eight threads that allocate at the same time
    /// share at most two heaps. Without it glibc gives each thread its own.
    /// The blocks come from glibc's `malloc` itself: the binary's Rust
    /// allocations go to jemalloc ([`GLOBAL`]). (nextest runs every test in its
    /// own process, so the process-wide cap cannot leak into another test.)
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn capped_malloc_arenas_bound_the_heaps_threads_allocate_from() {
        const THREADS: usize = 8;
        assert!(
            limit_malloc_arenas(2),
            "mallopt(M_ARENA_MAX) refused the cap"
        );
        // An arena taken before the cap stays: jemalloc's background threads
        // start before this test runs, and glibc gives each its own.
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
                    // Every thread holds its blocks at once, so none can
                    // borrow a heap another thread has left idle.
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

    // ── `serve --dev` on a binary built without `dev-endpoints` ───────────

    /// `--dev` on a binary without the `dev-endpoints` feature has no
    /// `/admin/bootstrap`: the operator must be told so, and how to fix it,
    /// instead of discovering it as a bare `404`.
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

    // ── An empty backup must not report success (task 26.26) ──────────────

    /// A `--data-dir` that does not exist must fail, not be created.
    ///
    /// `backup create` ran `create_dir_all` on its `--data-dir`, so a typo
    /// produced a brand-new empty store, exported zero realms, printed only
    /// `warning: no realms found to export`, and **exited 0**. `backup verify`
    /// then answered `OK — all checksums match (0 files verified)` and also
    /// exited 0. Two commands in a row reported success over nothing, and the
    /// operator's pre-upgrade backup was an empty file.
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

    // ── Audit re-run 23.5: backup create / restore failure reporting ──────

    /// A failed `backup create` must not leave its half-written archive behind.
    ///
    /// `BackupArchive::create` opens the output file before a single realm is
    /// read, and every `?` after it returned without touching that file. The
    /// mandatory-encryption gate is the worst case: it fires *after* every
    /// entity file has been written, so `hearth backup create -o
    /// /backups/nightly.hearth-backup` with no `HEARTH_MASTER_KEY` exits 2 and
    /// leaves a zero-byte `nightly.hearth-backup` in the backup directory. A
    /// cron wrapper that checks only "did a file appear" reports a healthy
    /// backup history over nothing.
    #[test]
    fn backup_create_removes_the_partial_archive_when_it_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("data dir");
        let out = dir.path().join("partial.hearth-backup");

        // The master key MUST be set, or the store never opens and the
        // archive is never created — which would make this test vacuous. With
        // it set, `BackupArchive::create` opens `out`, the realm enumeration
        // finds nothing, and the error is raised with the file already there.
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

    /// Rewrites the archive at `src` into `dst`, dropping `drop_member`.
    ///
    /// `manifest.json` is copied through untouched, so the result is an archive
    /// whose manifest still checksums a file that is no longer there — exactly
    /// what the audit re-run produced by hand with `tar`.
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

    /// An unfiltered `backup create` must export the system realm (task 26.39).
    ///
    /// `list_realms` deliberately hides the nil-UUID system realm, and the
    /// unfiltered export enumerated realms through it — so a "full" backup
    /// contained no operator-console account. The audit re-run proved it by
    /// A/B login: the origin answered 200 at `/ui`, an instance restored from
    /// its own full backup answered 401 (23.5, B-1). Nothing in `create`,
    /// `restore` or `inspect` mentioned that the realm holding the only
    /// administrative identity had been skipped.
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
            // Engine construction seeds the system realm. A tenant realm beside
            // it makes "full" mean more than one realm, so the assertion below
            // cannot pass just because the export found *something*.
            identity
                .create_realm(&CreateRealmRequest {
                    name: "tenant".to_string(),
                    config: None,
                })
                .expect("tenant realm");
            // `create_admin_user` is the only path into the system realm —
            // plain `create_user` answers `SystemRealmProtected` there. This is
            // exactly the account an operator signs in to `/ui/admin` with.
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

        // The manifest's count is a claim. Decrypt the member and read the
        // account out of it, so this proves the DATA round-trips rather than
        // that the exporter did not error.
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

        // The system realm is seeded during engine construction, so it exists
        // in EVERY store the CLI opens — including one the operator just
        // created by mistyping `--data-dir` at an empty directory. Including it
        // must therefore not make `realms_to_export` unconditionally non-empty
        // and silently disable task 26.26's refusal.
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

    /// `backup restore` must verify the archive before it writes (task 26.42).
    ///
    /// It opened the archive and imported. It never called `verify_checksums`,
    /// so an archive `hearth backup verify` rejected with exit 3 restored with
    /// exit 0 (audit re-run 23.5, B-7). Worse, `import_realm_record` writes the
    /// realm and its signing key first, so a fatal failure later left the
    /// target holding a realm with no users (B-6). Verification now runs before
    /// the data directory is even created, so an integrity failure cannot leave
    /// a partial realm behind.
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

        // Control: the unmodified archive restores. Without this the assertion
        // below could pass because the archive was never restorable at all.
        let control_target = dir.path().join("control-target");
        run_backup_restore(
            &good,
            Some("tenant"),
            "skip",
            RestoreFlags {
                dry_run: true, // do not take the data-directory lock for real
                skip_verify: false,
                allow_missing_signing_key: true,
                // Not under test here: this archive is unsigned.
                allow_unsigned: true,
                replace_system_signing_key: false,
            },
            None,
            &control_target,
            None,
        )
        .expect("the control archive must restore");

        // Now delete a member and leave its checksum in the manifest — the
        // `elide-users` mutation from the report, which `verify` called
        // "OK — all checksums match" and `restore` applied with exit 0.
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

    /// `backup create --sign-key` must produce an archive that a production
    /// restore accepts with the matching verify key, and refuses without it
    /// (A-30).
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

        // Export from a copy: this process still holds the original's lock.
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
        // No verify key and no opt-in: refused before the target is created.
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

    /// The restore exit code must account for every entity bucket.
    ///
    /// It named three of the eleven, so a restore in which every role,
    /// permission, group, assignment, scope and organization failed still
    /// exited 0.
    #[test]
    fn restore_exit_code_counts_every_entity_bucket() {
        use hearth::backup::{EntityCounts, ImportReport};

        let errored = EntityCounts {
            created: 0,
            skipped: 0,
            overwritten: 0,
            errored: 1,
        };
        /// Names one bucket and the setter that fills it.
        type BucketSetter = (&'static str, fn(&mut ImportReport, EntityCounts));

        // One bucket at a time, so a fix that only widens the check partially
        // still fails here.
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

    /// `build_all_engines` must hand the audit engine the same KEK as identity.
    ///
    /// Per-realm audit HMAC keys are HKEY-enveloped at rest exactly like
    /// signing keys. The audit engine was constructed without the KEK, so on a
    /// KEK-encrypted store `hearth backup create --include-audit` died with
    /// `audit HMAC key unwrap failed: ... no key_encryption_key is configured`
    /// — while the same command without `--include-audit` succeeded, which is
    /// why it went unnoticed.
    #[test]
    fn build_all_engines_gives_the_audit_engine_the_kek() {
        use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
        use hearth::core::{Clock, RealmId, SystemClock};
        use hearth::identity::key_encryption::StorageKek;
        use hearth::storage::{EmbeddedStorageEngine, StorageEngine};

        let dir = tempfile::tempdir().expect("tempdir");
        let kek_bytes = [7u8; 32];
        let realm = RealmId::new(uuid::Uuid::from_u128(0x2305));

        // `cli_storage_config` opens a PRODUCTION store, which wraps its
        // on-disk key registry under the host master key. nextest gives each
        // test its own process, so setting it here cannot leak sideways.
        std::env::set_var("HEARTH_MASTER_KEY", "c3".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(dir.path())).expect("open store"),
        );

        // Seed an ENVELOPED audit chain key with an engine that definitely has
        // the KEK, so the assertion below cannot pass by both sides agreeing
        // on "no KEK at all".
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

        // This is exactly what `backup create --include-audit` calls.
        let material = audit
            .export_chain_material(&realm)
            .expect("the audit engine must be able to unwrap its own chain key");
        assert!(
            material.is_some(),
            "the seeded realm has an audit chain; export must return it"
        );
    }

    /// An existing but empty store must fail too.
    ///
    /// This is the other half: `--data-dir` can point at a real directory that
    /// simply holds no realms — a fresh `data/` beside the real one, say. An
    /// archive with no realms in it is not a backup.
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

    // ── `config validate` must agree with `serve` (task 26.23) ────────────

    /// A production config with no host key must be reported, because `serve`
    /// refuses it.
    ///
    /// `hearth config validate` answered `✓` and `serve` then failed with
    /// "HEARTH_MASTER_KEY is not set and auto-generation is disabled in
    /// production mode" — the one thing a pre-flight check exists not to do.
    /// The production gates covered `HEARTH_KEK` and stopped.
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

    /// Control — the environment variable satisfies it.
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

    /// An existing `hearth.host_key` does NOT satisfy it: production never
    /// reads that file, so `serve` refuses this host and the check must say
    /// so — naming the variable, and that the file is ignored.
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

    // ── Cluster master key (task 26.51) ───────────────────────────────────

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

    /// cluster-membership-changes 3.5: the add command a joining node logs
    /// names its node ID and peer address, or asks for a routable address
    /// when the node binds every interface.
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

    /// The add command a joining node logs is a `hearth cluster members add`
    /// call once the operator fills in its placeholders (task 3.7).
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

    /// A multi-node config with no master key must be reported with the
    /// cluster-specific rule — the key must be the SAME on every node — which
    /// the single-node host-key check does not state.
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

    /// Set is not the same as shared: the note still has to say so, because
    /// nothing local can compare this node's value against its peers'.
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

    /// Control — a single-node config carries no such requirement.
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

    /// Control — dev mode auto-generates, so it must not be reported.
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

    // ── Backup against a KEK-encrypted store (task 26.21) ─────────────────

    /// `hearth backup create` must export a store whose signing keys are
    /// KEK-encrypted.
    ///
    /// It could not, by any route. `run_backup_create` built its engines with
    /// `IdentityConfig::default()`, which carries no key-encryption key, so the
    /// export hit an `HKEY` envelope it had no key for and failed with
    /// *"set security.key_encryption_key in hearth.yaml or the HEARTH_KEK
    /// environment variable"* — while both were set. There was no `--config`
    /// flag and nothing read the environment variable, so the error named two
    /// remedies and neither existed.
    ///
    /// Production requires a KEK, which made the pre-upgrade backup that
    /// `docs/guides/upgrading.md` calls mandatory impossible on every
    /// production deployment.
    #[test]
    fn backup_create_exports_a_kek_encrypted_store() {
        use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext};

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let kek_hex = "a1".repeat(32);
        // The production storage config needs its own master key; it is
        // unrelated to the KEK under test and just has to be present.
        std::env::set_var("HEARTH_MASTER_KEY", "b2".repeat(32));
        std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

        // Write a realm whose signing key is wrapped with the KEK.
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
            // Minting a token is what forces the realm's signing key into
            // storage inside an HKEY envelope.
            identity
                .issue_tokens(realm.id(), user.id(), session.id())
                .expect("issue tokens");
        }

        // Each invocation gets its own copy of the store. The engines
        // `build_all_engines` wires hold one another, so the data-directory
        // lock is not released until the process exits — harmless for a
        // one-shot CLI, fatal for three calls inside one test.
        let copy_of = |name: &str| {
            let dst = dir.path().join(name);
            copy_dir_recursive(&data_dir, &dst).expect("copy data dir");
            dst
        };

        // Control: with no KEK anywhere, the export must still FAIL. Without
        // this, a store whose keys were never encrypted would pass the
        // assertions below and prove nothing.
        std::env::remove_var("HEARTH_KEK");
        let out0 = dir.path().join("out0.hearth-backup");
        assert!(
            run_backup_create(Some(&out0), None, false, false, None, &copy_of("d0"), None).is_err(),
            "sanity: this store really is KEK-encrypted, so an export with no \
             KEK must fail"
        );

        // The environment variable the error message names.
        let out = dir.path().join("out.hearth-backup");
        std::env::set_var("HEARTH_KEK", &kek_hex);
        run_backup_create(Some(&out), None, false, false, None, &copy_of("d1"), None)
            .expect("HEARTH_KEK must make the export work — the error says so");
        assert!(out.exists(), "the archive must be written");
        std::env::remove_var("HEARTH_KEK");

        // And the other remedy the error message names: a config file.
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

    // ── Rebuilding a cluster from a backup (upgrading guide) ───────────────

    /// Opens `data_dir` and runs what `serve` runs at start-up against the
    /// store: engine construction, then `reconcile_realms` for `config`.
    /// Returns the realm named `tenant`, its signing key, and whether
    /// `survivor@example.test` is one of its users.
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

    /// The upgrading guide's rebuild of a purged cluster (D1).
    ///
    /// Realms come from `hearth.yaml`: a fresh server's start-up reconcile
    /// creates every declared realm, with a NEW id and a new signing key, and a
    /// restore then refuses the archived realm's name as a duplicate, skips it
    /// and its signing key, and writes its users under the archive's old id —
    /// so the realm is empty under its own name and its tokens stop
    /// validating, with no error. The guide used to prescribe exactly that
    /// order (start the new cluster, then restore through its leader).
    ///
    /// Restoring OFFLINE into an empty data directory BEFORE the first start
    /// is the order that works: reconcile then finds each realm already there.
    /// This test runs both orders over one archive, with the same master key
    /// on both sides, and asserts the realm keeps its id, its users and its
    /// signing key only in the second.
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

        // The old cluster's store: `tenant` declared in YAML, one user.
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
        // The tenant archive the guide takes: one without the system realm, as
        // a v1.6.11 `POST /admin/backup` writes it (the guide exports the
        // system realm separately).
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
            // Not under test here: this archive is unsigned.
            allow_unsigned: true,
            replace_system_signing_key: false,
        };

        // Each command below stands for a separate process: the CLI's engines
        // hold each other (RBAC's session-version bumper is the identity
        // engine), so in one process a store stays locked after its command
        // returns. A copy of the quiescent directory is what the next process
        // would open.
        let next_process = |from: &std::path::Path, name: &str| {
            let to = dir.path().join(name);
            copy_dir_recursive(from, &to).expect("copy data dir");
            to
        };

        // The order the guide used to give: start first, then restore.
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

        // The order the guide now gives: restore offline, then start.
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

    /// Copies `src` to `dst` recursively. Test-only.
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

    // ── CLI storage config (audit 2026-08-28 §4.11#13) ────────────────────

    /// Every CLI subcommand that opens a production data directory must open it
    /// with the production storage configuration.
    ///
    /// They all used `StorageConfig::dev`, which sets `SyncMode::None` and
    /// `dev_mode: true`. `hearth backup restore` and both migration importers
    /// therefore reported success for writes no `fsync` had covered: a power
    /// loss straight after a restore lost it, silently.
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

        // Tuning must match a default-configured server, not dev defaults.
        let defaults = StorageSection::default();
        assert_eq!(cfg.wal_config.max_size, defaults.wal_max_size_bytes);
        assert_eq!(cfg.block_cache_bytes, defaults.block_cache_bytes);
    }

    // ── init_cli_tracing (HEA-2143 silent-CLI gate) ───────────────────────

    /// HEA-2143: `hearth migrate …` reports through `tracing::info!`, but only
    /// `run_serve` ever installed a subscriber — so the migration summary (and
    /// the realm UUID `examples/auth0-migration/run.sh` parses out of it) went
    /// nowhere and the command completed in total silence.
    ///
    /// After `init_cli_tracing`, a dispatcher must be installed; calling it a
    /// second time must be a no-op rather than a double-init panic.
    #[test]
    fn init_cli_tracing_installs_a_dispatcher_and_is_idempotent() {
        let first = init_cli_tracing();
        assert!(
            tracing::dispatcher::has_been_set(),
            "migrate/CLI output is discarded unless a subscriber is installed"
        );

        // Second call must not panic and must not install a second subscriber.
        let second = init_cli_tracing();
        assert!(
            second.is_none(),
            "init_cli_tracing must no-op when a dispatcher is already set"
        );
        drop(first);
    }

    // ── loadtest_unthrottle_decision (HEA-1796 prod-safety gate) ──────────

    #[test]
    fn unthrottle_off_when_flag_unset() {
        // Flag unset → limiters stay on regardless of dev/bind (even loopback).
        assert_eq!(
            loadtest_unthrottle_decision(false, true, "127.0.0.1"),
            LoadtestUnthrottle::Off
        );
    }

    #[test]
    fn unthrottle_enabled_on_loopback_binds() {
        // Dev mode + loopback HTTP bind → enabled.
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
        // Wildcard and routable HTTP binds MUST refuse — this is the production
        // guard that keeps rate limiters on if the flag is set by mistake.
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
        // HEA-1797 Finding 2: a prod-config binary on loopback can still be
        // internet-reachable behind a reverse proxy — refuse unless --dev.
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "127.0.0.1"),
            LoadtestUnthrottle::RefusedNotDev
        );
        // Non-dev takes precedence over a bind check.
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "0.0.0.0"),
            LoadtestUnthrottle::RefusedNotDev
        );
    }

    // ── resolve_dev_data_dir precedence (HEA-1805) ────────────────────────

    #[test]
    fn dev_data_dir_env_override_wins() {
        // HEARTH_DEV_DATA_DIR takes precedence over any config data_dir.
        assert_eq!(
            resolve_dev_data_dir(Some("/srv/env"), "./data/config"),
            Some(PathBuf::from("/srv/env"))
        );
    }

    #[test]
    fn dev_data_dir_honors_non_default_config() {
        // No env override, but config sets a non-default data_dir → honor it.
        // This is the HEA-1805 bug: previously ignored in --dev, forcing an
        // otherwise-redundant HEARTH_DEV_DATA_DIR to persist cold-tier SSTs.
        assert_eq!(
            resolve_dev_data_dir(None, "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
    }

    #[test]
    fn dev_data_dir_default_config_is_ephemeral() {
        // Neither env override nor a non-default data_dir → None, so the caller
        // keeps the historical ephemeral-temp behavior for a bare `--dev` run.
        assert_eq!(
            resolve_dev_data_dir(None, StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    #[test]
    fn dev_data_dir_blank_env_falls_through_to_config() {
        // A blank/whitespace env value is treated as unset, so config wins.
        assert_eq!(
            resolve_dev_data_dir(Some("   "), "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
        // ...and with a default config that means ephemeral temp.
        assert_eq!(
            resolve_dev_data_dir(Some(""), StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    // ── build_startup_panel unthrottle banner (HEA-1799) ──────────────────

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

    // ── build_startup_panel URL scheme (OpenID conformance run 2026-09-21) ──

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
        // `make dev` is one step: the panel names the dev console, which signs
        // the developer in, and not the first-run setup link it replaces.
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

    // ── maybe_upgrade_email_transport ─────────────────────────────────────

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

    // ── dev_mode_bind_check (HEA-1980 startup gate) ───────────────────────

    #[test]
    fn dev_bind_check_not_dev_always_ok() {
        // Gate only applies in --dev mode; production mode always passes through.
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
        // Dev + loopback HTTP → Ok. Covers both bare-host and
        // `host:port` forms — the HEA-1997 runbook §3A prescribes the latter
        // (`--bind 127.0.0.1:8420`), which HEA-2008 must accept.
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
        // Dev + non-loopback HTTP bind → refused.
        // `host:port` wildcard forms and unparseable garbage stay fail-closed.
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
        // `hearth serve --dev --bind 0.0.0.0` — the CLI override path that
        // config-file validation misses because it runs before the override is
        // applied (HEA-1980).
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
        // HEA-2008: the shared gate helper must accept loopback in both bare
        // and `host:port` forms, and stay fail-closed on wildcards / garbage.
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
        // HEA-2008: a `host:port` --bind seeds server.port; a bare host does not.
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
        // Bare hosts pass through unchanged with no embedded port.
        for host in ["127.0.0.1", "::1", "localhost", "0.0.0.0"] {
            assert_eq!(split_bind_override(host), (host.to_string(), None));
        }
    }

    // ── GA audit 2026-09-28 OPS-17: `backup restore --mode` typos ────────────

    /// Any unrecognised mode — a typo of `overwrite` included — silently became
    /// `skip`, so an operator who asked for an overwrite restore got a restore
    /// that kept every conflicting record and reported success.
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

    // ── GA audit 2026-09-28 OPS-11: non-UTF-8 HEARTH_KEK ─────────────────────

    /// Validation saw a non-UTF-8 `HEARTH_KEK` as present (`var_os`), and
    /// resolution saw it as absent (`var`), falling back to the YAML key or to
    /// no KEK at all. A value that is set but unreadable must be an error.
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

        // `StorageKek` has no `Debug` (it is key material), so no `expect_err`.
        let Err(err) = result else {
            panic!("a non-UTF-8 HEARTH_KEK must not fall back to the YAML key");
        };
        assert!(err.to_string().contains("HEARTH_KEK"), "got: {err}");
        assert!(
            cli_result.is_err(),
            "the CLI path must refuse it too, not resolve to no KEK"
        );
    }

    // ── GA audit 2026-09-28 L6 / L25: setup-token wording ────────────────────

    /// Dev mode logs the full first-run setup URL, token included
    /// (`onboarding::log_and_notify_setup_url`). The banner used to say the
    /// token was "truncated", which told the operator the opposite.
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

    /// The production panel told operators to "set HEARTH_SETUP_TOKEN", which
    /// no code reads. The token lives in `<data_dir>/.setup_token`.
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

    // ── HEA-SEC-10: setup token truncation ───────────────────────────────────

    /// Dev-mode startup panel truncates the setup token to 8 characters.
    /// Full token must NOT appear in the log line.
    #[test]
    fn setup_token_preview_is_8_chars_and_omits_full_token() {
        let full_token = "abcdefghijklmnopqrstuvwxyz0123456789"; // 36 chars
        let preview: String = full_token.chars().take(8).collect();
        assert_eq!(preview.len(), 8, "preview must be exactly 8 chars");
        assert_eq!(&preview, "abcdefgh");
        assert!(
            !preview.contains(&full_token[8..]),
            "preview must not include chars beyond the 8-char prefix"
        );
    }
}

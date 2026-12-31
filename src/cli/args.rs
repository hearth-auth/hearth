use std::path::PathBuf;

use crate::cli::app_create::AppCreateArgs;
use clap::{Parser, Subcommand};

use crate::cluster_cli;
use crate::realm_cli::RealmAction;

#[derive(Parser)]
#[command(name = "hearth", version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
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
pub(crate) enum ClusterAction {
    #[command(
        about = "Show and change the cluster's members (`/admin/cluster/members`): add a learner, promote it, remove a member, or replace a dead voter"
    )]
    Members {
        #[command(subcommand)]
        action: cluster_cli::MembersAction,
    },
}

#[derive(clap::Args)]
pub(crate) struct OfflineStoreArgs {
    #[arg(
        long,
        help = "Path to the data directory. Defaults to `storage.data_dir` from `--config`, else `data`"
    )]
    pub(crate) data_dir: Option<PathBuf>,

    #[arg(
        long,
        short,
        help = "Path to `hearth.yaml`, read for `storage.data_dir` and `security.key_encryption_key`. `HEARTH_KEK` takes precedence for the key"
    )]
    pub(crate) config: Option<PathBuf>,

    #[arg(
        long,
        help = "Accept a cluster node's data directory. Only for a node that next starts as its cluster's ONLY member, with every other node rejoining empty and receiving a snapshot of this store (the disaster-recovery rebuild). Anywhere else what the command writes exists on this node alone and forks the replicated audit chain"
    )]
    pub(crate) sole_cluster_node: bool,
}

#[derive(Subcommand)]
pub(crate) enum AdminAction {
    #[command(
        about = "Create an administrator of this server, on a stopped node",
        long_about = "Create an administrator of this server, on a stopped node.\n\nThe way back into the admin console when no administrator can sign in: `hearth admin create --config /etc/hearth/hearth.yaml --user ops@example.com`. It creates a new account in the system realm with `hearth.admin` and prints a link that sets the password once; nothing else goes to stdout. It never changes an existing account. The first sign-in asks for a second factor. The account and its role are recorded in the system realm's audit trail.\n\nThe command opens the data directory itself, so `hearth serve` must be stopped on this node while it runs; start it again and open the link."
    )]
    Create {
        #[arg(long, help = "Email of the new administrator")]
        user: String,

        #[arg(long, help = "Display name. Defaults to the email")]
        name: Option<String>,

        #[command(flatten)]
        store: OfflineStoreArgs,
    },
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

        #[command(flatten)]
        store: OfflineStoreArgs,
    },
}

#[derive(Subcommand)]
pub(crate) enum BackupAction {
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
            help = "Restore the audit log even though its hash chain is broken in the archive",
            long_help = "Restore the audit log even though its hash chain is broken in the archive.\n\nBy default restore REFUSES an archive whose audit events do not match their own hashes, before it writes anything. Hearth 4.18 and earlier could split the chain itself; a changed or removed event looks the same, and Hearth cannot tell which it was. Pass this flag to restore the events as they are. The restore prints each break and records them in the realm's audit log."
        )]
        accept_broken_audit_chain: bool,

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
        about = "Create a token for scheduled backups of a running server",
        long_about = "Create a token for scheduled backups of a running server.\n\nWrites a random token (mode 0600) to `--output` and prints its SHA-256 as the lines to add to `security.backup.tokens` in `hearth.yaml`. After `hearth config reload` the server accepts the token on `POST /admin/backup` and on no other route: it cannot restore, read or change anything else. It has no end date. To revoke it, remove its line from `hearth.yaml` on every node and reload every node. It is revoked only when each reload answers that the file is applied. The command talks to no server and opens no data directory."
    )]
    Token {
        #[arg(
            long,
            help = "Name of the token in `hearth.yaml` and in the audit log, for example the job that uses it"
        )]
        name: String,

        #[arg(
            long,
            short,
            help = "Where to write the token. Refuses to overwrite a file"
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
pub(crate) enum MigrateSource {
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
            short,
            help = "Path to `hearth.yaml`, read for `security.key_encryption_key` and the password costs of the realm. `HEARTH_KEK` takes precedence for the key"
        )]
        config: Option<PathBuf>,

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
            short,
            help = "Path to `hearth.yaml`, read for `security.key_encryption_key` and the password costs of the realm. `HEARTH_KEK` takes precedence for the key"
        )]
        config: Option<PathBuf>,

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
        about = "Report how many passwords do not have the active pepper yet",
        long_about = "Report how many passwords do not have the active pepper yet.\n\nRun it after you add or rotate `security.password.pepper` in `hearth.yaml`. It counts the stored passwords by pepper version, and apart from them the earlier passwords that a password history keeps. It compares them with the file given in `--config`, which must be the one the server uses, and says whether `previous_version` and `previous_key_hex` can be removed. It changes no password: each one gets the active pepper at the user's next sign-in.\n\nThe command opens the store itself, so stop the server first, or run it on a copy.\n\nExit codes: 0 = every password has the active pepper and no earlier password needs the previous one, 1 = some do not, 2 = error."
    )]
    RotatePepper {
        #[arg(long, help = "Data directory of the Hearth store to audit")]
        data_dir: PathBuf,

        #[arg(
            short,
            long,
            help = "The server's `hearth.yaml`, read for `security.password.pepper`"
        )]
        config: PathBuf,

        #[arg(long, help = "Only report totals without listing per-realm details")]
        summary_only: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    #[command(
        about = "Ask the running server to reload its configuration",
        long_about = "Ask the running server on this machine to reload its configuration.\n\nChecks the file like `hearth config validate`, then sends SIGHUP to the process in `hearth.pid`, which Hearth keeps in its data directory. A file that does not pass the check sends no signal and exits 1. Then waits up to a minute for the server's answer and prints it. Exits 1 if the server did not load the file, or could not apply a part of it."
    )]
    Reload {
        #[arg(
            long,
            short,
            default_value = "hearth.yaml",
            help = "The file that the running server reads. It is checked before the signal, and its `storage.data_dir` says where the server keeps its PID file"
        )]
        config: PathBuf,

        #[arg(
            long,
            help = "The server runs with `--dev`: check the file and look for the server as `hearth serve --dev` does"
        )]
        dev: bool,

        #[arg(
            long,
            help = "Path to the PID file, instead of `hearth.pid` in the data directory"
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
pub(crate) enum RbacAction {
    #[command(
        about = "List or purge orphaned runtime references (role/permission IDs that no longer exist in the registry)"
    )]
    Orphans {
        #[command(subcommand)]
        action: OrphansAction,
    },
}

#[derive(Subcommand)]
pub(crate) enum OrphansAction {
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
pub(crate) enum AppAction {
    #[command(about = "Register a new OAuth 2.0 client against a running Hearth server")]
    Create(AppCreateArgs),
}

# Configuration Reference

Hearth is configured via a single YAML file. Every field has a default, so an empty file (`{}`) parses — but it is **not** a valid production configuration: outside `--dev` the server refuses to start until the requirements in [Mandatory in Production](#mandatory-in-production) are met (a key-encryption key, HTTPS, a real email transport, and `HEARTH_MASTER_KEY` in the environment). `{}` is only a complete configuration under `hearth serve --dev`.

## File Location & Loading

Hearth looks for configuration in this order:

1. `--dev` flag: the dev defaults, which override everything else.
2. `--config` / `-c` CLI flag: `hearth serve -c /etc/hearth/config.yaml`
3. `hearth.yaml` in the current working directory (auto-detected)

The `serve` flags `--port` and `--bind` override the port and the bind address from any of
these sources.

If no config file is found, all defaults apply — and in production those defaults
are still run through `validate()`, so a bare `hearth serve` with no config file
fails closed on the requirements in [Mandatory in Production](#mandatory-in-production)
below rather than booting an unprotected server.

> There is **no `HEARTH_CONFIG` environment variable.** Earlier revisions of this
> reference listed one; the binary has never read it. Use `-c`, or put `hearth.yaml`
> in the working directory.

`hearth config validate [FILE]` takes the path as a **positional argument**
(default `hearth.yaml`), not a flag. Its only option is `--help`.

[`hearth.example.yaml`](../../hearth.example.yaml) is a commented catalogue of the common keys, not a starting
config: it does not validate as copied. The smallest config that validates is:

```yaml
server:
  bind_address: "0.0.0.0"
  port: 443
  tls_cert_path: "/etc/hearth/tls/server.crt"   # or trust_forwarded_proto + trusted_proxies
  tls_key_path:  "/etc/hearth/tls/server.key"
storage:
  data_dir: "/var/lib/hearth/data"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: smtp
  from: "Hearth <noreply@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
```

It also needs `HEARTH_KEK` and `HEARTH_MASTER_KEY` in the environment (see the table below).
`hearth config validate` does not stop on a missing `HEARTH_MASTER_KEY`: it only warns, and it
exits `0`. A config that it accepts can still stop `serve`.
Run a real `serve` on the target host before you cut over.

## Mandatory in Production

Outside `--dev`, `Config::validate()` refuses to start unless **all** of the
following hold. These are hard startup errors, not warnings.

| Requirement | How to satisfy it | Why |
|-------------|-------------------|-----|
| **Key-encryption key** | `HEARTH_KEK` env var (recommended) **or** `security.key_encryption_key`, either one a random 64-lowercase-hex-character value (`openssl rand -hex 32`) | Without it, realm signing keys (Ed25519 private keys) are written to storage **in plaintext**. |
| **HTTPS** | `server.tls_cert_path` + `server.tls_key_path`, **or** `server.trust_forwarded_proto: true` behind a TLS-terminating proxy | Without it, session cookies are issued without the `Secure` attribute and can be intercepted over plain HTTP. |
| **No demo seeder** | Omit the `demo:` block, or set `demo.enabled: false` | `demo.enabled: true` mass-seeds accounts that all share a well-known default password. |
| **A real email transport** | Set `email.transport` to something other than `"log"` (the default), **or** set `email.allow_log_transport_in_production: true` to run knowingly without mail | `log` discards every message. The system realm (the admin console) always has password login, so under `log` an admin who forgets their password cannot reset it — and neither can a user of any realm, whether declared in YAML, auto-created, or created at runtime. Until the GA audit (2026-09-28, M15) only YAML-declared realms were checked. |
| **No `storage.fsync: false`** | Omit the key (it defaults to `true` outside `--dev`) | WAL durability is not optional. The key was previously accepted and then ignored; it is now a hard error rather than a promise the engine did not keep. |
| **No empty `${VAR}` substitution** | Set every referenced variable, or write `${VAR:-}` to declare the empty value deliberate | An empty expected credential compares equal to a caller who supplied none — it opens `/metrics` and authenticates a confidential client with `Basic <client_id>:`. |
| **Argon2id costs at or above the OWASP floor** | Leave `auth.password_memory_cost` / `password_time_cost` unset, or set a pair at least as strong as one documented row | See [Argon2id cost floor](#argon2id-cost-floor). |

Further key material is read from the environment only — none of it has a YAML
key:

| Env var | Required? | Purpose |
|---------|-----------|---------|
| `HEARTH_MASTER_KEY` | Required in production | 32-byte host key that wraps the storage key in `hearth.keys`. It is not the backup passphrase. It is the only host-key source in production: when unset, startup fails, and a `{data_dir}/hearth.host_key` file is never read (only `--dev` generates and reads one). `hearth config validate` warns when it is unset. |
| `HEARTH_BACKUP_PASSPHRASE` | For backups | The passphrase that wraps the data key of every backup archive: `hearth backup create` / `restore` and `POST /admin/backup` / `POST /admin/backup/restore`. Without it the HTTP routes refuse to run and the CLI asks for it. Keep it away from `HEARTH_MASTER_KEY` and from the hosts (see the [Backup guide](./backup.md#backup-passphrase)). |
| `HEARTH_PREVIOUS_MASTER_KEY` | Only during a host-key rotation | The old `HEARTH_MASTER_KEY` value. Hearth then makes a new storage key and writes its files again under it; remove the variable after that start. See [Master key rotation](./config-migration.md#host-key-master-key-rotation). |
| `HEARTH_KEK` | One of this or `security.key_encryption_key` | Key-encryption key for the signing keys and other secrets in the store ([list](./config-migration.md#key-encryption-key-hearth_kek-rotation)). 64 lowercase hex characters (`openssl rand -hex 32`). |
| `HEARTH_PREVIOUS_KEK` | Only during a KEK rotation | The old `HEARTH_KEK` value. At startup Hearth wraps every stored key again under `HEARTH_KEK`; remove it after that start. Single node only. See [Key-encryption-key rotation](./config-migration.md#key-encryption-key-hearth_kek-rotation). |
| `HEARTH_TURNSTILE_SECRET_KEY` | Only when `security.captcha.provider: turnstile` | Cloudflare Turnstile secret. Preferred over writing `security.captcha.turnstile.secret_key` into the file. |
| `HEARTH_DEV_DATA_DIR` | Dev only | The data directory under `--dev` (this variable, else a non-default `storage.data_dir`, else a temp directory). Ignored outside `--dev`. |
| `HEARTH_MAILCATCHER_PASSWORD` | Dev only | Password for the mailcatcher inbox at `/dev/mail` when `email.transport: mailcatcher`. When it is unset, Hearth generates one and prints it at startup. |

> `dev_mode` is **not** a config-file key. A YAML file containing `dev_mode: true` is
> rejected at startup — dev mode is armed only by `hearth serve --dev`.

## Environment Variable Expansion

Any string value in the YAML supports `${VAR_NAME}` substitution:

```yaml
email:
  smtp:
    host: "smtp.example.com"
    port: 587
    password: "${SMTP_PASSWORD}"

realms:
  prod:
    applications:
      api:
        name: "API"
        confidential: true
        client_secret: "${API_CLIENT_SECRET}"
        grant_types: [client_credentials]
```

A referenced variable that is **not set** is a **startup error** — there is no silent fallback. This prevents accidental deployment with missing secrets.

## The Config Editor in the Console

The editor (**Settings → Config Editor**) opens a copy of `hearth.yaml`. You can edit it, check it, compare it with the file on the server and download it. The visual editor writes the file anew: comments go and the keys are sorted, so the comparison shows many changed lines. To keep your comments, edit in **Raw YAML**. The console does not write the file. Put the downloaded file on the server, then reload (`hearth config reload`) or restart.

- A secret that is written into the file as a literal value shows as `<hidden-secret>`, on the page and in the download. So do the values of `observability.otlp.headers` and the user part of a URL (`https://user:password@host`). Put your value back before you use the file: Hearth refuses a file that still holds `<hidden-secret>`. A `${VAR}` reference shows as it is written.
- The check uses the server's environment variables, but its answer never holds their values. When a value from the environment is not valid, the answer names the key only. Run `hearth config validate` on the server for the details.
- If the edited file does not declare a realm that exists, the check names it. Hearth archives such a realm when you apply the file, and its users are signed out.

## Applying a Changed File

`hearth config reload` checks the file, asks the running server to load it, waits up to one minute for
the result and prints it. It exits with `1` if the server did not load the file or could not apply a
part of it. `SIGHUP` does the same without an answer. The answer also names the changed settings that
need a restart.

A file that `hearth config validate` refuses changes nothing: a start stops, and a reload keeps the
earlier settings.

### When a part of the file cannot be applied

The check does not see the stored data, so a file that passes it can still meet something in the store,
for example a role with the same name that was made by hand. One rule holds for a start, for a reload and
for the leader of a cluster: Hearth applies every part that it can, goes on with what is stored for the
rest, and says so until everything is applied:

- the log names each realm and part, and so do `hearth config reload` and, in a cluster,
  `config_not_applied` in `GET /admin/cluster/status`;
- `/readyz` answers `200` with `"config": "not_applied"`, without names, because it has no login;
- the metric `hearth_config_not_applied` is `1`.

A part that is not applied keeps its earlier state, **also where the file wants less**. A role keeps
its earlier permissions, and a realm, application or connector that the file no longer names stays
active if it could not be switched off. Realms that left the file are switched off first. Fix the
cause and reload; the leader of a cluster tries again by itself.

## Strict Key Validation

All configuration structs reject **unknown keys** at startup. A misspelled or removed key in `hearth.yaml` is a hard parse error — Hearth will refuse to start rather than silently ignoring it.

Use `hearth.example.yaml` as the canonical reference for valid key names.

### Removed keys

An unknown or misspelled key stops startup. A key of a feature that Hearth removed stops startup
with an error that names the feature (`src/config/removed.rs`). See the
[Upgrading guide](./upgrading.md#known-upgrade-notes).

---

## Duration Format

Duration fields accept human-readable strings with a single suffix:

| Suffix | Unit    | Example  | Equivalent         |
|--------|---------|----------|--------------------|
| `s`    | seconds | `"30s"`  | 30 seconds         |
| `m`    | minutes | `"15m"`  | 15 minutes         |
| `h`    | hours   | `"24h"`  | 24 hours           |
| `d`    | days    | `"7d"`   | 7 days             |

No spaces between the number and suffix. Fractional values are not supported — use a smaller unit instead (e.g. `"90s"` not `"1.5m"`).

A duration is more than zero and at most 100 years. Hearth refuses to load a file with a zero, a negative or an unreadable duration. To turn a protection off, use its own switch, for example `enabled: false`.

---

## Top-Level Sections

### `server`

Network binding and TLS configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `bind_address` | string | `"127.0.0.1"` | IP address to bind the HTTP(S) listener to. Use `"0.0.0.0"` for all interfaces. **In `--dev` mode, the server refuses to start if this is non-loopback (HEA-1980).** |
| `port` | integer | `8420` | TCP port for the main listener. |
| `tls_cert_path` | string | — | Path to a PEM-encoded TLS certificate. If set, `tls_key_path` MUST also be set. |
| `tls_key_path` | string | — | Path to the PEM-encoded private key for the TLS certificate. |
| `tls_client_ca_path` | string | — | Path to a CA certificate for client certificate verification (mTLS). |
| `tls_require_client_cert` | bool | `false` | When `true`, all connections must present a valid client certificate signed by `tls_client_ca_path`. |
| `trusted_proxies` | list of strings | `[]` | Trusted reverse proxies, each a single IP address (`10.0.0.7`, `2001:db8::7`) or a CIDR range (`10.42.0.0/16`, `2001:db8:42::/48`) — use a range when proxy addresses change, e.g. Kubernetes ingress-controller pods. When non-empty, the real client IP is extracted from `X-Forwarded-For` using the rightmost-non-trusted algorithm (a hop inside any listed range counts as trusted), `X-Forwarded-Proto` is honoured from a peer inside the list, and such peers are exempt from `operational.max_connections_per_ip`. When empty (the default), the peer socket address is used and both headers are ignored — the safe default for direct-to-internet deployments. Every entry is checked the same way by `hearth config validate` and at start-up; one bad entry refuses the whole config (nothing is silently dropped). Refused: anything that is not an address or `address/prefix`; a range with **host bits set** (`10.0.0.7/8` — write `10.0.0.0/8` for the range or `10.0.0.7` for the address; Hearth refuses rather than guess which you meant); the unspecified address or a range starting at it (`0.0.0.0`, `::`, `0.0.0.0/0`, `::/0`); and a range broader than `/8` (IPv4) or `/16` (IPv6), which would trust a large share of the internet. A loopback entry is refused on a non-loopback `bind_address`. An IPv4-mapped IPv6 entry (`::ffff:10.0.0.7`) is treated as its IPv4 form. |
| `trust_forwarded_proto` | bool | `false` | Trust the `X-Forwarded-Proto: https` header when deciding whether a request arrived over HTTPS (session cookies carry `Secure`, HSTS is sent, the login Origin check). The header is honoured **only when the connection's TCP peer is listed in `trusted_proxies`**; from any other peer it is removed before the request is handled. **Requires a non-empty `trusted_proxies`** — setting it to `true` with an empty proxy list is refused at start-up and by `hearth config validate`, because the flag would then have no effect. |
| `default_realm` | string | — | The realm of an address that names no realm, such as `/ui/login`, when the server has more than one realm. It must be a realm of this file. |
| `assets_dir` | string | — | For work on Hearth itself: a directory whose `app.css` replaces the built-in style sheet. Read at startup. |

When TLS is enabled, Hearth also spawns an HTTP → HTTPS redirect listener on `port - 1` (or port 80 when `port: 443`). Hearth looks at the certificate and key files once a minute and uses a renewed pair without downtime; send `SIGHUP` to load it at once. A key that does not belong to the certificate is refused: at start-up Hearth stops, later it keeps the pair in use and logs an error.

```yaml
server:
  bind_address: "0.0.0.0"
  port: 443
  tls_cert_path: "/etc/hearth/tls/server.crt"
  tls_key_path: "/etc/hearth/tls/server.key"
```

### `storage`

Embedded storage engine tuning. These control WAL, memtable, and hot tier behavior.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `data_dir` | string | `"./data"` | Directory for WAL files, SSTs, and metadata. Created if it does not exist. The first start with another path than the default logs `storage data_dir changed between startups`: on a new server you can ignore that warning. In `--dev` mode the effective data directory follows a three-level precedence rule — see [`--dev` mode and `HEARTH_DEV_DATA_DIR`](#--dev-mode-and-hearth_dev_data_dir) below. |
| `wal_max_size_bytes` | integer | `268435456` (256 MiB) | WAL file rotation threshold. A rotation first flushes the memtable to an SST, and writes wait for that flush. So that this flush is small, the memtable is also flushed, without stopping writes, when the WAL reaches 1/32 of this size before the threshold (8 MiB before it at the default). |
| `memtable_flush_bytes` | integer | `67108864` (64 MiB) | Memtable size threshold before flushing to an SST file. |
| `hot_tier_capacity` | integer | auto | When set, uses this exact number of hot tier entries. When omitted, auto-sizes from the available memory, or from the memory limit of the container when that is smaller (or from `hot_tier_max_memory` if set). |
| `hot_tier_max_memory` | integer | none | Maximum bytes to allocate for the hot tier. Overrides system memory detection during auto-sizing. Ignored when `hot_tier_capacity` is explicitly set. |
| `hot_tier_per_realm_metrics` | bool | `true` | Export `hearth_storage_hot_tier_evictions_by_realm_total` and `hearth_storage_hot_tier_promotions_by_realm_total` with a `realm` label. The hot tier is one cache shared by every tenant, so the unlabelled totals cannot name the realm whose working set the tier holds, nor the realm evicting the others. Costs one Prometheus series per realm on each of the two counters; set `false` when the realm count makes that too expensive. The unlabelled totals are kept either way. |
| `fsync` | bool | `true` | Whether to `fsync` WAL writes. **MUST be `true` in production.** Dev mode disables this for faster iteration. |
| `block_cache_bytes` | integer | `268435456` (256 MiB) | Process-wide byte budget for decrypted SST blocks (HEA-1914, #445): data blocks, and the block-index and Bloom-filter blocks of v4 SST files. All SST readers share one cache bounded to this size, and it counts the real heap of each block, so cold-tier resident memory does not grow with the corpus. Index and filter blocks get priority over data blocks. This is a real resident-memory commitment — budget for it alongside `hot_tier_max_memory`. Give it room for the index and filter blocks of the data that requests read (about 2–3 % of that data for Hearth's small rows), plus the data blocks to keep warm. A cache too small for them makes a lookup that misses the hot tier read and decrypt up to two more blocks from each SST file it checks. A write that creates or deletes a user or a live session checks the filter block of each SST file through this cache too, while it holds the lock that orders writes (#905). |
| `max_writes_in_flight` | integer | `32` | Single-node writes that may be in progress at once (#596): running, or waiting for the WAL `fsync`. A write over the limit is refused before it starts with `503`, `Retry-After` and `HEARTH_CLUSTER_UNAVAILABLE`, and nothing is written. Each write in progress holds a thread, so the limit also bounds the threads that a slow or stalled disk adds: without it, each write that arrived during a stall held its own thread, and the server kept those threads after the disk recovered. A write that holds only audit events may use twice the limit, so that an operation that already wrote its data does not lose its audit event (#836). 32 writes sustain 3,200 writes/s until one write takes 10 ms. Raise it only if `hearth_storage_writes_shed_total` rises while the disk is healthy, and keep twice the value below 512, the server's blocking-thread limit. Cluster mode ignores it. Must be greater than 0. |

```yaml
storage:
  data_dir: "/var/lib/hearth/data"
  fsync: true
  block_cache_bytes: 268435456  # 256 MiB — default; lower on memory-constrained hosts
  # Option A: explicit entry count
  hot_tier_capacity: 500000
  # Option B: memory budget (triggers auto-sizing, ignored when capacity is set)
  hot_tier_max_memory: 4294967296  # 4 GiB
```

#### `--dev` mode and `HEARTH_DEV_DATA_DIR`

When Hearth starts with `--dev` (or `make dev`), the effective `data_dir` is
resolved by `resolve_dev_data_dir` (`src/config/validate.rs`) using the
following three-level precedence rule:

1. **`HEARTH_DEV_DATA_DIR` env var** — highest priority. If set, this path is
   used unconditionally, regardless of any `storage.data_dir` value in the
   config file. Use this to share a persistent cold-tier directory across dev
   restarts without committing a path to `hearth.yaml`.

2. **Explicit `storage.data_dir` in config** — if `storage.data_dir` is set to
   a value other than the compile-time default (`./data`), that path is
   honoured in dev mode and cold-tier SSTs are persisted there.

3. **Ephemeral temp directory** — fallback when neither of the above applies
   (bare `make dev` with default config). A temporary directory is created at
   startup and removed on process exit. Cold-tier data is **not** persisted
   across restarts in this case, which matches the historical dev-mode
   behaviour.

**A production data directory is never opened in dev mode.** Every production
(non-`--dev`) start writes a `.hearth-production` marker into its
`storage.data_dir`, and `--dev` refuses to start on a directory (from either
of the first two rules) that holds it — dev mode writes without fsync and
hashes passwords with test-strength Argon2 parameters, so `serve --dev -c
prod.yaml` must not touch the production store. To inspect production data
under `--dev`, copy the directory and delete the marker from the copy. A
directory last used by a release older than this check carries no marker until
its next production start.

```bash
# Option A: env var override (recommended for repeated tier-miss testing)
HEARTH_DEV_DATA_DIR=/tmp/hearth-dev-data make dev

# Option B: explicit config (hearth.yaml)
storage:
  data_dir: "/tmp/hearth-dev-data"

# Option C: ephemeral (default bare make dev — no SST persistence)
make dev
```

> **Note:** Prior to HEA-1805, `--dev` unconditionally blanked `storage.data_dir`
> in memory, so any `storage.data_dir` setting in `hearth.yaml` was silently
> ignored. Upgrade to the HEA-1805 build or later to pick up the new precedence
> behaviour.

#### `storage.compaction`

Background SST compaction. Two independent mechanisms share this section: a
**periodic full compaction** (merges every SST into one, time-triggered) and a
**count-triggered partial (size-tiered) compaction** (merges one size tier at a
time when live SST count crosses a threshold). All fields are optional; the
defaults run both.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Whether the background compaction task runs at all. When `false`, neither the periodic sweep nor the count trigger fires. |
| `interval_secs` | integer | `3600` (1 h) | Seconds between periodic **full** compaction sweeps. A sweep merges all live SSTs into one. |
| `min_sst_count` | integer | `3` | Floor gate *inside* the periodic sweep: a full compaction runs only when the live SST count is at least this. Not a trigger. |
| `max_sst_count` | integer | `12` | Count **trigger** for **partial (size-tiered)** compaction (HEA-1885). When live SST files reach this many, the engine merges one same-size tier off the write path, bounding cold-read SST fan-out at ~`merge_min·log(corpus)` between periodic sweeps. `0` disables the trigger entirely. Prefer this over lowering `interval_secs` for bulk-import / high-write-rate deployments. The merge does not hold up writes. |
| `merge_min` | integer | `4` | Number of same-size-tier SSTs a single partial compaction merges at once (the per-merge fan-in). Larger values give fewer and larger merges. Clamped to a minimum of 2 internally. |

Partial compaction is deliberately **size-tiered** rather than a full merge on
every trigger: it re-writes a run of similarly-sized SSTs only once per size
tier, keeping total write amplification `O(N log N)` under a sustained bulk
import. A naive "full-merge whenever count crosses the threshold" trigger would
rewrite the entire dataset roughly every few flushes — `O(N²)` write
amplification — which is why the count trigger drives `compact_partial`, not the
full-merge path (HEA-1881 lever 1).

```yaml
storage:
  compaction:
    enabled: true
    interval_secs: 3600   # hourly full sweep
    min_sst_count: 3
    max_sst_count: 12     # cap transient fan-out during bulk writes (0 = off)
    merge_min: 4
```

### `cluster`

> **⚠ EXPERIMENTAL — Do not use in production.** Multi-node clustering is not production-supported. What is still open is in the [Clustering guide](../guides/clustering.md). The production deployment model is single-node.

Multi-node Raft consensus configuration. **Omit this section entirely for single-node deployments** — when absent, Hearth runs in single-node mode with no clustering overhead, no extra port, and no Raft log.

When present, Hearth starts a Raft engine and participates in peer-to-peer log replication over mTLS-secured gRPC (an internal node-to-node transport, not a client API). All three TLS certificate fields are required — plaintext peer connections are unconditionally rejected.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `node_id` | integer | — | **Required.** This node's numeric ID. Must be unique across the cluster. Typically `1`, `2`, `3`, … |
| `experimental_opt_in` | bool | `false` | **Required as `true`.** Cluster mode is experimental, and startup refuses a `cluster:` section without `experimental_opt_in: true`. A node cut off from the leader can serve revoked sessions, and lockout counts are per node ([CONSISTENCY.md](../dev/CONSISTENCY.md) G1–G9). The supported deployment is one node. |
| `peer_address` | string | `"127.0.0.1:8421"` | IP address and port this node listens on for inbound Raft RPCs from peers, for example `10.0.0.1:8421` or `[fd00::1]:8421`. The node binds it, so a host name is refused. The node with the lowest ID also stores it as the address that the other nodes dial, so a wildcard (`0.0.0.0`, `[::]`) is refused there, and in `peers[].address` on every node. Use a routable address in production (not loopback). |
| `peers` | list | `[]` | Known cluster peers. Each entry has `id` (integer) and `address` (string `host:port`). List all voters except this one. It seeds the cluster's first membership only: after that a node takes the membership from `raft.db`, and warns when this list names other voters (see the drift note below). |
| `join_existing` | bool | `false` | Set `true` on a new node that joins a running cluster. It never initialises a cluster, also with the lowest node ID, does not read `peers`, answers `409` to `POST /admin/cluster/bootstrap`, and waits for a member to add it with no start-up deadline, logging the `hearth cluster members add` command every 30 s. `config validate` warns when `peers` is set too. No effect once the node has joined. See [Joining a running cluster](../guides/clustering.md#joining-a-running-cluster-clusterjoin_existing). |
| `tls_cert_path` | path | — | **Required.** Path to this node's PEM certificate (presented to peers during mTLS). Its SAN must name the address peers dial and the URI `urn:hearth:node:<node_id>`; peers refuse a certificate without this node's ID. See [Generating Certificates](../guides/clustering.md#generating-certificates). |
| `tls_key_path` | path | — | **Required.** Path to this node's PEM private key. |
| `tls_ca_cert_path` | path | — | **Required.** Path to the CA certificate used to verify peer certificates. All nodes must share the same CA. |
| `read_lag_threshold_ms` | integer | `1250` | Read gate. A follower serves reads only within this many milliseconds of the time, on its own clock, that the last `AppendEntries` it accepted from a leader with a recent quorum acknowledgement echoes back (its answer to the leader's previous request), once it applied that leader's commit index; a leader only within this many milliseconds of its last quorum acknowledgement. Every 50 ms the node also estimates its lag as 5 ms per received-but-unapplied Raft entry, and refuses reads above this value. Refused reads answer `503` / `HEARTH_CLUSTER_UNAVAILABLE`. Minimum `1250`: three 375 ms Raft ticks (openraft sends a heartbeat once per tick, 1.5 times the 250 ms heartbeat setting), so a follower stays in contact when one heartbeat answer is lost, plus a 125 ms margin; `config validate` refuses less. |
| `write_timeout_ms` | integer | `10000` | Upper bound on how long a single replicated write waits for quorum commit before the caller is told the outcome is **unknown**. See the write-bound note below. |

```yaml
cluster:
  node_id: 1
  experimental_opt_in: true    # required — cluster mode is experimental
  peer_address: "10.0.0.1:8421"
  peers:
    - id: 2
      address: "10.0.0.2:8421"
    - id: 3
      address: "10.0.0.3:8421"
  tls_cert_path: "/etc/hearth/certs/node1.crt"
  tls_key_path:  "/etc/hearth/certs/node1.key"
  tls_ca_cert_path: "/etc/hearth/certs/ca.crt"
  read_lag_threshold_ms: 1250  # optional — omit to use the default
  write_timeout_ms: 10000      # optional — omit to use the default
```

**Write bound (`write_timeout_ms`):** a leader that loses contact with a quorum immediately after accepting a write would otherwise wait forever — the entry is already in its own log, the quorum acknowledgement can never arrive, and openraft 0.9 neither steps a leader down on a lost quorum nor emits a redirect. The write is therefore bounded; on expiry the caller gets an error saying the outcome is **unknown**, because the timeout does not cancel the proposal and Raft may still commit it. Re-read rather than assuming the write was lost. Raise the value on a cluster whose commits are legitimately slow; lowering it below your normal commit latency turns healthy writes into failures.

**Write routing (H-3, fixed):** A write that arrives on a follower is forwarded to the leader over the peer mTLS channel and answered once it is committed and applied on that follower, so any node accepts writes and logins. The forwarded call shares the `write_timeout_ms` bound (plus 2 s), and the follower's wait for its own apply is bounded by `write_timeout_ms` again. A forwarded write whose outcome is unknown (the leader died mid-call) fails instead of being retried. A write the cluster cannot serve answers `503` with `Retry-After` and `HEARTH_CLUSTER_UNAVAILABLE` or `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`; one replicated write is limited to 4 MiB. See the [Clustering guide](../guides/clustering.md#h-3--writes-to-a-follower-forwarded-to-the-leader-fixed).

**Follower caches (C-5, partial):** Followers update their RBAC, revoked-token and control caches from the Raft log, and a session revocation makes every node drop its session cache. The bound and its open items are in [CONSISTENCY.md](../dev/CONSISTENCY.md) §4.

**Membership (C-6, fixed):** The `peers` list is used once, when the cluster is first initialised (automatically by the lowest node ID, or by `POST /admin/cluster/bootstrap`). After that, membership lives in the Raft log: editing `peers` and restarting does **not** add or remove a node. Add, remove and replace nodes on the running cluster with `hearth cluster members` or the `/admin/cluster/members` routes. A new node sets `join_existing: true`. See [Changing the membership](../guides/clustering.md#changing-the-membership-hearth-cluster-members).

**Drift:** At start, and after each membership change it applies, a voter compares the voter IDs that it and its `peers` name with its Raft membership. On a difference it logs one `WARN` naming both sets, and `GET /admin/cluster/status` reports `"peers_drift": true`. The node still starts and rejoins; only a cold re-bootstrap from a backup reads `peers`. Update `peers` on every node after each membership change.

**Exclusive `data_dir` lock:** Hearth holds an OS advisory flock on `data_dir/LOCK` for the lifetime of the process. Each cluster node must use a separate `data_dir` on separate storage. Sharing a directory or network mount between nodes will cause startup failure.

**Bootstrap:** On first cluster startup, the lowest node ID in `cluster.peers` initialises the cluster itself; the bootstrap API is accepted on that node only. A node with `join_existing: true` never initialises one. See the [Clustering guide](../guides/clustering.md) for the step-by-step sequence.

**NTP requirement:** **NTP-synchronized clocks are a hard operational requirement for cluster mode.** Every node stores the same time for a record, the time of the node that handled the request ([CONSISTENCY.md](../dev/CONSISTENCY.md) C3), and expiry checks use each node's clock with 60 s tolerance. Clock skew above 1 second causes a warning. Replication safety does not depend on clocks.

> **See also:** [Clustering guide](../guides/clustering.md) for bootstrap, quorum, cert generation, graceful shutdown, and backup strategy.

### `metrics`

Prometheus metrics endpoint configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Expose the `GET /metrics` Prometheus scrape endpoint. While it is `false`, the endpoint answers `404`. |
| `bearer_token` | string | — | Bearer token required to access the `/metrics` scrape endpoint (A-26). Requests without a matching `Authorization: Bearer <token>` header receive HTTP 401. Comparison is constant-time. When absent, the endpoint is unauthenticated — firewall it at the network layer instead. |

```yaml
metrics:
  enabled: true
  bearer_token: "${HEARTH_METRICS_TOKEN}"
```

Prometheus alert rules and a Grafana dashboard for these metrics ship in [`deploy/monitoring/`](../../deploy/monitoring/README.md).

The `/metrics` endpoint returns metrics in Prometheus text exposition format (`text/plain; version=0.0.4`). It includes the following metric families:

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `hearth_http_request_duration_seconds` | histogram | `method`, `route`, `status` | HTTP request latency |
| `hearth_auth_attempts_total` | counter | `realm`, `outcome` | Sign-ins and `client_credentials` requests by outcome (`success`/`failure`). A wrong password, second factor or SAML answer is a failure; a sign-in succeeds when its session starts |
| `hearth_passkey_prompt_total` | counter | `outcome` | Pages that offer a passkey after a sign-in: `shown`, and what the user chose: `enrolled`, `dismissed` ("Not now") or `unsupported` (the page could not create a passkey: the browser cannot, or the time was over) |
| `hearth_tokens_issued_total` | counter | `realm`, `grant_type` | Tokens issued by OAuth 2.0 grant type |
| `hearth_active_sessions` | gauge | — | Stored sessions of all realms that have not ended, counted at each scrape. In a cluster every node reports the same total |
| `hearth_storage_operation_duration_seconds` | histogram | `operation` | Storage write/scan latency |
| `hearth_storage_hot_tier_evictions_total` | counter | — | Hot-tier evictions (clock-sweep and capacity-driven) |
| `hearth_storage_hot_tier_promotions_total` | counter | — | Hot-tier promotions admitted (write lock taken and entry inserted) |
| `hearth_storage_hot_tier_evictions_by_realm_total` | counter | `realm` | Hot-tier evictions by the realm that owned the evicted key. Present only while `storage.hot_tier_per_realm_metrics` is `true` |
| `hearth_storage_hot_tier_promotions_by_realm_total` | counter | `realm` | Hot-tier promotions admitted, by realm. Present only while `storage.hot_tier_per_realm_metrics` is `true` |
| `hearth_storage_memtable_entries` | gauge | `state` | Entries in the storage memtable, tombstones included. `state="active"` is the map taking writes; `state="flushing"` is the map being written to an SST file (`0` between flushes). Both series are present from the first scrape (#450) |
| `hearth_storage_disk_full` | gauge | — | `1` while the volume of the data directory is almost full and writes that store new data are refused ([Data disk almost full](./disaster-recovery.md#data-disk-almost-full)) |
| `hearth_storage_old_keys` | gauge | — | Old storage keys that some file still needs after a rotation of `HEARTH_MASTER_KEY`. `0` means that the rotation is complete ([Master key rotation](./config-migration.md#host-key-master-key-rotation)) |
| `hearth_storage_memtable_bytes` | gauge | `state` | The memtable's own size estimate in bytes (key + value + 16 per entry, the figure compared with `storage.memtable_flush_bytes`), by the same `state` values. Allocator overhead is not included, so this is a lower bound on the memory the memtable holds (#450) |
| `hearth_storage_hot_tier_entries` | gauge | — | Live hot-tier entry count. Updated when a promotion (a cold read admitted into the tier), an invalidation or an eviction changes the tier; a hot-tier hit never touches it (#450) |
| `hearth_storage_hot_tier_bytes` | gauge | — | Heap held by the hot tier's current shard maps: each map's table, plus the cached keys' and values' `Arc` allocations. It grows while the tier fills toward its capacity, and its tables grow in steps (each doubles). Updated with `hearth_storage_hot_tier_entries`; a map that a write just replaced is not counted (#445) |
| `hearth_storage_block_cache_bytes` | gauge | — | Bytes the block cache charges against `storage.block_cache_bytes`: each cached decrypted block's heap plus a fixed per-entry overhead. Updated on each insert and eviction, never on a cache hit (#445) |
| `hearth_storage_sst_reader_bytes` | gauge | — | Heap held by the open SST files' readers. A v4 file keeps only its partition list (about one entry per MiB of data) and its key range; its block index and Bloom filter load through the block cache (`storage.block_cache_bytes`). A v3 file, written before #445, keeps its whole block index (one entry per ~4 KiB block) and Bloom filter (10 bits per entry) until a compaction rewrites it as v4. Set after each flush and compaction. The file mappings are not heap and are not counted |
| `hearth_storage_get_total` | counter | `outcome` | Storage reads, by the tier that answered: `hot_hit`, `memtable_hit`, `sst_hit` or `miss` (all present at 0). The hot-tier hit rate is the `hot_hit` rate over the rate of all four |
| `hearth_storage_get_duration_seconds` | histogram | `outcome` | Latency of the reads that the hot tier did not answer, by `memtable_hit`, `sst_hit` or `miss`. A hot-tier hit is not timed |
| `hearth_storage_get_ssts_probed` | histogram | — | SST files probed by each read that the hot tier did not answer (`0` for a memtable hit) |
| `hearth_storage_sst_files` | gauge | — | Live SST files. Set after each flush and compaction. A count that only grows means compaction does not keep up |
| `hearth_storage_wal_fsync_duration_seconds` | histogram | — | Latency of each WAL `fdatasync`: one observation per group commit, which can hold many writes. A write is acknowledged only after its sync, so a slow disk shows here first (#648) |
| `hearth_storage_compactions_total` | counter | `kind`, `outcome` | SST compactions that merged files. `kind` is `full` (all files into one) or `partial` (one run of files); `outcome` is `ok` or `error`; a merge that was left out because the disk has too little space is an `error`. A pass with nothing to merge is not counted. All four series are present at 0 (#648) |
| `hearth_storage_compaction_duration_seconds` | histogram | `kind` | Duration of the compactions counted `ok` (#648) |
| `hearth_storage_compaction_last_success_timestamp_seconds` | gauge | — | Unix time of the last compaction that merged files and succeeded. `0` until the first one after startup (#648) |
| `hearth_storage_data_dir_available_bytes` | gauge | — | Bytes free for Hearth on the file system that holds `storage.data_dir`, read at each scrape. Absent at a scrape where the read fails (#648) |
| `hearth_storage_data_dir_total_bytes` | gauge | — | Size in bytes of the file system that holds `storage.data_dir`, read at each scrape (#648) |
| `hearth_backup_last_success_timestamp_seconds` | gauge | `source` (`online`, `offline`) | Unix time of the last successful backup: `online` from `POST /admin/backup`, `offline` from `hearth backup create`. Read from marker files in `storage.data_dir` at each scrape; `0` if none (#648) |
| `hearth_allocator_allocated_bytes` | gauge | — | Bytes in the allocations the server holds, as its allocator (jemalloc) reports them. Read at each scrape. With the next four gauges, it tells live heap apart from memory the allocator keeps after the server frees it. Absent on Windows and on builds that keep the system allocator (#445) |
| `hearth_allocator_active_bytes` | gauge | — | Bytes in the allocator's pages that hold live allocations: `allocated` plus the free space in the same pages (#445) |
| `hearth_allocator_resident_bytes` | gauge | — | Bytes of the allocator's pages in physical memory: `active`, freed pages not yet returned to the system, and `metadata`. The process RSS minus this figure is memory outside the allocator, such as thread stacks, file mappings and the heap of the C libraries the server links (#445) |
| `hearth_allocator_metadata_bytes` | gauge | — | Bytes of the allocator's own bookkeeping (#445) |
| `hearth_allocator_retained_bytes` | gauge | — | Bytes of address space the allocator returned to the system and keeps mapped for reuse. Not in physical memory, so not in RSS (#445) |
| `hearth_allocator_tcache_bytes` | gauge | — | Bytes of freed allocations that the allocator's thread caches keep for reuse. jemalloc counts them in `hearth_allocator_allocated_bytes`, so `allocated` minus this figure is closer to the live heap. Each thread's cache has a fixed limit, so the figure grows with the number of threads, not with the stored data (#445) |
| `hearth_kdf_in_flight` | gauge | — | Argon2id operations currently executing (holding an admission permit) |
| `hearth_kdf_permits` | gauge | — | Configured max concurrent Argon2id operations (`security.password.kdf.max_in_flight`) |
| `hearth_kdf_admin_permits` | gauge | — | Configured max concurrent Argon2id operations reserved for admin login (`security.password.kdf.admin_max_in_flight`) |
| `hearth_kdf_queue_wait_seconds` | histogram | — | Seconds spent waiting for a KDF permit (successful acquisitions only) |
| `hearth_kdf_compute_seconds` | histogram | — | Wall-clock seconds of the Argon2id work of one permit. It holds no queue wait and, since the permit ends with the hash, no session issuance, storage write or audit write |
| `hearth_kdf_shed_total` | counter | — | Argon2id operations shed (`503`/`Retry-After`) due to a full KDF queue (HEA-1887) |
| `hearth_kdf_trusted_admitted_total` | counter | — | Sign-ins from a known device (a valid device cookie) that got a permit of the shared pool |
| `hearth_kdf_pressure` | gauge | — | `1` while a sign-in was shed in the last `security.password.kdf.pressure_window_secs` seconds on this node, else `0` |
| `hearth_user_create_in_flight` | gauge | — | User creates holding a user-create admission permit (#446) |
| `hearth_user_create_permits` | gauge | — | Configured max concurrent user creates (`operational.user_create.max_in_flight`) |
| `hearth_user_create_queue_wait_seconds` | histogram | — | Seconds a user create waited for an admission permit (successful acquisitions only) |
| `hearth_user_create_shed_total` | counter | — | User creates shed (`503`/`Retry-After`) because the user-create admission limit was full |
| `hearth_connections_refused_per_ip_total` | counter | — | Connections refused because their address held `operational.max_connections_per_ip` connections and none of them was idle |
| `hearth_storage_writes_in_flight` | gauge | — | Single-node storage writes in progress: running, or waiting for an `fsync`. Each one holds a thread (#596) |
| `hearth_storage_write_permits` | gauge | — | Configured maximum single-node storage writes in progress (`storage.max_writes_in_flight`) |
| `hearth_storage_writes_shed_total` | counter | — | Single-node storage writes refused (`503`/`Retry-After`) because `storage.max_writes_in_flight` writes were already in progress |
| `hearth_config_not_applied` | gauge | — | `1` while a part of `hearth.yaml` could not be applied, else `0`. Alert on it: such a server is ready and serves |
| `hearth_cluster_settings_differ` | gauge | — | Cluster mode: how many settings of this node's `hearth.yaml` differ from the other nodes. See the [clustering guide](./clustering.md#settings-that-every-node-must-share) |
| `hearth_cluster_has_leader` | gauge | — | Cluster mode: `1` while this node leads the cluster, or heard from its leader in the last 3 s. The seven gauges from here on are updated every 250 ms, or about every 2 s without a leader, and are absent on a single node |
| `hearth_cluster_is_leader` | gauge | — | `1` while this node leads the cluster and a majority of the voters answers it. The sum over all nodes should be `1` |
| `hearth_cluster_term` | gauge | — | The Raft term of this node. It rises with each election |
| `hearth_cluster_last_log_index` | gauge | — | Index of the newest entry in this node's Raft log |
| `hearth_cluster_applied_index` | gauge | — | Index of the newest Raft entry this node applied to its store. The leader's value minus a follower's is how far that follower is behind |
| `hearth_cluster_voters` | gauge | — | Voters in the membership this node knows |
| `hearth_cluster_silent_voters` | gauge | — | On the leader: voters that did not answer it in the last 3 s. `0` on other nodes. See [what to alert on](./clustering.md#cluster-status) |
| `hearth_cluster_forwarded_writes_total` | counter | `outcome` | Cluster mode: writes this node forwarded to the Raft leader, by outcome (`too_late` is counted by the leader that refused the write) — a fixed set: `committed`, `not_applied_locally`, `not_leader`, `too_late`, `unreachable`, `busy`, `rejected`, `outcome_unknown` (all present at 0). See the clustering guide (H-3) |

### `observability`

Logging and tracing configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `log_level` | string | `"info"` | Tracing log level filter. One of: `trace`, `debug`, `info`, `warn`, `error`. |
| `log_format` | string | `"text"` | Output format. `"text"` for human-readable, `"json"` for structured logging. |

```yaml
observability:
  log_level: "info"
  log_format: "json"
```

### `operational`

Operational limits and timeouts. Each `*_secs` value is at most 3,153,600,000 (100 years); a larger
one is refused at start.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `request_timeout_secs` | integer | `30` | Maximum time in seconds for a single HTTP request. After it the client gets `504`; the outcome of a write is then unknown. With a `cluster:` section it must be more than 3 s longer than `cluster.write_timeout_ms` (at least `14` with the default write bound), else the server refuses the file. The same time also limits a slow client: a connection whose client takes no response bytes for this long is closed, with a warning that names the route and the bytes sent. For a successful response above 1 MiB (backups, exports) that limit is ten times as long. With the default, a client that reads 35 KB/s or more gets every small response whole, and one that reads 10 KB/s or more gets a large one. `/admin/backup` and `/admin/backup/restore` have no total limit, because an archive can take longer, but a JSON body sent to them must arrive within this time. |
| `shutdown_timeout_secs` | integer | `10` | Drain deadline in seconds after a shutdown signal (SIGINT or SIGTERM). Every listener — HTTP(S), the HTTP→HTTPS redirect and the Raft peer server — stops accepting and starts draining at the signal, and all of them share this one deadline, so the whole drain takes at most this long. **Must be less than `terminationGracePeriodSeconds`** in Kubernetes; the Helm chart default is 60 s, leaving a 30 s buffer above the recommended production value of 30 s. |
| `max_connections` | integer | `1024` | Maximum concurrent connections served per listener (the HTTP(S) listener and the redirect listener each have their own allowance). |
| `queue_depth` | integer | `4096` | Connections allowed to wait for one of the `max_connections` slots; past that, new connections are closed immediately. |
| `max_connections_per_ip` | integer | `64` | Concurrent connections one client may hold — per IPv4 address, or per IPv6 `/64`. At the cap, a new connection takes the place of the one that has been idle longest: an HTTP/2 client gets a `GOAWAY` first and has 5 seconds to close, so for that time a client can hold up to a quarter more. A connection with a running request, or one that is still sending a request, is never closed for another. If none is idle, the new connection is closed immediately; `hearth_connections_refused_per_ip_total` counts these, and the log has at most one warning per address and minute. `0` disables the cap. Peers listed in `server.trusted_proxies` are exempt, because every client behind a proxy shares its address; the cap is on the TCP peer, so `X-Forwarded-For` does not affect it. |
| `header_read_timeout_secs` | integer | `10` | Seconds a client has to send its first bytes and each complete set of HTTP/1.1 request headers. The pause between two requests is not counted. Must be greater than 0. |
| `tls_handshake_timeout_secs` | integer | `10` | Seconds a client has to complete the TLS handshake on the HTTPS listener. Must be greater than 0. |
| `http2_keepalive_interval_secs` | integer | `30` | Seconds between HTTP/2 keep-alive `PING`s (HTTP(S) listener); a peer that does not acknowledge within 20 s is disconnected. `0` disables pings. |
| `max_restore_upload_mb` | integer | `1024` | Largest upload in MiB that `POST /admin/backup/restore` accepts; a larger one is answered with `413`. The upload is written to the temporary directory (`$TMPDIR`, else `/tmp`), which needs that much free space. Must be greater than 0. `hearth backup restore` has no such limit. |

Together, `max_connections_per_ip`, `header_read_timeout_secs`, `tls_handshake_timeout_secs` and `request_timeout_secs` stop one client from holding every connection slot with requests that it never finishes or responses that it never reads.

A connection without a request for 75 seconds is closed: an HTTP/2 client gets a `GOAWAY` first, so it opens a new connection for its next request. An answered `PING` does not count as a request. A request that the server still works on, an event stream included, keeps its connection. An HTTP/2 response that the client does not take has the same time limit as over HTTP/1.1. A load balancer in front of Hearth should keep idle connections for less than 75 seconds (60 is a usual value), so that it closes them first.

#### `operational.user_create`

Admission limit for user creation (#446). Every route that creates users takes a permit first: `POST /admin/users`, `POST /users`, `POST /admin/users/bulk` (`create`), `POST /admin/users/import`, SCIM `POST /Users` (under `/realms/{realm_name}/scim/v2` or `/scim/v2`), self-registration (`POST /ui/register` and its realm-scoped twin), and the admin console's create-user form and CSV imports. A bulk call, a JSON import or a CSV import takes one permit for the whole batch. A create waits for a permit without holding a thread, for at most `max_queue_wait_ms`; past that it is shed with **`503 Service Unavailable` + `Retry-After`** (REST body: `"error": "user_create_overloaded"`, `"error_code": "HEARTH_RATE_LIMITED"`; SCIM: a SCIM error with status `503`). Creating a user hashes no password, so it takes no KDF permit (`security.password.kdf`); without this limit a provisioning job or SCIM sync could fill the blocking thread pool that password hashing shares and slow sign-in for everyone. A self-registration takes this permit only after it holds its KDF permit, and does not wait for it: with every permit in use it is shed with `503` + `Retry-After` at once. So a registration never holds a create permit while it waits for a KDF permit, and a surge of sign-ins cannot use up this limit. While a registration waits for the breach lookup of its password, it holds neither permit; after the lookup it takes both again, in the same order, and is shed if no create permit is free. At most 64 password changes and registrations wait for a breach lookup at once, and one per account; the next one is shed with `503` + `Retry-After`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_in_flight` | integer | `64` | Maximum concurrent user creates. A queue depth, not a core count: a create spends most of its time waiting for an fsync. 64 permits sustain 600 creates/s (the rate measured on a 2-vCPU host) until a single create takes 107 ms, nine times the measured p99, and leave most of Tokio's 512 blocking threads to password hashing and storage. Must be greater than 0. |
| `max_queue_wait_ms` | integer | `250` | Milliseconds a create waits for a permit before it is shed. A healthy create waits about one create latency, so only real overload reaches this. Must be greater than 0. |
| `retry_after_secs` | integer | `1` | `Retry-After` value (seconds) on a shed response. |

```yaml
operational:
  user_create:
    max_in_flight: 64
    max_queue_wait_ms: 250
    retry_after_secs: 1
```

Observability: `hearth_user_create_in_flight`, `hearth_user_create_permits`, `hearth_user_create_queue_wait_seconds` and `hearth_user_create_shed_total` (see the [`/metrics`](#metrics) families table). A rising `hearth_user_create_shed_total` means creates arrive faster than storage completes them; raise `max_in_flight` only if logins stay fast while it rises.

```yaml
operational:
  request_timeout_secs: 60
  max_connections: 2048
  max_connections_per_ip: 128
```

### `branding`

Global UI and email branding. Controls the product name, logo, and visual theme across the admin UI and all outbound emails.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `product_name` | string | `"Hearth"` | Shown in logo alt text, page titles, and email subjects. |
| `logo_url` | string | built-in Hearth SVG | Logo image URL. Can be a remote `http(s)` URL (used directly in `<img>`; the page policy admits the origin of this URL for images, nothing wider) or a local file path (read at startup, served at `/ui/static/custom-logo`). Supported formats: SVG, PNG, JPEG. A local SVG inlined into emails is sanitized first: `<script>`, `<foreignObject>`, `<iframe>`, `<object>`, `<embed>`, `on*` attributes and non-`#` `href`s are removed, and an SVG that cannot be parsed renders as no logo. |
| `theme` | string | `"ember"` | Named UI theme. See [Themes](#themes) below. |
| `custom_css` | string | — | Path to a CSS file appended after the named theme. Use this to override `--ht-*` CSS variables without forking a theme. Read once at startup. **Validated:** must be a regular file whose name ends in `.css`, at most 256 KiB, valid UTF-8, and recognisable as CSS (a declaration block, no control characters, no markup). Its bytes are served to unauthenticated clients at `GET /ui/static/theme.css`, so a file that fails any of these is refused at startup rather than published. **Sanitized:** a file that passes is then served without its `@import` rules and without any declaration containing `expression(`, `javascript:`, `behavior:`, `-moz-binding`, `url(data:`, `url(javascript:`, `-ms-filter` or `progid:`; everything else, including `:root` blocks and `--ht-*` properties, is served unchanged. |

#### Themes

| Name | Type | Description |
|------|------|-------------|
| `ember` | dark | Warm charcoal with orange accents (default) |
| `ocean` | dark | Deep blue with teal accents |
| `midnight` | dark | Purple/violet dark theme |
| `forest` | dark | Green-accented dark theme |
| `cloud` | light | Clean light theme |
| `slate` | light | Steel-blue light theme |

```yaml
branding:
  product_name: "Acme Auth"
  logo_url: "/opt/hearth/logo.svg"
  theme: ocean
  custom_css: "/etc/hearth/brand.css"
```

### `email`

Outbound email delivery for verification emails, password resets, magic links, and invitation notifications.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `transport` | string | `"log"` | Delivery transport. One of: `log`, `smtp`, `sendgrid`, `postmark`, `mailgun`, `mailtrap`. `log` delivers nothing and is refused outside `--dev` unless `allow_log_transport_in_production` is `true`. With every other transport, somebody who proved only a password enters a mailed code before setting up the first second factor (see [required actions](./required-actions.md)). |
| `allow_log_transport_in_production` | bool | `false` | Allow `transport: log` in production. Every message — including the admin console's password-reset mail — is then dropped, and startup logs a warning. For evaluation deployments only: whoever signs in first with the password of an account sets up its second factor, without a mailed code. |
| `from` | string | — | Sender address for the `From:` header. **Required** when transport is not `log`. |
| `smtp` | object | — | SMTP-specific settings. Required when `transport: smtp`. |
| `sendgrid` | object | — | SendGrid API settings. Required when `transport: sendgrid`. |
| `postmark` | object | — | Postmark API settings. Required when `transport: postmark`. |
| `mailgun` | object | — | Mailgun API settings. Required when `transport: mailgun`. |
| `mailtrap` | object | — | Mailtrap API settings. Required when `transport: mailtrap`. |
| `branding` | object | — | Global email branding defaults (accent color, support email, footer text). |
| `templates_dir` | string | — | Directory with your own mail templates ([Tera](https://keats.github.io/tera/docs/)). See [Your own mail templates](#your-own-mail-templates). |

#### `email.smtp`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `host` | string | *required* | SMTP server hostname. |
| `port` | integer | *required* | SMTP port (25, 465, 587, or 1025 for a local relay). |
| `encryption` | string | `"starttls"` | Transport encryption: `none`, `starttls`, `tls`. |
| `username` | string | — | SMTP AUTH username. Must be paired with `password`. |
| `password` | string | — | SMTP AUTH password. Must be paired with `username`. |

#### `email.sendgrid`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api_key` | string | *required* | SendGrid API key. |

#### `email.postmark`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `server_token` | string | *required* | Postmark server token. |

#### `email.mailgun`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api_key` | string | *required* | Mailgun API key. |
| `domain` | string | *required* | Sending domain (e.g. `mg.example.com`). |
| `region` | string | `"us"` | API region: `us` or `eu`. |

#### `email.mailtrap`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api_key` | string | *required* | Mailtrap API key. |
| `inbox_id` | integer | — | Inbox ID for sandbox/testing mode. When set, emails go to the sandbox API. |

#### `email.branding`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `accent_color` | string | `"#E85D04"` | Brand color used in email templates. |
| `support_email` | string | — | Support email shown in email footers. |
| `custom_footer_text` | string | — | Custom text appended to email footers. |

```yaml
email:
  transport: smtp
  from: "Hearth <auth@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    encryption: starttls
    username: "${SMTP_USERNAME}"
    password: "${SMTP_PASSWORD}"
  branding:
    accent_color: "#4F46E5"
    support_email: "support@example.com"
```

#### Your own mail templates

Put your files into the directory that `email.templates_dir` names. Each mail has two files, one
with the ending `.html` and one with `.txt`. Give both or neither: a mail without files here keeps
the text of Hearth. Text that a realm sets under [`email.templates`](#realmsnameemail) comes before these files.

| Files | Mail | Variables of this mail |
|-------|------|------------------------|
| `verification.html`, `verification.txt` | Address check after a registration | `verification_url` |
| `setup.html`, `setup.txt` | Set-up link for the first administrator | `setup_url` |
| `magic_link.html`, `magic_link.txt` | Sign-in link | `magic_link_url`, `expires_in` |
| `password_reset.html`, `password_reset.txt` | Password reset | `reset_url`, `expires_in` |
| `welcome.html`, `welcome.txt` | New account: set the first password | `set_password_url`, `user_email`, `signs_in` |
| `invitation.html`, `invitation.txt` | Invitation to an organization | `accept_url`, `org_name`, `inviter_email` |
| `test.html`, `test.txt` | Test mail from the admin console | none |

`expires_in` is the lifetime of the link in words, such as `30 minutes`.

`signs_in` is `yes` in a realm without passwords, where `set_password_url` signs the person in, and
empty elsewhere. Use it as `{% if signs_in %}` ... `{% else %}` ... `{% endif %}`.

Every mail also has these variables:

- Always set: `product_name`, `accent_color`.
- Set only when you configured them: `logo_url`, `logo_svg_inline`, `support_email`,
  `custom_footer_text`. Put each one inside `{% if support_email %}` ... `{% endif %}`.

Another `.html` or `.txt` file in the directory can be used with `{% include %}` or
`{% extends %}`. Hearth reads the files once, at startup. It then renders each mail as a check, and
does not start if a file has a syntax error or an unknown variable, or if one of the two files is
missing. The error names the file and the reason. `hearth config validate` makes the same check.

> **Email OTP key.** Email OTP codes are HMAC'd under a key derived (domain-separated) from
> the server's random cookie secret, so the key is always secret and no dedicated variable is
> needed. The server makes the cookie secret at its first start and stores it, sealed with the
> storage key when one is set. It is the same after a restart and on every node of a cluster.

### `sms` (removed)

SMS one-time codes were removed in Hearth 3.0.0. An `sms:` block stops startup with an
error naming the key, and `sms` in any `mfa_methods` list is refused as an unknown method.
Use a passkey, TOTP (with recovery codes) or email OTP as the second factor. Only a passkey, TOTP or a
recovery code satisfies a realm that requires MFA. Email OTP works as a second step only where MFA is optional.

---

### `oidc`

OIDC Discovery metadata and authorization code behavior.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `issuer` | string | — | The `iss` claim in ID tokens and the `issuer` in the discovery document. Must be a valid HTTPS URL. **Required in production — no safe default exists.** Also used as the WebAuthn relying-party origin (scheme + host); passkey credentials registered under this origin will be unusable if the issuer URL later changes. |
| `authorization_code_ttl` | duration | `"60s"` | How long an authorization code is valid after issuance. |

```yaml
oidc:
  issuer: "https://auth.example.com"
  authorization_code_ttl: "5m"
```

### `token`

JWT issuance parameters.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `issuer` | string | `oidc.issuer` | The `iss` claim value. Defaults to `oidc.issuer` when omitted. Set this only if your token issuer differs from the OIDC issuer. |
| `audience` | string | `"hearth"` | The `aud` claim of an access token when the client names no `resource`. Every SDK checks `hearth` by default. To give an API its own audience, register it as a protected resource; its clients then request tokens with `resource=<its URI>`. Such a token names that API alone and works there only: Hearth's own APIs, UserInfo included, answer it with `401`. A client that needs both asks for two tokens. |
| `access_token_ttl` | duration | `"15m"` | Access token lifetime. |
| `refresh_token_ttl` | duration | `"7d"` | Refresh token lifetime. |
| `claims_cache_max` | integer | `65536` | Maximum entries in the in-process token-claims cache on the `validate_token` hot path. A cache hit skips the Ed25519 verify + JSON parse. The cache is TTL-aware and evicts expired, then soonest-to-expire, entries once full (rather than refusing inserts), so the fast path stays reachable in steady state. Size this to the expected number of distinct access tokens validated concurrently; values are clamped to at least `1`. |

```yaml
token:
  audience: "my-app"
  access_token_ttl: "30m"
  refresh_token_ttl: "14d"
  claims_cache_max: 131072
```

### `auth`

Global authentication defaults. These apply to all realms unless overridden per-realm.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `session_ttl` | duration | `"24h"` | Default session lifetime. Each token refresh extends the session by this time. A lower value also applies to existing sessions at their next use. |
| `session_idle_timeout_secs` | integer | `null` (off) | Seconds a session may go unused. A token refresh and opening a page while signed in count as use; page use is recorded at most once a minute, so a browser session can end up to a minute early. A session not used for this long is rejected (`401`), and the background sweep revokes it with a `session_evicted` audit event (`reason: idle_timeout`). A lower value, or a timeout that is switched on, also applies to existing sessions at their next use. Removing the timeout does not release existing sessions. Per-realm `realms.<name>.session_idle_timeout_secs` overrides. |
| `session_absolute_timeout_secs` | integer | `null` (off) | Seconds after the user's sign-in at which a session is rejected however often it is used (`reason: absolute_timeout`). The session of an app counts from the sign-in in the browser that opened it. A lower value also applies to existing sessions; a higher one does not. Per-realm `realms.<name>.session_absolute_timeout_secs` overrides. |
| `session_max_concurrent` | integer | `null` (no limit) | How many sessions a user may hold at the same time. Per-realm `realms.<name>.session_max_concurrent` overrides. |
| `session_over_limit_policy` | string | `"reject_new"` | What happens at `session_max_concurrent`: `"reject_new"` refuses the new sign-in, `"evict_oldest"` ends the oldest session of the user. Any other value stops startup. Per-realm `realms.<name>.session_over_limit_policy` overrides. |
| `password_memory_cost` | integer | `19456` | Argon2id memory parameter in KiB. Floored at the OWASP minimum — see below. |
| `password_time_cost` | integer | `2` | Argon2id time parameter (iterations). Floored at the OWASP minimum — see below. |
| `mfa_required` | bool | `true` when unset | Whether MFA is required for all users. MFA is required by default; set `false` to opt out. Per-realm `auth.mfa_required` overrides. When a realm's MFA is off, startup logs one `WARN` that names every such realm. Only a passkey (WebAuthn, user-verified), a TOTP code or a recovery code satisfies MFA. Email OTP and magic links do not. |
| `mfa_methods` | list | — | Allowed MFA methods for every realm: `"totp"`, `"webauthn"`, `"email_otp"`. `"sms"` was removed in 3.0.0 and is refused as an unknown method. A realm's `realms.<name>.auth.mfa_methods` replaces this list wholesale rather than merging with it. Absent at both levels = all methods allowed. A realm that requires MFA must offer `totp` or `webauthn` in its effective list. A list with only `email_otp` is a validation error that stops startup. The same holds for `webauthn_required` without `webauthn` in the list, and for `mfa_required_roles` or an application with `mfa_required: true` where the list has neither `totp` nor `webauthn`. See the per-realm key for what restriction means. |
| `passkey_requires_mfa` | bool | `false` | Whether passkey login requires an additional TOTP challenge. Per-realm `auth.passkey_requires_mfa` overrides. |
| `passkey_prompt` | string | `"every_login"` | Global default for the page that offers a passkey after a sign-in: `"every_login"`, `"interval"` or `"off"`. See [Passkey prompt after a sign-in](#passkey-prompt-after-a-sign-in). The admin console follows this global value. Per-realm `realms.<name>.auth.passkey_prompt` overrides. |
| `passkey_prompt_interval_days` | integer | `7` | Used only with `passkey_prompt: "interval"`: days without the page after a user chose "Not now". `0` is refused at startup. Per-realm `realms.<name>.auth.passkey_prompt_interval_days` overrides. |
| `webauthn_required` | bool | — | Global default for "every user must hold a passkey". When `true`, a user with no registered passkey is intercepted by the `ENROLL_MFA` required action, which registers one during login (user verification required; see the required-actions guide), **and** every session must be opened by a WebAuthn assertion that proved user verification — a TOTP code, a recovery code or an OTP is refused with `mfa_required` even when the account holds a passkey. The effective `mfa_methods` of each realm, when set, must include `webauthn`; otherwise startup stops with a validation error. Per-realm `realms.<name>.auth.webauthn_required` overrides. |
| `webauthn_resident_key` | string | — | Global default `residentKey` preference for registration ceremonies: `"required"`, `"preferred"` or `"discouraged"`. An unrecognised value is refused at startup. Per-realm `realms.<name>.auth.webauthn_resident_key` overrides. |
| `webauthn_user_verification` | string | — | Global default `userVerification` preference: `"required"`, `"preferred"` or `"discouraged"`. An unrecognised value is refused at startup. `"required"` is what makes a passkey a genuine second factor, and it is **enforced server-side**: an assertion whose authenticator-data UV bit is clear is rejected at completion regardless of what the challenge advertised (`realm_requires_user_verification`, `src/identity/engine/passkeys.rs`). Per-realm `realms.<name>.auth.webauthn_user_verification` overrides. Every challenge endpoint sends the preference, see below. |

```yaml
auth:
  session_ttl: "12h"
  password_memory_cost: 131072
  password_time_cost: 4
  webauthn_user_verification: "required"
```

#### `webauthn_user_verification` — where the preference is echoed

The server checks user verification at the end of every ceremony. The browser also gets the
preference at its start, so that it asks for the PIN or the fingerprint at once:

| Endpoint | Echoes the configured preference? |
|---|---|
| Passkey login challenge — `passkey_login_begin{,_scoped,_admin}` (`src/protocol/web/handlers/passkey_login.rs`) | Yes — reads the realm config |
| `POST /ui/account/passkeys/register-begin` (`src/protocol/web/account.rs`) | Yes — reads the realm config |
| `POST /ui/account/passkeys/step-up-begin` (`src/protocol/web/account.rs`) | `"required"`: a passkey that confirms a change of sign-in methods must verify the user. `"preferred"` in the first 5 minutes after a password sign-in, if `mfa_methods` no longer offers passkeys: the password and the key together are the proof |
| `POST /webauthn/auth/begin` (`src/protocol/http/mfa.rs`) | Yes — reads the realm config |

#### Argon2id cost floor

`password_memory_cost` and `password_time_cost` — globally under `auth:`, per realm under
`realms.<name>:`, and on the realm config API — are refused when they fall below the
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
parameter sets for Argon2id:

| Memory cost (KiB) | Time cost |
|-------------------|-----------|
| `19456` (19 MiB)  | `2`       |
| `47104` (46 MiB)  | `1`       |

Anything at least as strong as one of those rows is accepted. A realm that overrides only one of
the two is checked against its *effective* pair, so lowering `password_time_cost` to `1` while
leaving memory at the `19456` default is refused. Hearth refuses rather than clamps: silently
raising a cost would change login latency with no diagnostic, and silently lowering it is the
defect the floor exists to prevent. `--dev` is exempt and runs deliberately cheap parameters.
Start-up logs the effective parameters, at `WARN` when they are below the floor.

**Ceiling.** The same keys are also refused **above** the ceilings every stored-hash verifier
enforces: `password_memory_cost` at most `1048576` (1 GiB) and `password_time_cost` at most `64`.
A hash minted above them — a client secret, a recovery code, or a password a later restore imports
— could never be verified, so the configuration is refused at start-up, naming the ceiling. The
ceiling applies in `--dev` too. Argon2 parallelism has no configuration key; it is compiled in,
below the verifier's ceiling of `16`.

### `onboarding`

First-run setup flow configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | When `true`, the `/ui/setup` page is available until the first administrator exists. Until that person opens the link in the mail, only the same address can ask for a new link. Then the page closes for good, on every node of a cluster, even if the administrator is deleted later. `hearth admin create` on the host makes a new administrator in that case ([No administrator can sign in](disaster-recovery.md#no-administrator-can-sign-in)). With `false` the page is closed, also when a setup token file exists, and the server makes no setup token. |
| `base_url` | string | — | Public base URL for the links that Hearth mails and for federation callback URLs (e.g. `https://auth.example.com`). When unset, Hearth uses `oidc.issuer`, and without an issuer the listener address. The `Host` header of a request is never used. |
| `notification_email` | string | — | Email address that receives the setup URL on first boot (requires a working email transport). |

```yaml
onboarding:
  base_url: "https://auth.example.com"
  notification_email: "ops@example.com"
```

---

### `security`

Global security hardening options.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `dpop_nonce_secret` | string | `"auto"` | 32-byte HMAC secret for stateless DPoP nonce generation (RFC 9449). Absent or `"auto"`: a fresh random key is generated at each startup — safe for single-node deployments but invalidates all outstanding DPoP proofs on restart. A 64-character lowercase hex string is decoded to 32 bytes and used verbatim; use a stable hex key to keep nonces valid across rolling restarts or in multi-node deployments where all nodes must share the same secret. **Never use the all-zero key (`0000…`) in production** — the server rejects it at startup. Set via `HEARTH_DPOP_NONCE_SECRET` env var to avoid storing secrets in the YAML file. |
| `allowed_hosts` | list of strings | the `oidc.issuer` host | Allowlist of `Host` header values the server will accept (A-40). Requests with a `Host` not in this list are rejected with `400 Bad Request`. The match ignores case and port on both sides, so `"auth.example.com"` admits `auth.example.com:8443`. When unset, the list is the host of `oidc.issuer` (required outside `--dev`); under `--dev` with no issuer, only loopback hosts are admitted. **A reverse proxy or load balancer that rewrites `Host` must set this list** to the hostnames it forwards. `/healthz` and `/readyz` skip the check so orchestrator probes addressed to a pod IP work; `/health` and `/metrics` do not skip it. **Applies to the browser surface too** — the admin console (`/ui/*`), the hosted login and recovery pages, and the SAML front channel — so list every hostname a browser uses to reach them, not just the API hostname. Under `--dev` a loopback `Host` (`localhost`, `127.0.0.1`, `[::1]`, any port) is always admitted so the dev console stays reachable. |
| `allowed_return_to_origins` | list of strings | `[]` | Absolute origins permitted as `return_to` redirect targets (A-52). Relative paths (`/ui/…`) are always accepted. Absolute URLs are only accepted when their `scheme://host[:port]` matches an entry here. |
| `jwks_rps_limit` | integer | `60` | Maximum JWKS / discovery requests per source IP per second (A-10). Applies to all unauthenticated key-discovery endpoints. Requests beyond this limit receive `429 Too Many Requests`. |
| `reserved_slugs` | list of strings | 26-item built-in list | Slug names that may never be used as a realm or organization slug (case-insensitive). `hearth config validate` and the start refuse a realm of `hearth.yaml` with such a name. Setting this key **replaces** the built-in list entirely — include all names you still want reserved. The built-in default includes: `admin`, `api`, `support`, `www`, `mail`, `help`, `status`, `blog`, `app`, `auth`, `login`, `logout`, `signup`, `register`, `account`, `profile`, `settings`, `dashboard`, `billing`, `security`, `webhook`, `callback`, `oauth`, `oidc`, `saml`, `scim`. |
| `slug_cooldown_days` | integer | `30` | Days a slug is held in reserve after its realm or organization is deleted, before it may be reused. |
| `system_realm_audit_retention_days` | integer | `90` | The daily prune deletes audit events of the system realm (what operators do in the admin console) that are older than this. `0` keeps them for ever. At most `36500`. Tenant realms have `realms.<name>.audit.retention_days`. In a cluster it must be the same on every node: the leader prunes, and any node can become the leader. |
| `max_act_chain_depth` | integer | `3` | The deepest RFC 8693 `act` delegation chain a token may carry (A-38). Token validation refuses a token with a deeper chain (`invalid_token`), and token exchange refuses to build one (`invalid_grant`). An agent's `max_delegation_depth` must be from `1` to this value; if you lower it below a stored agent depth, the lower value applies. Range `1`–`32`; a value outside it fails config load. RFC 8693 sets no number. The upper bound of `32` is a token-size limit, not a policy: each link adds an `act` object to the token, and past about 32 links a delegated token can exceed common 8 KB request-header limits. Raise it only when your agents really delegate that deep. |
| `key_encryption_key` | string | — | **Required in production** (see [Mandatory in Production](#mandatory-in-production)). 64-character lowercase hex string (32 bytes, `openssl rand -hex 32`) used to encrypt the signing keys and other secrets in the store ([list](./config-migration.md#key-encryption-key-hearth_kek-rotation)). Prefer the `HEARTH_KEK` environment variable — either one satisfies the gate; setting neither is a hard startup error outside `--dev`. Without it, Ed25519 realm signing keys are stored in plaintext. |
| `load_test_unthrottled` | bool | `false` | Load-test escape hatch — disables **all** request-rate limiters when `true`. Requires `--dev` mode **and** every bind address must be loopback; refused otherwise. Never enable in production. See [`security.load_test_unthrottled`](#securityload_test_unthrottled). |

```yaml
security:
  dpop_nonce_secret: "${HEARTH_DPOP_NONCE_SECRET}"  # 64-char hex, or omit for auto
  reserved_slugs:
    - admin
    - api
    - auth
    - login
    - logout
    - signup
  slug_cooldown_days: 30
```

#### `security.password.pepper`

Optional server-side Argon2id **pepper** (A-46). When configured, every new or
lazily-rehashed password hash is first passed through
`HMAC-SHA256(key = pepper_key, msg = password)` before Argon2id. The pepper is
stored **only** in configuration (never in the WAL), so an attacker who exfiltrates
the database still cannot mount an offline attack without the pepper key.

When the `pepper` block is absent, no pepper is applied and behaviour is unchanged
(`CredentialConfig::pepper = None`).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `version` | integer | — (required) | Active pepper version. Embedded in each new credential's `pepper_version` so rotations can be tracked; run `hearth migrate rotate-pepper` to count the passwords of each version. |
| `key_hex` | string | — (required) | Active pepper key: a 64-character lowercase hex string (32 bytes). The all-zero key (`0000…`) and keys shorter than 32 bytes are **rejected at startup**. Supply via env var (e.g. `${HEARTH_PASSWORD_PEPPER}`) to avoid storing the secret in the YAML file. |
| `previous_version` | integer | — | Previous pepper version, set **only** during a rotation. Must be paired with `previous_key_hex`, and must differ from `version` (setting them equal is **rejected at startup**). Credentials carrying this version are still accepted on login and lazily re-hashed with the active key. |
| `previous_key_hex` | string | — | Previous pepper key (64-char lowercase hex). Required iff `previous_version` is set. Remove both `previous_*` fields when `hearth migrate rotate-pepper` says that they can go. |

```yaml
security:
  password:
    pepper:
      version: 1
      key_hex: "${HEARTH_PASSWORD_PEPPER}"        # 64-char lowercase hex (32 bytes)
      # During a rotation, keep the superseded key valid on login:
      # previous_version: 0
      # previous_key_hex: "${HEARTH_PASSWORD_PEPPER_PREV}"
```

**Rotation procedure:** move the current `version`/`key_hex` to
`previous_version`/`previous_key_hex`, install the new key as `version`/`key_hex`,
and restart. Each password gets the new pepper at the user's next sign-in. To see how far that is,
stop the server (or take a copy of its data directory) and run
`hearth migrate rotate-pepper --data-dir <dir> --config hearth.yaml`. It counts the passwords of
each pepper version and says when the `previous_*` fields can be removed. If you remove them
earlier, the users that the report counts for the previous pepper can no longer sign in and need a
password reset. The command trusts the file you give it: use the one that the server runs with.

If a user signs in and the server has no pepper of the version that the stored password needs, the
sign-in fails and Hearth writes one error to the log that names `security.password.pepper` and the
version. Such an attempt does not count as a wrong password, so it locks no account. Put the missing
pepper back and restart. Hearth cannot see a wrong key under a right version number: each password
then counts as wrong.

The report counts the earlier passwords of a password history (`history_depth`) apart. A sign-in does
not change them, so a user who never sets a new password keeps them with the old pepper. If you
remove the `previous_*` fields then, sign-in still works, but these users can take one of those
earlier passwords again. Whether to wait is your decision; the command says that the fields can go,
and exits 0, only when both numbers are zero. Versions before 5.0.0 always reported 0 passwords and "Rotation complete": do not
rely on their answer. In a cluster, use the
[three steps](./clustering.md#settings-that-every-node-must-share) instead.

#### `security.password.kdf`

Bounded **admission control** for the Argon2id KDF path (HEA-1887 / R1). Password
hashing and verification run on dedicated threads, one per permit; without a bound, offered
concurrency past the core count oversubscribes the CPU and — at ~19 MiB per
OWASP-parameter op — memory, turning a modest login burst into a multi-second p99
tail (this was the confirmed mechanism behind the C9/HEA-1879 issuance tail, *not*
Argon2id compute). The gate caps concurrent KDF work; requests wait briefly for a
slot and then **shed with `503 Service Unavailable` + `Retry-After`** rather than
queueing unboundedly.

The shared pool also admits every **Argon2id client-secret verification** — a
caller-chosen or legacy client secret presented at `/token`, `/introspect`,
`/revoke`, `/device_authorization`, `/as/par`, or their realm twins. Such a request waits for its permit
asynchronously — it holds no worker or blocking-pool thread while it waits, so a
burst larger than the blocking pool is served or shed, never hung — for at most
`max_queue_wait_ms`. The permit covers the Argon2id verification alone; the rest
of the request (for `client_credentials`, token signing and issuance) runs after it
is released. Hearth-generated client secrets are SHA-256 and never take a permit. See
`docs/guides/security-hardening.md` § OAuth client secrets.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_in_flight` | integer | host **core count** | Maximum concurrent Argon2id operations. Omit (or `null`) to default to [`available_parallelism`] — the Little's-Law bound at which Argon2id throughput saturates, so higher values buy no throughput and only add queue latency. An explicit `0` or a value above `1024` is **rejected at startup**. Calibrate against your hardware using the C7/HEA-1875 saturation sweep. |
| `admin_max_in_flight` | integer | `2` | Maximum concurrent Argon2id operations reserved for **admin login** (`/ui/admin/login`), in a *separate* permit pool (HEA-1892 / F2). Admin login never draws from the shared `max_in_flight` pool, so a flood against a tenant realm's login form cannot exhaust it and lock the operator out of the admin console. Omit to default to a small reserved lane; an explicit `0` or a value above `1024` is **rejected at startup**. |
| `max_queue_wait_ms` | integer | `250` | Milliseconds a request waits for a permit before it is shed with `503`. Applies to the **shared** pool. Set it to roughly the patience of a user staring at the login form: too low sheds logins that a slightly longer wait would have served, too high converts shedding into queue latency. Omit to default; an explicit `0` is **rejected at startup** (it would shed every *contended* login). |
| `admin_max_queue_wait_ms` | integer | `2500` | Milliseconds an **admin login** waits for a permit before it is shed (HEA-1895). Deliberately far longer than `max_queue_wait_ms`: admin login prefers *queueing* over *shedding* — its latency budget is seconds and its volume is low, so a longer wait on the tiny reserved pool denies a distributed flood the steady-state `503` it would otherwise hold the console in. The pool is only a couple of permits, so a longer wait cannot grow its memory footprint unboundedly. Omit to default; an explicit `0` is **rejected at startup**. |
| `trusted_max_queue_wait_ms` | integer | `2500` | Milliseconds a sign-in from a **known device** waits for a permit of the shared pool before it is shed. A known device sends a valid device cookie for the account that signs in (`security.device_cookies`). Such a sign-in goes ahead of every waiting sign-in without one. An explicit `0` is **rejected at startup**. |
| `retry_after_seconds` | integer | `1` | `Retry-After` value (seconds) advertised on a shed response. Shared by both pools. |
| `pressure_window_secs` | integer | `10` | Seconds that the node counts as under pressure after it shed a sign-in without a device cookie. While it lasts, `hearth_kdf_pressure` is `1`, and a sign-in form can ask for a CAPTCHA (`security.captcha.kdf_pressure`). Each node decides for itself. An explicit `0` is **rejected at startup**. |
| `nice` | integer | `10` | How much lower the CPU priority of the hashing threads is than that of the threads that serve requests, from `0` (the same) to `19`. On a full CPU, token checks and refreshes then stay fast while passwords are hashed. A higher value protects them more, and leaves less CPU for sign-ins when other requests fill the CPU. Linux only: on other systems the server logs at startup that it has no effect. A value above `19` is **rejected at startup**. |

```yaml
security:
  password:
    kdf:
      max_in_flight: 16              # omit to default to the host core count
      admin_max_in_flight: 2         # reserved pool for /ui/admin/login (HEA-1892)
      max_queue_wait_ms: 250         # shared-pool shed threshold
      admin_max_queue_wait_ms: 2500  # admin prefers queueing over shedding (HEA-1895)
      trusted_max_queue_wait_ms: 2500 # sign-ins from a known device
      retry_after_seconds: 1
      pressure_window_secs: 10
      nice: 10                       # lower CPU priority of the hashing threads (Linux)
```

A permit covers the Argon2id work and ends with it. The rest of the request (the
second factor, the session, storage and audit writes) runs without one. A request
that has to hash again later waits for a new permit, for at most 10 seconds.

The allocation-free abuse fast-rejects on the login form — CSRF double-submit,
cross-origin POST, and the per-IP login rate limit — run **before** a KDF permit
is acquired (HEA-1892 / F1), so a flood of soon-to-be-rejected requests cannot
saturate the admission pool with real Argon2id verifies.

The same two limits size the server's store of Argon2id working memory. A password
hash or check takes a buffer of `auth.password_memory_cost` KiB from the store and
gives it back cleared. The store keeps at most `max_in_flight + admin_max_in_flight`
buffers, and they stay resident once that many runs were in flight at the same time:
with the defaults on a 4-core host, 6 × 19 MiB (114 MiB). A hash with other parameters
(a realm's own `password_memory_cost`, an imported or older hash) allocates its memory
for each run, beside the buffers in the store. The same holds for a run that finds no
free buffer; it never waits for one. The startup log line `argon2id memory pool sized
from the kdf gates` gives the size.

Resident memory of a small server (24 users, sign-ins from 12 clients at once):

| | After the start | Under load | One minute later |
|---|---|---|---|
| 2 cores | 62 MiB | 102 MiB | 93 MiB |
| 4 cores | 61 MiB | 146 MiB | 136 MiB |

Observability: the gate exports `hearth_kdf_in_flight`, `hearth_kdf_permits`,
`hearth_kdf_admin_permits`, `hearth_kdf_queue_wait_seconds`,
`hearth_kdf_compute_seconds`, and `hearth_kdf_shed_total` (see the
[`/metrics`](#metrics) families table). A rising
`hearth_kdf_shed_total` or a `hearth_kdf_queue_wait_seconds` mass pushing toward
`max_queue_wait_ms` means the KDF path is saturated — raise `max_in_flight` only if
CPU/memory headroom exists, since the bound exists to protect them.

[`available_parallelism`]: https://doc.rust-lang.org/std/thread/fn.available_parallelism.html

#### `security.backup`

Backup and restore hardening (A-30). Restore authenticates an archive by the Ed25519 detached signature on its `manifest.json`, and is **fail-closed**:

- **`verify_key` set** — every restore (HTTP and CLI) requires a signature that verifies against it. An unsigned archive, a bad signature, or a manifest edited after signing is rejected; nothing overrides a configured key. Because the signature covers only the manifest and members are bound to it by their checksums, a signed restore always verifies every member: `hearth backup restore --skip-verify` is refused while a key is configured.
- **`verify_key` unset** — outside dev mode `POST /admin/backup/restore` refuses every archive (`400`, with an error naming this key), and `hearth backup restore` refuses unless the operator passes `--allow-unsigned`. Servers started with `--dev` restore unsigned archives with a warning.

Generate a key pair with `hearth backup keygen`; sign archives with `hearth backup create --sign-key` or `hearth backup sign`. The private key is not a config key — it stays on the host that takes backups. See the [Backup guide](../guides/backup.md#signed-archives).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `verify_key` | string | — | Base64url-encoded Ed25519 public key (32 bytes, URL-safe no-padding). When set, every restore must carry a matching `detached_signature_b64` in its manifest or it is rejected. **When unset, restore is refused outside dev mode** (the CLI accepts `--allow-unsigned`). `hearth backup restore` reads it from `--config`, or takes `--verify-key`. A value that does not decode to exactly 32 bytes is a startup error — a key that cannot verify is refused rather than silently ignored. |
| `export_rate_limit` | integer | `10` | Maximum backup/export calls per admin user, or per backup token, per hour. The admin API and the console count together. Set to `0` to disable per-export rate limiting. |
| `tokens` | map | `{}` | Tokens that can only make backups: a name of your choice, and the SHA-256 of the token (64 hex characters). Create one with `hearth backup token`; never put the token itself in the file. `hearth config reload` applies a change. To revoke a token, remove its line on every node and reload every node; a node takes the token until its reload answers `hearth.yaml is applied`. Every node of a cluster needs the same tokens. See [Scheduled backups](./backup.md#scheduled-backups). |

```yaml
security:
  backup:
    verify_key: "${HEARTH_BACKUP_VERIFY_KEY}"  # base64url Ed25519 public key
    export_rate_limit: 10
    tokens:
      nightly: "0000000000000000000000000000000000000000000000000000000000000000"
```

#### `security.captcha`

CAPTCHA provider integration (P-1). When configured, Hearth renders a CAPTCHA challenge on the login, registration, and password-reset pages and verifies the token server-side before proceeding.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `provider` | string | — | **Required.** CAPTCHA provider to activate. Currently supported: `turnstile` (Cloudflare Turnstile). |
| `turnstile` | object | — | Turnstile-specific settings. **Required** when `provider: turnstile`. |

##### `security.captcha.turnstile`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `site_key` | string | *required* | Cloudflare Turnstile site key (public — safe to embed in HTML). Obtain from the Cloudflare Zero Trust dashboard. |
| `secret_key` | string | — | **Required**, here or in the environment: Hearth does not start without it. Cloudflare Turnstile secret key (private). Set via the `HEARTH_TURNSTILE_SECRET_KEY` environment variable rather than embedding in the config file. |
| `verify_url` | string | Cloudflare default | Override for the Turnstile siteverify URL. Omit in production; useful only for testing with a mock server. |

```yaml
security:
  captcha:
    provider: turnstile
    turnstile:
      site_key: "0x4AAAAAAA..."
      secret_key: "${HEARTH_TURNSTILE_SECRET_KEY}"
```

#### `security.rate_limiting`

Global per-IP and per-account rate-limit thresholds. These are the server-wide defaults; per-realm overrides live under `realms.<name>.auth.rate_limit`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `login_per_ip.max_attempts` | integer | `10` | Maximum failed login attempts from a single IP within the window before the IP is blocked. |
| `login_per_ip.window_seconds` | integer | `60` | Sliding window length in seconds for per-IP failed-login counting. |
| `login_per_account.max_failures` | integer | `5` | Maximum consecutive failures for a single account before it is locked out. |
| `login_per_account.lockout_seconds` | integer | `300` | Duration (seconds) of the account lockout after `max_failures` is reached. |
| `admin_per_minute` | integer | `100` | Maximum admin-API requests per minute per admin user. It is also the maximum of SCIM requests per minute, counted per realm: raise it before a large first SCIM import. Requests beyond the cap receive `429 Too Many Requests`. Set to `0` to disable the limiter entirely. |
| `registration_per_hour` | integer | `10` | Maximum registrations per hour from one source address (IPv6 per /64), over all realms. Each form that Hearth takes counts, also one for an address that has an account. Any hour holds at most this many. Behind a proxy, set `server.trusted_proxies`, or everybody shares one count. The count is kept in memory on each node. Set to `0` to disable the limit. The limit of 3 registrations per hour for one mail address stays. |
| `token_per_minute` | integer | `200` | Maximum OAuth token, pushed-authorization (`/as/par`), introspection, revocation and device-authorization requests per minute and realm. A request that a confidential client completes counts against that client, from whatever address it comes. Every other request (a public client, a wrong secret, an unknown `client_id`, a failed grant) counts against its source address (IPv6 per /64), so nobody can use up the limit of a client by naming it. Behind a proxy, set `server.trusted_proxies` before you upgrade: without it every request comes from the address of the proxy, and a stranger who sends `token_per_minute` junk requests in a minute makes Hearth answer every app of the realm with `429`. `/as/par` (and its realm twin) has its **own** budget of this size, so a login's push and its code exchange each draw on a separate bucket; the other endpoints share one. Set to `0` to disable the limiter entirely. |

```yaml
security:
  rate_limiting:
    login_per_ip:
      max_attempts: 10
      window_seconds: 60
    login_per_account:
      max_failures: 5
      lockout_seconds: 300
    admin_per_minute: 100
    token_per_minute: 200
    registration_per_hour: 10
```

##### Disabling request-rate limiters for load tests

`admin_per_minute: 0`, `token_per_minute: 0`, and `security.backup.export_rate_limit: 0`
each turn the corresponding limiter off outright. This exists because a
saturation test cannot find the server's knee while a fixed abuse cap sheds
most of the offered load — at the compiled-in 100/min admin cap, every rung of
a 1k→16k rps sweep shed ~2/3 of its requests as `429` regardless of the rate
offered, so the measurement reported the limiter rather than the server.

Unlike [`security.load_test_unthrottled`](#securityload_test_unthrottled),
these keys are **not** gated on `--dev` or a loopback bind, because they are
ordinary operator-tunable thresholds that happen to accept `0`. That makes them
usable from a production-mode `serve` — and equally makes `0` a real removal of
an abuse control. Setting any of them to `0`:

- logs a `WARN` at startup naming the config key, and
- raises `hearth_rate_limiters_disabled{reason="config_zero"}` to `1`, so a live
  process reveals the state after the boot log has scrolled away.

Alert on that gauge. Never ship `0` to a production bind.

##### Rate-Limit Durability After Restart

Every counter below is written to the WAL as it increments. A counter is only
*restart-safe*, though, if it is also read back into memory at boot — the
enforcement path reads the in-memory map, never storage. `EmbeddedIdentityEngine::new`
calls `restore_attempt_trackers_from_wal`, which rehydrates five of the six
tracker families; entries whose window has already expired are skipped, because
they could never enforce a block.

| Limiter | Scope | Restart-safe? |
|---------|-------|---------------|
| `login_per_account` (password brute-force) | per user | **Yes** — WAL-persisted and rehydrated at startup |
| `login_per_ip` (IP flood) | per source IP | **Yes** — WAL-persisted and rehydrated at startup |
| Magic-link request rate | per email (hashed) | **Yes** — WAL-persisted and rehydrated at startup |
| Password-reset request rate | per email (hashed) | **Yes** — WAL-persisted and rehydrated at startup |
| Self-registration rate | per email (hashed) | **Yes** — WAL-persisted and rehydrated at startup |
| Self-registration rate | per source IP | **No** — in-memory only, cleared on restart |
| MFA failed-attempt counter | per user | **Yes** — WAL-persisted and rehydrated at startup |
| Wrong passwords of a known browser, and the ignored device cookies (A-53) | per device cookie | **No** — in-memory only, cleared on restart |

Email addresses are never stored in the clear in a rate-limit key: the key
suffix is a digest, and the rehydrator recomputes the same digest so the
in-memory key matches the one the writer used.

**Security implication:** a restart clears two counters. One is the per-source-IP
arm of the self-registration limiter: an attacker who triggers or waits for a
restart gets a fresh registration budget from a single IP. The per-email arm of
the same limiter survives, so the bypass only helps an attacker who is also
varying the address. The other is the count of wrong passwords per device cookie:
it only helps somebody who holds a valid device cookie of the account. Every other
limit above holds across a restart, including a rolling one.

**Recommended mitigations:**

- Deploy a reverse-proxy (nginx, Caddy, Cloudflare) with its own IP-based rate
  limiting in front of Hearth. Proxy-level limits are unaffected by application
  restarts and cover the one gap above.
- Enable CAPTCHA on the registration form (`security.captcha`) in high-threat
  environments.

#### `security.http2`

HTTP/2 rapid-reset defense parameters (A-39). These cap the number of concurrent streams and RST_STREAM frames per connection, mitigating CVE-2023-44487 (HTTP/2 Rapid Reset Attack).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_concurrent_streams` | integer | `100` | Maximum concurrent HTTP/2 streams per connection. |
| `max_pending_reset_streams` | integer | `10` | Maximum number of pending RST_STREAM frames (rapid-reset budget). Connections exceeding this are closed. |

```yaml
security:
  http2:
    max_concurrent_streams: 100
    max_pending_reset_streams: 10
```

---

#### `security.request_shaper`

Global per-client and per-realm one-second sliding-window request limiter (A-2), applied to the HTTP(S) listener. It is **on by default**: when the section is absent the defaults below apply. Set a field to `0` to turn that dimension off (for example when an upstream proxy already rate-limits). A shed request answers `429` with `{"limiter":"shaper"}`. Browser static assets (`/ui/static/*`, the favicons) and the probes `/healthz` and `/readyz` are not counted.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `ip_rps` | integer | `100` | Maximum requests per second from one client across all endpoints. A client is an IPv4 address, or an IPv6 `/64` (one host is routinely assigned a whole `/64`). `0` disables. |
| `realm_rps` | integer | `1000` | Maximum requests per second to one realm, across all clients. A request counts against a realm only when it names one: the realm segment of a `/realms/{realm}/…`, `/ui/realms/{realm}/…` or `/v1/{realm}/…` path, otherwise a UUID `X-Realm-ID` header. Requests that name no realm — `/health`, root discovery, the admin console — are limited per client only. A realm addressed by name on one route and by id on another is counted in two buckets. `0` disables. |

Every in-process rate limiter (this one, the JWKS/discovery, token, admin and export limiters, the CAPTCHA challenge store, the counters of sign-in failures and registrations by address and of mails by email address, and the A-3/A-4/A-50 detectors) keeps its per-key state in a bounded map: entries are dropped once their window closes, and each limiter holds at most a fixed number of keys (100 000; 16 384 realm buckets; 65 536 per detector dimension), evicting the soonest-expiring entries when full. Per-IP limiters all bucket IPv6 per `/64`, like `operational.max_connections_per_ip`.

```yaml
security:
  request_shaper:
    ip_rps: 100
    realm_rps: 1000
```

---

#### Abuse-prevention guards

The abuse-prevention guards documented in [`openspec/specs/abuse-prevention/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/abuse-prevention/spec.md) are configured here. **Every
one except the device cookies (A-53) is off by default** — an existing configuration is unaffected until an
operator opts in, which is the fail-open posture openspec/specs/abuse-prevention/spec.md requires.

Until the keys below existed, `security:` carried `deny_unknown_fields` and none
of these blocks had a field to land in, so pasting a documented block made the
server refuse to boot.

##### `security.captcha` challenge state (A-16)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `challenge_threshold` | integer | — | Failures per IP within `window_secs` before a challenge is demanded. Absent = disabled. |
| `window_secs` | integer | `60` | Rolling window for counting failures. |
| `challenge_ttl_secs` | integer | `1800` | How long challenge state persists once the threshold is crossed. Only a solved CAPTCHA ends it sooner. |

What a challenge from A-16 or A-3 does depends on whether a CAPTCHA provider
(`security.captcha.provider` with its settings) is configured:

| CAPTCHA provider | Login page | API sign-in (`POST /v1/{realm}/auth/magic-link`, `POST /webauthn/auth/complete`) |
|---|---|---|
| Configured | The login page again, with the provider's widget | `403` `HEARTH_ABUSE_CHALLENGE_REQUIRED`; resend with a solved `captcha_token` |
| Not configured | The generic sign-in failure page | `429` `HEARTH_RATE_LIMITED` with `Retry-After` (the seconds left in the guard's window) |

A solved CAPTCHA lets that attempt continue and clears the IP's A-16 state;
a token the provider rejects counts as another failure. Failed passwords and
failed passkey assertions count toward `challenge_threshold`; a magic-link
request does not. Every challenge writes an `AbuseDetected` audit event
(metadata `ip`, `username` where the endpoint has one, `guard`, `surface`), at
most one per guard, IP and username per window.

##### `security.captcha.kdf_pressure` (A-54)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `kdf_pressure` | bool | `true` | Challenge sign-ins from unknown browsers while password hashing is overloaded. Needs a CAPTCHA provider; without one it does nothing. |

Password hashing is overloaded while the shared admission gate
(`security.password.kdf`) refused a sign-in in the last `pressure_window_secs`.
In that time the login page shows the widget to every password attempt without
a valid device cookie (A-53), before the attempt takes hashing capacity. A solved
CAPTCHA lets that one attempt continue. The admin console and the JSON sign-in
endpoints are not challenged by this guard. The overload belongs to the node: a
flood on one realm switches the challenge on for the login pages of every realm on
that node. Each challenge writes an
`AbuseDetected` audit event with `guard: "a54"`, at most one per realm in each
`pressure_window_secs`; it names the IP and username of the first challenge. The
widget needs JavaScript; a browser with a device cookie is not challenged.

##### `security.device_cookies` (A-53)

A completed sign-in on the hosted pages (password, passkey, email link or
federation, after every second factor) puts a signed cookie in the browser,
`__Host-hearth_device_<realm-id>`. It proves only that this account signed in from
this browser before; the password is still needed. A later password attempt for
the same account from that browser:

- is hashed before the attempts of unknown browsers when hashing is busy;
- is not refused by the lockout of the account (`login_per_account`), and does not
  count for it, so another person's wrong passwords do not keep the user out of the
  sign-in form;
- is not challenged by A-54.

An account gets these advantages for one attempt at a time and for at most 10
password checks per 15 minutes on each node. After that its attempts are
ordinary ones.

When the password of the account changes, the lockout applies again to every cookie
from before the change, until the next completed sign-in renews it.

All other limits apply as usual, among them `login_per_ip`, A-3 and A-16. The
lockout also still applies where a signed-in user enters the password again: when
Hearth asks for it before a sensitive change, and to change the password.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Whether device cookies are issued and checked. |
| `ttl_days` | integer | `90` | Lifetime of a cookie, `1` to `36500`. Each sign-in renews it. |
| `max_failures` | integer | `5` | Wrong passwords with one cookie, however slowly, before the node ignores that cookie until it expires. The next completed sign-in sets a new cookie. |
| `deny_list_capacity` | integer | `100000` | Ignored cookies that a node remembers, and separately the same number of cookies with fewer wrong passwords. When a list is full, the cookies that expire first are dropped. |

Browsers accept the cookie only over HTTPS (and on `localhost`). The counts and
the list of ignored cookies are kept in memory on each node, and a restart clears
them. The key is derived from the cookie secret that all nodes of a cluster share,
so each node accepts the cookies of the others.

##### `security.distributed_attack_detector` (A-3)

Cardinality detector for credential spraying and stuffing.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Whether the detector runs. |
| `window` | duration | `"300s"` | Rolling detection window. Items from up to `2 × window` ago may still count. |
| `username_per_ip_threshold` | integer | `20` | Distinct usernames from one IP before the attempt is challenged. |
| `ip_per_username_threshold` | integer | `20` | Distinct IPs against one username before the attempt is challenged. |

```yaml
security:
  distributed_attack_detector:
    enabled: true
    window: "300s"
    username_per_ip_threshold: 20
    ip_per_username_threshold: 20
```

#### `security.login_providers`

Which servers Hearth may call as a login provider (`token_endpoint`, `jwks_uri` and
`userinfo_endpoint` of `realms.<name>.federation.providers`), besides public ones. Read at the start:
a change needs a restart.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `allowed_networks` | list of strings | `[]` | Private networks (CIDR) or single addresses that Hearth may call. Only parts of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7` are accepted. Loopback, link-local and cloud metadata addresses stay refused, whatever you name. |
| `ca_file` | path | — | PEM file with the certificate of your company's own authority, or several. Hearth trusts them for these calls, besides the public authorities. An unreadable file fails `hearth config validate` and the start. |

```yaml
security:
  login_providers:
    allowed_networks: ["10.20.0.0/16"]
    ca_file: /etc/hearth/company-ca.pem
```

`https` stays required, and Hearth follows no redirect. The setting counts for the providers of every
realm. Providers are set in `hearth.yaml` only, so an administrator in the console or with the admin
API cannot use it. **It does not count for webhooks and back-channel logout addresses**, which such an
administrator can enter: those stay limited to public addresses. In a cluster, set the same values on
every node.

##### `security.outbound_volume_shield` (A-4)

Per-realm cap on the number of **distinct recipients** reached in a window.
Consulted before the self-service verification and password-reset sends.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Whether the shield runs. |
| `window` | duration | `"3600s"` | Rolling window. |
| `email_soft_cap` | integer | `1000` | Distinct email recipients before the send is flagged for operator review. |
| `email_hard_cap` | integer | `5000` | Distinct email recipients before the send is abandoned. |

##### `security.cross_realm_aggregation_cap` (A-50)

Closes the A-4 bypass where an attacker splits sends across realms: counts how
many **distinct realms** have reached one recipient.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Whether the cap runs. |
| `window` | duration | `"3600s"` | Rolling window. |
| `alert_threshold` | integer | `3` | Distinct realms per recipient before an operator alert. The send still proceeds. |
| `email_realm_soft_cap` | integer | `5` | Distinct realms per email address before flagging. |
| `email_realm_hard_cap` | integer | `10` | Distinct realms per email address before abandoning. |

##### `security.risk_scorer` (removed)

Risk scoring was removed in Hearth 3.0.0; a `security.risk_scorer` block stops startup.
MFA is a plain per-realm policy (`mfa_required`).

##### `security.adaptive_backoff` (A-12)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `durations` | list of durations | `["1m", "5m", "30m", "24h"]` | Lockout applied to each successive offence. Governs the `POST /ui/device` user-code guard (5 wrong codes per realm and user). `[]` turns escalation off and keeps a flat 1-minute lockout. |
| `offense_cooldown` | duration | `"7d"` | How long a clean record must persist before the offence counter resets. |

---

#### `security.tls`

TLS-specific security settings (A-44).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `min_version` | string | `"1.2"` | The oldest TLS version that Hearth accepts: `"1.2"` or `"1.3"`. |
| `crl_paths` | list of strings | `[]` | Paths to PEM-encoded Certificate Revocation List (CRL) files for mTLS. When non-empty, client certificates are checked against every CRL on each TLS handshake. Revoked certificates are rejected. The files are re-read on `SIGHUP` alongside the server certificate, so a certificate revoked after startup is refused from the next handshake. A missing or malformed CRL stops startup; at reload it is logged and the previous CRLs stay in force. The client CA bundle (`server.tls_client_ca_path`) is read only at startup. Empty list = no revocation check (existing mTLS behaviour preserved). |

```yaml
security:
  tls:
    crl_paths:
      - "/etc/hearth/crl/ca.crl"
```

---

#### `security.load_test_unthrottled`

Load-test escape hatch that disables all request-rate limiters so a single-node
throughput or soak test can saturate the `validate_token` hot path instead of
measuring the rate limiter.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `load_test_unthrottled` | bool | `false` | When `true`, disables ALL request-rate limiters: token endpoint, admin API, export, and the per-IP/per-realm request shaper. Refused at startup unless **both** conditions are met: the server is running in `--dev` mode (`hearth serve --dev`) **and** the HTTP bind address is loopback (127.0.0.0/8 or ::1). |

> **Security warning:** Never enable on a production or externally-reachable
> bind. This removes brute-force, credential-stuffing, and abuse protection.
> The server enforces **two hard safety gates**, not config hints:
>
> 1. **`--dev` mode required.** A loopback-bound server behind a reverse proxy
>    (nginx, Caddy, Cloudflare) is still reachable from the internet. Requiring
>    `--dev` ensures unthrottled load testing is impossible on any binary
>    started with a production config.
> 2. **The bind must be loopback.** The HTTP listener (`server.bind_address`) must
>    resolve to 127.0.0.0/8 or ::1. A wildcard (`0.0.0.0` / `::`) is not loopback and
>    causes the server to refuse the flag and keep all limiters on.

When `load_test_unthrottled` is active the server emits an observable signal so
operators and dashboards can detect the unthrottled state at runtime:

- **Prometheus gauge**: `hearth_rate_limiters_disabled{reason="load_test"} 1`
  (absent during normal operation).
- **Startup banner**: `RATE LIMITERS DISABLED (load test mode)` printed in the
  server startup panel.

```yaml
security:
  load_test_unthrottled: true   # --dev mode + loopback bind required; never in production
```

> **See also:** `loadtest/README.md` for the full load-test harness, seed
> pipeline, and `make loadtest` one-command runner that sets this flag
> automatically.

---

### `agent_auth`

Staged capability gate for agent authentication. Features are enabled per-capability rather than as a single binary switch — set only the capabilities whose implementation phase has shipped. Enabling a phase without its required predecessor is rejected at startup.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `capabilities.identity` | bool | `false` | **Phase A.** Agent identity surface: `POST/GET/PATCH/DELETE /v1/agents`, the login of an agent (`/v1/agents/{id}/login`, `/v1/agents/{id}/login/secret`), and `GET /.well-known/agent.json`. Adds the pages **Realm → Agents** to the console. While it is `false`, no agent can sign in: the token endpoint answers `invalid_client`, the refusal is in the audit log, and a start with agents in the store logs one warning with their number. Tokens already issued to agents run until they expire. |
| `capabilities.approval` | bool | `false` | **Phase B+C.** Approval request lifecycle and tool-level permissions. Adds `POST/GET /v1/approval-requests`, `POST /v1/approval-requests/{id}/approve`, `POST /v1/approval-requests/{id}/deny`, `POST /v1/tools/invoke`, the page **Account → Approvals** where a user decides, and **Realm → Approvals** in the console. Requires `identity: true`. |
| `capabilities.advanced` | bool | `false` | **Phase D.** Attenuating Authorization Tokens (AATs), transaction tokens, and cross-realm trust policies. Adds `/v1/aats`, `/v1/transaction-tokens`, `/v1/cross-realm-policies`. Requires `identity: true`. |
| `requests_per_minute` | integer | `1000` | How many requests one agent may send in 60 seconds, on one node. The request above the limit answers `429 agent_rate_limit_exceeded` and **suspends the agent**: its tokens end, and it stays suspended until an administrator reactivates it. The limit holds for every agent of every realm. `0` is refused at the start. See [The request limit of an agent](api-reference.md#the-request-limit-of-an-agent). |

All three capabilities default to `false` and all routes and pages in each group return 404 (not 401) when the capability is disabled, preventing route fingerprinting (HEA-1138). The page **Account → Manage delegations** is always served, because an ordinary application can exchange tokens too.

With `--dev`, a capability that the configuration does not name is on. An explicit `false` stays off, and `identity: false` also leaves the unnamed `approval` and `advanced` off.

```yaml
agent_auth:
  capabilities:
    identity: true    # Phase A — /v1/agents, /.well-known/agent.json
    # approval: true  # Phase B+C — /v1/approval-requests, /v1/tools/invoke
    # advanced: true  # Phase D — /v1/aats, /v1/transaction-tokens, cross-realm
  # requests_per_minute: 1000  # above it, the agent is suspended
```

> **See also:** `openspec/specs/agent-identity/spec.md` for the full milestone map, normative phase definitions, and current implementation status.

---

### `demo`

Master guard for the **large-scale demo seeder**. Absent or `enabled: false` in production. When `enabled: true`, each realm's [`seeding:`](#realmsnameseeding) block is bulk-inserted at startup. Because the seeder is unreachable without this flag, a production config simply omits the block and the mass seeder can never fire against real data.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Master switch. Must be `true` for any per-realm `seeding:` block to run. |
| `password` | string | `"DemoPassw0rd!"` | Password shared by **every** seeded user across all realms. Hashed once and reused for all accounts. |

```yaml
demo:
  enabled: true
  password: "DemoPassw0rd!"
```

> **See also:** `examples/large-scale-demo/` and `make seed-large` for a ready-to-run multi-realm, multi-million-user instance.

---

## `realms` Section

The `realms` key is a map of **slug → configuration**. When present, Hearth manages realms declaratively via YAML reconciliation at startup.

### Reconciliation Behavior

| Scenario | Action |
|----------|--------|
| YAML entry not in storage | **Created** as an Active realm |
| YAML entry exists in storage | Config **updated** if changed |
| Storage realm not in YAML | **Archived** (soft-deleted) |
| `realms` key omitted entirely, or `realms:` with nothing behind it | No realms → auto-create `"default"`; existing realms left untouched |
| `realms: {}` | **Every** realm of the storage is archived |

Archived realms appear in the Admin UI with an "Archived" badge and can be permanently deleted from there.

### Per-Realm Fields

Each realm entry supports:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `session_ttl` | duration | inherits `auth.session_ttl` | Per-realm session lifetime override. |
| `session_idle_timeout_secs` | integer | inherits `auth.session_idle_timeout_secs` | Per-realm session idle timeout in seconds. |
| `session_absolute_timeout_secs` | integer | inherits `auth.session_absolute_timeout_secs` | Per-realm session absolute timeout in seconds. |
| `session_max_concurrent` | integer | inherits `auth.session_max_concurrent`; no limit when both are unset | How many sign-ins of one user may be open at the same time. |
| `session_over_limit_policy` | string | inherits `auth.session_over_limit_policy`; `"reject_new"` when both are unset | What happens at that limit: `"reject_new"` refuses the new sign-in, `"evict_oldest"` ends the oldest one. |
| `password_memory_cost` | integer | inherits `auth.password_memory_cost` | Per-realm Argon2id memory cost. Subject to the [Argon2id cost floor](#argon2id-cost-floor). |
| `password_time_cost` | integer | inherits `auth.password_time_cost` | Per-realm Argon2id time cost. Subject to the [Argon2id cost floor](#argon2id-cost-floor). |
| `email` | object | — | Per-realm email branding overrides. |
| `web` | object | — | Per-realm UI theme overrides. |
| `auth` | object | — | Per-realm auth policy (MFA, password policy, rate limits, token TTLs, self-registration, and DCR). |
| `applications` | map | — | Declarative OAuth 2.0 client definitions. |
| `audit` | object | — | How long this realm keeps audit events. |
| `scim` | object | — | The token for SCIM provisioning. See [`realms.<name>.scim`](#realmsnamescim). |

### `realms.<name>.email`

| Field | Type | Description |
|-------|------|-------------|
| `branding.accent_color` | string | Override the email accent color for this realm. |
| `branding.support_email` | string | Override the support email shown in footers. |
| `branding.custom_footer_text` | string | Override the email footer text. |
| `templates.<kind>` | object | Your own text for one kind of mail: `verification`, `password_reset`, `welcome` or `invitation`. |

Each template holds `subject`, `html_body` and `text_body`. A part that you leave out keeps the built-in text.

| Kind | Placeholders | A body must contain |
|------|--------------|---------------------|
| `verification` | `{{verification_url}}` | `{{verification_url}}` |
| `password_reset` | `{{reset_url}}`, `{{expires_in}}` (the lifetime of the link, such as `30 minutes`) | `{{reset_url}}` |
| `welcome` | `{{user_email}}`, `{{set_password_url}}` | `{{set_password_url}}` |
| `invitation` | `{{accept_url}}`, `{{org_name}}`, `{{inviter_email}}` | `{{accept_url}}` |

Every kind also has `{{product_name}}`, `{{support_email}}` and `{{custom_footer_text}}`. An unknown kind, an unknown placeholder, or a body without its link stops startup, and `hearth config validate` reports it.

```yaml
realms:
  my-realm:
    email:
      templates:
        verification:
          subject: "Confirm your e-mail address"
          text_body: "Confirm: {{verification_url}}"
```

### `realms.<name>.audit`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `retention_days` | integer | `90` | The daily prune deletes audit events older than this. `0` keeps events for ever. At most `36500`. `quotas.max_audit_rows` still applies. |

### `realms.<name>.scim`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `bearer_token` | string | — | The token that your identity provider sends to `/scim/v2`. Use a long random value, for example from `openssl rand -hex 32`, and `${ENV_VAR}` substitution. Hearth stores only its hash. While the key is set, the routes for users and groups accept no other token. Without it, SCIM takes an admin access token of the realm. An empty value is refused. |

To replace the token, change it and run `hearth config reload`. The old token stops working at once, and no restart is needed. If the value comes from an environment variable, restart instead: a running server keeps the environment that it started with. See the [SCIM guide](./scim-provisioning.md).

```yaml
realms:
  corp:
    scim:
      bearer_token: "${SCIM_BEARER_TOKEN}"
```

### `realms.<name>.security`

Per-realm security policy.

#### `realms.<name>.security.cidr_policy` (A-9)

Tenant-managed network allow/deny lists. These answer `403` to a refused address before
they change anything:

- every sign-in, sign-up and recovery page, and every pending second-factor or
  required-action page
- sign-in through an outside provider (OIDC and SAML), before an account is created or linked
- the passkey and magic-link sign-in API
- every page that needs a web session, the account and device pages, the authorization
  endpoint and the admin console included. The session ends, and the user signs in again
  from an allowed address. This also happens after a single request from a refused or
  unreadable address, and when somebody else uses a copied cookie from one. A silent
  authorization request (`prompt=none`) answers `login_required` to the app instead,
  except a request that is signed or pushed: Hearth answers that with the `403` page.

The list checks the address of the browser, never of an app's server: the code exchange,
`client_credentials`, token exchange, SCIM and the admin API with a token are not checked by
the caller's address. An app or device session keeps the address of the browser that approved
it. Each refresh checks that address against the current list, so a stricter list ends the
session at its next refresh (`invalid_grant`). An access token that is already issued works
until a refused refresh ends its session, or until it expires. A session that holds no address
ends too when the realm has a list.

Behind a reverse proxy, list the proxy in `server.trusted_proxies` and let it send
`X-Forwarded-For`. Without the first, every user has the proxy's address. A request from a
trusted proxy with no client address, or with one that cannot be read, is refused in a realm
with a list.

A refusal writes a `login_failed` audit event with `metadata.reason` `network_policy` and the
address in `metadata.ip`.

**If you locked yourself out:** the list lives in `hearth.yaml`, so no sign-in is needed to
change it. Edit `cidr_policy` on the server and restart Hearth or send `SIGHUP`.

Evaluation is deny first, then allow: a `deny` match refuses
outright; otherwise a non-empty `allow` list refuses every address it does not
contain. Both lists empty means no network restriction. (Both lists are empty by
default.) A `deny` entry inside an allowed range therefore carves an exception
out of it: `allow: ["10.0.0.0/8"]` with `deny: ["10.1.2.3"]` admits
`10.1.2.4` and refuses `10.1.2.3`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `allow` | list of CIDRs | `[]` | Sources permitted to authenticate. Empty = no allow-list restriction. |
| `deny` | list of CIDRs | `[]` | Sources refused outright. Evaluated before `allow`. |

Each entry is a single IP address (`192.0.2.7`, `2001:db8::7`) or a CIDR range
(`10.0.0.0/8`, `2001:db8::/32`), in the same strict grammar as
`server.trusted_proxies`. `hearth config validate` and start-up refuse any
other entry, naming the realm and position (e.g.
`realms.acme.security.cidr_policy.allow[1]`) — nothing is silently dropped.
Refused: a range with **host bits set** (`10.1.2.255/24` — write `10.1.2.0/24`
or `10.1.2.255`), a signed or zero-padded prefix (`/+8`, `/08`), a zone id
(`fe80::1%eth0`), brackets, a port, and surrounding whitespace. Unlike
`trusted_proxies` there is no breadth limit: `deny: ["0.0.0.0/0"]` is a valid
policy. An IPv4 client reaching a dual-stack listener as `::ffff:a.b.c.d` is
matched as its IPv4 address.

```yaml
realms:
  my-realm:
    security:
      cidr_policy:
        allow:
          - "10.0.0.0/8"
          - "2001:db8::/32"
        deny:
          - "198.51.100.0/24"
```

> The check runs before any account is looked up, and the `403` is the same with or
> without an account, so the policy is not an account-enumeration oracle.

### `realms.<name>.web`

| Field | Type | Description |
|-------|------|-------------|
| `theme` | string | Named theme override for this realm's UI sessions. |
| `custom_css` | string | Path to a CSS file for this realm's UI sessions. Same validation as `branding.custom_css`; served at `GET /ui/static/realm-theme/{realm_id}`. |
| `product_name` | string | Product name on this realm's sign-in page. |
| `primary_color` | string | Color of buttons and links on this realm's pages, `#RGB` or `#RRGGBB`. It replaces the accent colors of `theme`. Text on buttons is dark or white, whichever has the higher contrast with this color. For mail, set `email.branding.accent_color`. |
| `logo_file` | string | Path to this realm's logo for its pages: `.svg`, `.png` or `.jpg`, at most 1 MiB. Served at `GET /ui/static/realm-logo/{realm_id}`. A file that cannot be read stops startup. Mail keeps the logo of `branding.logo_url`. |

These settings are read at startup. Restart Hearth after you change them.

### `realms.<name>.auth`

Per-realm authentication policy. These are policy declarations stored in `RealmConfig` — enforcement happens in the identity engine.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `mfa_required` | bool | inherits `auth.mfa_required`; `true` when both are unset | Whether MFA is required for all users in this realm. The realm value wins over the global value. MFA is required by default; set `false` to opt out. The YAML loader records `mfa_required: true` on a realm when both values are absent. This holds under `serve --dev` too. When it is `false`, startup logs one `WARN` that names the realm, and the realm page in the admin console shows "MFA is disabled for this realm". The system realm always requires MFA. Only a user-verified passkey, a TOTP code or a recovery code satisfies MFA. Email OTP and magic links do not. After a password and email OTP, the user must enrol a passkey or TOTP (`ENROLL_MFA`). After a password alone, the user first enters a code sent by email, when the server delivers mail. The rule holds at once: when it starts to require a second factor, an app that holds a refresh token, an authorization code, a device code or a token to exchange from a sign-in without one gets `invalid_grant`, and the user signs in again. An access token that is already issued works until it expires. |
| `mfa_required_roles` | list | — | Names of roles whose holders must use MFA, also when `mfa_required` is `false`. It does not matter how a user holds the role: directly, through a group, through a parent role, or in an organization. A role that no one holds has no effect, so check the spelling. The effective `mfa_methods`, when set, must include `totp` or `webauthn`. |
| `default_required_actions` | list | `[]` | Actions that every new user must complete at the first sign-in: `VERIFY_EMAIL`, `UPDATE_PASSWORD`, `ENROLL_MFA`, `ENROLL_EMAIL_OTP`. Existing users do not change. Do not list `COMPLETE_PROFILE`: Hearth adds it to a new user who lacks a value with [`ask_user`](#ask-the-user-for-a-value). |
| `email_code.ttl` | duration | `"10m"` | How long a sign-in code sent by e-mail is valid. From `"1s"` to `"1h"`. |
| `email_code.max_attempts` | integer | `5` | Wrong tries before an e-mail code stops working. From 1 to 10. |
| `passkey_requires_mfa` | bool | `false` | Whether passkey (WebAuthn) login still requires a TOTP challenge. Passkeys are inherently multi-factor, but regulated environments (healthcare, finance) may require an additional TOTP step. When `true` and the user has TOTP enrolled, passkey login redirects to the MFA challenge page. When `true` but the user has no TOTP enrolled, login proceeds normally. |
| `mfa_methods` | list | inherits `auth.mfa_methods` | Allowed MFA methods: `"totp"`, `"webauthn"`, `"email_otp"`. When set, only the listed methods may be **enrolled or presented**; a request to enrol or verify a method not in the list is refused with `HEARTH_MFA_METHOD_NOT_ALLOWED` (HTTP 403). This applies to factors users already hold: a dropped method no longer counts. A user who also holds an offered factor is asked for that one. If you drop `"totp"` and it was the user's only factor, one more authenticator or recovery code is accepted at sign-in, only to set up an offered method. When MFA is required, a passkey that you drop works the same way: Hearth asks for it once more before set-up. A user who cannot use the dropped factor any more needs an administrator to reset their second factors. Absent (here and globally) = all methods allowed. Unknown method names (including `"sms"`, removed in 3.0.0) are refused. When the realm requires MFA and the list is set (here or inherited), it must include `"totp"` or `"webauthn"`. A list with only `"email_otp"` is a validation error that stops startup. See [Requirements that nobody can meet](#requirements-that-nobody-can-meet). |
| `allowed_auth_methods` | list | — | Allowed login methods: `"password"`, `"magic_link"`, `"passkey"`, `"federation"` (every provider of the realm, SAML included). This key, not `mfa_methods`, decides whether a passkey opens a sign-in, on the login page and at `POST /webauthn/auth/complete`. A realm with providers must have `"federation"` in its list, or the configuration is refused. Absent = all methods allowed. The sign-in page shows exactly the allowed methods, and links that were mailed for a method stop working when it is switched off. |
| `passkey_prompt` | string | inherits `auth.passkey_prompt` | When the realm's hosted sign-in offers a passkey: `"every_login"`, `"interval"` or `"off"`. See [Passkey prompt after a sign-in](#passkey-prompt-after-a-sign-in). |
| `passkey_prompt_interval_days` | integer | inherits `auth.passkey_prompt_interval_days` | Used only with `passkey_prompt: "interval"`: days without the page after a user chose "Not now". `0` is refused at startup. |
| `webauthn_required` | bool | inherits `auth.webauthn_required` | Whether every user in this realm must hold a passkey **and** use it. When `true`, a user with no registered WebAuthn credential is intercepted by the `ENROLL_MFA` required action, which registers a user-verified passkey during login (the realm's `mfa_methods`, when set, must include `webauthn`; otherwise startup stops with a validation error), and `create_session` refuses any authentication whose second factor was not a user-verified WebAuthn assertion. A TOTP secret does **not** satisfy it, at enrolment or at use — the key names a passkey, and an operator setting it after a phishing incident is asking for a phishing-resistant factor specifically. Like `mfa_required`, it holds at once for the tokens of apps. |
| `webauthn_resident_key` | string | inherits `auth.webauthn_resident_key` | `residentKey` preference sent in `authenticatorSelection` during registration: `"required"`, `"preferred"` or `"discouraged"`. An unrecognised value is refused at startup — the browser would silently ignore it and fall back to `"preferred"`. |
| `webauthn_user_verification` | string | inherits `auth.webauthn_user_verification` | `userVerification` preference sent during registration and authentication: `"required"`, `"preferred"` or `"discouraged"`. Set `"required"` to make a passkey a genuine second factor; a ceremony that proves user *presence* only is possession alone. |
| `password_policy` | object | — | Password complexity requirements (see below). |
| `token` | object | — | Per-realm token TTL overrides. |
| `rate_limit` | object | — | Per-realm rate limit overrides. |

#### Passkey prompt after a sign-in

After a sign-in on Hearth's pages without a passkey, and after every required action, Hearth offers
to create one. The user chooses "Create a passkey" or "Not now", and the sign-in goes on to the
application. `passkey_prompt` says how often:

| Value | When a user without a passkey sees the page |
|-------|---------------------------------------------|
| `"every_login"` (default) | After every sign-in |
| `"interval"` | After a sign-in, but not for `passkey_prompt_interval_days` days after "Not now", on any device |
| `"off"` | Never |

```yaml
realms:
  my-realm:
    auth:
      passkey_prompt: "interval"
      passkey_prompt_interval_days: 14
```

Write `"off"` in quotes: some YAML tools read a bare `off` as `false`.

The page does not appear when:

- the user signed in with a passkey, or the account has one;
- `allowed_auth_methods` is set and has no `passkey`, or `mfa_methods` is set and has no `webauthn`;
- the realm sets `webauthn_required: true`, because its users must create a passkey anyway;
- the account has an authenticator app and the sign-in did not use it;
- the account has a password and the sign-in did not use it, for example a magic link or an outside
  provider;
- the application asks for a second factor that the sign-in did not prove. The user sets that up
  first, and sees the page after a later sign-in.

A request with `prompt=none` never shows it, because it never shows a sign-in.

Creating a passkey from this page needs no second password entry. The page carries a ticket for one
passkey, for this session only, that ends 300 seconds after the sign-in. The ticket allows nothing
else: removing a passkey still needs the usual proof. A browser that cannot create a passkey shows
"Continue" in place of "Not now", and that does not start the interval. The audit log records the use
of a ticket as `credential_changed` with the operation `passkey_register_start` and the proof
`sign_in_ticket`.

The counter `hearth_passkey_prompt_total` shows how users answer.

#### Requirements that nobody can meet

E-mail codes do not satisfy MFA. Hearth refuses a requirement that no method in the effective
`mfa_methods` of the realm can meet, at the moment when it is set:

| Requirement | `mfa_methods` must include | Refused by |
|---|---|---|
| `mfa_required`, `mfa_required_roles`, `mfa_required` of an application in `hearth.yaml` | `totp` or `webauthn` | `hearth config validate`, start and reload |
| `webauthn_required` | `webauthn` | `hearth config validate`, start and reload |
| `mfa_required` of an organization, or of an application outside `hearth.yaml` | `totp` or `webauthn`; `webauthn` when `webauthn_required` is set | the admin API and the console, with `400` |

If you make `mfa_methods` shorter later, an organization or application that already requires MFA
keeps its setting, and its users cannot sign in. Hearth does not refuse to start then. It logs one
warning per realm at startup with the names of these organizations and applications.

#### `realms.<name>.auth.password_policy`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `min_length` | integer | — | Minimum password length. Must be >= 12 (NIST SP 800-63B §5.1.1.1 floor enforced by the server). Values below 12 are silently raised to 12 regardless of this setting. |
| `require_uppercase` | bool | — | Require at least one uppercase letter. |
| `require_number` | bool | — | Require at least one digit. |
| `require_special` | bool | — | Require at least one special character. |
| `not_username` | bool | `false` | Refuse a password that holds the display name of the user. Upper and lower case count as the same. |
| `not_email` | bool | `false` | Refuse a password that holds the email address of the user or the part before the `@`. Upper and lower case count as the same. |
| `history_depth` | integer | `0` | Refuse the current password and this many passwords before it. `0` allows a password again at once. |
| `max_age_days` | integer | never | A password older than this must be changed at the next sign-in. The new password must differ from the current one, also without `history_depth`. At most `36500` (100 years). Leave the key out if passwords never expire. |
| `breach_check` | bool | `true` | Refuse a new password that is in the Have I Been Pwned list. Only the first 5 characters of the password's SHA-1 hash leave the server. If the service does not answer, the password is accepted and Hearth writes a `breach_check_unavailable` audit event. Set `false` on a server without internet access. |

#### `realms.<name>.auth.token`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `access_token_ttl` | duration | inherits `token.access_token_ttl` | Per-realm access token lifetime, for the tokens of users and of machines (`client_credentials`, `jwt-bearer`). |
| `refresh_token_ttl` | duration | inherits `token.refresh_token_ttl` | Per-realm refresh token lifetime. |
| `password_reset_token_ttl` | duration | `"30m"` | Per-realm password reset token lifetime. Hard-capped at `1h` unless `allow_unsafe_ttl: true`. |
| `magic_link_ttl` | duration | `"15m"` | Per-realm magic link token lifetime. Hard-capped at `30m` unless `allow_unsafe_ttl: true`. |
| `set_password_token_ttl` | duration | `"72h"` | Lifetime of the set-password link in the `welcome` email, which `POST /admin/users/{id}/password-email` sends to a user with no password. Hard-capped at `7d` unless `allow_unsafe_ttl: true`. A user with a password gets the reset email, which uses `password_reset_token_ttl`. |
| `device_code_ttl` | duration | `"10m"` | Per-realm device authorization code TTL (RFC 8628 / HSEC-008). Hard-capped at `30m` unless `allow_unsafe_ttl: true`. Only applies to clients with `device_code` in their `grant_types`. |
| `allow_unsafe_ttl` | bool | `false` | Lift the A-14/HSEC-008 TTL hard caps for this realm. When `true`, `password_reset_token_ttl` may exceed 1 hour, `magic_link_ttl` may exceed 30 minutes, `set_password_token_ttl` may exceed 7 days, and `device_code_ttl` may exceed 30 minutes. Operators accept the additional token-theft window by enabling this flag. Never enable without a documented operational justification. |

#### `realms.<name>.auth.rate_limit`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_failed_logins` | integer | — | Maximum failed login attempts before lockout. |
| `lockout_duration` | duration | — | How long to lock out after exceeding max failed logins. |

#### `realms.<name>.auth.webauthn_attestation`

WebAuthn attestation policy for the realm (A-13). When absent, any authenticator is accepted (fail-open default). Use this block to restrict which authenticators may register in the realm.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `allow_none` | bool | `true` | Whether attestation format `"none"` is accepted. When `false`, Hearth asks the browser for an attestation (`"direct"`), and a registration without one is refused with `403`. Hearth then takes the formats `packed` (signed by the passkey itself or with the certificate of the maker) and `fido-u2f`. In practice these are hardware security keys. Synced passkeys (iCloud Keychain, Google Password Manager and other password managers) send `"none"`, and Windows Hello sends `tpm`: neither can be registered. The setting does **not** prove who made the authenticator, see [Attestation limitations](./security-hardening.md#attestation-limitations). |
| `aaguid_allowlist` | list of strings | `[]` | Allowlist of authenticator AAGUID values in lowercase UUID format (e.g. `"aaguid-value-here"`). When non-empty, only authenticators whose AAGUID matches an entry in this list may register. An empty list (the default) accepts any AAGUID. |
| `require_prf` | bool | `false` | Require the `prf` WebAuthn extension. Reject authenticators that do not support PRF. Support is read from the authenticator data (`prf`, or `hmac-secret: true`, its CTAP2 form). Checked independently of `require_large_blob`. |
| `require_large_blob` | bool | `false` | Require the `largeBlob` WebAuthn extension. Reject authenticators that do not support large blob storage. Support is read from the client's `largeBlob.supported` extension output, sent as `client_extension_results` with the registration. Checked independently of `require_prf`. |

```yaml
realms:
  enterprise:
    auth:
      webauthn_attestation:
        allow_none: false          # security keys only, see above
        aaguid_allowlist:
          - "08987058-cadc-4b81-b6e1-30de50dcbe96"  # YubiKey 5 series
```

#### `realms.<name>.auth.registration`

Controls who may self-register a user account via the public sign-up UI. When this block is absent, self-registration defaults to `disabled` — only admins may create users. The same policy decides whether a magic link or a first sign-in through an external provider may create an account; a provider with `allow_new_users: true` (see [`federation.providers`](#realmsnamefederationprovidersidp)) is exempt.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `mode` | string | `"disabled"` | Self-registration policy: `"disabled"` (no public signup), `"open"` (anyone may register), `"invite_only"` (requires a valid organization invitation), or `"domain_restricted"` (email must match an entry in `allowed_domains`). |
| `allowed_domains` | list of strings | — | Required when `mode: "domain_restricted"`. Only email addresses whose domain suffix matches an entry in this list may self-register. Ignored for other modes. |

In a realm whose `allowed_auth_methods` has no `password`, the registration page asks for no password
and Hearth stores none. After the address check, the user signs in with a mail link if `magic_link` is
allowed. If only `passkey` is allowed, the user sets up a passkey right after the address check.

```yaml
realms:
  customer-portal:
    auth:
      registration:
        mode: open         # anyone may create an account

  enterprise:
    auth:
      registration:
        mode: domain_restricted
        allowed_domains:
          - "example.com"
          - "corp.example.com"
```

A registered account waits until the mailed link is opened. In the browser that registered, one click activates it. In any other browser the page asks for the password from the registration, or lets the person choose a new one. A new password removes the earlier password, second factors, passkeys, provider links and sessions, and ends every link mailed before (audited with the reason `registration_password_replaced`). A wrong password counts like a failed sign-in and does not use up the link. The link is valid for 24 hours.

A password reset link or a magic link that is used also proves the address and activates a waiting account. If the address was never verified before, everything that was set up earlier is removed: the password, second factors, passkeys, provider links and sessions (audited with the reason `password_reset_link_used` or `magic_link_used`). After a magic link the account has no password until the user sets one; the account page says so and links to the page that mails a link to set one. The same holds for an account that was active and that an administrator set back to waiting, if its address was never verified. Permissions that the user gave to apps stay. An account that an administrator disabled stays disabled. An account that a magic link creates is active and its address is verified.

A signed-in user can change the email address on the account page, `/ui/account/email`, after confirming the strongest sign-in method again. A user who signed in with only a password and holds no second factor first enters a code that Hearth mails to the current address; a user who cannot read that mailbox any more needs an administrator to change the address. Hearth mails a link to the new address. The address changes when the user opens the link within 24 hours and confirms. A browser that is not signed in to this account asks for the sign-in first. The user is then signed out on all devices. The old address gets a message when the change is asked for and when it is done. A user can ask 3 times per hour. With `domain_restricted`, the new address must have one of the `allowed_domains`; an administrator and SCIM can still set any address. The old address stays reserved for the user for 90 days, also when an administrator or SCIM changes it: nobody else can take it, and the user can go back to it. The page offers no change when no email transport is configured, or for an account that SCIM provisioning manages (one with an `externalId`).

> **Security note:** `open` registration is suitable for developer sandboxes or consumer apps. In B2B environments use `invite_only` (combined with SCIM provisioning) or `domain_restricted` to prevent account enumeration and unsanctioned sign-ups.

#### `realms.<name>.auth.dcr`

Controls Dynamic Client Registration (RFC 7591) for this realm — whether third-party applications may self-register OAuth clients via `POST /register`. When absent, DCR defaults to `disabled` and only admins may create clients via the admin API.

The policy comes from this file only. To change it, edit `hearth.yaml` and reload.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `mode` | string | `"disabled"` | DCR policy: `"disabled"` (only admins may create clients), `"open"` (any caller may register a client — unauthenticated), or `"authenticated"` (requires an RFC 7591 §3.1 initial access token: a bearer token issued by this realm whose `permissions` claim carries `hearth.clients.admin` or `hearth.admin`; any other valid token is refused with `403 insufficient_scope`). |
| `client_id_metadata_documents` | bool | `false` | Accept an `https` address as `client_id` and read the app's name and redirect addresses from the document there ([details](api-reference.md#client-id-metadata-documents)). Hearth then sends `GET` requests to public addresses that apps name. Does not depend on `mode`. |

```yaml
realms:
  developer-sandbox:
    auth:
      dcr:
        mode: open          # developer sandboxes only — unauthenticated DCR

  production:
    auth:
      dcr:
        mode: authenticated # initial access token (hearth.clients.admin) required
```

> **Security note:** `open` DCR allows any caller to register an OAuth client without authentication — suitable only for developer sandboxes and internal networks. Use `authenticated` when DCR must be available in production, or `disabled` (the default) if all clients are managed by administrators.

### `realms.<name>.applications`

Declarative OAuth 2.0 client definitions. Keyed by a **slug** (used to derive a deterministic `client_id` via UUID v5).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | *required* | Human-readable application name. |
| `redirect_uris` | list | `[]` | Allowed OAuth 2.0 redirect URIs. |
| `post_logout_redirect_uris` | list | `[]` | Allowed OIDC RP-initiated logout targets. A `post_logout_redirect_uri` passed to the logout endpoint is only honored when it appears here; an empty list permits no post-logout redirect. Each entry is validated by the same rules as `redirect_uris` (absolute URI; `https`, or `http` only for a loopback host; a native-app custom scheme; no fragment; no wildcard); a `hearth.yaml` that holds a value breaking these rules fails the config check and the server does not start. |
| `grant_types` | list | `["authorization_code", "refresh_token"]` | Allowed grant types: `authorization_code`, `client_credentials`, `refresh_token`, `urn:ietf:params:oauth:grant-type:device_code`. Hearth enforces the list that you write: without `refresh_token` in it, the client gets no refresh token. |
| `confidential` | bool | `false` | Whether this is a confidential client (has a client secret). |
| `client_secret` | string | — | Client secret. Supports `${ENV_VAR}` substitution. **Required** when `confidential: true`. Use a long random secret, for example from `openssl rand -base64 32`. Stored as an Argon2id hash. After the first successful check Hearth remembers the secret in memory until the next start or change, so later requests do not pay for the hash. |
| `trust_level` | string | `third_party` | `third_party`: the user approves the application on the consent screen, its tokens carry no roles, groups or permissions (only the `tool.*` and `toolgroup.*` permissions of the granted scopes), and every token request must name a scope. `first_party`: no consent screen, and the tokens carry the user's roles, groups and permissions; only for applications that you control. |
| `require_consent` | bool | follows `trust_level` | Without `trust_level`, `false` means `first_party`. Next to `trust_level`, it must agree with it: `third_party` with `false`, or `first_party` with `true`, fails `hearth config validate` and startup. |
| `declared_scopes` | list | `[]` | Scopes that the client may request, in addition to the OpenID Connect scopes. An empty list sets no limit. |
| `token_exchange_clients` | list | `[]` | Clients that may exchange an access token of this application (token exchange, RFC 8693): the key of another application of the realm, or a `client_id`. An agent is listed by its agent ID. The application itself may always exchange its own tokens. |
| `consent_spans_orgs` | bool | `false` | Whether one approval counts in every organization of the user. With `false`, the user approves once per organization. |
| `slug` | string | the key | Short name of the application in the console and the API. It does not change the `client_id`. |
| `client_logo_url` | string | — | Logo on the consent screen. The page policy admits the origin of an `https://` address for this page. |
| `jwks` | mapping or string | — | The client's public JWK Set (RFC 7517), inline: a YAML mapping `{keys: [...]}` or the same object as a JSON string. Its keys verify the client's `private_key_jwt` assertions and signed request objects (JAR). Public keys only. YAML is authoritative: removing the key removes the client's JWKS on the next reconcile — unless that would leave the client with no credential at all (no secret, no JWKS), which would make it a public client: that change is refused with a warning, reported in the reconcile report, and the application is left unchanged. The REST admin API refuses runtime changes to `jwks`, `assertion_public_key` and `dpop_bound_access_tokens` of a YAML-declared application (`409`). |
| `access_token_authorization` | string | `embedded` | How the client's tokens deliver RBAC data: `embedded`, `introspection` or `decision` (see [Token Authorization Modes](rbac.mdx#token-authorization-modes)). A client in `introspection` or `decision` mode is a declared resource server: it may introspect every user-session token for Hearth (`aud` `hearth`) of the realm that has no `azp`, such as the access tokens an SPA gets from the authorization-code flow. A token issued for a protected resource is visible to that resource's `introspection_client` (see `protected_resources`). Config load refuses any other value, including the admin API's upper-case spelling. YAML is authoritative: every reconcile applies the value, and an omitted key sets `embedded`. The REST admin API refuses a different mode for a YAML-declared application (`409`). |
| `require_pkce` | bool | `true` | Whether every authorization request from this client must carry a PKCE `code_challenge` (S256). Set `false` only for a confidential client (`confidential: true` or `jwks`) that cannot send PKCE; for any other client, `false` fails `hearth config validate` and startup. A public client always needs PKCE. With `false`, a request that does carry `code_challenge` is still checked, and a token request that sends `code_verifier` for a code issued without `code_challenge` is refused (`invalid_grant`). YAML is authoritative: the value is re-applied on every reconcile, and the REST admin API refuses a runtime change of a YAML-declared application (`409`). |
| `dpop_bound_access_tokens` | bool | `false` | RFC 9449 §5.2 client metadata. When `true`, every token request from this client — `authorization_code`, `refresh_token`, `client_credentials`, `jwt-bearer`, `device_code` and token exchange — must carry a `DPoP` proof, or it is refused with `invalid_dpop_proof`; the issued tokens are bound to the proof key (`cnf.jkt`, `token_type: DPoP`). The Hearth SDKs do not check DPoP proofs yet and refuse a bound token with `401`. YAML is authoritative: the value is re-applied on every reconcile. |
| `id_token_signed_response_alg` | string | `"EdDSA"` | Algorithm this client's **ID tokens** are signed with: `"EdDSA"` or `"RS256"` (case-sensitive; anything else fails `hearth config validate` and startup). `RS256` is for relying parties that only verify the OpenID Connect default; it creates the realm's RSA-3072 ID-token key on first use and publishes it in the realm JWKS. Access and refresh tokens are always EdDSA. Clients registered through Dynamic Client Registration default to `RS256` instead — see [openspec/specs/oidc-provider/spec.md](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/oidc-provider/spec.md). |
| `backchannel_logout_uri` | string | — | Where Hearth sends the logout token when a user's session ends (OIDC Back-Channel Logout). |
| `frontchannel_logout_uri` | string | — | Page that the browser loads in a hidden frame at logout (OIDC Front-Channel Logout). |
| `mfa_required` | bool | inherits the realm | `true` requires a second factor for a sign-in to this application. `false` does not free the application from a rule of the realm. A user who is signed in without a second factor signs in again for this application; the other applications of that sign-in stay signed in. With `true`, the effective `mfa_methods` of the realm, when set, must include `totp` or `webauthn`. |
| `cors_origins` | list | `[]` | Origins whose pages may call Hearth for this client, written as a browser sends them, for example `https://app.example.com`: lower case, the port only if it is not the default, no path and no `*`. |

Reconciliation:
- New slug → client **created** with deterministic UUID
- Existing slug → every field above **follows the file**: a changed value is applied, also `client_secret` and `confidential`, and a key that you remove goes back to its default. The log names each key that changed, never its value
- The old secret stops working when Hearth applies the new one
- A confidential client that the file leaves without a secret and without `jwks` becomes public only when you write `confidential: false`. Without that line Hearth keeps the client as it is and logs a warning
- The admin API and the console refuse to change, delete or give a new secret to a declared application (`409`): change it in `hearth.yaml`
- A suspended realm takes the settings of the file too
- Removed slug, or the whole `applications:` block removed → client **archived**: it cannot sign anyone in, and its grants end. It is then an ordinary application that an admin can delete
- Hearth goes through all realms, also after one of them failed. If a part of the file could not be applied, the server starts all the same, and the log names every such realm and part (see [When a part of the file cannot be applied](#when-a-part-of-the-file-cannot-be-applied))
- A new user in `seed_users` of a suspended realm is skipped with a warning: the server starts as usual, and the file counts as applied. After the realm is unsuspended, the next reload or start of a single server creates the user; in a cluster, run `hearth config reload` on the leader, because a restart is not enough
- A realm that is stuck in its deletion, and a realm that was deleted less than `security.slug_cooldown_days` ago, are skipped with a line in the log; they do not stop the start

```yaml
realms:
  prod:
    applications:
      dashboard:
        name: "Dashboard"
        trust_level: first_party
        redirect_uris:
          - "https://app.example.com/callback"
        grant_types:
          - authorization_code
          - refresh_token
        # This RP's OIDC library only verifies RS256 ID tokens.
        id_token_signed_response_alg: RS256
      api-service:
        name: "API Service"
        confidential: true
        client_secret: "${API_CLIENT_SECRET}"
        grant_types:
          - client_credentials
        access_token_authorization: introspection
```

### `realms.<name>.federation`

Declarative external IdP connector configuration, applied at startup and on reload. A connector that leaves the file, or the whole `federation` block, is switched off: nobody can sign in with it, and the sessions that began through it end. The links between it and your users stay, so they work again when the connector returns under the same key. A renamed key is a new connector without links; to change only the name that users see, change `display_name`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `link_existing_accounts` | string | `"confirm"` | How to handle an external identity that matches an existing local user by email. One of: `disabled` (always JIT-provision a new account), `confirm` (require a sign-in to the local account before linking — Keycloak-equivalent default), `auto` (auto-link on verified email match — **account-takeover risk, see the warning below**). |
| `providers` | map | `{}` | Connector definitions keyed by a slug used as the `?idp=<slug>` query parameter on the login page. |

> ⚠️ **`link_existing_accounts: auto` is an account-takeover risk.** In `auto` mode Hearth
> attaches an upstream identity to whatever local account already holds that email address,
> with no local re-authentication. The security of every local account therefore rests on the
> upstream IdP verifying email addresses. If any connector in the realm lets a user set or
> claim an unverified address — GitHub does not verify the public profile email, and most
> self-hosted or generic `type: oidc` IdPs can be configured to assert an arbitrary
> `email_verified: true` — an attacker registers upstream with a victim's address and takes
> over the victim's existing Hearth account, including its roles, groups and permissions.
> The setting is realm-wide, so a single low-trust connector weakens every account in the
> realm. Use `auto` only when the realm federates to exactly one high-trust IdP that verifies
> email addresses (such as Google). Otherwise keep the `confirm` default.

#### `realms.<name>.federation.providers.<idp>`

Each entry under `providers` declares one external identity provider. The `type` field selects the underlying protocol.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `type` | string | *required* | Protocol selector: `oidc` (generic), `google`, `apple`, `github`, or `saml`. Presets (`google`, `github`, etc.) have discovery URLs and scopes pre-filled. |
| `display_name` | string | preset default | Human-readable label shown on the login button. Overrides the preset default. |
| `client_id` | string | — | OAuth client ID registered at the upstream IdP. **Required**, except for `type: saml`. |
| `client_secret` | string | — | OAuth client secret. **Required**, except for `type: apple` and `type: saml`. Use `${ENV_VAR}` substitution — never commit plaintext. |
| `issuer` | string | preset default | OIDC issuer URL. **Required** for `type: oidc`; optional for presets. |
| `authorization_endpoint`, `token_endpoint`, `jwks_uri` | string | preset default | **Required** for `type: oidc`. Hearth calls the last two itself, over `https`; for a private address see [`security.login_providers`](#securitylogin_providers). |
| `userinfo_endpoint` | string | preset default | Asked for details that the ID token leaves out: `email`, `email_verified`, `name`, and claims named in `claim_mappings`. |
| `allow_new_users` | bool | `false` | Whether somebody without an account here gets one at their first sign-in through this provider. With `true`, this provider admits every user it signs in, whatever `auth.registration` says. With `false`, `auth.registration` decides: `open` admits everybody, `domain_restricted` admits addresses in `allowed_domains`, and `invite_only` and `disabled` (the default) admit nobody. A user who already has an account linked to this provider signs in either way. |
| `scopes` | list | preset default | OAuth scopes to request. Defaults to `["openid", "email", "profile"]` for OIDC types. |
| `claim_mappings` | map | — | Per-claim renames for IdPs that use non-standard claim names. Maps a Hearth field name (e.g. `"email"`) to the upstream claim name the IdP sends (e.g. `"upn"`). Useful for Azure AD (`"email": "upn"`) and custom Okta apps. Used for `oidc` and `google` only. |
| `leeway_seconds` | integer | `60` | Clock-skew allowance in seconds applied to OIDC ID-token `exp` and `nbf` checks. The default (60 s) follows standard OIDC RP tolerance. Raise only for enterprise IdPs with known clock drift; **maximum 300 s**. |
| `apple_team_id` | string | — | **Required for `type: apple`.** Apple Developer Team ID (10 characters, e.g. `A1B2C3D4E5`). |
| `apple_key_id` | string | — | **Required for `type: apple`.** Key ID of the Sign In with Apple key from the Apple Developer portal. |
| `apple_private_key_pem` | string | — | **Required for `type: apple`.** The P-256 private key in PKCS#8 PEM form (`-----BEGIN PRIVATE KEY-----`) downloaded once from the Apple Developer portal. Use `${ENV_VAR}` substitution — never commit the key. Parsed at load and reload with the same parser the token exchange uses; a key that is not P-256 PKCS#8 refuses startup, naming the realm and connector. |
| `entity_id` | string | — | **Required for `type: saml`.** The entity ID of the provider (`entityID` in its metadata). |
| `sso_url` | string | — | **Required for `type: saml`.** The provider's Single Sign-On URL (HTTP-Redirect binding). |
| `idp_certificate_pem` | string | — | **Required for `type: saml`.** The provider's RSA signing certificate as PEM text, not a path. During a key rollover, write the old and the new certificate one after the other. An unusable one refuses startup. |
| `sign_authn_requests` | bool | `false` | SAML only. Sign the sign-in requests with RSA-SHA256. |
| `want_assertions_signed` | bool | `false` | SAML only. With `true`, the assertion itself must be signed; with `false`, a signature on the whole response is enough. Recommended: `true`. |
| `portal_sign_in` | bool | `false` | SAML only. Let users start from the provider's portal. |
| `trust_asserted_email` | bool | `false` | SAML only. Treat the email address that the provider sends as verified. |
| `attribute_map` | map | — | SAML only. Maps `email`, `display_name`, `first_name`, `last_name` and `external_sub` to the attribute names of the provider. The value `NameID` takes the subject of the assertion. |
| `slo_url` | string | — | SAML only. Has no effect today: Hearth has no SAML single logout. |

> **Sign In with Apple** does not use a static `client_secret`: every token-endpoint
> call presents an ES256 `private_key_jwt` assertion built from the three
> `apple_*` fields, and Apple returns the authorization response as a
> cross-site `POST` (`response_mode=form_post`). All three fields are required
> for `type: apple`; the server refuses to start naming the missing one.

#### Callback URL

The `redirect_uri` Hearth sends upstream names the realm and the provider key:

```
{base URL}/ui/realms/{realm}/federation/callback/{provider key}
```

The base URL is `onboarding.base_url`. Without it, Hearth uses `oidc.issuer`, and without
both the address of the listener.

Register that exact string at each upstream provider. The admin Identity
Provider detail page (`/ui/admin/realms/{realm}/identity-providers/{id}`)
displays the value to paste, built from the same code path that transmits it.

```yaml
realms:
  prod:
    federation:
      link_existing_accounts: confirm
      providers:
        google:
          type: google
          client_id: "${GOOGLE_CLIENT_ID}"
          client_secret: "${GOOGLE_CLIENT_SECRET}"
        apple:
          type: apple
          client_id: "com.example.service"      # the Services ID, not the App ID
          apple_team_id: "${APPLE_TEAM_ID}"
          apple_key_id: "${APPLE_KEY_ID}"
          apple_private_key_pem: "${APPLE_PRIVATE_KEY_PEM}"
        corp-sso:
          type: oidc
          display_name: "Corp SSO"
          issuer: "https://idp.corp.example.com"
          authorization_endpoint: "https://idp.corp.example.com/oauth2/authorize"
          token_endpoint: "https://idp.corp.example.com/oauth2/token"
          jwks_uri: "https://idp.corp.example.com/oauth2/keys"
          client_id: "${CORP_SSO_CLIENT_ID}"
          client_secret: "${CORP_SSO_CLIENT_SECRET}"
          leeway_seconds: 120   # corp IdP has known 2-minute clock drift
```

---

### `realms.<name>.saml_service_providers` — removed in 3.0.0

This key registered SAML service providers for Hearth to act as a SAML **IdP**.
The IdP side was removed in 3.0.0; Hearth is a SAML service provider only
(see `realms.<name>.federation`). A configuration that still sets the key refuses
to start:

```
configuration key 'realms.corp.saml_service_providers' is no longer supported: the SAML IdP side (Hearth issuing assertions to service providers) was removed in Hearth 3.0.0. Remove the key from the configuration. Instead: Hearth stays a SAML service provider; connect applications to Hearth over OpenID Connect.
```

---

### `realms.<name>.fapi_profile`, `realms.<name>.applications.<app>.profile` — removed in 3.0.0

The FAPI 2.0 profile was removed in 3.0.0. PAR, signed request objects (JAR), PKCE S256,
`private_key_jwt` and DPoP remain available to every client; to require sender-constrained
tokens for one client, set `dpop_bound_access_tokens: true` on the application. A
configuration that still sets either key refuses to start:

```
configuration key 'realms.corp.fapi_profile' is no longer supported: the FAPI 2.0 profile was removed in Hearth 3.0.0. Remove the key from the configuration. Instead: to require sender-constrained tokens, set dpop_bound_access_tokens: true on the application.
```

---

### `server.grpc_port`, `server.grpc_bind_address`, `server.grpc_allow_plaintext`, `security.grpc` — removed in 3.0.0

These keys configured the public gRPC management API and its listener (and, under
`security.grpc`, the reflection service). The public gRPC API was removed in 3.0.0;
every admin operation is available over the REST admin API under `/admin`. The
`hearth serve --allow-reflection-in-prod` flag went with it. A configuration that
still sets any of these keys refuses to start:

```
configuration key 'server.grpc_port' is no longer supported: the public gRPC API was removed in Hearth 3.0.0. Remove the key from the configuration. Instead: use the REST admin API under /admin.
```

Cluster nodes still talk to each other over an internal gRPC transport
(`cluster.peer_address`); that is not affected.

---

### `security.ip_reputation`, `security.providers`, `security.tarpit` — removed in 3.0.0

IP reputation (Spamhaus DROP/EDROP, MaxMind ASN), the signal-provider block (bot
signals and email reputation) and the A-17 login tarpit were removed in 3.0.0. Use the
per-IP and per-account rate limits (`security.rate_limiting`), the A-12 adaptive backoff
and the CAPTCHA challenge (`security.captcha`) instead. A configuration that still sets
any of these keys refuses to start:

```
configuration key 'security.tarpit' is no longer supported: the A-17 login tarpit was removed in Hearth 3.0.0. Remove the key from the configuration. Instead: use the per-IP and per-account rate limits and the CAPTCHA challenge (security.captcha).
```

---

### `realms.<name>` RBAC blocks (`permissions`, `roles`, `groups`, `scopes`)

> There is **no** `rbac:` nesting level. `permissions`, `roles`, `groups` and `scopes`
> are declared directly under `realms.<name>`. A config file that wraps them in `rbac:`
> is rejected at startup by `deny_unknown_fields`.

Declarative role, permission, group, and scope setup for the realm's RBAC model. A role, permission or scope that leaves the file is switched off, also when its whole block leaves: it grants nothing in new tokens. The built-in roles and permissions stay. A group that leaves the file keeps its members and roles and can then be changed in the console. See [`openspec/specs/rbac-model/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/rbac-model/spec.md) for the semantic model and [`openspec/specs/custom-permissions/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/custom-permissions/spec.md) for the full registry, scope-bundle, and claim-profile surfaces.

**Authoring model:** scope bundles, and the permissions with their labels, are YAML-only. The admin UI displays them read-only, and so are the roles of the file. You can make more roles in the admin UI or with the admin API, also with permission names that the file does not declare. Runtime data (group memberships, user role assignments, user extras, OAuth consents) is admin-UI-managed. A reload applies them without a restart; a reference to something that is switched off grants nothing.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `permissions` | array of permission | `[]` | Permission definitions. See rules below. |
| `permissions[].name` | string | *required* | Permission identifier. Must contain `.`, must not contain `:`. Pattern: `^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+$`. ≤128 chars. The namespace `hearth.*` is reserved: do not declare names in it. A role that holds one is refused. Single-word names (e.g. `admin`) rejected — use `system.admin`. |
| `permissions[].display_name` | string | *required* | Label on the consent screen. The admin UI and the admin API show the `name`. |
| `permissions[].description` | string | — | Optional longer explanation. |
| `permissions[].category` | string | — | Optional tag for your own order. Hearth shows it nowhere. |
| `roles` | array of role | `[]` | Role definitions. |
| `roles[].name` | string | *required* | Role identifier, unique per realm: letters, digits, `.`, `_` and `-`, ≤128 chars. The name of a built-in role is refused; use that role as a parent instead. If a role with this name was made by hand, the file takes it over only when both grant the same permissions, parents included, and have the same `scope_kind`. Otherwise the role is [not applied](#when-a-part-of-the-file-cannot-be-applied), and the log names it: declare it as it is, or leave it out of the file until you have renamed or deleted it. Roles of the file that have it as a parent, and new seed users that get it, wait and are named too. |
| `roles[].scope_kind` | `realm` \| `organization` \| `any` | `realm` | Controls where this role may be assigned. Realm-kind roles cannot be assigned at org scope and vice versa; `any` accepts either. |
| `roles[].permissions` | array of strings | `[]` | Permission names granted by this role. All must be declared in the realm's `permissions` list or be built in. A `hearth.*` permission is refused: only the built-in roles may hold one. |
| `roles[].parents` | array of strings | `[]` | Parent role names: roles of this file, in any order, or built-in roles. An unknown name is refused. Resolution unions parent permissions (composition depth capped at 10, cycle-detected). |
| `roles[].description` | string | — | Optional description for admin UI display. |
| `groups` | array of group | `[]` | Group definitions. **A list, not a map.** Group memberships are runtime data (admin-UI-managed). |
| `groups[].name` | string | *required* | Human-readable name, not empty. |
| `groups[].slug` | string | derived from `name` | Realm-unique handle. Two groups with the same slug are refused. |
| `groups[].description` | string | — | Optional description. |
| `scopes` | array of scope bundle | `[]` | OPTIONAL coarse-grained consent bundles. A client asks for one with `scope=<name>` at the start of the sign-in. The token of a first-party app then carries only the permissions of the bundles that it asked for; a `scope` in the code exchange has no effect. The user must hold **every** permission of a bundle: otherwise a third-party app gets `invalid_scope`, also when the user holds a part of it, and a first-party app gets a token without that bundle. A first-party app may also ask for a permission name directly, without a bundle; a third-party app gets `invalid_scope` for that. |
| `scopes[].name` | string | *required* | Bundle identifier. Must contain `:`, must not contain `.`. Pattern: `^[A-Za-z0-9_\-]+(:[A-Za-z0-9_\-]+)+$`. ≤128 chars. Single-word names rejected. |
| `scopes[].display_name` | string | *required* | Shown on consent screens. |
| `scopes[].description` | string | — | Shown on consent screens. |
| `scopes[].permissions` | array of strings | *required* | Permission names this bundle expands to, at least one: an empty bundle is refused. All must be declared in the realm's `permissions` list or be built in. So a scope such as `mcp:tools:list` needs a permission too, and each user who grants it must hold that permission. |
| `claims` | object | *(defaults)* | OPTIONAL override of the realm's token claim profile. Absent → default profile emits `roles`, `groups`, `permissions`, `oid` with their standard shapes. Note: under the layered profile model in [`openspec/specs/custom-permissions/spec.md`](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/custom-permissions/spec.md), `roles`, `groups`, AND `permissions` are gated `first_party_only: true` by default. The access token of a third-party client carries only the tool permissions of the scopes that the user agreed to. |
| `claims.mappings` | array of mapping | `[]` | Ordered list of claim mappings appended after the built-in defaults and evaluated under the **layered gate-aware fallback model** per (claim-name, token-target) tuple. NOT last-wins replacement — when a YAML override's release gates fail for a given context, evaluation falls back to the default mapping for the same (claim, target) rather than suppressing the claim entirely. See `openspec/specs/custom-permissions/spec.md` §"Evaluation and merge model" for the authoritative rule. |
| `claims.mappings[].claim` | string | *required* | Target JWT claim name. Tier 1 claims (JWT-registered, identity, authorization, tenant-routing, OIDC flow, token-binding, client-identity, proof-of-possession, delegation-attestation, and verification-attestation claims, and the token fields `token_type`, `fid` and `org_groups`) rejected at config load. See `openspec/specs/custom-permissions/spec.md` §"Claim name tiers" for the full Tier 1 list. |
| `claims.mappings[].source` | mapping | *required* | Holds the key `source` and the keys of that kind, for example `source: { source: role_subset, prefix: "my-app." }`. For the claim `roles` only `roles_from_assignments`, `role_subset` and `omit` are allowed, for `groups` only `groups_from_memberships` and `omit`. One of: `roles_from_assignments`, `groups_from_memberships`, `effective_permissions`, `org_context`, `canonical_user_field` (with `field` — closed enum of OIDC standard fields), `user_attribute` (with `attribute` — `User.attributes` map lookup, **disjoint from canonical**), `role_subset` (with `prefix`), `constant` (with `value`), `omit`. |
| `claims.mappings[].include_in_access_token` | bool | `true` | Whether this claim appears in access tokens. |
| `claims.mappings[].include_in_id_token` | bool | `true` | Whether this claim appears in ID tokens. |
| `claims.mappings[].include_in_userinfo` | bool | `false` | Whether this claim is emitted by the `/userinfo` endpoint. The merge model evaluates per (claim, token-target) — a YAML override gated for ID tokens does NOT suppress the default's UserInfo emission. |
| `claims.mappings[].first_party_only` | bool | `true` for Tier 3 (custom) claims; default of the overridden mapping otherwise | Release gate: emit only when `client.trust_level == FirstParty`. Tier 3 custom claims default to `true` (over-disclosure is opt-in). |
| `claims.mappings[].required_scopes` | array of strings | — | Release gate: if set, the **granted** scope set (post-resolution, not raw request) must include ≥1 of these for the claim to emit. |
| `claims.mappings[].allowed_clients` | array of strings | — | Release gate: if set, the requesting client must be one of these managed clients. Each entry is the slug of a client declared under `applications` / `oauth_clients` in the same realm; config load refuses any other value. The gate matches the client's ID, so a dynamically registered client never passes, whatever its name. |
| `protected_resources` | array of resource | `[]` | OPTIONAL RFC 8707 protected-resource registrations (e.g., MCP tool servers). Each resource owns its own scope namespace; scopes declared here are NOT realm-global and apply only when a token is issued with `aud` set to this resource's URI. This list is also the realm's **only** protected-resource registry: reconcile mirrors it into the identity registry at startup and on every config reload (there is no admin write API), and an entry removed from YAML — or the whole key — is removed from the registry, and its RBAC scope bundles are removed, on the next reconcile. **Removing an entry stops its tokens:** every access token whose `aud` names it stops validating and introspects inactive, and refresh tokens bound to it stop rotating (`openspec/specs/mcp-authorization/spec.md`). The registry is the RFC 8693 token-exchange target allowlist (`openspec/specs/dpop/spec.md`). See `openspec/specs/custom-permissions/spec.md` §"Architectural Model" and `openspec/specs/mcp-authorization/spec.md`. |
| `protected_resources[].resource_uri` | string | *required* | URI of the protected resource and its identifier. Stored in **canonical form** — scheme and host lowercased, the scheme's default port and trailing slashes dropped, path and query case kept (`HTTPS://MCP.Example.com:443/api/` → `https://mcp.example.com/api`). The canonical form is the token `aud` claim, and an RFC 8693 token exchange may name any spelling of it as `audience` or `resource`; RBAC's resource scope lookup uses the same form. MUST be an absolute URI with a scheme and host, no userinfo, no fragment and no surrounding whitespace, unique within the realm after canonicalization, and — unless the server runs with `--dev` — `https` (loopback included). Config load refuses anything else, naming `protected_resources[i].resource_uri`. |
| `protected_resources[].display_name` | string | *required* | Shown on consent screens. |
| `protected_resources[].scopes` | array of scope bundle | `[]` | Resource-local scope bundles. Same shape as the realm-level `scopes` entries. Looked up only when a token request includes `resource = <this URI>`; the realm-level `scopes` block is NOT consulted under a resource. A bundle name starting `mcp:` MUST be `mcp:{category}:{action}` (openspec/specs/mcp-authorization/spec.md), else config load refuses `protected_resources[i].scopes`. |
| `protected_resources[].introspection_client` | string | *none* | Key of an application (under `applications` / `oauth_clients`) in the same realm that this resource server authenticates as at the introspection endpoint. That client may introspect any access token whose `aud` names this resource, also one from a token exchange. Config load refuses a key that names no application of the realm (`protected_resources[i].introspection_client`). See `openspec/specs/mcp-authorization/spec.md`. |
| `oauth_clients[].slug` | string | the client's YAML key | Realm-unique handle that `allowed_clients` gates name. Config load refuses two clients with one slug. Runtime-registered (DCR) clients cannot be named in a gate. |

> **Unknown keys under a mapping are refused at boot.** A misspelled release gate (`first_party_onlyy`, `required_scope`) used to be discarded in silence, leaving the claim on the permissive default and emitting it to every client. The server now refuses to start and names the offending key.

**Example:**

```yaml
realms:
  prod:
    permissions:
      - { name: docs.view,       display_name: "View documents",   category: Documents }
      - { name: docs.edit,       display_name: "Edit documents",   category: Documents }
      - { name: docs.delete,     display_name: "Delete documents", category: Documents }
      - { name: billing.view,    display_name: "View billing",     category: Billing }
      - { name: billing.write,   display_name: "Manage billing",   category: Billing }
      - { name: system.admin,    display_name: "System administrator", category: System }

    roles:
      - name: docs.viewer
        scope_kind: realm
        permissions: [docs.view]
        description: "Read-only access to docs"
      - name: docs.editor
        scope_kind: realm
        permissions: [docs.view, docs.edit]
        parents: [docs.viewer]
      - name: docs.admin
        scope_kind: realm
        permissions: [docs.delete]
        parents: [docs.editor]
        description: "Full docs administration"
      - name: billing.admin
        scope_kind: organization
        permissions: [billing.view, billing.write]

    groups:
      - slug: engineering
        name: "Engineering"
        description: "All engineers"
      - slug: leads
        name: "Engineering Leads"

    scopes:
      # OPTIONAL — only define when you want coarse-grained consent bundling
      - name: read:docs
        display_name: "Read your documents"
        description: "View documents you own or have been shared with you."
        permissions: [docs.view]
      - name: manage:billing
        display_name: "Manage your billing"
        description: "View and update billing settings."
        permissions: [billing.view, billing.write]

    claims:
      # OPTIONAL — omit for default shape
      mappings:
        - claim: groups
          source:
            source: omit
        - claim: department
          source:
            source: user_attribute
            attribute: dept
          # `first_party_only` omitted -> defaults to true for this custom
          # (Tier 3) claim. Set it to false explicitly to release the claim
          # to third-party clients.
```

Hearth gives no role to a new user, also not to the first user of a realm. Give roles in the admin UI, with the admin API, or with `roles` in [`seed_users`](#realmsnameseed_users).

### `realms.<name>.quotas`

Resource quotas cap the number of entities that can exist in a realm at once. Every limit is optional, and an absent limit is unlimited. Count limits are enforced on the create path: a create at the limit fails with HTTP `429` and `HEARTH_QUOTA_EXCEEDED`. If the count cannot be read, the create fails (fail-closed).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_users` | integer | unlimited | Maximum number of user records in the realm. Checked for the admin API, the console, SCIM, an outside provider, registration and invitations. Users created at the same moment can pass the limit by as many as run together; the next one is refused. |
| `max_orgs` | integer | unlimited | Maximum number of organizations in the realm. |
| `max_clients` | integer | unlimited | Maximum number of OAuth/OIDC clients registered in the realm. |
| `max_agents` | integer | unlimited | Maximum number of agents registered in the realm. |
| `max_sessions` | integer | unlimited | Maximum number of active sessions across all users in the realm. |
| `max_audit_rows` | integer | unlimited | Maximum number of audit rows kept for the realm. The daily audit prune keeps no more events than the lower of this value and the audit `max_rows`, and deletes the oldest. |
| `max_disk_bytes` | integer | unlimited | Disk-usage warning threshold in bytes for the realm. The background pruner checks it once per day. Above the threshold it logs a warning; it does **not** block writes. |

**Cost.** Each create counts the existing keys of its kind, up to the limit. It reads no records, but the count costs time in proportion to the limit. A limit in the millions adds milliseconds to each create of that kind.

Quotas come from `hearth.yaml` only. The admin API does not set them. A restart or a configuration reload (`SIGHUP`) applies a changed quota.

```yaml
realms:
  customer-portal:
    quotas:
      max_users: 10000
      max_clients: 50
      max_sessions: 50000
```

---

### `realms.<name>.seed_users`

Declarative user accounts created at startup if they do not already exist. Reconciliation is **additive-only** — existing accounts are never modified or deleted by the reconciler. Useful for local development, demo environments, and automated test setups.

A user of the file whose address was changed is not created again under the old address: the start logs `a seed user has a new address; nothing is created`. A backup does not hold this link between the two addresses. Before a start on a restored, empty data directory, write the new address into the file or remove the user from it.

A suspended realm gets no new users. Hearth logs a warning and applies the rest of the file. After the realm is unsuspended, the next reload or start of a single server creates the user. In a cluster, run `hearth config reload` on the leader: a restart is not enough.

Each entry in the list is a `SeedUserYamlConfig`:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `email` | string | — | Email address, unique within the realm. **Required.** |
| `display_name` | string | — | Human-readable display name. **Required.** |
| `password` | string | — | Initial plaintext password. Hashed with Argon2id at startup before storage. **Required.** Use `${ENV_VAR}` substitution to avoid committing passwords. |
| `roles` | string[] | `[]` | Role names to assign at creation time. Must match roles declared under `realms.<name>.roles` or the built-in RBAC seed roles for this realm. The user gets them for the whole realm, so `hearth config validate` refuses a role with `scope_kind: organization`, such as `org.owner`. |
| `email_verified` | bool | `true` | When `true`, the account is activated immediately with no email verification step. Set to `false` to leave the account in `PendingVerification`. |
| `attributes` | map of strings | `{}` | Attributes of the account. Must hold every attribute that `attribute_definitions.users` marks as `required`, except one with `ask_user`; `hearth config validate` refuses the file otherwise. |

```yaml
realms:
  my-app:
    permissions:
      - { name: docs.view, display_name: "View documents" }
    roles:
      - { name: viewer, permissions: [docs.view] }
    seed_users:
      - email: "admin@example.com"
        display_name: "Admin User"
        password: "${SEED_ADMIN_PASSWORD}"
        roles: ["realm.admin"]
        email_verified: true
      - email: "viewer@example.com"
        display_name: "Viewer"
        password: "${SEED_VIEWER_PASSWORD}"
        roles: ["viewer"]
```

> **Security note:** Seed user passwords appear in `hearth.yaml`. Always use `${ENV_VAR}` substitution in production so plaintext passwords are never committed to version control.

---

### `realms.<name>.seeding`

Large-scale **demo** seeding directive. Bulk-inserts a large population of synthetic users for local scale testing. **Only honored when the top-level [`demo.enabled`](#demo) is `true`** — a production config that omits the `demo:` block never reaches the seeder, so it cannot run against real data. Seeding is **additive and synthetic-only** (it never reads, modifies, or deletes existing accounts) and **idempotent/resumable** via a per-realm sentinel: re-running creates only the delta above the recorded count.

Generated accounts are named `user0000001@<email_domain>`, `user0000002@<email_domain>`, … and all share the single [`demo.password`](#demo) — it is hashed once and reused for every account, so seeding 1M+ users costs one Argon2id hash. Cross-realm distribution is simply whichever `users` count you set per realm.

Seeding runs **in the background after the HTTP listener binds**, so the server is reachable within ~1 second and usable while it fills (watch the `demo seeding progress` / `complete` logs). Interrupting mid-seed is safe — the sentinel makes the next start resume where it left off.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `users` | integer | — | Target number of synthetic users for this realm. **Required.** |
| `email_domain` | string | `"<realm-name>.demo"` | Email domain for generated addresses. |
| `display_name_prefix` | string | `"Demo User"` | Display-name prefix; the user index is appended (e.g. `"Demo User 42"`). |
| `email_verified` | bool | `true` | When `true`, accounts are pre-verified and immediately Active. |

```yaml
demo:
  enabled: true
  password: "DemoPassw0rd!"

realms:
  acme:
    seeding:
      users: 500000
      email_domain: acme.demo
  globex:
    seeding:
      users: 400000
```

See `examples/large-scale-demo/` and `make seed-large` for a ready-to-run setup.

---

### `realms.<name>.attribute_definitions`

Declares a strict attribute schema for users and organizations in a realm. When this block is present, only the declared attribute keys are accepted at create/update time — unknown keys are rejected with a validation error. **When absent (the default), attributes are free-form**: any key-value pair is accepted.

Use `attribute_definitions` when you need to enforce a canonical set of user/org properties for compliance, reporting, or UI consistency.

#### `realms.<name>.attribute_definitions.users` / `.organizations`

Each list entry declares one attribute:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `key` | string | *required* | Machine-readable attribute key. Used as the storage key; must be URL-safe. |
| `label` | string | same as `key` | Human-readable label shown in the admin UI. |
| `type` | string | `"string"` | `"string"`, `"number"`, `"boolean"` (`true` or `false`), or `"enum"`. A value of another type is refused at create and update; the admin UI shows the matching input. |
| `required` | bool | `false` | When `true`, the attribute must be present when a record is created, and each time its attributes are replaced or cleared. A required user attribute without `ask_user: true` closes self-registration: the realm shows no "Create account", and a first sign-in with a mail link or a provider creates no account. Startup and `hearth config validate` warn when `auth.registration` is not `disabled`. Set `ask_user: true`, or create these accounts through the admin console, the admin API or SCIM. |
| `ask_user` | bool | `false` | Users only, and only with `required: true`. When a new user lacks the value, Hearth creates the account and asks the user for the value at the first sign-in. See [Ask the user for a value](#ask-the-user-for-a-value). |
| `description` | string | — | Short description shown as a placeholder or tooltip in the admin UI. |
| `enum_values` | list of strings | `[]` | Allowed values when `type: enum`; at least one, or `hearth config validate`, start and reload refuse the file. Ignored for other types. |

```yaml
realms:
  corp:
    attribute_definitions:
      users:
        - key: employee_id
          label: "Employee ID"
          type: string
          required: true
          description: "HR system identifier"
        - key: department
          type: enum
          enum_values: [engineering, sales, support, product]
        - key: is_contractor
          type: boolean
      organizations:
        - key: tier
          type: enum
          enum_values: [free, pro, enterprise]
          required: true
```

#### Ask the user for a value

A person who signs up, accepts an invitation or comes from an identity provider cannot supply a `required` attribute, so Hearth creates no account. Set `ask_user: true` on the attributes that such a person may fill in:

```yaml
realms:
  shop:
    attribute_definitions:
      users:
        - key: phone
          label: "Phone number"
          description: "We call it when a delivery is late."
          required: true
          ask_user: true
```

Hearth then creates the account with the required action `COMPLETE_PROFILE`. At the first sign-in, the page `/required-action/COMPLETE_PROFILE` asks for each missing value and then continues to the application. See [Required actions](required-actions.md).

- Set `ask_user` only on values that a user may choose freely. Hearth does not check that a phone number belongs to the user. An application that trusts the attribute, for example as a token claim, trusts what the user typed.
- Hearth refuses the configuration when a user could not answer the question: a `key` that another attribute also has or that holds other characters than letters, digits, `.`, `_` and `-`, a `type: enum` without `enum_values`, an enum value that is empty or has spaces at its ends, or more than 50 attributes.
- An empty value counts as missing. Nobody can empty the value later.
- A required attribute without `ask_user` still stops the sign-up. The page never shows it, and a user cannot set it.
- The action is added when an account is created, whichever way: sign-up, invitation, provider, mail link, SCIM, CSV, import or the admin API. Existing users are not asked. To ask one, assign `COMPLETE_PROFILE` to the user.
- Until the user has filled in the page, the user gets no tokens. An application without a browser sign-in gets `required_actions_pending`.
- In a cluster, set `ask_user` after every node runs a version that knows it. An older version cannot read a user who has the action. Before you go back to an older version, clear `COMPLETE_PROFILE` from the users who still have it.

---

### `realms.<name>.tool_registry`

Declares named tool groups for the realm. Used by the Phase C agent tool-permission grammar (`toolgroup.*` permissions).

A **tool group** is a named collection of tool identifiers. A user or a role that holds `toolgroup.<name>.invoke` (or `.deny` / `.invoke_with_approval`) has that permission for every tool in the group. An agent gets it from a user, through the token that the user's application or the agent [exchanges](api-reference.md#token-exchange-acting-for-a-user). A role that you give to the agent itself has no effect. Membership is a static deployment configuration, not per-principal RBAC state.

When `tool_registry` is absent (the default), no tool groups are defined and `toolgroup.*` permissions have no effect.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tool_registry.groups` | map | `{}` | Maps group name → list of tool identifiers belonging to that group. Group names and tool identifiers are arbitrary strings; they must match the values used in permission grants and tool invocation calls. |

```yaml
realms:
  corp:
    tool_registry:
      groups:
        email_suite:
          - search_emails
          - send_email
          - get_email_thread
        calendar_suite:
          - list_events
          - create_event
          - delete_event
```

With this config, an agent that acts for a user with `toolgroup.email_suite.invoke`, with a scope that names this permission, can call any of `search_emails`, `send_email`, or `get_email_thread`. If the user holds `toolgroup.email_suite.deny`, all three are blocked regardless of other `tool.*` grants (deny-wins evaluation).

A new deny or a removed role counts at once in Hearth's own answers: the next call to `POST /v1/tools/invoke`, the decision endpoint and introspection. An API that reads the `permissions` claim itself sees the change only in the next token.

**Related:** see [openspec/specs/tool-permissions/spec.md](https://github.com/hearth-auth/hearth/blob/main/openspec/specs/tool-permissions/spec.md) for the full `tool.*`/`toolgroup.*` permission grammar, approval lifecycle, and capability-token flow.

---

## Complete Example

```yaml
server:
  bind_address: "0.0.0.0"
  port: 443
  tls_cert_path: "/etc/hearth/tls/server.crt"
  tls_key_path: "/etc/hearth/tls/server.key"

storage:
  data_dir: "/var/lib/hearth/data"
  fsync: true

observability:
  log_level: "info"
  log_format: "json"

branding:
  product_name: "Acme Auth"
  theme: ocean

email:
  transport: smtp
  from: "Auth <auth@example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    username: "${SMTP_USER}"
    password: "${SMTP_PASS}"

oidc:
  issuer: "https://auth.example.com"

token:
  access_token_ttl: "15m"
  refresh_token_ttl: "7d"

auth:
  session_ttl: "24h"

onboarding:
  base_url: "https://auth.example.com"

metrics:
  enabled: true
  bearer_token: "${HEARTH_METRICS_TOKEN}"

security:
  allowed_hosts:
    - "auth.example.com"
  dpop_nonce_secret: "${HEARTH_DPOP_NONCE_SECRET}"
  jwks_rps_limit: 60
  http2:
    max_concurrent_streams: 100
    max_pending_reset_streams: 10
  request_shaper:
    ip_rps: 100
    realm_rps: 1000
  rate_limiting:
    login_per_ip:
      max_attempts: 10
      window_seconds: 60
    login_per_account:
      max_failures: 5
      lockout_seconds: 300
    admin_per_minute: 100
    token_per_minute: 200
  backup:
    verify_key: "${HEARTH_BACKUP_VERIFY_KEY}"
    export_rate_limit: 10

realms:
  customer-portal:
    session_ttl: "12h"
    web:
      theme: cloud
    auth:
      mfa_required: true
      passkey_requires_mfa: true
      mfa_methods: [totp, webauthn]
      password_policy:
        min_length: 12
        require_uppercase: true
        require_number: true
      rate_limit:
        max_failed_logins: 5
        lockout_duration: "15m"
    applications:
      portal-app:
        name: "Customer Portal"
        redirect_uris:
          - "https://portal.example.com/callback"
        grant_types: [authorization_code, refresh_token]

  internal:
    session_ttl: "8h"
    applications:
      api:
        name: "Internal API"
        confidential: true
        client_secret: "${INTERNAL_API_SECRET}"
        grant_types: [client_credentials]
```

---

## Defaults Table

Every field's default value at a glance.

| Section | Field | Default |
|---------|-------|---------|
| `server` | `bind_address` | `"127.0.0.1"` |
| `server` | `port` | `8420` |
| `server` | `tls_require_client_cert` | `false` |
| `server` | `trusted_proxies` | `[]` (disabled) |
| `server` | `trust_forwarded_proto` | `false` |
| `cluster` | `peer_address` | `"127.0.0.1:8421"` |
| `cluster` | `read_lag_threshold_ms` | `1250` |
| `cluster` | `write_timeout_ms` | `10000` |
| `storage` | `data_dir` | `"./data"` |
| `storage` | `wal_max_size_bytes` | `268435456` (256 MiB) |
| `storage` | `memtable_flush_bytes` | `67108864` (64 MiB) |
| `storage` | `hot_tier_capacity` | *(unset)* — auto-sized from system memory, or from `hot_tier_max_memory` when set |
| `storage` | `fsync` | *(unset)* — resolves to `true` in production, `false` under `--dev`. `false` outside dev mode is a hard startup error |
| `observability` | `log_level` | `"info"` |
| `observability` | `log_format` | `"text"` |
| `operational` | `request_timeout_secs` | `30` |
| `operational` | `shutdown_timeout_secs` | `10` |
| `operational` | `max_connections` | `1024` |
| `operational` | `queue_depth` | `4096` |
| `operational` | `max_connections_per_ip` | `64` |
| `operational` | `header_read_timeout_secs` | `10` |
| `operational` | `tls_handshake_timeout_secs` | `10` |
| `operational` | `http2_keepalive_interval_secs` | `30` |
| `operational` | `max_restore_upload_mb` | `1024` |
| `operational.user_create` | `max_in_flight` | `64` |
| `operational.user_create` | `max_queue_wait_ms` | `250` |
| `operational.user_create` | `retry_after_secs` | `1` |
| `branding` | `product_name` | `"Hearth"` |
| `branding` | `theme` | `"ember"` |
| `email` | `transport` | `"log"` |
| `email.smtp` | `encryption` | `"starttls"` |
| `email.mailgun` | `region` | `"us"` |
| `oidc` | `issuer` | required (no default) |
| `metrics` | `enabled` | `false` |
| `metrics` | `bearer_token` | — (endpoint unauthenticated when absent) |
| `security` | `key_encryption_key` | — (**required in production**; or `HEARTH_KEK`) |
| `server` | `tls_cert_path` / `tls_key_path` | — (**one of TLS or `trust_forwarded_proto` required in production**) |
| `storage` | `block_cache_bytes` | `268435456` (256 MiB) |
| `storage` | `max_writes_in_flight` | `32` |
| `storage` | `hot_tier_per_realm_metrics` | `true` |
| `oidc` | `authorization_code_ttl` | `"60s"` |
| `token` | `issuer` | same as `oidc.issuer` |
| `token` | `audience` | `"hearth"` |
| `token` | `access_token_ttl` | `"15m"` |
| `token` | `refresh_token_ttl` | `"7d"` |
| `auth` | `session_ttl` | `"24h"` |
| `auth` | `session_idle_timeout_secs` | `null` (no idle timeout) |
| `auth` | `session_absolute_timeout_secs` | `null` (no absolute timeout) |
| `auth` | `session_max_concurrent` | `null` (no limit) |
| `auth` | `session_over_limit_policy` | `"reject_new"` |
| `auth` | `mfa_required` | `true` (MFA required; set `false` to opt out) |
| `auth` | `passkey_requires_mfa` | `false` |
| `auth` | `password_memory_cost` | `19456` (19 MiB) |
| `auth` | `password_time_cost` | `2` |
| `auth` | `passkey_prompt` | `"every_login"` |
| `auth` | `passkey_prompt_interval_days` | `7` |
| `auth` | `webauthn_required` | *(unset)* — no passkey requirement |
| `auth` | `webauthn_resident_key` | *(unset)* — the WebAuthn default, `"preferred"` |
| `auth` | `webauthn_user_verification` | *(unset)* — the WebAuthn default, `"preferred"` |
| `realms.<name>.auth.webauthn_attestation` | `allow_none` | `true` |
| `realms.<name>.auth.webauthn_attestation` | `require_prf` | `false` |
| `realms.<name>.auth.webauthn_attestation` | `require_large_blob` | `false` |
| `realms.<name>.auth.registration` | `mode` | `"disabled"` |
| `realms.<name>.auth.dcr` | `mode` | `"disabled"` |
| `realms.<name>.auth.dcr` | `client_id_metadata_documents` | `false` |
| `realms.<name>.auth.password_policy` | `breach_check` | `true` |
| `realms.<name>.auth.email_code` | `ttl` | `"10m"` |
| `realms.<name>.auth.email_code` | `max_attempts` | `5` |
| `realms.<name>.audit` | `retention_days` | `90` |
| `realms.<name>.auth.token` | `password_reset_token_ttl` | `"30m"` |
| `realms.<name>.auth.token` | `magic_link_ttl` | `"15m"` |
| `realms.<name>.auth.token` | `set_password_token_ttl` | `"72h"` |
| `realms.<name>.auth.token` | `device_code_ttl` | `"10m"` |
| `realms.<name>.auth.token` | `allow_unsafe_ttl` | `false` |
| `realms.<name>.federation.providers.<idp>` | `leeway_seconds` | `60` |
| `agent_auth.capabilities` | `identity` | `false` |
| `agent_auth.capabilities` | `approval` | `false` |
| `agent_auth.capabilities` | `advanced` | `false` |
| `agent_auth` | `requests_per_minute` | `1000` |
| `realms.<name>.seed_users[*]` | `email_verified` | `true` |
| `realms.<name>.seed_users[*]` | `roles` | `[]` |
| `demo` | `enabled` | `false` |
| `demo` | `password` | `"DemoPassw0rd!"` |
| `realms.<name>.seeding` | `email_domain` | `"<realm-name>.demo"` |
| `realms.<name>.seeding` | `display_name_prefix` | `"Demo User"` |
| `realms.<name>.seeding` | `email_verified` | `true` |
| `realms.<name>.migrate` | `orgs` | `true` |
| `realms.<name>.migrate` | `on_conflict` | `"error"` |
| `security` | `dpop_nonce_secret` | `"auto"` (random per startup) |
| `security` | `jwks_rps_limit` | `60` |
| `security` | `allowed_hosts` | the `oidc.issuer` host |
| `security` | `allowed_return_to_origins` | `[]` |
| `security` | `reserved_slugs` | 26-item built-in list |
| `security` | `slug_cooldown_days` | `30` |
| `security` | `max_act_chain_depth` | `3` |
| `security.backup` | `export_rate_limit` | `10` |
| `security.captcha.turnstile` | `verify_url` | Cloudflare default |
| `security.http2` | `max_concurrent_streams` | `100` |
| `security.http2` | `max_pending_reset_streams` | `10` |
| `security` | `load_test_unthrottled` | `false` |
| `security.rate_limiting.login_per_ip` | `max_attempts` | `10` |
| `security.rate_limiting.login_per_ip` | `window_seconds` | `60` |
| `security.rate_limiting.login_per_account` | `max_failures` | `5` |
| `security.rate_limiting.login_per_account` | `lockout_seconds` | `300` |
| `security.rate_limiting` | `admin_per_minute` | `100` |
| `security.rate_limiting` | `token_per_minute` | `200` |
| `security.rate_limiting` | `registration_per_hour` | `10` |
| `security.login_providers` | `allowed_networks` / `ca_file` | `[]` / *(unset)*: public addresses and authorities only |
| `security.captcha` | `challenge_threshold` | *(unset)* — A-16 challenge disabled |
| `security.captcha` | `window_secs` | `60` |
| `security.captcha` | `challenge_ttl_secs` | `1800` (30 min) |
| `security.captcha` | `kdf_pressure` | `true` |
| `security.device_cookies` | `enabled` | `true` |
| `security.device_cookies` | `ttl_days` | `90` |
| `security.device_cookies` | `max_failures` | `5` |
| `security.device_cookies` | `deny_list_capacity` | `100000` |
| `security.distributed_attack_detector` | `enabled` | `false` |
| `security.distributed_attack_detector` | `window` | `"300s"` |
| `security.distributed_attack_detector` | `username_per_ip_threshold` | `20` |
| `security.distributed_attack_detector` | `ip_per_username_threshold` | `20` |
| `security.outbound_volume_shield` | `enabled` | `false` |
| `security.outbound_volume_shield` | `window` | `"3600s"` |
| `security.outbound_volume_shield` | `email_soft_cap` / `email_hard_cap` | `1000` / `5000` |
| `security.cross_realm_aggregation_cap` | `enabled` | `false` |
| `security.cross_realm_aggregation_cap` | `window` | `"3600s"` |
| `security.cross_realm_aggregation_cap` | `alert_threshold` | `3` |
| `security.cross_realm_aggregation_cap` | `email_realm_soft_cap` / `email_realm_hard_cap` | `5` / `10` |
| `security.adaptive_backoff` | `durations` | `["1m", "5m", "30m", "24h"]` |
| `security.adaptive_backoff` | `offense_cooldown` | `"7d"` |
| `realms.<name>.security.cidr_policy` | `allow` / `deny` | `[]` / `[]` (no network restriction) |
| `realms.<name>.auth` | `passkey_prompt` | inherits `auth.passkey_prompt` |
| `realms.<name>.auth` | `passkey_prompt_interval_days` | inherits `auth.passkey_prompt_interval_days` |
| `realms.<name>.auth` | `webauthn_required` | inherits `auth.webauthn_required` |
| `realms.<name>.auth` | `webauthn_resident_key` | inherits `auth.webauthn_resident_key` |
| `realms.<name>.auth` | `webauthn_user_verification` | inherits `auth.webauthn_user_verification` |
| `onboarding` | `enabled` | `true` |

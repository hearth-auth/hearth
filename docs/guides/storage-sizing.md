# Storage Sizing Guide

This guide covers working-set sizing assumptions for Hearth's embedded storage
engine and provides capacity planning guidance for datasets that exceed available
RAM — including the common single-node scenario where the dataset is 10× or more
the size of physical memory.

## Storage layer architecture

Hearth layers three tiers that serve reads in order:

```
Read path: hot tier → memtable → SST files
                ↑ lock-free   ↑ in-memory   ↑ mmap'd on disk
```

The table below gives **planning budgets, not measurements.** Read the provenance note under it
before quoting any row.

| Tier | Implementation | Medium | Planning p50 | Planning p99 |
|------|---------------|--------|-------------|-------------|
| Hot tier | `HashMap` + `EpochCell` (epoch-reclaimed, lock-free) | DRAM | < 5 µs | < 10 µs |
| Memtable | `crossbeam_skiplist::SkipMap` + `EpochCell` (lock-free) | DRAM | < 20 µs | < 100 µs |
| SST files (warm page cache) | `memmap2` read-only mmap + Bloom filter | DRAM (page cache) | < 10 µs | < 100 µs |
| SST files (cold page fault) | `memmap2` read-only mmap + Bloom filter | NVMe | < 100 µs | < 5 ms |

Each SST file embeds Bloom filters (k = 7, ~1% false-positive rate,
~10 bits/entry), one for each partition of about 1 MiB of data. A point read
probes the partition's filter in O(k) constant time before it reads the
partition's block index, so absent-key reads skip the data block on ~99% of
SSTs. Since format v4 (#445), the filters and the block index load through the
block cache (`storage.block_cache_bytes`), so their memory has a limit; an open
file keeps only its partition list on the heap. V1 SSTs (pre-HEA-1626) remain
readable without a filter; `might_contain` returns `true` for every key on those
files, falling back to the full binary search.

**Provenance — these are not the CI gate thresholds, and they are not measured figures.** An
earlier version of this guide said the ranges above "match the CI gate thresholds"; they do not.
The gates are looser, and two of the four rows have no gate at all:

| Row above | Nearest CI gate | Gate limit |
|---|---|---|
| Hot tier (`< 5 µs` / `< 10 µs`) | `benches/storage_gate.rs` `storage_hot_tier_lookup`, `session_lookup_by_id`; `benches/point_lookup.rs` hot-tier hit | p50 **10 µs**, p99 **100 µs** — 2× and 10× looser than the row |
| Memtable | *none* | — |
| SST (warm page cache) | *none* | — |
| SST (cold page fault) | `benches/point_lookup.rs` cold random read | p99 **5 ms** — matches |

A gate is a ceiling that fails the build when crossed, not a typical value, so even where a
number coincides it is not evidence of observed latency. For latencies that were actually
measured, with the host, plane and raw artifact attached, see
[the engine-plane figures of July 2026](https://github.com/hearth-auth/hearth/blob/3981837a75422969959d23b4324c81a61e0efc2f/docs/perf/PUBLISHED_FIGURES.md) §1 (removed from the tree; see
[`docs/perf/`](https://github.com/hearth-auth/hearth/tree/main/docs/perf/) for current results) — note that it publishes p50
only; **no p99 read figure has been cleared for publication on either plane.** Run
`make bench-gate` on your target hardware to collect numbers for your own deployment; treat those,
not this table, as authoritative for capacity planning.

## Hot tier memory model

The hot tier stores entries in a `HashMap<CompositeKey, HotEntry>` held in an
`EpochCell` (`src/core/epoch_cell.rs`). Each entry consists of:

- **Key**: `RealmId` (16 bytes UUID) + key bytes (variable; typically 16–64 bytes for UUIDs or email strings)
- **Value**: `Vec<u8>` heap allocation (serialised entity; typically 200–500 bytes for sessions/users)
- **Reference bit**: one `AtomicBool` (1 byte, but aligned to 1 byte in the struct)
- **`HashMap` node overhead**: ~48 bytes (pointer + hash + control byte with Robin Hood probing)

**Conservative accounting used by `auto_size.rs`:** 1 024 bytes per entry.

**Realistic average for identity workloads:** 400–600 bytes per entry
(assuming 64-byte keys and 300-byte session payloads).

### Automatic capacity sizing

On startup, `auto_size::auto_size_hot_tier_capacity()` takes the smallest of:

1. `/proc/meminfo` → `MemAvailable` (Linux). In a container this is the memory of the host.
2. Cgroup v2 → `memory.max`
3. Cgroup v1 → `memory.limit_in_bytes`

Hearth reads only the limit of its own control group as the container sees it. It does not see a limit on a parent group, or `MemoryMax` of a systemd unit. Set the sizes yourself there.

It then reserves `max(20%, 2 GiB)` as an OS/application margin and divides the
remainder by 1 024 bytes to produce the hot tier capacity, subject to a floor of
1 000 entries.

**Formula:**

```
available = min(MemAvailable, container memory limit) (bytes)
margin    = max(available × 0.20, 2 GiB)
budget    = available − margin
capacity  = max(budget / 1024, 1000)
```

**Example — 8 GiB RAM, 6 GiB available:**

```
margin   = max(6 GiB × 0.20, 2 GiB) = 2 GiB
budget   = 6 GiB − 2 GiB = 4 GiB
capacity = 4 GiB / 1024 ≈ 4 194 304 entries
```

On an 8 GiB node Hearth can hold ~4 M hot entries. At a realistic 500 bytes/entry
this consumes ~2 GiB of RSS, leaving the reserved 2 GiB for the OS page cache
that backs cold SST reads.

In a container with a memory limit of 2 GiB or less, the margin takes the whole
limit and the hot tier holds 1 000 entries. Records are of different sizes, so a
larger number is safe only if you know yours: set `hot_tier_capacity` yourself, and
leave room for `block_cache_bytes` (256 MiB by default) and the write buffers.

You can override auto-sizing by setting `hot_tier_capacity` explicitly in
`hearth.yaml`:

```yaml
storage:
  hot_tier_capacity: 500000   # explicit override; leave the key out to auto-size
```

## Allocator

The Linux and macOS binaries allocate through jemalloc. The Windows binary uses
the system allocator.

glibc's malloc keeps the memory a program frees in its arenas. Under sustained
load, the pages that live objects pinned there made Hearth's resident memory
creep for hours while its live data stayed bounded, and `malloc_trim` could not
give those pages back (#445). jemalloc packs allocations by size class, and a
background thread returns freed pages to the system a few seconds after they
are freed. So resident memory follows the live data more closely, also after
a load peak.

jemalloc divides its memory into arenas. Each arena has its own records and its
own free pages that wait to go back to the system, and it keeps the address space
that it has used once (address space alone uses no memory). Hearth uses one arena
for each core, plus one for very large blocks. jemalloc's default is four for each
core.

jemalloc counts the cores of the machine that Hearth may run on. It does not see a
CPU quota, for example `cpus` in Docker Compose or a CPU limit in Kubernetes. If
Hearth has a small quota on a machine with many cores, set the number yourself:
`_RJEM_MALLOC_CONF=narenas:2`. To get jemalloc's default back, set
`_RJEM_MALLOC_CONF=narenas_ratio:4`.

### glibc arenas (Linux)

glibc still serves the C libraries that Hearth links, such as zstd. glibc keeps
the memory a thread frees in that thread's allocator arena, and by default it
creates up to 8 arenas per core. Before jemalloc, this made a 2-vCPU Hearth
hold about 3.1 GB of memory for about 0.6 GB of live data under steady load.

Hearth therefore caps glibc at one arena per core, with a minimum of two,
before it starts any thread. The startup log shows the cap
(`glibc malloc arenas capped arenas=2`).

To choose your own limit, set `MALLOC_ARENA_MAX` (or the
`glibc.malloc.arena_max` tunable in `GLIBC_TUNABLES`) in Hearth's environment.
Hearth then leaves glibc's allocator alone and logs that it did so. These
settings do not change jemalloc.

## Working-set vs dataset size

### Datasets that fit in hot tier

When the active working set fits within hot tier capacity, all reads are
lock-free, epoch-pinned `EpochCell` loads. A p99 under 10 µs is the **design target** for a single-realm
deployment with ≤ 1 M active sessions on a node with ≥ 4 GiB RAM — it is not a published
measurement. The CI gate for this path admits up to 100 µs p99, and no p99 read figure has been
cleared for publication; the measured p50 for a hot-tier session lookup is 0.118 µs, engine plane
([July 2026 figures](https://github.com/hearth-auth/hearth/blob/3981837a75422969959d23b4324c81a61e0efc2f/docs/perf/PUBLISHED_FIGURES.md) L2).

### Datasets that exceed hot tier but fit in RAM

Entries evicted from the hot tier via the clock-sweep algorithm fall through to
the memtable (a lock-free `SkipMap`). The memtable is bounded by
`storage.memtable_flush_bytes` (default 64 MiB); entries beyond that threshold
are flushed to SST files.

At this scale, p99 climbs to 50–200 µs depending on memtable size.

### Datasets ≥ 10× RAM (single node)

When the on-disk dataset is an order of magnitude larger than physical RAM, the
OS page cache becomes the primary performance lever. SST files are mapped with
`memmap2`, without `MAP_POPULATE`, and served by the kernel page cache.

**Memory-mapping assumptions:**

- SST files are mapped read-only at engine open time. The OS pages in blocks on
  demand; the first read to a cold block incurs a page fault (1–5 ms on NVMe
  SSD, 50–200 µs on optane/PCIe 5.0).
- After the first access, the block lives in the page cache until evicted by
  memory pressure (`vm.swappiness`, `vfs_cache_pressure`).
- Hearth does not pin pages or call `madvise(MADV_WILLNEED)` — the OS LRU
  determines what stays hot.

**Expected degradation curve:**

| Hot-tier hit rate | Median p50 | p99 |
|-------------------|-----------|-----|
| > 90% (typical warm-up) | < 5 µs | < 10 µs |
| 70–90% | < 20 µs | < 100 µs |
| 50–70% | < 50 µs | < 500 µs |
| < 50% (working set >> hot tier) | < 100 µs | 1–5 ms |

These figures assume NVMe storage. Spinning disk will shift p99 by 1–2 orders
of magnitude on cold-page faults.

### Single-node sizing reference (10× dataset)

The table below gives conservative RAM recommendations for operating a single
Hearth node where the total on-disk dataset is approximately 10× physical RAM.
"Active sessions" refers to sessions accessed at least once in the past hour.

#### Measured: 1 M and 10 M users (v4.12.2 and v4.12.4, #647)

These rows come from the #647 AWS rounds: 2 vCPU servers, EBS gp3, HTTPS load from two
separate hosts. The 1 M row is round B of 2026-11-17 on v4.12.2
([report](https://github.com/hearth-auth/hearth/blob/main/docs/perf/2026-11-17-aws-647-v4.12.2.md), 10 realms of 100 K). The 10 M row is round C
of 2026-11-21 on v4.12.4 ([report](https://github.com/hearth-auth/hearth/blob/main/docs/perf/2026-11-21-aws-647-v4.12.4.md), one realm). The
store was not 10× RAM in these runs.

| Total users | Server (RAM) | Store on disk | Peak RSS in the load steps | Peak RSS at start | Hot-tier entries (used / auto capacity) | `GET /admin/users/{id}` p99 at 2,000/s |
|---|---|---|---|---|---|---|
| 1 M | c7i.large (3.7 GiB) | 1.7 GiB | 2.6 GiB (69 %) | 2.7 GiB (72 %) | 113 K–160 K / not recorded | 0.9 ms (HTTPS, end to end) |
| 10 M | r7i.large (15.3 GiB) | 17.3 GiB | 3.4 GiB (22 %) | 2.0 GiB (13 %) | 53 K / 12.4 M | 0.8 ms (HTTPS, end to end) |

- **1 M users:** 4 GiB of RAM is enough.
- **10 M users:** 16 GiB of RAM is enough. The peak RSS was in the backup step, where the backup
  reads every SST. A start after `kill -9` took 0.4 s, and RSS stayed at 2.0 GiB or less in the
  120 s after it. On v4.12.2, that start took 116 s and reached 96 % of RAM (#888, fixed in
  v4.12.3).
- RSS includes the file pages of the memory-mapped SSTs. The hot tier costs 258–281 bytes per
  entry, by Hearth's own count (`hearth_storage_hot_tier_bytes`).
- The p99 column is a full HTTPS request, not an engine read. The engine-level warm read was
  not measured at these sizes.

#### Extrapolated: 100 K, 100 M and 1 B users

| Total users | Active sessions | Recommended RAM | Expected hot-tier entries | p99 read (warm) |
|-------------|-----------------|-----------------|--------------------------|-----------------|
| 100 K | 10 K | 1 GiB | 750 K (auto) → all fit | < 10 µs |
| 100 M | 2 M | 32 GiB | 25 M (auto) → 2 M active ≈ 8% of hot | < 200 µs |
| 1 B | 10 M | 128 GiB | 100 M (auto) → 10 M active ≈ 10% of hot | < 500 µs |

> **Note**: "active sessions" at 10% of total users is a common identity-server
> workload profile. Skewed access distributions (Zipf) will outperform these
> estimates; uniform random access will approach the worst-case column.

> **Nothing in this table has been measured.** The largest corpus this project has measured is
> **10,000,000 users** (the measured rows above). The 100 M and 1 B rows — including their
> `p99 read (warm)` column — are extrapolations from the measured per-user RAM slope
> (100 B/user) and per-user disk slope (1,195.6 B/user, [July 2026 figures](https://github.com/hearth-auth/hearth/blob/3981837a75422969959d23b4324c81a61e0efc2f/docs/perf/PUBLISHED_FIGURES.md) §3.1), not observations.
> At 10 M users, the measured disk use was about 1,860 B/user. Size from these rows if you have
> nothing better, but do not cite them as results, and re-measure with `make bench-gate` before
> committing to hardware at those scales.

## Tuning checklist for large datasets

1. **Let auto-sizing run first.** The `auto_size` heuristic is calibrated for
   identity workloads. Override only after measuring with `make bench-gate`.

2. **Reserve page cache headroom.** On Linux, `vm.swappiness=10` and
   `vm.vfs_cache_pressure=50` reduce page cache eviction under memory pressure,
   keeping cold SST blocks warm longer.

3. **Pin hot-tier to huge pages (advanced).** For deployments with > 10 M hot
   entries, huge-page backing for the `HashMap` allocation reduces TLB pressure.
   This requires `madvise(MADV_HUGEPAGE)` patched into `HotTier::new`; file a
   feature request if needed.

4. **Monitor hot-tier hit rate.** Hearth counts every storage read in the
   `hearth_storage_get_total` Prometheus counter, labelled by the tier that
   answered it: `outcome="hot_hit"`, `"memtable_hit"`, `"sst_hit"` or `"miss"`.
   The hot-tier hit rate is
   `sum(rate(hearth_storage_get_total{outcome="hot_hit"}[5m])) / sum(rate(hearth_storage_get_total[5m]))`.
   A hit rate below 70% suggests the hot-tier capacity is undersized for the
   active working set.

5. **Run the demotion benchmark.** `PROTOC=protoc cargo bench --bench demotion_latency`
   measures pre/post-demotion p99 on your hardware and validates the 500 µs
   ceiling from `docs/guides/storage-sizing.md`.

## Benchmark data reference

All latency claims in this guide are derived from the CI gate assertions in:

- `benches/storage_gate.rs` — absolute p50/p99 thresholds for hot-tier, session,
  and user lookup paths
- `benches/point_lookup.rs` — cold SST point-lookup p99 gate at 10k / 100k / 500k
  users; validates bloom-filter scale factor (< 20× across realm sizes)
- `benches/demotion_latency.rs` — three-phase demotion cycle p99 assertion
  (`demotion_cycle/pre_demotion_read`, `demotion_cycle/post_demotion_read`)
- `benches/tiered_storage.rs` — Criterion throughput benchmarks for hot/cold
  promotion and memory footprint

Run on your target hardware:

```sh
# Absolute threshold gates (fails CI if thresholds are exceeded)
make bench-gate

# Full Criterion suite with HTML reports
PROTOC=protoc cargo bench

# Individual demotion scenario
PROTOC=protoc cargo bench --bench demotion_latency

# Compare against a saved main baseline (regression detection)
PROTOC=protoc cargo bench --bench storage_gate -- --baseline main
bash scripts/check-bench-regression.sh 5
```

HTML reports are written to `target/criterion/` after a full bench run.

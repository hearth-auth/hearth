# Live stress test

Pushes one production-mode Hearth server on real, small hardware until it
fails, and records how it fails. It complements the in-repo load test
(`loadtest/`), which runs against `--dev` on one machine.

| Part | What it is |
|---|---|
| `gen-config.sh` | Secrets, CA and HTTPS leaf, `hearth.yaml` for one production node |
| `k6/lib.js` | Sign-in through the hosted login form + authorization code + PKCE; admin helpers |
| `k6/realms.js` | The realms of a run with several (`REALMS`), and how VUs and imported users spread over them (`k6/test_realms.mjs` tests it) |
| `k6/prepare.js` | Bulk-imports users |
| `k6/stress.js` | One open-loop ramp of one journey (or a mix) |
| `k6/schedule.js` | The ramp's steps: `start + i * step`, or a list of rates (`RATES_PM`); `k6/test_schedule.mjs` tests it |
| `k6/ids.js` | Lists the first `IDS_COUNT` user ids through the admin API (the #913 cold read's working sets; for a cursor-paged API), or with `IDS_CHECK` looks each id of a file up through it (the #913 seed's usable check) |
| `k6/products/` | One adapter per product (`PRODUCT`, default `hearth`): endpoints, login page steps, admin API. The same journeys run against other identity servers for the same-hardware comparison (#913, `loadtest/compare/`); `k6/test_products.mjs` tests them |
| `k6/verify.js` | Checks every user a `create_user` ramp saw acknowledged still exists |
| `sampler.sh` | Runs on the server: Hearth CPU, RSS, free memory, disk writes, once a second |
| `analyze.py` | Per-step table and knees from k6's CSV and the sampler (`test_analyze.py` tests it) |
| `cloud.sh` | Orchestration on DigitalOcean or AWS: `up`, `deploy`, `import`, `ramp`, `restart`, `verify`, `down` |
| `provider-aws.sh` | The AWS EC2 versions of `cloud.sh`'s provider commands (`PROVIDER=aws`); each instance's hard lifetime (`test_lifetime.sh` tests it), data volumes and snapshots (#913) |
| `round.sh` | One round from a plan file: setup, then ramps and soaks, each from a restored store; always `down` at the end |
| `plans/` | Plan files for `round.sh`; each published report names its plan |
| `aws-iam.sh`, `aws-policy.json` | Create and delete the scoped IAM user and the local `hearth-stress` profile (`test_aws_policy.py` checks the policy can tag each resource the scripts create, and its size) |
| `remote/` | Scripts that run on the server: observer, `kill -9`, profiler, `malloc-info.sh` (glibc heap snapshot through gdb); on a generator, `launch.sh` (one k6 job) and `env.sh`, which reads `generator.env` as data, never as shell code (`test_env.sh` tests both) |
| `login-flood.sh`, `flood.py` | One host: refresh, introspect and userinfo during a login flood, graded against the login-overload budgets (`test_analyze.py` tests `flood.py`; "Login flood" below) |
| `ramps.py` | Per-step table for each journey type, with server CPU and generator CPU |
| `memory.py` | Server memory over a soak: RSS, RssAnon and RssFile at fixed minutes, storage gauges, glibc heap, and the flatness test (`test_memory.py` tests it) |
| `restore-drill.sh`, `restore_drill.py` | The weekly restore drill: seed, back up, restore, compare, time (`test_restore_drill.py` tests the comparison) |

## What "production mode" means here

No `--dev`, no `dev-endpoints` (`deploy` checks that `POST /admin/bootstrap`
answers `404`), fsync on, TLS on, a real KEK and master key. Users sign in the
way a browser app does; Hearth has no password grant. The realm admin is a
`seed_users` entry with `realm.admin`.

Changed from the defaults, because one generator on one IP address would
otherwise measure the limiters, not the server (all limiters stay on):

| Key | Default | Here |
|---|---|---|
| `security.rate_limiting.token_per_minute` (per realm and client) | 200 | 100,000,000 |
| `security.rate_limiting.admin_per_minute` | 100 | 100,000,000 |
| `security.request_shaper.ip_rps` / `realm_rps` | 100 / 1,000 | 1,000,000 |
| `operational.max_connections` / `max_connections_per_ip` | 1,024 / 64 | 20,000 |
| `token.access_token_ttl` | 15 min | 1 h (the maximum) |

The `api` client is declared with `access_token_authorization: introspection`
and a secret in `hearth.yaml`. Hearth checks that secret with Argon2id once
after each start and then remembers it in memory, so introspection does not
pay for the hash on each call.

## Journeys

| Journey | Requests | Notes |
|---|---|---|
| `introspect` | `POST /realms/stress/introspect` | resource server checks a user token |
| `client_credentials` | `POST /realms/stress/token` (`client_credentials`) | the `api` client gets a token; one new grant per journey |
| `userinfo` | `GET /realms/stress/userinfo` | |
| `refresh` | `POST /realms/stress/token` (`refresh_token`) | rotation: each VU owns one chain |
| `login` | login page, form post, authorize, code exchange | one Argon2id check; latency = sum of the 4 |
| `admin_lookup` | `GET /admin/users/{id}` | |
| `create_user` | `POST /admin/users` | one durable write; logs `ACK <id>` for `verify.js` |
| `mix` | weighted: `refresh:65,login:15,userinfo:15,admin_lookup:5` | override with `MIX` |
| `login-flood` | `login` at twice its sustained rate, `refresh`, `introspect` and `userinfo` at half theirs | rates from `SUSTAINED`; one k6 scenario per journey; `login-flood.sh` runs it |

## Method

- **Open loop.** k6's `ramping-arrival-rate` starts journeys on schedule, whether
  or not earlier ones finished, so a slow server cannot slow the offered load
  down. When every VU is busy, k6 drops the journey and counts it
  (`dropped`).
- **Steps.** Each step ramps for 5 s, then holds for `hold_s`. Only hold
  seconds are measured. The rates are `start + i * step`, or, with `RATES_PM` (#913's
  doubling ladders), a list of total journeys per minute (`k6/schedule.js`, tested by
  `k6/test_schedule.mjs`); such a ramp also opens k6's REST API on the generator
  (`localhost:6565`), from which `loadtest/compare/aws/compare.sh` stops a ramp at its
  first failing step.
- **Knees.** Latency knee: p99 over the journey's budget. Error knee: more
  than 1% failed. Collapse: more than 50% failed or the process is gone.
  Sustained: the highest offered rate with ≤ 1% errors, p99 within budget and
  ≤ 1% dropped. A VU that sees more than 50% failures in its last 200
  journeys aborts the ramp.
- **Durability.** `cloud.sh ramp <name> create_user … <kill_at_s>` sends
  `kill -9` to Hearth mid-ramp; `cloud.sh restart` and `cloud.sh verify
  <name>` then check every acknowledged user.

## Running it

```bash
# The shipped image (production build). deploy refuses an image without a revision.
docker build -t hearth-stress:local --build-arg BUILD_REVISION=$(git rev-parse HEAD) .
loadtest/live/cloud.sh up                     # SSH key, firewall, 2 Droplets
loadtest/live/cloud.sh deploy
loadtest/live/cloud.sh ramp intro-1 introspect 250 250 16 30
loadtest/live/cloud.sh down                   # always: deletes every resource of the run
```

### On AWS EC2

`PROVIDER=aws loadtest/live/cloud.sh up` creates the run on EC2 instead
(`provider-aws.sh`: c7i.large server, c7i.xlarge generators, gp3 disks, one
availability zone). Later commands read the provider from the run. It needs
an AWS CLI profile (default `hearth-stress`) for an IAM user with EC2 rights
on resources tagged `hearth-stress` in one region only; it refuses the
account root. Each instance terminates itself after `AWS_MAX_MINUTES` (240) in
case `down` never runs: it launches with `--instance-initiated-shutdown-behavior terminate` and
schedules its own shutdown at first boot (`test_lifetime.sh` checks both). `SERVER_MAX_MINUTES`
and `GENERATOR_MAX_MINUTES` set it per instance; `AWS_MAX_HOURS` still works (times 60). A
round that takes longer than 4 hours (round C took 5.3 h) must raise it. `SERVER_SIZE` and `GENERATOR_SIZE` may also be c7i.2xlarge, r7i.large
(2 vCPU, 16 GiB, for 10M users) or t3.medium (2 vCPU, 4 GiB, about half the price of c7i.large). Use t3.medium for long memory
soaks, not for latency: it starts in unlimited mode, so it never loses CPU when its credits run
out, but its CPUs are older and slower.

Results land in `loadtest/live/results/<run>/<name>/` (`report.md`,
`report.json`, raw k6 CSV, sampler CSV, server log tail). Secrets live in
`loadtest/live/.build/<run>/`. Both directories are git-ignored.

## Round 2 additions

- **Several generators.** `GENERATORS=2` (default) splits every ramp's rate evenly; each
  generator waits after its setup until a shared `START_AT`, so the ramps start together.
  `analyze.py` adds the generators' results up.
- **The run lives on the Droplets.** Each ramp, observer, `kill -9` and profile is a
  `systemd-run` unit (`remote/`). A lost local session loses nothing: run
  `cloud.sh collect <name>` to wait for the end and fetch the results.
- **More observation.** `observe.sh` adds `/metrics` every 5 s (`metrics-scrape.sh`) and
  `iostat` to the sampler. `PROFILE_AT`/`PROFILE_S` schedule `profile.sh` (perf + offcputime);
  it needs a binary with symbols (build with `CARGO_PROFILE_RELEASE_STRIP=none`
  and `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`, and without the Dockerfile's `strip`).
- **A second server.** `add-server <size>` and `move-store` copy the store to another size of
  Droplet over the private network, so a large store is filled once.
- **`fill`** creates users through `POST /admin/users`; `import` (bulk) was faster in the
  cloud (1,479 users/s against 800/s).
- **`allow-ssh-here`** moves the SSH firewall rule to this machine's current address.

## Running a round (agents: start here)

A round is one setup (servers up, 1M users imported) and then a plan of ramps and
soaks on the same servers. A round on AWS takes 2–3 hours and costs a few dollars.

1. **Build the image** of the commit under test. `deploy` refuses an image without a revision label.
   ```bash
   docker build -t hearth-stress:<tag> --build-arg BUILD_REVISION=$(git rev-parse HEAD) .
   ```
2. **Create the AWS identity.** The owner runs `aws login` (an admin session). Right after it, run
   `loadtest/live/aws-iam.sh up`. The admin session can expire within minutes.
3. **Write a plan.** Start from the newest file in `plans/`. Besides `ramp` and `soak`, a plan
   can time a restart (`restart`), a `kill -9` under load with a check for lost writes
   (`crash`), a backup under load (`backup`) and the restore drill (`drill`). The header of
   `round.sh` gives their arguments. A `drill` line replaces the server's data: put it last.
   With 10M users, set `USERS=10000000` and give the server a larger disk, for example
   `AWS_DISK_GB=150`: the store, its copy, a backup archive and the drill's store each take
   about 12 GB at 10M. For several realms, set `REALMS` (see "Several realms").
4. **Start the round detached.** It runs for hours, and the agent's background-task monitor can
   kill a long background command:
   ```bash
   scripts/run-detached.sh run stress-round -- env SETUP=1 IMAGE=hearth-stress:<tag> \
     PLAN_FILE=loadtest/live/plans/<plan>.txt loadtest/live/round.sh
   ```
   `round.sh` runs `cloud.sh down` at the end, also after a failure. Each instance also stops
   itself after `AWS_MAX_MINUTES` (default 240): set `AWS_MAX_MINUTES` (or `AWS_MAX_HOURS`)
   above the round's length, with an hour to spare.
5. **Analyse** the results in `results/<run>/`:
   ```bash
   python3 loadtest/live/ramps.py results/<run>/<name> ...   # per-step table per journey type
   python3 loadtest/live/memory.py results/<run>/<soak>     # memory over a soak; see below
   ```
6. **Clean up.** Check that `cloud.sh down` printed an empty "left over" list. Then, with an
   admin session, run `loadtest/live/aws-iam.sh down`.
7. **Publish** the results as one file, `docs/perf/<date>-<server>.md` (see "Report format").

## Several realms (#647 round B)

`REALMS=<N>` (default 1) spreads a run over N realms. `round.sh` and `cloud.sh deploy` pass it
to `gen-config.sh`; later commands read it from the bundle's `generator.env`. With `REALMS=1`
(or unset) every file and request is the same as before the setting existed
(`test_gen_config.sh` compares the bundle byte for byte).

- **Config.** `gen-config.sh` declares the realms `stress`, `stress2` … `stress<N>`. Each has
  the same `app` and `api` clients and the same seed users (the admin and `LOGIN_USERS`), so
  the first start seeds N × (`LOGIN_USERS` + 1) users; `deploy` waits for all of them.
- **Generator settings.** `generator.env` keeps realm 1 in the old variables and adds
  `STRESS_REALMS=<N>` and, for realm k ≥ 2, `STRESS_REALM_<k>`, `STRESS_APP_CLIENT_ID_<k>`,
  `STRESS_API_CLIENT_ID_<k>` (UUID v5 of `<realm>/<key>`) and `STRESS_API_SECRET_<k>`.
- **Users.** `cloud.sh import <from> <to>` splits the range evenly over the realms in
  contiguous blocks: with `USERS=1000000` and `REALMS=10`, realm 1 gets `bulk00000000` …
  `bulk00099999`, realm 2 `bulk00100000` … `bulk00199999`, and so on. A batch never crosses a
  realm. `fill` writes into realm 1 only.
- **Load.** Each k6 VU works in one realm for every journey: VU v in realm (v − 1) mod N, so each
  realm gets `VUS`/N of the VUs. The VU's refresh chain, sign-ins, admin token, admin lookups,
  introspection client and created users are all in its realm. `setup()` splits the token pool
  (`POOL`) and `ADMIN_IDS` evenly over the realms. With N > 1, each request is tagged
  `realm=<name>`.
- **Durability check.** `create_user` logs `ACK <id> <realm number>`; `verify.js` looks each user
  up in its realm.

The plan for round B is `plans/647-round-b-c7i-large-10x100k.txt`.

## Steady-state memory test (weekly, #445)

The memory soaks below take a day and AWS servers. The steady-state memory test answers the same
question in about 5.5 hours on a GitHub-hosted runner, which costs nothing for a public repository.
`.github/workflows/steady-memory.yml` runs it every Sunday and on demand, on the commit it checks
out. `steady-memory.sh <hearth binary> <out dir>` runs it on any Linux host with passwordless sudo.

- **One host.** The server and k6 share the runner. The server is a release build without
  `dev-endpoints`, in production mode, with TLS on 127.0.0.1 and the config from `gen-config.sh`.
- **Small limits and short lifetimes.** Every cache reaches its limit, and the cleanup sweep
  deletes rows as fast as the load creates them, before the measurement starts:

  | Setting | Value |
  |---------|-------|
  | `storage.hot_tier_capacity` | 20,000 entries |
  | `storage.block_cache_bytes` | 32 MiB |
  | `storage.memtable_flush_bytes` | 8 MiB |
  | `storage.compaction.interval_secs` | 600 |
  | `token.claims_cache_max` | 2,048 entries |
  | access token, refresh token and session lifetimes | 5 min, 10 min, 10 min |

  The sweep deletes an expired session 1 hour after it expires (`SESSION_DELETE_GRACE_MICROS`, fixed
  in the code), so the stored sessions level off after about 75 minutes.

  The token claims cache removes expired claims only when it is full. The `userinfo` journeys
  validate about 17 new access tokens a second, so about 5,000 are valid at one time, and a
  2,048-entry cache stays full of valid claims. With the default 65,536 entries, the cache
  filled with expired claims for about an hour (about 100 MiB), then removed them within a few
  minutes. This 62-minute cycle failed the judgement of run 39621109569, and heap-profile run
  39703430574 found its cause.
- **The load is the soak's:** k6 `mix` (refresh 65, login 15, userinfo 15, admin lookup 5) at 120
  journeys/s, 500 VUs, `CHAIN_REFRESHES=20 PRESENT=chain`, 1,000 login users, for 300 minutes.
- **Four stalls before the measurement.** The script stops the server for 5 seconds at minutes
  20, 30, 40 and 50 of the load (`STALL_AT_MIN`). After a stall the server starts more threads
  for the requests that waited. The threads stay, and each has its own allocator cache (about
  0.17 MiB), so the live heap rises in one step. A step of 2.5 MiB in the middle of the window is
  above the mark, so one short stall of the runner there looks like a leak. That is the probable
  cause of the FAIL of run 52098416313 (+3.6 B/journey; the same code had +0.4 the day before).
  Two local servers under this load, stopped with SIGSTOP one stall after the other, show the
  step and its end:

  | Server | Stall | Threads | Live heap |
  |--------|-------|---------|-----------|
  | 1 | 0.3 s | 48 → 66 | +4 MiB |
  | 1 | 1 s | 66 → 66 | no step |
  | 1 | 2 s | 66 → 87 | +8 MiB |
  | 1 | 2 s | 87 → 93 | no step |
  | 2 | 2 s | 57 → 126 | +17 MiB |
  | 2 | 2 s, three times | 126 → 126 | no step |
  | 2 | 5 s | 126 → 126 | no step |
  | 2 | 5 s | 126 → 195 | +15 MiB |
  | 2 | 10 s | 195 → 202 | +4 MiB |

  So a stall adds threads only when more requests wait than before, and one stall does not always
  reach the top. The four long stalls make a further step from a short one unlikely, not
  impossible. `stall_threads.py <hearth binary>` shows the step in two minutes, without k6.
  The hard limit is 1,024 blocking threads (`MAX_BLOCKING_THREADS`), about 180 MiB.
- **The judgement** (`steady_heap.py`, tested by `test_steady_heap.py`) uses jemalloc's figures
  (`hearth_allocator_*_bytes`), not RSS:
  1. **Steady state:** the first scrape after minute 80 where the hot tier holds 95 % of its
     limit and evicted entries in the 10 minutes before, and the block cache holds 90 % of its
     limit or grew less than 1 MiB in those 10 minutes. None by minute 120: INCONCLUSIVE.
  2. **Window:** the 180 minutes from there, in 10-minute bins.
  3. **Two values:** the *unexplained live heap* (`allocated` minus the heap that the storage
     gauges report: hot tier, block cache, SST readers, memtables) and the *allocator overhead*
     (`resident` minus `allocated`). A least-squares line through the bin means gives each
     slope and its 95 % bound (Student's t), per journey.
     The output also has a row for each 10 minutes of the load with every part of the heap, so
     that the log alone shows whether a FAIL is a steady growth, a step or a wave.
     "Of it thread caches" is the part of the unexplained live heap that jemalloc keeps free for
     each thread (`hearth_allocator_tcache_bytes`).
  4. **Mark:** each slope is below 3 bytes per journey (about 1.2 MiB/h at 120 journeys/s), the
     same limit as the in-process gate `tests/journey_heap.rs`.
  5. **Budget:** no bin is more than 24 % above the mean of the window's first 30 minutes. The
     budget catches a jump that the slope misses. It is a percentage of the start, not a fixed
     size, so it follows the test's config. It was 30 % before the four stalls, which
     raise the start of the live heap by 8 to 19 %. With 24 %, the rise in MiB that it allows is
     not larger than before.
  6. **Verdicts:** PASS when both values are below the mark and within the budget; FAIL when
     one is not; INCONCLUSIVE when there is no steady state or the window is incomplete;
     INVALID when fewer than 99 % of the journeys succeed or the rate is below 95 % of the
     target. Every verdict except PASS fails the workflow.

  The 95 % bound of each slope is printed, but it does not block a PASS. Each Argon2 hash
  allocates 19 MiB for a short time, so the bin means vary by about 1.5 MiB (live heap) and
  2.5 MiB (overhead). In run 39792335457, 90-minute windows of a flat heap gave bounds of +5 to
  +13 B/journey, above the mark. A 180-minute window cuts the bound width to about one third.
- **What a PASS does not show:** how much memory the default limits use when they are full;
  anything that runs on a daily timer (the audit prune, for example); and memory that grows with
  the number of different users, sessions or IP addresses. The test has 1,000 login users and
  one client IP, so a map keyed by user or by IP without a limit looks flat here.

The artifact `steady-memory-<run id>` holds `metrics.txt`, `sampler.csv`, `k6-summary.json`,
`server.log` and `verdict.txt`. `sampler.csv` (`sampler.sh`) gives the server's thread count, RSS
and CPU once a second.

**A heap-profile run** finds what holds the memory after a FAIL. Dispatch it with
`gh workflow run steady-memory.yml -f heap_profile=true`. It runs the same test with a
`--features heap-profile` build that keeps its symbols and unwind tables (`HEAP_PROFILE=1` for
`steady-memory.sh`):

- The server writes a jemalloc heap profile every 5 minutes (`HEAP_PROFILE_INTERVAL_SECS`) to
  `jeprof/` in the out dir. The artifact also holds the binary, `hearth`.
- The profiles name the binary by its path on the runner. jeprof finds the functions of the
  binary only when that path is the program path on its command line, so first change the path
  in the unpacked artifact:
  `sed -i "s|/home/runner/work/hearth/hearth/target/release/hearth|$PWD/hearth|" jeprof/*.heap`.
- Compare two profiles with
  `jeprof --collapsed --base=<before>.heap $PWD/hearth <after>.heap`. Each output line is one
  call stack with its change in bytes, and the names are complete: group the lines by their
  innermost `hearth::` frame. Pick the two profiles from the unexplained live heap in
  `metrics.txt`, for example the low point and the peak of a cycle. The `--text` view of
  "Heap accounting" below is less useful here: it charges most bytes to jemalloc's own frame,
  `_rjem_je_prof_backtrace`, and it removes the `<...>` parts of Rust names.
- The profiler changes the heap, so the verdict of a heap-profile run does not count. The
  workflow passes when the server wrote profiles.

## Login flood

`login-flood.sh <hearth binary> <out dir>` grades the two login-overload budgets of the
`performance-budgets` spec on one Linux host, in about 5 minutes:

- **Goodput.** Offered twice its sustained rate, the `login` journey still serves at least 90% of
  the sustained rate. A shed login (`503`) is not served.
- **Other requests.** During that flood, `refresh`, `introspect` and `userinfo`, each at half its
  own sustained rate, keep their p99 within twice their p99 without the flood. At most 1% of their
  offered requests fail. A request that k6 could not start counts as failed.

```bash
cargo build --release --bin hearth
K6=/path/to/k6 loadtest/live/login-flood.sh target/release/hearth /tmp/flood-a
```

- **Setup.** The server is a production-mode node with the config of `gen-config.sh`. `taskset` pins
  it to CPUs 0 and 1 and k6 to 2 and 3 (`SERVER_CPUS`, `K6_CPUS`). The script needs no root and no
  systemd, and it keeps the data in the out dir until it ends.
- **Sustained rates.** A short ramp per journey finds the highest step with no failed journey. Set
  `<JOURNEY>_SUSTAINED` to skip a ramp. A ramp whose last step still works gives only a lower
  bound: the report says so, and `<JOURNEY>_RAMP` sets a longer one.
- **Steps.** Each other journey runs alone, then with the flood. The flood runs alone at the end,
  and only that step grades goodput. The three journeys take turns because half of what each can
  reach adds up to more than the CPUs have. `SIDE_GROUPS=refresh+introspect+userinfo` runs them
  at the same time.
- **Two binaries.** Compare them at the same offered rates, on a host that runs nothing else:
  `env $(cat /tmp/flood-a/rates.env) loadtest/live/login-flood.sh <other binary> /tmp/flood-b`.
- **Not graded.** A budget gets no verdict when its journey failed without the flood too, or when
  something other than the KDF gate refused a login, such as a per-IP or a per-account limit.
- **Result.** `report.md` has the verdicts, the served rate, the p50 and p99 and the server CPU of
  each step. The exit status is 0 when both budgets are met, 1 when not, and 2 when the test could
  not run.

## Restore drill (weekly, #651)

`.github/workflows/restore-drill.yml` runs `restore-drill.sh <hearth binary> <out dir>` every
Wednesday and on demand. It needs the same host as the steady-state memory test: Linux,
passwordless sudo, no `/opt/hearth` and no `/var/lib/hearth`.

- **The server** is a release build without `dev-endpoints`, with the config from
  `gen-config.sh` and 3 seed users with a password.
- **The steps:** import 1,000,000 users (`USERS`) through `POST /admin/users/import`, create known
  data through the admin API, back up with `POST /admin/backup`, `hearth backup verify` and
  `hearth backup sign`, stop the server, restore into an empty data directory with
  `hearth backup restore`, and start the server on it with the same config.
- **The comparison** (`restore_drill.py`, tested by `test_restore_drill.py`) takes a snapshot of
  each server and fails on any difference. `docs/guides/backup.md`, "Restore drill", lists the
  checks.
- **The out dir** (the artifact `restore-drill-<run id>`) holds `summary.md` (also the job
  summary), `timings.json`, `findings.json`, the two snapshots, the two server logs and the output
  of each `hearth backup` command. The archive, the keys and the passwords stay in a private
  temporary directory that the drill deletes.

## Cluster learner round (cluster-membership-changes 4.4)

`STRESS_RUN=<id> cluster-learner.sh all` adds a learner to a 3-voter cluster whose store holds
1,000,000 users, promotes it, and judges the anonymous RSS rise of the leader and the learner.
It runs on AWS (`aws-iam.sh up` first) and goes down at the end, at `STOP_USD` (2.00) or at
`DEADLINE_MIN` (165) after `up`; each instance also ends by itself after `LIFETIME_MIN` (180).
Run it detached (`scripts/run-detached.sh`).

- **The nodes:** four c7i.large and one c7i.xlarge generator, 40 GB gp3 each. The binary is the
  v4.18.0 release asset, downloaded on each node and checked against a pinned sha256 and the
  release's `SHA256SUMS`.
- **The store:** node 1 alone gets the operator account (`jepsen/scripts/seed-store.sh`) and the
  users through the bulk import (the #647 method); it settles and stops. A system-realm token
  is minted from that store, which is copied to nodes 2 and 3. `gen-cluster.sh` (tested by
  `test_gen_cluster.sh`) writes the four cluster configs; node 4 starts empty with
  `cluster.join_existing`.
- **The measurement:** `sampler.sh` on each node, `remote/members-poll.sh` on a follower, then
  `remote/learner-change.sh` there: add, promote, 300 s more. `learner_rss.py` (tested by
  `test_learner_rss.py`; its docstring has the method and the verdicts) writes `verdict.json` and
  `summary.md` into `results/<run>/learner/`, which holds addresses: the perf report must not.
- **The driver's AWS side** (launches, the cost stop, `down`) is tested with fakes by
  `test_cluster_learner.sh`. The node-side steps were rehearsed on one host with a build of
  main: `seed-store.sh` on the bundle's config, the token, a cluster formed from copies of the
  store, and the add and promote of a fourth node through `learner-change.sh`.

## Memory soaks (#445)

A memory soak answers one question: does Hearth's memory stop growing once its caches are full?
Run it with these settings, on top of the round's:

| Setting | Value | Why |
|---------|-------|-----|
| `GENERATORS`, `VUS` | `1`, `500` | k6 holds about 3.4 GB at 1,000 VUs; 500 VUs fit a 4 GiB generator and are far more than 120 journeys/s need |
| `SESSION_TTL`, `REFRESH_TOKEN_TTL` | `1h`, `1h` | expired rows become deletable within the run, so the stored data can level off |
| `K6_ENV` | `"CHAIN_REFRESHES=20 PRESENT=chain"` | each VU signs in again after 20 refreshes (new token families all the time), and userinfo presents the VU's newest token (the token cache fills) |
| `SERVER_RUST_LOG` | `info,hearth::storage::heap=debug` | the log shows each return of free heap to the system |
| `HOT_TIER_CAPACITY`, `BLOCK_CACHE_BYTES` | e.g. `20000`, `33554432` | optional: small caches fill in the first half hour. Leave them unset for a run with the default caches |
| `CLAIMS_CACHE_MAX` | e.g. `4096` | optional: `token.claims_cache_max`. Before #477, a full 65,536-entry token claims cache used all CPU on a server that validated ~40 new tokens a second (the fast soak at 240 journeys/s, from about minute 35); a smaller cap kept such a soak running on builds without #477 |

The sampler records RssAnon (heap and other private memory, the part a leak grows) and RssFile
(the mapped SST files, which the kernel drops when it needs the memory). Total RSS mixes the two,
so do not judge a soak by it.

**The flatness test** (`memory.py`, fixed before the runs of 2026-10-12):

- The *floor* is the lowest RssAnon between two memtable flushes. It comes just after a flush,
  when the memtable is empty and the freed heap was just returned to the system.
- The stored data still grows during a run: no sweep deletes audit events before they are a day
  old. The SST readers hold a block index and a Bloom filter for every file, so their heap grows
  with the data. `hearth_storage_sst_reader_bytes` reports it, and the test subtracts it from the
  floor.
- The test also subtracts the caches' memory: `hearth_storage_hot_tier_bytes` (the hot tier's
  tables, keys and values) and `hearth_storage_block_cache_bytes` (the block cache's charged
  bytes). Each cache stops at its capacity, but the default hot tier does not fill in a day. On
  a 4 GiB server it sizes itself to about 1.36 million entries. In the v4.2.4 run with the
  default caches (2026-10-17) it held about 150,000 entries after 2 hours and still gained about
  4,000 an hour at 24 hours. A cache that fills is not a leak, but without the gauges the test
  counts it as one. This rule was fixed on 2026-10-18, after that run and before the next one. A
  run without the cache gauges subtracts the SST readers only, so earlier verdicts do not change.
- Both 24-hour runs with the default caches had one late step in the floor: about 20 MiB at hour
  18.6 on v4.2.4, and a similar step at hour 19.9 on v4.3.0 (2026-10-19). The cache gauges do
  not hold it. In the v4.3.0 run the hot tier's tables grew in hours 4 to 9, and its gauge did
  not move at the step. The cause of the step is not known (#445).
- After the warm-up (`--warmup-min`, 120), the test fits a line to the bin means
  (`--bin-min`, 60) of floor minus SST reader heap minus caches. The 95 % upper bound of its
  slope uses Student's t over the bin means, because one-second samples are not independent.
- **PASS** when that upper bound is below `--max-slope` (2 MiB/h). Two 12-hour runs must pass:
  one with small caches, one with the default caches.

For a 4-hour soak, use `--warmup-min 60 --bin-min 30`.

### Heap accounting

The flatness test says whether memory grows; heaptrack says what holds it. `HEAPTRACK=1` runs
each plan line's Hearth under heaptrack (setup and the import run without it) and ends each
soak with `kill -9`. The trace's "leaked" memory is then the live heap at that moment, by call
site, and `round.sh` fetches the trace as `heaptrack.zst`. Compare a 2-hour run with a 12-hour
run of the same plan. The #445 pair, `plans/2026-10-12-c7i-large-445-heaptrack-{2h,12h}.txt`,
is in git history at `53550749`. A call site whose live heap grows between the two runs, and is
not a capped cache or the SST readers, is a leak.

heaptrack needs a binary with symbols, and a binary that allocates through glibc's `malloc`:
heaptrack hooks only that, and the release binary allocates through jemalloc (#445).
`--cfg hearth_system_allocator` keeps the system allocator. The live heap by call site does not
depend on the allocator, but RSS does, so judge flatness on a run of the release image. Build
the image from a modified copy of the Dockerfile, outside the repository:

```bash
sed -e '/&& strip target\/release\/hearth/d' \
    -e 's/&& cargo build --release/\&\& CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="--cfg hearth_system_allocator" cargo build --release/' \
    Dockerfile > /tmp/Dockerfile.symbols
docker build -f /tmp/Dockerfile.symbols -t hearth-stress:<tag>-symbols \
  --build-arg BUILD_REVISION=$(git rev-parse HEAD) .
```

heaptrack slows every allocation, so run at 60 journeys/s on c7i.large. Read a trace with
`heaptrack_print --print-leaks 1 -s 400 heaptrack.zst` (the default `-s 5` cuts the stacks).

**jemalloc heap profiles.** heaptrack cannot run at a soak's load. A build with
`--features heap-profile` has jemalloc's own profiler, which records the call stack of a sample
of the allocations: on average one per 512 KiB allocated (`lg_prof_sample:19`). Its cost is
small, so it can run at a soak's load; this is not yet measured on Hearth. `JEPROF=1` turns it
on for each plan line:

- Hearth writes a heap profile every 15 minutes (`HEARTH_HEAP_PROFILE_INTERVAL_SECS`) to
  `/opt/hearth/out/jeprof/`.
- At the end of a soak, `round.sh` fetches the profiles as `jeprof.tar.gz`.
- Compare the last profile before a step in the floor with the first profile after it. A call
  stack whose live heap grew holds the memory of the step.

The binary needs symbols and unwind tables. Build the image outside the repository:

```bash
sed -e '/&& strip target\/release\/hearth/d' \
    -e 's/&& cargo build --release/\&\& CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-C force-unwind-tables" cargo build --release/' \
    -e 's/--bin hearth/--features heap-profile --bin hearth/' \
    Dockerfile > /tmp/Dockerfile.jeprof
docker build -f /tmp/Dockerfile.jeprof -t hearth-stress:<tag>-jeprof \
  --build-arg BUILD_REVISION=$(git rev-parse HEAD) .
```

Read two profiles with `jeprof` (Debian and Ubuntu: package `libjemalloc-dev`) and the binary
from the image: `jeprof --text --cum --base=<before>.heap hearth <after>.heap`. Use the
cumulative column: jeprof skips jemalloc's own frames only by their unprefixed names, so the
flat column puts every sample on `prof_backtrace_impl`. Judge flatness on a run of the release
image, not of this build.

## Method rules

- **Units.** k6 counts journeys. A login journey is 4 HTTP requests; the other journeys are 1.
  Give every rate per journey type (logins/s, refreshes/s, ...), and give HTTP requests/s
  separately. Never call a journey rate "requests/s".
- **Clean step:** 0 dropped journeys, errors below 0.1%, p99 below 1 s. `analyze.py`'s
  "Sustained" line allows 1% errors, so it can read higher than the clean step.
- **Same start for every run.** `round.sh` restores the post-import store copy, drops the page
  cache and restarts Hearth before each plan line.
- **A settled store copy.** After the import, Hearth still merges the search index outbox of each
  imported user, and flushes and compacts those writes: at 10M users, about one core for many
  minutes. `round.sh` takes the store copy only when no store file has changed for 60 s
  (`settle.txt` gives the wait). A copy taken earlier holds that work, and every plan line
  restored from it does the work again (#889).
- **Production build only.** `POST /admin/bootstrap` must answer `404`.
- **Generator attribution.** For fast endpoints (userinfo, admin lookup, introspect), 2 c7i.xlarge
  generators get busy near 8,000–12,000 req/s. Check the k6 CPU (`gen-sampler`) and the generator
  idle time (`vmstat`) before you call a result the server's limit. If the generators are the
  limit, report "at least X/s".
- **A/B claims** need at least 5 alternating runs of each build. One run per build is a hint, not
  a result.
- **Swap.** A run that used swap is void. Check the server's lowest MemAvailable and the
  generators' `vmstat` swap column.

## Pitfalls

- Access tokens live 1 hour at most. k6 renews each one when 10–25 % of its lifetime is left,
  by a sign-in tagged `name=renew` (not a journey; `token_renewals` in the summary). Before
  2026-10-12 it did not, and soaks longer than 1 hour showed `401`s on userinfo and admin lookup.
- k6 uses about 3.4 GB at 1,000 VUs and grows about 60 MB an hour in a soak. On a 4 GiB
  generator, use 500 VUs.
- A round started seconds after `aws-iam.sh up` failed with `InvalidClientTokenId`: IAM refuses a
  new key for some seconds. `aws-iam.sh up` now waits until the key works.
- The background SST compaction of a 1M-user store runs about 60 minutes after the start. It adds
  about 640 MiB of RSS for a few seconds and sheds some logins. Expect it in every soak.
- `hearth --version` prints the Cargo version, not the release tag. Identify a build by the
  image's revision label (`variant.txt`).
- Bash reads a script while it runs. Do not edit a running driver in place: write a new file and
  `mv` it over the old one.
- In a `while read` loop, ssh reads the loop's stdin. Read the loop from another file descriptor,
  or give ssh `< /dev/null` (`round.sh` does both).
- Do not use `pkill -f` in a remote command that contains the pattern: it kills its own shell.
- `ssh ... shutdown -h +N` on an instance replaces its self-stop time.

## Report format

One Markdown file per round, `docs/perf/<date>-<server>.md`, with no separate artifact files:

1. The build commit (on `main`) and the measurement plane (see `docs/dev/perf-framing-rule.md`).
2. The setup: server and generator types, OS, disk, data size, Argon2id parameters, KDF gate.
3. The units and the "clean" definition.
4. A summary table: the clean rate, the maximum served rate and the limit, per feature.
5. A per-step table for each ramp, as `ramps.py` prints it.
6. For a soak: rates and latency per journey type, and memory as `memory.py` prints it.
7. Admissibility: generator attribution, swap, number of runs.
8. The plan file in `plans/` and the tool commit that produced the results.


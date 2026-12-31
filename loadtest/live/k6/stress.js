// Open-loop stress ramp against one production-mode server: Hearth, or another
// product through its adapter (PRODUCT, products/index.js; #913). The
// journeys, pools and metrics below are the same for every product; the
// requests are the adapter's. The paths below are Hearth's.
//
// The generator offers a fixed arrival rate that steps up until Hearth
// fails: k6's ramping-arrival-rate executor starts each iteration on
// schedule, whether or not earlier ones have finished. A slow server
// therefore cannot slow the offered load down (no coordinated omission).
// When every VU is busy, k6 drops the iteration and counts it in
// `dropped_iterations`; the analysis reports that as load the generator
// could not deliver.
//
// One iteration is one journey:
//   introspect    POST /realms/<r>/introspect as the `api` resource server
//   client_credentials  POST /realms/<r>/token grant_type=client_credentials as
//                 the confidential `api` client (or STRESS_CC_*, realms.js)
//   userinfo      GET  /realms/<r>/userinfo with a user access token
//   refresh       POST /realms/<r>/token grant_type=refresh_token (rotation)
//   login         hosted login form + authorization code + PKCE (4 requests,
//                 one Argon2id password check)
//   admin_lookup  GET  /admin/users/<id> as the realm admin
//   create_user   POST /admin/users as the realm admin (one durable write);
//                 each acknowledged user is logged as "ACK <id>" for verify.js
//   mix           a weighted mix of the above, from MIX
//   login-flood   login at twice its sustained rate, the other journeys of
//                 SUSTAINED at half theirs, each its own k6 scenario with VUS
//                 VUs (schedule.js floodSchedule; flood.py grades it)
//
// Every iteration is tagged with its step (`step`) and whether the step was
// ramping up or holding (`phase`), so the analysis can use hold periods only.
//
// Env (besides lib.js, which reads PRODUCT): JOURNEY, START_RATE, STEP_RATE, STEPS, HOLD_S (60),
// RAMP_S (5), VUS (1000), POOL (sessions to sign in for the token pool,
// default VUS), ADMIN_IDS (user ids to sample, 1000), MIX
// ("refresh:65,login:15,userinfo:15,admin_lookup:5"), ABORT_FAIL_RATIO (0.5),
// RUN_ID (a label for created users), START_AT (epoch seconds: with several
// generators, each waits after its setup until this moment, so their ramps
// start together), CHAIN_REFRESHES (0: after this many refreshes, a VU signs
// in again and starts a new chain, so a soak keeps making new token families;
// 0 = never), PRESENT (pool: the tokens userinfo and introspect present;
// see userToken()), RATES_PM (a list of step rates per minute instead of the
// linear START_RATE + i * STEP_RATE; schedule.js, #913), ADMIN_IDS_FILE (a
// file of user ids, one per line, that admin_lookup reads in turn instead of
// the ADMIN_IDS listed in setup: the #913 cold read's working sets of 100,000
// and 1M users, which k6 shares between VUs; ids.js writes it),
// SETUP_TIMEOUT_S (3600: k6's limit on setup(), whose token pool a slow
// product signs in slowly).
//
// Several realms (STRESS_REALMS > 1, gen-config.sh REALMS): each VU works in
// one realm for all its journeys, VU v in realm (v - 1) % STRESS_REALMS
// (realms.js), so the VUs, and with them the load, spread evenly. setup()
// signs in each realm's admin, splits the token pool (POOL) and ADMIN_IDS
// evenly over the realms, and each iteration is tagged with its realm
// (`realm`). create_user logs "ACK <id> <realm number>".
//
// Tokens never expire under a run: each VU replaces a token when 10 to 25 % of
// its lifetime is left (a fraction each VU draws once), by a sign-in tagged
// name=renew. The lifetime is the token response's expires_in, for every
// product (products/common.js tokenLife). A ramp ends before its tokens get near their expiry, so this does
// not change ramps.
import { sleep } from 'k6';
import { SharedArray } from 'k6/data';
import exec from 'k6/execution';
import { Counter, Gauge, Rate, Trend } from 'k6/metrics';
import { tokenLife } from './products/common.js';
import {
  adminContext,
  adminSession,
  adminSignIn,
  apiBasic,
  ccBasic,
  env,
  hosts,
  product,
  realms,
  send,
  signIn,
  signInMany,
  TIMEOUT,
  userEmail,
} from './lib.js';
import { ackLine, share, suffix, vuRealm, vuSlot } from './realms.js';
import { floodSchedule, liveThresholds, schedule } from './schedule.js';

const JOURNEYS = [
  'introspect',
  'client_credentials',
  'userinfo',
  'refresh',
  'login',
  'admin_lookup',
  'create_user',
];
const journey = __ENV.JOURNEY;
if (!JOURNEYS.includes(journey) && !['mix', 'login-flood'].includes(journey)) {
  throw new Error(`JOURNEY must be one of ${JOURNEYS.join(', ')}, mix, login-flood`);
}

const flood = journey === 'login-flood' ? floodSchedule(__ENV) : null;
const sched = flood || schedule(__ENV);
const steps = sched.steps;
const holdS = num('HOLD_S', 60);
const rampS = num('RAMP_S', 5);
const vus = num('VUS', 1000);
// k6 numbers the VUs across scenarios, so a refresh VU may be any of them.
const allVus = flood ? vus * Object.keys(flood.scenarios).length : vus;
// Refresh needs one chain per VU; the other token journeys share 50 sessions.
const pool = num('POOL', ['refresh', 'mix', 'login-flood'].includes(__ENV.JOURNEY) ? allVus : 50);
const setupParallel = num('SETUP_PARALLEL', 4);
const adminIds = num('ADMIN_IDS', 1000);
// A flood sheds more than half of its logins by design: it never aborts.
const abortRatio = parseFloat(__ENV.ABORT_FAIL_RATIO || (flood ? '1' : '0.5'));
const runId = __ENV.RUN_ID || `${Date.now()}`;
const stepS = rampS + holdS;
const chainRefreshes = num('CHAIN_REFRESHES', 0);
const present = __ENV.PRESENT || 'pool';
if (!['pool', 'chain'].includes(present)) throw new Error('PRESENT must be pool or chain');
// Init code runs once per VU, so each VU draws its own fraction and the VUs
// do not all sign in again at the same moment.
const renewFraction = 0.1 + Math.random() * 0.15;

function num(name, dflt) {
  const raw = __ENV[name];
  if (raw === undefined || raw === '') {
    if (dflt === undefined) throw new Error(`environment variable ${name} is required`);
    return dflt;
  }
  const v = parseInt(raw, 10);
  if (!Number.isFinite(v) || v < 0) throw new Error(`${name} must be a non-negative integer`);
  return v;
}

const mix = (__ENV.MIX || 'refresh:65,login:15,userinfo:15,admin_lookup:5')
  .split(',')
  .map((p) => {
    const [name, w] = p.split(':');
    if (!JOURNEYS.includes(name)) throw new Error(`MIX names unknown journey ${name}`);
    return { name, weight: parseFloat(w) };
  });
const mixTotal = mix.reduce((s, m) => s + m.weight, 0);
const needsTokens = (j) => ['introspect', 'userinfo', 'refresh'].includes(j);
const uses = flood ? Object.keys(flood.scenarios) : journey === 'mix' ? mix.map((m) => m.name) : [journey];
for (const j of uses) if (!JOURNEYS.includes(j)) throw new Error(`SUSTAINED names unknown journey ${j}`);
const nRealms = realms.length;

// One journey's latency: the sum of its requests' durations, in ms.
const journeyMs = new Trend('journey_ms', true);
// 1 when the journey succeeded, 0 when it failed.
const journeyOk = new Rate('journey_ok');
// One per journey (one per journey_ok sample). k6's REST API shows an empty
// Rate or Trend as 0, like one of failed 0 ms journeys; this count tells the
// #913 live watcher (ladder.py live) whether a step has journeys at all.
const journeys = new Counter('journeys');
// The scenario's start (epoch seconds), set by its first iteration: the
// moment the steps count from, which is later than START_AT when setup()
// overran it. ladder.py live counts finished steps from it.
const scenarioStart = new Gauge('scenario_start_s');
// Failed journeys by class (HTTP status, or k6's transport error code).
const journeyFail = new Counter('journey_fail');
// Refresh chains restarted by a fresh sign-in after an unknown outcome.
const relogins = new Counter('refresh_relogins');
// Refresh chains restarted by a fresh sign-in after CHAIN_REFRESHES refreshes.
const rotations = new Counter('chain_rotations');
// Sign-ins that replace a token before it expires.
const renewals = new Counter('token_renewals');

// The working set of admin_lookup from ADMIN_IDS_FILE (#913 cold read), or
// null: then setup() lists ADMIN_IDS users. One realm only.
const fileIds = __ENV.ADMIN_IDS_FILE
  ? new SharedArray('admin_ids', () => open(__ENV.ADMIN_IDS_FILE).split('\n').filter((l) => l !== ''))
  : null;

function scenario(s) {
  return {
    executor: 'ramping-arrival-rate',
    startRate: s.startRate,
    timeUnit: s.timeUnit,
    preAllocatedVUs: vus,
    maxVUs: vus,
    stages: s.stages,
    gracefulStop: '15s',
  };
}

export const options = {
  hosts,
  // cloud.sh's SETUP_TIMEOUT_S (Authentik's token pool: about 44 min, #913).
  setupTimeout: `${num('SETUP_TIMEOUT_S', 3600)}s`,
  // Per-request rows go to the CSV output; keep the end-of-test summary
  // small and exact.
  summaryTrendStats: ['count', 'min', 'med', 'p(90)', 'p(99)', 'p(99.9)', 'max'],
  // A flood's scenarios carry their journey's name.
  scenarios: flood
    ? Object.fromEntries(Object.entries(flood.scenarios).map(([j, s]) => [j, scenario(s)]))
    : { stress: scenario(sched) },
};
if (__ENV.RATES_PM) options.thresholds = liveThresholds(steps);

// setup()'s data: one entry per realm, in the order of `realms`, with that
// realm's admin token, its id, its token pool and the user ids to look up.
export function setup() {
  const data = {
    realms: realms.map((r) => {
      const admin = adminSession(r);
      return {
        admin: admin.access,
        adminLife: life(admin.expiresIn),
        realmId: adminContext(admin.access).realmId,
        sessions: [],
        userIds: [],
      };
    }),
  };
  // With one realm, error messages read as they did before REALMS.
  const inRealm = (r) => (nRealms > 1 ? ` of realm ${r.name}` : '');

  if (uses.some(needsTokens)) {
    if (uses.includes('refresh') && pool < allVus) {
      throw new Error('POOL must be >= VUS: each VU owns one refresh chain (login-flood: VUS per journey)');
    }
    if (pool < nRealms) throw new Error(`POOL must be >= the number of realms (${nRealms})`);
    realms.forEach((r, ri) => {
      // Realm ri's share of the pool: at least one session per VU of the realm.
      const want = share(pool, nRealms, ri);
      const emails = [];
      for (let i = 0; i < want; i++) emails.push(userEmail((i % env.loginUsers) + 1));
      const res = signInMany(emails, env.userPassword, setupParallel, r);
      // A few users may stay shed by the KDF gate. A refresh VU without a
      // session signs in at its first iteration (counted as a relogin).
      if (res.sessions.length < Math.ceil(want * 0.9)) {
        throw new Error(`token pool${inRealm(r)}: ${res.failed} of ${want} sign-ins failed`);
      }
      data.realms[ri].sessions = res.sessions.map((s) => Object.assign(life(s.expiresIn), s));
    });
  }
  if (fileIds !== null) {
    if (nRealms > 1) throw new Error('ADMIN_IDS_FILE works with one realm only');
    if (fileIds.length === 0) throw new Error(`no user ids in ${__ENV.ADMIN_IDS_FILE}`);
  } else if (uses.includes('admin_lookup')) {
    realms.forEach((r, ri) => {
      const d = data.realms[ri];
      const want = share(adminIds, nRealms, ri);
      const a = { token: d.admin, realmId: d.realmId };
      let cursor = null;
      while (d.userIds.length < want) {
        const res = send(product.listUsers(env, r, a, cursor), { tags: { phase: 'setup' } });
        if (res.status !== 200) throw new Error(`list users${inRealm(r)} answered ${res.status}`);
        const page = product.userPage(res, cursor);
        for (const id of page.ids) d.userIds.push(id);
        cursor = page.next;
        if (!cursor) break;
      }
      if (d.userIds.length === 0) throw new Error(`no users to look up${inRealm(r)}`);
    });
  }
  for (const j of ['introspect', 'client_credentials']) {
    if (!uses.includes(j)) continue;
    for (const r of realms) {
      if (!r.apiSecret) throw new Error(`${r.secretVar} is required for ${j}`);
      if (j === 'client_credentials' && !r.ccSecret) {
        throw new Error(`STRESS_CC_SECRET${suffix(r.number)} is required for ${j}`);
      }
    }
  }
  if (__ENV.START_AT) {
    const waitMs = parseInt(__ENV.START_AT, 10) * 1000 - Date.now();
    if (waitMs > 0) {
      sleep(waitMs / 1000);
    } else {
      console.warn(`START_AT passed ${-waitMs} ms before setup ended; starting now`);
    }
  }
  data.startedAt = Date.now();
  return data;
}

// This VU's realm: its entry in `realms` and its index there.
function realmIndex() {
  return vuRealm(exec.vu.idInTest, nRealms);
}
function myRealm() {
  return realms[realmIndex()];
}
// This VU's realm's part of setup()'s data.
function mine(data) {
  return data.realms[realmIndex()];
}

// VU-local state: this VU's session ({ refresh, access, iat, exp, refreshes },
// or 'relogin' when it must sign in again), its own admin token once setup()'s
// nears expiry ({ access, iat, exp }), and a window of recent outcomes.
let chain = null;
let admin = null;
const recent = [];

// A token's issue and expiry times (epoch seconds), from the token response's
// expires_in, for every product. A response without a valid one stops the run:
// the harness does not guess a lifetime.
function life(expiresIn) {
  try {
    return tokenLife(expiresIn, Date.now() / 1000);
  } catch (e) {
    exec.test.abort(`${product.name}: ${e.message}`);
    throw e;
  }
}

// True when this VU must replace a token with these times.
function due(t) {
  return Date.now() / 1000 >= t.exp - (t.exp - t.iat) * renewFraction;
}

// A VU session from a sign-in, or 'relogin' when the sign-in failed.
function session(s) {
  if (!s.ok) return 'relogin';
  return Object.assign({ refresh: s.refresh, access: s.access, refreshes: 0 }, life(s.expiresIn));
}

// Signs this VU's own user in; `name` tags the requests (they are not a journey).
function signInOwn(name) {
  return signIn(userEmail(1 + (exec.vu.idInTest % env.loginUsers)), env.userPassword, { name }, myRealm());
}

// This VU's session, or null when the VU must sign in again. The first call
// takes the VU's own session from its realm's pool. A session whose access
// token nears expiry is replaced by a fresh sign-in.
function ownSession(data) {
  if (chain === null) {
    const sessions = mine(data).sessions;
    const slot = vuSlot(exec.vu.idInTest, nRealms);
    chain = slot < sessions.length ? Object.assign({ refreshes: 0 }, sessions[slot]) : 'relogin';
  }
  if (chain !== 'relogin' && due(chain)) {
    renewals.add(1);
    chain = session(signInOwn('renew'));
  }
  return chain === 'relogin' ? null : chain;
}

// The access token a userinfo or introspect journey presents.
//   PRESENT=pool   the pool's tokens in turn (the same few hundred all run)
//   PRESENT=chain  this VU's newest token, as a real client presents it: a new
//                  one after each refresh, so the server's token cache fills
// A pool token near its expiry gives way to this VU's own session.
function userToken(data) {
  if (present === 'pool') {
    const s = pickSession(data);
    if (!due(s)) return s.access;
  }
  const own = ownSession(data);
  return own ? own.access : pickSession(data).access;
}

// This VU's realm admin's context ({ token, realmId }) for the adapter.
function adminOf(data) {
  return { token: adminToken(data), realmId: mine(data).realmId };
}

// This VU's realm admin's token. setup()'s expires after the access-token
// lifetime, so near its expiry each VU signs the admin in for itself.
function adminToken(data) {
  const d = mine(data);
  if (!due(d.adminLife)) return d.admin;
  if (admin === null || due(admin)) {
    renewals.add(1);
    const s = adminSignIn({ name: 'renew' }, myRealm());
    if (s.ok) admin = Object.assign({ access: s.access }, life(s.expiresIn));
  }
  return admin ? admin.access : d.admin;
}

function tagIteration() {
  const elapsed = (Date.now() - exec.scenario.startTime) / 1000;
  const step = Math.min(steps - 1, Math.floor(elapsed / stepS));
  const phase = elapsed - step * stepS < rampS ? 'ramp' : 'hold';
  exec.vu.metrics.tags.step = String(step);
  exec.vu.metrics.tags.phase = phase;
  if (nRealms > 1) exec.vu.metrics.tags.realm = myRealm().name;
}

// A failure's class: the HTTP status when the server answered, else k6's
// transport error code (k6 also sets error_code = 1000 + status for HTTP
// errors, so the status comes first).
function fail(res) {
  if (!res) return 'none';
  if (res.status > 0) return String(res.status);
  return `e${res.error_code}`;
}

function record(name, ok, ms, cls) {
  const tags = { journey: name };
  journeyMs.add(ms, tags);
  journeyOk.add(ok ? 1 : 0, tags);
  journeys.add(1, tags);
  if (!ok) journeyFail.add(1, Object.assign({ cls }, tags));
  recent.push(ok ? 0 : 1);
  if (recent.length > 200) recent.shift();
  if (recent.length === 200) {
    const failed = recent.reduce((s, x) => s + x, 0) / recent.length;
    if (failed > abortRatio) {
      exec.test.abort(`failure ratio ${failed.toFixed(2)} over this VU's last 200 journeys`);
    }
  }
}

function pickSession(data) {
  const sessions = mine(data).sessions;
  return sessions[exec.scenario.iterationInTest % sessions.length];
}

// k6 params of a journey's request.
function journeyParams(name) {
  return { timeout: TIMEOUT, tags: { name } };
}

function introspect(data) {
  const r = myRealm();
  const res = send(product.introspect(env, r, userToken(data), apiBasic(r)), journeyParams('introspect'));
  const ok = res.status === 200 && res.json('active') === true;
  record('introspect', ok, res.timings.duration, ok ? null : res.status === 200 ? 'inactive' : fail(res));
}

// A machine client's token. Each journey is one new grant; nothing is kept.
// The client is the api client unless STRESS_CC_* name another (realms.js).
function clientCredentials() {
  const r = myRealm();
  const res = send(product.clientCredentials(env, r, ccBasic(r)), journeyParams('client_credentials'));
  const ok = res.status === 200 && typeof res.json('access_token') === 'string';
  record('client_credentials', ok, res.timings.duration, ok ? null : res.status === 200 ? 'no_token' : fail(res));
}

function userinfo(data) {
  const res = send(product.userinfo(env, myRealm(), userToken(data)), journeyParams('userinfo'));
  record('userinfo', res.status === 200, res.timings.duration, fail(res));
}

function refresh(data) {
  const own = ownSession(data);
  if (own === null) {
    relogins.add(1);
    chain = session(signInOwn('relogin'));
    return;
  }
  if (chainRefreshes > 0 && own.refreshes >= chainRefreshes) {
    rotations.add(1);
    chain = session(signInOwn('rotate'));
    return;
  }
  const res = send(product.refresh(env, myRealm(), own.refresh), journeyParams('refresh'));
  const ok = res.status === 200;
  record('refresh', ok, res.timings.duration, fail(res));
  if (ok) {
    const b = res.json();
    chain = Object.assign(
      { refresh: b.refresh_token, access: b.access_token, refreshes: own.refreshes + 1 },
      life(b.expires_in),
    );
  } else if (res.status === 429 || res.status === 503 || (res.status >= 400 && res.status < 500)) {
    // 429/503: refused before rotation, so the token is still valid.
    // 4xx: the token is spent or revoked; start a new chain.
    if (res.status !== 429 && res.status !== 503) chain = 'relogin';
  } else {
    // Timeout or 5xx: the rotation may have happened. Reusing the old token
    // would revoke the family, so start a new chain.
    chain = 'relogin';
  }
}

function login() {
  const user = 1 + Math.floor(Math.random() * env.loginUsers);
  const s = signIn(userEmail(user), env.userPassword, undefined, myRealm());
  const cls = s.ok ? null : `${s.failedStep}:${s.status > 0 ? s.status : `e${s.errorCode}`}`;
  record('login', s.ok, s.durationMs, cls);
}

function adminLookup(data) {
  const d = mine(data);
  const ids = fileIds !== null ? fileIds : d.userIds;
  const id = ids[exec.scenario.iterationInTest % ids.length];
  const res = send(product.adminUser(env, myRealm(), adminOf(data), id), journeyParams('admin_lookup'));
  record('admin_lookup', res.status === 200, res.timings.duration, fail(res));
}

function createUser(data) {
  const email = `c-${runId}-${exec.vu.idInTest}-${exec.vu.iterationInInstance}@${env.host}`;
  const res = send(product.createUser(env, myRealm(), adminOf(data), email), journeyParams('create_user'));
  const id = product.createdId(res);
  record('create_user', id !== null, res.timings.duration, fail(res));
  if (id !== null) console.log(ackLine(id, realmIndex(), nRealms));
}

const run = {
  introspect,
  client_credentials: clientCredentials,
  userinfo,
  refresh,
  login,
  admin_lookup: adminLookup,
  create_user: createUser,
};

function pickMix() {
  let x = Math.random() * mixTotal;
  for (const m of mix) {
    x -= m.weight;
    if (x <= 0) return m.name;
  }
  return mix[mix.length - 1].name;
}

export default function (data) {
  // cloud.sh waits for this line to time a kill -9 from the scenario start.
  if (exec.scenario.iterationInTest === 0) {
    console.log('STRESS_STARTED');
    scenarioStart.add(exec.scenario.startTime / 1000);
  }
  tagIteration();
  const name = flood ? exec.scenario.name : journey === 'mix' ? pickMix() : journey;
  run[name](data);
}

export function handleSummary(data) {
  const summary = `${JSON.stringify(summaryObject(data), null, 2)}\n`;
  const out = { stdout: summary };
  // The analysis reads started_at from this file to place sampler rows and
  // dropped iterations in their steps, and ended_at to find a cut-short step.
  if (__ENV.SUMMARY_OUT) out[__ENV.SUMMARY_OUT] = summary;
  return out;
}

function summaryObject(data) {
  const m = data.metrics;
  const v = (name, key) => (m[name] ? m[name].values[key] : undefined);
  return {
    journey,
    started_at: data.setup_data ? data.setup_data.startedAt : null,
    // When the run ended (stopped, aborted or done): analyze.py marks a step
    // whose hold it did not reach as cut short.
    ended_at: Date.now(),
    // The offered rates of each step, which flood.py grades by.
    flood: flood
      ? { sustained: flood.sustained, rates: flood.rates, hold_s: flood.hold_s, ramp_s: flood.ramp_s }
      : undefined,
    journeys: (v('journey_ok', 'passes') || 0) + (v('journey_ok', 'fails') || 0),
    ok_rate: v('journey_ok', 'rate'),
    p50_ms: v('journey_ms', 'med'),
    p99_ms: v('journey_ms', 'p(99)'),
    dropped_iterations: v('dropped_iterations', 'count') || 0,
    relogins: v('refresh_relogins', 'count') || 0,
    chain_rotations: v('chain_rotations', 'count') || 0,
    token_renewals: v('token_renewals', 'count') || 0,
  };
}

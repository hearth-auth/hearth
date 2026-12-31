// The arrival-rate schedule of a stress ramp (stress.js). No k6 imports, so
// node can test it (test_schedule.mjs).
//
// Two forms:
//   linear (the #647 rounds)  step i offers START_RATE + i * STEP_RATE per
//                             second, for STEPS steps (timeUnit 1s)
//   RATES_PM (#913 ladders)   step i offers the i-th rate of a comma-separated
//                             list, in journeys per MINUTE (timeUnit 1m), so a
//                             fine step such as 2.5/s split over two
//                             generators (75/min each) needs no fraction
// floodSchedule() gives the login-flood journey one RATES_PM list per scenario.
// Each step is RAMP_S seconds of ramp to its rate, then HOLD_S seconds at it.

/**
 * The schedule from the environment `e` (k6's __ENV).
 * Returns { timeUnit, startRate, stages, steps, perSecond }: perSecond[i] is
 * step i's offered rate in journeys per second (for logs and tests).
 */
export function schedule(e) {
  const rampS = num(e, 'RAMP_S', 5);
  const holdS = num(e, 'HOLD_S', 60);
  const stages = [];
  if (e.RATES_PM !== undefined && e.RATES_PM !== '') {
    const rates = String(e.RATES_PM)
      .split(',')
      .map((s) => {
        const v = Number(s.trim());
        if (!Number.isInteger(v) || v <= 0) throw new Error(`RATES_PM: "${s}" is not a positive integer`);
        return v;
      });
    for (const r of rates) pushStep(stages, r, rampS, holdS);
    return { timeUnit: '1m', startRate: rates[0], stages, steps: rates.length, perSecond: rates.map((r) => r / 60) };
  }
  const startRate = num(e, 'START_RATE');
  const stepRate = num(e, 'STEP_RATE');
  const steps = num(e, 'STEPS');
  const perSecond = [];
  for (let i = 0; i < steps; i++) {
    const target = startRate + i * stepRate;
    pushStep(stages, target, rampS, holdS);
    perSecond.push(target);
  }
  return { timeUnit: '1s', startRate, stages, steps, perSecond };
}

/**
 * The login-flood schedule: one open-loop scenario per journey, all with the
 * same steps, from SUSTAINED ("login:25,refresh:400,...": each journey's own
 * sustained rate per second). Login runs at twice its rate, every other
 * journey at half.
 *
 * SIDE_GROUPS lists the side journeys that run at the same time, groups split
 * by "," and members joined by "+" (default: each side journey is a group).
 * Each group gives two steps: the group alone, then the group with the flood.
 * The last step is the flood alone. Half the load of three journeys that each
 * fill the server is more than it can serve, so by default they take turns.
 *
 * Returns { steps, scenarios, rates, sustained, hold_s, ramp_s }: rates[j][i]
 * is journey j's offered rate in step i, per second.
 */
export function floodSchedule(e) {
  const rampS = num(e, 'RAMP_S', 5);
  const holdS = num(e, 'HOLD_S', 60);
  const sustained = {};
  for (const part of String(e.SUSTAINED || '').split(',')) {
    const [name, rate] = part.split(':');
    const v = Number(rate);
    if (!Number.isInteger(v) || v <= 0) throw new Error(`SUSTAINED: "${part}" is not <journey>:<positive integer>`);
    sustained[name.trim()] = v;
  }
  const sides = Object.keys(sustained).filter((j) => j !== 'login');
  if (!sustained.login || sides.length === 0) throw new Error('SUSTAINED must name login and a side journey');
  const groups = String(e.SIDE_GROUPS || sides.join(',')).split(',').map((g) => g.split('+'));
  for (const j of groups.flat()) if (!sides.includes(j)) throw new Error(`SIDE_GROUPS: no sustained rate for "${j}"`);

  const rates = { login: groups.flatMap(() => [0, 2 * sustained.login]).concat(2 * sustained.login) };
  for (const j of groups.flat()) {
    rates[j] = groups.flatMap((g) => (g.includes(j) ? [sustained[j] / 2, sustained[j] / 2] : [0, 0])).concat(0);
  }
  const scenarios = {};
  for (const [j, list] of Object.entries(rates)) {
    const stages = [];
    // Per minute, so half of an odd rate is a whole number.
    for (const r of list) pushStep(stages, r * 60, rampS, holdS);
    scenarios[j] = { startRate: list[0] * 60, timeUnit: '1m', stages };
  }
  return { steps: rates.login.length, scenarios, rates, sustained, hold_s: holdS, ramp_s: rampS };
}

/** Adds one step: RAMP_S seconds to `target`, then HOLD_S seconds at it. */
function pushStep(stages, target, rampS, holdS) {
  stages.push({ duration: `${rampS}s`, target });
  stages.push({ duration: `${holdS}s`, target });
}

/**
 * Thresholds that only make k6 keep per-step submetrics, so its REST API
 * (K6_ADDRESS) shows each step's hold latency (p95), success rate and
 * journey count while the ramp runs: the #913 ladder driver reads them to end
 * a coarse phase at its first failing step. k6 lists these submetrics from
 * the start, at p95 0 and rate 0 before any sample; only the count tells a
 * step that ran from one that did not. They always pass, so they never change
 * k6's exit status. Only for RATES_PM ramps; the #647 rounds keep their options.
 */
export function liveThresholds(steps) {
  const out = {};
  for (let i = 0; i < steps; i++) {
    out[`journey_ms{step:${i},phase:hold}`] = ['p(95)>=0'];
    out[`journey_ok{step:${i},phase:hold}`] = ['rate>=0'];
    out[`journeys{step:${i},phase:hold}`] = ['count>=0'];
  }
  return out;
}

function num(e, name, dflt) {
  const raw = e[name];
  if (raw === undefined || raw === '') {
    if (dflt === undefined) throw new Error(`environment variable ${name} is required`);
    return dflt;
  }
  const v = parseInt(raw, 10);
  if (!Number.isFinite(v) || v < 0) throw new Error(`${name} must be a non-negative integer`);
  return v;
}

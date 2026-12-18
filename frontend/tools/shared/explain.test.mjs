// npm run test:explain: every explanation matches findings the tools really produce, and the right ones.
import assert from 'node:assert';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url), here = new URL('.', import.meta.url).pathname;
const { EXPLAIN, explainFor, explainHtml } = (0, eval)(`(() => { ${fs.readFileSync(here + 'explain.js', 'utf8')}\n; return { EXPLAIN, explainFor, explainHtml }; })()`);
const bundle = (tool, names) => (0, eval)(`(() => { ${require(`../${tool}/build.js`).script()}\n; return { ${names} }; })()`);
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };

// Finding titles from every tool's samples.
const titles = new Set(), add = l => l.forEach(x => titles.add(x.title));
const H = bundle('health-report', 'healthReport, HEALTH_SAMPLES');
for (const s of H.HEALTH_SAMPLES) add(H.healthReport(s.config, s.policies, { state: s.state || '', now: Date.parse('2026-12-18') }).all);
const N = bundle('network-view', 'buildNet, NET_SAMPLES'); for (const s of N.NET_SAMPLES) add(N.buildNet(s.text).findings);
const F = bundle('firewall-viewer', 'buildFw, FW_SAMPLES'); for (const s of F.FW_SAMPLES) add(F.buildFw(s.text).findings);
const HA = bundle('ha-check', 'checkPair, HA_SAMPLES'); for (const s of HA.HA_SAMPLES) add(HA.checkPair(s.a, s.b).findings);
const U = bundle('upgrade-check', 'readiness, UPG_SAMPLES'); for (const s of U.UPG_SAMPLES) add(U.readiness(s.text, { target: s.target }).findings);
const A = bundle('as3-viewer', 'checkAs3, AS3_SAMPLES'); for (const s of A.AS3_SAMPLES) add(A.checkAs3(s.text).findings);
const P = bundle('path-tracer', 'buildPath, allPaths, tracePath, PATH_SAMPLES'); for (const s of P.PATH_SAMPLES) { const p = P.buildPath(s.text, { state: s.state || '' }); for (const r of P.allPaths(p)) if (r.r.issues) add(r.r.issues); add(P.tracePath(p, { src: '10.1.10.40', dst: '10.1.10.101', port: 80, proto: 'tcp' }).issues || []); }
// Real checks the samples do not trigger: the title text must be in the check's own source.
for (const [file, text, title] of [
  ['../ltm-viewer/ltm.js', 'is a reverse monitor', 'Monitor m is a reverse monitor'],
  ['../ltm-viewer/ltm.js', 'priority group activation on, but every member is in the same group', 'Pool p has priority group activation on, but every member is in the same group'],
  ['../ltm-viewer/ltm.js', 'does not translate the destination address', 'Virtual server v does not translate the destination address'],
  ['../ssl-report/ssl.js', 'but none is the SNI default', 'Virtual server v has 2 client SSL profiles but none is the SNI default'],
]) { assert(fs.readFileSync(here + file, 'utf8').includes(text), `${file} has no check "${text}"`); titles.add(title); }
const all = [...titles];

t('every explanation matches a finding the tools really produce', () => {
  const unused = EXPLAIN.filter(([re]) => !all.some(x => re.test(x))).map(([re, topic]) => `${topic}: ${re}`);
  assert.deepEqual(unused, [], 'patterns that match nothing in the samples:\n' + unused.join('\n'));
});
t('most findings get one', () => {
  const covered = all.filter(x => explainFor(x)).length;
  console.log(`     ${covered} of ${all.length} sample findings explained`);
  assert(covered / all.length > 0.4);
});
t('the right explanation for look-alike titles', () => {
  const is = (title, topic) => assert.equal((explainFor(title) || {}).topic, topic, title);
  is('Virtual server vs_www_http is disabled', undefined);
  is('Pool pool_web: 1 of 3 members down', 'Availability');
  is('4 virtual servers use SNAT without X-Forwarded-For', undefined);
  is('Member 10.50.3.7 is behind a router, and there is no SNAT', 'Return traffic');
  is('Monitor http_slow: timeout (10s) is not longer than interval (10s)', 'Health monitors');
  is('Policy web_policy, rule block_bad_host never matches', 'Firewall rule order');
  is('Virtual server vs_api uses pool api_pool, which does not exist', 'Pools');
});
t('HTML is escaped and absent when there is nothing to say', () => {
  assert.equal(explainHtml('nothing like this'), '');
  const h = explainHtml('Profile p allows weak ciphers'); assert(h.startsWith('<details class="why"><summary>Why this matters: Ciphers</summary>')); assert(!/<script/.test(h));
});
console.log(`${n} passed`);

// npm run test:start  (Node strips the TypeScript types in detect.ts)
import assert from 'node:assert';
import fs from 'node:fs';
import { detect, groupFiles } from '../../src/lib/detect.ts';
const here = new URL('.', import.meta.url).pathname, r = f => fs.readFileSync(here + f, 'utf8');
const load = (files, name) => (0, eval)(`(() => { ${files.map(r).join('\n').replace(/^const /gm, 'var ')}\n; return ${name}; })()`);
const LTM = load(['../ltm-viewer/samples.js'], 'SAMPLES'), GTM = load(['../gtm-viewer/samples.js'], 'SAMPLES'), APM = load(['../apm-visualizer/samples.js'], 'SAMPLES');
const LOGS = load(['../log-timeline/samples.js'], 'LOG_SAMPLES'), WAF = load(['../waf-viewer/samples.js'], 'WAF_SAMPLES');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 5).join('\n')); process.exitCode = 1; } };

t('tmsh show output is live state, not a config', () => {
  const ST = load(['../shared/state-sample.js'], 'STATE_SAMPLE');
  assert.equal(detect(ST).tool, 'state'); assert.equal(detect('  | Ltm::Pool Member: web1:80\n  |   Availability : offline\n').tool, 'state');
  const g = groupFiles([{ name: 'bigip.conf', text: LTM[0].text }, { name: 'show.txt', text: ST }]).groups;
  assert.deepEqual(g.map(x => x.tool).sort(), ['ltm', 'state']);
});
t('every tool sample is recognised', () => {
  for (const s of LTM) assert.equal(detect(s.text).tool, 'ltm', s.name);
  for (const s of GTM) assert.equal(detect(s.text, 'bigip_gtm.conf').tool, 'gtm', s.name);
  for (const s of APM) assert.equal(detect(s.text).tool, 'apm', s.name);
  for (const s of LOGS) assert.equal(detect(s.text).tool, 'logs', s.name);
  for (const s of WAF) assert.equal(detect(s.text).tool, 'waf', s.name);
  assert.equal(detect('when HTTP_REQUEST {\n    pool web\n}\n', 'redirect.tcl').tool, 'irule');
  assert.equal(detect(LTM[1].text).tool, 'ltm', 'a config with iRules still goes to the LTM viewer');
  assert.equal(detect('user nginx;\nworker_processes auto;\nhttp {\n  server {\n    listen 80;\n    location / { proxy_pass http://app; }\n  }\n}\n').tool, 'nginx');
});
t('things it should not claim', () => {
  assert.equal(detect('').tool, null); assert.equal(detect('{"class":"AS3","declaration":{"class":"ADC"}}').label, 'AS3 declaration'); assert.equal(detect('{"class":"AS3","declaration":{"class":"ADC"}}').tool, 'as3view');
  assert.equal(detect('{"a":1}').tool, null); assert.equal(detect('{ broken').label, 'Broken JSON'); assert.equal(detect('<html><body>hi</body></html>').tool, null);
  assert.equal(detect('#TMSH-VERSION: 17.1.0\n\nsys global-settings {\n    hostname bigip1\n}\n').label, 'BIG-IP config');
  assert.equal(detect('hello world\nthis is a note\n').tool, null); assert.equal(detect('a\0b').label, 'Not a text file');
});
t('base config and APM inside bigip.conf', () => {
  const base = 'net vlan /Common/external {\n    tag 10\n}\nnet self /Common/s1 {\n    address 10.0.0.5/24\n}\n';
  assert.deepEqual([detect(base, 'bigip_base.conf').tool, detect(base, 'bigip_base.conf').label], ['ltm', 'BIG-IP base config']);
  const mixed = LTM[0].text + '\napm policy access-policy /Common/ap { }\n';
  assert.equal(detect(mixed).tool, 'ltm'); assert(/APM visualizer/.test(detect(mixed).why));
});
t('files are grouped by tool', () => {
  const { groups, skipped } = groupFiles([
    { name: 'bigip_base.conf', text: 'net vlan /Common/external {\n    tag 10\n}\n' }, { name: 'bigip.conf', text: LTM[0].text },
    { name: 'ltm', text: LOGS[0].text }, { name: 'ltm.2.gz', text: LOGS[1].text }, { name: 'ltm.1', text: LOGS[0].text },
    { name: 'policy.json', text: WAF[0].text }, { name: 'notes.txt', text: 'nothing here' },
  ]);
  const by = Object.fromEntries(groups.map(g => [g.tool, g]));
  assert.deepEqual(Object.keys(by).sort(), ['logs', 'ltm', 'waf']);
  assert.deepEqual(by.ltm.files, ['bigip_base.conf', 'bigip.conf']); assert.equal(by.ltm.pair, undefined, 'base plus main is not a diff pair');
  assert.deepEqual(by.logs.files, ['ltm.2.gz', 'ltm.1', 'ltm'], 'rotated logs oldest first');
  assert.deepEqual(skipped.map(s => s.name), ['notes.txt']);
});
t('two full configs can be compared', () => {
  const { groups } = groupFiles([{ name: 'before.conf', text: LTM[0].text }, { name: 'after.conf', text: LTM[1].text }]);
  assert.equal(groups.length, 1); assert.deepEqual(groups[0].pair.map(f => f.name), ['before.conf', 'after.conf'], 'before goes first');
  assert.deepEqual(groupFiles([{ name: 'bigip-2.conf', text: LTM[1].text }, { name: 'bigip-10.conf', text: LTM[0].text }]).groups[0].pair.map(f => f.name), ['bigip-2.conf', 'bigip-10.conf'], 'numbers sort as numbers');
});
console.log(`${n} passed`);

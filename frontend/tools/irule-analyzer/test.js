// npm run test:irule
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ readRules, lintRule, scanRule, report, IRULE_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => X.readRules(X.IRULE_SAMPLES.find(s => s.name === name).text, { now: Date.UTC(2026, 11, 18) });
const F = r => r.findings.map(f => `${f.sev} ${f.line + r.offset} ${f.title}`).join('\n');

t('pasted iRule: each planted problem, on the right line', () => {
  const r = S('Pasted iRule with problems').rules[0], T = F(r);
  for (const re of [/error 8 HTTP command in CLIENT_ACCEPTED/, /warn 7 Global variable/, /warn 7 Expression without braces/, /warn 12 HTTP_REQUEST can answer twice/, /warn 26 static:: variable changed in HTTP_REQUEST/,
    /warn 27 Expression without braces/, /warn 29 HTTP::collect without HTTP::release/, /warn 30 Request details read in HTTP_RESPONSE/, /warn 37 eval runs a string as code/,
    /info 3 Plain variable in RULE_INIT/, /info 12 HTTP::uri is called 6 times/, /info 13 Logging on every HTTP_REQUEST/, /info 17 Regular expression in HTTP_REQUEST/, /info 23 matchclass is deprecated/]) assert(re.test(T), 'missing: ' + re);
  assert(!/Logging on every HTTP_REQUEST/.test(T.split('\n').filter(l => / 27 /.test(l)).join()), 'the debug-guarded log is fine');
  assert.deepEqual(r.scan.events.map(e => e.ev), ['RULE_INIT', 'CLIENT_ACCEPTED', 'HTTP_REQUEST', 'HTTP_RESPONSE', 'HTTP_RESPONSE_DATA']);
  assert.deepEqual(r.needs, ['http']);
});
t('clean iRule has no findings', () => { assert.deepEqual(S('Clean iRule').rules[0].findings, []); });
t('bigip.conf: users, missing profiles, pools and data groups', () => {
  const R = S('iRules in a bigip.conf'); assert.equal(R.mode, 'config');
  const red = R.rules.find(r => /irule_redirects/.test(r.name)), stat = R.rules.find(r => /irule_static/.test(r.name));
  assert.deepEqual(red.users, ['/Common/vs_app_https']); assert.deepEqual(stat.users, ['/Common/vs_static']);
  assert(/error \d+ Pool pool_archive does not exist/.test(F(red))); assert(/Data group dg_old_paths does not exist/.test(F(red)));
  assert(/error \d+ Virtual server vs_static has no HTTP profile/.test(F(stat)));
  const tcl = stat.findings.find(f => /HTTP command in CLIENT_ACCEPTED/.test(f.title)); assert.equal(R.text.split('\n')[tcl.line + stat.offset - 1].trim().slice(0, 30), 'if { [HTTP::uri] starts_with "', 'line numbers point into the file');
});
t('syntax problems', () => {
  const T = c => X.lintRule(c).findings.map(f => `${f.sev} ${f.line} ${f.title}`).join('\n');
  assert(/error 1 The HTTP_REQUEST block is never closed/.test(T('when HTTP_REQUEST {\n  if { 1 } {\n    log local0. x\n')));
  assert(/error 1 Code outside a "when" block/.test(T('set x 1\nwhen HTTP_REQUEST { pool p }')));
  assert(/error 4 Extra closing brace/.test(T('when HTTP_REQUEST {\n  pool p\n}\n}\n')));
  assert(/warn 1 Unbalanced brace in a comment/.test(T('# old code: if {\nwhen HTTP_REQUEST {\n  pool p\n}')));
  assert(/error 1 Unclosed \[ in HTTP_REQUEST/.test(T('when HTTP_REQUEST {\n  set x [HTTP::uri\n}')));
  assert(/warn 1 HTTP_REQEST is not an event this page knows/.test(T('when HTTP_REQEST { pool p }')));
  assert(/error 1 No events/.test(T('# nothing\n')));
  const s = X.scanRule('priority 100\nwhen HTTP_REQUEST priority 200 timing on {\n  pool p\n}\nwhen HTTP_REQUEST { pool q }');
  assert.equal(s.priority, 100); assert.equal(s.events[0].priority, 200); assert.equal(s.events[0].timing, true); assert.equal(s.events[1].line, 5);
});
t('collect, response and v9 checks', () => {
  const T = c => X.lintRule(c).findings.map(f => f.title).join('\n');
  assert(/TCP::collect without TCP::release/.test(T('when CLIENT_ACCEPTED { TCP::collect }\nwhen CLIENT_DATA { log local0. [TCP::payload] }')));
  assert(!/TCP::collect without/.test(T('when CLIENT_ACCEPTED { TCP::collect }\nwhen CLIENT_DATA { TCP::release }')));
  assert(/CLIENT_DATA without TCP::collect/.test(T('when CLIENT_DATA { TCP::release }')));
  assert(/Old v9 syntax: use pool/.test(T('when HTTP_REQUEST {\n  use pool web\n}')));
  assert(!/answer twice/.test(T('when HTTP_REQUEST {\n  if { 1 } { HTTP::redirect /a ; return }\n  HTTP::respond 200 content ok\n}')));
  assert(/table entry that never expires/i.test(T('when HTTP_REQUEST {\n  table set k v indef\n}')));
});
t('report and empty input', () => {
  assert.equal(X.readRules('  ').mode, 'empty');
  const md = X.report(S('Pasted iRule with problems')); assert(md.startsWith('# iRule check')); assert(/line 8\): HTTP command in CLIENT_ACCEPTED/.test(md));
});
t('large rule stays quick', () => {
  let c = 'when HTTP_REQUEST {\n'; for (let i = 0; i < 3000; i++) c += `  if { [HTTP::path] starts_with "/p${i}" } { pool pool_${i % 20} ; return }\n`; c += '}\n';
  const a = Date.now(), r = X.lintRule(c), ms = Date.now() - a; console.log(`     3,000-line rule in ${ms} ms`); assert(ms < 3000); assert.equal(r.scan.events.length, 1);
});
console.log(`${n} passed`);

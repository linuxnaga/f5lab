// npm run test:review
const assert = require('assert'), { execFileSync } = require('child_process'), { script } = require('./build.js');
const X = eval(script() + '\n;({ reviewChange, reviewMarkdown, applyCommands, commandsOf, looksLikeCommands, parseConfig, readConfig, REVIEW_SAMPLES, LTM, GTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 7).join('\n')); process.exitCode = 1; } };
const base = X.LTM.SAMPLES[0].text, after = (cmd, from = base) => X.applyCommands(from, cmd), obj = (r, key) => { const o = X.readConfig(r.text).map.get(key); return o ? o.lines.join('\n') : ''; };
const review = (plan, from = base) => X.reviewChange(from, plan, { date: '2026-12-19' }), risk = (R, key) => R.changes.find(c => c.it.key === key).risk;

t('applying nothing changes nothing, for every LTM and GTM sample', () => {
  for (const s of [...X.LTM.SAMPLES, ...X.GTM.SAMPLES]) { const R = review('tmsh save sys config\n# nothing', s.text); assert.equal(R.changes.length, 0, s.name + ': ' + R.changes.map(c => c.it.key)); }
});
t('tmsh commands: add, delete and modify list items, replace, none, flags, nested blocks', () => {
  const r = after(String.raw`tmsh modify ltm pool pool_web members add { web9:80 { address 10.1.20.19 } } monitor min 1 of { /Common/http /Common/tcp }
modify ltm pool /Common/pool_web members modify { web1:http { session user-disabled } } load-balancing-mode least-connections-member
tmsh modify ltm virtual vs_www_https rules { /Common/a /Common/b } disabled persist none source-address-translation { type snat pool /Common/sp }`);
  assert.deepEqual(r.notes, []);
  const p = obj(r, 'ltm pool /Common/pool_web'), v = obj(r, 'ltm virtual /Common/vs_www_https');
  assert(/web9:80 \{\n\s+address 10\.1\.20\.19/.test(p) && /address 10\.1\.20\.11\n\s+session user-disabled/.test(p), p); assert(/monitor min 1 of/.test(p) && !/http_web_health/.test(p), p);
  assert(/rules \{\n\s+\/Common\/a\n\s+\/Common\/b\n/.test(v) && /^    disabled$/m.test(v) && !/persist/.test(v) && /type snat/.test(v) && /pool \/Common\/sp/.test(v), v);
});
t('commands on several lines, with comments, continuations, quotes, cd, tmsh -c and here documents', () => {
  const c = X.commandsOf('# one\ntmsh create ltm pool a {\n  members add { n:80 { address 1.1.1.1 } }\n}\ntmsh modify ltm node x \\\n  session user-disabled\ncat > f <<\'EOF\'\nltm pool z { }\nEOF\ntmsh delete ltm pool b');
  assert.deepEqual(c.map(x => x.line), [2, 5, 7, 10]);
  const r = after(`cd /Common\ntmsh -c 'modify ltm pool pool_web description "a b"'\ntmsh modify ltm monitor http http_web_health send '"GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"'`);
  assert.deepEqual(r.notes, []); assert(/description "a b"/.test(obj(r, 'ltm pool /Common/pool_web')));
  const want = X.readConfig('ltm monitor http /Common/m {\n    send "GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"\n}').objects[0].entries[0].vals[0];
  assert.equal(X.readConfig(r.text).map.get('ltm monitor http /Common/http_web_health').obj.entries.find(e => e.key === 'send').vals[0], want, 'escapes stay as tmsh has them');
});
t('objects without a partition keep their names', () => {
  const r = after('tmsh modify ltm pool p description x', 'ltm pool /Common/p { }\nsecurity firewall global-rules {\n    enforced-policy /Common/edge\n}\nauth user admin {\n    shell bash\n}\nsys db ui.x {\n    value "1"\n}\n'); assert.deepEqual(r.notes, []); for (const h of ['security firewall global-rules {', 'auth user admin {', 'sys db ui.x {']) assert(r.text.includes(h), r.text);
});
t('commands that would fail, or are not understood, are named and raise the risk', () => {
  const R = review('tmsh delete ltm pool /Common/nope\ntmsh create ltm pool /Common/pool_web { }\ntmsh modify ltm pool /Common/pool_web members delete { /Common/ghost:80 }\ntmsh load sys config\nrm -rf /tmp/x');
  assert.deepEqual(R.notes.map(x => x.line), [1, 2, 3, 4, 5]); assert.equal(R.level, 'high'); assert(/would fail/.test(R.notes[0].msg) && /missing from this review/.test(R.notes[3].msg));
});
t('iRules from commands keep their text', () => {
  const r = after('tmsh create ltm rule /Common/r {\nwhen HTTP_REQUEST {\n    if { [HTTP::uri] eq "/x" } { reject }\n}\n}');
  assert(obj(r, 'ltm rule /Common/r').includes('if { [HTTP::uri] eq "/x" } { reject }')); assert.deepEqual(r.notes, []);
});
t('risk follows what the change does', () => {
  const R = review('tmsh modify ltm virtual vs_www_https source-address-translation { type none }\ntmsh modify ltm pool pool_web members delete { web3:http }\ntmsh create ltm pool /Common/unused { }\ntmsh modify net route dr_site gw 10.1.20.9');
  assert.equal(risk(R, 'ltm virtual /Common/vs_www_https').level, 'high'); assert.equal(risk(R, 'ltm pool /Common/pool_web').level, 'medium'); assert.notEqual(risk(R, 'ltm pool /Common/unused').level, 'high');
  assert.equal(risk(R, 'net route /Common/dr_site').level, 'high'); assert(R.changes[0].risk.level === 'high' && R.steps.before.some(x => /console/.test(x)));
  const del = review('tmsh delete ltm pool /Common/pool_web'); assert(/depend on it/.test(risk(del, 'ltm pool /Common/pool_web').why[0].text));
  const all = review('tmsh modify ltm pool pool_web members delete { web1:http web2:http web3:http }'); assert(/no members left/.test(risk(all, 'ltm pool /Common/pool_web').why[0].text));
});
// The undo script, run against a small stand-in for tmsh, must give back the config it started from.
function undone(R) {
  const merge = (/<<'F5_TOOLKIT_END'\n([\s\S]*?)\nF5_TOOLKIT_END/.exec(R.undo) || [0, ''])[1];
  const rest = R.undo.replace(/cat > [\s\S]*?\nF5_TOOLKIT_END\n/, '').split('\n').filter(l => /^tmsh (modify|delete)|^tmsh load .* file \S+$/.test(l));
  let text = R.after; const bad = [];
  for (const l of rest) {
    if (/^tmsh load/.test(l)) {                       // merge: set what the file has, add list items, take nothing away
      const A = X.readConfig(text), M = X.readConfig(merge);
      for (const [k, m] of M.map) {
        const a = A.map.get(k); if (!a || m.obj.raw !== null) { A.map.set(k, m); continue; }
        const es = a.obj.entries.slice();
        const flag = { enabled: 'disabled', disabled: 'enabled', 'vlans-enabled': 'vlans-disabled', 'vlans-disabled': 'vlans-enabled' };
        for (const e of m.obj.entries) { const i = es.findIndex(x => x.key === e.key), f = flag[e.key] ? es.findIndex(x => x.key === flag[e.key]) : -1; if (f >= 0) es.splice(f, 1); if (i < 0) { const at = es.findIndex(x => x.key > e.key); es.splice(at < 0 ? es.length : at, 0, e); } else if (/^(members|profiles)$/.test(e.key)) es[i] = { ...e, block: [...e.block, ...es[i].block.filter(b => !e.block.some(c => c.key === b.key))] }; else es[i] = e; }
        A.map.set(k, { ...m, obj: { ...m.obj, entries: es } });
      }
      text = [...A.map.values()].map(o => X.parseConfig ? canon2(o) : '').join('\n');
    } else { const r = X.applyCommands(text, l); bad.push(...r.notes); text = r.text; }
  }
  return { text, bad };
}
const canon2 = o => eval(script() + '\n;canonLines')(o.obj).join('\n');
const PLANS = ['tmsh modify ltm pool pool_web members add { web9:80 { address 10.1.20.19 } } description "x y"', 'tmsh modify ltm pool pool_web members delete { web3:http }', 'tmsh modify ltm virtual vs_www_https disabled persist none rules none',
  'tmsh modify ltm virtual vs_www_https profiles add { /Common/websecurity { } } rules { /Common/a /Common/irule_block_clients }', 'tmsh modify ltm monitor http http_web_health send "GET /x HTTP/1.1\\r\\n\\r\\n" interval 9',
  X.REVIEW_SAMPLES[0].plan, 'tmsh delete ltm virtual vs_dns_udp\ntmsh delete ltm pool pool_dns', 'tmsh create ltm node n9 { address 10.1.20.99 }\ntmsh create ltm pool p9 { members add { n9:80 { address 10.1.20.99 } } }\ntmsh modify ltm virtual vs_www_http pool p9'];
for (const [i, p] of PLANS.entries()) t(`undo gives back the config: ${p.split('\n')[p.startsWith('#') ? 1 : 0].slice(0, 70)}`, () => {
  const R = review(p), U = undone(R), back = X.reviewChange(base, U.text.replace(/^    enabled\n/gm, ''), { kind: 'config' });   // "enabled" is the default
  assert(R.changes.length > 0); assert.deepEqual(U.bad, [], `plan ${i}`); assert.deepEqual(back.changes.map(c => `${c.it.status} ${c.it.key}: ${c.it.ops.filter(o => o.t !== '=').map(o => o.t + (o.t === '+' ? c.it.after.lines[o.b] : c.it.before.lines[o.a])).join(' ')}`), []);
});
t('the undo script is valid shell, keeps escapes and secrets as they were, and leaves certificates to the UCS', () => {
  const secret = base + 'ltm monitor http /Common/s {\n    password $M$ab$x+/==\n    send "GET / HTTP/1.1\\r\\nX: it\'s\\r\\n\\r\\n"\n}\n';
  const R = review('tmsh modify ltm monitor http s interval 7', secret);
  assert(R.undo.includes('password $M$ab$x+/==') && R.undo.includes('"GET / HTTP/1.1\\r\\nX: it\'s\\r\\n\\r\\n"') && !R.undo.includes('\\\\r'));
  for (const s of X.REVIEW_SAMPLES) { const r = X.reviewChange(s.current, s.plan); for (const x of [r.undo, r.apply].filter(Boolean)) execFileSync('bash', ['-n'], { input: x }); }
  const cert = X.reviewChange(X.REVIEW_SAMPLES[1].current, X.REVIEW_SAMPLES[1].plan); assert(/by hand[\s\S]*ssl-cert www\.example\.com\.crt: install the file/.test(cert.undo)); assert(!/^sys file ssl-cert/m.test(cert.undo)); assert(cert.apply && !review('tmsh delete ltm virtual vs_dns_udp').apply);
});
t('a plan that is only part of a config is pointed out; HA adds its steps', () => {
  assert(review('ltm pool /Common/pool_web {\n    members none\n}\n').partial); assert(!review(X.REVIEW_SAMPLES[1].plan).partial);
  const R = review('tmsh delete ltm pool pool_web', base + 'cm device-group /Common/dg {\n    devices {\n        /Common/a { }\n    }\n    type sync-failover\n}\n'); assert(R.ha && R.steps.before.some(x => /in sync/.test(x)) && /then sync/.test(R.undo));
});
t('the Markdown review has the risk, the checklist, the diff and the undo script', () => {
  const s = X.REVIEW_SAMPLES[0], m = X.reviewMarkdown(X.reviewChange(s.current, s.plan), { current: 'a.conf', plan: 'b.sh' });
  for (const re of [/\*\*Risk: High\.\*\*/, /## Commands to check\n\n- Line 10/, /- \[ \] Save a UCS/, /```diff/, /## Undo script/]) assert(re.test(m), re);
});
t('odd input does not break or hang it', () => { for (const x of ['{', '}', '"', "'", 'tmsh modify', 'tmsh modify ltm', 'create ltm pool', 'tmsh modify ltm pool pool_web members add', 'tmsh modify ltm pool pool_web members add {', '\\', 'tmsh create ltm rule x', 'a '.repeat(20000), '{ '.repeat(5000)]) review(x); });
console.log(`${n} passed`);

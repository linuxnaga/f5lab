// npm run test:as3view
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ checkAs3, readAs3, as3ToTmsh, as3Markdown, AS3_SAMPLES, LTM })');
const CONV = eval(require('../as3-converter/build.js').script() + '\n;({ convertAs3, LTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const R = X.checkAs3(X.AS3_SAMPLES[0].text), T = R.findings.map(f => `${f.sev} ${f.title}`).join('\n');

t('reads tenants, applications and objects', () => { assert.deepEqual(R.counts, { tenants: 2, apps: 4, objects: 13, services: 4 }); assert.equal(R.R.action, 'deploy'); assert.equal(R.M.warnings.length, 0, 'the tmsh it writes parses'); });
t('AS3 checks: dangling pointer, clash with redirect80, HTTPS without TLS, unread classes, bigip references', () => {
  for (const re of [/error \/Api\/Batch\/batch_vs: pool "batch_pool" is not in the declaration/, /error \/Shop\/Legacy\/legacy_vs and \/Shop\/Web\/web_vs \(redirect80\) both listen on 10.1.10.100:80/, /error \/Api\/Main\/api_vs: Service_HTTPS needs serverTLS/,
    /info 1 WAF_Policy object not read here/, /info 3 objects must already exist on the BIG-IP/]) assert(re.test(T), re);
  assert(!/listen on the same address|parses HTTP on port 443/.test(T), 'LTM repeats are left out');
});
t('LTM checks run on what AS3 creates', () => {
  for (const re of [/error Monitor \/Shop\/Web\/web_mon: timeout \(10s\) is not longer than interval/, /warn Pool \/Shop\/Web\/web_pool has priority groups, but priority group activation is off/, /warn Monitor \/Shop\/Web\/web_mon: the send string does not end with a blank line/, /warn Profile \/Shop\/Web\/web_tls allows weak ciphers/]) assert(re.test(T), re);
  const v = R.M.vss.get('vs:/Shop/Web/web_vs'); assert.equal(v.pool, '/Shop/Web/web_pool'); assert.equal(v.snat.type, 'automap'); assert(v.rules.includes('/Shop/Web/block_admin'));
  assert(R.M.vss.has('vs:/Shop/Web/web_vs-Redirect-'), 'redirect80 makes a port 80 virtual server');
});
t('round trip: bigip.conf to AS3 (converter) and back keeps every virtual server', () => {
  for (const s of CONV.LTM.SAMPLES) {
    const M0 = CONV.LTM.buildModel(s.text), decl = CONV.convertAs3(M0).decl, back = X.checkAs3(JSON.stringify(decl));
    assert(!back.error, back.error); assert.equal(back.M.warnings.length, 0, s.name);
    const conv = decl.declaration.Converted ? Object.values(decl.declaration.Converted).filter(a => a && a.class === 'Application').flatMap(a => Object.values(a).filter(o => o && /^Service_/.test(o.class))).length : 0;
    const vs = [...back.M.vss.values()].filter(v => !v.ghost && !/-Redirect-$/.test(v.name)).length;
    assert.equal(vs, conv, `${s.name}: services in, virtual servers out`);
  }
});
t('not AS3, bad JSON, bare ADC', () => {
  assert(/not valid JSON/.test(X.checkAs3('{').error)); assert(/no "class": "ADC"/.test(X.checkAs3('{"a":1}').error));
  assert.equal(X.checkAs3(JSON.stringify({ class: 'ADC', schemaVersion: '3.50.0', T: { class: 'Tenant', A: { class: 'Application', p: { class: 'Pool', members: [] } } } })).counts.objects, 1);
});
t('Markdown', () => { const md = X.as3Markdown(R); assert(md.startsWith('# AS3 declaration: shop-and-api')); assert(/- \*\*Web\*\*: web_vs \(Service_HTTPS\)/.test(md)); });
console.log(`${n} passed`);

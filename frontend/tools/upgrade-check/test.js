// npm run test:upgrade
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ readiness, upgradeMarkdown, UPG_SAMPLES, LTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = X.UPG_SAMPLES[0], U = X.readiness(S.text, { target: S.target }), T = U.findings.map(f => `${f.area} ${f.sev} ${f.title}`).join('\n');

t('old config: every planted problem, in its area', () => {
  for (const re of [/load error Line 49 could not be read/, /load error Virtual server vs_api uses pool api_pool, which does not exist/, /old warn iRule legacy_redirect: Old v9 syntax: http_uri/, /old info iRule legacy_redirect: matchclass is deprecated/,
    /old warn SPDY profile on 1 virtual server/, /old warn 1 Application Acceleration Manager \(AAM\) object/, /old info 1 iApp application service/, /crypto warn Certificate old_site.crt has a 1024-bit RSA key/,
    /crypto warn Client SSL profile clientssl_old allows weak ciphers/, /crypto warn The management web interface accepts old TLS/, /plan warn A jump of 5 major versions, 12.1.3 to 17.1.2/, /plan warn Version 12.1.3 is old/,
    /plan info 1 external monitor with scripts/, /plan info License service check date: 2017-05-12/]) assert(re.test(T), 'missing: ' + re);
  assert.equal(U.version, '12.1.3'); assert.deepEqual(U.modules, ['ltm (nominal)', 'asm (nominal)', 'am (nominal)']); assert.equal(U.ha, true);
});
t('checklist follows the config', () => {
  const steps = U.steps.map(s => s[0]).join('\n'); assert(/Upgrade the standby unit first/.test(steps)); assert(/Check the license date shown above/.test(steps));
  const single = X.readiness('#TMSH-VERSION: 17.1.0\nltm pool /Common/p { }\n'); assert(!/standby/.test(single.steps.map(s => s[0]).join(' ')));
});
t('version rules: downgrade, same, close', () => {
  const tx = '#TMSH-VERSION: 16.1.3\nltm pool /Common/p { }\n', f = tg => X.readiness(tx, { target: tg }).findings.map(x => x.title).join('\n');
  assert(/15.1.10 is older than 16.1.3/.test(f('15.1.10'))); assert(/already running/.test(f('16.1.3'))); assert(!/jump|older|old$/.test(f('17.1.2'))); assert(/A jump of 2 major versions/.test(f('18.0')));
});
t('a clean, current config has nothing to fix', () => {
  const R = X.readiness(X.LTM.SAMPLES[0].text.replace(/#TMSH-VERSION: \S+/, '#TMSH-VERSION: 17.1.0'), { target: '17.1.2' });
  assert.deepEqual(R.findings.filter(f => f.sev !== 'info').map(f => f.title), []);
});
t('only real blockers count as load errors', () => {
  const T2 = X.readiness(X.LTM.SAMPLES[1].text).findings.filter(f => f.area === 'load').map(f => f.title);
  assert(T2.length > 0); for (const x of T2) assert(/could not be read|not defined|does not exist|not in this config|missing|iRule/i.test(x), x);
});
t('Markdown', () => { const md = X.upgradeMarkdown(U, { target: S.target }); assert(md.startsWith('# Upgrade readiness')); assert(/## Could stop the config loading/.test(md)); assert(/## Checklist\n\n1\. \*\*Fix what stops the config loading\*\*/.test(md)); });
t('empty input', () => { const E = X.readiness(''); assert.equal(E.empty, true); assert.deepEqual(E.findings, []); });
console.log(`${n} passed`);

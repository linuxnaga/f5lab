/* ---------- 2. Upgrade readiness ----------
 * What in a config is worth fixing before a BIG-IP upgrade, from what the config itself shows:
 *   - blockers: lines and references that stop a config loading, and iRules BIG-IP refuses;
 *   - deprecated and legacy features (v9 iRule syntax, matchclass, SPDY, AAM, iApps);
 *   - crypto that newer TLS stacks and clients reject;
 *   - a checklist built from the config (modules, HA, license date when the license is included).
 * It holds no table of what each version removed: those facts belong to F5's release notes for
 * the target version, which the checklist points to.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RANK = { error: 0, warn: 1, info: 2 };
const AREAS = [['load', 'Could stop the config loading'], ['old', 'Deprecated or legacy'], ['crypto', 'Crypto newer clients and TLS stacks reject'], ['plan', 'Plan for this upgrade']];
const ver = s => { const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(String(s || '').trim()); return m ? [+m[1], +(m[2] || 0), +(m[3] || 0)] : null; };
const cmpVer = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

function readiness(text, opts = {}) {
  const t = String(text || ''), now = opts.now || Date.now(), out = [], add = (area, sev, title, detail = '', fix = '', where = '') => out.push({ area, sev, title, detail, fix, where });
  const { objects, warnings } = parseConfig(t);
  const U = { version: (/^#TMSH-VERSION:\s*(\S+)/m.exec(t) || [])[1] || '', hostname: (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(t) || [])[1] || '', modules: [], ha: false, licenseDate: '', counts: {}, findings: out, empty: !objects.length };
  if (!objects.length) return U;
  for (const o of objects) {
    if (o.kind === 'sys provision' && /^(nominal|dedicated|minimum)$/.test(val(o.entries, 'level'))) U.modules.push(`${o.name} (${val(o.entries, 'level')})`);
    if (o.kind === 'cm device-group' && val(o.entries, 'type') === 'sync-failover') U.ha = true;
  }
  U.licenseDate = (/Service check date\s*:\s*(\d{8})/i.exec(t) || [])[1] || '';
  // 1. Blockers
  for (const w of warnings) add('load', 'error', `Line ${w.line} could not be read`, w.msg, 'BIG-IP would refuse this file too. Fix the line before you save the UCS.');
  const M = /^(ltm|net) /m.test(t) ? LTM.buildModel(t, { now }) : null;
  if (M) for (const i of M.issues) if (i.sev === 'error' && /is not defined|does not exist|is not in this config|missing/i.test(i.title)) add('load', 'error', i.title, `${i.detail ? i.detail + ' ' : ''}A reference to an object that does not exist stops the whole config loading.`, i.fix);
  const R = /^(ltm|gtm) rule\s/m.test(t) ? IRULE.readRules(t, { now }) : { rules: [] };
  for (const r of R.rules) for (const f of r.findings) {
    const where = `iRule ${bare(r.name)}, line ${f.line + r.offset}`;
    if (f.sev === 'error' && /^(Extra \]|Unclosed|No events|Unbalanced)/.test(f.title)) add('load', 'error', `iRule ${bare(r.name)}: ${f.title}`, `${f.detail} BIG-IP checks iRules when it loads the config, and refuses ones it cannot parse.`, f.fix, where);
    else if (/is not an event this page knows/.test(f.title)) add('load', 'warn', `iRule ${bare(r.name)}: ${f.title}`, f.detail, f.fix, where);
    else if (/^Old v9 syntax|matchclass|findclass/.test(f.title)) add('old', f.sev === 'info' ? 'info' : 'warn', `iRule ${bare(r.name)}: ${f.title}`, `${f.detail} Deprecated commands can be dropped in any release, so the iRule may stop loading after an upgrade.`, f.fix, where);
  }
  // 2. Deprecated and legacy features
  const kinds = new Map(); for (const o of objects) kinds.set(o.kind, [...(kinds.get(o.kind) || []), o]);
  const list = (k, re) => [...kinds].filter(([kk]) => re.test(kk)).flatMap(([, l]) => l);
  const spdy = list('', /^ltm profile spdy$/), spdyUse = M ? [...M.vss.values()].filter(v => v.profiles.some(p => /\/spdy$/.test(p.name) || spdy.some(s => canon(s.name) === p.name))) : [];
  if (spdy.length || spdyUse.length) add('old', 'warn', `SPDY profile${spdyUse.length ? ` on ${plural(spdyUse.length, 'virtual server')}` : ''}`, `Browsers dropped SPDY years ago in favour of HTTP/2, and newer BIG-IP versions may not include the profile.${spdyUse.length ? ` Used by ${spdyUse.map(v => bare(v.name)).join(', ')}.` : ''}`, 'Replace it with an HTTP/2 profile, and check the target version\'s release notes.');
  const aam = list('', /^(wam|wom) /);
  if (aam.length) add('old', 'warn', `${plural(aam.length, 'Application Acceleration Manager (AAM) object')}`, 'AAM (WAM and WOM) is end of life. Check that your target version still includes it before you upgrade, or remove these objects.', 'Use the web acceleration and compression profiles in LTM instead.');
  const iapps = list('', /^sys application service$/);
  if (iapps.length) add('old', 'info', `${plural(iapps.length, 'iApp application service')}`, `${iapps.slice(0, 5).map(o => bare(o.name)).join(', ')}${iapps.length > 5 ? ' and more' : ''}. iApp templates are legacy: F5 moved to AS3 and FAST templates. Objects owned by an iApp can only be changed through it, and a template written for an old version can fail on a new one.`, 'Check each template is supported on the target version, or move the application to AS3.');
  const ext = list('', /^ltm monitor external$/);
  if (ext.length) add('plan', 'info', `${plural(ext.length, 'external monitor')} with scripts`, `${ext.map(o => bare(o.name)).join(', ')}. The scripts are files on the box; newer versions may ship different shells, Python or curl.`, 'Test each script on the target version.');
  // 3. Crypto
  if (M) {
    const S = SSL.sslReport(M, now);
    for (const f of S.findings) {
      if (/allows SSLv3|allows weak ciphers|accepts TLS 1\.0|-bit RSA key|insecure renegotiation/.test(f.title)) add('crypto', /SSLv3/.test(f.title) ? 'error' : f.sev === 'info' ? 'info' : 'warn', f.title, `${f.detail} Newer TLS libraries turn off old protocols and ciphers, so settings like this can stop working, or keep working only for clients that are themselves out of date.`, f.fix);
    }
  }
  const httpd = objects.find(o => o.kind === 'sys httpd');
  const proto = httpd ? (val(httpd.entries, 'ssl-protocol') || '').replace(/"/g, '') : '', on = v => new RegExp(`(^|\\s)\\+?${v}(?![._\\d])`).test(proto) || (/(^|\s)all\b/.test(proto) && !new RegExp(`[-!]${v}(?![._\\d])`).test(proto));
  if (httpd && (on('SSLv3') || on('TLSv1'))) add('crypto', 'warn', 'The management web interface accepts old TLS', `ssl-protocol is "${val(httpd.entries, 'ssl-protocol')}".`, 'Allow TLS 1.2 and 1.3 only.');
  // 4. Versions and the plan
  const from = ver(U.version), to = ver(opts.target);
  if (from && to) {
    if (cmpVer(to, from) < 0) add('plan', 'error', `${opts.target} is older than ${U.version}`, 'A UCS saved on a newer version cannot be loaded on an older one. Going back means booting the old volume, or rebuilding.', 'Pick a target newer than the running version.');
    else if (to[0] - from[0] >= 2) add('plan', 'warn', `A jump of ${to[0] - from[0]} major versions, ${U.version} to ${opts.target}`, 'Some old versions cannot go straight to a much newer one, and every major version in between changed defaults.', 'Check F5\'s supported upgrade paths for both versions, and read the release notes of each major version you skip.');
    else if (cmpVer(to, from) === 0) add('plan', 'info', `${opts.target} is the version already running`, '');
  }
  if (from && from[0] <= 12) add('plan', 'warn', `Version ${U.version} is old`, 'Versions this old are past end of software development, and a direct upgrade to a current version may not be supported.', 'Check F5\'s supported upgrade paths; you may need an intermediate version.');
  if (U.licenseDate) {
    const d = `${U.licenseDate.slice(0, 4)}-${U.licenseDate.slice(4, 6)}-${U.licenseDate.slice(6)}`;
    add('plan', 'info', `License service check date: ${d}`, 'Each BIG-IP version has a license check date. If the service check date in the license is older, the upgraded system does not load its config until the license is reactivated.', 'Compare it with the license check date of the target version, and reactivate the license first if it is older.');
  }
  out.sort((a, b) => AREAS.findIndex(x => x[0] === a.area) - AREAS.findIndex(x => x[0] === b.area) || RANK[a.sev] - RANK[b.sev]);
  U.counts = { error: out.filter(f => f.sev === 'error').length, warn: out.filter(f => f.sev === 'warn').length, info: out.filter(f => f.sev === 'info').length };
  U.steps = checklist(U, opts);
  return U;
}
function checklist(U, opts) {
  const s = [
    ['Fix what stops the config loading', 'Run tmsh load sys config verify on the current version: it reports errors without changing anything.'],
    ['Save a UCS and copy it off the box', 'tmsh save sys ucs pre-upgrade.ucs, then copy /var/local/ucs/pre-upgrade.ucs somewhere safe. Keep a qkview too.'],
    [U.licenseDate ? 'Check the license date shown above' : 'Check the license service check date', U.licenseDate ? 'Reactivate the license before upgrading if it is older than the target version\'s license check date.' : 'grep "Service check date" /config/bigip.license, and reactivate the license first if it is older than the target version\'s license check date.'],
    ['Read the target version\'s release notes', `Look for removed features and changed defaults${U.modules.length ? `, for these modules: ${U.modules.join(', ')}` : ''}${opts.target ? `, in ${opts.target} and every major version between` : ''}.`],
    ['Install on an inactive volume', 'tmsh install sys software image <file> volume <HD1.x> leaves the running volume as it is, so you can boot back to it.'],
  ];
  if (U.ha) s.push(['Upgrade the standby unit first', 'Make sure the pair is in sync, upgrade the standby, fail over to it and test, then upgrade the other unit. Do not sync while the units run different versions.']);
  s.push(['After the reboot, check', 'tmsh show sys software status, tmsh show sys mcp-state (running), the LTM log for load errors, pool status and a test through each important virtual server.']);
  return s;
}
function upgradeMarkdown(U, opts = {}) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# Upgrade readiness\n\n${[U.hostname && `Host: ${U.hostname}`, U.version && `Running: ${U.version}`, opts.target && `Target: ${opts.target}`, U.modules.length && `Modules: ${U.modules.join(', ')}`].filter(Boolean).join('  \n')}\n\n${plural(U.counts.error, 'error')}, ${plural(U.counts.warn, 'warning')}, ${plural(U.counts.info, 'note')}.\n`
    + AREAS.map(([k, l]) => { const f = U.findings.filter(x => x.area === k); return f.length ? `\n## ${l}\n\n${f.map(x => `- **${sev[x.sev]}**: ${x.title}${x.where ? ` (${x.where})` : ''}${x.detail ? `\n  ${x.detail}` : ''}${x.fix ? `\n  Fix: ${x.fix}` : ''}`).join('\n')}\n` : ''; }).join('')
    + `\n## Checklist\n\n${U.steps.map(([a, b], i) => `${i + 1}. **${a}**. ${b}`).join('\n')}\n`;
}

/* ---------- 2. Hardening check ----------
 * Reads the settings that decide who can manage a BIG-IP and how: web and SSH access, accounts,
 * SNMP, logging, time, port lockdown and TLS. Every control has a result an auditor can use:
 * pass, fail, review (a person decides) or unknown. A setting whose object is not in the file is
 * "unknown", never "pass": exports often leave these objects out, and the default depends on the
 * version. Nothing here runs anything; commands go into a script for a person to read.
 */
const hbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const hplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const HAREAS = ['Management access', 'Accounts and passwords', 'SNMP', 'Logging and time', 'Network exposure', 'TLS and applications'];
const RESULT = { fail: 'Fail', review: 'Review', unknown: 'Not in this file', pass: 'Pass' };
const HRANK = { fail: 0, review: 1, unknown: 2, pass: 3 };
const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8', 'fc00::/7', 'fe80::/10'].map(x => LTM.parseCidr(x));
// What to run on the box so that nothing is unknown. all-properties shows defaults too.
const ASK = 'tmsh -q -c "list sys httpd all-properties; list sys sshd all-properties; list sys snmp all-properties; list sys ntp all-properties; list sys syslog all-properties; list sys global-settings all-properties; list sys management-ip; list cli global-settings all-properties; list auth password-policy all-properties; list auth source all-properties; list auth remote-user all-properties; list auth ldap all-properties; list auth user; list sys db systemauth.disablerootlogin; list net self" > hardening.txt';

// What the person types goes into a shell script, so only addresses and networks get through.
function readList(s, { cidr = false } = {}) {
  const ok = [], bad = [];
  for (const x of String(s || '').split(/[\s,;]+/).filter(Boolean)) {
    const good = cidr ? LTM.parseCidr(x) && /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(x) : LTM.parseIp(x) && /^[0-9a-f:.]+$/i.test(x) || (/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(x) && !/^[\d.]+$/.test(x));
    (good ? ok : bad).push(x);
  }
  return { ok: [...new Set(ok)], bad };
}
// httpd and sshd take address/netmask for IPv4.
function allowForm(c) {
  const n = LTM.parseCidr(c); if (!n || n.bits !== 32) return c;
  if (n.len === 32) return c.split('/')[0];
  const dot = v => [24n, 16n, 8n, 0n].map(s => (v >> s) & 255n).join('.'), mask = n.len ? (0xffffffffn << BigInt(32 - n.len)) & 0xffffffffn : 0n;
  return `${dot(n.v & mask)}/${dot(mask)}`;
}

function hardenReport(text, opts = {}) {
  const t = String(text || ''), { objects } = parseConfig(t), out = [];
  const one = k => objects.find(o => o.kind === k), all = k => objects.filter(o => o.kind === k);
  const db = n => { const o = all('sys db').find(x => x.name.toLowerCase() === n); return o ? val(o.entries, 'value') : null; };
  const nets = opts.nets || [], ntp = opts.ntp || [], logs = opts.syslog || [];
  const add = (id, area, title, result, found, extra = {}) => {
    const c = { id, area, title, result, found, why: '', cmd: [], undo: [], risk: '', need: '', ...extra };
    // Names and lists come from the file: one that the shell would act on never reaches a script.
    if ([...c.cmd, ...c.undo].some(x => /[`$;|&<>\\\n"']/.test(x.replace(/'[^']*'/g, '')))) { c.cmd = []; c.undo = []; c.found += ' A name in this config holds characters a script should not carry, so no command is written.'; }
    out.push(c);
  };
  const [A_MG, A_AC, A_SN, A_LO, A_NE, A_TL] = HAREAS;
  // A control read from one object: unknown when the object is not in the file.
  const from = (kind, id, area, title, f, extra = {}) => {
    const o = one(kind);
    if (!o) { add(id, area, title, 'unknown', `${kind} is not in this file.`, { why: extra.why || '', check: `tmsh list ${kind} all-properties` }); return; }
    const r = f(o.entries, k => val(o.entries, k)); if (r) add(id, area, title, r[0], r[1], { ...extra, ...(r[2] || {}) });
  };
  const listOf = (es, k) => { const e = ent(es, k); return e ? e.block ? LTM.words(e.block) : e.vals.filter(x => x !== 'none') : []; };
  const openTo = l => l.filter(x => /^(all|any|0\.0\.0\.0(\/0(\.0\.0\.0)?)?|::\/0)$/i.test(x));
  const secs = v => /^\d+$/.test(v) ? +v : 0;

  /* 1. Management access */
  for (const [kind, id, what, name] of [['sys httpd', 'web-allow', 'The web interface (and REST API)', 'httpd'], ['sys sshd', 'ssh-allow', 'SSH', 'sshd']])
    from(kind, id, A_MG, `${what} is limited to management networks`, es => {
      const e = ent(es, 'allow'), l = e ? listOf(es, 'allow') : ['ALL'], open = openTo(l);
      const undo = [`tmsh modify sys ${name} allow replace-all-with { ${l.join(' ')} }`];
      if (!open.length) return ['pass', l.length ? `Allowed: ${l.join(', ')}.` : 'Nobody is allowed.'];
      return ['fail', e ? `Every address is allowed (${open.join(', ')}).` : 'No allow list is set, so every address is allowed (the default).',
        nets.length ? { cmd: [`tmsh modify sys ${name} allow replace-all-with { ${nets.map(allowForm).join(' ')} }`], undo, risk: 'lockout' } : { need: 'nets' }];
    }, { why: `Anyone who can reach the management address can try to log in, and flaws in the management interface can be used without a login. Only the networks administrators work from should reach it.` });
  from('sys httpd', 'web-idle', A_MG, 'Web sessions end after 20 minutes idle or less', (es, v) => { const s = v('auth-pam-idle-timeout') === '' ? 1200 : secs(v('auth-pam-idle-timeout')); return s > 0 && s <= 1200 ? ['pass', `${s} seconds.`] : ['fail', s ? `${s} seconds.` : 'Sessions never time out.', { cmd: ['tmsh modify sys httpd auth-pam-idle-timeout 1200'], undo: [`tmsh modify sys httpd auth-pam-idle-timeout ${s}`], risk: 'safe' }]; }, { why: 'An unlocked workstation with an open session is enough to change the BIG-IP.' });
  from('sys sshd', 'ssh-idle', A_MG, 'SSH sessions time out when idle', (es, v) => { const s = secs(v('inactivity-timeout')); return s ? [s <= 3600 ? 'pass' : 'review', `${s} seconds.`] : ['fail', 'No timeout is set (the default).', { cmd: ['tmsh modify sys sshd inactivity-timeout 900'], undo: ['tmsh modify sys sshd inactivity-timeout 0'], risk: 'safe' }]; }, { why: 'Forgotten SSH sessions stay logged in.' });
  from('cli global-settings', 'tmsh-idle', A_MG, 'tmsh sessions time out when idle', (es, v) => { const s = v('idle-timeout'); return secs(s) ? ['pass', `${s} minutes.`] : ['fail', 'No timeout is set (the default).', { cmd: ['tmsh modify cli global-settings idle-timeout 15'], undo: ['tmsh modify cli global-settings idle-timeout disabled'], risk: 'safe' }]; }, { why: 'An open tmsh session can change anything its account can.' });
  from('sys global-settings', 'console-idle', A_MG, 'The serial console times out when idle', (es, v) => { const s = secs(v('console-inactivity-timeout')); return s ? ['pass', `${s} seconds.`] : ['fail', 'No timeout is set (the default).', { cmd: ['tmsh modify sys global-settings console-inactivity-timeout 900'], undo: ['tmsh modify sys global-settings console-inactivity-timeout 0'], risk: 'safe' }]; }, { why: 'A console session left logged in is open to whoever reaches the rack or the console server.' });
  from('sys httpd', 'web-tls', A_MG, 'The web interface refuses TLS 1.0 and 1.1', (es, v) => {
    const p = v('ssl-protocol'); if (!p) return ['review', 'Not set, so the default of this version applies.', { check: 'tmsh list sys httpd ssl-protocol' }];
    const w = p.split(/\s+/), off = x => w.some(y => y.toLowerCase() === '-' + x), named = w.filter(x => /^\+?(SSLv\d|TLSv[\d.]+)$/i.test(x)).map(x => x.replace('+', '').toLowerCase()), everything = w.some(x => /^all$/i.test(x));
    const old = ['sslv2', 'sslv3', 'tlsv1', 'tlsv1.1'].filter(x => named.includes(x) || everything && !off(x));
    return old.length ? ['fail', `"${p}" still accepts ${old.map(x => x.replace('tlsv1.1', 'TLS 1.1').replace('tlsv1', 'TLS 1.0').replace('sslv', 'SSL ')).join(', ')}.`, { cmd: [`tmsh modify sys httpd ssl-protocol ${FIX.q('all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1')}`], undo: [`tmsh modify sys httpd ssl-protocol ${FIX.q(p)}`], risk: 'mgmt' }] : ['pass', `"${p}".`];
  }, { why: 'Old TLS versions have known weaknesses, and audits flag them on management interfaces first.' });
  from('sys sshd', 'ssh-banner', A_MG, 'SSH shows a warning banner', (es, v) => v('banner') === 'enabled' && v('banner-text') ? ['pass', 'A banner is set.'] : ['review', 'No banner is set.', { check: 'tmsh modify sys sshd banner enabled banner-text "your text"' }], { why: 'Many policies want a legal notice before login. The wording is for your organization to choose, so no command is written.' });
  const mg = all('sys management-ip');
  if (!mg.length) add('mgmt-public', A_MG, 'The management address is private', 'unknown', 'sys management-ip is not in this file.', { check: 'tmsh list sys management-ip' });
  else {
    const pub = mg.map(o => o.name.split('/')[0]).filter(a => { const ip = LTM.parseIp(a); return ip && !PRIVATE.some(n => LTM.ipIn(ip, n)); });
    add('mgmt-public', A_MG, 'The management address is private', pub.length ? 'review' : 'pass', pub.length ? `${pub.join(', ')} is not a private address.` : mg.map(o => o.name).join(', ') + '.', { why: 'A management interface that can be reached from the internet is the usual way BIG-IPs are attacked. A public address behind a firewall can be fine: check that it is.' });
  }

  /* 2. Accounts */
  const PP = 'auth password-policy';
  from(PP, 'pw-enforced', A_AC, 'The password policy is enforced', (es, v) => v('policy-enforcement') === 'disabled' ? ['fail', 'Enforcement is off.', { cmd: [`tmsh modify ${PP} policy-enforcement enabled`], undo: [`tmsh modify ${PP} policy-enforcement disabled`], risk: 'safe' }] : v('policy-enforcement') === 'enabled' ? ['pass', 'Enforced.'] : ['review', 'Not set, so the default of this version applies.', { check: `tmsh list ${PP} policy-enforcement` }], { why: 'Without enforcement, every other password setting is only a suggestion.' });
  from(PP, 'pw-length', A_AC, 'Passwords have at least 12 characters', (es, v) => { const n = secs(v('minimum-length')) || 6; return n >= 12 ? ['pass', `${n}.`] : ['fail', `${n}${v('minimum-length') ? '' : ' (the default)'}.`, { cmd: [`tmsh modify ${PP} minimum-length 12`], undo: [`tmsh modify ${PP} minimum-length ${n}`], risk: 'safe' }]; }, { why: 'Short passwords are guessed. Existing passwords are not checked again; new ones are.' });
  from(PP, 'pw-mix', A_AC, 'Passwords mix letters, digits and signs', (es, v) => { const K = ['required-lowercase', 'required-uppercase', 'required-numeric', 'required-special'], miss = K.filter(k => !secs(v(k))); return miss.length ? ['fail', `Not required: ${miss.map(k => k.replace('required-', '')).join(', ')}.`, { cmd: [`tmsh modify ${PP} ${miss.map(k => k + ' 1').join(' ')}`], undo: [`tmsh modify ${PP} ${miss.map(k => k + ' 0').join(' ')}`], risk: 'safe' }] : ['pass', 'All four are required.']; }, { why: 'Many policies ask for this. If yours prefers long passphrases without rules, mark it as accepted.' });
  from(PP, 'pw-lockout', A_AC, 'Accounts lock after failed logins', (es, v) => { const n = secs(v('max-login-failures')); return n ? [n <= 10 ? 'pass' : 'review', `After ${n}.`] : ['fail', 'Accounts never lock (the default).', { cmd: [`tmsh modify ${PP} max-login-failures 5`], undo: [`tmsh modify ${PP} max-login-failures 0`], risk: 'mgmt' }]; }, { why: 'Without a lock, passwords can be tried without limit. A lock also lets an attacker lock an administrator out, which is one more reason to limit who can reach the login page.' });
  from(PP, 'pw-memory', A_AC, 'Old passwords cannot be used again', (es, v) => { const n = secs(v('password-memory')); return n ? ['pass', `The last ${n} are remembered.`] : ['fail', 'None are remembered (the default).', { cmd: [`tmsh modify ${PP} password-memory 5`], undo: [`tmsh modify ${PP} password-memory 0`], risk: 'safe' }]; }, { why: 'A password changed after a leak should not come back.' });
  const root = db('systemauth.disablerootlogin');
  if (root === null) add('root-login', A_AC, 'Root cannot log in', 'unknown', 'sys db systemauth.disablerootlogin is not in this file.', { check: 'tmsh list sys db systemauth.disablerootlogin' });
  else add('root-login', A_AC, 'Root cannot log in', root === 'true' ? 'pass' : 'fail', root === 'true' ? 'Root login is off.' : 'Root can log in over SSH and on the console.', root === 'true' ? {} : { cmd: ['tmsh modify sys db systemauth.disablerootlogin value true'], undo: ['tmsh modify sys db systemauth.disablerootlogin value false'], risk: 'lockout', why: 'Root is a shared account: the audit log cannot say who used it. First check that another administrator account with shell access works.' });
  const users = all('auth user');
  if (!users.length) add('shell-users', A_AC, 'Few accounts have a shell', 'unknown', 'auth user is not in this file (bigip_user.conf has it).', { check: 'tmsh list auth user' });
  else {
    const bash = users.filter(u => val(u.entries, 'shell') === 'bash').map(u => hbare(u.name)), admins = users.filter(u => /role admin\b/.test(LTM.words(u.entries).join(' '))).map(u => hbare(u.name));
    add('shell-users', A_AC, 'Few accounts have a shell', bash.length ? 'review' : 'pass', bash.length ? `bash: ${bash.join(', ')}.` : 'No account has bash.', { why: 'A bash user can change files outside the configuration, and the audit log sees less of it. tmsh is enough for most work.' });
    add('admins', A_AC, 'Administrators are the people you expect', 'review', admins.length ? `Administrator role: ${admins.join(', ')}.` : 'No account has the administrator role in this file.', { why: 'Only a person can say whether each of these still needs the role.' });
  }
  from('auth source', 'remote-auth', A_AC, 'Logins use a central directory', (es, v) => { const s = v('type') || 'local'; return s === 'local' ? ['review', 'Accounts are local to this box.'] : ['pass', `Logins are checked with ${s}.`]; }, { why: 'With local accounts, somebody who leaves has to be removed from every box by hand.' });
  from('auth remote-user', 'remote-default', A_AC, 'Unknown directory users get no access', (es, v) => { const r = v('default-role') || 'no-access'; return r === 'no-access' ? ['pass', 'Directory users without a role are refused.'] : ['fail', `Directory users without a role of their own become ${r}.`, { cmd: ['tmsh modify auth remote-user default-role no-access'], undo: [`tmsh modify auth remote-user default-role ${r}`], risk: 'lockout' }]; }, { why: 'With a default role, everybody in the directory can log in. First give your administrators a role by group (auth remote-role), or they lose access.' });
  for (const o of all('auth ldap')) { const s = val(o.entries, 'ssl'); add('ldap-tls', A_AC, 'The directory is asked over TLS', /^(enabled|start-tls)$/.test(s) ? 'pass' : 'fail', /^(enabled|start-tls)$/.test(s) ? `ssl ${s}.` : 'LDAP without TLS: administrator passwords cross the network in clear text.', { why: 'Turning TLS on needs the directory server to offer it and its CA certificate here, so no command is written.' }); }

  /* 3. SNMP */
  const sn = one('sys snmp');
  if (!sn) for (const [id, title] of [['snmp-allow', 'SNMP is limited to monitoring servers'], ['snmp-public', 'No well-known SNMP community']]) add(id, A_SN, title, 'unknown', 'sys snmp is not in this file.', { check: 'tmsh list sys snmp all-properties' });
  else {
    const l = listOf(sn.entries, 'allowed-addresses'), open = openTo(l);
    add('snmp-allow', A_SN, 'SNMP is limited to monitoring servers', open.length ? 'fail' : 'pass', open.length ? 'Every address may ask.' : l.length ? `Allowed: ${l.join(', ')}.` : 'Only this box itself (the default).', { why: 'SNMP v1 and v2c send the community in clear text and give away the whole configuration layout.', ...(open.length ? nets.length ? { cmd: [`tmsh modify sys snmp allowed-addresses replace-all-with { 127.0.0.0/8 ${nets.join(' ')} }`], undo: [`tmsh modify sys snmp allowed-addresses replace-all-with { ${l.join(' ')} }`], risk: 'monitoring' } : { need: 'nets' } : {}) });
    const com = sub(sn.entries, 'communities').filter(e => e.key), weak = com.filter(e => /^(public|private|snmp|cisco|f5|admin|community)$/i.test(val(e.block, 'community-name') || hbare(e.key)));
    const line = e => `${canon(e.key)} { ${(e.block || []).map(x => `${x.key} ${x.vals.map(v => FIX.q(v)).join(' ')}`).join(' ')} }`;
    add('snmp-public', A_SN, 'No well-known SNMP community', weak.length ? 'fail' : 'pass', weak.length ? `${weak.map(e => `${hbare(e.key)} uses "${val(e.block, 'community-name') || hbare(e.key)}"`).join(', ')}.` : com.length ? `${hplural(com.length, 'community', 'communities')}, none with a well-known name.` : 'There are no communities.', { why: 'Scanners try these names first.', ...(weak.length ? { cmd: [`tmsh modify sys snmp communities delete { ${weak.map(e => canon(e.key)).join(' ')} }`], undo: [`tmsh modify sys snmp communities add { ${weak.map(line).join(' ')} }`], risk: 'monitoring' } : {}) });
    const rw = com.filter(e => val(e.block, 'access') === 'rw'); if (rw.length) add('snmp-write', A_SN, 'SNMP cannot change anything', 'fail', `${rw.map(e => hbare(e.key)).join(', ')} may write.`, { why: 'A community with write access is a password sent in clear text that can change the box.', cmd: [`tmsh modify sys snmp communities modify { ${rw.map(e => `${canon(e.key)} { access ro }`).join(' ')} }`], undo: [`tmsh modify sys snmp communities modify { ${rw.map(e => `${canon(e.key)} { access rw }`).join(' ')} }`], risk: 'monitoring' });
  }

  /* 4. Logging and time */
  from('sys ntp', 'ntp', A_LO, 'Time comes from two or more NTP servers', es => { const l = listOf(es, 'servers'); return l.length >= 2 ? ['pass', `${l.join(', ')}.`] : [l.length ? 'review' : 'fail', l.length ? `Only ${l[0]}.` : 'No server is set.', ntp.filter(x => !l.includes(x)).length ? { cmd: [`tmsh modify sys ntp servers add { ${ntp.filter(x => !l.includes(x)).join(' ')} }`], undo: [`tmsh modify sys ntp servers delete { ${ntp.filter(x => !l.includes(x)).join(' ')} }`], risk: 'safe' } : { need: 'ntp' }]; }, { why: 'Logs with a wrong clock cannot be matched with other systems, certificates are judged by it, and HA pairs need units that agree.' });
  from('sys syslog', 'syslog', A_LO, 'Logs are sent to another system', es => {
    const r = sub(es, 'remote-servers').filter(e => e.key), inc = /\b(destination|udp|tcp|network)\b/.test(val(es, 'include'));
    if (r.length) return ['pass', `To ${r.map(e => val(e.block, 'host') || hbare(e.key)).join(', ')}.`];
    if (inc) return ['pass', 'Through a syslog-ng include.'];
    return ['fail', 'Logs stay on this box only.', logs.length ? { cmd: [`tmsh modify sys syslog remote-servers add { ${logs.map((h, i) => `f5tk_remote${i + 1} { host ${h} remote-port 514 }`).join(' ')} }`], undo: [`tmsh modify sys syslog remote-servers delete { ${logs.map((_, i) => `f5tk_remote${i + 1}`).join(' ')} }`], risk: 'safe' } : { need: 'syslog' }];
  }, { why: 'Local logs roll over in days, and whoever takes over the box can delete them.' });
  const aud = db('config.auditing');
  if (aud !== null) add('audit', A_LO, 'Changes are written to the audit log', aud === 'disable' ? 'fail' : 'pass', `config.auditing is ${aud}.`, aud === 'disable' ? { cmd: ['tmsh modify sys db config.auditing value enable'], undo: ['tmsh modify sys db config.auditing value disable'], risk: 'safe', why: 'The audit log says who changed what.' } : { why: 'The audit log says who changed what.' });

  /* 5. Network exposure: port lockdown, and 6. TLS, from the fix commands tab */
  const F = /^(ltm|net|security) /m.test(t) ? FIX.buildFixes(t, opts) : { fixes: [] }, now = opts.now || Date.now();
  const selfs = all('net self');
  if (!selfs.length) add('lockdown', A_NE, 'Self IPs do not answer for management services', 'unknown', 'net self is not in this file (bigip_base.conf has it).', { check: 'tmsh list net self' });
  else {
    const N = NET.buildNet(t, opts), open = N.selfs.filter(s => /\b(all|default)\b/.test(s.allow)), px = F.fixes.filter(f => f.area === 'Network');
    const wide = open.filter(s => /\ball\b/.test(s.allow));
    add('lockdown', A_NE, 'Self IPs do not answer for management services', wide.length ? 'fail' : open.length ? 'review' : 'pass', open.length ? `${open.map(s => `${hbare(s.name)} (${s.address}) allows ${s.allow}`).join('; ')}.` : `Port lockdown limits all ${selfs.length}.`, { why: 'Port lockdown decides which services a self IP answers: "all" opens SSH and the web interface to that network. "default" includes SSH and HTTPS too, and is usual only on HA networks.', ...(px.length ? { cmd: px.flatMap(f => f.cmd), undo: px.flatMap(f => f.undo || []), risk: 'lockout' } : {}) });
  }
  const M = /^ltm /m.test(t) ? LTM.buildModel(t, opts) : null;
  if (M) {
    const S = SSL.sslReport(M, now), used = S.profiles.filter(p => p.client && !p.builtin), old = used.filter(p => p.tls && p.tls.v10), sx = F.fixes.filter(f => f.area === 'SSL');
    const fixesFor = re => { const l = sx.filter(f => re.test(f.title)); return l.length ? { cmd: l.flatMap(f => f.cmd), undo: l.flatMap(f => f.undo || []), risk: 'clients' } : {}; };
    if (used.length) {
      add('vs-tls', A_TL, 'Applications refuse TLS 1.0 and 1.1', old.length ? 'fail' : 'pass', old.length ? `${old.map(p => hbare(p.name)).join(', ')} accept${old.length === 1 ? 's' : ''} TLS 1.0.` : `All ${hplural(used.length, 'client SSL profile')} refuse it.`, { why: 'TLS 1.0 and 1.1 are retired. Very old clients can no longer connect once they are off.', ...(old.length ? fixesFor(/accepts TLS 1\.0/) : {}) });
      const weak = sx.filter(f => /weak ciphers/.test(f.title));
      add('vs-ciphers', A_TL, 'Cipher strings have no weak entries', weak.length ? 'fail' : 'pass', weak.length ? `${weak.map(f => f.title.replace('SSL profile ', '')).join('; ')}.` : 'No profile names a weak cipher.', { why: 'RC4, 3DES, export and anonymous ciphers can be broken or downgraded to.', ...(weak.length ? fixesFor(/weak ciphers/) : {}) });
    }
    const cookies = [...M.vss.values()].filter(v => !v.ghost && v.persist.some(p => (M.persists.get('persist:' + p) || {}).ptype === 'cookie')), clear = cookies.filter(v => v.persist.some(p => (M.persists.get('persist:' + p) || {}).ptype === 'cookie' && !/^(required|preferred)$/.test((M.prop(M.persists, 'persist:', p, 'cookie-encryption') || { vals: [] }).vals.join(' '))));
    if (cookies.length) add('cookie', A_TL, 'Persistence cookies are encrypted', clear.length ? 'review' : 'pass', clear.length ? `In clear text on ${clear.map(v => hbare(v.name)).join(', ')}.` : 'All are.', { why: 'An unencrypted BIGipServer cookie holds the server\'s internal address and port, which penetration tests report. Set cookie-encryption and a passphrase of your own in the cookie persistence profile; no command is written because the passphrase has to be yours.' });
  }
  out.sort((a, b) => HAREAS.indexOf(a.area) - HAREAS.indexOf(b.area) || HRANK[a.result] - HRANK[b.result]);
  const count = { pass: 0, fail: 0, review: 0, unknown: 0 }; for (const c of out) count[c.result]++;
  const host = (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(t) || [])[1] || '', version = (/^#TMSH-VERSION:\s*(\S+)/m.exec(t) || [])[1] || '';
  return { controls: out, count, host, version, now, empty: !objects.length };
}

const HRISK = { safe: 'No traffic change', lockout: 'Can lock you out: keep the console or a second session open', mgmt: 'Affects people who manage the box', monitoring: 'Monitoring may stop working until it is updated', clients: 'Very old clients may no longer connect' };
function hardenScripts(R, off = new Set()) {
  const on = R.controls.filter(c => c.cmd.length && !off.has(c.id)), last = c => c.risk === 'lockout', date = new Date(R.now).toISOString().slice(0, 10), host = /^[\w.-]*$/.test(R.host) ? R.host || 'bigip' : 'bigip';
  const l = [...on.filter(c => !last(c)), ...on.filter(last)];           // what could lock you out comes last
  const head = w => `#!/bin/bash\n# ${w} for ${host}, made by the F5 toolkit on ${date}.\n# Read every line before you run it. Run it on each unit of an HA pair: most of these settings are not synced.\n# Keep the console, or a second logged-in session, open until you have logged in again.\nset -e\n`;
  return { count: l.length,
    fix: head('Hardening script') + `\ntmsh save sys ucs pre-harden-${date}.ucs\n` + l.map((c, i) => `\n# ${i + 1}. ${c.title}\n#    ${HRISK[c.risk] || ''}.\n${c.cmd.join('\n')}`).join('\n') + `\n\n# Log in again from a new window now. Only save when that works:\n# tmsh save sys config\necho "Done: ${hplural(l.length, 'setting')} changed in the running config, not saved yet."\n`,
    undo: head('Undo script') + [...l].reverse().map(c => `\n# Undo: ${c.title}\n${c.undo.join('\n')}`).join('\n') + `\n\ntmsh save sys config\n# If anything is still wrong: tmsh load sys ucs pre-harden-${date}.ucs\n` };
}
function hardenMarkdown(R, name = '', accepted = new Map()) {
  const c = s => String(s).replace(/[\\|]/g, '\\$&').replace(/[\r\n]+/g, ' ').replace(/[<>]/g, x => x === '<' ? '&lt;' : '&gt;');
  return `# BIG-IP hardening check\n\n${[R.host && `Host: ${R.host}`, R.version && `Version: ${R.version}`, name && `File: ${c(name)}`, `Date: ${new Date(R.now).toISOString().slice(0, 10)}`].filter(Boolean).join('  \n')}\n\n${R.count.fail} failed, ${R.count.review} to review, ${R.count.unknown} not in the file, ${R.count.pass} passed.\n\nThese are common hardening practices, not an official benchmark.\n`
    + HAREAS.map(a => { const l = R.controls.filter(x => x.area === a); return l.length ? `\n## ${a}\n\n| Control | Result | Found |\n|---|---|---|\n${l.map(x => `| ${c(x.title)} | ${accepted.has(x.id) ? 'Accepted' : RESULT[x.result]} | ${c(x.found)}${accepted.get(x.id) ? ` Accepted: ${c(accepted.get(x.id))}` : ''} |`).join('\n')}\n` : ''; }).join('');
}
const hcell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function hardenCsv(R, accepted = new Map()) {
  return [['id', 'area', 'control', 'result', 'found', 'why', 'command', 'accepted because', 'host'], ...R.controls.map(x => [x.id, x.area, x.title, accepted.has(x.id) ? 'Accepted' : RESULT[x.result], x.found, x.why, x.cmd.join('\n'), accepted.get(x.id) || '', R.host])].map(r => r.map(hcell).join(',')).join('\r\n') + '\r\n';
}

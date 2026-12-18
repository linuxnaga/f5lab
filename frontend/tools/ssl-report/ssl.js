/* ---------- 2. Certificate and SSL report ----------
 * Built on the LTM viewer's model: certificates (sys file ssl-cert), client and server SSL
 * profiles with what they inherit, and the virtual servers that use them.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const DAY = 86400e3;
const WEAK = /(^|[:!+\s-])(RC4|DES|3DES|DES-CBC3|EXPORT|EXP|NULL|MD5|aNULL|eNULL|SSLv3|ADH|AECDH)\b/i;
const ymd = t => new Date(t).toISOString().slice(0, 10);
const cnOf = s => { const m = /(?:^|[,/]\s*)CN\s*=\s*([^,/]+)/i.exec(s || ''); return m ? m[1].trim() : ''; };

function sslReport(M, now = M.now || Date.now()) {
  const { words } = LTM;
  const certs = new Map(), profiles = [], vss = [], F = [];
  const add = (sev, title, detail, ids = [], fix = '') => F.push({ sev, title, detail, ids, fix });
  // Certificates listed in the config
  for (const o of M.objects.filter(o => o.kind === 'sys file ssl-cert')) {
    const es = o.entries, v = k => val(es, k), name = canon(o.name);
    const exp = parseFloat(v('expiration-date')), subject = v('subject'), issuer = v('issuer');
    certs.set(name, { id: 'cert:' + name, name, subject, issuer, cn: cnOf(subject) || bare(name), sans: (v('subject-alternative-name') || '').split(/\s*,\s*/).map(x => x.replace(/^(DNS|IP Address|IP):/i, '')).filter(Boolean),
      exp: Number.isFinite(exp) ? exp * 1000 : NaN, days: Number.isFinite(exp) ? Math.ceil((exp * 1000 - now) / DAY) : NaN,
      keyType: /ec|ecdsa/i.test(v('key-type')) ? 'ECDSA' : /dsa/i.test(v('key-type')) && !/rsa/i.test(v('key-type')) ? 'DSA' : v('key-type') ? 'RSA' : '', keySize: parseFloat(v('key-size') || v('certificate-key-size')) || NaN,
      curve: v('certificate-key-curve-name'), selfSigned: !!subject && subject === issuer, bundle: /bundle/i.test(name) || /^\s*$/.test(subject) && /ca/i.test(name), line: o.line, obj: o, profiles: new Set(), vss: new Set(), roles: new Set() });
  }
  const certRef = (name, role, prof) => {
    if (!name || name === 'none') return null;
    name = canon(name);
    if (!certs.has(name)) certs.set(name, { id: 'cert:' + name, name, missing: true, builtin: /\/(default|ca-bundle|f5-ca-bundle|f5-irule)\.crt$/.test(name), cn: bare(name), sans: [], exp: NaN, days: NaN, profiles: new Set(), vss: new Set(), roles: new Set() });
    const c = certs.get(name); c.profiles.add(prof); c.roles.add(role); return c;
  };
  // Profiles, with what they inherit
  const chainOf = name => {
    for (let n = name, i = 0; n && i < 20; i++) {
      const p = M.profiles.get('prof:' + n);
      if (!p || p.ghost || p.builtin) return { from: n, chain: /clientssl/i.test(bare(n)) ? [{ cert: '/Common/default.crt', key: '/Common/default.key', chain: '' }] : [], builtin: true };
      const c = sub(p.es, 'cert-key-chain').filter(e => e.key).map(e => ({ cert: val(e.block, 'cert'), key: val(e.block, 'key'), chain: val(e.block, 'chain'), name: e.key }));
      if (c.length) return { from: n, chain: c };
      if (val(p.es, 'cert') && val(p.es, 'cert') !== 'none') return { from: n, chain: [{ cert: val(p.es, 'cert'), key: val(p.es, 'key'), chain: val(p.es, 'chain') }] };
      n = p.parent;
    }
    return { from: '', chain: [] };
  };
  const optsOf = name => { const e = M.prop(M.profiles, 'prof:', name, 'options'), t = M.prop(M.profiles, 'prof:', name, 'tm-options'); return [...(e ? words([e]).slice(1) : []), ...(t ? words([t]).slice(1) : [])]; };
  const usedBy = new Map();
  for (const v of [...M.vss.values()].filter(v => !v.ghost)) for (const p of v.profiles) if (p.type === 'client-ssl' || p.type === 'server-ssl') (usedBy.get(p.name) || usedBy.set(p.name, []).get(p.name)).push(v);
  for (const p of [...M.profiles.values()].filter(p => !p.ghost && (p.ptype === 'client-ssl' || p.ptype === 'server-ssl'))) {
    const client = p.ptype === 'client-ssl', users = usedBy.get(p.name) || [];
    if (p.builtin && !users.length) continue;
    const ch = client ? chainOf(p.name) : { chain: [{ cert: M.pval(p.name, 'cert'), key: M.pval(p.name, 'key'), chain: M.pval(p.name, 'chain') }].filter(x => x.cert && x.cert !== 'none'), from: p.name };
    const opts = optsOf(p.name), ciphers = M.pval(p.name, 'ciphers') || (p.builtin ? 'DEFAULT' : ''), group = M.pval(p.name, 'cipher-group');
    const explicit = !!(M.prop(M.profiles, 'prof:', p.name, 'options') || M.prop(M.profiles, 'prof:', p.name, 'tm-options'));
    const tls = { v10: explicit ? !opts.includes('no-tlsv1') && !/!TLSv1(?![._\d])/.test(ciphers) : null, v11: explicit ? !opts.includes('no-tlsv1.1') && !/!TLSv1[._]1/.test(ciphers) : null, v13: explicit ? !opts.includes('no-tlsv1.3') : null, ssl3: explicit ? !opts.includes('no-sslv3') && /SSLv3/.test(ciphers) : null };
    const P = { id: p.id, name: p.name, client, builtin: !!p.builtin, parent: p.parent, chain: ch.chain.map(x => ({ cert: canon(x.cert), key: x.key ? canon(x.key) : '', chain: x.chain && x.chain !== 'none' ? canon(x.chain) : '', name: x.name || '' })), inherited: ch.from && ch.from !== p.name ? ch.from : '',
      ciphers, group, opts, explicit, tls, sniDefault: M.pval(p.name, 'sni-default') === 'true', sniRequire: M.pval(p.name, 'sni-require') === 'true', serverName: M.pval(p.name, 'server-name'),
      peerMode: M.pval(p.name, 'peer-cert-mode') || (client ? 'ignore' : 'ignore'), caFile: M.pval(p.name, 'ca-file'), renegotiation: M.pval(p.name, 'renegotiation'), secureReneg: M.pval(p.name, 'secure-renegotiation'), users: users.map(v => v.id), line: p.line };
    profiles.push(P);
    for (const x of P.chain) { const c = certRef(x.cert, client ? 'server certificate' : 'client certificate', p.id); if (c) for (const v of users) c.vss.add(v.id); const b = x.chain && certRef(x.chain, 'chain', p.id); if (b) for (const v of users) b.vss.add(v.id); }
    if (P.caFile && P.caFile !== 'none') { const c = certRef(P.caFile, 'trusted CA', p.id); if (c) for (const v of users) c.vss.add(v.id); }
  }
  for (const v of [...M.vss.values()].filter(v => !v.ghost)) {
    const cl = v.profiles.filter(p => p.type === 'client-ssl').map(p => p.name), sv = v.profiles.filter(p => p.type === 'server-ssl').map(p => p.name);
    if (cl.length || sv.length || v.port === 443) vss.push({ id: v.id, name: v.name, dest: `${v.ip || v.host}:${v.portRaw || v.port}`, port: v.port, client: cl, server: sv, disabled: v.disabled, http: v.types.has('http') });
  }

  /* Checks */
  const prof = n => profiles.find(p => p.name === n), vsName = id => bare(id.slice(3));
  for (const c of certs.values()) {
    const L = `Certificate ${bare(c.name)}`, inUse = c.vss.size > 0, where = inUse ? ` It is used by ${[...c.vss].map(vsName).join(', ')}.` : '';
    if (c.missing && !c.builtin && M.objects.some(o => o.kind === 'sys file ssl-cert')) add('warn', `${L} is not in this config`, `A profile names it, but it is not listed. Add the output of tmsh list sys file ssl-cert to check it.`, [c.id]);
    if (!c.missing && c.keyType === 'RSA' && c.keySize < 2048) add('warn', `${L} has a ${c.keySize}-bit RSA key`, 'Current browsers reject RSA keys under 2048 bits.', [c.id], 'Reissue it with a 2048-bit or larger key.');
    if (c.keyType === 'ECDSA' && c.keySize && c.keySize < 256) add('warn', `${L} has a ${c.keySize}-bit ECDSA key`, 'Use P-256 or larger.', [c.id]);
    if (Number.isNaN(c.days)) continue;
    if (c.days < 0) add(inUse ? 'error' : 'info', `${L} expired on ${ymd(c.exp)}`, inUse ? `${c.cn}: clients get a certificate error.${where}` : `${c.cn}. Nothing uses it, so it can be deleted.`, [c.id], inUse ? 'Renew it and update the profiles that use it.' : '');
    else if (c.days < 30) add(inUse ? 'warn' : 'info', `${L} expires in ${plural(c.days, 'day')} (${ymd(c.exp)})`, `${c.cn}.${where}`, [c.id], 'Renew it now.');
    else if (c.days < 90) add('info', `${L} expires in ${plural(c.days, 'day')} (${ymd(c.exp)})`, `${c.cn}.${where}`, [c.id]);
    if (c.selfSigned && c.roles.has('server certificate') && inUse && !/\/default\.crt$/.test(c.name)) add('warn', `${L} is self-signed`, `${c.cn} is not signed by a CA, so browsers do not trust it.${where}`, [c.id], 'Use a certificate from a public or internal CA that clients trust.');
    if (!inUse && !c.roles.size && !c.missing && !c.bundle) add('info', `${L} is not used by any SSL profile`, '', [c.id]);
  }
  for (const P of profiles) {
    const L = `${P.client ? 'Client' : 'Server'} SSL profile ${bare(P.name)}`, inUse = P.users.length > 0;
    if (P.client && P.chain.some(x => /\/default\.crt$/.test(x.cert)) && inUse) add('warn', `${L} uses the built-in default.crt`, `${P.inherited ? `It inherits it from ${bare(P.inherited)}. ` : ''}That self-signed certificate names the BIG-IP, not your site.`, [P.id], 'Import the site certificate and key, and set them in cert-key-chain.');
    if (P.client && inUse) for (const x of P.chain) { const c = certs.get(x.cert); if (c && !c.selfSigned && !x.chain && !c.missing && c.issuer) add('info', `${L}: no chain for ${bare(x.cert)}`, 'Without the intermediate certificates some clients cannot build the path to a trusted root.', [P.id, c.id], 'Set chain to the CA bundle from the issuer.'); }
    const weak = P.ciphers.split(/[: ]/).filter(s => s && !/^!/.test(s) && WEAK.test(s.replace(/^[+-]/, '')));
    if (weak.length) add(inUse ? 'warn' : 'info', `${L} allows weak ciphers`, `"${P.ciphers}" turns on ${weak.join(', ')}.`, [P.id], 'Use DEFAULT, or a cipher group without RC4, 3DES, EXPORT, NULL or MD5.');
    if (P.tls.ssl3) add('error', `${L} allows SSLv3`, 'SSLv3 is broken (POODLE).', [P.id], 'Add no-sslv3 to the options.');
    if (P.client && P.tls.v10) add(inUse ? 'warn' : 'info', `${L} accepts TLS 1.0${P.tls.v11 ? ' and 1.1' : ''}`, 'TLS 1.0 and 1.1 are deprecated and fail PCI DSS.', [P.id], 'Add no-tlsv1 and no-tlsv1.1 to the options.');
    else if (P.client && P.tls.v11) add(inUse ? 'warn' : 'info', `${L} accepts TLS 1.1`, 'TLS 1.1 is deprecated.', [P.id], 'Add no-tlsv1.1 to the options.');
    if (P.client && P.tls.v13 === false && inUse) add('info', `${L} has TLS 1.3 turned off`, 'TLS 1.3 is faster and safer; it needs a cipher group on most versions.', [P.id]);
    if (!P.client && inUse && P.peerMode !== 'require') add('info', `${L} does not check the server certificate`, `peer-cert-mode is ${P.peerMode}, so BIG-IP connects to any server that answers, including an impostor.`, [P.id], 'Set peer-cert-mode require and a ca-file that signs the server certificates.');
    if (!P.client && P.peerMode === 'require' && (!P.caFile || P.caFile === 'none')) add('warn', `${L} requires a server certificate but has no CA file`, 'No certificate can be verified, so the server side fails.', [P.id]);
    if (P.renegotiation === 'enabled' && P.secureReneg === 'request' && P.client) add('info', `${L} allows insecure renegotiation`, 'secure-renegotiation is request, so old clients can renegotiate without RFC 5746.', [P.id], 'Set secure-renegotiation require.');
    if (!inUse && !P.builtin) add('info', `${L} is not used by any virtual server`, '', [P.id]);
  }
  for (const v of vss) {
    const L = `Virtual server ${bare(v.name)}`;
    if (v.client.length > 1) {
      const ps = v.client.map(prof).filter(Boolean), defs = ps.filter(p => p.sniDefault);
      if (!defs.length) add('error', `${L} has ${v.client.length} client SSL profiles but none is the SNI default`, 'With more than one client SSL profile, exactly one must have sni-default true. BIG-IP refuses this.', [v.id, ...ps.map(p => p.id)], 'Set sni-default true on the profile for clients that send no SNI.');
      if (defs.length > 1) add('error', `${L} has ${defs.length} SNI default profiles`, 'Only one client SSL profile on a virtual server can be the SNI default.', [v.id, ...defs.map(p => p.id)]);
      for (const p of ps.filter(p => !p.sniDefault && !p.serverName)) add('warn', `${L}: client SSL profile ${bare(p.name)} has no server name`, 'Without server-name this profile is only chosen as the SNI default, so it never answers its own clients.', [v.id, p.id], 'Set server-name to the host name its certificate covers.');
    }
    if (v.port === 443 && !v.client.length && v.http) add('error', `${L} parses HTTP on port 443 with no client SSL profile`, 'Clients send TLS, which the HTTP profile cannot read.', [v.id]);
  }
  const rank = { error: 0, warn: 1, info: 2 };
  F.sort((a, b) => rank[a.sev] - rank[b.sev]);
  const list = [...certs.values()].map(c => ({ ...c, profiles: [...c.profiles], vss: [...c.vss], roles: [...c.roles] })).sort((a, b) => (Number.isNaN(a.days) ? 1e9 : a.days) - (Number.isNaN(b.days) ? 1e9 : b.days) || a.name.localeCompare(b.name));
  return { certs: list, profiles, vss, findings: F, now };
}
function sslMarkdown(S) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  const rows = S.certs.filter(c => !c.missing).map(c => `| ${bare(c.name)} | ${c.cn} | ${Number.isNaN(c.exp) ? '' : ymd(c.exp)} | ${Number.isNaN(c.days) ? '' : c.days} | ${[c.keyType, c.keySize || ''].filter(Boolean).join(' ')} | ${c.vss.map(id => bare(id.slice(3))).join(', ')} |`).join('\n');
  return `# Certificate and SSL report\n\n${plural(S.certs.filter(c => !c.missing).length, 'certificate')}, ${plural(S.profiles.length, 'SSL profile')}, report date ${ymd(S.now)}.\n\n| Certificate | Common name | Expires | Days left | Key | Virtual servers |\n|---|---|---|---|---|---|\n${rows}\n\n## Findings\n\n${S.findings.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None.'}\n`;
}
const csvCell = v => /[",\n]/.test(String(v)) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v);
const sslCsv = S => 'certificate,common_name,subject_alt_names,issuer,expires,days_left,key,self_signed,profiles,virtual_servers\n' + S.certs.filter(c => !c.missing).map(c => [c.name, c.cn, c.sans.join(' '), c.issuer || '', Number.isNaN(c.exp) ? '' : ymd(c.exp), Number.isNaN(c.days) ? '' : c.days, [c.keyType, c.keySize || c.curve || ''].filter(Boolean).join(' '), c.selfSigned ? 'yes' : 'no', c.profiles.map(p => bare(p.slice(5))).join(' '), c.vss.map(v => bare(v.slice(3))).join(' ')].map(csvCell).join(',')).join('\n') + '\n';

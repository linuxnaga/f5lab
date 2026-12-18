/* ---------- Certificate renewals ----------
 * Certificates that expire within N days, where each is used, and three scripts for a person to
 * read and run: (1) make a new key and certificate signing request on the BIG-IP, (2) once the CA
 * has signed it, install the certificate and swap it into every profile that uses the old one,
 * (3) undo the swap. New keys and certificates get new names, so the old ones stay for rollback.
 */
const LTM_IP = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-f:]+$/i.test(s) && s.includes(':');
const rq = s => /^[\w./:%@+-]+$/.test(s) ? s : `'"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').split("'").join(`'\\''`)}"'`;
function renewalPlan(S, opts = {}) {
  const days = opts.days ?? 60, stamp = opts.stamp || new Date(opts.now || Date.now()).toISOString().slice(0, 7).replace('-', '');
  const items = [];
  for (const c of S.certs) {
    if (c.missing || c.builtin || Number.isNaN(c.days) || c.days > days || !c.roles.includes('server certificate') && !c.roles.includes('client certificate')) continue;
    const base = c.name.replace(/\.(crt|pem|cer)$/i, ''), part = (/^\/[^/]+\//.exec(c.name) || ['/Common/'])[0];
    const next = `${base}-${stamp}`;
    // Where the certificate is set: the profile that holds the chain (a parent when it is inherited).
    const uses = new Map();
    for (const P of S.profiles) for (const x of P.chain) {
      if (x.cert !== c.name) continue;
      const owner = P.inherited || P.name, k = `${owner}|${x.name || ''}`;
      if (!uses.has(k)) uses.set(k, { profile: owner, client: P.client, entry: x.name || '', cert: x.cert, key: x.key, via: P.inherited ? [P.name] : [] });
      else if (P.inherited) uses.get(k).via.push(P.name);
    }
    if (!uses.size) continue;
    const sans = c.sans.map(s => (LTM_IP(s) ? `IP:${s}` : `DNS:${s}`));
    items.push({ cert: c, next: { cert: `${next}.crt`, key: `${next}.key`, file: `/var/tmp/${bare(next)}.crt`, base: next, part }, uses: [...uses.values()], sans });
  }
  items.sort((a, b) => a.cert.days - b.cert.days);
  const when = c => c.days < 0 ? `expired ${ymd(c.exp)}` : `expires ${ymd(c.exp)} (${c.days} days)`;
  const csr = items.map((it, i) => {
    const c = it.cert, ec = c.keyType === 'ECDSA';
    const key = ec ? `key-type ec-private curve-name ${c.curve || 'prime256v1'}` : `key-size ${Math.max(2048, c.keySize || 2048)}`;
    return `\n# ${i + 1}. ${bare(c.name)}: ${c.cn}, ${when(c)}\n#    Used by ${it.uses.map(u => bare(u.profile)).join(', ')}${c.vss.length ? `, on ${c.vss.map(v => bare(v.slice(3))).join(', ')}` : ''}.\n`
      + `tmsh create sys crypto key ${it.next.key} ${key} gen-csr common-name ${rq(c.cn)}${it.sans.length ? ` subject-alternative-name ${rq(it.sans.join(', '))}` : ''}\n`
      + `tmsh list sys crypto csr ${it.next.key}   # send this request to your certificate authority`;
  }).join('\n');
  const swap = items.map((it, i) => {
    const lines = [`\n# ${i + 1}. ${bare(it.cert.name)} -> ${bare(it.next.cert)}`, `#    Copy the signed certificate (PEM, with the chain the CA sent) to ${it.next.file} first.`, `tmsh install sys crypto cert ${it.next.cert} from-local-file ${it.next.file}`];
    for (const u of it.uses) {
      const kind = u.client ? 'client-ssl' : 'server-ssl';
      if (u.via.length) lines.push(`#    ${bare(u.profile)} is the parent of ${u.via.map(bare).join(', ')}: they change too.`);
      lines.push(u.entry ? `tmsh modify ltm profile ${kind} ${u.profile} cert-key-chain modify { ${u.entry} { cert ${it.next.cert} key ${it.next.key} } }` : `tmsh modify ltm profile ${kind} ${u.profile} cert ${it.next.cert} key ${it.next.key}`);
    }
    return lines.join('\n');
  }).join('\n');
  const undo = items.map(it => it.uses.map(u => {
    const kind = u.client ? 'client-ssl' : 'server-ssl';
    return u.entry ? `tmsh modify ltm profile ${kind} ${u.profile} cert-key-chain modify { ${u.entry} { cert ${u.cert} key ${u.key} } }` : `tmsh modify ltm profile ${kind} ${u.profile} cert ${u.cert} key ${u.key}`;
  }).join('\n')).join('\n');
  const head = (what, extra = '') => `#!/bin/bash\n# ${what}, made by the F5 toolkit${opts.host ? ` for ${opts.host}` : ''}. Read every line before you run it.${extra}\nset -e\n`;
  return {
    days, items,
    csrScript: items.length ? head('Step 1: new keys and certificate signing requests', '\n# Keys and requests are made on the BIG-IP: the private keys never leave it.') + csr + '\n' : '',
    swapScript: items.length ? head('Step 2: install the signed certificates and use them', '\n# Run on the active unit; then sync the device group if there is one.') + `\ntmsh save sys ucs pre-renewal-${stamp}.ucs\n` + swap + '\n\ntmsh save sys config\n' : '',
    undoScript: items.length ? head('Undo step 2: put the old certificates back') + '\n' + undo + '\n\ntmsh save sys config\n' : '',
  };
}

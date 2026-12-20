/* ---------- 3. Decisions as a local traffic policy ---------- */
const ibare = n => String(n || '').replace(/^\/[^/]+\//, '');
const iplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const tq = s => /^[\w./:%@+*,=-]+$/.test(s) ? s : `"${String(s).replace(/[\\"]/g, '\\$&').replace(/\r/g, '\\r').replace(/\n/g, '\\n')}"`;
// A value with request data in it is written as "tcl:...", which a policy evaluates per request.
const tclBack = { host: '[HTTP::host]', hostname: '[getfield [HTTP::host] ":" 1]', uri: '[HTTP::uri]', path: '[HTTP::path]', query: '[HTTP::query]', method: '[HTTP::method]', addr: '[IP::client_addr]' };
function policyValue(T) {
  const l = litOf(T); if (l !== null) return tq(l);
  return tq('tcl:' + T.map(p => { if (p.lit !== undefined) return p.lit.replace(/[[\]$\\"]/g, '\\$&'); const x = p.fn === 'header' ? `[HTTP::header ${p.name}]` : tclBack[p.fn]; return p.lower ? `[string tolower ${x}]` : x; }).join(''));
}
function policyCond(t) {
  const l = t.fn === 'header' ? ['http-header', `name ${t.name}`] : t.fn === 'addr' ? ['tcp', 'address'] : t.fn === 'method' ? ['http-method', 'all'] : t.fn === 'host' ? ['http-host', 'all'] : t.fn === 'hostname' ? ['http-host', 'host'] : ['http-uri', { uri: 'all', path: 'path', query: 'query-string' }[t.fn]];
  if (t.neg) l.push('not'); l.push(t.op === 'exists' ? 'exists' : t.fn === 'addr' ? 'matches' : t.op); if (t.op !== 'exists' && t.fn !== 'addr') l.push(t.ci ? 'case-insensitive' : 'case-sensitive');
  if (t.vals.length) l.push(`values { ${t.vals.map(tq).join(' ')} }`); return l;
}
function policyAct(a) {
  if (a.k === 'pool') return ['forward', 'select', `pool ${a.pool}`]; if (a.k === 'reset') return ['forward', 'reset'];
  if (a.k === 'redirect') return ['http-reply', 'redirect', ...(a.code !== 302 ? [`code ${a.code}`] : []), `location ${policyValue(a.to)}`];
  if (a.k === 'uri') return ['http-uri', 'replace', `${a.part === 'uri' ? 'value' : 'path'} ${policyValue(a.value)}`];
  if (a.k === 'log') return ['log', 'write', `facility ${a.facility}`, `message ${policyValue(a.value)}`, `priority ${a.level}`];
  if (a.name.toLowerCase() === 'host' && a.op === 'replace' && a.on === 'request') return ['http-host', 'replace', `value ${policyValue(a.value)}`];
  return ['http-header', a.on, a.op, `name ${a.name}`, ...(a.value ? [`value ${policyValue(a.value)}`] : [])];
}
function policyText(name, rules) {
  const l = rules.filter(r => r.when.length || r.acts.length), P = '    ', fwd = l.some(r => r.acts.some(a => /^(pool|redirect|reset)$/.test(a.k))), tcp = l.some(r => r.when.some(t => t.fn === 'addr'));
  const items = (k, xs) => xs.length ? `${P.repeat(3)}${k} {\n${xs.map((x, i) => `${P.repeat(4)}${i} {\n${x.map(y => P.repeat(5) + y).join('\n')}\n${P.repeat(4)}}`).join('\n')}\n${P.repeat(3)}}\n` : '';
  return `ltm policy ${name} {\n${fwd ? `${P}controls { forwarding }\n` : ''}${P}requires { http${tcp ? ' tcp' : ''} }\n${P}rules {\n${l.map((r, i) => `${P.repeat(2)}rule_${i + 1} {\n${items('actions', r.acts.map(policyAct))}${items('conditions', r.when.map(policyCond))}${P.repeat(3)}ordinal ${i + 1}\n${P.repeat(2)}}`).join('\n')}\n${P}}\n${P}status published\n${P}strategy /Common/first-match\n}\n`;
}
function convertRules(text) {
  const t = String(text || ''), cfg = /^ltm (rule|virtual|pool|data-group) /m.test(t), M = cfg ? LTM.buildModel(t) : null, groups = M ? groupsOf(M) : null, out = [];
  const src = M ? [...M.rules.values()].filter(r => !r.ghost && !r.builtin && r.raw.trim()).map(r => ({ name: r.name, raw: r.raw })) : t.trim() ? [{ name: '/Common/my_irule', raw: t }] : [];
  for (const s of src) {
    const R = readRule(s.raw, { groups }), vss = M ? [...M.vss.values()].filter(v => !v.ghost && v.rules.includes(s.name)) : [], safe = [s.name, ...vss.flatMap(v => [v.name, ...v.rules, ...v.policies])].every(x => /^[\w./:-]+$/.test(x));
    const r = { ...s, ...R, vss, notes: [], policy: '', pname: `${s.name}_policy` };
    if (R.rules) {
      const l = R.rules.filter(x => x.when.length || x.acts.length);
      if (!l.length) { r.rules = null; r.stops = [{ line: 1, why: 'It does nothing that a policy would have to do. If it only logs or is empty, it can go.', kind: 'stay' }]; }
      else {
        r.policy = policyText(r.pname, R.rules);
        const missing = M ? [...new Set(l.flatMap(x => x.acts.filter(a => a.k === 'pool').map(a => a.pool)))].filter(p => !M.pools.has('pool:' + p) || M.pools.get('pool:' + p).ghost) : []; if (missing.length) r.notes.push(`Pool ${missing.map(ibare).join(', ')} is not in this config. The policy loads only where it exists.`);
        if (R.copied.length) r.notes.push(`The entries of data group ${R.copied.map(ibare).join(', ')} are copied into the policy. A later change to the group does not reach it.`);
        for (const v of vss) { const o = v.rules.filter(x => x !== s.name), p = v.policies; if (o.length) r.notes.push(`${ibare(v.name)} has ${iplural(o.length, 'other iRule')} (${o.map(ibare).join(', ')}). A policy runs before iRules, so check that ${o.length === 1 ? 'it does' : 'they do'} not depend on the order.`); if (p.length) r.notes.push(`${ibare(v.name)} already has ${p.map(ibare).join(', ')}. BIG-IP refuses two policies that control the same thing: merge them if it does.`); if (!v.types.has('http')) r.notes.push(`${ibare(v.name)} has no HTTP profile, which the policy needs.`); }
        const gone = [...new Set(l.flatMap(x => x.when.filter(c => c.fn === 'header' && c.neg && c.op !== 'exists').map(c => c.name)))]; if (gone.length) r.notes.push(`It checks that header ${gone.join(', ')} is not a certain value. Test a request without that header too: the iRule counts a missing header as a match.`);
        if (l.some(x => x.when.some(c => c.fn === 'host'))) r.notes.push('[HTTP::host] includes the port when the client sends one, and so does this policy (http-host all).');
        if (safe) { const f = `/var/tmp/${ibare(r.pname).replace(/[^\w.-]/g, '_')}.conf`, add = vss.map(v => `tmsh modify ltm virtual ${v.name} policies add { ${r.pname} }\ntmsh modify ltm virtual ${v.name} rules ${v.rules.length > 1 ? `{ ${v.rules.filter(x => x !== s.name).join(' ')} }` : 'none'}`), back = vss.map(v => `tmsh modify ltm virtual ${v.name} rules { ${v.rules.join(' ')} }\ntmsh modify ltm virtual ${v.name} policies delete { ${r.pname} }`);
          r.swap = `#!/bin/bash\n# Replaces iRule ${s.name} with policy ${r.pname}. Read every line before you run it, and try it on a test system first.\nset -e\ncat > ${f} <<'F5_TOOLKIT_POLICY'\n${r.policy}F5_TOOLKIT_POLICY\ntmsh load sys config merge file ${f} verify\ntmsh load sys config merge file ${f}\n${add.join('\n') || '# No virtual server in this config uses the iRule: add the policy where you need it.'}\n# When it works: tmsh save sys config\n`;
          r.undo = `#!/bin/bash\n# Puts iRule ${s.name} back. The iRule itself was never deleted.\nset -e\n${back.join('\n')}${back.length ? '\n' : ''}tmsh delete ltm policy ${r.pname}\n# Then: tmsh save sys config\n`; }
      }
    }
    out.push(r);
  }
  return out;
}
function rulesMarkdown(L) {
  const yes = L.filter(r => r.policy), no = L.filter(r => !r.policy);
  return `# iRules to policies\n\n${yes.length} of ${iplural(L.length, 'iRule')} can become a policy.\n` + yes.map(r => `\n## ${ibare(r.name)}\n\n${r.rules.map((x, i) => `${i + 1}. ${sayWhen(x).replace(/</g, '&lt;')}: ${sayActs(x).replace(/</g, '&lt;')}`).join('\n')}\n${r.notes.map(n => `\n- ${n}`).join('')}\n\n\`\`\`\n${r.policy}\`\`\`\n`).join('') + (no.length ? `\n## Stay iRules\n\n${no.map(r => `- **${ibare(r.name)}**\n${r.stops.map(s => `  - line ${s.line}: ${s.why}`).join('\n')}`).join('\n')}\n` : '');
}

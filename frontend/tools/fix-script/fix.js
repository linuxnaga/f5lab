/* ---------- 2. Fix commands ----------
 * Turns findings from the LTM, SSL, network and firewall checks into tmsh commands, only where
 * the config itself says what the fix is. Each fix has an undo; deleted and rewritten objects are
 * saved into the undo script as they were, so `tmsh load sys config merge` brings them back.
 * Nothing here runs anything: it writes two bash scripts for a person to read and run.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RISK = { safe: 'No traffic change', traffic: 'Changes how traffic is handled', review: 'Check first: something outside this config may use it' };
// A tmsh string value, run from bash: tmsh joins its arguments and parses them again, so the value
// keeps tmsh's own double quotes inside bash single quotes. Values come from bigip.conf already in
// tmsh's escaped form (\r\n, \"), so escapes pass through as they are and only a bare quote is escaped.
function tmshString(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length) { out += c + s[++i]; continue; }
    out += c === '"' ? '\\"' : c === '\\' ? '\\\\' : c;
  }
  return out;
}
const q = s => /^[\w./:%@+-]+$/.test(s) ? s : `'"${tmshString(String(s)).split("'").join(`'\\''`)}"'`;
const DELETE_ORDER = ['ltm virtual', 'ltm policy', 'ltm snatpool', 'ltm pool', 'ltm persistence', 'ltm profile', 'ltm monitor', 'ltm rule', 'ltm data-group', 'ltm node', 'security firewall policy', 'security firewall rule-list', 'security firewall address-list', 'security firewall port-list'];
const order = k => { const i = DELETE_ORDER.findIndex(p => k.startsWith(p)); return i < 0 ? 99 : i; };

// The text of one object, from its first line to its closing brace.
function rawObject(lines, line) {
  let depth = 0, out = [], started = false;
  for (let i = line - 1; i < lines.length; i++) {
    const l = lines[i]; out.push(l);
    for (const ch of l.replace(/"(?:[^"\\]|\\.)*"/g, '').replace(/\\[{}]/g, '')) { if (ch === '{') { depth++; started = true; } else if (ch === '}') depth--; }
    if (started && depth <= 0) break;
  }
  return out.join('\n');
}

function buildFixes(text, opts = {}) {
  const t = String(text || ''), lines = t.split('\n'), fixes = [], seen = new Set();
  const add = f => { const k = f.cmd.join('\n'); if (!seen.has(k)) { seen.add(k); fixes.push({ id: 'fix' + fixes.length, on: f.risk !== 'review', ...f }); } };
  const M = /^(ltm|net) /m.test(t) ? LTM.buildModel(t, opts) : null;
  const objText = o => rawObject(lines, o.line);
  // HA addresses keep the default port lockdown, which lets sync and failover through.
  const haIps = new Set(); for (const m of t.matchAll(/^\s+(?:configsync-ip|mirror-ip|ip|effective-ip)\s+(\S+)$/gm)) haIps.add(m[1]);
  if (M) {
    const byId = id => M.all.get(id);
    for (const i of M.issues) {
      const id = i.ids[0], o = id && byId(id); if (!o || !o.obj) continue;
      const kind = o.obj.kind, name = o.name;
      // Unused objects: delete, keep a copy for undo.
      if (/ is not used$| is not in any pool$|is not used by any iRule$/.test(i.title) && !o.builtin && !o.ghost)
        add({ area: 'LTM', title: i.title, risk: 'review', cmd: [`tmsh delete ${kind} ${name}`], restore: [objText(o.obj)], sort: order(kind), why: 'Nothing in this config uses it. It may still be used from another partition, an iApp or AS3, so check before deleting.' });
      else if (/priority groups, but priority group activation is off/.test(i.title))
        add({ area: 'LTM', title: i.title, risk: 'traffic', cmd: [`tmsh modify ltm pool ${name} min-active-members 1`], undo: [`tmsh modify ltm pool ${name} min-active-members 0`], why: 'Sends traffic only to the highest priority group that has a member up.' });
      else if (/priority group activation on, but every member is in the same group/.test(i.title))
        add({ area: 'LTM', title: i.title, risk: 'safe', cmd: [`tmsh modify ltm pool ${name} min-active-members 0`], undo: [`tmsh modify ltm pool ${name} min-active-members ${o.minActive}`], why: 'It has no effect with one group.' });
      else if (/: timeout \(\d+s\) (is not longer than interval|allows fewer than 3 probes)/.test(i.title) && Number.isFinite(o.interval)) {
        const nt = 3 * o.interval + 1;
        add({ area: 'LTM', title: i.title, risk: 'traffic', cmd: [`tmsh modify ${kind} ${name} timeout ${nt}`], undo: [`tmsh modify ${kind} ${name} timeout ${o.timeout}`], why: `Three missed probes (interval ${o.interval}s) before a member is marked down.` });
      } else if (/the send string does not end with a blank line/.test(i.title)) {
        const s = val(o.obj.entries, 'send'); if (!s) continue;
        const fixed = s.replace(/(\\r\\n|\\n)*$/, '') + '\\r\\n\\r\\n';
        add({ area: 'LTM', title: i.title, risk: 'traffic', cmd: [`tmsh modify ${kind} ${name} send ${q(fixed)}`], undo: [`tmsh modify ${kind} ${name} send ${q(s)}`], why: 'An HTTP request ends with an empty line; without it the server waits and the probe times out.' });
      }
    }
    // SSL profiles: TLS 1.0 and 1.1 off, weak ciphers out. Only where the profile sets these itself.
    const S = SSL.sslReport(M, opts.now || Date.now());
    for (const P of S.profiles.filter(p => !p.builtin)) {
      const o = M.profiles.get(P.id) || M.all.get(P.id); if (!o || !o.obj) continue;
      const kind = o.obj.kind;
      if (P.client && P.tls.v10 && P.explicit) {
        const opts2 = P.opts.filter(x => x !== 'none'), next = [...new Set([...opts2, 'no-tlsv1', 'no-tlsv1.1'])];
        add({ area: 'SSL', title: `Client SSL profile ${bare(P.name)} accepts TLS 1.0${P.tls.v11 ? ' and 1.1' : ''}`, risk: 'traffic', cmd: [`tmsh modify ${kind} ${P.name} options { ${next.join(' ')} }`], undo: [`tmsh modify ${kind} ${P.name} options { ${opts2.join(' ') || 'none'} }`], why: 'Clients that only speak TLS 1.0 or 1.1 can no longer connect. Check the logs or SSL statistics for them first.' });
      }
      const own = val(o.obj.entries, 'ciphers');
      if (own) {
        const tok = own.split(':'), weak = tok.filter(x => x && !/^!/.test(x) && /(^|[+-])(RC4|DES|3DES|DES-CBC3|EXPORT|EXP|NULL|MD5|aNULL|eNULL|SSLv3|ADH|AECDH)\b/i.test(x.replace(/^[+-]/, '')));
        if (weak.length) {
          const next = tok.filter(x => !weak.includes(x)).join(':') || 'DEFAULT';
          add({ area: 'SSL', title: `SSL profile ${bare(P.name)} allows weak ciphers (${weak.join(', ')})`, risk: 'traffic', cmd: [`tmsh modify ${kind} ${P.name} ciphers ${q(next)}`], undo: [`tmsh modify ${kind} ${P.name} ciphers ${q(own)}`], why: 'Removes only the weak entries from the cipher string. Very old clients may fail to connect.' });
        }
      }
    }
  }
  // Network: port lockdown
  if (/^net self /m.test(t)) {
    const N = NET.buildNet(t, opts);
    for (const f of N.findings) {
      const s = N.selfs.find(x => f.ids.includes(x.id)); if (!s) continue;
      if (/allows every service|allows the default services on an outside VLAN/.test(f.title)) {
        const ha = s.a && haIps.has(s.a.text), to = ha ? 'default' : 'none';
        if (ha && /default services/.test(f.title)) continue;
        add({ area: 'Network', title: f.title, risk: 'traffic', cmd: [`tmsh modify net self ${s.name} allow-service ${to === 'default' ? 'default' : 'none'}`], undo: [`tmsh modify net self ${s.name} allow-service ${/^(none|all|default)$/.test(s.allow) ? s.allow : `replace-all-with { ${s.allow} }`}`], why: ha ? 'This self IP carries config sync or failover, so it keeps the default services (they include TCP 4353 and UDP 1026) and nothing else.' : 'Nothing answers on this address any more except traffic for virtual servers. Check nobody manages BIG-IP through it.' });
      }
    }
  }
  // Firewall
  if (/^security firewall /m.test(t)) {
    const F = AFM.buildFw(t, opts);
    const target = p => p.inline ? 'security firewall management-ip-rules' : `security firewall policy ${p.name}`;
    for (const f of F.findings) {
      const p = [...F.policies.values()].find(x => f.ids.includes(x.id)), ruleId = f.ids.find(x => x.startsWith('rule:'));
      const lst = !p && [...F.addrLists.values(), ...F.portLists.values(), ...F.ruleLists.values()].find(x => f.ids.includes(x.id));
      if (lst && / is not used$/.test(f.title)) { add({ area: 'Firewall', title: f.title, risk: 'review', cmd: [`tmsh delete ${lst.obj.kind} ${lst.name}`], restore: [objText(lst.obj)], sort: order(lst.obj.kind), why: 'No policy or rule list in this config uses it.' }); continue; }
      if (!p || !ruleId) continue;
      const r = p.flat[+ruleId.split('#')[1]]; if (!r || r.via) continue;                 // rules inside rule lists are changed in the list, by hand
      const prev = p.rules[r.i - 1];
      if (/blocks without logging/.test(f.title)) add({ area: 'Firewall', title: f.title, risk: 'safe', cmd: [`tmsh modify ${target(p)} rules modify { ${r.name} { log yes } }`], undo: [`tmsh modify ${target(p)} rules modify { ${r.name} { log no } }`], why: 'Logs what the rule blocks. Watch the log volume on busy rules.' });
      else if (/ never matches$/.test(f.title)) {
        const m = /^Rule (\S+) above it/.exec(f.detail); if (!m) continue;
        add({ area: 'Firewall', title: f.title, risk: 'traffic', cmd: [`tmsh modify ${target(p)} rules modify { ${r.name} { place-before ${m[1]} } }`], undo: [`tmsh modify ${target(p)} rules modify { ${r.name} { ${prev ? `place-after ${prev.name}` : 'place-before first'} } }`], why: `Moves ${r.name} above ${m[1]}, so its ${r.action} applies. Check that this is what the rule was meant to do.` });
      } else if (/ is redundant$/.test(f.title)) add({ area: 'Firewall', title: f.title, risk: 'review', cmd: [`tmsh modify ${target(p)} rules delete { ${r.name} }`], restore: [objText(p.obj)], replace: target(p), why: 'An earlier rule already does the same to all of its traffic.' });
    }
  }
  fixes.sort((a, b) => ['LTM', 'SSL', 'Network', 'Firewall'].indexOf(a.area) - ['LTM', 'SSL', 'Network', 'Firewall'].indexOf(b.area) || (a.sort ?? 50) - (b.sort ?? 50));
  return { fixes, M };
}

function scripts(fixes, meta = {}) {
  const on = fixes.filter(f => f.on), date = meta.date || new Date().toISOString().slice(0, 10), host = meta.host || 'bigip';
  const head = (what) => `#!/bin/bash\n# ${what} for ${host}, made by the F5 toolkit on ${date}${meta.name ? ` from ${meta.name}` : ''}.\n# Read every line before you run it. Run it on the active unit${meta.ha ? ', then sync the device group' : ''}.\nset -e\n`;
  const fix = head('Fix script') + `\n# A copy of the running config first, so you can go back to it.\ntmsh save sys ucs pre-fix-${date}.ucs\n`
    + on.map((f, i) => `\n# ${i + 1}. [${f.area}] ${f.title}\n#    ${RISK[f.risk]}. ${f.why || ''}\n${f.cmd.join('\n')}`).join('\n') + `\n\ntmsh save sys config\necho "Done: ${plural(on.length, 'fix', 'fixes')}."\n`;
  const restore = on.filter(f => f.restore).flatMap(f => f.restore);
  const undo = head('Undo script') + (restore.length ? `\n# Objects the fix script deleted or rewrote, as they were.\ncat > /var/tmp/f5-toolkit-undo-${date}.conf <<'F5_TOOLKIT_UNDO'\n${restore.join('\n')}\nF5_TOOLKIT_UNDO\ntmsh load sys config merge file /var/tmp/f5-toolkit-undo-${date}.conf\n` : '')
    + on.filter(f => f.undo).reverse().map(f => `\n# Undo: ${f.title}\n${f.undo.join('\n')}`).join('\n') + `\n\ntmsh save sys config\n# If anything is still wrong: tmsh load sys ucs pre-fix-${date}.ucs\n`;
  return { fix, undo, count: on.length };
}

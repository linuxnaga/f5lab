/* ---------- 1. TMSH parser ---------- */
const TOP = /^(apm|ltm|sys|net|auth|cm|gtm|asm|security|pem|wom|wam|cli|analytics|ilx|vcmp|api-protection|saas|transaction)\s+[^\n]*\{/;
// Bodies that are Tcl, not tmsh: only braces and backslashes matter there.
const RAW_KIND = /^(ltm rule|gtm rule|cli script|cli alias|sys icall script|sys application (template|apl-script)|pem irule)$/;

function parseConfig(text) {
  const s = text, n = s.length, objects = [], warnings = [];
  let p = 0, scanned = 0, line = 1;
  const lineAt = pos => {                       // forward-only most of the time
    if (pos < scanned) { scanned = 0; line = 1; }
    for (let i = s.indexOf('\n', scanned); i !== -1 && i < pos; i = s.indexOf('\n', i + 1)) { line++; scanned = i + 1; }
    return line;
  };
  const warn = (pos, msg) => warnings.push({ line: lineAt(pos), msg });
  const eol = i => { const e = s.indexOf('\n', i); return e === -1 ? n : e; };
  const isWs = c => c === ' ' || c === '\t' || c === '\r' || c === '\n';

  // Reads the body of a Tcl brace group; i is just past "{". Returns index of the matching "}" or -1.
  function tclEnd(i) {
    for (let d = 1; i < n; i++) {
      const c = s[i];
      if (c === '\\') i++;
      else if (c === '{') d++;
      else if (c === '}' && --d === 0) return i;
    }
    return -1;
  }
  function word() {
    if (s[p] === '"') {
      const at = p++; let out = '';
      while (p < n && s[p] !== '"') {
        if (s[p] === '\\' && p + 1 < n) {
          const c = s[p + 1];
          // Keep escapes that are not for tmsh itself (regex \d, \. and so on).
          out += c === '"' || c === '\\' || c === '{' || c === '}' || c === '[' || c === ']' || c === '$' || c === '?' ? c : c === '\n' ? ' ' : '\\' + c;
          p += 2;
        } else out += s[p++];
      }
      if (p >= n) throw { pos: at, msg: 'Quoted string is never closed' };
      p++;
      return out;
    }
    const a = p;
    while (p < n && !isWs(s[p]) && s[p] !== '{' && s[p] !== '}') p += s[p] === '\\' ? 2 : 1;
    if (p > n) p = n;
    return s.slice(a, p).replace(/\\(.)/g, '$1');
  }
  const skipSp = () => { while (p < n && (s[p] === ' ' || s[p] === '\t' || s[p] === '\r' || (s[p] === '\\' && s[p + 1] === '\n' && ++p))) p++; };

  // Unquoted  expression expr { ... }  including multi-line forms.
  function rawExpr(inline) {
    const a = p; let d = 0;
    while (p < n) {
      const c = s[p];
      if (c === '\\') { p += 2; continue; }
      if (c === '{') d++;
      else if (c === '}') {
        if (d === 0) break;
        if (--d === 0 && inline) { p++; break; }
      } else if (c === '\n' && d === 0) break;
      p++;
    }
    if (d > 0) throw { pos: a, msg: 'Expression has an unclosed brace' };
    let v = s.slice(a, p).trim();
    if (v[0] === '{' && tclEnd(a + 1) === a + v.length - 1) v = v.slice(1, -1).trim();
    return v;
  }

  // p is just past "{". Leaves p just past the matching "}".
  function block(openPos, depth) {
    if (depth > 200) throw { pos: openPos, msg: 'Nesting is too deep' };
    const entries = [];
    let q = p; while (s[q] === ' ' || s[q] === '\t' || s[q] === '\r') q++;
    const inline = q < n && s[q] !== '\n';      // tmsh one-line format
    for (;;) {
      while (p < n && isWs(s[p])) p++;
      if (p >= n) throw { pos: openPos, msg: 'Block is never closed', entries };
      const c = s[p];
      if (c === '}') { p++; return entries; }
      if (c === '#') { p = eol(p); continue; }
      if (s.startsWith('---(less', p)) { p = eol(p); continue; }
      if (p && s[p - 1] === '\n' && TOP.test(s.slice(p, eol(p)))) throw { pos: openPos, msg: 'Block is missing a closing brace', entries, resume: p };
      if (c === '{') { const at = p++; entries.push({ key: null, vals: [], block: block(at, depth + 1) }); continue; }
      const e = { key: word(), vals: [], block: null };
      entries.push(e);
      for (;;) {
        skipSp();
        const c2 = s[p];
        if (p >= n || c2 === '\n' || c2 === '}') break;
        if (e.key === 'expression' && c2 !== '"' && !e.vals.length) { e.vals.push(rawExpr(inline)); break; }
        if (c2 === '{') { const at = p++; e.block = block(at, depth + 1); break; }
        if (inline && e.key[0] === '/') break;  // a one-line list of object names
        e.vals.push(word());
        if (inline) break;
      }
    }
  }

  while (p < n) {
    while (p < n && isWs(s[p])) p++;
    if (p >= n) break;
    const start = p, end = eol(p), ln = s.slice(p, end);
    if (s[p] === '#') { p = end; continue; }
    if (s[p] === '}') { warn(p, 'Unexpected closing brace ignored'); p++; continue; }
    if (!TOP.test(ln)) { p = end; continue; }   // prompts, banners, pager noise
    const head = [];
    let obj = null;
    try {
      for (;;) { skipSp(); if (s[p] === '{') break; if (p >= end) throw { pos: start, msg: 'Header has no opening brace' }; head.push(word()); }
      const open = p++;
      const named = head.length > 2;
      const name = named ? head[head.length - 1] : '', kind = (named ? head.slice(0, -1) : head).join(' ');
      obj = { kind, name, entries: [], raw: null, start, end: 0, line: lineAt(start) };
      if (RAW_KIND.test(kind)) {
        const e = tclEnd(p);
        if (e === -1) throw { pos: open, msg: 'Script body is never closed' };
        obj.raw = s.slice(p, e).replace(/^\r?\n/, '').replace(/\s+$/, ''); p = e + 1;
      } else obj.entries = block(open, 0);
      obj.end = p; objects.push(obj);
    } catch (err) {
      if (!err || err.msg === undefined) throw err;
      warn(err.pos, `${err.msg}${obj ? ` (in ${obj.kind} ${obj.name})` : ''}`);
      let r = err.resume;
      if (r === undefined) {                    // resync at the next top-level header
        r = n;
        for (let i = eol(start) + 1; i < n; i = eol(i) + 1) if (TOP.test(s.slice(i, eol(i)))) { r = i; break; }
      }
      if (obj && err.entries && err.resume !== undefined) { obj.entries = err.entries; obj.end = r; obj.partial = true; objects.push(obj); }
      p = Math.max(r, start + 1);
    }
  }
  return { objects, warnings };
}

const ent = (es, k) => es && es.find(e => e.key === k);
const val = (es, k) => { const e = ent(es, k); return e && e.vals.length ? e.vals.join(' ') : ''; };
const sub = (es, k) => { const e = ent(es, k); return (e && e.block) || []; };
const canon = (name, part = '/Common/') => !name ? '' : name[0] === '/' ? name : part + name;
const partOf = id => { const m = /^(\/[^/]+\/)/.exec(id); return m ? m[1] : '/Common/'; };
const short = id => id.replace(/^\/Common\//, '');

/* ---------- 2. Policy model ---------- */
const TEXT_KEYS = /^(caption|description|expression|varname|type|color|item-type|context|destination|text|value|title|message|app-service|partition|secret|password|uri|url|host|action|method|id)$/;
const HINTS = [
  [/^(server|.*-server|servers|aaa.*)$/, /^apm (aaa|oauth)/], [/^webtop$/, /^apm resource webtop$/],
  [/^network-access(-resources?)?$/, /^apm resource network-access$/], [/^portal-access(-resources?)?$/, /^apm resource portal-access$/],
  [/^app-tunnel(-resources?)?$/, /^apm resource app-tunnel$/], [/^remote-desktop(-resources?)?$/, /^apm resource remote-desktop/],
  [/^(sso-name|sso-config|sso)$/, /^apm sso/], [/^acls?$/, /^apm acl$/],
];
const TRACKED = /^apm (aaa|resource|sso|oauth|acl)\b/;

function categorize(type, itemType, hasMacro, isStart) {
  const t = type || '';
  if (hasMacro || itemType === 'macro-call' || itemType === 'macrocall' || /^macro-?call$/.test(t)) return 'macro';
  if (/^terminal/.test(itemType)) return 'terminal';
  if (/ending-allow/.test(t)) return 'allow';
  if (/ending-redirect/.test(t)) return 'redirect';
  if (/ending-(deny|reject)/.test(t)) return 'deny';
  if (itemType === 'ending') return 'deny';
  if (itemType === 'entry' || itemType === 'start' || (isStart && !t)) return 'start';
  if (/^endpoint|client-type|client-os|machine-|geolocation|ip-reputation|device|posture|landing-uri|managed/.test(t)) return 'endpoint';
  if (/^aaa|logon|saml|oauth|otp|mfa|securid|radius|ldap|directory|kerberos|ntlm|cert|localdb|local-db|401|duo/.test(t)) return 'auth';
  if (/assign|acl|sso|webtop|resource|profile/.test(t)) return 'assign';
  return 'logic';
}

function parseDest(d) {
  if (!d) return { ip: '', port: '' };
  const x = d.replace(/^.*\//, '');
  const v6 = (x.match(/:/g) || []).length > 1;
  const i = v6 ? x.lastIndexOf('.') : x.lastIndexOf(':');
  return i === -1 ? { ip: x, port: '' } : { ip: x.slice(0, i), port: x.slice(i + 1) };
}

function buildModel(text) {
  const { objects, warnings } = parseConfig(text);
  const byId = new Map(), M = { text, objects, warnings, policies: new Map(), items: new Map(), agents: new Map(), profiles: [], virtuals: [], rules: [], findings: [], byId };
  for (const o of objects) {
    o.id = canon(o.name);
    if (!byId.has(o.id)) byId.set(o.id, []);
    const same = byId.get(o.id), dup = same.findIndex(x => x.kind === o.kind);
    if (dup !== -1 && o.name) { warnings.push({ line: o.line, msg: `${o.kind} ${o.name} is defined twice; the later one is used` }); same[dup].dup = true; same.splice(dup, 1); }
    same.push(o);
  }
  // Unqualified names resolve in the referrer's partition first, then /Common.
  const find = (name, re, from = '/Common/x') => {
    if (!name) return null;
    for (const id of name[0] === '/' ? [name] : [partOf(from) + name, '/Common/' + name]) {
      const o = (byId.get(id) || []).find(x => re.test(x.kind));
      if (o) return o;
    }
    return null;
  };
  M.find = find;
  const live = objects.filter(o => !o.dup);
  const rid = (name, re, from) => { const o = find(name, re, from); return o ? o.id : canon(name, partOf(from)); };
  const POL = /^apm policy (access-policy|macro|per-request-policy)$/, ITEM = /^apm policy policy-item$/, AGENT = /^apm policy agent /;

  for (const o of live) {
    if (AGENT.test(o.kind)) M.agents.set(o.id, { id: o.id, type: o.kind.replace(AGENT, ''), obj: o });
    else if (o.kind === 'ltm rule') M.rules.push(o);
  }
  for (const o of live) if (ITEM.test(o.kind)) {
    const agents = sub(o.entries, 'agents').filter(a => a.key).map(a => {
      const g = find(a.key, AGENT, o.id);
      return { id: g ? g.id : canon(a.key, partOf(o.id)), type: val(a.block, 'type') || (g ? g.kind.replace(AGENT, '') : ''), obj: g };
    });
    let macro = val(o.entries, 'macro');
    if (!macro) for (const a of agents) if (/^macro-?call$/.test(a.type) && a.obj) macro = val(a.obj.entries, 'macro') || val(a.obj.entries, 'access-policy') || val(a.obj.entries, 'macro-name');
    M.items.set(o.id, {
      id: o.id, obj: o, caption: val(o.entries, 'caption') || short(o.id), color: val(o.entries, 'color'), itemType: val(o.entries, 'item-type'), agents,
      macro: macro ? rid(macro, POL, o.id) : '',
      rules: sub(o.entries, 'rules').filter(r => r.block).map(r => {
        const next = val(r.block, 'next-item');
        return { caption: val(r.block, 'caption') || r.key || 'fallback', expr: val(r.block, 'expression'), next: next && next !== 'none' ? rid(next, ITEM, o.id) : '' };
      }),
    });
  }
  const names = (es, k) => sub(es, k).map(e => e.key).filter(Boolean);
  for (const o of live) if (POL.test(o.kind)) {
    const P = {
      id: o.id, obj: o, caption: val(o.entries, 'caption') || short(o.id), type: val(o.entries, 'type'),
      start: rid(val(o.entries, 'start-item') || val(o.entries, 'starting-item'), ITEM, o.id),
      defaultEnding: rid(val(o.entries, 'default-ending'), ITEM, o.id),
      items: names(o.entries, 'items').map(x => rid(x, ITEM, o.id)), macros: names(o.entries, 'macros').map(x => rid(x, POL, o.id)), isMacro: false,
    };
    P.isMacro = o.kind === 'apm policy macro' || P.type === 'macro';
    M.policies.set(o.id, P);
  }
  for (const P of M.policies.values()) for (const m of P.macros) { const t = M.policies.get(m); if (t) t.isMacro = true; }
  for (const it of M.items.values()) if (it.macro && M.policies.has(it.macro)) M.policies.get(it.macro).isMacro = true;
  // Category, start detection and reachability
  const starts = new Set([...M.policies.values()].map(P => P.start));
  for (const it of M.items.values()) it.cat = categorize((it.agents[0] || {}).type, it.itemType, !!it.macro, starts.has(it.id));
  for (const P of M.policies.values()) {
    if (!P.start) P.start = P.items.find(i => (M.items.get(i) || {}).cat === 'start') || '';
    P.reach = new Set();
    const st = [P.start];
    while (st.length) {
      const i = st.pop(), it = M.items.get(i);
      if (!it || P.reach.has(i)) continue;
      P.reach.add(i);
      for (const r of it.rules) if (r.next) st.push(r.next);
    }
    P.unreached = P.items.filter(i => !P.reach.has(i) && M.items.has(i));
    for (const i of [...P.items, ...P.reach]) { const it = M.items.get(i); if (it) (it.policies = it.policies || new Set()).add(P.id); }
  }

  // Profiles and virtual servers
  const PROF = /^apm profile access$/;
  for (const o of live) if (PROF.test(o.kind)) {
    const ap = val(o.entries, 'access-policy');
    M.profiles.push({ id: o.id, obj: o, policy: ap && ap !== 'none' ? rid(ap, POL, o.id) : '', sso: (v => v === 'none' ? '' : v)(val(o.entries, 'sso-name')),
      timeouts: { inactivity: val(o.entries, 'inactivity-timeout'), 'access policy': val(o.entries, 'access-policy-timeout'), 'max session': val(o.entries, 'max-session-timeout') } });
  }
  for (const o of live) if (o.kind === 'ltm virtual') {
    const pr = sub(o.entries, 'profiles').filter(e => e.key).map(e => ({ name: canon(e.key, partOf(o.id)), ctx: val(e.block, 'context'), key: e.key }));
    const ssl = pr.filter(x => find(x.key, /^ltm profile client-ssl$/, o.id) || (!(byId.get(x.name) || []).length && /ssl/i.test(x.name) && x.ctx !== 'serverside'));
    const acc = pr.map(x => find(x.key, PROF, o.id)).filter(Boolean).map(x => x.id);
    const prp = val(o.entries, 'per-flow-request-access-policy');
    M.virtuals.push({ id: o.id, obj: o, ...parseDest(val(o.entries, 'destination')), ssl: ssl.map(x => x.name), access: acc,
      perRequest: prp && prp !== 'none' ? rid(prp, POL, o.id) : '', rules: names(o.entries, 'rules').map(x => rid(x, /^ltm rule$/, o.id)) });
  }

  /* Outbound references of one object */
  function refs(o) {
    const out = new Map(), missing = [];
    const add = (w, key) => {
      if (!w || w === 'none' || w === '/Common' || TEXT_KEYS.test(key) || /\s/.test(w)) return;
      const h = HINTS.find(x => x[0].test(key));
      let hit = h && find(w, h[1], o.id);
      if (!hit && (w[0] === '/' || /-|resources|items|sections|links/.test(key))) hit = find(w, /^apm (aaa|resource|sso|oauth|acl)\b/, o.id);
      if (hit) { if (hit !== o) out.set(hit.kind + hit.id, hit); }
      else if (h && w[0] === '/' && !/^\/Common\/(access|rba|none)$/.test(w)) missing.push({ name: w, key });
    };
    const walk = (es, parent) => { for (const e of es) {
      if (e.key && e.block !== null || (e.key && !e.vals.length)) add(e.key, parent);
      for (const v of e.vals) add(v, e.key || parent);
      if (e.block) walk(e.block, e.key && e.key[0] !== '/' ? e.key : parent);
    } };
    walk(o.entries, '');
    return { out: [...out.values()], missing };
  }
  const refMemo = new Map();
  M.refs = o => { if (!refMemo.has(o)) refMemo.set(o, refs(o)); return refMemo.get(o); };

  // Everything a policy uses, macros included.
  M.closure = id => {
    const pol = new Set(), objs = new Map(), missing = new Map(), events = [], st = [id];
    const addO = o => { if (objs.has(o)) return; objs.set(o, 1); const r = M.refs(o); r.out.forEach(addO); r.missing.forEach(m => missing.set(m.name, m)); };
    while (st.length) {
      const P = M.policies.get(st.pop());
      if (!P || pol.has(P.id)) continue;
      pol.add(P.id);
      for (const i of P.reach) {
        const it = M.items.get(i);
        if (it.macro) st.push(it.macro);
        for (const a of it.agents) if (a.obj) {
          const r = M.refs(a.obj); r.out.forEach(addO); r.missing.forEach(m => missing.set(m.name, m));
          if (/irule/.test(a.type)) events.push({ id: val(a.obj.entries, 'id') || val(a.obj.entries, 'event-id'), item: it });
        }
      }
    }
    return { policies: pol, objs: [...objs.keys()], missing: [...missing.values()], events };
  };
  M.callers = id => [...M.policies.values()].filter(P => P.id !== id && [...P.reach].some(i => M.items.get(i).macro === id));
  M.roots = id => {
    const seen = new Set([id]), st = [id], out = [];
    while (st.length) { const c = st.pop(); if (!M.policies.get(c)?.isMacro) out.push(c); for (const P of M.callers(c)) if (!seen.has(P.id)) { seen.add(P.id); st.push(P.id); } }
    return out;
  };
  M.virtualsFor = id => {
    const roots = M.roots(id);
    return M.virtuals.flatMap(v => {
      const profs = M.profiles.filter(f => v.access.includes(f.id) && roots.includes(f.policy));
      return profs.length || roots.includes(v.perRequest) ? [{ v, profs, policies: roots.filter(r => profs.some(f => f.policy === r) || v.perRequest === r) }] : [];
    });
  };

  /* ---------- Audit ---------- */
  const F = (sev, kind, id, msg, obj, policy) => M.findings.push({ sev, kind, id, msg, line: obj ? obj.line : 0, policy: policy || '' });
  const used = new Set();
  const useO = o => { if (used.has(o)) return; used.add(o); M.refs(o).out.forEach(useO); };
  const usedPol = new Set();
  const usePol = id => {
    const P = M.policies.get(id);
    if (!P || usedPol.has(id)) return;
    usedPol.add(id);
    for (const i of P.reach) { const it = M.items.get(i); used.add(it.obj); it.agents.forEach(a => a.obj && useO(a.obj)); if (it.macro) usePol(it.macro); }
  };
  for (const P of M.policies.values()) if (!P.isMacro) usePol(P.id);
  for (const f of M.profiles) useO(f.obj);
  for (const v of M.virtuals) useO(v.obj);
  for (const r of M.rules) for (const m of r.raw.match(/\/[\w.-]+\/[\w.\/-]+/g) || []) for (const o of byId.get(m) || []) if (TRACKED.test(o.kind)) useO(o);

  const inbound = o => live.filter(x => x !== o && !x.raw && M.refs(x).out.includes(o));
  for (const it of M.items.values()) {
    const pol = it.policies ? [...it.policies][0] : '';
    if (!it.policies) F('orphan', 'policy-item', it.id, 'Not listed in any access policy or macro', it.obj);
    else if (![...it.policies].some(p => M.policies.get(p).reach.has(it.id))) F('orphan', 'policy-item', it.id, `Listed in ${short(pol)}, but no branch leads to it`, it.obj, pol);
    for (const r of it.rules) if (r.next && !M.items.has(r.next)) F('broken', 'policy-item', it.id, `Branch "${r.caption}" points to ${short(r.next)}, which is not in this config`, it.obj, pol);
    for (const a of it.agents) if (!a.obj) F('broken', 'policy-item', it.id, `Agent ${short(a.id)} is not in this config`, it.obj, pol);
    if (it.macro && !M.policies.has(it.macro)) F('broken', 'policy-item', it.id, `Macro ${short(it.macro)} is not in this config`, it.obj, pol);
    if (!it.rules.length && !['allow', 'deny', 'redirect', 'terminal'].includes(it.cat)) F('broken', 'policy-item', it.id, 'Not an ending, yet it has no outgoing branches', it.obj, pol);
  }
  for (const P of M.policies.values()) {
    if (!P.start || !M.items.has(P.start)) F('broken', P.isMacro ? 'macro' : 'access-policy', P.id, 'Start item is missing from this config', P.obj, P.id);
    if (P.isMacro && !usedPol.has(P.id)) { const c = M.callers(P.id); F('orphan', 'macro', P.id, c.length ? `Only called from ${short(c[0].id)}, which is itself unused` : 'No policy calls this macro', P.obj, P.id); }
    if (!P.isMacro && !M.profiles.some(f => f.policy === P.id) && !M.virtuals.some(v => v.perRequest === P.id)) F('orphan', 'access-policy', P.id, 'No access profile uses this policy', P.obj, P.id);
  }
  const itemAgents = new Map();
  for (const it of M.items.values()) for (const a of it.agents) itemAgents.set(a.id, it);
  for (const a of M.agents.values()) if (!used.has(a.obj)) {
    const it = itemAgents.get(a.id);
    F('orphan', `agent ${a.type}`, a.id, it ? `Only used by unused item ${short(it.id)}` : 'No policy item uses this agent', a.obj, it && it.policies ? [...it.policies][0] : '');
  }
  for (const a of M.agents.values()) for (const m of M.refs(a.obj).missing) { const it = itemAgents.get(a.id); F('broken', `agent ${a.type}`, a.id, `${m.key} ${short(m.name)} is not in this config`, a.obj, it && it.policies ? [...it.policies][0] : ''); }
  for (const o of live) if (TRACKED.test(o.kind) && !used.has(o)) {
    const by = inbound(o)[0];
    F('orphan', o.kind.replace('apm ', ''), o.id, by ? `Only referenced by unused ${short(by.id)}` : 'Nothing references this object', o);
  }
  if (M.virtuals.length) for (const f of M.profiles) if (f.id !== '/Common/access' && !M.virtuals.some(v => v.access.includes(f.id))) F('orphan', 'profile access', f.id, 'Not attached to any virtual server', f.obj, f.policy);
  for (const f of M.profiles) if (f.policy && !M.policies.has(f.policy)) F('broken', 'profile access', f.id, `Access policy ${short(f.policy)} is not in this config`, f.obj);
  for (const r of M.rules) if (/\bACCESS(_|::)/.test(r.raw) && !M.virtuals.some(v => v.rules.includes(r.id))) F('orphan', 'ltm rule', r.id, 'APM iRule not attached to any virtual server', r);
  M.findings.sort((a, b) => (a.sev === 'broken' ? 0 : 1) - (b.sev === 'broken' ? 0 : 1) || a.line - b.line);
  return M;
}

/* Nodes and edges for one policy. split: draw one ending box per branch, as the VPE does. */
function policyGraph(M, id, split) {
  const P = M.policies.get(id), nodes = [], edges = [], seen = new Map();
  if (!P) return { nodes, edges };
  const ids = [...P.reach, ...P.unreached];
  const isEnd = it => it && ['allow', 'deny', 'redirect', 'terminal'].includes(it.cat);
  const add = (nid, item, extra) => { const x = { id: nid, item, ...extra }; nodes.push(x); seen.set(nid, x); return x; };
  for (const i of ids) { const it = M.items.get(i); if (!(split && isEnd(it) && P.reach.has(i) && i !== P.start)) add(i, it, { unreached: !P.reach.has(i) }); }
  let k = 0;
  for (const i of ids) {
    const it = M.items.get(i);
    it.rules.forEach((r, idx) => {
      if (!r.next) return;
      let to = r.next; const t = M.items.get(to);
      if (!t) { if (!seen.has(to)) add(to, null, { missing: true }); }
      else if (!seen.has(to) || (split && isEnd(t) && to !== P.start)) { to = `${to}@${k++}`; add(to, t, { copy: true }); }
      edges.push({ id: `${i}#${idx}`, from: i, to, rule: r, idx, label: r.caption });
    });
  }
  return { nodes, edges };
}

/* ---------- 3. Layered layout ----------
   Node columns alternate with label columns. Every branch label and every
   long-edge lane is a box in its own column, so nothing can sit on anything. */
function layoutGraph(nodes, edges, o = {}) {
  const NW = o.nodeW || 212, NH = o.nodeH || 58, LH = 22, measure = o.measure || (t => t.length * 7 + 18);
  const V = new Map(nodes.map(n => [n.id, { n, out: [], inn: [], rank: 0, w: NW, h: NH, real: true, up: [], dn: [] }]));
  const loops = edges.filter(e => e.from === e.to);
  const E = edges.filter(e => e.from !== e.to && V.has(e.from) && V.has(e.to)).map(e => ({ e, a: e.from, b: e.to, rev: false }));
  for (const x of E) V.get(x.a).out.push(x);
  const col = new Map();                       // break cycles
  for (const n of nodes) {
    if (col.has(n.id)) continue;
    const st = [[n.id, 0]]; col.set(n.id, 1);
    while (st.length) {
      const top = st[st.length - 1], out = V.get(top[0]).out;
      if (top[1] >= out.length) { col.set(top[0], 2); st.pop(); continue; }
      const x = out[top[1]++], c = col.get(x.b);
      if (c === 1) x.rev = true; else if (!c) { col.set(x.b, 1); st.push([x.b, 0]); }
    }
  }
  for (const v of V.values()) v.out = [];
  for (const x of E) { if (x.rev) [x.a, x.b] = [x.b, x.a]; V.get(x.a).out.push(x); V.get(x.b).inn.push(x); }
  const deg = new Map([...V].map(([k, v]) => [k, v.inn.length])), q = [...V.keys()].filter(k => !deg.get(k));
  for (let i = 0; i < q.length; i++) for (const x of V.get(q[i]).out) {
    const t = V.get(x.b); t.rank = Math.max(t.rank, V.get(q[i]).rank + 1);
    deg.set(x.b, deg.get(x.b) - 1); if (!deg.get(x.b)) q.push(x.b);
  }
  const L = [], put = (v, l) => { v.layer = l; (L[l] = L[l] || []).push(v); };
  const link = (a, b, w) => { a.dn.push([b, w]); b.up.push([a, w]); };
  for (const x of E) {
    const a = V.get(x.a), b = V.get(x.b); x.chain = [];
    let prev = a;
    for (let l = a.rank * 2 + 1; l < b.rank * 2; l++) {
      const isL = l === (x.rev ? b.rank * 2 - 1 : a.rank * 2 + 1);
      const d = { real: false, label: isL, x, w: isL ? measure(x.e.label) : 0, h: isL ? LH : 8, up: [], dn: [], layer: l };
      link(prev, d, prev.real ? 1 : 4); x.chain.push(d); prev = d;
    }
    link(prev, b, 1);
  }
  const seen = new Set();                       // DFS order keeps rule order top to bottom
  for (const n of nodes) {
    const st = [V.get(n.id)];
    while (st.length) {
      const v = st.pop(); if (seen.has(v)) continue; seen.add(v);
      put(v, v.real ? v.rank * 2 : v.layer);
      for (let i = v.dn.length - 1; i >= 0; i--) st.push(v.dn[i][0]);
    }
  }
  for (let l = 0; l < L.length; l++) L[l] = L[l] || [];
  const index = () => L.forEach(r => r.forEach((v, i) => v.pos = i));
  const cross = () => {
    let c = 0;
    for (const r of L) { const t = []; for (const v of r) for (const p of v.dn.map(d => d[0].pos).sort((a, b) => a - b)) { for (let i = t.length - 1; i >= 0 && t[i] > p; i--) c++; let i = t.length; while (i > 0 && t[i - 1] > p) i--; t.splice(i, 0, p); } }
    return c;
  };
  const pair = (a, b) => { let c = 0; for (const s of ['up', 'dn']) for (const [x] of a[s]) for (const [y] of b[s]) if (x.pos > y.pos) c++; return c; };
  index();
  const first = L.map(r => r.slice());
  let best = cross(), keep = first;
  const big = E.length > 600, sweeps = big ? 8 : 24;
  // Several starting orders; the first (rule order) wins ties.
  for (let run = 0; run < (big ? 1 : 6) && best; run++) {
  first.forEach((r, i) => { L[i] = run === 1 ? r.slice().reverse() : r.slice(); if (run > 1) for (let j = r.length - 1; j > 0; j--) { const k = (j * 7 + run * 13 + i * 5) % (j + 1); [L[i][j], L[i][k]] = [L[i][k], L[i][j]]; } });
  index();
  for (let it = 0; it < sweeps && best; it++) {
    const down = it % 2 === 0;
    for (let k = 1; k < L.length; k++) {
      const r = L[down ? k : L.length - 1 - k], s = down ? 'up' : 'dn';
      for (const v of r) v.b = v[s].length ? v[s].reduce((t, d) => t + d[0].pos, 0) / v[s].length : v.pos;
      r.sort((a, b) => a.b - b.b || a.pos - b.pos); r.forEach((v, i) => v.pos = i);
    }
    for (let g = 0, go = true; go && g < 8; g++) {
      go = false;
      for (const r of L) for (let i = 0; i + 1 < r.length; i++) if (pair(r[i], r[i + 1]) > pair(r[i + 1], r[i])) { [r[i], r[i + 1]] = [r[i + 1], r[i]]; r[i].pos = i; r[i + 1].pos = i + 1; go = true; }
    }
    const c = cross(); if (c < best) { best = c; keep = L.map(r => r.slice()); }
  }
  }
  keep.forEach((r, i) => L[i] = r); index();
  // A mirrored drawing has the same crossings: pick the one that follows rule order.
  let bias = 0; const inOrder = a => { for (let i = 1; i < a.length; i++) bias += Math.sign(a[i].pos - a[i - 1].pos); };
  for (const v of V.values()) inOrder(v.dn.map(d => d[0]));
  inOrder([...V.values()].filter(v => !v.up.length)); 
  if (bias < 0) { L.forEach(r => r.reverse()); index(); }

  // y: least-squares pull to neighbours with minimum separation (pool adjacent violators)
  const gap = (a, b) => (a.h + b.h) / 2 + (a.real && b.real ? 34 : a.real || b.real ? 18 : 9);
  for (const r of L) { let y = 0; r.forEach((v, i) => { if (i) y += gap(r[i - 1], v); v.y = y; }); }
  const place = (r, sides) => {
    const B = []; let off = 0;
    r.forEach((v, i) => {
      if (i) off += gap(r[i - 1], v);
      let s = 0, w = 0; for (const k of sides) for (const [d, m] of v[k]) { s += d.y * m; w += m; }
      v.off = off; if (!w) { s = v.y * .2; w = .2; }
      B.push({ s: s - off * w, w, n: 1 });
      while (B.length > 1 && B[B.length - 2].s / B[B.length - 2].w > B[B.length - 1].s / B[B.length - 1].w) { const t = B.pop(), u = B[B.length - 1]; u.s += t.s; u.w += t.w; u.n += t.n; }
    });
    let i = 0; for (const b of B) for (let k = 0; k < b.n; k++, i++) r[i].y = b.s / b.w + r[i].off;
  };
  for (let it = 0; it < 30; it++) { const s = it < 8 ? null : ['up', 'dn']; for (let k = 0; k < L.length; k++) place(L[it % 2 ? L.length - 1 - k : k], s || (it % 2 ? ['dn'] : ['up'])); }

  // x: columns, with wider gaps where curves are steep
  let x = 0;
  const cols = L.map((r, l) => {
    const w = Math.max(0, ...r.map(v => v.w)), c = { x, w };
    const dy = Math.max(0, ...r.flatMap(v => v.dn.map(d => Math.abs(d[0].y - v.y))));
    x += w + Math.min(96, 24 + dy * .16); return c;
  });
  for (const v of V.values()) { v.x = cols[v.layer].x; }
  // ports, sorted by where each edge heads, so edges never cross at the node
  const port = new Map(), spread = (v, side) => {
    const a = v[side].map(([d]) => d).sort((p, q) => p.y - q.y), g = a.length > 1 ? Math.min(11, (NH - 18) / (a.length - 1)) : 0;
    a.forEach((d, i) => port.set(d, { ...port.get(d), [side]: v.y + (i - (a.length - 1) / 2) * g }));
  };
  for (const v of V.values()) { spread(v, 'dn'); spread(v, 'up'); }
  const R = n => Math.round(n * 10) / 10;
  const out = { nodes: [], edges: [], crossings: best };
  for (const v of V.values()) out.nodes.push({ ...v.n, x: R(v.x), y: R(v.y - v.h / 2), w: NW, h: NH });
  for (const { e, a, b, rev, chain } of E) {
    const A = V.get(a), B = V.get(b), pts = [[A.x + NW, port.get(chain[0]).dn]];
    let lab = null;
    for (const d of chain) { const c = cols[d.layer]; pts.push([c.x, d.y], [c.x + c.w, d.y]); if (d.label) lab = { x: R(c.x), y: R(d.y - LH / 2), w: R(d.w), h: LH }; }
    pts.push([B.x, port.get(chain[chain.length - 1]).up]);
    if (rev) pts.reverse();
    const tip = pts[pts.length - 1]; tip[0] += rev ? 7 : -7;
    let d = `M${R(pts[0][0])} ${R(pts[0][1])}`;
    for (let i = 1; i < pts.length; i++) {
      const [px, py] = pts[i - 1], [cx, cy] = pts[i], h = (cx - px) / 2;
      d += i % 2 === 0 || Math.abs(cy - py) < .5 ? `L${R(cx)} ${R(cy)}` : `C${R(px + h)} ${R(py)} ${R(cx - h)} ${R(cy)} ${R(cx)} ${R(cy)}`;
    }
    out.edges.push({ ...e, d, lab, rev, tip: [R(tip[0]), R(tip[1])] });
  }
  for (const e of loops) { const v = V.get(e.from), x = v.x + 40, y = v.y - NH / 2; out.edges.push({ ...e, loop: true, rev: false, d: `M${R(x + 60)} ${R(y)}C${R(x + 60)} ${R(y - 30)} ${R(x)} ${R(y - 30)} ${R(x)} ${R(y - 7)}`, lab: null, tip: null }); }
  const ys = L.flat().flatMap(v => [v.y - v.h / 2, v.y + v.h / 2]);
  out.x0 = 0; out.y0 = Math.min(0, ...ys) - (loops.length ? 34 : 0); out.x1 = Math.max(NW, ...cols.map(c => c.x + c.w)); out.y1 = Math.max(NH, ...ys);
  if (ys.length) { out.y0 = Math.min(...ys) - (loops.length ? 34 : 0); out.y1 = Math.max(...ys); }
  return out;
}

/* ---------- 4. JSON export ---------- */
const SECRET = /^(secret|password|passphrase|client-secret|admin-encrypted-password|shared-secret|.*-password|.*-secret)$/;
function toJSON(es) {                            // repeated or anonymous entries become arrays
  if (es.length && es.every(e => e.key === null)) return es.map(e => toJSON(e.block));
  if (es.length && es.every(e => !e.vals.length && !e.block)) return es.map(e => e.key);
  const o = Object.create(null);
  for (const e of es) {
    const v = SECRET.test(e.key) ? '[redacted]' : e.block ? (e.vals.length ? { value: e.vals.join(' '), ...toJSON(e.block) } : toJSON(e.block)) : e.vals.length ? e.vals.join(' ') : true;
    const k = e.key === null ? '_' : e.key;
    if (k in o) o[k] = [].concat(o[k], v); else o[k] = v;
  }
  return o;
}
function exportModel(M) {
  const plain = re => M.objects.filter(o => !o.dup && re.test(o.kind)).map(o => ({ type: o.kind, name: o.id, config: toJSON(o.entries) }));
  return {
    policies: [...M.policies.values()].map(P => ({
      name: P.id, macro: P.isMacro, startItem: P.start, defaultEnding: P.defaultEnding, unreachable: P.unreached,
      virtualServers: M.virtualsFor(P.id).map(x => x.v.id),
      items: [...new Set([...P.reach, ...P.items])].map(i => M.items.get(i)).filter(Boolean).map(it => ({
        name: it.id, caption: it.caption, color: it.color, itemType: it.itemType, category: it.cat, macro: it.macro || undefined,
        agents: it.agents.map(a => ({ name: a.id, type: a.type, config: a.obj ? toJSON(a.obj.entries) : null })),
        rules: it.rules.map(r => ({ caption: r.caption, expression: r.expr || null, nextItem: r.next || null })),
      })),
    })),
    accessProfiles: M.profiles.map(f => ({ name: f.id, accessPolicy: f.policy, sso: f.sso, timeouts: f.timeouts })),
    virtualServers: M.virtuals.map(v => ({ name: v.id, ip: v.ip, port: v.port, clientSsl: v.ssl, accessProfiles: v.access, perRequestPolicy: v.perRequest || undefined, iRules: v.rules })),
    aaa: plain(/^apm (aaa|oauth)\b/), resources: plain(/^apm (resource|sso|acl)\b/),
    iRules: M.rules.map(r => ({ name: r.id, body: r.raw })),
    findings: M.findings, warnings: M.warnings,
  };
}

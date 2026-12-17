/* ---------- 2. Config diff ----------
 * Both configs go through the shared tmsh parser, every object is written back out in one
 * canonical multi-line layout (so one-line and multi-line output compare equal), and objects
 * are matched by type and name. The LTM and GTM models then say which issues a change adds or
 * fixes and which virtual servers or wide IPs a changed object reaches.
 */
// Values tmsh adds or updates on its own; they say nothing about behaviour.
const VOLATILE = new Set(['creation-time', 'last-modified-time', 'cache-path', 'checksum', 'revision', 'create-time', 'created-by', 'last-update-time', 'updated-by', 'generation', 'size', 'mode']);
const KIND_LABEL = [
  [/^ltm virtual$/, 'Virtual servers'], [/^ltm virtual-address$/, 'Virtual addresses'], [/^ltm pool$/, 'Pools'], [/^ltm node$/, 'Nodes'], [/^ltm rule$/, 'iRules'], [/^ltm policy$/, 'Policies'],
  [/^ltm monitor /, 'Monitors'], [/^ltm profile /, 'Profiles'], [/^ltm persistence /, 'Persistence profiles'], [/^ltm snatpool$/, 'SNAT pools'], [/^ltm data-group /, 'Data groups'],
  [/^gtm wideip/, 'Wide IPs'], [/^gtm pool/, 'GTM pools'], [/^gtm server$/, 'GTM servers'], [/^gtm datacenter$/, 'Data centers'], [/^gtm monitor /, 'GTM monitors'], [/^gtm topology/, 'Topology records'], [/^gtm region$/, 'Regions'], [/^gtm rule$/, 'GTM iRules'], [/^gtm listener$/, 'Listeners'],
  [/^net self$/, 'Self IPs'], [/^net vlan$/, 'VLANs'], [/^net route$/, 'Routes'], [/^sys file ssl-(cert|key)$/, 'Certificates and keys'],
  [/^apm /, 'APM'], [/^asm |^security /, 'Security'], [/^net /, 'Network, other'], [/^sys /, 'System'], [/^ltm /, 'LTM, other'], [/^gtm /, 'GTM, other'],
];
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const kindLabel = k => (KIND_LABEL.find(([re]) => re.test(k)) || [0, 'Other'])[1];
const KIND_ORDER = KIND_LABEL.map(x => x[1]);
const objKey = (kind, name) => name ? `${kind} ${canon(name)}` : kind;

function quoteVal(v) { v = String(v); return v === '' || /[\s{}"\\;]/.test(v) ? '"' + v.replace(/["\\]/g, '\\$&') + '"' : v; }
// One-line output splits "monitor /Common/a and /Common/b" and "last-resort-pool a /Common/p" into several
// entries; join them back so both layouts give the same lines.
const isTail = (p, e) => p && p.vals.length && !p.block && !e.block && (/^(and|of|min)$/.test(e.key) || /^\d+$/.test(e.key) || (e.key && e.key[0] === '/' && !e.vals.length));
function writeEntries(entries, depth, out) {
  const pad = '    '.repeat(depth);
  let prev = null;
  for (const e of entries) {
    if (depth === 1 && (VOLATILE.has(e.key) || (e.key === 'app-service' && e.vals.join(' ') === 'none'))) continue;
    const head = [e.key, ...e.vals].filter(x => x !== null && x !== undefined).map(quoteVal).join(' ');
    if (isTail(prev, e)) { out[out.length - 1] += ' ' + head; continue; }
    if (e.block) {
      if (!e.block.length) out.push(`${pad}${head ? head + ' ' : ''}{ }`);
      else { out.push(`${pad}${head ? head + ' ' : ''}{`); writeEntries(e.block, depth + 1, out); out.push(pad + '}'); }
    } else out.push(pad + head);
    prev = e;
  }
}
function canonLines(o) {
  const out = [`${o.kind}${o.name ? ' ' + o.name : ''} {`];
  if (o.raw !== null && o.raw !== undefined) out.push(...o.raw.split('\n').map(l => l.replace(/\s+$/, '')));
  else writeEntries(o.entries, 1, out);
  out.push('}');
  return out;
}
function readConfig(text) {
  const { objects, warnings } = parseConfig(text || '');
  const map = new Map(), dup = [];
  for (const o of objects) {
    const key = objKey(o.kind, o.name), lines = canonLines(o);
    if (map.has(key)) { dup.push(key); continue; }
    map.set(key, { key, kind: o.kind, name: o.name ? canon(o.name) : '', obj: o, lines, body: lines.slice(1).join('\n'), group: kindLabel(o.kind) });
  }
  return { text: text || '', objects, map, warnings, dup };
}

/* Line diff: common prefix and suffix are cut first, then an LCS table for what is left. */
function lineDiff(a, b) {
  let s = 0; while (s < a.length && s < b.length && a[s] === b[s]) s++;
  let e = 0; while (e < a.length - s && e < b.length - s && a[a.length - 1 - e] === b[b.length - 1 - e]) e++;
  const A = a.slice(s, a.length - e), B = b.slice(s, b.length - e), ops = [];
  for (let i = 0; i < s; i++) ops.push({ t: '=', a: i, b: i });
  if (A.length * B.length > 4e6) { A.forEach((_, i) => ops.push({ t: '-', a: s + i })); B.forEach((_, i) => ops.push({ t: '+', b: s + i })); }
  else {
    const n = A.length, m = B.length, T = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) T[i][j] = A[i] === B[j] ? T[i + 1][j + 1] + 1 : Math.max(T[i + 1][j], T[i][j + 1]);
    let i = 0, j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && A[i] === B[j]) { ops.push({ t: '=', a: s + i, b: s + j }); i++; j++; }
      else if (i < n && (j === m || T[i + 1][j] >= T[i][j + 1])) { ops.push({ t: '-', a: s + i }); i++; }
      else { ops.push({ t: '+', b: s + j }); j++; }
    }
  }
  for (let i = 0; i < e; i++) ops.push({ t: '=', a: a.length - e + i, b: b.length - e + i });
  return ops;
}
// Groups of changed lines with some unchanged lines around them.
function hunks(ops, ctx = 3) {
  const out = [], ch = ops.map((o, i) => o.t !== '=' ? i : -1).filter(i => i >= 0);
  if (!ch.length) return out;
  let cur = null;
  for (const i of ch) {
    const from = Math.max(0, i - ctx), to = Math.min(ops.length - 1, i + ctx);
    if (cur && from <= cur.to + 1) cur.to = to; else { if (cur) out.push(cur); cur = { from, to }; }
  }
  out.push(cur);
  return out.map(h => ({ ...h, ops: ops.slice(h.from, h.to + 1) }));
}

/* Models for issues and impact. Each is built only when the config has objects for it. */
function models(cfg, now) {
  const kinds = cfg.objects.map(o => o.kind);
  return {
    ltm: kinds.some(k => /^(ltm|net) /.test(k) || k === 'sys file ssl-cert') ? LTM.buildModel(cfg.text, { now }) : null,
    gtm: kinds.some(k => /^gtm /.test(k)) ? GTM.buildModel(cfg.text) : null,
  };
}
function modelIndex(Ms) {                              // object key -> [model, id]
  const idx = new Map();
  for (const M of [Ms.ltm, Ms.gtm].filter(Boolean)) for (const v of M.all.values()) {
    if (!v.obj || v.ghost) continue;
    const k = objKey(v.obj.kind, v.obj.name);
    if (v.obj.kind === 'gtm server' && v.t === 'vs') continue;   // a GTM server holds its virtual servers
    if (!idx.has(k)) idx.set(k, [M, v.id]);
  }
  return idx;
}
// What a change reaches: the virtual servers (LTM) or wide IPs (GTM) that depend on the object.
function reach(M, id) {
  const gtm = !!M.wideips, want = gtm ? 'wideip' : 'vs', seen = new Set([id]), out = [], q = [id];
  while (q.length) {
    const x = q.shift(), o = M.all.get(x);
    if (o && o.t === want) out.push(o);
    for (const y of [...(M.up.get(x) || []).map(e => e.from), ...(M.usedBy.get(x) || [])]) if (!seen.has(y)) { seen.add(y); q.push(y); }
  }
  return out.map(o => ({ id: o.id, t: o.t, name: gtm ? `${o.name.replace(/^\/[^/]+\//, '')} (${o.rtype.toUpperCase()})` : short(o.name), key: o.obj ? objKey(o.obj.kind, o.obj.name) : '' }));
}
function issueKeys(Ms, ids) {
  const out = new Set();
  for (const M of [Ms.ltm, Ms.gtm].filter(Boolean)) for (const id of ids) { const o = M.all.get(id); if (o && o.obj) out.add(objKey(o.obj.kind, o.obj.name)); }
  return [...out];
}

function diffConfigs(beforeText, afterText, opts = {}) {
  const A = readConfig(beforeText), B = readConfig(afterText), items = [];
  for (const [k, a] of A.map) {
    const b = B.map.get(k);
    if (!b) { items.push({ key: k, kind: a.kind, name: a.name, group: a.group, status: 'removed', before: a, after: null }); continue; }
    items.push({ key: k, kind: a.kind, name: a.name, group: a.group, status: a.body === b.body ? 'same' : 'changed', before: a, after: b });
  }
  for (const [k, b] of B.map) if (!A.map.has(k)) items.push({ key: k, kind: b.kind, name: b.name, group: b.group, status: 'added', before: null, after: b });
  // An object removed and another added with the same type and body was renamed.
  const gone = new Map(); for (const it of items) if (it.status === 'removed') { const k = it.kind + '\n' + it.before.body; (gone.get(k) || gone.set(k, []).get(k)).push(it); }
  for (const it of items.filter(x => x.status === 'added')) {
    const l = gone.get(it.kind + '\n' + it.after.body); if (!l || !l.length) continue;
    const r = l.shift(); it.status = 'renamed'; it.before = r.before; it.from = r.name; r.status = 'merged';
  }
  const list = items.filter(it => it.status !== 'merged');
  for (const it of list) {
    if (it.status === 'same') continue;
    const a = it.before ? it.before.lines : [], b = it.after ? it.after.lines : [];
    it.ops = lineDiff(a, b); it.hunks = hunks(it.ops); it.adds = it.ops.filter(o => o.t === '+').length; it.dels = it.ops.filter(o => o.t === '-').length;
  }
  const rank = { changed: 0, added: 1, removed: 2, renamed: 3, same: 4 };
  list.sort((x, y) => KIND_ORDER.indexOf(x.group) - KIND_ORDER.indexOf(y.group) || rank[x.status] - rank[y.status] || x.key.localeCompare(y.key));
  // Issues and impact
  const now = opts.now || Date.now(), MA = models(A, now), MB = models(B, now), IA = modelIndex(MA), IB = modelIndex(MB);
  const iss = Ms => [Ms.ltm, Ms.gtm].filter(Boolean).flatMap(M => M.issues.map(i => ({ ...i, area: M === Ms.ltm ? 'LTM' : 'GTM', keys: issueKeys(Ms, i.ids) })));
  const before = iss(MA), after = iss(MB), sig = i => i.area + '|' + i.sev + '|' + i.title;
  const bs = new Set(before.map(sig)), as = new Set(after.map(sig));
  const issues = { introduced: after.filter(i => !bs.has(sig(i))), fixed: before.filter(i => !as.has(sig(i))), kept: after.filter(i => bs.has(sig(i))) };
  for (const it of list) {
    if (it.status === 'same') continue;
    const [M, id] = (it.status === 'removed' ? IA.get(it.key) : IB.get(it.key)) || (it.status !== 'added' ? IA.get(it.before ? it.before.key : it.key) || [] : []);
    it.reach = M ? reach(M, id) : [];
    it.newIssues = issues.introduced.filter(i => i.keys.includes(it.key)); it.goneIssues = issues.fixed.filter(i => i.keys.includes(it.before ? it.before.key : it.key));
  }
  const count = s => list.filter(it => it.status === s).length;
  return { A, B, items: list, issues, models: { before: MA, after: MB }, counts: { changed: count('changed'), added: count('added'), removed: count('removed'), renamed: count('renamed'), same: count('same') } };
}

/* Exports */
function unified(D) {
  const out = [];
  for (const it of D.items) {
    if (it.status === 'same') continue;
    const a = it.before ? it.before.lines : [], b = it.after ? it.after.lines : [];
    out.push(`--- ${it.status === 'added' ? '/dev/null' : 'before/' + (it.before.key)}`, `+++ ${it.status === 'removed' ? '/dev/null' : 'after/' + it.key}`);
    for (const h of it.hunks) {
      const fa = h.ops.find(o => o.a !== undefined), fb = h.ops.find(o => o.b !== undefined);
      out.push(`@@ -${fa ? fa.a + 1 : 0},${h.ops.filter(o => o.t !== '+').length} +${fb ? fb.b + 1 : 0},${h.ops.filter(o => o.t !== '-').length} @@`);
      for (const o of h.ops) out.push(o.t === '+' ? '+' + b[o.b] : o.t === '-' ? '-' + a[o.a] : ' ' + a[o.a]);
    }
  }
  return out.join('\n') + (out.length ? '\n' : '');
}
function report(D, names = {}) {
  const c = D.counts, sec = [], line = it => `- **${it.status}** ${it.group.replace(/s$/, '').toLowerCase()} \`${short(it.name || it.kind)}\`${it.status === 'renamed' ? ` (was \`${short(it.from)}\`)` : ''}${it.reach && it.reach.length ? ` · affects ${it.reach.map(r => r.name).join(', ')}` : ''}`;
  sec.push(`# Config change report\n\nBefore: ${names.before || 'pasted config'}  \nAfter: ${names.after || 'pasted config'}\n\n${c.changed} changed, ${c.added} added, ${c.removed} removed, ${c.renamed} renamed, ${c.same} unchanged.`);
  const ch = D.items.filter(it => it.status !== 'same');
  if (ch.length) sec.push('## Changes\n\n' + ch.map(line).join('\n'));
  const il = l => l.map(i => `- ${i.sev === 'error' ? 'Error' : i.sev === 'warn' ? 'Warning' : 'Note'} (${i.area}): ${i.title}${i.detail ? `\n  ${i.detail}` : ''}`).join('\n');
  if (D.issues.introduced.length) sec.push(`## New issues (${D.issues.introduced.length})\n\n` + il(D.issues.introduced));
  if (D.issues.fixed.length) sec.push(`## Fixed issues (${D.issues.fixed.length})\n\n` + il(D.issues.fixed));
  if (ch.length) sec.push('## Diff\n\n```diff\n' + unified(D) + '```');
  return sec.join('\n\n') + '\n';
}

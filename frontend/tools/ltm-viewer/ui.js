/* ---------- 6. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const TYPE = {                                       // colour, singular, plural
  vs: ['#8fa2ff', 'Virtual server', 'Virtual servers'], rule: ['#ff9aa8', 'iRule', 'iRules'], policy: ['#f2d28b', 'Policy', 'Policies'], pool: ['#14b1bf', 'Pool', 'Pools'], node: ['#10b981', 'Node', 'Nodes'],
  profile: ['#b08cff', 'Profile', 'Profiles'], persist: ['#d5dbe5', 'Persistence profile', 'Persistence profiles'], monitor: ['#a0a9b6', 'Monitor', 'Monitors'], snatpool: ['#f0a020', 'SNAT pool', 'SNAT pools'],
  vaddr: ['#9db3ff', 'Virtual address', 'Virtual addresses'], dgroup: ['#8fd3dc', 'Data group', 'Data groups'], vlan: ['#c9a0ff', 'VLAN', 'VLANs'], self: ['#7fd1a8', 'Self IP', 'Self IPs'], route: ['#e0b080', 'Route', 'Routes'], cert: ['#ffd08a', 'Certificate', 'Certificates'],
};
const COL = { vs: 0, rule: 1, policy: 1, pool: 2, node: 3 }, COLNAME = ['Virtual servers', 'iRules and policies', 'Pools', 'Nodes'], NC = COLNAME.length;
const NW = 236, NH = 58, GX = 92, GY = 14, TOPPAD = 34, MONO = 'ui-monospace,SF Mono,Menlo,Consolas,monospace', UI = 'system-ui,-apple-system,Segoe UI,Roboto,sans-serif';
const SVGCSS = `.gm text{font-family:${UI};fill:#e8ebf0}.gm .ty{font:600 10.5px ${MONO};fill:#a0a9b6;letter-spacing:.04em}.gm .nm{font:600 13px ${MONO}}.gm .sb{font-size:11.5px;fill:#b7bfcb}.gm .ch{font:600 12px ${UI};fill:#7d8796}.gm .e{fill:none;stroke-width:1.6}`;
const UICSS = `.gm .n{cursor:pointer}.gm .n:hover .bd{stroke:#fff}.gm .n:focus{outline:none}.gm .n:focus-visible .bd{stroke:#8fa2ff;stroke-width:2.5}.gm .n.sel .bd{stroke:#fff;stroke-width:2.4}.gm .n.hit .bd{stroke:#ffe27a;stroke-width:2.4}.gm .dimd{opacity:.18}`;
const st = document.createElement('style'); st.textContent = SVGCSS + UICSS; document.head.append(st);
const cx = document.createElement('canvas').getContext('2d'), memo = new Map();
const tw = (t, f) => { const k = f + t; if (!memo.has(k)) { cx.font = f; memo.set(k, cx.measureText(t).width); } return memo.get(k); };
const clip = (t, f, w) => { if (tw(t, f) <= w) return t; let a = 0, b = t.length; while (a < b) { const m = (a + b + 1) >> 1; tw(t.slice(0, m) + '…', f) <= w ? a = m : b = m - 1; } return t.slice(0, a).trimEnd() + '…'; };

let M, H, view = 'map', focus = null, sel = null, query = '', down = new Set(), sevOn = { error: true, warn: true, info: true }, last = null, pathOn = false, K = 1, name = '', L = null, hits = [], hitAt = -1;
const src = $('src');

/* ---------- Labels and status ---------- */
const title = o => !o ? '' : short(o.name || '') || '(unnamed)';
const portTxt = v => v.port === 0 ? 'any' : Number.isFinite(v.port) ? v.port : v.portRaw;
const kindOf = o => o.t === 'vs' ? `Virtual server · ${o.type || 'standard'}` : o.t === 'profile' ? `Profile · ${o.ptype || '?'}` : o.t === 'persist' ? `Persistence · ${o.ptype || '?'}` : o.t === 'monitor' ? `Monitor · ${o.type}` : o.t === 'rule' && o.builtin ? 'iRule · built-in' : TYPE[o.t][1];
function subOf(o) {
  if (o.ghost) return 'not defined in this config';
  switch (o.t) {
    case 'vs': return `${o.ip || o.host || '?'}${o.ipv && o.maskLen < o.ipv.bits ? '/' + o.maskLen : ''}:${portTxt(o)} · ${o.proto}`;
    case 'pool': return `${o.lb} · ${plural(o.members.length, 'member')}`;
    case 'node': return o.address || o.fqdn || 'no address';
    case 'rule': return o.an.events.join(', ') || 'no events';
    case 'policy': return `${plural(o.rules.length, 'rule')} · ${o.strategy}${o.draft ? ' · draft' : ''}`;
    default: return '';
  }
}
function status(o) {                                  // [up, reason], or null when it has no health
  if (!o) return null;
  if (o.ghost) return [false, 'not defined'];
  switch (o.t) {
    case 'vs': return H.vs(o);
    case 'pool': return H.pool(o);
    case 'node': return H.node(o.id);
  }
  return null;
}
const worst = id => { const l = M.issuesFor.get(id) || []; return l.some(i => i.sev === 'error') ? 'error' : l.some(i => i.sev === 'warn') ? 'warn' : l.length ? 'info' : ''; };
const hasIssue = id => (M.issuesFor.get(id) || []).filter(i => i.sev !== 'info').length;
const link = (id, label) => M.all.has(id) ? `<button class="link" data-go="${esc(id)}">${esc(label || title(M.all.get(id)))}</button>` : `<span class="mono">${esc(label || id)}</span>`;
const tagFor = o => { const s = status(o); return `<span class="tag"><i style="background:${TYPE[o.t][0]}"></i>${esc(kindOf(o))}</span>${o.ghost ? '<span class="tag bad">Not defined</span>' : ''}${o.implicit ? '<span class="tag">Created by a pool member</span>' : ''}${o.disabled ? '<span class="tag bad">Disabled</span>' : ''}${o.forced ? '<span class="tag bad">Forced offline</span>' : ''}${down.has(o.id) ? '<span class="tag bad">Marked down</span>' : ''}${s && !o.ghost && !o.disabled && !o.forced && !down.has(o.id) ? (s[0] ? '<span class="tag ok">Available</span>' : `<span class="tag bad">Unavailable: ${esc(s[1])}</span>`) : ''}`; };
const onMap = o => o && o.t in COL && ((o.t !== 'rule' && o.t !== 'policy') || M.up.has(o.id) || M.down.has(o.id));

/* ---------- Map ---------- */
function scope(id) {
  const all = [...M.all.values()].filter(onMap);
  if (!id) return new Set(all.map(o => o.id));
  const S = new Set(), walk = (x, dir) => { for (const e of (dir ? M.down : M.up).get(x) || []) { const y = dir ? e.to : e.from; if (!S.has(y) && M.all.has(y)) { S.add(y); walk(y, dir); } } };
  const seed = (x, depth = 0) => { const o = M.all.get(x); if (!o || depth > 4) return; if (onMap(o)) { S.add(x); walk(x, true); walk(x, false); return; } for (const y of M.usedBy.get(x) || []) seed(y, depth + 1); };
  seed(id);
  return S;
}
function layout(ids) {
  const nodes = [...ids].map(id => M.all.get(id)).filter(onMap), set = new Set(nodes.map(n => n.id));
  const edges = []; for (const n of nodes) for (const e of M.down.get(n.id) || []) if (set.has(e.to)) edges.push(e);
  const cols = Array.from({ length: NC }, () => []); for (const n of nodes) cols[COL[n.t]].push(n);
  const nb = new Map(nodes.map(n => [n.id, { up: [], dn: [] }]));
  for (const e of edges) { nb.get(e.from).dn.push(e.to); nb.get(e.to).up.push(e.from); }
  for (const c of cols) c.sort((a, b) => (a.t > b.t ? 1 : a.t < b.t ? -1 : 0) || title(a).localeCompare(title(b)));
  const pos = new Map(); cols.forEach(c => c.forEach((n, i) => pos.set(n.id, i / Math.max(1, c.length - 1))));
  const bary = (c, key) => { for (const n of c) { const l = nb.get(n.id)[key]; n._b = l.length ? l.reduce((s, x) => s + pos.get(x), 0) / l.length : pos.get(n.id); } c.sort((a, b) => a._b - b._b); c.forEach((n, i) => pos.set(n.id, i / Math.max(1, c.length - 1))); };
  for (let it = 0; it < 8; it++) { for (let c = 1; c < NC; c++) bary(cols[c], 'up'); for (let c = NC - 2; c >= 0; c--) bary(cols[c], 'dn'); }
  const step = NH + GY, Y = new Map(), big = cols.reduce((b, c, i) => c.length > cols[b].length ? i : b, 0);
  cols[big].forEach((n, i) => Y.set(n.id, i * step));
  const place = (c, key) => {
    if (!cols[c].length) return;
    let prev = null; const want = cols[c].map(n => { const l = nb.get(n.id)[key].filter(x => Y.has(x)); return l.length ? l.reduce((s, x) => s + Y.get(x), 0) / l.length : null; });
    for (let i = 0; i < want.length; i++) { if (want[i] === null) want[i] = prev === null ? 0 : prev + step; prev = want[i]; }
    const ord = cols[c].map((n, i) => ({ n, w: want[i], i })).sort((a, b) => a.w - b.w || a.i - b.i);
    cols[c] = ord.map(x => x.n);
    pav(ord.map(x => x.w), step).forEach((y, i) => Y.set(cols[c][i].id, y));
  };
  // Columns skip over iRules and policies, so place pools from virtual servers when column 1 is empty.
  for (let c = big + 1; c < NC; c++) place(c, 'up');
  for (let c = big - 1; c >= 0; c--) place(c, 'dn');
  const y0 = Math.min(0, ...Y.values());
  const used = cols.map((c, i) => c.length ? i : -1).filter(i => i >= 0), X = new Map(used.map((c, i) => [c, i * (NW + GX)]));
  const at = new Map(nodes.map(n => [n.id, { x: X.get(COL[n.t]), y: Y.get(n.id) - y0 + TOPPAD }]));
  const w = Math.max(NW, (used.length - 1) * (NW + GX) + NW), h = Math.max(NH, ...[...at.values()].map(p => p.y + NH));
  return { nodes, edges, at, w, h, heads: used.map(c => ({ x: X.get(c), t: COLNAME[c] })) };
}
function pav(want, gap) {                            // keep order and spacing, move as little as possible
  const b = []; want.forEach((w, i) => { b.push({ s: w - i * gap, n: 1 }); while (b.length > 1 && b[b.length - 2].s / b[b.length - 2].n > b[b.length - 1].s / b[b.length - 1].n) { const x = b.pop(); b[b.length - 1].s += x.s; b[b.length - 1].n += x.n; } });
  const out = []; for (const x of b) for (let j = 0; j < x.n; j++) out.push(x.s / x.n); return out.map((v, i) => v + i * gap);
}
function edgeTip(e) {
  if (e.kind === 'pool') return 'default pool';
  if (e.kind === 'rule') return 'iRule';
  if (e.kind === 'policy') return 'policy';
  if (e.kind === 'select') return e.rule ? `policy rule ${e.rule} forwards here` : 'the iRule can send here';
  if (e.kind === 'member') { const p = M.pools.get(e.from), ms = p.members.filter(m => m.nodeId === e.to); return ms.map(m => `port ${Number.isFinite(m.port) ? m.port : m.portRaw}${m.pg ? `, priority ${m.pg}` : ''}${m.ratio !== 1 ? `, ratio ${m.ratio}` : ''}${m.forced ? ', forced offline' : m.disabled ? ', disabled' : ''}`).join('\n'); }
  return '';
}
function drawMap(live) {
  const { nodes, edges, at, heads } = L, on = pathOn && last ? last.path : null;
  let s = heads.map(hd => `<text class="ch" x="${hd.x + 2}" y="16">${esc(hd.t)}</text>`).join('');
  for (const e of edges) {
    const a = at.get(e.from), b = at.get(e.to), x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2, d = Math.max(30, (x2 - x1) / 2);
    const to = M.all.get(e.to), bad = to.ghost, lit = on && on.has(e.from) && on.has(e.to), off = on && !lit;
    const ms = e.kind === 'member' ? M.pools.get(e.from).members.filter(m => m.nodeId === e.to) : [], dead = ms.length && ms.every(m => m.disabled || m.forced);
    s += `<path class="e" d="M${x1} ${y1}C${x1 + d} ${y1} ${x2 - d} ${y2} ${x2} ${y2}" stroke="${bad ? '#b04a5c' : lit ? '#8fa2ff' : '#4a5361'}" ${lit ? 'stroke-width="2.6"' : ''} ${e.kind === 'select' || bad || dead ? 'stroke-dasharray="6 5"' : ''} ${off ? 'opacity=".25"' : ''}>${live ? `<title>${esc(edgeTip(e))}</title>` : ''}</path>`;
  }
  for (const o of nodes) {
    const { x, y } = at.get(o.id), [c] = TYPE[o.t], stt = status(o), dn = stt && !stt[0], iss = worst(o.id), n = hasIssue(o.id);
    const cls = ['n', live && sel === o.id ? 'sel' : '', live && query && hits.includes(o.id) ? 'hit' : '', live && ((query && !hits.includes(o.id)) || (on && !on.has(o.id))) ? 'dimd' : ''].join(' ');
    const sub = o.ghost ? 'not defined in this config' : down.has(o.id) ? 'marked down' : o.forced ? 'forced offline' : o.disabled ? 'disabled' : subOf(o);
    s += `<g class="${cls}" ${live ? `data-id="${esc(o.id)}" tabindex="0" role="button" aria-label="${esc(kindOf(o) + ' ' + title(o) + (dn ? ', unavailable' : ''))}"` : ''} transform="translate(${x} ${y})">`
      + `<rect class="bd" width="${NW}" height="${NH}" rx="8" fill="${o.ghost ? '#2a1218' : '#151920'}" stroke="${o.ghost ? '#b04a5c' : '#323a46'}" ${o.ghost || o.disabled || o.forced ? 'stroke-dasharray="5 4"' : ''}/>`
      + `<path d="M8 0H4a4 4 0 0 0-4 4v${NH - 8}a4 4 0 0 0 4 4h4z" fill="${c}" ${o.disabled || o.ghost || o.forced ? 'opacity=".45"' : ''}/>`
      + `<text class="ty" x="16" y="17">${esc(clip(kindOf(o).toUpperCase(), '600 10.5px ' + MONO, NW - (n ? 50 : 30)))}</text>`
      + `<text class="nm" x="16" y="35">${esc(clip(title(o), '600 13px ' + MONO, NW - 30))}</text>`
      + `<text class="sb" x="16" y="50" ${dn || o.ghost ? 'style="fill:#ff9aa8"' : ''}>${esc(clip(sub, '11.5px ' + UI, NW - 30))}</text>`
      + (stt ? `<circle cx="${NW - 14}" cy="${NH - 13}" r="4.5" fill="${stt[0] ? '#3ccf91' : '#ff6b81'}"/>` : '')
      + (n ? `<g transform="translate(${NW - 22} 7)"><rect width="16" height="16" rx="8" fill="${iss === 'error' ? '#ff6b81' : '#f3c26b'}"/><text x="8" y="12" text-anchor="middle" style="font:700 10.5px ${MONO};fill:#12151a">${n > 9 ? '9+' : n}</text></g>` : '')
      + (live ? `<title>${esc(`${kindOf(o)}: ${title(o)}${stt && !stt[0] ? `\nUnavailable: ${stt[1]}` : ''}${n ? `\n${plural(n, 'problem')}` : ''}`)}</title>` : '') + '</g>';
  }
  return s;
}
function renderMap(refit) {
  const ids = scope(focus);
  L = layout(ids);
  const svg = $('map'), empty = $('empty');
  empty.hidden = !!L.nodes.length;
  if (!L.nodes.length) { empty.innerHTML = M.ltmCount ? '<p>Nothing to draw for this selection.</p>' : `<h2>No LTM objects found</h2><p>Paste bigip.conf or the output of <code>tmsh list ltm</code> in the Config tab, or pick a sample.</p>`; svg.innerHTML = ''; svg.setAttribute('width', 0); svg.setAttribute('height', 0); }
  else { svg.innerHTML = `<g class="gm" transform="translate(20 8)">${drawMap(true)}</g>`; if (refit) fitMap(); else zoom(K); }
  const fo = focus && M.all.get(focus);
  $('scope').innerHTML = fo ? `<span>Showing what connects to</span>${link(focus)}<button id="all">Show everything</button>` : `<span class="dim">Showing all ${L.nodes.length} objects. Double-click one to see only what connects to it.</span>`;
  if (pathOn && last && last.vs) $('scope').innerHTML += `<button id="pathOff" aria-pressed="true">Connection path on</button>`;
}
function zoom(k) {
  K = Math.min(2, Math.max(0.25, k));
  const svg = $('map'), w = L.w + 40, h = L.h + 24;
  svg.setAttribute('viewBox', `0 0 ${w} ${h}`); svg.setAttribute('width', Math.round(w * K)); svg.setAttribute('height', Math.round(h * K));
  $('zPct').textContent = Math.round(K * 100) + '%';
}
function fitMap() { const W = $('mapw').clientWidth || 900; zoom(Math.min(1, Math.max(0.6, (W - 8) / (L.w + 40)))); $('mapw').scrollTo(0, 0); }   // fit the width; scroll for height
function revealNode(id) {
  const p = L && L.at.get(id); if (!p) return;
  const w = $('mapw'); w.scrollTo({ left: Math.max(0, (p.x + 20 + NW / 2) * K - w.clientWidth / 2), top: Math.max(0, (p.y + 8 + NH / 2) * K - w.clientHeight / 2), behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}

/* ---------- Objects list ---------- */
const GROUPS = ['vs', 'pool', 'node', 'rule', 'policy', 'profile', 'persist', 'monitor', 'snatpool', 'vaddr', 'dgroup', 'cert', 'vlan', 'self', 'route'];
const MAPS = () => ({ vs: M.vss, pool: M.pools, node: M.nodes, rule: M.rules, policy: M.policies, profile: M.profiles, persist: M.persists, monitor: M.monitors, snatpool: M.snatpools, vaddr: M.vaddrs, dgroup: M.dgroups, cert: M.certs, vlan: M.vlans, self: M.selfs, route: M.routes });
function objList() {
  const q = query.toLowerCase(), mp = MAPS();
  let html = '';
  for (const t of GROUPS) {
    // Built-in profiles and persistence only show when something uses them, and they are listed after the custom ones.
    const f = [...mp[t].values()].filter(o => !q || match(o, q)).sort((a, b) => (!!a.builtin - !!b.builtin) || title(a).localeCompare(title(b)));
    if (!f.length) continue;
    const small = o => o.t === 'vs' ? `${o.ip || ''}:${portTxt(o)}` : o.t === 'node' ? o.address : o.t === 'profile' || o.t === 'persist' ? (o.builtin ? 'built-in' : o.ptype) : o.t === 'self' ? o.address : o.t === 'rule' && o.builtin ? 'built-in' : o.ghost ? 'missing' : '';
    html += `<details ${['vs', 'pool', 'node'].includes(t) || q ? 'open' : ''}><summary>${TYPE[t][2]}<span>${f.length}</span></summary><ul class="ol">${f.slice(0, 400).map(o => `<li><button data-go="${esc(o.id)}" ${sel === o.id ? 'aria-current="true"' : ''}><span class="dot ${worst(o.id)}" title="${worst(o.id) ? esc(worst(o.id) === 'warn' ? 'Warning' : worst(o.id) === 'error' ? 'Error' : 'Note') : ''}"></span><b>${esc(title(o))}</b><small>${esc(small(o))}</small></button></li>`).join('')}${f.length > 400 ? `<li class="dim" style="padding:6px 10px">And ${f.length - 400} more. Search to narrow the list.</li>` : ''}</ul></details>`;
  }
  $('pObj').innerHTML = html || `<p class="dim" style="padding:10px">${query ? 'Nothing matches the search.' : 'No LTM objects yet. Paste a config in the Config tab.'}</p>`;
}
const match = (o, q) => [title(o), o.name, o.dest || '', o.ip || '', o.address || '', ...((o.members || []).map(m => m.ip || ''))].some(s => String(s).toLowerCase().includes(q));

/* ---------- Issues ---------- */
function issues() {
  const I = M.issues, c = s => I.filter(i => i.sev === s).length;
  const shown = I.filter(i => sevOn[i.sev] && (!query || (i.title + ' ' + i.detail).toLowerCase().includes(query.toLowerCase())));
  const chip = (s, label) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${label}</span> ${c(s)}</button>`;
  $('iss').innerHTML = !M.ltmCount && !M.netCount && !I.length ? '<p class="dim">Load an LTM config to check it.</p>' : `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>`
    + (shown.length ? `<ul class="iss">${shown.map(i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${{ error: 'Error', warn: 'Warning', info: 'Note' }[i.sev]}</span><span class="t">${esc(i.title)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx mono">${esc(i.fix)}</p>` : ''}${i.ids.length ? `<div class="row">${[...new Set(i.ids)].map(id => link(id, M.all.has(id) ? `${TYPE[M.all.get(id).t][1]} ${title(M.all.get(id))}` : id)).join('<span class="dim">·</span>')}</div>` : ''}</li>`).join('')}</ul>`
    : `<p class="dim">${I.length ? 'No issues match these filters.' : 'No issues found. The config hangs together.'}</p>`);
  const e = c('error'), w = c('warn');
  $('nIss').textContent = e || w || '0'; $('nIss').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
}

/* ---------- Tracer ---------- */
const rq = () => ({ dst: $('tDst').value.trim(), port: $('tPort').value.trim() || '0', proto: $('tProto').value, src: $('tSrc').value.trim(), vlan: $('tVlan').value, host: $('tHost').value.trim(), path: $('tPath').value.trim(), down });
function tracer() {
  last = trace(M, rq());
  const r = last.result, steps = last.steps;
  const head = r.kind === 'answer' ? `<div class="ans good"><span class="dim">${r.members.length > 1 ? 'BIG-IP sends the connection to one of' : 'BIG-IP sends the connection to'}</span><div class="v">${r.outs.map(esc).join('<span class="dim"> or </span>')}</div><span class="dim">Pool ${link(r.pool.id)}, source address ${esc(r.snat)}</span></div>`
    : r.kind === 'empty' ? '<div class="ans"><span class="dim">Type a destination address to follow a connection through BIG-IP.</span></div>'
    : `<div class="ans ${r.kind === 'redirect' || r.kind === 'forward' ? 'good' : 'bad'}"><span class="dim">Result</span><div class="v">${esc({ nomatch: 'No virtual server', reset: 'Connection reset', redirect: 'Redirect', forward: 'Routed, not load balanced', other: 'Not traced', bad: 'Check the input' }[r.kind])}${r.text ? `<br><span style="font-weight:400;font-size:14px">${esc(r.text)}</span>` : ''}</div></div>`;
  $('rOut').innerHTML = head + (steps.length ? `<ol class="tr">${steps.map(x => `<li class="${x.s}"><span>${esc(x.t)}</span></li>`).join('')}</ol>` : '')
    + (last.vs ? `<p class="row" style="margin-top:12px"><button id="rPath">Show the connection path on the map</button></p>` : '')
    + '<p class="dim" style="margin-top:12px;font-size:13px">This follows the config only. Health comes from what is disabled or forced offline in the config and what you mark down here. iRules are not run; LTM policies are evaluated for Host and path conditions only. Load balancing methods that use live counters are shown as the set BIG-IP chooses from.</p>';
  const v = last.vs;
  if (!v) { $('rHealth').innerHTML = '<h3>Health</h3><p class="dim">Once a virtual server takes the connection, you can mark its pools, members and nodes down here to see what happens.</p>'; return; }
  const ids = scope(v.id), pools = [...ids].map(id => M.all.get(id)).filter(o => o && o.t === 'pool' && !o.ghost).sort((a, b) => title(a).localeCompare(title(b)));
  const box = (id, label, fixed) => `<label class="${fixed ? 'off' : ''}"><input type="checkbox" data-up="${esc(id)}" ${!fixed && !down.has(id) ? 'checked' : ''} ${fixed ? 'disabled' : ''}>${esc(label)}${fixed ? ` <span class="dim">(${esc(fixed)} in config)</span>` : ''}</label>`;
  const nodes = [...new Set(pools.flatMap(p => p.members.map(m => m.nodeId)))].map(id => M.nodes.get(id)).filter(n => n && !n.ghost).sort((a, b) => title(a).localeCompare(title(b)));
  $('rHealth').innerHTML = `<h3>Health: untick to mark down</h3>${pools.map(p => `<h3>Pool ${esc(title(p))}</h3>${box(p.id, 'whole pool', '')}${p.members.map(m => box(m.id, mLabel(m) + (m.pg ? ` · priority ${m.pg}` : ''), m.forced ? 'forced offline' : m.disabled ? 'disabled' : '')).join('')}`).join('')}${nodes.length ? `<h3>Nodes</h3>${nodes.map(n => box(n.id, `${title(n)} (${n.address})`, n.forced ? 'forced offline' : n.disabled ? 'disabled' : '')).join('')}` : ''}${down.size ? '<p style="margin-top:12px"><button id="rReset">Mark everything up</button></p>' : ''}`;
}

/* ---------- Inspector ---------- */
function rows(pairs) { const r = pairs.filter(p => p[1] !== '' && p[1] !== undefined && p[1] !== null); return r.length ? `<dl>${r.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''; }
const list = ids => ids.length ? ids.filter(id => M.all.has(id)).map(id => link(id)).join('<br>') || '<span class="dim">none</span>' : '<span class="dim">none</span>';
const mons = l => l && l.length ? l.map(x => link('mon:' + x, short(x))).join(', ') : '<span class="dim">none</span>';
const upTag = s => s[0] ? '<span class="tag ok">up</span>' : `<span class="tag bad">${esc(s[1])}</span>`;
function inspector() {
  const o = sel && M.all.get(sel), P = $('pIns');
  if (!o) {
    const c = s => M.issues.filter(i => i.sev === s).length, live = mp => [...mp.values()].filter(x => !x.ghost && !x.builtin).length;
    P.innerHTML = `<h2>Overview</h2><p class="dim" style="margin-top:4px">Select an object on the map or in the Objects list.</p>`
      + rows([['Virtual servers', live(M.vss)], ['Pools', live(M.pools)], ['Nodes', live(M.nodes)], ['iRules', live(M.rules)], ['Policies', live(M.policies)], ['Profiles', live(M.profiles)], ['Monitors', live(M.monitors)], ['Certificates', M.certs.size], ['VLANs', M.vlans.size], ['Self IPs', M.selfs.size], ['Routes', M.routes.size], ['Default node monitor', M.defaultNodeMon.map(short).join(', ')]].filter(r => r[1]).map(([k, v]) => [k, esc(v)]))
      + `<h3>Health check</h3><p>${plural(c('error'), 'error')}, ${plural(c('warn'), 'warning')}, ${plural(c('info'), 'note')}.</p>${M.issues.length ? '<p style="margin-top:8px"><button id="goIss">Open the issues</button></p>' : ''}`
      + (M.ltmCount && !M.netCount ? '<p class="dim" style="margin-top:12px">VLANs, self IPs and routes are kept in bigip_base.conf. Paste it too to check SNAT and routing.</p>' : '');
    return;
  }
  const ups = (M.up.get(o.id) || []).map(e => e.from), usedBy = [...(M.usedBy.get(o.id) || [])].filter(x => M.all.has(x));
  let body = '';
  switch (o.t) {
    case 'vs': {
      const sn = o.snat.type === 'automap' ? 'automap' : o.snat.type === 'snat' ? link('snat:' + o.snat.pool, 'SNAT pool ' + short(o.snat.pool)) : esc(o.snat.type);
      body = o.ghost ? '' : rows([['Destination', esc(`${o.ip || o.host}${o.ipv && o.maskLen < o.ipv.bits ? '/' + o.maskLen : ''}:${o.portRaw}`) + (o.rd ? ` <span class="dim">route domain ${esc(o.rd)}</span>` : '')], ['Protocol', esc(o.proto)], ['Type', esc(o.type)], ['Source', esc(o.source || 'any')], ['Default pool', o.pool ? link('pool:' + o.pool) : '<span class="dim">none</span>'],
        ['iRules', o.rules.map(r => link('rule:' + r)).join('<br>')], ['Policies', o.policies.map(p => link('policy:' + p)).join('<br>')], ['Persistence', o.persist.map(p => link('persist:' + p)).join(', ')], ['Fallback persistence', o.fallbackPersist ? link('persist:' + o.fallbackPersist) : ''],
        ['Source translation', sn], ['Address translation', o.translateAddr ? 'on' : 'off'], ['Port translation', o.translatePort ? 'on' : 'off'], ['VLANs', o.vlanMode === 'all' ? 'all' : `${o.vlanMode}: ${o.vlans.map(x => link('vlan:' + x, short(x))).join(', ') || 'none'}`],
        ['Virtual address', o.vaddr ? link(o.vaddr.id) : ''], ['Connection limit', o.connLimit || ''], ['Description', esc(o.description)]])
        + `<h3>Profiles</h3>${o.profiles.length ? `<div class="tbl"><table><tr><th>Profile</th><th>Type</th><th>Side</th></tr>${o.profiles.map(p => `<tr><td>${link('prof:' + p.name)}</td><td class="n">${esc(p.type || '?')}</td><td class="n">${esc(p.ctx)}</td></tr>`).join('')}</table></div>` : '<p class="dim">None.</p>'}`;
      break;
    }
    case 'pool': body = o.ghost ? '<p class="dim">This pool is used but not defined in this config.</p>' : rows([['Load balancing', esc(o.lb)], ['Monitors', mons(o.monitor) + (o.monMin ? ` <span class="dim">(at least ${o.monMin})</span>` : '')], ['Priority group activation', o.minActive ? `at least ${o.minActive} members` : 'off'], ['Slow ramp', o.slowRamp + 's'], ['Action when down', esc(o.sda)], ['Description', esc(o.description || '')]])
      + `<h3>Members</h3>${o.members.length ? `<div class="tbl"><table><tr><th>Member</th><th>Address</th><th>Status</th></tr>${o.members.map(m => `<tr><td>${link(m.nodeId, short(m.key))}${m.pg ? ` <span class="dim">p${m.pg}</span>` : ''}${m.ratio !== 1 ? ` <span class="dim">r${m.ratio}</span>` : ''}</td><td class="n">${esc(mLabel(m))}</td><td>${upTag(H.member(m))}</td></tr>`).join('')}</table></div>` : '<p class="dim">No members.</p>'}<h3>Used by</h3>${list(ups)}`; break;
    case 'node': body = o.ghost ? '<p class="dim">A pool member names this node, but it has no address.</p>' : rows([['Address', esc(o.address || '')], ['FQDN', esc(o.fqdn || '')], ['Monitors', o.implicit ? '<span class="dim">default node monitor</span>' : (o.monitor || []).length ? mons(o.monitor) : M.defaultNodeMon.length ? `${mons(M.defaultNodeMon)} <span class="dim">(default)</span>` : '<span class="dim">none</span>']])
      + `<h3>In pools</h3>${list(ups)}`; break;
    case 'rule': body = (o.ghost ? '<p class="dim">This iRule is used but not defined in this config.</p>' : rows([['Events', esc(o.an.events.join(', ') || 'none')], ['Needs', esc([o.an.http && 'HTTP profile', o.an.cssl && 'client SSL profile', o.an.sssl && 'server SSL profile', o.an.dns && 'DNS profile'].filter(Boolean).join(', '))], ['Pools it names', o.an.pools.map(p => link('pool:' + p)).join('<br>')], ['Data groups', o.an.dgs.map(d => link('dg:' + d, short(d))).join('<br>')]]))
      + `<h3>Used by</h3>${list(ups)}` + (o.builtin && o.raw ? `<h3>Code</h3><pre>${esc(o.raw)}</pre>` : ''); break;
    case 'policy': body = o.ghost ? '' : rows([['Strategy', esc(o.strategy)], ['Requires', esc(o.requires.join(', '))], ['Controls', esc(o.controls.join(', '))], ['Status', o.draft ? 'draft' : 'published']])
      + `<h3>Rules</h3>${o.rules.length ? `<div class="tbl"><table><tr><th>Rule</th><th>When</th><th>Then</th></tr>${o.rules.map(r => `<tr><td class="n">${esc(r.name)}</td><td>${r.conds.length ? r.conds.map(c => esc(c.text)).join('<br>') : '<span class="dim">always</span>'}</td><td>${r.acts.map(a => a.pool ? `forward to ${link('pool:' + a.pool)}` : esc(a.text)).join('<br>')}</td></tr>`).join('')}</table></div>` : '<p class="dim">No rules.</p>'}<h3>Used by</h3>${list(ups)}`; break;
    case 'profile': body = (o.builtin ? '<p class="dim">Built-in profile.</p>' : o.ghost ? '<p class="dim">Used but not defined in this config.</p>' : rows([['Type', esc(o.ptype)], ['Parent', o.parent ? link('prof:' + o.parent, short(o.parent)) : ''], ['Certificates', (o.certs || []).map(c => link('cert:' + c, short(c))).join('<br>')], ['Ciphers', esc(M.pval(o.name, 'ciphers'))]])) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'persist': body = (o.builtin ? '<p class="dim">Built-in persistence profile.</p>' : rows([['Type', esc(o.ptype)], ['Parent', o.parent ? esc(short(o.parent)) : '']])) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'monitor': body = rows([['Type', esc(o.type)], ['Parent', o.parent ? link('mon:' + o.parent, short(o.parent)) : ''], ['Interval', Number.isNaN(o.interval) ? 'default' : o.interval + 's'], ['Timeout', Number.isNaN(o.timeout) ? 'default' : o.timeout + 's'], ['Destination', esc(o.dest)], ['Send', esc(o.send)], ['Receive', esc(o.recv)], ['Receive disable', esc(o.recvDisable)], ['Password', o.hasPass ? 'set (not shown)' : '']]) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'snatpool': body = rows([['Addresses', o.members.map(esc).join('<br>')]]) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'vaddr': body = rows([['Address', esc(o.address)], ['ARP', o.arp ? 'on' : 'off'], ['ICMP echo', esc(o.icmp)], ['Traffic group', esc(short(o.tg || ''))]]) + `<h3>Virtual servers</h3>${list([...M.vss.values()].filter(v => v.vaddr === o).map(v => v.id))}`; break;
    case 'dgroup': body = rows([['Type', esc(o.type)], ['Records', o.where === 'external' ? 'external file' : o.records]]) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'cert': body = rows([['Subject', esc(o.subject)], ['Issuer', esc(o.issuer)], ['Expires', Number.isNaN(o.exp) ? '' : esc(new Date(o.exp * 1000).toISOString().slice(0, 10))], ['Key', esc([o.keyType, Number.isNaN(o.keySize) ? '' : o.keySize + ' bits'].filter(Boolean).join(', '))]]) + `<h3>Used by</h3>${list(usedBy)}`; break;
    case 'vlan': body = rows([['Tag', esc(o.tag)], ['Interfaces', esc(o.interfaces.join(', '))]]) + `<h3>Self IPs</h3>${list([...M.selfs.values()].filter(s => s.vlan === o.name).map(s => s.id))}<h3>Virtual servers that name it</h3>${list(usedBy.filter(x => x.startsWith('vs:')))}`; break;
    case 'self': body = rows([['Address', esc(o.address)], ['VLAN', o.vlan ? link('vlan:' + o.vlan, short(o.vlan)) : ''], ['Traffic group', esc(short(o.tg))], ['Floating', o.floating ? 'yes' : 'no'], ['Port lockdown', esc(o.allow)]]); break;
    case 'route': body = rows([['Network', esc(o.network)], ['Gateway', esc(o.gw || o.pool || o.iface || (o.blackhole ? 'blackhole' : ''))]]); break;
  }
  const iss = M.issuesFor.get(o.id) || [], can = ['pool', 'node'].includes(o.t) && !o.ghost && !o.disabled && !o.forced;
  P.innerHTML = `<div class="row">${tagFor(o)}</div><p class="big" style="margin:8px 0 10px">${esc(title(o))}</p>`
    + `<div class="row">${onMap(o) || M.usedBy.has(o.id) ? `<button data-focus="${esc(o.id)}">Show on map</button>` : ''}${o.obj ? '<button id="inCfg">Show in config</button>' : ''}${can ? `<button data-tog="${esc(o.id)}">${down.has(o.id) ? 'Mark up' : 'Mark down'}</button>` : ''}${o.t === 'vs' && !o.ghost && o.ipv ? `<button data-res="${esc(o.id)}">Trace a connection</button>` : ''}${o.t === 'vs' && !o.ghost && BUS.embedded ? `<button data-as3="${esc(o.id)}">Open in AS3 converter</button>` : ''}${o.t === 'rule' && !o.ghost && !o.builtin && BUS.embedded ? `<button data-irule="${esc(o.id)}">Open in iRule analyzer</button>` : ''}${(o.t === 'cert' || (o.t === 'profile' && /ssl$/.test(o.ptype || ''))) && !o.ghost && BUS.embedded ? `<button data-ssl="${esc(o.id)}">Open in SSL report</button>` : ''}</div>`
    + (iss.length ? `<h3>Issues</h3><ul class="iss">${iss.map(i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${{ error: 'Error', warn: 'Warning', info: 'Note' }[i.sev]}</span><span class="t">${esc(i.title)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx mono">${esc(i.fix)}</p>` : ''}</li>`).join('')}</ul>` : '')
    + (body ? `<h3>Details</h3>${body}` : '')
    + (o.obj ? `<h3>Config <span class="dim" style="font-weight:400">line ${o.line}</span></h3><pre>${tmsh(o.obj)}</pre>` : '');
}
const hl = (t, re, cls) => { let o = '', i = 0; for (const m of t.matchAll(re)) { const g = m.slice(1).findIndex(x => x !== undefined); o += esc(t.slice(i, m.index)) + `<span class="k-${cls[g]}">${esc(m[0])}</span>`; i = m.index + m[0].length; } return o + esc(t.slice(i)); };
const tmsh = o => hl(M.text.slice(o.start, o.end).trimEnd().replace(/(\b(?:password|secret|passphrase)\s+)\S+/gi, '$1<hidden>'), /(^[ \t]*#.*$)|("(?:\\[\s\S]|[^"\\])*")|(\/[\w.-]+\/[^\s{}"]+)|([{}])|(^[ \t]*[a-z][\w-]*)|((?<=\s)\d[\w.:/]*)/gm, ['c', 's', 'd', 'b', 'k', 'n']);

/* ---------- State changes ---------- */
function render(refit) {
  H = health(M, down);
  hits = query ? [...M.all.values()].filter(o => onMap(o) && match(o, query.toLowerCase())).map(o => o.id) : [];
  $('hits').textContent = query ? (hits.length ? `${hitAt >= 0 ? hitAt + 1 + '/' : ''}${hits.length}` : 'none') : '';
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vIss').hidden = view !== 'iss'; $('vRes').hidden = view !== 'res';
  if (view === 'res') tracer();
  if (view === 'map') renderMap(refit);
  issues(); objList(); inspector();
}
function select(id, opts = {}) {
  sel = id;
  const o = M.all.get(id);
  if (view === 'map' && onMap(o) && L && !L.at.has(id)) focus = null;
  if (opts.focus) { focus = id; view = 'map'; }
  render(!!opts.focus);
  if (view === 'map') revealNode(id);
  show('ins', true);
}
function toggle(id) { down.has(id) ? down.delete(id) : down.add(id); render(); }
function traceVs(v) { $('tDst').value = v.ip; $('tPort').value = v.port === 0 ? '80' : Number.isFinite(v.port) ? v.port : v.portRaw; $('tProto').value = v.proto === 'udp' ? 'udp' : 'tcp'; if (!$('tSrc').value.trim()) $('tSrc').value = '198.51.100.7'; }
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (!b) return; view = b.dataset.v; render(view === 'map'); };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-go],[data-focus],[data-tog],[data-res],[data-sev],#all,#goIss,#inCfg,#rPath,#rReset,#pathOff');
  if (!t) return;
  if (t.dataset.go) { select(t.dataset.go); if (innerWidth <= 1000 && t.closest('#cfg')) show('cfg', false); }
  else if (t.dataset.focus) { focus = t.dataset.focus; view = 'map'; render(true); revealNode(focus); if (innerWidth <= 640) show('ins', false); }
  else if (t.dataset.tog) toggle(t.dataset.tog);
  else if (t.dataset.res) { traceVs(M.all.get(t.dataset.res)); view = 'res'; render(); if (innerWidth <= 1000) show('ins', false); }
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; issues(); }
  else if (t.id === 'all') { focus = null; render(true); }
  else if (t.id === 'goIss') { view = 'iss'; render(); }
  else if (t.id === 'inCfg') { const o = M.all.get(sel); reveal(o.obj.start, o.obj.end); }
  else if (t.id === 'rPath') { pathOn = true; focus = last.vs.id; view = 'map'; render(true); }
  else if (t.id === 'rReset') { down.clear(); render(); }
  else if (t.id === 'pathOff') { pathOn = false; render(); }
});
$('rHealth').addEventListener('change', e => { const b = e.target.closest('[data-up]'); if (b) { b.checked ? down.delete(b.dataset.up) : down.add(b.dataset.up); render(); } });
let rdeb; $('rq').addEventListener('input', () => { clearTimeout(rdeb); rdeb = setTimeout(() => { H = health(M, down); tracer(); }, 150); });
$('rq').addEventListener('submit', e => e.preventDefault());
const svgEl = $('map');
// A click redraws the map, so the browser never sees a double-click on the same element: count clicks here.
let lastClick = { id: '', t: 0 };
svgEl.addEventListener('click', e => {
  const g = e.target.closest('[data-id]'); if (!g) return;
  const id = g.dataset.id, again = lastClick.id === id && e.timeStamp - lastClick.t < 450;
  lastClick = { id: again ? '' : id, t: e.timeStamp };
  select(id, { focus: again });
});
svgEl.addEventListener('keydown', e => { const g = e.target.closest('[data-id]'); if (!g) return; if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(g.dataset.id, { focus: e.shiftKey }); } });

/* ---------- Config text ---------- */
function reveal(a, b) {
  show('cfg', true); tabTo('cfg'); if (innerWidth <= 640) show('ins', false);
  src.focus({ preventScroll: true }); src.setSelectionRange(a, b);
  const lh = parseFloat(getComputedStyle(src).lineHeight) || 19.5;
  src.scrollTop = Math.max(0, M.text.slice(0, a).split('\n').length * lh - 60); src.scrollLeft = 0;
}
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3200); };

/* ---------- Export ---------- */
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const fname = x => (focus && M.all.get(focus) ? title(M.all.get(focus)) : name || 'ltm').replace(/[^\w.-]+/g, '_').replace(/^_+/, '') + '.' + x;
function svgDoc() {
  if (!L || view !== 'map') L = layout(scope(focus));
  const p = 24, t = 30, w = Math.ceil(L.w + p * 2), h = Math.ceil(L.h + p * 2 + t), cap = focus && M.all.get(focus) ? `LTM map: ${kindOf(M.all.get(focus))} ${title(M.all.get(focus))}` : 'LTM map';
  return { w, h, s: `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><style>${SVGCSS}</style><rect width="100%" height="100%" fill="#0b0d10"/><g class="gm"><text x="${p}" y="30" style="font:600 15px ${MONO}">${esc(cap)}</text><g transform="translate(${p} ${p + t - 8})">${drawMap(false)}</g></g></svg>` };
}
const need = () => { if (!L || !L.nodes.length) L = layout(scope(focus)); return L.nodes.length || (toast('Load an LTM config first.'), $('exp').open = false); };
$('xSvg').onclick = () => need() && save(fname('svg'), svgDoc().s, 'image/svg+xml');
$('xPng').onclick = async () => {
  if (!need()) return;
  const { w, h, s } = svgDoc(), k = Math.min(2, 16000 / w, 16000 / h, Math.sqrt(1.2e8 / (w * h))), im = new Image();
  try {
    im.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(s); await im.decode();
    const c = document.createElement('canvas'); c.width = Math.round(w * k); c.height = Math.round(h * k); c.getContext('2d').drawImage(im, 0, 0, c.width, c.height);
    const b = await new Promise(r => c.toBlob(r, 'image/png')); if (!b) throw 0;
    await save(fname('png'), b);
  } catch { toast('This browser could not draw the PNG. Use SVG instead.'); }
};
const loaded = () => M.ltmCount || M.netCount;
$('xJson').onclick = () => loaded() ? (save(fname('json').replace(/\.json$/, '-ltm.json'), JSON.stringify(exportModel(M), null, 2), 'application/json'), toast('Monitor passwords are left out.')) : (toast('Load an LTM config first.'), $('exp').open = false);
$('xMd').onclick = () => {
  if (!loaded()) { toast('Load an LTM config first.'); $('exp').open = false; return; }
  const sec = (s, h) => { const l = M.issues.filter(i => i.sev === s); return l.length ? `\n## ${h} (${l.length})\n\n` + l.map(i => `- **${i.title}**${i.detail ? `\n  ${i.detail}` : ''}${i.fix ? `\n  Fix: \`${i.fix}\`` : ''}`).join('\n') + '\n' : ''; };
  const live = mp => [...mp.values()].filter(x => !x.ghost && !x.builtin).length;
  save(fname('md').replace(/\.md$/, '-issues.md'), `# LTM config check\n\n${live(M.vss)} virtual servers, ${live(M.pools)} pools, ${live(M.nodes)} nodes, ${live(M.rules)} iRules, ${live(M.policies)} policies.\n${sec('error', 'Errors')}${sec('warn', 'Warnings')}${sec('info', 'Notes')}${M.issues.length ? '' : '\nNo issues found.\n'}`, 'text/markdown');
};

/* ---------- Input ---------- */
function load(keep) {
  M = buildModel(src.value);
  if (!keep) {
    sel = null; focus = null; pathOn = false;
    // Members and nodes that were down when the config was listed start out marked down.
    down = new Set([...[...M.pools.values()].flatMap(p => (p.members || []).filter(m => m.listedDown).map(m => m.id)), ...[...M.nodes.values()].filter(n => n.listedDown).map(n => n.id)]);
  } else { if (sel && !M.all.has(sel)) sel = null; if (focus && !M.all.has(focus)) focus = null; }
  const vl = [...M.vss.values()].filter(v => !v.ghost && v.ipv);
  $('tDsts').innerHTML = [...new Set(vl.filter(v => v.maskLen === v.ipv.bits).map(v => v.ip))].map(n => `<option value="${esc(n)}">`).join('');
  const was = $('tVlan').value;
  $('tVlan').innerHTML = '<option value="">Guess</option>' + [...M.vlans.values()].map(x => `<option value="${esc(x.name)}">${esc(short(x.name))}</option>`).join('');
  $('tVlan').value = M.vlans.has('vlan:' + was) ? was : '';
  if (!keep || !vl.some(v => v.ip === $('tDst').value.trim())) {
    const v = vl.filter(x => x.maskLen === x.ipv.bits).sort((a, b) => (b.policies.length - a.policies.length) || ((b.port === 443) - (a.port === 443)) || (!!b.pool - !!a.pool) || a.name.localeCompare(b.name))[0];
    if (v) { traceVs(v); const hv = [...M.policies.values()].flatMap(p => p.rules || []).flatMap(r => r.conds).find(c => c.operand === 'http-host'); $('tHost').value = hv ? hv.values[0] : 'www.example.com'; $('tPath').value = '/'; }
    else for (const id of ['tDst', 'tPort', 'tHost', 'tPath']) $(id).value = '';
  }
  const W = M.warnings, live = mp => [...mp.values()].filter(x => !x.ghost && !x.builtin).length;
  $('stat').innerHTML = src.value.trim() ? `<p>${M.objects.length} objects read: ${plural(live(M.vss), 'virtual server')}, ${plural(live(M.pools), 'pool')}, ${plural(live(M.nodes), 'node')}, ${plural(live(M.rules), 'iRule')}, ${plural(live(M.profiles), 'profile')}${M.selfs.size ? `, ${plural(M.selfs.size, 'self IP')}` : ''}.</p>${!loaded() ? '<p style="color:var(--warn)">No ltm or net objects found. This tool reads bigip.conf, bigip_base.conf or tmsh list ltm output.</p>' : ''}${W.slice(0, 50).map(w => `<button data-l="${w.line}">Line ${w.line}: ${esc(w.msg)}</button>`).join('')}${W.length > 50 ? `<p class="dim">And ${W.length - 50} more problems.</p>` : ''}<p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render(!keep);
}
$('stat').onclick = e => { const b = e.target.closest('[data-l]'); if (!b) return; const ls = M.text.split('\n'), n = +b.dataset.l - 1, a = ls.slice(0, n).join('\n').length + (n ? 1 : 0); reveal(a, a + ls[n].length); };
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(false); };
let deb; src.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { for (const b of $('samples').children) b.setAttribute('aria-pressed', false); load(true); }, 350); });
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip)$/i.test(f.name)) { toast(/\.(ucs|tgz|qkview|tar)$/i.test(f.name) && BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and opens each part in the right tool.` : `${f.name} is an archive. Extract the config from it first, or open it on the toolkit's Start page.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    out.push(t);
  }
  if (out.length) { setText(out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '')); tabTo('obj'); BUS.loaded(src.value, fs.map(f => f.name).join(', ')); }
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
$('clear').onclick = () => { setText(''); src.focus(); };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files([...e.dataTransfer.files]); });

$('samples').innerHTML = SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (b.dataset.s === 'Broken config') { view = 'iss'; render(); } if (innerWidth <= 1000) show('cfg', false); };
function show(id, on) { $(id).hidden = !on; $(id === 'cfg' ? 'tCfg' : 'tIns').setAttribute('aria-expanded', on); if (on && innerWidth <= 1000) { const o = id === 'cfg' ? 'ins' : 'cfg'; if (!$(o).hidden) show(o, false); } }
function tabTo(t) { $('tabObj').setAttribute('aria-selected', t === 'obj'); $('tabCfg').setAttribute('aria-selected', t === 'cfg'); $('pObj').hidden = t !== 'obj'; $('pCfg').hidden = t !== 'cfg'; }
$('tabObj').onclick = () => tabTo('obj'); $('tabCfg').onclick = () => tabTo('cfg');
$('tCfg').onclick = () => show('cfg', $('cfg').hidden); $('tIns').onclick = () => show('ins', $('ins').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => show(b.dataset.close, false);
$('zIn').onclick = () => zoom(K * 1.25); $('zOut').onclick = () => zoom(K * 0.8); $('zPct').onclick = () => zoom(1); $('zFit').onclick = () => fitMap();
$('legend').innerHTML = ['vs', 'rule', 'policy', 'pool', 'node'].map(t => `<span><i style="background:${TYPE[t][0]}"></i>${TYPE[t][1]}</span>`).join('');
$('q').oninput = e => { query = e.target.value.trim(); hitAt = -1; render(); };
$('q').onkeydown = e => {
  if (e.key === 'Enter' && hits.length) { hitAt = (hitAt + (e.shiftKey ? hits.length - 1 : 1)) % hits.length; if (view !== 'map') view = 'map'; select(hits[hitAt]); $('q').focus(); }
  if (e.key === 'Escape') { query = $('q').value = ''; hitAt = -1; render(); }
};
addEventListener('keydown', e => {
  if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '/') { e.preventDefault(); $('q').focus(); }
  else if (e.key === 'Escape') { $('exp').open = false; if (sel) { sel = null; render(); } }
  else if (view === 'map' && (e.key === '+' || e.key === '=')) $('zIn').click(); else if (view === 'map' && e.key === '-') $('zOut').click(); else if (view === 'map' && e.key === '0') $('zFit').click();
});
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

tabTo('obj'); show('cfg', innerWidth >= 1280); show('ins', innerWidth >= 1000);
setText(SAMPLES[0].text, SAMPLES[0].name);

// Toolkit: share configs with other tabs, open a virtual server in the AS3 converter, and show objects other tabs ask for.
document.addEventListener('click', e => { const b = e.target.closest('[data-ssl]'); if (!b) return; const o = M.all.get(b.dataset.ssl); BUS.open('ssl', { id: o.id, text: src.value, name, label: short(o.name) }); });
document.addEventListener('click', e => { const b = e.target.closest('[data-irule]'); if (!b) return; const r = M.all.get(b.dataset.irule); BUS.open('irule', { rule: r.name, text: src.value, name, label: 'iRule ' + short(r.name) }); });
document.addEventListener('click', e => { const b = e.target.closest('[data-as3]'); if (!b) return; const v = M.all.get(b.dataset.as3); BUS.open('as3', { vs: v.name, text: src.value, name, label: 'virtual server ' + short(v.name) }); });
BUS.attach({ tool: 'ltm', kind: 'config', input: src, getText: () => src.value, samples: SAMPLES.map(s => s.text), accepts: t => /^(ltm|net) /m.test(t), load: (t, n) => setText(t, n),
  focus: f => { if (f.id && M.all.has(f.id)) { view = 'map'; select(f.id, { focus: true }); } else BUS.bar(`${f.label || 'That object'} is not in the config loaded in the LTM viewer.`, [], 5000); } });

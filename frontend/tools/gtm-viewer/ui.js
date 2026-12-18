/* ---------- 6. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const TYPE = {                                       // colour, singular, plural
  wideip: ['#8fa2ff', 'Wide IP', 'Wide IPs'], pool: ['#14b1bf', 'Pool', 'Pools'], vs: ['#b08cff', 'Virtual server', 'Virtual servers'], target: ['#d5dbe5', 'Target name', 'Target names'],
  server: ['#f0a020', 'Server', 'Servers'], dc: ['#10b981', 'Data center', 'Data centers'], monitor: ['#a0a9b6', 'Monitor', 'Monitors'], rule: ['#ff9aa8', 'iRule', 'iRules'],
  region: ['#8fd3dc', 'Region', 'Regions'], topo: ['#f2d28b', 'Topology record', 'Topology records'], listener: ['#9db3ff', 'Listener', 'Listeners'],
};
const COL = { wideip: 0, pool: 1, vs: 2, target: 2, server: 3, dc: 4 }, COLNAME = ['Wide IPs', 'Pools', 'Virtual servers and targets', 'Servers', 'Data centers'];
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
const title = o => !o ? '' : o.t === 'wideip' ? fqdn(o.name) : o.t === 'target' || o.t === 'topo' ? o.name : short(o.name || '') || '(unnamed)';
const kindOf = o => o.t === 'wideip' || o.t === 'pool' ? `${TYPE[o.t][1]} · ${o.rtype.toUpperCase()}` : o.t === 'server' ? `Server · ${o.product || '?'}` : o.t === 'monitor' ? `Monitor · ${o.type}` : TYPE[o.t][1];
function subOf(o) {
  if (o.ghost) return 'not defined in this config';
  switch (o.t) {
    case 'wideip': return `${o.lb} · ${plural(o.pools.length, 'pool')}${o.aliases.length ? ' · ' + plural(o.aliases.length, 'alias', 'aliases') : ''}`;
    case 'pool': return `${o.lb} › ${o.alt} › ${o.fb}`;
    case 'vs': return o.dest || 'no destination';
    case 'server': return (o.addresses[0] || {}).ip || 'no address';
    case 'dc': return o.location || plural((M.up.get(o.id) || []).length, 'server');
    case 'target': return o.wideips.length ? 'a wide IP on this system' : 'outside name';
    default: return '';
  }
}
function status(o) {                                  // [up, reason], or null when it has no health
  if (!o) return null;
  if (o.ghost) return [false, 'not defined'];
  switch (o.t) {
    case 'dc': return H.dc(o.name);
    case 'server': return H.srv(o.name);
    case 'vs': return H.vs(o.id);
    case 'pool': return H.pool(o);
    case 'target': return down.has(o.id) ? [false, 'marked down'] : [true, ''];
    case 'wideip': { if (o.disabled) return [false, 'disabled']; const ps = [...o.pools, ...(o.lastResort ? [o.lastResort] : [])].map(r => M.pools.get(M.poolId(r.rtype, r.name))); return ps.some(p => H.pool(p)[0]) ? [true, ''] : [false, ps.length ? 'no pool is available' : 'no pools']; }
  }
  return null;
}
const worst = id => { const l = M.issuesFor.get(id) || []; return l.some(i => i.sev === 'error') ? 'error' : l.some(i => i.sev === 'warn') ? 'warn' : l.length ? 'info' : ''; };
const hasIssue = id => (M.issuesFor.get(id) || []).filter(i => i.sev !== 'info').length;
const link = (id, label) => M.all.has(id) ? `<button class="link" data-go="${esc(id)}">${esc(label || title(M.all.get(id)))}</button>` : `<span class="mono">${esc(label || id)}</span>`;
const tagFor = o => { const s = status(o); return `<span class="tag"><i style="background:${TYPE[o.t][0]}"></i>${esc(kindOf(o))}</span>${o.ghost ? '<span class="tag bad">Not defined</span>' : ''}${o.disabled ? '<span class="tag bad">Disabled</span>' : ''}${down.has(o.id) ? '<span class="tag bad">Marked down</span>' : ''}${s && !o.ghost && !o.disabled && !down.has(o.id) ? (s[0] ? '<span class="tag ok">Available</span>' : `<span class="tag bad">Unavailable: ${esc(s[1])}</span>`) : ''}`; };

/* ---------- Map ---------- */
function scope(id) {
  const all = [...M.all.values()].filter(o => o.t in COL);
  if (!id) return new Set(all.map(o => o.id));
  const S = new Set(), walk = (x, dir) => { for (const e of (dir ? M.down : M.up).get(x) || []) { const y = dir ? e.to : e.from; if (!S.has(y) && M.all.has(y)) { S.add(y); walk(y, dir); } } };
  const seed = id => { if (!M.all.has(id)) return; S.add(id); walk(id, true); walk(id, false); };
  const o = M.all.get(id);
  if (o && o.t in COL) seed(id);
  else for (const x of [...(M.usedBy.get(id) || []), ...(M.uses.get(id) || [])]) seed(x.startsWith('poolname:') ? [...M.pools.values()].find(p => p.name === x.slice(9))?.id : x);
  if (o && o.t === 'monitor') for (const x of M.usedBy.get(id) || []) seed(x);
  if (o && o.t === 'topo') for (const sd of [o.server]) { if (sd.type === 'pool') for (const p of M.pools.values()) if (p.name === sd.value) seed(p.id); if (sd.type === 'datacenter') seed('dc:' + sd.value); }
  return S;
}
function layout(ids) {
  const nodes = [...ids].map(id => M.all.get(id)).filter(o => o && o.t in COL), set = new Set(nodes.map(n => n.id));
  const edges = []; for (const n of nodes) for (const e of M.down.get(n.id) || []) if (set.has(e.to)) edges.push(e);
  const cols = [[], [], [], [], []]; for (const n of nodes) cols[COL[n.t]].push(n);
  const nb = new Map(nodes.map(n => [n.id, { up: [], dn: [] }]));
  for (const e of edges) { nb.get(e.from).dn.push(e.to); nb.get(e.to).up.push(e.from); }
  for (const c of cols) c.sort((a, b) => (a.t > b.t ? 1 : a.t < b.t ? -1 : 0) || title(a).localeCompare(title(b)));
  const pos = new Map(); cols.forEach(c => c.forEach((n, i) => pos.set(n.id, i / Math.max(1, c.length - 1))));
  const bary = (c, key) => { for (const n of c) { const l = nb.get(n.id)[key]; n._b = l.length ? l.reduce((s, x) => s + pos.get(x), 0) / l.length : pos.get(n.id); } c.sort((a, b) => a._b - b._b); c.forEach((n, i) => pos.set(n.id, i / Math.max(1, c.length - 1))); };
  for (let it = 0; it < 8; it++) { for (let c = 1; c < 5; c++) bary(cols[c], 'up'); for (let c = 3; c >= 0; c--) bary(cols[c], 'dn'); }
  const step = NH + GY, Y = new Map(), big = cols.reduce((b, c, i) => c.length > cols[b].length ? i : b, 0);
  cols[big].forEach((n, i) => Y.set(n.id, i * step));
  const place = (c, key) => {
    if (!cols[c].length) return;
    let prev = null; const want = cols[c].map(n => { const l = nb.get(n.id)[key].filter(x => Y.has(x)); const w = l.length ? l.reduce((s, x) => s + Y.get(x), 0) / l.length : null; return w; });
    for (let i = 0; i < want.length; i++) { if (want[i] === null) want[i] = prev === null ? 0 : prev + step; prev = want[i]; }
    const ord = cols[c].map((n, i) => ({ n, w: want[i], i })).sort((a, b) => a.w - b.w || a.i - b.i);
    cols[c] = ord.map(x => x.n);
    pav(ord.map(x => x.w), step).forEach((y, i) => Y.set(cols[c][i].id, y));
  };
  for (let c = big + 1; c < 5; c++) place(c, 'up');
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
function drawMap(live) {
  const { nodes, edges, at, heads } = L, on = pathOn && last ? last.path : null;
  let s = heads.map(hd => `<text class="ch" x="${hd.x + 2}" y="16">${esc(hd.t)}</text>`).join('');
  for (const e of edges) {
    const a = at.get(e.from), b = at.get(e.to), x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2, d = Math.max(30, (x2 - x1) / 2);
    const to = M.all.get(e.to), bad = to.ghost, lit = on && on.has(e.from) && on.has(e.to), off = on && !lit;
    const tip = e.kind === 'pool' ? `order ${e.ref.order}, ratio ${e.ref.ratio}` : e.kind === 'last-resort' ? 'last-resort pool' : e.kind === 'member' && e.m ? `member order ${e.m.order}${e.m.ratio !== 1 ? `, ratio ${e.m.ratio}` : ''}${e.m.disabled ? ', disabled' : ''}` : '';
    s += `<path class="e" d="M${x1} ${y1}C${x1 + d} ${y1} ${x2 - d} ${y2} ${x2} ${y2}" stroke="${bad ? '#b04a5c' : lit ? '#8fa2ff' : '#4a5361'}" ${lit ? 'stroke-width="2.6"' : ''} ${e.kind === 'last-resort' || bad || (e.m && e.m.disabled) ? 'stroke-dasharray="6 5"' : ''} ${off ? 'opacity=".25"' : ''}>${live && tip ? `<title>${esc(tip)}</title>` : ''}</path>`;
  }
  for (const o of nodes) {
    const { x, y } = at.get(o.id), [c] = TYPE[o.t], stt = status(o), dn = stt && !stt[0], iss = worst(o.id), n = hasIssue(o.id);
    const cls = ['n', live && sel === o.id ? 'sel' : '', live && query && hits.includes(o.id) ? 'hit' : '', live && ((query && !hits.includes(o.id)) || (on && !on.has(o.id))) ? 'dimd' : ''].join(' ');
    const sub = o.ghost ? 'not defined in this config' : down.has(o.id) ? 'marked down' : o.disabled ? 'disabled' : subOf(o);
    s += `<g class="${cls}" ${live ? `data-id="${esc(o.id)}" tabindex="0" role="button" aria-label="${esc(kindOf(o) + ' ' + title(o) + (dn ? ', unavailable' : ''))}"` : ''} transform="translate(${x} ${y})">`
      + `<rect class="bd" width="${NW}" height="${NH}" rx="8" fill="${o.ghost ? '#2a1218' : '#151920'}" stroke="${o.ghost ? '#b04a5c' : '#323a46'}" ${o.ghost || o.disabled ? 'stroke-dasharray="5 4"' : ''}/>`
      + `<path d="M8 0H4a4 4 0 0 0-4 4v${NH - 8}a4 4 0 0 0 4 4h4z" fill="${c}" ${o.disabled || o.ghost ? 'opacity=".45"' : ''}/>`
      + `<text class="ty" x="16" y="17">${esc(kindOf(o).toUpperCase())}</text>`
      + `<text class="nm" x="16" y="35">${esc(clip(title(o), '600 13px ' + MONO, NW - (n ? 50 : 30)))}</text>`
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
  if (!L.nodes.length) { empty.innerHTML = M.gtmCount ? '<p>Nothing to draw for this selection.</p>' : `<h2>No GTM objects found</h2><p>Paste bigip_gtm.conf or the output of <code>tmsh list gtm</code> in the Config tab, or pick a sample.</p>`; svg.innerHTML = ''; svg.setAttribute('width', 0); svg.setAttribute('height', 0); }
  else { svg.innerHTML = `<g class="gm" transform="translate(20 8)">${drawMap(true)}</g>`; if (refit) fitMap(); else zoom(K); }
  const fo = focus && M.all.get(focus);
  $('scope').innerHTML = fo ? `<span>Showing what connects to</span>${link(focus)}<button id="all">Show everything</button>` : `<span class="dim">Showing all ${L.nodes.length} objects. Double-click one to see only what connects to it.</span>`;
  if (pathOn && last && last.result.kind !== 'empty') $('scope').innerHTML += `<button id="pathOff" aria-pressed="true">Answer path on</button>`;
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
function objList() {
  const q = query.toLowerCase(), groups = [
    ['wideip', [...M.wideips.values()].filter(o => !o.ghost)], ['pool', [...M.pools.values()]], ['server', [...M.servers.values()]], ['vs', [...M.vss.values()]], ['dc', [...M.dcs.values()]],
    ['target', [...M.targets.values()]], ['monitor', [...M.monitors.values()]], ['rule', [...M.rules.values()]], ['region', [...M.regions.values()]], ['topo', M.topo], ['listener', M.listeners]];
  let html = '';
  for (const [t, l] of groups) {
    const f = l.filter(o => !q || match(o, q)).sort((a, b) => (t === 'topo' ? a.i - b.i : title(a).localeCompare(title(b))));
    if (!f.length) continue;
    html += `<details ${t === 'vs' || t === 'topo' || t === 'target' ? (q ? 'open' : '') : 'open'}><summary>${TYPE[t][2]}<span>${f.length}</span></summary><ul class="ol">${f.slice(0, 400).map(o => `<li><button data-go="${esc(o.id)}" ${sel === o.id ? 'aria-current="true"' : ''}><span class="dot ${worst(o.id)}" title="${worst(o.id) ? esc(worst(o.id) === 'warn' ? 'Warning' : worst(o.id) === 'error' ? 'Error' : 'Note') : ''}"></span><b>${esc(title(o))}</b><small>${esc(o.t === 'wideip' || o.t === 'pool' ? o.rtype.toUpperCase() : o.t === 'vs' ? short(o.server) : o.ghost ? 'missing' : '')}</small></button></li>`).join('')}${f.length > 400 ? `<li class="dim" style="padding:6px 10px">And ${f.length - 400} more. Search to narrow the list.</li>` : ''}</ul></details>`;
  }
  $('pObj').innerHTML = html || `<p class="dim" style="padding:10px">${query ? 'Nothing matches the search.' : 'No GTM objects yet. Paste a config in the Config tab.'}</p>`;
}
const match = (o, q) => [title(o), o.name, ...(o.aliases || []), o.dest || '', ...((o.addresses || []).map(a => a.ip))].some(s => String(s).toLowerCase().includes(q));

/* ---------- Issues ---------- */
function issues() {
  const I = M.issues, c = s => I.filter(i => i.sev === s).length;
  const shown = I.filter(i => sevOn[i.sev] && (!query || (i.title + ' ' + i.detail).toLowerCase().includes(query.toLowerCase())));
  const chip = (s, label) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${label}</span> ${c(s)}</button>`;
  $('iss').innerHTML = !M.gtmCount && !I.length ? '<p class="dim">Load a GTM config to check it.</p>' : `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>`
    + (shown.length ? `<ul class="iss">${shown.map(i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${{ error: 'Error', warn: 'Warning', info: 'Note' }[i.sev]}</span><span class="t">${esc(i.title)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx mono">${esc(i.fix)}</p>` : ''}${i.ids.length ? `<div class="row">${[...new Set(i.ids)].map(id => link(id, M.all.has(id) ? `${TYPE[M.all.get(id).t][1]} ${title(M.all.get(id))}` : id)).join('<span class="dim">·</span>')}</div>` : ''}</li>`).join('')}</ul>`
    : `<p class="dim">${I.length ? 'No issues match these filters.' : 'No issues found. The config hangs together.'}</p>`);
  const e = c('error'), w = c('warn');
  $('nIss').textContent = e || w || '0'; $('nIss').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
}

/* ---------- Resolver ---------- */
const rq = () => ({ name: $('rName').value, type: $('rType').value, ldns: { ip: $('rIp').value.trim(), country: $('rCountry').value.trim(), continent: $('rCont').value }, down });
function resolver() {
  last = resolve(M, rq());
  const r = last.result, steps = last.steps;
  const head = r.kind === 'answer' ? `<div class="ans good"><span class="dim">${r.rotate ? 'BIG-IP DNS answers with one of these per query' : 'BIG-IP DNS answers'}</span><div class="v">${r.opts.map(o => o.answers.map(a => esc(a.text)).join(', ')).join('<span class="dim"> or </span>')}</div><span class="dim">From pool${r.opts.length > 1 ? 's' : ''} ${r.opts.map(o => link(o.pool.id)).join(', ')}</span></div>`
    : r.kind === 'empty' ? '<div class="ans"><span class="dim">Type a name to see which answer BIG-IP DNS would give.</span></div>'
    : `<div class="ans bad"><span class="dim">Result</span><div class="v">${{ nomatch: 'Not a wide IP', dns: 'Handed back to DNS', drop: 'Query dropped', none: 'No answer from GTM' }[r.kind]}</div></div>`;
  $('rOut').innerHTML = head + (steps.length ? `<ol class="tr">${steps.map(x => `<li class="${x.s}"><span>${esc(x.t)}</span></li>`).join('')}</ol>` : '')
    + (last.wideip ? `<p class="row" style="margin-top:12px"><button id="rPath">Show the answer path on the map</button></p>` : '')
    + '<p class="dim" style="margin-top:12px;font-size:13px">This follows the config only. Health comes from objects disabled in the config and what you mark down here; live metrics and iRules are not run. Topology uses longest-match ordering when it is on, which is close to BIG-IP but not exact. Country and continent need you to type them because this page has no GeoIP database.</p>';
  // Health toggles for everything the matched wide IP can reach
  const w = last.wideip;
  if (!w) { $('rHealth').innerHTML = '<h3>Health</h3><p class="dim">Once a name matches a wide IP, you can mark its data centers, servers and virtual servers down here to see what happens.</p>'; return; }
  const ids = scope(w.id), pick = t => [...ids].map(id => M.all.get(id)).filter(o => o && o.t === t && !o.ghost).sort((a, b) => title(a).localeCompare(title(b)));
  const box = o => { const fixed = o.disabled; return `<label class="${fixed ? 'off' : ''}"><input type="checkbox" data-up="${esc(o.id)}" ${!fixed && !down.has(o.id) ? 'checked' : ''} ${fixed ? 'disabled' : ''}>${esc(title(o))}${fixed ? ' <span class="dim">(disabled in config)</span>' : ''}</label>`; };
  $('rHealth').innerHTML = `<h3>Health: untick to mark down</h3>${[['dc', 'Data centers'], ['server', 'Servers'], ['vs', 'Virtual servers'], ['target', 'Target names'], ['pool', 'Pools']].map(([t, h]) => { const l = pick(t); return l.length ? `<h3>${h}</h3>${l.map(box).join('')}` : ''; }).join('')}${down.size ? '<p style="margin-top:12px"><button id="rReset">Mark everything up</button></p>' : ''}`;
}

/* ---------- Inspector ---------- */
function rows(pairs) { const r = pairs.filter(p => p[1] !== '' && p[1] !== undefined && p[1] !== null); return r.length ? `<dl>${r.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''; }
const list = ids => ids.length ? ids.map(id => link(id)).join('<br>') : '<span class="dim">none</span>';
const mons = l => l && l.length ? l.map(x => link('mon:' + x, short(x))).join(', ') : '<span class="dim">none</span>';
function inspector() {
  const o = sel && M.all.get(sel), P = $('pIns');
  if (!o) {
    const c = s => M.issues.filter(i => i.sev === s).length, live = mp => [...mp.values()].filter(x => !x.ghost).length;
    P.innerHTML = `<h2>Overview</h2><p class="dim" style="margin-top:4px">Select an object on the map or in the Objects list.</p>`
      + rows([['Wide IPs', live(M.wideips)], ['Pools', live(M.pools)], ['Servers', live(M.servers)], ['Virtual servers', live(M.vss)], ['Data centers', live(M.dcs)], ['Monitors', M.monitors.size], ['Topology records', M.topo.length], ['Regions', M.regions.size], ['iRules', M.rules.size], ['Listeners', M.listeners.length], ['Topology longest match', M.longest ? 'yes' : 'no']].filter(r => r[1]).map(([k, v]) => [k, esc(v)]))
      + `<h3>Health check</h3><p>${plural(c('error'), 'error')}, ${plural(c('warn'), 'warning')}, ${plural(c('info'), 'note')}.</p>${M.issues.length ? '<p style="margin-top:8px"><button id="goIss">Open the issues</button></p>' : ''}`;
    return;
  }
  const ups = (M.up.get(o.id) || []).map(e => e.from), dns = (M.down.get(o.id) || []).map(e => e.to);
  let body = '';
  switch (o.t) {
    case 'wideip': body = rows([['Name', esc(fqdn(o.name))], ['Partition', esc(partOf(o.name).slice(1, -1))], ['Aliases', o.aliases.map(esc).join('<br>')], ['Pool mode', esc(o.lb)], ['Last-resort pool', o.lastResort ? link(M.poolId(o.lastResort.rtype, o.lastResort.name)) : ''], ['Persistence', o.persist ? `on, ${o.persistTtl}s` : 'off'], ['iRules', o.rules.length ? o.rules.map(r => link('rule:' + r, short(r))).join('<br>') : ''], ['Failure response', esc(o.failRcode)]])
      + `<h3>Pools</h3>${o.pools.length ? `<div class="tbl"><table><tr><th>Order</th><th>Pool</th><th>Ratio</th><th>Status</th></tr>${o.pools.map(r => { const p = M.pools.get(M.poolId(r.rtype, r.name)), s = H.pool(p); return `<tr><td class="n">${r.order}</td><td>${link(p.id)} <span class="dim">${r.rtype.toUpperCase()}</span></td><td class="n">${r.ratio}</td><td>${s[0] ? '<span class="tag ok">up</span>' : `<span class="tag bad">${esc(s[1])}</span>`}</td></tr>`; }).join('')}</table></div>` : '<p class="dim">No pools.</p>'}`; break;
    case 'pool': body = o.ghost ? '<p class="dim">This pool is used but not defined in this config.</p>' : rows([['Record type', o.rtype.toUpperCase()], ['Preferred mode', esc(o.lb)], ['Alternate mode', esc(o.alt)], ['Fallback mode', esc(o.fb)], ['Fallback IP', esc(o.fbIp)], ['TTL', o.ttl + 's'], ['Answers per reply', o.max], ['Check health in fallback', o.verify ? 'yes' : 'no'], ['Manual resume', o.manual ? 'on' : ''], ['Monitors', mons(o.monitor)]])
      + `<h3>Members</h3>${o.members.length ? `<div class="tbl"><table><tr><th>Order</th><th>Member</th><th>Address</th><th>Status</th></tr>${o.members.map(m => { const s = H.member(m), v = M.vss.get(m.vsId); return `<tr><td class="n">${m.order}${m.ratio !== 1 ? ` · r${m.ratio}` : ''}</td><td>${m.target !== undefined ? link(m.tid) : link(m.vsId, `${short(m.server)}:${short(m.vs)}`)}</td><td class="n">${esc(v ? v.dest : m.priority ? 'priority ' + m.priority : '')}</td><td>${s[0] ? '<span class="tag ok">up</span>' : `<span class="tag bad">${esc(s[1])}</span>`}</td></tr>`; }).join('')}</table></div>` : '<p class="dim">No members.</p>'}<h3>Used by</h3>${list(ups)}`; break;
    case 'vs': body = rows([['Server', link('server:' + o.server, short(o.server))], ['Destination', esc(o.dest)], ['Translation', esc(o.translation)], ['LTM virtual', esc(o.ltm)], ['Monitors', o.ghost ? '' : mons(o.monitor)], ['Depends on', (o.dependsOn || []).map(esc).join('<br>')]]) + `<h3>In pools</h3>${list(ups)}`; break;
    case 'server': body = o.ghost ? '<p class="dim">This server is used but not defined in this config.</p>' : rows([['Product', esc(o.product)], ['Data center', o.dc ? link('dc:' + o.dc, short(o.dc)) : '<span class="dim">none</span>'], ['Addresses', o.addresses.map(a => esc(a.ip + (a.device ? ` (${a.device})` : ''))).join('<br>')], ['Monitors', mons(o.monitor)], ['Discovery', esc(o.discovery)], ['Prober pool', esc(short(o.prober || ''))]])
      + `<h3>Virtual servers</h3>${o.vs.length ? `<div class="tbl"><table><tr><th>Name</th><th>Destination</th><th>Pools</th></tr>${o.vs.map(id => { const v = M.vss.get(id); return `<tr><td>${link(id)}</td><td class="n">${esc(v.dest || (v.ghost ? 'not defined' : ''))}</td><td class="n">${(M.up.get(id) || []).length}</td></tr>`; }).join('')}</table></div>` : '<p class="dim">None.</p>'}`; break;
    case 'dc': body = rows([['Location', esc(o.location || '')], ['Contact', esc(o.contact || '')], ['Prober pool', esc(short(o.prober || ''))]]) + `<h3>Servers</h3>${list(ups)}`; break;
    case 'target': body = `<p>${o.wideips.length ? 'This name is also a wide IP here:' : 'This name is answered by some other DNS server.'}</p>${o.wideips.length ? `<p>${list(o.wideips)}</p>` : ''}<h3>In pools</h3>${list(ups)}`; break;
    case 'monitor': body = rows([['Type', esc(o.type)], ['Parent', o.parent ? link('mon:' + o.parent, short(o.parent)) : ''], ['Interval', Number.isNaN(o.interval) ? 'default' : o.interval + 's'], ['Timeout', Number.isNaN(o.timeout) ? 'default' : o.timeout + 's'], ['Destination', esc(o.dest)], ['Send', esc(o.send)], ['Receive', esc(o.recv)]]) + `<h3>Used by</h3>${list([...(M.usedBy.get(o.id) || [])])}`; break;
    case 'rule': body = `<h3>Used by</h3>${list([...(M.usedBy.get(o.id) || [])])}`; break;
    case 'region': body = `<h3>Members</h3>${rows(o.members.map(x => [(x.neg ? 'not ' : '') + x.type, x.type === 'region' ? link('region:' + x.value, short(x.value)) : esc(short(x.value))]))}<h3>Used by</h3>${list([...(M.usedBy.get(o.id) || [])])}`; break;
    case 'topo': { const sd = s => `${s.neg ? 'not ' : ''}${s.type} ${s.type === 'region' ? link('region:' + s.value, short(s.value)) : s.type === 'datacenter' ? link('dc:' + s.value, short(s.value)) : s.type === 'pool' ? esc(short(s.value)) : esc(s.value)}`; body = rows([['Client DNS (LDNS)', sd(o.ldns)], ['Answer side', sd(o.server)], ['Order', Number.isNaN(o.order) ? '' : o.order], ['Score', o.score], ['Evaluated', `#${M.topoSorted.indexOf(o) + 1} of ${M.topo.length}`]]); break; }
    case 'listener': body = rows([['Address', esc(o.dest)], ['From', o.ltm ? 'ltm virtual with a DNS profile' : 'gtm listener'], ['Status', o.disabled ? 'disabled' : 'enabled']]); break;
  }
  const iss = M.issuesFor.get(o.id) || [], can = ['dc', 'server', 'vs', 'pool', 'target'].includes(o.t) && !o.ghost && !o.disabled;
  P.innerHTML = `<div class="row">${tagFor(o)}</div><p class="big" style="margin:8px 0 10px">${esc(title(o))}</p>`
    + `<div class="row">${o.t in COL || M.usedBy.has(o.id) || M.uses.has(o.id) ? `<button data-focus="${esc(o.id)}">Show on map</button>` : ''}${o.obj ? '<button id="inCfg">Show in config</button>' : ''}${can ? `<button data-tog="${esc(o.id)}">${down.has(o.id) ? 'Mark up' : 'Mark down'}</button>` : ''}${o.t === 'wideip' && !o.ghost ? `<button data-res="${esc(o.id)}">Resolve this name</button>` : ''}</div>`
    + (iss.length ? `<h3>Issues</h3><ul class="iss">${iss.map(i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${{ error: 'Error', warn: 'Warning', info: 'Note' }[i.sev]}</span><span class="t">${esc(i.title)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx mono">${esc(i.fix)}</p>` : ''}</li>`).join('')}</ul>` : '')
    + (body ? `<h3>Details</h3>${body}` : '')
    + (o.obj ? `<h3>Config <span class="dim" style="font-weight:400">line ${o.line}</span></h3><pre>${tmsh(o.obj)}</pre>` : '');
}
const hl = (t, re, cls) => { let o = '', i = 0; for (const m of t.matchAll(re)) { const g = m.slice(1).findIndex(x => x !== undefined); o += esc(t.slice(i, m.index)) + `<span class="k-${cls[g]}">${esc(m[0])}</span>`; i = m.index + m[0].length; } return o + esc(t.slice(i)); };
const tmsh = o => hl(M.text.slice(o.start, o.end).trimEnd(), /(^[ \t]*#.*$)|("(?:\\[\s\S]|[^"\\])*")|(\/[\w.-]+\/[^\s{}"]+)|([{}])|(^[ \t]*[a-z][\w-]*)|((?<=\s)\d[\w.:/]*)/gm, ['c', 's', 'd', 'b', 'k', 'n']);

/* ---------- State changes ---------- */
function render(refit) {
  H = health(M, down);
  hits = query ? [...M.all.values()].filter(o => o.t in COL && match(o, query.toLowerCase())).map(o => o.id) : [];
  $('hits').textContent = query ? (hits.length ? `${hitAt >= 0 ? hitAt + 1 + '/' : ''}${hits.length}` : 'none') : '';
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vIss').hidden = view !== 'iss'; $('vRes').hidden = view !== 'res';
  if (view === 'map') renderMap(refit);
  issues(); objList(); inspector();
  if (view === 'res') resolver();
}
function select(id, opts = {}) {
  sel = id;
  const o = M.all.get(id);
  if (view === 'map' && o && o.t in COL && L && !L.at.has(id)) focus = null;
  if (opts.focus) { focus = id; view = 'map'; }
  render(!!opts.focus);
  if (view === 'map') revealNode(id);
  show('ins', true);
}
function toggle(id) { down.has(id) ? down.delete(id) : down.add(id); render(); }
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (!b) return; view = b.dataset.v; render(view === 'map'); };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-go],[data-focus],[data-tog],[data-res],[data-sev],#all,#goIss,#inCfg,#rPath,#rReset,#pathOff');
  if (!t) return;
  if (t.dataset.go) { select(t.dataset.go); if (innerWidth <= 1000 && t.closest('#cfg')) show('cfg', false); }
  else if (t.dataset.focus) { focus = t.dataset.focus; view = 'map'; render(true); revealNode(focus); if (innerWidth <= 640) show('ins', false); }
  else if (t.dataset.tog) toggle(t.dataset.tog);
  else if (t.dataset.res) { const w = M.all.get(t.dataset.res); $('rName').value = fqdn(w.name); $('rType').value = w.rtype; view = 'res'; render(); if (innerWidth <= 1000) show('ins', false); }
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; issues(); }
  else if (t.id === 'all') { focus = null; render(true); }
  else if (t.id === 'goIss') { view = 'iss'; render(); }
  else if (t.id === 'inCfg') { const o = M.all.get(sel); reveal(o.obj.start, o.obj.end); }
  else if (t.id === 'rPath') { pathOn = true; focus = last.wideip.id; view = 'map'; render(true); }
  else if (t.id === 'rReset') { down.clear(); render(); }
  else if (t.id === 'pathOff') { pathOn = false; render(); }
});
$('rHealth').addEventListener('change', e => { const b = e.target.closest('[data-up]'); if (b) { b.checked ? down.delete(b.dataset.up) : down.add(b.dataset.up); render(); } });
let rdeb; $('rq').addEventListener('input', () => { clearTimeout(rdeb); rdeb = setTimeout(() => { H = health(M, down); resolver(); }, 150); });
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
const fname = x => (focus && M.all.get(focus) ? title(M.all.get(focus)) : name || 'gtm').replace(/[^\w.-]+/g, '_').replace(/^_+/, '') + '.' + x;
function svgDoc() {
  if (!L || view !== 'map') { const was = view; view = 'map'; L = layout(scope(focus)); view = was; }
  const p = 24, t = 30, w = Math.ceil(L.w + p * 2), h = Math.ceil(L.h + p * 2 + t), cap = focus && M.all.get(focus) ? `GTM map: ${kindOf(M.all.get(focus))} ${title(M.all.get(focus))}` : 'GTM map';
  return { w, h, s: `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><style>${SVGCSS}</style><rect width="100%" height="100%" fill="#0b0d10"/><g class="gm"><text x="${p}" y="30" style="font:600 15px ${MONO}">${esc(cap)}</text><g transform="translate(${p} ${p + t - 8})">${drawMap(false)}</g></g></svg>` };
}
const need = () => (L && L.nodes.length) || (toast('Load a GTM config first.'), $('exp').open = false);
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
$('xJson').onclick = () => M.gtmCount ? (save(fname('json').replace(/\.json$/, '-gtm.json'), JSON.stringify(exportModel(M), null, 2), 'application/json'), toast('Passwords in monitor send strings are redacted.')) : (toast('Load a GTM config first.'), $('exp').open = false);
$('xMd').onclick = () => {
  if (!M.gtmCount) { toast('Load a GTM config first.'); $('exp').open = false; return; }
  const sec = (s, h) => { const l = M.issues.filter(i => i.sev === s); return l.length ? `\n## ${h} (${l.length})\n\n` + l.map(i => `- **${i.title}**${i.detail ? `\n  ${i.detail}` : ''}${i.fix ? `\n  Fix: \`${i.fix}\`` : ''}`).join('\n') + '\n' : ''; };
  const live = mp => [...mp.values()].filter(x => !x.ghost).length;
  save(fname('md').replace(/\.md$/, '-issues.md'), `# GTM config check\n\n${live(M.wideips)} wide IPs, ${live(M.pools)} pools, ${live(M.servers)} servers, ${live(M.vss)} virtual servers, ${live(M.dcs)} data centers.\n${sec('error', 'Errors')}${sec('warn', 'Warnings')}${sec('info', 'Notes')}${M.issues.length ? '' : '\nNo issues found.\n'}`, 'text/markdown');
};

/* ---------- Input ---------- */
function load(keep) {
  M = buildModel(src.value);
  if (!keep) { sel = null; focus = null; down = new Set(); pathOn = false; }
  else { if (sel && !M.all.has(sel)) sel = null; if (focus && !M.all.has(focus)) focus = null; for (const id of [...down]) if (!M.all.has(id)) down.delete(id); }
  const wl = [...M.wideips.values()].filter(w => !w.ghost);
  $('rNames').innerHTML = [...new Set(wl.flatMap(w => [w.fqdn, ...w.aliases]))].map(n => `<option value="${esc(n)}">`).join('');
  const known = n => wl.some(w => w.fqdn === n || w.aliases.includes(n) || [w.fqdn, ...w.aliases].some(x => /[*?]/.test(x)));
  if (!keep || !known($('rName').value.trim().toLowerCase().replace(/\.$/, ''))) { const w = wl.find(x => x.rtype === 'a') || wl[0]; $('rName').value = w ? w.fqdn : ''; $('rType').value = w ? w.rtype : 'a'; }
  const W = M.warnings, live = mp => [...mp.values()].filter(x => !x.ghost).length;
  $('stat').innerHTML = src.value.trim() ? `<p>${M.objects.length} objects read: ${plural(live(M.wideips), 'wide IP')}, ${plural(live(M.pools), 'pool')}, ${plural(live(M.servers), 'server')}, ${plural(live(M.vss), 'virtual server')}, ${plural(live(M.dcs), 'data center')}.</p>${!M.gtmCount ? '<p style="color:var(--warn)">No gtm objects found. This tool reads bigip_gtm.conf or tmsh list gtm output.</p>' : ''}${W.slice(0, 50).map(w => `<button data-l="${w.line}">Line ${w.line}: ${esc(w.msg)}</button>`).join('')}${W.length > 50 ? `<p class="dim">And ${W.length - 50} more problems.</p>` : ''}<p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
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
$('legend').innerHTML = ['wideip', 'pool', 'vs', 'server', 'dc'].map(t => `<span><i style="background:${TYPE[t][0]}"></i>${TYPE[t][1]}</span>`).join('');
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

// Toolkit: share configs with other tabs and show objects other tabs ask for.
BUS.attach({ tool: 'gtm', kind: 'config', input: src, getText: () => src.value, samples: SAMPLES.map(s => s.text), accepts: t => /^gtm /m.test(t), load: (t, n) => setText(t, n),
  focus: f => { if (f.id && M.all.has(f.id)) { view = 'map'; select(f.id, { focus: true }); } else BUS.bar(`${f.label || 'That object'} is not in the config loaded in the GTM viewer.`, [], 5000); } });

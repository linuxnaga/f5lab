/* ---------- 6. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const KIND = {                                   // fill, text on fill, name
  start: ['#10b981', '#03150e', 'Start'], allow: ['#10b981', '#03150e', 'Allow ending'], deny: ['#d4213d', '#fff', 'Deny ending'], redirect: ['#f0a020', '#1c1200', 'Redirect ending'],
  auth: ['#5468f0', '#fff', 'Logon and authentication'], endpoint: ['#14b1bf', '#021517', 'Endpoint security'], assign: ['#9257e8', '#fff', 'Assignment'], logic: ['#64748b', '#fff', 'Logic and events'],
  macro: ['#d5dbe5', '#12151a', 'Macro call'], terminal: ['#2c333e', '#fff', 'Macro terminal'], missing: ['#3a1620', '#ffb3bf', 'Missing'],
};
const ICON = {
  start: 'M8 5l11 7-11 7z', allow: 'M5 12.5l5 5L19.500 7', deny: 'M6 6l12 12M18 6L6 18', redirect: 'M4 17v-3a5 5 0 015-5h10M14 4l5 5-5 5', terminal: 'M4 12h14M12 6l6 6-6 6',
  auth: 'M14.500 9.500m-5 0a5 5 0 1010 0a5 5 0 10-10 0M11 13l-7 7M6.500 17.500l2.500 2.500', logon: 'M12 8m-4 0a4 4 0 108 0a4 4 0 10-8 0M4 21c0-5 3.500-7 8-7s8 2 8 7',
  endpoint: 'M12 3l8 3v6c0 5-3.500 8-8 9.500C7.500 20 4 17 4 12V6zM8.500 12l2.500 2.500 4.500-5', assign: 'M4 7h10M18 7h2M4 17h2M10 17h10M16 4.500v5M8 14.500v5',
  resource: 'M12 3l8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9', logic: 'M12 3l9 9-9 9-9-9z', irule: 'M8 6l-5 6 5 6M16 6l5 6-5 6', macro: 'M12 4l9 4.500-9 4.500-9-4.500zM3 13l9 4.500 9-4.500', missing: 'M12 5v9M12 18.500v.5',
};
const iconFor = it => { const t = (it.agents[0] || {}).type || ''; return ICON[/logon/.test(t) ? 'logon' : /resource/.test(t) ? 'resource' : /irule/.test(t) ? 'irule' : it.cat] || ICON.logic; };
const NW = 208, NH = 56, MONO = 'ui-monospace,SF Mono,Menlo,Consolas,monospace', UI = 'system-ui,-apple-system,Segoe UI,Roboto,sans-serif';
const SVGCSS = `.vpe text{font-family:${UI};fill:#e8ebf0}.vpe .ty{font:11px ${MONO};fill:#a0a9b6}.vpe .cap{font-size:13.5px;font-weight:600}.vpe .lt{font-size:12px;fill:#d7dce4}.vpe .e path{fill:none;stroke-width:1.6}.vpe .lb rect{fill:#161a21}`;
const UICSS = `.vpe .n,.vpe .lb{cursor:pointer}.vpe .n:hover .bd{stroke:#fff}.vpe .n:focus-visible,.vpe .lb:focus-visible{outline:none}.vpe .n:focus-visible .bd,.vpe .lb:focus-visible rect{stroke:#8fa2ff;stroke-width:2.5}.vpe .n.sel .ring{stroke:#fff}.vpe .n.hit .ring{stroke:#ffe27a}.vpe .dimd{opacity:.16}.vpe .e.on path.w,.vpe .lb.on rect{stroke:#fff}.vpe .e.on path.w{stroke-width:2.6}.vpe .go:hover rect{fill:#3a4350}`;
const st = document.createElement('style'); st.textContent = SVGCSS + UICSS; document.head.append(st);

const cx = document.createElement('canvas').getContext('2d'), memo = new Map();
const tw = (t, f) => { const k = f + t; if (!memo.has(k)) { cx.font = f; memo.set(k, cx.measureText(t).width); } return memo.get(k); };
const clip = (t, f, w) => { if (tw(t, f) <= w) return t; let a = 0, b = t.length; while (a < b) { const m = (a + b + 1) >> 1; tw(t.slice(0, m) + '…', f) <= w ? a = m : b = m - 1; } return t.slice(0, a).trimEnd() + '…'; };
const FL = '12px ' + UI, FC = '600 13.5px ' + UI, FT = '11px ' + MONO, labelText = t => clip(t, FL, 190);

let M, L, G, trail = [], sel = null, query = '', split = false, hits = [], hitAt = -1, tab = 'A', T = { x: 0, y: 0, k: 1 }, moved = false, name = '', auditAll = false;
const cur = () => trail[trail.length - 1];
const stage = $('stage'), view = $('view'), src = $('src');

/* Syntax colouring. Works on the raw text and escapes each piece. */
const hl = (t, re, cls, inner) => { let o = '', i = 0; for (const m of t.matchAll(re)) { const g = m.slice(1).findIndex(x => x !== undefined); o += esc(t.slice(i, m.index)) + `<span class="k-${cls[g]}">${inner && cls[g] === 's' ? inner(m[0]) : esc(m[0])}</span>`; i = m.index + m[0].length; } return o + esc(t.slice(i)); };
const tcl = t => hl(t, /(^[ \t]*#.*$)|("(?:\\.|[^"\\])*")|\b(expr|mcget|set|if|else|elseif|switch|return|foreach|string|clock|regexp|proc|when|log|and|or|not|contains|starts_with|ends_with|equals|matches_regex|eq|ne|[A-Z][A-Za-z]*::\w+)\b|((?:session|perflow)(?:\.[\w-]+)+)|(==|!=|&&|\|\||>=|<=|[<>!?])|(\b\d+(?:\.\d+)*\b)|([{}\[\]])/gm, ['c', 's', 'f', 'v', 'o', 'n', 'b']);
const inStr = t => /mcget|expr/.test(t) ? hl(t, /\b(expr|mcget|contains|starts_with|ends_with|equals|eq|string|clock)\b|((?:session|perflow)(?:\.[\w-]+)+)|(==|!=|&&|\|\||>=|<=)/g, ['f', 'v', 'o']) : esc(t);
const tmsh = o => o.raw !== null ? esc(`${o.kind} ${o.name} {\n`) + tcl(o.raw) + '\n}' : hl(rawOf(o), /(^[ \t]*#.*$)|("(?:\\[\s\S]|[^"\\])*")|(\/[\w.-]+\/[^\s{}"]+)|([{}])|(^[ \t]*[a-z][\w-]*)|((?<=\s)\d[\w.:]*)/gm, ['c', 's', 'd', 'b', 'k', 'n'], inStr);
const rawOf = o => M.text.slice(o.start, o.end).trimEnd();

/* ---------- Drawing ---------- */
const EDGE = { allow: '#23876a', deny: '#8e3243', redirect: '#8f6a28' };
function nodeSvg(n, live) {
  const it = n.item, cat = it ? it.cat : 'missing', [fill, on] = KIND[cat], solid = ['allow', 'deny', 'redirect', 'terminal', 'start'].includes(cat);
  const cap = it ? it.caption : short(n.ref || n.id), type = !it ? 'not in this config' : n.unreached ? 'unreachable' : it.macro ? short(it.macro) : (it.agents[0] || {}).type || it.itemType || 'item';
  const go = it && it.macro && M.policies.has(it.macro), room = NW - 56 - (go ? 32 : 0);
  let s = `<g class="n" data-n="${esc(n.id)}" transform="translate(${n.x} ${n.y})"${live ? ` tabindex="0" role="button"` : ''}${n.unreached ? ' opacity=".62"' : ''}>${live ? `<title>${esc(cap)}</title><text class="sr" x="0" y="0">${esc(type)}, </text>` : ''}`;
  if (live) s += `<rect class="ring" x="-5" y="-5" width="${NW + 10}" height="${NH + 10}" rx="11" fill="none" stroke="transparent" stroke-width="2"/>`;
  if (cat === 'macro') s += `<rect class="bd" width="${NW}" height="${NH}" rx="7" fill="#0f1217" stroke="${fill}" stroke-width="1.4" stroke-dasharray="6 4"/><rect x="4" y="4" width="${NW - 8}" height="${NH - 8}" rx="4" fill="#1a1f27" stroke="${fill}" stroke-opacity=".55"/><rect x="4" y="4" width="36" height="${NH - 8}" rx="4" fill="${fill}"/>`;
  else s += `<rect class="bd" width="${NW}" height="${NH}" rx="7" fill="${solid ? fill : '#171b22'}" stroke="${cat === 'terminal' ? { 2: '#d4213d', 4: '#f0a020' }[it.color] || '#10b981' : fill}" stroke-width="1.3"${n.unreached || !it ? ' stroke-dasharray="3 3"' : ''}/>` + (solid ? '' : `<path d="M40 .6H7.600a7 7 0 00-7 7v${NH - 15.2}a7 7 0 007 7H40z" fill="${fill}"/>`);
  s += `<path d="${it ? iconFor(it) : ICON.missing}" transform="translate(${cat === 'macro' ? 13 : 11} ${NH / 2 - 9.5}) scale(.79)" fill="${cat === 'start' ? on : 'none'}" stroke="${on}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>`;
  const c = solid ? on : '#e8ebf0';
  s += `<text class="cap" x="49" y="${NH / 2 - 3}" style="fill:${c}">${esc(clip(cap, FC, room))}</text><text class="ty" x="49" y="${NH / 2 + 14}" style="fill:${solid ? on : '#a0a9b6'}">${esc(clip(type, FT, room))}</text>`;
  if (go && live) s += `<g class="go" data-go="${esc(it.macro)}"><title>Open macro ${esc(short(it.macro))}</title><rect x="${NW - 38}" y="8" width="30" height="${NH - 16}" rx="4" fill="#2a313c"/><path d="M${NW - 27} ${NH / 2 - 6}l6 6-6 6" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></g>`;
  return s + '</g>';
}
function draw(live) {
  const by = new Map(L.nodes.map(n => [n.id, n]));
  const ec = e => { const t = by.get(e.to); return EDGE[t && t.item ? t.item.cat : 'deny'] || '#5d6878'; };
  return L.edges.map(e => `<g class="e" data-e="${esc(e.id)}"><path class="w" d="${e.d}" stroke="${ec(e)}"${e.rev ? ' stroke-dasharray="5 4"' : ''}/>${e.tip ? `<path d="M${e.tip[0]} ${e.tip[1] - 4.5}l${e.rev ? -7 : 7} 4.500l${e.rev ? 7 : -7} 4.500z" style="fill:${ec(e)}"/>` : ''}</g>`).join('')
    + L.nodes.map(n => nodeSvg(n, live)).join('')
    + L.edges.filter(e => e.lab).map(e => `<g class="lb" data-e="${esc(e.id)}" transform="translate(${e.lab.x} ${e.lab.y})"${live ? ` tabindex="0" role="button" aria-label="Branch ${esc(e.label)}"` : ''}><rect width="${e.lab.w}" height="${e.lab.h}" rx="11" stroke="${ec(e)}"${e.rule.expr ? '' : ' stroke-dasharray="3 3"'}/><text class="lt" x="${e.lab.w / 2}" y="15.2" text-anchor="middle">${esc(labelText(e.label))}</text></g>`).join('');
}
function render(refit) {
  const id = cur(), empty = !id;
  $('empty').hidden = !empty; $('crumb').hidden = $('zoom').hidden = empty;
  if (empty) {
    L = G = null; view.innerHTML = '';
    const any = src.value.trim();
    $('empty').innerHTML = any ? '<h2>No access policy found</h2><p>This text has no <code>apm policy access-policy</code> block. Export with <code>tmsh list apm</code>, or open the partition’s bigip.conf.</p>' : '<h2>Paste or drop a config to draw it</h2><p>Use bigip.conf, an SCF export, or tmsh list output. You can also pick a sample in the config panel.</p>';
    panels(); return;
  }
  G = policyGraph(M, id, split);
  for (const n of G.nodes) n.ref = n.item ? n.item.id : n.id;
  L = layoutGraph(G.nodes, G.edges, { nodeW: NW, nodeH: NH, measure: t => Math.ceil(tw(labelText(t), FL)) + 20 });
  view.innerHTML = `<g class="vpe">${draw(true)}</g>`;
  $('crumb').innerHTML = trail.map((p, i) => i === trail.length - 1 ? `<b aria-current="page">${esc(short(p))}</b>` : `<button data-i="${i}">${esc(short(p))}</button><span class="dim">›</span>`).join('');
  $('pol').value = id;
  if (refit) start();
  paint(); panels();
}
function paint() {                              // selection, search and dimming
  if (!L) return;
  const q = query.trim().toLowerCase();
  hits = q ? L.nodes.filter(n => hay(n).includes(q)) : [];
  const H = new Set(hits.map(n => n.id));
  for (const g of view.querySelectorAll('.n')) { const id = g.dataset.n, n = L.nodes.find(x => x.id === id); g.classList.toggle('sel', !!sel && n.ref === sel); g.classList.toggle('hit', H.has(id)); g.classList.toggle('dimd', !!q && !H.has(id)); }
  for (const g of view.querySelectorAll('.e,.lb')) { const e = L.edges.find(x => x.id === g.dataset.e); g.classList.toggle('dimd', !!q && !(H.has(e.from) && H.has(e.to))); }
  $('hits').textContent = q ? (hits.length ? (hitAt >= 0 ? `${hitAt + 1} of ${hits.length}` : `${hits.length} found`) : 'No match') : '';
}
const hay = n => { if (!n.item) return n.id.toLowerCase(); const i = n.item; return i.hay || (i.hay = [i.caption, i.id, i.itemType, i.macro, KIND[i.cat][2], ...i.rules.map(r => r.caption + ' ' + r.expr), ...i.agents.map(a => a.id + ' ' + a.type + ' ' + (a.obj ? rawOf(a.obj) : ''))].join('\n').toLowerCase()); };

/* ---------- Pan and zoom ---------- */
const apply = glide => { view.classList.toggle('glide', !!glide); view.setAttribute('transform', `translate(${T.x} ${T.y}) scale(${T.k})`); view.style.transform = `translate(${T.x}px,${T.y}px) scale(${T.k})`; stage.style.backgroundPosition = `${T.x}px ${T.y}px`; $('zPct').textContent = Math.round(T.k * 100) + '%'; tipOff(); };
const zoomAt = (f, x, y, g) => { const k = Math.min(3, Math.max(.08, T.k * f)); T = { x: x - (x - T.x) * k / T.k, y: y - (y - T.y) * k / T.k, k }; moved = true; apply(g); };
const mid = () => [stage.clientWidth / 2, stage.clientHeight / 2];
const fitK = () => Math.min((stage.clientWidth - 48) / (L.x1 - L.x0), (stage.clientHeight - 130) / (L.y1 - L.y0), 1.25);
function fit(g, min = 0) {
  if (!L || !stage.clientWidth) return;
  const k = Math.max(fitK(), min), w = (L.x1 - L.x0) * k, h = (L.y1 - L.y0) * k, W = stage.clientWidth, H = stage.clientHeight;
  const first = L.nodes[0], tall = h > H - 120;
  T = { k, x: w > W - 48 ? 24 : (W - w) / 2, y: tall && first ? H / 2 - (first.y + NH / 2) * k : (H - h) / 2 - L.y0 * k };
  apply(g);
}
const start = () => { moved = false; fit(false, .72); };  // readable first view, anchored at Start
// The part of the canvas that an overlaid inspector does not cover.
const vis = () => { const o = innerWidth <= 1000 && !$('ins').hidden, sheet = innerWidth <= 640; return [stage.clientWidth - (o && !sheet ? $('ins').offsetWidth : 0), o && sheet ? $('ins').offsetTop : stage.clientHeight]; };
const center = n => { const [w, h] = vis(); T.k = Math.max(T.k, .8); T.x = w / 2 - (n.x + NW / 2) * T.k; T.y = h / 2 - (n.y + NH / 2) * T.k; moved = true; apply(true); };
const inView = n => { const [w, h] = vis(), x = n.x * T.k + T.x, y = n.y * T.k + T.y; return x > 0 && y > 0 && x + NW * T.k < w && y + NH * T.k < h; };
const pts = new Map(); let drag = 0, downAt = null;
stage.addEventListener('pointerdown', e => {
  if (e.button || e.target.closest('#crumb,#zoom,#empty')) return;
  pts.set(e.pointerId, [e.clientX, e.clientY]); if (pts.size === 1) { drag = 0; downAt = e.target; }
});
addEventListener('pointermove', e => {
  const p = pts.get(e.pointerId); if (!p) return;
  const nx = e.clientX, ny = e.clientY;
  if (pts.size === 1) {
    drag += Math.abs(nx - p[0]) + Math.abs(ny - p[1]);
    if (drag > 4) { stage.classList.add('pan'); T.x += nx - p[0]; T.y += ny - p[1]; moved = true; apply(); }
  } else {
    const o = [...pts].find(([k]) => k !== e.pointerId)[1], r = stage.getBoundingClientRect();
    const d0 = Math.hypot(p[0] - o[0], p[1] - o[1]), d1 = Math.hypot(nx - o[0], ny - o[1]); drag = 99;
    if (d0 > 4) zoomAt(d1 / d0, (nx + o[0]) / 2 - r.left, (ny + o[1]) / 2 - r.top);
  }
  pts.set(e.pointerId, [nx, ny]);
});
const up = e => { if (!pts.delete(e.pointerId)) return; if (!pts.size) { stage.classList.remove('pan'); if (drag <= 4 && e.type === 'pointerup') tap(downAt); } };
addEventListener('pointerup', up); addEventListener('pointercancel', up);
stage.addEventListener('wheel', e => {
  if (e.target.closest('#crumb,#zoom')) return;
  e.preventDefault(); const r = stage.getBoundingClientRect(), dy = e.deltaY * (e.deltaMode ? 24 : 1);
  zoomAt(Math.exp(-Math.max(-120, Math.min(120, dy)) * (e.ctrlKey ? .01 : .0022)), e.clientX - r.left, e.clientY - r.top);
}, { passive: false });
new ResizeObserver(() => { if (L && !moved) fit(false, .72); }).observe(stage);

function tap(t) {
  const go = t.closest('[data-go]'); if (go) return drill(go.dataset.go);
  const n = t.closest('.n'); if (n) return pick(L.nodes.find(x => x.id === n.dataset.n).ref);
  const l = t.closest('.lb'); if (l) { const e = L.edges.find(x => x.id === l.dataset.e); pick(L.nodes.find(x => x.id === e.from).ref); tipEdge(e, l.getBoundingClientRect()); return; }
  if (sel) { sel = null; paint(); panels(); }
}
function pick(id) {
  sel = id; tab = 'N'; show('ins', true); paint(); panels();
  const ns = innerWidth <= 1000 ? L.nodes.filter(x => x.ref === id) : [];
  if (ns.length && !ns.some(inView)) center(ns[0]);
}
function drill(id) { if (!M.policies.has(id)) return; const i = trail.indexOf(id); trail = i >= 0 ? trail.slice(0, i + 1) : [...trail, id]; sel = null; tab = 'A'; clearQ(); render(true); }
function goto(pol, item) {                      // open a policy, keeping a call path when it is a macro
  if (pol && pol !== cur()) { const path = [pol], P = M.policies.get(pol); if (P && P.isMacro) for (let c = pol, k = 0; k < 20; k++) { const u = M.callers(c)[0]; if (!u || path.includes(u.id)) break; path.unshift(c = u.id); } trail = path; sel = null; clearQ(); render(true); }
  if (item) { pick(item); const n = L.nodes.find(x => x.ref === item); if (n) center(n); }
}
view.addEventListener('dblclick', e => { const n = e.target.closest('.n'); if (!n) return; const it = L.nodes.find(x => x.id === n.dataset.n).item; if (it && it.macro) drill(it.macro); });
view.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); const n = e.target.closest('.n'); const it = n && L.nodes.find(x => x.id === n.dataset.n).item; if (it && it.macro && e.key === 'Enter' && sel === it.id) drill(it.macro); else tap(e.target); } });

/* Tooltips and hover highlight */
const tip = $('tip'), tipOff = () => { tip.hidden = true; };
function tipEdge(e, r) {
  const it = M.items.get(e.from), total = it ? it.rules.length : 0;
  tip.innerHTML = `<b>${esc(e.label)}</b> <span class="dim">branch ${e.idx + 1} of ${total}</span><pre>${e.rule.expr ? tcl(e.rule.expr) : '<span class="dim">No expression. Taken when no earlier branch matches.</span>'}</pre>`;
  tip.hidden = false;
  const b = tip.getBoundingClientRect();
  tip.style.left = Math.max(12, Math.min(innerWidth - b.width - 12, r.left + r.width / 2 - b.width / 2)) + 'px';
  tip.style.top = (r.top - b.height - 10 > 8 ? r.top - b.height - 10 : r.bottom + 10) + 'px';
}
const light = f => { for (const g of view.querySelectorAll('.e,.lb')) g.classList.toggle('on', !!f && f(L.edges.find(x => x.id === g.dataset.e))); };
const over = e => {
  if (pts.size || !L) return;
  const l = e.target.closest('.lb'), n = e.target.closest('.n');
  if (l) { const x = L.edges.find(x => x.id === l.dataset.e); light(y => y === x); tipEdge(x, l.getBoundingClientRect()); }
  else { tipOff(); light(n && (y => y.from === n.dataset.n || y.to === n.dataset.n)); }
};
stage.addEventListener('pointerover', over); view.addEventListener('focusin', over);
stage.addEventListener('pointerleave', () => { tipOff(); light(); }); view.addEventListener('focusout', () => { tipOff(); light(); });

/* ---------- Inspector ---------- */
const lineLink = o => `<button class="link" data-line="${o.start},${o.end}">line ${o.line}</button>`;
function kv(es) {
  const rows = []; let k = 0;
  for (const e of es) {
    const v = e.vals.join(' ');
    if (e.block && e.block.length && e.block.every(x => x.key !== null && !x.vals.length && !(x.block && x.block.length))) rows.push(`<div><dt>${esc(e.key === null ? '#' + ++k : e.key)}</dt><dd>${e.block.map(x => esc(short(x.key))).join('<br>')}</dd></div>`);
    else if (e.block && e.block.length) rows.push(`<dd><span class="dim">${esc(e.key === null ? '#' + ++k : short(e.key))}</span>${kv(e.block)}</dd>`);
    else rows.push(`<div><dt>${esc(e.key === null ? '#' + ++k : e.key)}</dt><dd>${e.key === 'expression' ? tcl(v) : esc(v || (e.block ? 'empty' : 'set'))}</dd></div>`);
  }
  return `<dl>${rows.join('')}</dl>`;
}
const objLi = (o, extra = '') => `<li><details><summary>${esc(short(o.id))} <span>${esc(o.kind.replace(/^(apm|ltm) /, ''))}${extra}</span></summary>${o.raw !== null ? `<pre class="raw">${tcl(o.raw)}</pre>` : kv(o.entries)}<div style="margin-top:6px">${lineLink(o)}</div></details></li>`;
const list = a => a.length ? `<ul class="l">${a.join('')}</ul>` : '';
function nodePane() {
  const it = sel && M.items.get(sel);
  if (!it) return sel ? `<h2>${esc(short(sel))}</h2><p class="dim" style="margin-top:8px">A branch points to this item, but its <code>policy-item</code> block is not in the config.</p>` : '<h2>Nothing selected</h2><p class="dim" style="margin-top:8px">Select a node to see its settings, branches and tmsh source.</p>';
  const [c, , label] = KIND[it.cat], objs = [it.obj, ...it.agents.map(a => a.obj).filter(Boolean)];
  const refs = [...new Set(it.agents.flatMap(a => a.obj ? M.refs(a.obj).out : []))];
  let h = `<div class="row"><h2 style="flex:1;font-size:18px">${esc(it.caption)}</h2></div><p class="mono dim">${esc(it.id)}</p><div class="row" style="margin-top:10px"><span class="tag"><i style="background:${c}"></i>${label}</span>${lineLink(it.obj)}</div>`;
  if (it.macro) h += `<div style="margin-top:14px"><button data-drill="${esc(it.macro)}"${M.policies.has(it.macro) ? '' : ' disabled'}>Open macro ${esc(short(it.macro))}</button></div>`;
  h += `<h3>Item</h3>${kv([{ key: 'item-type', vals: [it.itemType || 'not set'] }, { key: 'color', vals: [it.color || 'not set'] }, ...it.agents.map(a => ({ key: 'agent', vals: [`${short(a.id)}${a.type ? ` (${a.type})` : ''}`] }))])}`;
  for (const a of it.agents) h += `<h3>${esc(a.type || 'Agent')} settings</h3>${a.obj ? (a.obj.entries.length ? kv(a.obj.entries) : '<p class="dim">All defaults.</p>') : `<p class="dim">Agent ${esc(short(a.id))} is not in this config.</p>`}`;
  if (refs.length) h += `<h3>Uses</h3>${list(refs.map(o => objLi(o)))}`;
  h += `<h3>Branches, in evaluation order</h3>` + (it.rules.length ? `<ol class="rules">${it.rules.map(r => { const t = M.items.get(r.next); return `<li><div class="row"><b>${esc(r.caption)}</b><span class="dim">to</span>${r.next ? `<button class="link" data-item="${esc(r.next)}">${esc(t ? t.caption : short(r.next) + ' (missing)')}</button>` : '<span class="dim">nothing</span>'}</div>${r.expr ? `<pre>${tcl(r.expr)}</pre>` : '<span class="dim">No expression. Taken when no earlier branch matches.</span>'}${r.next ? `<span class="mono dim">${esc(r.next)}</span>` : ''}</li>`; }).join('')}</ol>` : '<p class="dim">None. The policy ends here.</p>');
  return h + `<div class="row" style="margin:20px 0 8px"><h3 style="margin:0;flex:1">Raw tmsh config</h3><button data-copy>Copy</button></div><pre class="raw">${objs.map(tmsh).join('\n')}</pre>`;
}
function auditPane() {
  if (!cur()) return '<h2>No policy loaded</h2>';
  const P = M.policies.get(cur()), C = M.closure(P.id), V = M.virtualsFor(P.id), roots = M.roots(P.id);
  let h = `<h2 class="mono" style="font-size:16px">${esc(short(P.id))}</h2><p class="dim">${P.isMacro ? `Macro, called by ${M.callers(P.id).map(c => esc(short(c.id))).join(', ') || 'nothing'}` : `${P.type && P.type !== 'macro' ? esc(P.type) + ' access policy' : 'Access policy'}, default ending ${esc(short(P.defaultEnding) || 'not set')}`}. ${P.reach.size} items in use. ${lineLink(P.obj)}</p>`;
  h += `<h3>Virtual servers${P.isMacro ? ' that reach this macro' : ''}</h3>` + (list(V.map(({ v, profs, policies }) => `<li><div class="big">${esc(v.ip || 'no destination')}${v.port ? ':' + esc(v.port) : ''}</div><div style="margin:2px 0 8px"><span class="mono">${esc(short(v.id))}</span> ${lineLink(v.obj)}</div>${kv([{ key: 'client SSL', vals: [v.ssl.map(short).join(', ') || 'none'] }, ...profs.flatMap(f => [{ key: 'access profile', vals: [short(f.id)] }, { key: 'SSO', vals: [short(f.sso) || 'none'] }, ...Object.entries(f.timeouts).filter(x => x[1]).map(([k, t]) => ({ key: k + ' timeout', vals: [t + ' s'] }))]), ...(v.perRequest && roots.includes(v.perRequest) ? [{ key: 'per-request', vals: [short(v.perRequest)] }] : []), ...(P.isMacro ? [{ key: 'via policy', vals: [policies.map(short).join(', ')] }] : []), { key: 'iRules', vals: [v.rules.map(short).join(', ') || 'none'] }])}</li>`)) || `<p class="dim">${M.virtuals.length ? 'No virtual server in this config uses this policy.' : 'This config has no <code>ltm virtual</code> objects. Add the output of <code>tmsh list ltm virtual</code> to map them.'}</p>`);
  const sect = (t, re) => { const a = C.objs.filter(o => re.test(o.kind)); return a.length ? `<h3>${t}</h3>${list(a.map(o => objLi(o)))}` : ''; };
  const sso = M.profiles.filter(f => roots.includes(f.policy) && f.sso).map(f => M.find(f.sso, /^apm sso/, f.id)).filter(o => o && !C.objs.includes(o));
  h += sect('AAA servers', /^apm (aaa|oauth)/) + sect('Webtops', /^apm resource webtop/) + sect('Network access, portal and other resources', /^apm resource (?!webtop)/) + sect('SSO and ACLs', /^apm (sso|acl)/);
  if (sso.length) h += `<h3>SSO from the access profile</h3>${list(sso.map(o => objLi(o)))}`;
  if (C.missing.length) h += `<h3>Referenced, but not in this config</h3>${list(C.missing.map(m => `<li class="mono">${esc(m.name)} <span class="dim">${esc(m.key)}</span></li>`))}`;
  const rids = [...new Set(V.flatMap(x => x.v.rules))], rules = rids.map(r => M.rules.find(o => o.id === r));
  const evs = C.events.map(e => { const r = rules.find(o => o && e.id && o.raw.includes(e.id)) || M.rules.find(o => e.id && /ACCESS_POLICY_AGENT_EVENT/.test(o.raw) && o.raw.includes(e.id)); if (r && !rules.includes(r)) { rules.push(r); rids.push(r.id); } return `<li>Event <code>${esc(e.id || 'no id')}</code> raised by <button class="link" data-goto="${esc([...e.item.policies][0])}|${esc(e.item.id)}">${esc(e.item.caption)}</button>${r ? `, handled in <code>${esc(short(r.id))}</code>` : ', with no matching iRule in this config'}</li>`; });
  if (rids.length || evs.length) h += `<h3>iRules</h3>${list([...evs, ...rids.map((r, i) => rules[i] ? objLi(rules[i]) : `<li class="mono">${esc(short(r))} <span class="dim">not in this config</span></li>`)])}`;
  const f = auditAll ? M.findings : M.findings.filter(x => x.policy && C.policies.has(x.policy) || x.id === P.id || M.profiles.some(p => p.id === x.id && p.policy === P.id));
  h += `<div class="row" style="margin:22px 0 8px"><h2 style="flex:1">Cleanup findings</h2><button data-scope>${auditAll ? 'Show this policy only' : `Show whole config (${M.findings.length})`}</button></div>`;
  for (const [s, t] of [['broken', 'Broken references'], ['orphan', 'Orphaned or unused']]) { const a = f.filter(x => x.sev === s); if (a.length) h += `<h3>${t}</h3>${list(a.slice(0, 300).map(x => `<li><button class="link" data-find="${M.findings.indexOf(x)}">${esc(short(x.id))}</button> <span class="dim">${esc(x.kind)}</span><br>${esc(x.msg)}</li>`))}${a.length > 300 ? `<p class="dim">And ${a.length - 300} more. The JSON export has all of them.</p>` : ''}`; }
  if (!f.length) h += `<p class="dim">${auditAll ? 'Every policy object is referenced.' : 'None in this policy.'}</p>`;
  return h + '<p class="dim" style="margin-top:14px">Checked only against the text loaded here. An object may be used elsewhere, such as in another partition’s file.</p>';
}
function panels() {
  $('tabN').setAttribute('aria-selected', tab === 'N'); $('tabA').setAttribute('aria-selected', tab === 'A'); $('pN').hidden = tab !== 'N'; $('pA').hidden = tab !== 'A';
  const p = $(tab === 'N' ? 'pN' : 'pA'); p.innerHTML = tab === 'N' ? nodePane() : auditPane(); p.scrollTop = 0;
}
$('tabN').onclick = () => { tab = 'N'; panels(); }; $('tabA').onclick = () => { tab = 'A'; panels(); };
$('ins').addEventListener('click', e => {
  const b = e.target.closest('button'); if (!b) return; const d = b.dataset;
  if (d.drill) drill(d.drill);
  else if (d.item) { pick(d.item); const n = L.nodes.find(x => x.ref === d.item); if (n) center(n); }
  else if (d.goto) goto(...d.goto.split('|'));
  else if (d.line) reveal(...d.line.split(',').map(Number));
  else if ('scope' in d) { auditAll = !auditAll; const t = $('pA').scrollTop; panels(); $('pA').scrollTop = t; }
  else if ('copy' in d) { const it = M.items.get(sel); copy([it.obj, ...it.agents.map(a => a.obj).filter(Boolean)].map(rawOf).join('\n')); }
  else if (d.find) { const f = M.findings[d.find], it = M.items.get(f.id); if (it && f.kind === 'policy-item' && f.policy) goto(f.policy, f.id); else if (/^(macro|access-policy)$/.test(f.kind)) goto(f.id); else { const o = (M.byId.get(f.id) || []).find(o => o.line === f.line); if (o) reveal(o.start, o.end); } }
});
function reveal(a, b) {                         // select an object in the editor
  show('cfg', true); if (innerWidth <= 640) show('ins', false);
  src.focus({ preventScroll: true }); src.setSelectionRange(a, b);
  const lh = parseFloat(getComputedStyle(src).lineHeight) || 19.5;
  src.scrollTop = Math.max(0, M.text.slice(0, a).split('\n').length * lh - 60); src.scrollLeft = 0;
}
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3200); };
async function copy(t) {
  try { await navigator.clipboard.writeText(t); }
  catch { const a = document.createElement('textarea'); a.value = t; document.body.append(a); a.select(); const ok = document.execCommand('copy'); a.remove(); if (!ok) return toast('Copy was blocked. Select the text and copy it by hand.'); }
  toast('Copied');
}

/* ---------- Export ---------- */
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const fname = x => (cur() ? short(cur()) : 'config').replace(/[^\w.-]+/g, '_').replace(/^_+/, '') + '.' + x;
function svgDoc() {
  const p = 32, t = 34, w = Math.ceil(L.x1 - L.x0 + p * 2), h = Math.ceil(L.y1 - L.y0 + p * 2 + t);
  return { w, h, s: `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><style>${SVGCSS}</style><rect width="100%" height="100%" fill="#0b0d10"/><g class="vpe"><text x="${p}" y="36" style="font:600 15px ${MONO}">${esc(cur())}</text><g transform="translate(${p - L.x0} ${p + t - L.y0})">${draw(false)}</g></g></svg>` };
}
const need = () => L || (toast('Load a policy first.'), $('exp').open = false);
$('xSvg').onclick = () => need() && save(fname('svg'), svgDoc().s, 'image/svg+xml');
$('xJson').onclick = () => need() && (save(fname('json'), JSON.stringify(exportModel(M), null, 2), 'application/json'), toast('Secrets and passwords are redacted in the JSON.'));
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

/* ---------- Input ---------- */
const clearQ = () => { query = $('q').value = ''; hitAt = -1; };
function load(keep) {
  const was = keep ? trail : [], wasSel = keep ? sel : null;
  M = buildModel(src.value);
  const all = [...M.policies.values()], main = all.filter(p => !p.isMacro), mac = all.filter(p => p.isMacro), op = a => a.map(p => `<option value="${esc(p.id)}">${esc(short(p.id))}</option>`).join('');
  $('pol').innerHTML = (main.length ? `<optgroup label="Access policies">${op(main)}</optgroup>` : '') + (mac.length ? `<optgroup label="Macros">${op(mac)}</optgroup>` : '') || '<option>No policy</option>';
  $('pol').disabled = !all.length;
  const ok = was.length && was.every(p => M.policies.has(p));
  // Open on a policy that a virtual server uses, when there is one.
  const first = main.find(p => M.virtualsFor(p.id).length) || main[0] || mac[0];
  trail = ok ? was : first ? [first.id] : []; sel = ok && M.items.has(wasSel) ? wasSel : null;
  if (!keep) { tab = 'A'; auditAll = false; clearQ(); }
  const c = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`, W = M.warnings;
  $('stat').innerHTML = src.value.trim() ? `<p>${M.objects.length} objects read: ${c(main.length, 'polic').replace(/polics$/, 'policies').replace(/polic$/, 'policy')}, ${c(mac.length, 'macro')}, ${c(M.items.size, 'item')}, ${c(M.virtuals.length, 'virtual server')}.</p>${W.slice(0, 50).map(w => `<button data-l="${w.line}">Line ${w.line}: ${esc(w.msg)}</button>`).join('')}${W.length > 50 ? `<p class="dim">And ${W.length - 50} more problems.</p>` : ''}<p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render(!ok);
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
  if (out.length) { setText(out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '')); BUS.loaded(src.value, fs.map(f => f.name).join(', ')); }
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
$('clear').onclick = () => { setText(''); src.focus(); };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files([...e.dataTransfer.files]); });

$('samples').innerHTML = SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (b) { setText(SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) show('cfg', false); } };
function show(id, on) { $(id).hidden = !on; $(id === 'cfg' ? 'tCfg' : 'tIns').setAttribute('aria-expanded', on); if (on && innerWidth <= 1000) { const o = id === 'cfg' ? 'ins' : 'cfg'; if (!$(o).hidden) show(o, false); } }
$('tCfg').onclick = () => show('cfg', $('cfg').hidden); $('tIns').onclick = () => show('ins', $('ins').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => show(b.dataset.close, false);
$('pol').onchange = e => goto(e.target.value);
$('crumb').onclick = e => { const b = e.target.closest('[data-i]'); if (b) { trail = trail.slice(0, +b.dataset.i + 1); sel = null; tab = 'A'; clearQ(); render(true); } };
$('split').onclick = () => { split = !split; $('split').setAttribute('aria-pressed', split); render(true); };
$('zIn').onclick = () => zoomAt(1.25, ...mid(), true); $('zOut').onclick = () => zoomAt(.8, ...mid(), true); $('zPct').onclick = () => zoomAt(1 / T.k, ...mid(), true); $('zFit').onclick = () => { fit(true); moved = true; };
$('q').oninput = e => { query = e.target.value; hitAt = -1; paint(); };
$('q').onkeydown = e => { if (e.key === 'Enter' && hits.length) { hitAt = (hitAt + (e.shiftKey ? hits.length - 1 : 1) + (hitAt < 0 && e.shiftKey ? 1 : 0)) % hits.length; center(hits[hitAt]); paint(); } if (e.key === 'Escape') { clearQ(); paint(); } };
addEventListener('keydown', e => {
  if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === '+' || e.key === '=') $('zIn').click(); else if (e.key === '-') $('zOut').click(); else if (e.key === '0') $('zFit').click();
  else if (e.key === 'Escape') { $('exp').open = false; tipOff(); if (sel) { sel = null; paint(); panels(); } }
});
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

show('cfg', innerWidth >= 1640); show('ins', innerWidth >= 1000);
setText(SAMPLES[0].text, SAMPLES[0].name);

// Toolkit: take configs from other tabs, and offer this one to them.
BUS.attach({ tool: 'apm', kind: 'config', input: src, getText: () => src.value, samples: SAMPLES.map(s => s.text), accepts: t => /^apm /m.test(t), load: (t, n) => setText(t, n) });

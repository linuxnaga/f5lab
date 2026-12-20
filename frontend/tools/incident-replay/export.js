/* ---------- 3. A replay as one file ----------
 * Everything the file will hold goes through the sanitizer first: config lines, log lines, packet
 * labels, decisions. On top of what the sanitizer knows, the names of boxes and people in the log,
 * URL paths that the config does not mention, file names, dates (if asked) and words the person
 * lists are replaced. Only the objects and log lines of this one replay are in the file.
 */
function reelStrings(R, f) {
  const S = (o, k) => { if (typeof o[k] === 'string') o[k] = f(o[k], k); };
  for (const k of ['title', 'summary']) S(R, k); R.subs.forEach((_, i) => S(R.subs, i)); R.notes.forEach((_, i) => S(R.notes, i)); for (const x of R.frames) { S(x, 'title'); S(x, 'detail'); } for (const x of R.packets) { S(x, 'label'); S(x, 'note'); } for (const x of R.logs) { S(x, 'text'); S(x, 'host'); S(x, 'proc'); }
  for (const c of R.cfgs) { S(c, 'label'); c.notes.forEach((_, i) => S(c.notes, i)); for (const o of c.objects) { S(o, 'key'); for (const l of o.lines) S(l, 1); } } for (const d of R.dec) { S(d, 'text'); for (const r of d.refs) S(r, 'key'); } return R;
}
const wordRe = l => new RegExp(`(?<![\\w-])(${[...l].sort((a, b) => b.length - a.length).map(reLit).join('|')})(?![\\w-])`, 'gi');
function anonymize(R0, D, o = {}) {
  const R = structuredClone(R0), strings = []; let snap = 0; const files = [];
  for (const c of R.cfgs) { if (c.source === 'snapshot') { snap++; files.push([c.label, `config snapshot ${snap}`]); } } const labels = new Map(); R0.cfgs.forEach((c, i) => { const k = R0.cfgs.slice(0, i + 1).filter(x => x.source === 'snapshot').length || 1; labels.set(c.label, c.source === 'snapshot' ? `Config snapshot ${k}` : `Config snapshot ${k}, with a change from the audit log`); });
  for (const s of D.snaps || []) if (!files.some(([a]) => a === s.name)) files.push([s.name, 'a config']); for (const s of D.logs || []) files.push([s.name, 'a log']);
  reelStrings(R, s => { strings.push(s); return s; });
  const cfg = (D.snaps || []).map((s, i) => ({ name: `c${i}`, text: s.text })), key = o.key, out = SAN.sanitize([...cfg, ...strings.map((text, i) => ({ name: String(i), text }))], { key }), S = out.S;
  // Boxes, people, paths, file names, own words.
  const logs = readLogs(D.logs || [], {}).events, boxes = new Map(), people = new Map(), words = new Map();
  for (const e of logs) { if (e.host && !LTM.parseIp(e.host) && !/^localhost$/i.test(e.host) && !boxes.has(e.host.toLowerCase())) boxes.set(e.host.toLowerCase(), `box${boxes.size + 1}`); const u = e.user || (/\buser[ =](\S+)/.exec(e.kind === 'config' ? e.text : '') || [])[1]; if (u && !/^(admin|root|system|unknown|-)$/i.test(u) && !people.has(u.toLowerCase())) people.set(u.toLowerCase(), `person${people.size + 1}`); }
  for (const s of D.snaps || []) { const h = (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(s.text) || [])[1]; if (h) { const x = h.split('.')[0].toLowerCase(); if (!boxes.has(x)) boxes.set(x, `box${boxes.size + 1}`); } }
  for (const x of o.words || []) if (x.length > 1 && !words.has(x.toLowerCase())) words.set(x.toLowerCase(), `word${words.size + 1}`);
  // Path segments, from requests and from quoted paths in the config lines shown, get one stand-in everywhere. Words every site has stay.
  const PLAIN = /^(api|admin|login|logout|auth|index|images|img|static|assets|css|js|fonts|health|status|home|search|users?|common|v\d+|[\d.]{1,2})$/i, seg = new Map(), take = p => { for (const x of String(p).replace(/\?.*$/, '').split('/')) { const b = x.replace(/\.[a-z0-9]{1,5}$/i, ''); if (b.length > 2 && !/[*%]/.test(b) && !PLAIN.test(b) && !seg.has(b.toLowerCase())) seg.set(b.toLowerCase(), `path${seg.size + 1}`); } };
  for (const c of D.pcap ? D.pcap.list : []) for (const h of c.http) take(h.path); for (const e of logs) if (e.kind === 'waf') take(e.uri); for (const c of R0.cfgs) for (const ob of c.objects) if (/^ltm (rule|policy|monitor)/.test(ob.key)) for (const [, l] of ob.lines) for (const m of l.matchAll(/["{ ](\/(?!Common\/)[\w./*-]{3,})(?=["} ?]|$)/g)) if (!/^\s*(pool|rule|monitor|defaults-from)\b/.test(l)) take(m[1]);
  const pRe = seg.size ? new RegExp(`(?<=/)(${[...seg.keys()].sort((a, b) => b.length - a.length).map(reLit).join('|')})(?![\\w-])`, 'gi') : null;
  const maps = [boxes, people, words].filter(m => m.size).map(m => [wordRe(m.keys()), m]), fRe = files.filter(([a]) => a.length > 3).map(([a, b]) => [new RegExp(`(?<![\\w.-])${reLit(a)}(?![\\w-])`, 'g'), b, a])
    .sort((a, b) => b[2].length - a[2].length);
  // Own words go first, on the original text, so that a word inside a longer name is still found afterwards.
  let i = cfg.length; reelStrings(R, (s, k) => { let t = out.files[i++].text; if (pRe) t = t.replace(pRe, m => seg.get(m.toLowerCase())); for (const [re, m] of maps) t = t.replace(re, x => m.get(x.toLowerCase())); for (const x of words.keys()) t = t.replace(new RegExp(reLit(x), 'gi'), words.get(x)); if (k === 'label' && labels.has(s)) t = labels.get(s); return t; });
  const orig = []; reelStrings(structuredClone(R0), s => { orig.push(s); return s; }); let j = 0; reelStrings(R, (t, k) => { const s = orig[j++]; if (k === 'label' && labels.has(s)) return labels.get(s); for (const [re, b, a] of fRe) if (s.includes(a)) t = t.replace(re, b); if (s.includes(".conf") || s.includes('.ucs')) for (const [a, b] of labels) if (s.includes(a)) t = t.split(a).join(b); return t; });
  if (!o.date) { R.epoch = 0; reelStrings(R, t => t.replace(/\b(19|20)\d{2}[-/](0[1-9]|1[0-2])[-/]([0-2]\d|3[01])(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?/g, 'DATE').replace(/\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d{2}:\d{2}:\d{2}(?: \d{4})?/g, 'DATE')); }
  if (o.title) R.title = o.title; if (o.note) R.notes.unshift(o.note);
  // What the sanitizer itself would still complain about in the result, and any replaced word that is left.
  const done = []; reelStrings(R, t => { done.push(t); return t; }); const left = SAN.residue(done.map((text, k) => ({ name: String(k), text })), S).map(x => ({ title: x.title, text: x.text })); const own = [...boxes.keys(), ...people.keys(), ...words.keys()].filter(x => x.length > 2); if (own.length) { const re = wordRe(own); for (const t of done) { const m = re.exec(t); re.lastIndex = 0; if (m) left.push({ title: `"${m[0]}" is still there`, text: t.slice(0, 160) }); } }
  return { reel: R, left: [...new Map(left.map(x => [x.title + x.text, x])).values()], replaced: { addresses: S.maps.ip.size, names: S.maps.name.size, domains: S.maps.domain.size, boxes: boxes.size, people: people.size, paths: seg.size, words: words.size, secrets: S.counts.secret } };
}
// One HTML file that plays the replay. It can load nothing and send nothing.
function replayHtml(R, js, css, clean) {
  const data = JSON.stringify(R).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`), h = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  return `<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; form-action 'none'; base-uri 'none'">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<meta name="robots" content="noindex">\n<title>${h(R.title)}</title>\n<style>:root{color-scheme:dark}body{margin:0;background:#0b0d10;padding:20px;max-width:1500px;margin:0 auto}footer{margin-top:20px;color:#a0a9b6;font:13px system-ui,sans-serif}\n${css}</style>\n</head>\n<body>\n<main id="replay"></main>\n<footer>Made with the F5 Toolkit. ${clean ? 'Names, addresses and secrets in this file were replaced before it was made.' : 'This file holds real names and addresses.'} It works without a network.</footer>\n<script type="application/json" id="reel">${data}<\/script>\n<script>${js.replace(/<\/(script)/gi, '<\\/$1')}\nREPLAY.mount(document.getElementById('replay'), JSON.parse(document.getElementById('reel').textContent));<\/script>\n</body>\n</html>\n`;
}

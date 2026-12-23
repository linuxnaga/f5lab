/* ---------- ASM / Advanced WAF violation logs: false positives, attacks, and the narrowest exceptions ----------
 * Reads the key-value ("Reporting Server"), ArcSight CEF and CSV-with-a-header formats of a remote logging profile.
 * Requests that trip the same check in the same place form a group. A group is judged from what the log shows, with
 * the reasons listed; only the person decides. Exceptions are written as the "modifications" that BIG-IP's own
 * Policy Builder exports, for one check in one place. Nothing here ever switches a check off for the whole policy.
 */
const norm = s => String(s).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
const VIOL_ID = new Map(Object.entries(VIOL).flatMap(([id, t]) => [[norm(t), id], [norm(id), id]]));
const none = v => { v = String(v ?? '').trim(); return !v || /^(n\/a|none|-)$/i.test(v) ? '' : v; };
const pct = s => String(s).replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
const url = s => pct(String(s).replace(/\+/g, ' '));
const b64 = s => { try { return atob(String(s).replace(/[^A-Za-z0-9+/=]/g, '')); } catch { return ''; } };
const SECRET = /pass(word|wd|phrase)?|pwd|secret|token|otp|\bpin\b|ssn|card|cvv|cvc|api.?key|session|auth/i;
const list = (s, n) => { s = none(s); if (!s) return []; const p = s.split(',').map(x => x.trim()).filter(Boolean); return n && p.length !== n ? n === 1 ? [s] : [] : p; };

/* The three formats -> one record of named fields each */
function kvRecord(s) {
  const o = {}, re = /([a-z_]{2,40})="/gi, end = /"(?=\s*(?:,|$))/g; let m;
  while ((m = re.exec(s))) {
    let a = re.lastIndex, e = -1; end.lastIndex = a; let q;
    while ((q = end.exec(s))) { if (/^"\s*(?:,\s*[a-z_]{2,40}="|,?\s*$)/i.test(s.slice(q.index, q.index + 60)) || q.index + 60 > s.length) { e = q.index; break; } }
    if (e < 0) { o[m[1].toLowerCase()] = s.slice(a); break; }
    o[m[1].toLowerCase()] = s.slice(a, e); re.lastIndex = e + 1;
  }
  return o;
}
const CEF_KEYS = 'dvchost|dvc|cs[1-6]Label|cs[1-6]|cn[1-3]Label|cn[1-3]|deviceCustomDate1Label|deviceCustomDate1|externalId|act|src|spt|dst|dpt|requestMethod|request|app|rt|deviceExternalId|c6a[1-4]Label|c6a[1-4]|msg|suid|suser|cat';
function cefRecord(s) {
  const h = []; let i = 0, cur = ''; for (; i < s.length && h.length < 7; i++) { if (s[i] === '\\' && i + 1 < s.length) cur += s[++i]; else if (s[i] === '|') { h.push(cur); cur = ''; } else cur += s[i]; }
  if (h.length < 7) return null;
  const x = s.slice(i), re = new RegExp(`(?:^|\\s)(${CEF_KEYS})=`, 'g'), at = []; let m;
  while ((m = re.exec(x))) { at.push([m[1], m.index, re.lastIndex]); if (m[1] === 'cs3') break; }
  const f = {}; at.forEach(([k, , b], j) => { f[k] = x.slice(b, j + 1 < at.length ? at[j + 1][1] : x.length).trim().replace(/\\([=|\\])/g, '$1'); });
  const o = {}; for (const k of Object.keys(f)) if (/Label$/.test(k)) o[f[k]] = f[k.slice(0, -5)] || '';
  if (f.cs3 && !o.full_request) o.full_request = f.cs3;
  const sig = /^\d{6,}$/.test(h[4]);
  return { policy_name: o.policy_name, vs_name: o.http_class_name, support_id: f.externalId, request_status: f.act, response_code: o.response_code, ip_client: f.src, method: f.requestMethod, protocol: f.app, date_time: f.rt, uri: f.request, request: o.full_request, geo_location: o.geo_location, ip_address_intelligence: o.ip_address_intelligence, x_forwarded_for_header_value: o.x_forwarded_for_header_value, attack_type: o.attack_type, username: f.suser, violation_rating: o.violation_rating, threat_campaign_names: o.threat_campaign_names, sig_ids: sig ? h[4] : '', sig_names: sig ? h[5] : '', violations: sig ? 'Attack signature detected' : /^successful request$/i.test(h[4]) ? '' : h[5], sub_violations: o.sub_violations };
}
function csvRows(t) { const rows = []; let r = [], c = '', q = false; for (let i = 0; i < t.length; i++) { const x = t[i]; if (q) { if (x === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += x; } else if (x === '"') q = true; else if (x === ',') { r.push(c); c = ''; } else if (x === '\n') { r.push(c); rows.push(r); r = []; c = ''; } else if (x !== '\r') c += x; } if (c || r.length) { r.push(c); rows.push(r); } return rows; }
function records(text) {
  const t = String(text).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''), out = []; let skipped = 0;
  const first = t.slice(0, 4000).split('\n')[0];
  if (/(^|,)"?ip_client"?(,|$)/i.test(first)) { const [head, ...rows] = csvRows(t), k = head.map(x => x.trim().toLowerCase()); for (const r of rows) if (r.length > 1) out.push(Object.fromEntries(k.map((n, i) => [n, r[i] || '']))); return { out, skipped }; }
  let cur = '', cef = false;
  const flush = () => { if (!cur) return; const r = cef ? cefRecord(cur.slice(cur.indexOf('CEF:'))) : kvRecord(cur); if (r && (r.ip_client !== undefined || r.violations !== undefined || r.support_id !== undefined)) out.push(r); else skipped++; cur = ''; };
  for (const l of t.split('\n')) {                            // F5's documents wrap a record over lines: put it together again
    if (!l.trim()) continue;
    const isCef = /CEF:\d{1,2}\|F5\|/.test(l), isKv = /[a-z_]{2,40}="/i.test(l), open = !!cur && !cef && !/"$/.test(cur), top = /^\s*(?:<\d{1,3}>|[A-Z][a-z]{2}\s{1,2}\d{1,2} \d\d:)/.test(l);
    if (isCef || isKv && (/ASM:|unit_hostname="/.test(l) || !open)) { flush(); cur = l.trimEnd(); cef = isCef; }
    else if (cur && (open || cef) && !top) cur += ` ${l.trim()}`;
    else if (!/^\s*<\d{1,3}>\w{3}\s{1,2}\d{1,2} [\d:]{8} \S{1,255}\s*$/.test(l)) { flush(); skipped++; }
  }
  flush(); return { out, skipped };
}

/* Violation details: which signature matched where */
function details(x) {
  const out = []; if (!x || !/<violation>/.test(x)) return out;
  const tag = (s, t) => { const a = s.indexOf(`<${t}>`), b = a < 0 ? -1 : s.indexOf(`</${t}>`, a); return b < 0 ? '' : s.slice(a + t.length + 2, b).trim(); }, each = (s, t) => { const l = []; let p = 0; for (;;) { const a = s.indexOf(`<${t}>`, p), b = a < 0 ? -1 : s.indexOf(`</${t}>`, a); if (b < 0) return l; l.push(s.slice(a + t.length + 2, b)); p = b; } };
  const word = s => { const d = /^[A-Za-z0-9+/]+={0,2}$/.test(s) && s.length % 4 === 0 ? b64(s) : ''; return d && /^[\x20-\x7e]+$/.test(d) ? d : s; };
  for (const v of each(x, 'violation')) {
    const viol = tag(v, 'viol_name'), ctx = tag(v, 'context'), pd = tag(v, 'parameter_data') || v, name = tag(pd, 'name') || tag(v, 'parameter_name'), hd = tag(v, 'header_name'), ck = tag(v, 'cookie_name'), place = ctx === 'parameter' || name ? { in: 'param', name: word(name) } : hd || ctx === 'header' ? { in: 'header', name: word(hd) } : ck || ctx === 'cookie' ? { in: 'cookie', name: word(ck) } : null;
    const S = each(v, 'sig_data'); if (!S.length) out.push({ viol, sig: '', place, match: '' });
    for (const s of S) {
      const kw = tag(s, 'kw_data'), buf = b64(tag(kw, 'buffer')), off = +tag(kw, 'offset') || 0, len = +tag(kw, 'length') || 0; let p = place && place.name ? place : null;
      if (!p && buf) {                                         // the buffer is the request text around the match: read back to its name
        const before = buf.slice(0, off + 1), line = before.slice(before.lastIndexOf('\n') + 1), h = /^([A-Za-z][\w-]{1,60}):/.exec(line) || /^([A-Za-z][\w-]{1,60}): /.exec(buf.slice(buf.lastIndexOf('\n', off) + 1)), a = /(?:^|[?&])([\w.[\]-]{1,120})=[^&]*$/.exec(line);
        p = h && !/^https?$/i.test(h[1]) ? { in: /^cookie$/i.test(h[1]) ? 'cookie' : 'header', name: /^cookie$/i.test(h[1]) ? (/(?:^|;\s*|:\s*)([\w.-]{1,80})=[^;]*$/.exec(line) || [])[1] || '' : h[1] } : a ? { in: 'param', name: url(a[1]) } : null;
      }
      out.push({ viol: viol || 'VIOL_ATTACK_SIGNATURE', sig: tag(s, 'sig_id'), place: p, match: buf.slice(off, off + Math.min(len, 80)) });
    }
  }
  return out;
}

/* What an attack looks like. Bounded patterns: they run on text an attacker wrote. */
const PAYLOADS = [
  [/\bunion(?:[\s(+]|\/\*[^*]{0,20}\*\/){1,4}(?:(?:all|distinct)(?:[\s(+]|\/\*[^*]{0,20}\*\/){1,4})?select\b/i, 'SQL injection (UNION SELECT)'], [/['"]\s{0,4}(?:or|and)\s{1,4}['"]?\w{1,9}['"]?\s{0,4}=\s{0,4}['"]?\w/i, 'SQL injection (always-true test)'], [/;\s{0,4}(?:drop|delete|insert|update|exec)\s{1,4}\w/i, 'a second SQL statement'], [/\b(?:sleep|benchmark|extractvalue|updatexml)\s{0,2}\(|\bwaitfor\s{1,4}delay\b|\bxp_cmdshell\b|\binformation_schema\b/i, 'a database probe'],
  [/(?:\.\.[\\/]){2}|\/etc\/(?:passwd|shadow)|\bwin\.ini\b|\bphp:\/\/|\bfile:\/\/\//i, 'path traversal'], [/<script\b|\bon(?:error|load|mouseover)\s{0,4}=\s{0,4}['"(\w]|\bjavascript:\s{0,4}\w/i, 'script injection'],
  [/[;|`]\s{0,4}(?:cat|wget|curl|nc|bash|sh|whoami|powershell|ping)\s|\$\(\s{0,4}(?:cat|id|curl|wget)\b/i, 'command injection'], [/\$\{\s{0,4}(?:jndi|lower|upper|env|sys|::-)/i, 'a Log4Shell lookup'], [/java\.lang\.(?:Runtime|ProcessBuilder)|#_memberAccess|\bognl\b/i, 'Java code injection'],
];
const PROBE = /\/\.(?:env|git|aws|svn|htaccess)\b|\/wp-(?:login|admin|config)|\/phpmyadmin|\/cgi-bin\/|\/actuator\b|\/vendor\/phpunit|\/etc\/passwd|\.(?:bak|sql|old)$/i;
const SCANNER = /sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|dirbuster|gobuster|feroxbuster|wpscan|zgrab|nuclei|burp|havij|w3af/i;
const stamp = s => { s = none(s); if (!s) return NaN; const t = Date.parse(/^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d$/.test(s) ? `${s.replace(' ', 'T')}Z` : /^[A-Z][a-z]{2} \d/.test(s) ? `${s} UTC` : s); return Number.isFinite(t) ? t : NaN; };

function readEvent(r, i) {
  const raw = String(r.request || '').replace(/\\r/g, '\r').replace(/\\n/g, '\n').replace(/\\t/g, ' ').replace(/%22/g, '"').slice(0, 200000), cut = raw.search(/\r?\n\r?\n/), head = cut < 0 ? raw : raw.slice(0, cut), body = cut < 0 ? '' : raw.slice(cut).replace(/^[\r\n]+/, ''), lines = head.split(/\r?\n/), l0 = /^([A-Z]{2,20}) (\S+)/.exec(lines[0]) || [];
  const headers = lines.slice(1).map(l => { const c = l.indexOf(':'); return c < 1 ? null : [l.slice(0, c).trim(), l.slice(c + 1).trim()]; }).filter(Boolean), hdr = n => (headers.find(h => h[0].toLowerCase() === n) || [])[1] || '';
  const target = l0[2] || none(r.uri) || '/', path = pct(target.replace(/^https?:\/\/[^/]*/i, '').split(/[?#]/)[0] || '/').slice(0, 2000), qs = none(r.query_string) || (target.includes('?') ? target.slice(target.indexOf('?') + 1) : '');
  const type = hdr('content-type').toLowerCase(), parts = (s, where) => s.split('&').filter(Boolean).slice(0, 400).map(p => { const e = p.indexOf('='); return { n: url(e < 0 ? p : p.slice(0, e)).slice(0, 200), v: e < 0 ? '' : url(p.slice(e + 1)).slice(0, 20000), where }; });
  const params = [...parts(qs, 'query'), ...(/urlencoded/.test(type) ? parts(body, 'body') : [])], ids = list(r.sig_ids), staged = list(r.staged_sig_ids);
  const nm = (s, l) => { const n = list(pct(none(s)), l.length); return l.map((id, j) => ({ id: /^\d{1,12}$/.test(id) ? id : '', name: (n[j] || '').slice(0, 200) })).filter(x => x.id); };
  const agent = hdr('user-agent').slice(0, 300), text = `${path}\n${params.map(p => `${p.n} ${p.v}`).join('\n')}\n${/urlencoded/.test(type) ? '' : pct(body).slice(0, 20000)}\n${agent}\n${pct(hdr('referer')).slice(0, 2000)}`, twice = pct(text);
  const D = details(pct(String(r.violation_details || '')).includes('<violation>') ? pct(String(r.violation_details)) : String(r.violation_details || ''));
  const viols = [...new Set([...list(r.violations).map(v => VIOL_ID.get(norm(v)) || v.slice(0, 100)), ...D.map(d => d.viol).filter(Boolean)])], rate = /^[0-5]$/.test(none(r.violation_rating)) ? +r.violation_rating : null, S = nm(r.sig_names, ids); for (const d of D) if (/^\d{1,12}$/.test(d.sig) && !S.some(s => s.id === d.sig)) S.push({ id: d.sig, name: '' });
  const ev = { i, id: none(r.support_id).slice(0, 40), at: stamp(r.date_time), ip: none(r.ip_client).slice(0, 60), xff: none(r.x_forwarded_for_header_value).split(',')[0].trim().slice(0, 60), method: (none(r.method) || l0[1] || 'GET').slice(0, 20), path, status: (none(r.request_status) || '').toLowerCase().slice(0, 20), code: none(r.response_code).slice(0, 4), rating: rate || null, viols, sub: list(r.sub_violations).map(x => (x.includes(':') ? x.slice(x.indexOf(':') + 1) : x).slice(0, 120)), sigs: S, staged: nm(r.staged_sig_names, staged), camp: list(pct(none(r.threat_campaign_names))).map(x => x.slice(0, 120)), policy: none(r.policy_name).slice(0, 200), vs: none(r.vs_name).slice(0, 200), geo: none(r.geo_location).slice(0, 60), ipi: none(r.ip_address_intelligence).slice(0, 120), user: none(r.username).slice(0, 80), agent: dropSecrets(agent), host: hdr('host').slice(0, 200), json: /json/.test(type), proto: /https/i.test(none(r.protocol)) ? 'https' : 'http', details: D,
    len: { url: path.length, qs: qs.length, body: Math.max(body.length, +hdr('content-length') || 0), all: raw.length }, bad: [...new Set([...PAYLOADS.filter(([re]) => re.test(text) || re.test(twice)).map(p => p[1]), ...(PROBE.test(path) ? [`a probe for ${path.slice(0, 60)}`] : []), ...(SCANNER.test(agent) ? [`the scanner ${SCANNER.exec(agent)[0]}`] : [])])] };
  // Values stay only for parameters that do not hold a secret; cookies and other headers are not kept at all.
  ev.params = params.map(p => ({ n: p.n, where: p.where, len: p.v.length, odd: /[^\w.@ ,:/-]/.test(p.v), chars: [...new Set(p.v.replace(/[\w.\-\s]/g, ''))].slice(0, 40).join(''), v: SECRET.test(p.n) ? '[hidden]' : dropSecrets(p.v).slice(0, 300) }));
  for (const d of D) d.match = d.place && SECRET.test(d.place.name) || d.place && d.place.in === 'cookie' ? '' : dropSecrets(d.match);
  return ev;
}
function readLog(text) {
  const { out, skipped } = records(text), E = out.slice(0, 100000).map(readEvent), ips = new Set(E.map(e => e.ip)), proxied = ips.size <= 2 && new Set(E.map(e => e.xff).filter(Boolean)).size > ips.size;
  for (const e of E) e.who = proxied && e.xff ? e.xff : e.ip || e.xff || 'unknown';
  // A client that trips many different signatures, or probes many pages, is a scanner whatever each request looks like.
  const by = new Map(); for (const e of E) { const c = by.get(e.who) || by.set(e.who, { sigs: new Set(), bad: 0, n: 0, paths: new Set() }).get(e.who); c.n++; for (const s of [...e.sigs, ...e.staged]) c.sigs.add(s.id); if (e.bad.length) { c.bad++; c.paths.add(e.path); } }
  for (const e of E) { const c = by.get(e.who); e.scan = e.who !== 'unknown' && (c.sigs.size >= 5 && c.bad >= 2 || c.bad >= 4 && c.paths.size >= 3); e.attack = [...(e.camp.length ? [`threat campaign ${e.camp[0]}`] : []), ...e.bad, ...(e.scan ? ['a client that tries many attacks'] : []), ...(e.ipi ? [`IP intelligence: ${e.ipi}`] : [])]; }
  return { events: E, skipped, cut: out.length > 100000, proxied, clients: by.size };
}

/* Groups */
const ext = p => { const f = p.slice(p.lastIndexOf('/') + 1), d = f.lastIndexOf('.'); return d < 0 || d === f.length - 1 ? 'no_ext' : f.slice(d + 1).toLowerCase().slice(0, 30); };
const shape = p => p.replace(/\/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,64})(?=\/|$)/gi, '/*');
const LEN = { VIOL_URL_LENGTH: ['url', 'checkUrlLength', 'urlLength', 'URL'], VIOL_QUERY_STRING_LENGTH: ['qs', 'checkQueryStringLength', 'queryStringLength', 'query string'], VIOL_POST_DATA_LENGTH: ['body', 'checkPostDataLength', 'postDataLength', 'body'], VIOL_REQUEST_LENGTH: ['all', 'checkRequestLength', 'requestLength', 'request'] };
const PARAM = /^VIOL_PARAMETER/, FOLLOW = /^VIOL_RATING_/, nameOf = v => Object.hasOwn(VIOL, v) ? VIOL[v] : v, sized = v => Object.hasOwn(LEN, v);
function placeOf(e, s) {
  const d = e.details.find(x => x.sig === s.id && x.place && x.place.name); if (d) return { ...d.place, match: d.match };
  const m = /\((parameter|headers?|uri|url|cookie)\)/i.exec(s.name), k = m ? m[1].toLowerCase() : '', odd = e.params.filter(p => p.odd), one = odd.length === 1 ? odd[0] : e.params.length === 1 ? e.params[0] : null;
  if (k.startsWith('header') || /^automated client access|user-agent/i.test(s.name)) return /^automated client access|user-agent/i.test(s.name) ? { in: 'header', name: 'User-Agent', guess: true } : { in: 'header', name: '' };
  if (k === 'uri' || k === 'url') return { in: 'url', name: '' }; if (k === 'cookie') return { in: 'cookie', name: '' };
  return one ? { in: 'param', name: one.n, guess: true } : { in: k ? 'param' : e.json ? 'json' : '', name: '' };
}
function findings(e) {
  const out = [], p = shape(e.path), sig = (s, staged) => { const at = e.at_ && e.at_[s.id] || placeOf(e, s); out.push({ key: `s${s.id}|${at.in}|${at.name}|${p}`, kind: 'sig', sig: s, at, path: p, staged }); };
  for (const s of e.sigs) sig(s, false); for (const s of e.staged) if (!e.sigs.some(x => x.id === s.id)) sig(s, true);
  for (const c of e.camp) out.push({ key: `c${c}`, kind: 'campaign', viol: 'VIOL_THREAT_CAMPAIGN', what: c, at: { in: '', name: '' }, path: '' });
  for (const v of e.viols) {
    if (v === 'VIOL_THREAT_CAMPAIGN' && e.camp.length || v === 'VIOL_ATTACK_SIGNATURE' && e.sigs.length || FOLLOW.test(v) && e.viols.length > 1) continue;
    const d = e.details.find(x => x.viol === v && x.place && x.place.name), at = d ? { ...d.place } : { in: '', name: '' }; let what = '', path = p;
    if (PARAM.test(v) && !at.name) { const c = v === 'VIOL_PARAMETER_VALUE_METACHAR' ? e.params.filter(q => q.odd) : e.params; at.in = 'param'; if (c.length === 1) { at.name = c[0].n; at.guess = true; } }
    if (v === 'VIOL_FILETYPE' || sized(v)) { what = ext(e.path); path = ''; } else if (v === 'VIOL_METHOD') what = e.method; else if (/^VIOL_(HTTP_PROTOCOL|EVASION)$/.test(v)) { what = e.sub[0] || ''; path = ''; }
    out.push({ key: `${v}|${what}|${at.in}|${at.name}|${path}`, kind: 'viol', viol: v, what, at, path });
  }
  return out;
}
const uniq = l => [...new Set(l)], avg = l => l.length ? l.reduce((a, b) => a + b, 0) / l.length : null, cnt = (n, w) => `${n} ${n === 1 ? w : `${w}s`}`;
// Where the log does not say which parameter matched, the requests that point to one parameter decide for the others.
function agree(E) {
  const by = new Map(); for (const e of E) for (const s of [...e.sigs, ...e.staged]) { const k = `${e.policy}|${s.id}|${shape(e.path)}`, at = placeOf(e, s); (by.get(k) || by.set(k, []).get(k)).push({ e, s, at }); }
  for (const l of by.values()) { const names = uniq(l.filter(x => x.at.in === 'param' && x.at.name).map(x => x.at.name)); if (names.length === 1) for (const x of l) if (x.at.in === 'param' && !x.at.name && x.e.params.some(p => p.n === names[0])) x.at = { in: 'param', name: names[0], guess: true }; for (const x of l) (x.e.at_ ||= {})[x.s.id] = x.at; }
}
function groupsOf(L) {
  const by = new Map(); agree(L.events);
  for (const e of L.events) { e.keys = []; for (const f of findings(e)) { const k = `${e.policy}|${f.key}`; e.keys.push(k); const g = by.get(k) || by.set(k, { id: k, policy: e.policy, ...f, staged: true, guess: false, events: [] }).get(k); if (!g.events.includes(e)) g.events.push(e); g.staged = g.staged && !!f.staged; g.guess = g.guess || !!f.at.guess; if (f.at.match && !g.at.match) g.at.match = f.at.match; if (f.sig && f.sig.name && !g.sig.name) g.sig = f.sig; } }
  const G = [...by.values()], seen = new Map(); for (const e of L.events) { const k = `${e.policy}|${shape(e.path)}`; seen.set(k, (seen.get(k) || 0) + 1); }
  G.forEach((g, i) => { g.n = i; Object.assign(g, judge(g, seen.get(`${g.policy}|${g.path}`) || 0)); g.title = g.kind === 'sig' ? g.sig.name || `Signature ${g.sig.id}` : g.kind === 'campaign' ? `Threat campaign: ${g.what}` : nameOf(g.viol); g.draft = draft(g); });
  const R = { fp: 0, look: 1, attack: 2 }; return G.sort((a, b) => R[a.verdict] - R[b.verdict] || b.events.length - a.events.length || a.n - b.n);
}
function judge(g, onPage) {
  const bad = g.events.filter(e => e.attack.length), ok = g.events.filter(e => !e.attack.length), who = uniq(ok.map(e => e.who)).length, days = uniq(ok.filter(e => !Number.isNaN(e.at)).map(e => new Date(e.at).toISOString().slice(0, 10))).length, users = uniq(ok.map(e => e.user).filter(Boolean)).length, rate = avg(ok.map(e => e.rating).filter(Boolean)), why = []; let s = 0;
  const add = (n, t) => { s += n; why.push({ side: n > 0 ? 'fp' : n < 0 ? 'attack' : '', t }); };
  if (ok.length) {
    if (who >= 3) add(who >= 10 ? 3 : who >= 5 ? 2 : 1, `${who} different clients trip it, without anything else suspicious`); else add(0, `Only ${cnt(who, 'client')} without other signs of an attack`);
    if (users) add(users >= 2 ? 2 : 1, `${cnt(users, 'signed-in user')} among them`);
    if (rate !== null) { if (rate <= 2) add(2, `BIG-IP rates these requests ${rate.toFixed(1)} of 5: likely a false positive`); else if (rate >= 4) add(-2, `BIG-IP rates these requests ${rate.toFixed(1)} of 5: likely a threat`); else add(0, `BIG-IP rates these requests ${rate.toFixed(1)} of 5: needs a look`); }
    if (days >= 2 && who >= 2) add(1, `Spread over ${days} days`);
    if (g.path && who >= 3 && onPage >= 5 && ok.length / onPage >= .5) add(2, `${Math.round(ok.length / onPage * 100)}% of the ${onPage} logged requests to this page trip it`);
  }
  if (bad.length) { const c = new Map(); for (const e of bad) for (const a of e.attack) c.set(a, (c.get(a) || 0) + 1); why.unshift({ side: 'attack', t: `${bad.length} of ${cnt(g.events.length, 'request')} from ${cnt(uniq(bad.map(e => e.who)).length, 'client')} ${bad.length === 1 ? 'looks' : 'look'} like an attack: ${[...c].sort((a, b) => b[1] - a[1]).slice(0, 3).map(x => x[0]).join(', ')}` }); }
  const verdict = g.kind === 'campaign' || bad.length && !ok.length ? 'attack' : bad.length ? s >= 3 ? 'look' : bad.length >= ok.length ? 'attack' : 'look' : s >= 3 ? 'fp' : s <= -2 ? 'attack' : 'look';
  return { verdict, why, bad: bad.length, ok: ok.length, clients: uniq(g.events.map(e => e.who)).length, score: s, mixed: bad.length > 0 && ok.length > 0, rating: avg(g.events.map(e => e.rating).filter(Boolean)), first: Math.min(...g.events.map(e => e.at).filter(x => !Number.isNaN(x))), last: Math.max(...g.events.map(e => e.at).filter(x => !Number.isNaN(x))) };
}

/* The narrowest exception BIG-IP has for a group: { mods, how, scope } or { none: why there is none } */
const hex = c => `0x${c.charCodeAt(0).toString(16).padStart(2, '0')}`;
function draft(g) {
  const legit = g.events.filter(e => !e.attack.length), E = legit.length ? legit : g.events, wild = g.path.includes('*'), protos = uniq(E.map(e => e.proto)), proto = protos.length === 1 ? protos[0] : 'https', U = { name: g.path, method: '*', protocol: proto, type: wild ? 'wildcard' : 'explicit' }, page = wild ? `pages like ${g.path}` : g.path;
  const mod = (entityType, entity, entityChanges, description) => ({ action: 'update-append', entityType, entity, entityChanges, description }), many = protos.length > 1 ? ' The log has this page over HTTP and HTTPS: add a second one for the other.' : '';
  const urlOf = extra => mod('url', { name: g.path, method: '*', protocol: proto }, { type: U.type, ...(wild ? { wildcardIncludesSlash: false } : {}), performStaging: false, isAllowed: true, ...extra }, '');
  const paramOf = extra => mod('parameter', { name: g.at.name, level: 'url', url: U }, { type: 'explicit', performStaging: false, ...extra }, '');
  const done = (m, d, scope, how, wide) => ({ mods: [{ ...m, description: d }], scope: scope + many, how, wide: !!wide });
  if (g.kind === 'campaign') return { none: 'A threat campaign is a known attack. There is nothing to except: keep it blocking.' };
  if (g.kind === 'sig') {
    const o = { signatureOverrides: [{ signatureId: +g.sig.id, enabled: false }] }, n = `signature ${g.sig.id}`, x = g.at;
    if (x.in === 'param' && x.name) return done(paramOf({ ...o, attackSignaturesCheck: true }), `False positive: ${n} on parameter ${x.name} of ${g.path}`, `Only ${n}, only in parameter ${x.name}, only on ${page}. Every other signature still checks it.`, 'Security > Application Security > Parameters > the parameter > Attack Signatures');
    if (x.in === 'header' && x.name) return done(mod('header', { name: x.name }, { type: 'explicit', checkSignatures: true, ...o }, ''), `False positive: ${n} in header ${x.name}`, `Only ${n}, only in the ${x.name} header, on every page: BIG-IP has no header exception per page.`, 'Security > Application Security > Headers > HTTP Headers > Attack Signatures', true);
    if (x.in === 'cookie' && x.name) return done(mod('cookie', { name: x.name }, { type: 'explicit', attackSignaturesCheck: true, ...o }, ''), `False positive: ${n} in cookie ${x.name}`, `Only ${n}, only in the cookie ${x.name}.`, 'Security > Application Security > Headers > Cookies > Attack Signatures');
    if (x.in === 'url') return done(urlOf({ attackSignaturesCheck: true, ...o }), `False positive: ${n} on ${g.path}`, `Only ${n}, only in the URL of ${page}.`, 'Security > Application Security > URLs > the URL > Attack Signatures');
    if (x.in === 'json') return { none: 'The match is in a JSON body. Add the override to the JSON profile this URL uses, under Attack Signatures, for this signature only.' };
    return { none: 'The log does not say in which parameter or header the signature matched. Add violation_details to the logging profile, or open one request on the BIG-IP by its support ID: an exception made without that would be too wide.' };
  }
  const v = g.viol, w = g.what;
  if (v === 'VIOL_FILETYPE') return w === 'no_ext' || !/^[\w-]{1,20}$/.test(w) ? { none: 'Allow this file type by hand: its name is unusual.' } : done(mod('filetype', { name: w }, { type: 'explicit', allowed: true, performStaging: false }, ''), `Allow file type ${w}`, `Allows files that end in .${w}. The other file types stay as they are.`, 'Security > Application Security > File Types > Allowed File Types');
  if (v === 'VIOL_URL') return done(urlOf({}), `Allow ${g.path}`, `Allows ${page} only.`, 'Security > Application Security > URLs > Allowed URLs');
  if (v === 'VIOL_METHOD') return done(urlOf({ methodsOverrideOnUrlCheck: true, methodOverrides: [{ method: w, allowed: true }] }), `Allow ${w} on ${g.path}`, `Allows ${w} on ${page} only. It stays illegal everywhere else.`, 'Security > Application Security > URLs > the URL > Methods Enforcement');
  if (sized(v)) { const [k, check, field, label] = LEN[v], max = Math.max(...E.map(e => e.len[k])), to = Math.ceil(max * 1.2 / 64) * 64; return done(mod('filetype', { name: w }, { type: 'explicit', allowed: true, [check]: true, [field]: to }, ''), `Longest ${label} seen for ${w}: ${max}`, `Raises the ${label} limit of file type ${w} to ${to} bytes. The longest legitimate one in this log is ${max}. BIG-IP sets this limit per file type, not per page.`, 'Security > Application Security > File Types > Allowed File Types', true); }
  if (PARAM.test(v)) {
    if (!g.at.name) return { none: 'The log does not say which parameter it was. Add violation_details to the logging profile, or look one request up by its support ID.' };
    const P = E.map(e => e.params.find(p => p.n === g.at.name)).filter(Boolean), s = `, only in parameter ${g.at.name}, only on ${page}.`, gui = 'Security > Application Security > Parameters > the parameter';
    if (v === 'VIOL_PARAMETER') return done(paramOf({}), `Allow parameter ${g.at.name} on ${g.path}`, `Allows the parameter ${g.at.name} on ${page} only.`, gui);
    if (v === 'VIOL_PARAMETER_VALUE_LENGTH' && P.length) { const max = Math.max(...P.map(p => p.len)), to = Math.ceil(max * 1.2 / 16) * 16; return done(paramOf({ valueType: 'user-input', checkMaxValueLength: true, maximumLength: to }), `Longest legitimate value of ${g.at.name}: ${max}`, `Raises the length limit to ${to}${s} The longest legitimate value here has ${max}.`, gui); }
    if (v === 'VIOL_PARAMETER_VALUE_METACHAR' && P.length) { const all = P.reduce((a, p) => a.filter(c => p.chars.includes(c)), [...P[0].chars]).filter(c => c.charCodeAt(0) < 128); return all.length && all.length <= 2 ? done(paramOf({ metacharsOnParameterValueCheck: true, valueMetacharOverrides: all.map(c => ({ metachar: hex(c), isAllowed: true })) }), `Allow ${all.map(hex).join(' and ')} in ${g.at.name}`, `Allows ${all.map(c => `${c} (${hex(c)})`).join(' and ')}${s}`, `${gui} > Value Meta Characters`) : { none: `The values hold ${all.length ? `several special characters (${all.slice(0, 8).join(' ')})` : 'different special characters'}, and the log does not say which one is illegal. Look one request up by its support ID and allow only that character on parameter ${g.at.name}.` }; }
    if (v === 'VIOL_PARAMETER_EMPTY_VALUE') return done(paramOf({ allowEmptyValue: true }), `Allow an empty ${g.at.name}`, `Allows an empty value${s}`, gui);
    if (v === 'VIOL_PARAMETER_REPEATED') return done(paramOf({ allowRepeatedParameterName: true }), `Allow ${g.at.name} more than once`, `Allows the name more than once${s}`, gui);
    return { none: `Correct the definition of parameter ${g.at.name} on ${page}: this violation means the value does not fit its data type or list.` };
  }
  if (/^VIOL_(HTTP_PROTOCOL|EVASION)$/.test(v)) return { none: `${w ? `The check is "${w}". ` : ''}BIG-IP switches this check on or off for the whole policy, not for one page. Correct the client if you can.` };
  if (FOLLOW.test(v)) return { none: 'This violation only repeats the rating of the request. Handle the check that caused the rating.' };
  if (/COOKIE/.test(v)) return { none: 'Find out which cookie it is by the support ID, then change only that cookie from Enforced to Allowed.' };
  if (/IP|GEOLOCATION/.test(v)) return { none: 'If the client is known, add its own address as an IP address exception. Do not switch the check off.' };
  return { none: 'There is no exception this page can write safely for this violation. Look one request up by its support ID.' };
}
/* What a set of accepted exceptions does to the requests in this log. */
function effect(L, G, chosen) {
  const on = new Set(chosen), hits = L.events.filter(e => e.keys.length), free = hits.filter(e => e.keys.every(k => on.has(k)));
  return { hits: hits.length, blocked: hits.filter(e => e.status === 'blocked').length, freed: free.length, freedBlocked: free.filter(e => e.status === 'blocked').length, freedBad: free.filter(e => e.attack.length), left: hits.length - free.length };
}
// One "modifications" list per policy; two exceptions for one entity become one entry.
function modifications(G, chosen) {
  const by = new Map();
  for (const g of G) if (chosen.includes(g.id) && g.draft.mods) for (const m of g.draft.mods) {
    const l = by.get(g.policy) || by.set(g.policy, []).get(g.policy), same = l.find(x => x.entityType === m.entityType && JSON.stringify(x.entity) === JSON.stringify(m.entity));
    if (!same) { l.push(structuredClone(m)); continue; }
    for (const [k, v] of Object.entries(m.entityChanges)) same.entityChanges[k] = Array.isArray(v) && Array.isArray(same.entityChanges[k]) ? [...same.entityChanges[k], ...v.filter(x => !same.entityChanges[k].some(y => JSON.stringify(x) === JSON.stringify(y)))] : v;
    if (!same.description.includes(m.description)) same.description += `. ${m.description}`;
  }
  return [...by].map(([policy, modifications]) => ({ policy, modifications }));
}

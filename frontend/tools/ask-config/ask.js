/* ---------- Ask about a config ----------
 * Picks the part of a config a question is about, replaces names, addresses and secrets with the Sanitizer,
 * and puts the real names back into the answer. This page cannot reach the network (its CSP forbids it):
 * what is shown as "what will be sent" is handed to the toolkit, which sends it to your LabForge backend.
 */
const MAX_SENT = 150000;
const askKey = o => `${o.kind} ${canon(o.name)}`;
const bareOf = n => String(n || '').replace(/^\/[^/]+\//, '');
const ALWAYS = /^net (self|vlan|route|route-domain)$|^cm (device-group|traffic-group)$/;
const SKIP = /^(auth (user|password|source|remote|ldap|radius|tacacs)|sys (snmp|syslog|httpd|sshd|software|crypto|application|db|management|file ssl-key|file rule|log-config)|cli |wom |analytics |pem )/;

function virtualsOf(text) { return parseConfig(text).objects.filter(o => o.kind === 'ltm virtual' && o.name).map(o => canon(o.name)).sort((a, b) => bareOf(a).localeCompare(bareOf(b))); }
/* The objects a virtual server uses, found by following names; every network object; nothing about users or keys. */
function partOfConfig(text, vs) {
  const { objects } = parseConfig(text), usable = objects.filter(o => o.name && !SKIP.test(o.kind)), raw = o => text.slice(o.start, o.end);
  if (!vs) return usable.map(raw).join('\n');
  const by = new Map(); for (const o of usable) for (const n of new Set([canon(o.name), bareOf(o.name)])) (by.get(n) || by.set(n, []).get(n)).push(o);
  const first = usable.filter(o => o.kind === 'ltm virtual' && canon(o.name) === vs), take = new Set(first), todo = [...first];
  while (todo.length && take.size < 600) {
    const o = todo.pop();
    for (const m of raw(o).matchAll(/[\w./:%-]+/g)) for (const w of new Set([m[0], m[0].replace(/[:.]\w+$/, '')])) for (const x of by.get(w) || []) if (!take.has(x) && x.kind !== 'ltm virtual') { take.add(x); todo.push(x); }
  }
  // Other virtual servers on the same address decide what a connection reaches.
  const dest = o => (/^\s*destination\s+(\S+?)[:.][\w-]+\s*$/m.exec(raw(o)) || [])[1];
  for (const f of first) for (const o of usable) if (o.kind === 'ltm virtual' && dest(o) && dest(o) === dest(f)) take.add(o);
  for (const o of usable) if (ALWAYS.test(o.kind)) take.add(o);
  return usable.filter(o => take.has(o)).map(raw).join('\n');
}
function findingsFor(text, part) {
  if (!/^(ltm|net) /m.test(text)) return '';
  const names = new Set(parseConfig(part).objects.map(o => canon(o.name)));
  const M = LTM.buildModel(text);
  return M.issues.filter(i => i.ids.some(id => { const o = M.all.get(id); return o && names.has(canon(o.name)); })).slice(0, 40).map(i => `- ${i.sev}: ${i.title}${i.detail ? `. ${i.detail}` : ''}`).join('\n');
}
/* Everything that goes out, cleaned with one mapping so that names match between the parts. */
function prepare(text, vs, question, sanitizer) {
  const part = partOfConfig(text, vs);
  const { files, S } = sanitize([{ name: 'config', text: part }, { name: 'findings', text: findingsFor(text, part) }, { name: 'question', text: question }, { name: 'rest', text }], sanitizer ? { sanitizer } : {});
  // The whole config is read along, and dropped, so that a name from another part is replaced in the checks and the question too.
  files.pop();
  const [config, findings, asked] = files.map(f => f.text), all = `${config}\n${findings}\n${asked}`;
  const used = (...kinds) => new Set(kinds.flatMap(k => [...S.maps[k].values()]).map(v => String(v).replace(/\/\d+$/, '')).filter(v => all.includes(v))).size;
  const replaced = { name: used('name'), ip: used('ip'), domain: used('domain'), secret: (all.match(/REDACTED/g) || []).length };
  return { config, findings, question: asked, S, replaced, left: residue(files, S), objects: parseConfig(part).objects.length, tooLong: config.length + findings.length > MAX_SENT, size: config.length + findings.length + asked.length };
}
/* Puts the real names back, longest first, so that pool_12 is not read as pool_1 and a 2. */
function restore(answer, S) {
  const back = new Map();
  for (const [k, m] of Object.entries(S.maps)) for (const [a, b] of m) {
    if (String(a).startsWith('@')) continue;
    const from = String(b).replace(/\/\d+$/, ''), to = String(a).replace(/\/\d+$/, '');
    if (k !== 'label' && !back.has(from)) back.set(from, to);
  }
  if (!back.size) return answer;
  const re = new RegExp(`(?<![\\w-])(${[...back.keys()].sort((a, b) => b.length - a.length).map(reEsc).join('|')})(?![\\w-])`, 'g');
  return String(answer).replace(re, m => back.get(m));
}

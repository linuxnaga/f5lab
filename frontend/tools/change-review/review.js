/* ---------- 3. Change review ----------
 * The current config and a plan: a new config, or the tmsh commands that make the change. Commands are
 * applied to a copy of the config here, nothing is run. Config diff then says what differs, what it
 * reaches and which issues it adds or fixes; this file adds the risk of each change and an undo script.
 */
const OPS = new Set(['add', 'delete', 'modify', 'replace-all-with']);
// Settings that are a word on their own, and the word each one replaces.
const FLAGS = { disabled: 'enabled', enabled: 'disabled', 'vlans-enabled': 'vlans-disabled', 'vlans-disabled': 'vlans-enabled', 'ip-forward': '', internal: '', reject: '', 'l2-forward': '' };
const LISTS = new Set(['rules', 'profiles', 'vlans', 'persist', 'policies', 'members', 'allow-service', 'devices', 'addresses', 'ports', 'records', 'address-lists', 'port-lists', 'interfaces', 'servers', 'nodes']);
const KIND3 = /^(ltm (monitor|profile|persistence|data-group)|security firewall|sys file|gtm (wideip|pool|monitor))$/;
const QUIET = /^(save|list|show|cd|echo|set|exit|quit|bash|export)\b/;
const bareName = n => String(n || '').replace(/^\/[^/]+\//, '');

/* Splits a script into commands: comments go, lines ending in a backslash or inside braces or quotes go on. */
function commandsOf(text) {
  const out = []; let cur = '', line = 1, start = 1, depth = 0, q = '', here = '';
  const push = () => { const t = cur.trim(); if (t) out.push({ text: t, line: start }); cur = ''; depth = 0; };
  for (const raw of String(text || '').replace(/\r\n?/g, '\n').split('\n')) {
    if (here) { if (raw.trim() === here) here = ''; line++; continue; }
    if (!cur.trim()) { start = line; if (/^\s*(#|$)/.test(raw)) { line++; continue; } }
    const h = /<<-?\s*'?"?(\w+)/.exec(raw); if (h && !q) here = h[1];
    let l = raw, more = false;
    if (!q && /\\\s*$/.test(l)) { l = l.replace(/\\\s*$/, ' '); more = true; }
    for (let i = 0; i < l.length; i++) {
      const c = l[i];
      if (c === '\\') { i++; continue; }
      if (q) { if (c === q) q = ''; } else if (c === '"') q = c; else if (c === '{') depth++; else if (c === '}') depth = Math.max(0, depth - 1);
    }
    cur += (cur ? (q ? '\n' : more || depth ? '\n' : ' ') : '') + l;
    if (!more && !q && depth === 0) push();
    line++;
  }
  push();
  return out;
}
/* Words of one command. Shell quoting around tmsh's own ('"…"') is taken off; a quoted word keeps its quotes. */
function wordsOf(s) {
  const out = []; let i = 0;
  s = s.split(`'\\''`).join('\u0001').replace(/'("(?:[^"\\]|\\.)*")'/g, '$1').replace(/'([^']*)'/g, '$1').split('\u0001').join("'");
  while (i < s.length) {
    const c = s[i];
    if (/\s|;/.test(c)) { i++; continue; }
    if (c === '{' || c === '}') { out.push(c); i++; continue; }
    let j = i;
    if (c === '"') { j++; while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1; j++; }
    else while (j < s.length && !/[\s{};]/.test(s[j])) j++;
    out.push(s.slice(i, j)); i = j;
  }
  return out;
}
/* The settings of a command as [{ key, op, text }], text in tmsh's many-line layout. */
function settingsOf(w) {
  let i = 0;
  const block = (list, depth) => {                  // after "{"
    const pad = '    '.repeat(depth), out = [];
    while (i < w.length && w[i] !== '}') {
      const k = w[i++];
      if (w[i] === '{') { i++; const b = block(LISTS.has(k), depth + 1); out.push(b.length ? `${pad}${k} {\n${b.join('\n')}\n${pad}}` : `${pad}${k} { }`); }
      else if (list || k in FLAGS || w[i] === '}' || w[i] === undefined) out.push(pad + k);
      else out.push(`${pad}${k} ${w[i++]}`);
    }
    i++;
    return out;
  };
  const out = [];
  while (i < w.length) {
    const key = w[i++];
    if (key === '}') continue;
    let op = '';
    if (OPS.has(w[i]) && (w[i + 1] === '{' || w[i + 1] === undefined)) op = w[i++];
    if (w[i] === '{') { i++; const b = block(LISTS.has(key) || !!op, 2); out.push({ key, op, text: b.length ? `    ${key} {\n${b.join('\n')}\n    }` : `    ${key} { }` }); }
    else if (key in FLAGS || w[i] === undefined) out.push({ key, op, text: '    ' + key });
    else {
      let v = w[i++];
      if (key === 'monitor') { if (v === 'min') { while (i < w.length && w[i - 1] !== '}') v += ' ' + w[i++]; } else while (w[i] === 'and') { v += ` and ${w[i + 1]}`; i += 2; } }
      out.push({ key, op, text: `    ${key} ${v}`, none: v === 'none' });
    }
  }
  return out;
}
const entriesOf = text => { const r = parseConfig(`ltm x /Common/x {\n${text}\n}\n`); return r.objects.length ? r.objects[0].entries : []; };
const leaf = k => String(k || '').replace(/^\/Common\//, '');

/* Applies tmsh commands to a config. Returns the new config as text, and what could not be applied. */
function applyCommands(configText, planText) {
  const base = parseConfig(configText), objs = new Map(), notes = [], done = [];
  for (const o of base.objects) { const k = objKey(o.kind, o.name); if (!objs.has(k)) objs.set(k, { ...o }); }   // names stay as written: "security firewall global-rules" and "auth user admin" have no partition
  let folder = '/Common/';
  const note = (c, msg, sev = 'warn') => notes.push({ line: c.line, text: c.text.length > 160 ? c.text.slice(0, 157) + '…' : c.text, msg, sev });
  for (const c of commandsOf(planText)) {
    let t = c.text.replace(/^sudo\s+/, '');
    const inner = /^tmsh\s+-q?\s*-?c\s+(['"])([\s\S]*)\1$/.exec(t); if (inner) t = inner[2];
    t = t.replace(/^tmsh\s+(-q\s+)?/, '').replace(/^\//, '');
    const cd = /^cd\s+(\S+)/.exec(t); if (cd) { folder = cd[1] === '/' ? '/Common/' : cd[1].replace(/\/?$/, '/'); continue; }
    if (QUIET.test(t) || /^cat\b/.test(t)) continue;
    const w = wordsOf(t), verb = w.shift();
    if (!['create', 'modify', 'delete'].includes(verb)) { note(c, /^(load|run|mv|install|cp|rm|reboot|restart|bigstart)$/.test(verb) ? `"${verb}" is not worked out here: its effect is missing from this review` : 'not a tmsh command this page knows', 'error'); continue; }
    const two = w.slice(0, 2).join(' '), kind = KIND3.test(two) ? w.splice(0, 3).join(' ') : w.splice(0, 2).join(' ');
    let name = w.length && w[0] !== '{' ? w.shift() : '';
    if (!/^[a-z]+ [a-z0-9-]+( [a-z0-9-]+)?$/.test(kind)) { note(c, 'the object type is not clear', 'error'); continue; }
    if (name && !objs.has(objKey(kind, name)) && /^sys [a-z-]+$/.test(kind) && objs.has(kind)) { w.unshift(name); name = ''; }   // "modify sys ntp servers …"
    if (name) name = canon(name, folder);
    const key = objKey(kind, name), old = objs.get(key);
    if (verb === 'delete') { if (!old) note(c, `${kind} ${name} is not in the config, so this command would fail`, 'error'); else { objs.delete(key); done.push(key); } continue; }
    if (verb === 'create' && old) { note(c, `${kind} ${name} already exists, so this command would fail`, 'error'); continue; }
    if (verb === 'modify' && !old) { note(c, `${kind} ${name} is not in the config, so this command would fail`, 'error'); continue; }
    if (/^(ltm|gtm) rule$/.test(kind)) {
      const a = t.indexOf('{'), b = t.lastIndexOf('}');
      if (a < 0 || b < a) { note(c, 'the iRule text is missing', 'error'); continue; }
      objs.set(key, { kind, name, entries: [], raw: t.slice(a + 1, b).replace(/^\s*\n/, '').replace(/\s+$/, '') }); done.push(key); continue;
    }
    if (w[0] === '{' && w[w.length - 1] === '}') { w.shift(); w.pop(); }
    const o = { kind, name, raw: null, entries: old ? old.entries.slice() : [] };
    for (const s of settingsOf(w)) {
      const now = entriesOf(s.text), i = o.entries.findIndex(e => e.key === s.key);
      // tmsh lists settings by name, so a new one goes where it belongs.
      const place = () => { const j = o.entries.findIndex(e => e.key && e.key > s.key && !/^(and|of|min)$/.test(e.key)); return j < 0 ? o.entries.length : j; };
      if (s.key in FLAGS) { o.entries = o.entries.filter(e => e.key !== s.key && (!FLAGS[s.key] || e.key !== FLAGS[s.key])); o.entries.splice(place(), 0, ...now); continue; }
      // "monitor /a and /b" is several entries in the config; take them all out before putting in the new value.
      const cut = () => { if (i < 0) return place(); let j = i + 1; while (j < o.entries.length && /^(and|of|min)$/.test(o.entries[j].key || '')) j++; o.entries.splice(i, j - i); return i; };
      if (s.none) { cut(); continue; }
      if (!s.op || s.op === 'replace-all-with' || i < 0 && s.op === 'add') {
        const was = i >= 0 ? o.entries[i] : null, fresh = now[0];
        // A nested block such as source-address-translation is changed setting by setting; a list is replaced.
        if (was && was.block && fresh && fresh.block && !s.op && !LISTS.has(s.key)) { const m = new Map(was.block.map(e => [e.key, e])); for (const e of fresh.block) m.set(e.key, e); o.entries[i] = { ...was, block: [...m.values()] }; }
        else o.entries.splice(cut(), 0, ...now);
        continue;
      }
      const was = i >= 0 ? o.entries[i] : null, items = (now[0] && now[0].block) || [];
      if (!was || !was.block) { note(c, `${s.key} is empty in the config, so there is nothing to ${s.op}`, 'error'); continue; }
      const block = was.block.slice(), at = k => block.findIndex(e => e.key === k || leaf(e.key) === leaf(k));
      for (const e of items) {
        const j = at(e.key);
        if (s.op === 'add') { if (j >= 0) note(c, `${s.key} already has ${e.key}`, 'error'); else block.push(e); }
        else if (j < 0) note(c, `${s.key} has no ${e.key}`, 'error');
        else if (s.op === 'delete') block.splice(j, 1);
        else { const m = new Map((block[j].block || []).map(x => [x.key, x])); for (const x of e.block || []) m.set(x.key, x); block[j] = { ...block[j], block: [...m.values()] }; }
      }
      o.entries[i] = { ...was, block };
    }
    objs.set(key, o); done.push(key);
  }
  const head = (/^#TMSH-VERSION:.*$/m.exec(configText) || [''])[0];
  return { text: (head ? head + '\n' : '') + [...objs.values()].map(o => canonLines(o).join('\n')).join('\n') + '\n', notes, done: [...new Set(done)] };
}
const looksLikeCommands = t => { const c = commandsOf(t); return c.length > 0 && c.some(x => /^(sudo\s+)?(tmsh\s+)?(-q\s+)?(create|modify|delete|cd|load|run|save|list|show|install|mv)\b/.test(x.text.replace(/^tmsh\s+-q?\s*-?c\s+['"]/, ''))); };

/* ---------- Risk ---------- */
const LEVEL = { high: 3, medium: 2, low: 1 };
const inObj = (x, k) => x ? x.obj.entries.find(e => e.key === k) : null;
const keysOf = e => e ? new Set([e.key, ...(e.vals || []), ...((e.block || []).map(b => JSON.stringify(b)))].map(String)) : new Set();
const differs = (it, k) => { const a = inObj(it.before, k), b = inObj(it.after, k); return JSON.stringify(a ? [a.vals, a.block] : 0) !== JSON.stringify(b ? [b.vals, b.block] : 0); };
const items = (x, k) => { const e = inObj(x, k); return ((e && e.block) || []).map(b => b.key); };
function riskOf(it) {
  const k = it.kind, st = it.status, why = [], hit = (level, text) => why.push({ level, text }), reach = (it.reach || []).length;
  const D2 = key => st === 'changed' && differs(it, key);
  if (st === 'removed' && reach) hit('high', `It is deleted while ${plural(reach, 'virtual server or wide IP', 'virtual servers or wide IPs')} in the current config depend on it`);
  if (k === 'ltm virtual') {
    if (st === 'removed') hit('high', 'The virtual server is deleted: clients can no longer connect');
    if (D2('destination') || D2('mask') || D2('ip-protocol') || D2('source')) hit('high', 'It listens somewhere else, or for other clients, than before');
    if (st === 'changed' && inObj(it.after, 'disabled') && !inObj(it.before, 'disabled')) hit('high', 'It is disabled: new connections stop');
    if (D2('pool')) hit(inObj(it.after, 'pool') ? 'medium' : 'high', inObj(it.after, 'pool') ? 'Traffic goes to another pool' : 'It has no pool any more: connections are reset unless an iRule or policy picks one');
    if (D2('profiles')) hit('medium', 'Its profiles change: protocol, TLS or HTTP handling can differ. Open connections are not affected, new ones are');
    if (D2('rules') || D2('policies')) hit('medium', 'Other iRules or policies run on its traffic');
    if (D2('source-address-translation')) hit('high', 'Servers see another source address: replies can take another way, and logs and access lists on the servers change');
    if (D2('persist')) hit('medium', 'Persistence changes: users can land on another server and lose their session');
    if (D2('vlans') || D2('vlans-enabled') || D2('vlans-disabled')) hit('high', 'It listens on other VLANs than before');
    if (D2('fw-enforced-policy')) hit('high', 'Another firewall policy applies');
  }
  if (k === 'ltm pool') {
    const a = items(it.before, 'members'), b = items(it.after, 'members'), gone = a.filter(x => !b.includes(x)), more = b.filter(x => !a.includes(x));
    if (st === 'changed' && a.length && !b.length) hit('high', 'The pool has no members left');
    else if (gone.length && st === 'changed') hit('medium', `${plural(gone.length, 'member')} taken out: ${gone.map(bareName).slice(0, 4).join(', ')}. Their connections end`);
    if (more.length && st === 'changed') hit('low', `${plural(more.length, 'member')} added: they take traffic as soon as the monitor marks them up`);
    if (st === 'changed' && !gone.length && !more.length && D2('members')) hit('medium', 'Settings of members change (state, ratio, priority or limit)');
    if (D2('monitor')) hit('medium', 'Another health check decides which members are up: a wrong one takes the pool down');
    if (D2('load-balancing-mode') || D2('min-active-members')) hit('medium', 'Traffic is spread in another way');
  }
  if (/^ltm monitor/.test(k) && st === 'changed') hit('medium', 'The health check changes for every pool that uses it: a wrong one takes them down together');
  if (/^ltm rule|^ltm policy/.test(k) && st === 'changed') hit('medium', 'The logic that runs on live traffic changes. A mistake shows only when a request reaches it');
  if (/^ltm profile (client|server)-ssl/.test(k) && st === 'changed') hit('medium', 'TLS settings change: old clients can fail the handshake');
  else if (/^ltm (profile|persistence)/.test(k) && st === 'changed') hit('medium', 'Every virtual server with this profile handles traffic differently');
  if (/^ltm (node|snatpool|snat|data-group|virtual-address)/.test(k) && st === 'changed') hit('medium', 'It is shared: everything that uses it changes');
  if (/^net (self|vlan|route|trunk|route-domain)/.test(k) && st !== 'added') hit('high', 'The network below the traffic changes. A mistake can cut off servers, the HA peer or your own access');
  if (/^net (self|vlan|route|trunk|route-domain)/.test(k) && st === 'added') hit('medium', 'A new network object can take over routes or addresses that are in use');
  if (/^(cm |sys (management|global-settings|db|provision))/.test(k)) hit('high', 'This touches the device itself, its cluster or your access to it');
  if (/^security /.test(k) && st !== 'added') hit('high', 'Firewall or security rules change: traffic can be blocked or let in');
  if (/^gtm /.test(k) && st !== 'added') hit('medium', 'DNS answers change, and clients keep the old ones until the TTL runs out');
  if (/^sys file ssl-(cert|key)/.test(k) && st === 'changed') hit('medium', 'Another certificate or key is served from now on');
  if (/^auth /.test(k)) hit('high', 'Who can log on, or what they may do, changes');
  for (const i of it.newIssues || []) if (i.sev !== 'info') hit(i.sev === 'error' ? 'high' : 'medium', `It brings a new ${i.sev === 'error' ? 'error' : 'warning'}: ${i.title}`);
  if (!why.length) hit('low', st === 'added' ? (reach ? 'New object' : 'New object that nothing uses yet') : st === 'renamed' ? 'Only the name changes' : st === 'removed' ? 'Nothing in this config uses it' : 'No effect on traffic that this page knows of');
  if (reach > 5) why.unshift({ level: 'medium', text: `It reaches ${reach} virtual servers or wide IPs at once` });
  const level = why.reduce((m, w) => LEVEL[w.level] > LEVEL[m] ? w.level : m, 'low');
  return { level, why: why.sort((a, b) => LEVEL[b.level] - LEVEL[a.level]) };
}

/* ---------- Scripts ---------- */
const ORDER = ['ltm virtual', 'gtm wideip', 'ltm policy', 'ltm snatpool', 'gtm pool', 'ltm pool', 'ltm persistence', 'ltm profile', 'ltm monitor', 'gtm monitor', 'ltm rule', 'ltm data-group', 'ltm node', 'security firewall policy', 'security firewall rule-list', 'security firewall', 'net route', 'net self', 'net vlan', 'sys file'];
const rank = k => { const i = ORDER.findIndex(p => k.startsWith(p)); return i < 0 ? 99 : i; };
const shq = s => /^[\w./:%@+-]+$/.test(s) ? s : `'${String(s).split("'").join(`'\\''`)}'`;
const NONE = new Set(['pool', 'persist', 'rules', 'policies', 'fallback-persistence', 'fw-enforced-policy', 'monitor', 'security-log-profiles', 'description', 'last-hop-pool', 'clone-pools', 'per-flow-request-access-policy']);
/* Commands that take a config from one side of the diff to the other. `back` goes from after to before. */
function transition(D, back) {
  const merge = [], first = [], last = [], byHand = [];
  for (const it of D.items) {
    if (it.status === 'same') continue;
    const from = back ? it.after : it.before, to = back ? it.before : it.after;
    // Files are not in a config, only their names: certificates and keys have to come back from the UCS.
    if (/^sys file /.test(it.kind)) { byHand.push(`${it.kind} ${bareName(it.name)}: ${to ? 'install the file itself, from the UCS or your copy' : 'delete it if nothing uses it'}`); continue; }
    // The object exactly as it stands in the config it comes from, so that escapes and secrets stay as they are.
    if (to) merge.push((back ? D.A : D.B).text.slice(to.obj.start, to.obj.end).trimEnd());
    if (from && (!to || from.key !== to.key)) last.push([from.kind, from.name]);
    if (!from || !to || from.key !== to.key) continue;
    // Merging sets what the file has. What is only on this side has to be taken away as well; a word such as
    // "disabled" goes by setting its opposite, which a config leaves out when it is the default.
    for (const e of from.obj.entries) if (FLAGS[e.key] && !inObj(to, e.key) && !inObj(to, FLAGS[e.key])) first.push(`tmsh modify ${from.kind} ${shq(from.name)} ${FLAGS[e.key]}`);
    for (const e of from.obj.entries) {
      if (!e.key || VOLATILE.has(e.key) || e.key in FLAGS || /^(and|min|of)$/.test(e.key)) continue;
      const other = inObj(to, e.key), where = `${from.kind} ${shq(from.name)}`;
      if (!other) { if (NONE.has(e.key)) first.push(`tmsh modify ${where} ${e.key} none`); else byHand.push(`${from.kind} ${bareName(from.name)}: ${e.key} ${(e.vals || []).join(' ')}`.trim()); continue; }
      if (!LISTS.has(e.key) || !e.block || !other.block) continue;
      const extra = e.block.map(b => b.key).filter(k => k && !other.block.some(b => b.key === k));
      if (!extra.length) continue;
      if (/^(members|profiles)$/.test(e.key)) last.unshift([`${where} ${e.key} delete`, extra]);
      else first.push(`tmsh modify ${where} ${e.key} ${other.block.length ? `{ ${other.block.map(b => shq(b.key)).join(' ')} }` : 'none'}`);
    }
  }
  const dels = last.filter(x => Array.isArray(x[1])).map(([w, k]) => `tmsh modify ${w} { ${k.map(shq).join(' ')} }`);
  const gone = last.filter(x => !Array.isArray(x[1])).sort((a, b) => rank(a[0]) - rank(b[0])).map(([k, n]) => `tmsh delete ${k}${n ? ' ' + shq(n) : ''}`);
  return { merge, first, last: [...dels, ...gone], byHand: [...new Set(byHand)] };
}
function scriptOf(T, what, meta = {}) {
  const date = meta.date || new Date().toISOString().slice(0, 10), tag = /undo/i.test(what) ? 'undo' : 'change', file = `/var/tmp/f5-toolkit-${tag}-${date}.conf`, mark = 'F5_TOOLKIT_END';
  return `#!/bin/bash\n# ${what}${meta.host ? ` for ${meta.host}` : ''}, made by the F5 toolkit on ${date}.\n# Read every line before you run it, and try it on a test system first.${meta.ha ? '\n# Run it on the active unit, then sync the device group.' : ''}\nset -e\n\ntmsh save sys ucs pre-${tag}-${date}.ucs\n`
    + (T.merge.length ? `\n# The objects as they should be. "verify" checks the file and changes nothing.\ncat > ${file} <<'${mark}'\n${T.merge.join('\n')}\n${mark}\ntmsh load sys config merge file ${file} verify\n` : '')
    + (T.first.length ? `\n# Settings to take away first\n${T.first.join('\n')}\n` : '') + (T.merge.length ? `\ntmsh load sys config merge file ${file}\n` : '')
    + (T.last.length ? `\n# Then what should not be there any more\n${T.last.join('\n')}\n` : '')
    + (T.byHand.length ? `\n# Check these by hand: the script does not set them back to their default\n${T.byHand.map(x => `#   ${x}`).join('\n')}\n` : '')
    + `\ntmsh save sys config\n# If anything is still wrong: tmsh load sys ucs pre-${tag}-${date}.ucs\n`;
}

/* ---------- The review ---------- */
function reviewChange(currentText, planText, opts = {}) {
  const asCommands = opts.kind ? opts.kind === 'commands' : looksLikeCommands(planText);
  const applied = asCommands ? applyCommands(currentText, planText) : { text: planText, notes: [], done: [] };
  const D = diffConfigs(currentText, applied.text, opts), changes = D.items.filter(i => i.status !== 'same').map(it => ({ it, risk: riskOf(it) }));
  changes.sort((a, b) => LEVEL[b.risk.level] - LEVEL[a.risk.level]);
  const bad = applied.notes.filter(n => n.sev === 'error');
  let level = changes.reduce((m, c) => LEVEL[c.risk.level] > LEVEL[m] ? c.risk.level : m, 'low');
  if (bad.length) level = 'high';
  const reach = [...new Map(changes.flatMap(c => c.it.reach || []).map(r => [r.id, r])).values()];
  const text = applied.text + '\n' + currentText, ha = /^cm device-group \S+ \{[^}]*/m.test(text) && /type sync-failover/.test(text);
  const host = (/^\s*hostname\s+(\S+)/m.exec(currentText) || [])[1] || '';
  const meta = { date: opts.date, host, ha };
  return { D, changes, level, reach, notes: applied.notes, asCommands, after: applied.text, ha, host, partial: !asCommands && D.counts.removed > 3 && D.counts.removed > D.counts.same,
    undo: changes.length ? scriptOf(transition(D, true), 'Undo script', meta) : '', apply: changes.length && !asCommands ? scriptOf(transition(D, false), 'Change script', meta) : '', steps: stepsFor(changes, reach, ha, D) };
}
function stepsFor(changes, reach, ha, D) {
  const before = ['Save a UCS on every unit and copy it off the box', 'Write down the pool and virtual server status, so that you can compare: tmsh show ltm virtual; tmsh show ltm pool members'], after = [], during = [];
  if (ha) { before.push('Check that the pair is in sync before you start: tmsh show cm sync-status'); during.push('Make the change on the active unit and test it before you sync: until then the standby still has the old config'); after.push('Sync the device group, then check sync and failover status on both units'); }
  if (changes.some(c => /^(net|cm|sys management)/.test(c.it.kind))) { before.push('Have console or out-of-band access ready: this change can cut your connection'); during.push('Schedule a fallback, such as a reboot into the saved config, that you cancel when all is well'); }
  if (changes.some(c => c.it.kind === 'ltm virtual' && differs(c.it, 'persist')) || changes.some(c => /persistence/.test(c.it.kind))) before.push('Tell users that they may have to log on again');
  for (const r of reach.filter(x => x.t === 'vs').slice(0, 8)) { const v = D.B.map.get(r.key) || D.A.map.get(r.key), d = v && inObj(v, 'destination'); after.push(`Test ${bareName(r.name)}${d ? ` from a client: ${bareName(d.vals[0])}` : ''}, and look at its status: tmsh show ltm virtual ${r.name[0] === '/' ? r.name : '/Common/' + r.name}`); }
  if (reach.some(x => x.t === 'wideip')) after.push('Ask each listener for the changed names with dig, and remember that clients cache the old answer until the TTL runs out');
  after.push('Watch /var/log/ltm for a few minutes: tail -f /var/log/ltm', 'Keep the undo script at hand until the change is accepted');
  return { before, during, after };
}
const LV = { high: 'High', medium: 'Medium', low: 'Low' };
function reviewMarkdown(R, names = {}) {
  const c = R.D.counts, I = R.D.issues, li = l => l.map(x => `- [ ] ${x}`).join('\n');
  const esc2 = s => String(s).replace(/([\\`*_|<>])/g, '\\$1');
  return `# Change review${R.host ? `: ${R.host}` : ''}\n\n**Risk: ${LV[R.level]}.** ${c.changed} changed, ${c.added} added, ${c.removed} removed, ${c.renamed} renamed. Reaches ${plural(R.reach.length, 'virtual server or wide IP', 'virtual servers or wide IPs')}.\n\nCurrent config: ${names.current || 'pasted'}. Plan: ${names.plan || 'pasted'} (${R.asCommands ? 'tmsh commands' : 'a new config'}).\n`
    + (R.notes.length ? `\n## Commands to check\n\n${R.notes.map(n => `- Line ${n.line}: \`${n.text.replace(/`/g, "'").replace(/\n/g, ' ')}\`: ${esc2(n.msg)}`).join('\n')}\n` : '')
    + `\n## Changes, riskiest first\n\n${R.changes.map(({ it, risk }) => `- **${LV[risk.level]}** ${it.status} ${it.kind} \`${short(it.name || it.kind)}\`\n${risk.why.map(w => `  - ${esc2(w.text)}`).join('\n')}${(it.reach || []).length ? `\n  - Reaches: ${it.reach.map(r => esc2(r.name)).join(', ')}` : ''}`).join('\n') || 'Nothing changes.'}\n`
    + `\n## Issues\n\n${I.introduced.length ? `New:\n${I.introduced.map(i => `- ${i.sev}: ${esc2(i.title)}`).join('\n')}\n` : 'The change adds no issues that the toolkit checks for.\n'}${I.fixed.length ? `\nFixed:\n${I.fixed.map(i => `- ${i.sev}: ${esc2(i.title)}`).join('\n')}\n` : ''}`
    + `\n## Before\n\n${li(R.steps.before)}\n${R.steps.during.length ? `\n## During\n\n${li(R.steps.during)}\n` : ''}\n## After\n\n${li(R.steps.after)}\n`
    + (R.changes.length ? `\n## Diff\n\n\`\`\`diff\n${unified(R.D)}\`\`\`\n\n## Undo script\n\n\`\`\`bash\n${R.undo}\`\`\`\n` : '');
}

/* ---------- 2. iRules as decisions ----------
 * Reads the part of an iRule that is a plain decision (if, elseif, else, switch, on the host, URI,
 * method, headers and client address, ending in a pool, a redirect, a header change or a reset) and
 * turns it into an ordered list: the first entry whose conditions hold says what to do. Anything it
 * does not fully understand is refused with the line and the reason; nothing is approximated.
 */
class Stop extends Error { constructor(line, why, kind = 'stay') { super(why); this.line = line; this.why = why; this.kind = kind; } }
const MAXRULES = 120;

/* Tcl words: { t: 'brace' | 'quote' | 'bare', v, line } */
function tclCommands(src, line0 = 1, list = false) {                // list: line ends are only spaces
  const out = [], n = src.length; let i = 0, line = line0;
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; } if (/[\s;]/.test(c)) { i++; continue; }
    if (c === '\\' && src[i + 1] === '\n') { line++; i += 2; continue; }
    if (c === '#') { while (i < n && src[i] !== '\n') { if (src[i] === '\\' && src[i + 1] === '\n') { line++; i++; } i++; } continue; }
    const cmd = { line, words: [] };
    while (i < n && (list || src[i] !== '\n' && src[i] !== ';')) {
      if (src[i] === '\n') { line++; i++; continue; }
      if (/[ \t\r]/.test(src[i])) { i++; continue; } if (src[i] === '\\' && src[i + 1] === '\n') { line++; i += 2; continue; }
      const at = line, q = src[i];
      if (q === '{') { let d = 1, j = i + 1; while (j < n && d) { if (src[j] === '\\') { if (src[j + 1] === '\n') line++; j += 2; continue; } if (src[j] === '\n') line++; if (src[j] === '{') d++; else if (src[j] === '}') d--; j++; } if (d) throw new Stop(at, 'A brace is never closed.', 'broken'); cmd.words.push({ t: 'brace', v: src.slice(i + 1, j - 1), line: at }); i = j; }
      else {
        let j = q === '"' ? i + 1 : i, d = 0;
        for (; j < n; j++) { const x = src[j]; if (x === '\\') { if (src[j + 1] === '\n') line++; j++; continue; } if (x === '[') d++; else if (x === ']') { if (d) d--; } else if (!d && (q === '"' ? x === '"' : /[\s;]/.test(x))) break; if (x === '\n') line++; }
        if (q === '"' && j >= n) throw new Stop(at, 'A quote is never closed.', 'broken');
        cmd.words.push({ t: q === '"' ? 'quote' : 'bare', v: src.slice(q === '"' ? i + 1 : i, j), line: at }); i = q === '"' ? j + 1 : j;
      }
    }
    if (cmd.words.length) out.push(cmd);
  }
  return out;
}

/* What a request can be asked, as a template: a list of { lit } and { fn, name, lower } parts. */
const FN = { 'HTTP::host': 'host', 'HTTP::uri': 'uri', 'HTTP::path': 'path', 'HTTP::query': 'query', 'HTTP::method': 'method', 'IP::client_addr': 'addr', 'IP::remote_addr': 'addr' };
const ASKED = { host: 'the Host header', hostname: 'the host name', uri: 'the URI', path: 'the path', query: 'the query string', method: 'the method', addr: 'the client address', header: 'a header' };
const unesc = s => s.replace(/\\([\s\S])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t' }[c] || c));
const litOf = T => T.every(p => p.lit !== undefined) ? T.map(p => p.lit).join('') : null;
function template(w, env, line) {
  if (w.t === 'brace') return [{ lit: w.v }];
  const s = w.v, out = []; let lit = '';
  const flush = () => { if (lit) out.push({ lit: unesc(lit) }); lit = ''; };
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if (c === '\\') { lit += s.slice(i, i + 2); i += 2; }
    else if (c === '[') { let d = 1, j = i + 1; for (; j < s.length && d; j++) { if (s[j] === '\\') j++; else if (s[j] === '[') d++; else if (s[j] === ']') d--; } if (d) throw new Stop(line, 'A bracket is never closed.', 'broken'); flush(); out.push(...ask(s.slice(i + 1, j - 1), env, line)); i = j; }
    else if (c === '$') { const m = /^\$(?:\{([^}]+)\}|((?:::)?\w+(?:::\w+)*))/.exec(s.slice(i)); if (!m) { lit += c; i++; continue; } flush(); const v = m[1] || m[2]; if (!env.has(v) || !env.get(v)) throw new Stop(line, `The value of $${v} is not known from the iRule alone.`); out.push(...env.get(v)); i += m[0].length; }
    else { lit += c; i++; }
  }
  flush(); return out;
}
function ask(code, env, line) {
  const l = tclCommands(code, line); if (l.length !== 1) throw new Stop(line, `"[${code.slice(0, 60)}]" is more than a simple question.`);
  const w = l[0].words, name = w[0].v;
  if (FN[name] && w.length === 1) return [{ fn: FN[name] }];
  if (name === 'HTTP::uri' && w.length === 2 && /^-normalized$/.test(w[1].v)) throw new Stop(line, 'A normalized URI has no match in a policy.');
  if (name === 'HTTP::header' && w.length > 1) { const a = w[1].v === 'value' && w[2] ? w[2] : w.length === 2 ? w[1] : null, n = a && litOf(template(a, env, line)); if (n && /^[\w-]+$/.test(n)) return [{ fn: 'header', name: n }]; }
  if (name === 'string' && /^tolower$/.test(w[1] && w[1].v) && w.length === 3) return template(w[2], env, line).map(p => p.lit !== undefined ? { lit: p.lit.toLowerCase() } : { ...p, lower: true });
  if (name === 'getfield' && w.length === 4 && litOf(template(w[2], env, line)) === ':' && w[3].v === '1') { const t = template(w[1], env, line); if (t.length === 1 && t[0].fn === 'host') return [{ ...t[0], fn: 'hostname' }]; }
  throw new Stop(line, WHY(name) || `"${name}${w[1] ? ' ' + w[1].v.slice(0, 30) : ''}" has no match in a policy.`);
}
const WHYS = [
  [/^(table|session)$/, 'It keeps state between requests (table). Policies decide on one request at a time.'], [/^(HTTP::(collect|payload|release)|TCP::|UDP::|SSL::(collect|payload|release))/, 'It reads or changes the body of the traffic. Policies only see the request line and headers.'],
  [/^(foreach|while|for|proc|call|catch|eval|uplevel|expr|regexp|regsub|scan|split|lindex|list|format|string|substr|findstr|URI::|b64|md5|sha|clock|rand|binary)/, 'It computes a value. A policy compares values as they are.'], [/^(after|event)$/, 'It changes when code runs.'], [/^(persist|snat|snatpool|node|LB::|virtual|rateclass|clone|nexthop|forward)/, 'It steers the connection in a way this converter does not write as a policy.'],
  [/^(active_members|members|pool)$/, 'It looks at the state of a pool, which a policy cannot.'], [/^HTTP::respond$/, 'It sends a page of its own. A policy can redirect or reset, not answer.'], [/^HTTP::cookie$/, 'Cookies are not converted.'], [/^(ACCESS|ASM|BOTDEFENSE|DNS|RESOLV|SIP|WS|STREAM|COMPRESS|CACHE|CRYPTO|AES|X509|SSL|HSL|STATS|ISTATS|AUTH|XML|ONECONNECT)::/i, 'It uses a feature that only iRules reach.'], [/^(drop|discard)$/, 'It drops silently. A policy would reset, which the client notices.'], [/^(class|matchclass|findclass)$/, 'This use of a data group has no match in a policy.'], [/^HTTP::/, 'This HTTP command has no match in a policy.'],
];
const WHY = n => (WHYS.find(([re]) => re.test(n)) || [])[1] || '';

/* Conditions: a list of alternatives, each a list of tests that must all hold. */
const neg = t => ({ ...t, neg: !t.neg });
const AND = (a, b) => a.flatMap(x => b.map(y => merge(x, y)).filter(Boolean)), OR = (a, b) => [...a, ...b], NOT = d => d.reduce((acc, conj) => AND(acc, conj.map(t => [neg(t)])), [[]]);
const subj = t => `${t.fn}:${(t.name || '').toLowerCase()}`, same = (a, b) => subj(a) === subj(b) && a.op === b.op && a.ci === b.ci && a.vals.join('\0') === b.vals.join('\0');
const test1 = (t, s) => { const h = t.ci ? s.toLowerCase() : s; return t.vals.some(v0 => { const v = t.ci ? v0.toLowerCase() : v0; return t.op === 'equals' ? h === v : t.op === 'starts-with' ? h.startsWith(v) : t.op === 'ends-with' ? h.endsWith(v) : h.includes(v); }); };
// Joins two sets of tests; null when they can never hold together.
function merge(x, y) {
  const out = [...x];
  for (const t of y) {
    let skip = false;
    for (let i = 0; i < out.length; i++) {
      const o = out[i]; if (subj(o) !== subj(t) || t.op === 'exists' || o.op === 'exists' || t.fn === 'addr') { if (same(o, t)) { if (o.neg !== t.neg) return null; skip = true; } continue; }
      if (same(o, t)) { if (o.neg !== t.neg) return null; skip = true; continue; }
      // An exact value decides every other test on the same thing.
      const exact = (a, b) => a.op === 'equals' && !a.neg && (!a.ci || b.ci) ? a.vals.filter(v => test1(b, v) !== !!b.neg) : null, l = exact(o, t), r = l ? null : exact(t, o);
      if (l) { if (!l.length) return null; out[i] = { ...o, vals: l }; skip = true; } else if (r) { if (!r.length) return null; out[i] = { ...t, vals: r }; skip = true; }
    }
    if (!skip) out.push(t);
  }
  return out;
}
const OPS = { eq: 'equals', equals: 'equals', '==': 'equals', ne: '!equals', '!=': '!equals', starts_with: 'starts-with', ends_with: 'ends-with', contains: 'contains', matches_glob: 'glob', matches: 'glob' };
function compare(T, op, vals, line, ciExtra) {
  if (T.length !== 1 || !T[0].fn) throw new Stop(line, 'It compares a value put together from several parts.');
  const p = T[0], o = OPS[op]; if (!o) throw new Stop(line, op === 'matches_regex' ? 'Regular expressions have no match in a policy.' : `The operator "${op}" has no match in a policy.`);
  const n = o[0] === '!', real = n ? o.slice(1) : o, mk = (op1, vs) => [{ fn: p.fn, name: p.name, op: op1, vals: vs, ci: !!(p.lower || ciExtra), neg: false }];
  if (p.lower && vals.some(v => v !== v.toLowerCase())) throw new Stop(line, `It compares a lower-case value with "${vals.find(v => v !== v.toLowerCase())}", which can never match. Fix the iRule first.`, 'broken');
  let d;
  if (p.fn === 'addr') { if (real !== 'equals') throw new Stop(line, 'The client address is compared as text.'); d = vals.map(v => [{ fn: 'addr', op: 'equals', vals: [v], ci: false, neg: false }]); }
  else if (real === 'glob') { const by = new Map(); for (const v of vals) { const [o1, v1] = glob(v, line); if (o1 === 'any') return n ? [] : [[]]; by.set(o1, [...(by.get(o1) || []), v1]); } d = [...by].map(([o1, vs]) => mk(o1, vs)); }
  else d = [mk(real, vals)];
  return n ? NOT(d) : d;
}
function glob(v, line) {
  if (/[?[\]\\]/.test(v)) throw new Stop(line, `The pattern "${v}" uses more than stars.`);
  const s = v.replace(/\*+/g, '*'); if (s === '*') return ['any', ''];
  const a = s[0] === '*', b = s.endsWith('*'), core = s.slice(a ? 1 : 0, b ? -1 : undefined); if (core.includes('*')) throw new Stop(line, `The pattern "${v}" has a star in the middle.`);
  return [a && b ? 'contains' : a ? 'ends-with' : b ? 'starts-with' : 'equals', core];
}
function group(words, env, ctx, line) {                      // class match [X] op group
  const w = words.filter(x => x.v !== '--'); if (w.some(x => /^-/.test(x.v))) throw new Stop(line, 'It needs the matching name or value from a data group.');
  const old = w[0].v === 'matchclass', [x, op, g] = old ? w.slice(1) : w.slice(2); if (!old && w[1].v !== 'match' || w.length !== (old ? 4 : 5)) throw new Stop(line, WHY('class'));
  const T = template(x, env, line), name = canon(litOf(template(g, env, line)) || ''), d = ctx.groups && ctx.groups.get(name);
  if (!d) throw new Stop(line, `Data group ${name} is not in this config, so its entries are not known.`); if (d.external) throw new Stop(line, `Data group ${name} is a file outside the config.`);
  if (d.keys.length > 200) throw new Stop(line, `Data group ${name} has ${d.keys.length} entries. A policy with all of them would be hard to keep up to date.`);
  if (!d.keys.length) return []; if (T.length === 1 && T[0].fn === 'addr' && d.type !== 'ip') throw new Stop(line, WHY('class'));
  ctx.copied.add(name); if (T[0].fn === 'addr') return [[{ fn: 'addr', op: 'equals', vals: d.keys, ci: false, neg: false }]];
  if (d.type === 'ip') throw new Stop(line, 'It looks for text in a group of addresses.');
  return compare(T, op.v, T[0].lower ? d.keys.filter(k => k === k.toLowerCase()) : d.keys, line);
}
function expression(src, env, ctx, line) {
  const tk = []; let i = 0, ln = line; const n = src.length;
  while (i < n) {
    const c = src[i]; if (c === '\n') { ln++; i++; continue; } if (/\s/.test(c) || c === '\\' && src[i + 1] === '\n') { i++; continue; }
    if (c === '[' || c === '"' || c === '{') { let j = i + 1, d = 1; const a = ln; for (; j < n && d; j++) { const x = src[j]; if (x === '\\') { j++; continue; } if (x === '\n') ln++; if (c === '"') { if (x === '"') d = 0; } else if (x === c) d++; else if (x === (c === '[' ? ']' : '}')) d--; } if (d) throw new Stop(a, 'The condition is never closed.', 'broken'); tk.push({ t: c === '[' ? 'cmd' : 'val', w: { t: c === '[' ? 'bare' : c === '"' ? 'quote' : 'brace', v: c === '[' ? src.slice(i, j) : src.slice(i + 1, j - 1), line: a }, line: a }); i = j; continue; }
    const m = /^(&&|\|\||==|!=|<=|>=|[()!<>]|\$\{[^}]+\}|\$[\w:]+|[^\s()[\]"{}!&|=<>$]+)/.exec(src.slice(i)); if (!m) throw new Stop(ln, `"${src.slice(i, i + 12)}" is not understood.`);
    const v = m[0]; tk.push(/^(&&|\|\||!|\(|\)|and|or|not)$/.test(v) ? { t: v === 'and' ? '&&' : v === 'or' ? '||' : v, line: ln } : OPS[v] || /^([<>]=?|matches_regex|==|!=)$/.test(v) ? { t: 'op', v, line: ln } : { t: 'val', w: { t: 'bare', v, line: ln }, line: ln }); i += v.length;
  }
  let p = 0; const peek = () => tk[p] || { t: 'end', line: ln };
  const or = () => { let d = and(); while (peek().t === '||') { p++; d = OR(d, and()); } return d; };
  const and = () => { let d = not(); while (peek().t === '&&') { p++; d = AND(d, not()); if (d.length > MAXRULES) throw new Stop(ln, 'The condition has too many combinations.'); } return d; };
  const not = () => { if (peek().t === 'not') { p++; return NOT(not()); } return rel(); };
  const rel = () => {
    const a = peek();
    if (a.t === '!') { p++; const b = peek(); if (b.t === '(') return NOT(rel()); const d = rel1(true); return NOT(d); }
    if (a.t === '(') { p++; const d = or(); if (peek().t !== ')') throw new Stop(peek().line, 'A parenthesis is never closed.', 'broken'); p++; return after(d); }
    return rel1(false);
  };
  const after = d => { if (peek().t === 'op') throw new Stop(peek().line, 'It compares the result of another condition.'); return d; };
  const rel1 = bool => {
    const a = peek(); if (a.t !== 'cmd' && a.t !== 'val') throw new Stop(a.line, 'The condition is not understood.'); p++;
    if (a.t === 'cmd') { const b = boolean(a); if (b) { if (peek().t === 'op') { const o = tk[p++], v = tk[p++]; if (!v || v.t !== 'val' || !/^(==|!=|eq|ne|equals)$/.test(o.v) || !/^[01]$/.test(v.w.v)) throw new Stop(a.line, 'The condition is not understood.'); return (v.w.v === '1') === !/^(!=|ne)$/.test(o.v) ? b : NOT(b); } return b; } }
    if (bool || peek().t !== 'op') { const l = a.t === 'val' && litOf(template(a.w, env, a.line)); if (/^(1|true)$/.test(l || '')) return [[]]; if (/^(0|false)$/.test(l || '')) return []; throw new Stop(a.line, 'It tests a value without comparing it.'); }
    const o = tk[p++], b = tk[p++]; if (!b || b.t !== 'cmd' && b.t !== 'val') throw new Stop(a.line, 'The condition is not understood.');
    let L = template(a.w, env, a.line), R = template(b.w, env, b.line), lit = litOf(R);
    if (lit === null && litOf(L) !== null && /^(eq|ne|equals|==|!=)$/.test(o.v)) { [L, R] = [R, L]; lit = litOf(R); }
    if (lit === null) throw new Stop(a.line, 'It compares two values of the request with each other.');
    if (L.length === 1 && L[0].lit !== undefined) { if (!/^(eq|equals|==|ne|!=)$/.test(o.v)) throw new Stop(a.line, 'It compares two fixed values.'); return (litOf(L) === lit) === !/^(ne|!=)$/.test(o.v) ? [[]] : []; }
    return compare(L, o.v, [lit], a.line);
  };
  const boolean = a => {
    const l = tclCommands(a.w.v.slice(1, -1), a.line); if (l.length !== 1) return null; const w = l[0].words, c = w[0].v;
    if (c === 'class' || c === 'matchclass') return group(w, env, ctx, a.line);
    if (c === 'HTTP::header' && w[1] && w[1].v === 'exists' && w.length === 3) { const nm = litOf(template(w[2], env, a.line)); if (nm && /^[\w-]+$/.test(nm)) return [[{ fn: 'header', name: nm, op: 'exists', vals: [], ci: false, neg: false }]]; }
    if (c === 'IP::addr' && w.length >= 4) { const T = template(w[1], env, a.line), u = w.slice(2).map(x => x.v); if (T.length === 1 && T[0].fn === 'addr' && /^(equals|eq|==)$/.test(u[0])) { let net = litOf(template(w[3], env, a.line)); if (u[2] === 'mask' && u[3]) net += '/' + u[3]; const k = net && LTM.parseCidr(net); if (k) { const t = u[2] === 'mask' ? `${net.split('/')[0]}/${k.len}` : net; return [[{ fn: 'addr', op: 'equals', vals: [t], ci: false, neg: false }]]; } } throw new Stop(a.line, 'This use of IP::addr has no match in a policy.'); }
    if (c === 'string' && w[1] && w[1].v === 'match' && w.length >= 4) { const no = w[2].v === '-nocase', [pat, s] = no ? w.slice(3) : w.slice(2); return compare(template(s, env, a.line), 'matches_glob', [litOf(template(pat, env, a.line)) ?? '?'], a.line, no); }
    return null;
  };
  const d = or(); if (p < tk.length) throw new Stop(peek().line, 'The end of the condition is not understood.'); return d;
}

/* Statements */
const READS = { uri: ['uri', 'path', 'query'], host: ['host', 'hostname'] };
const reads = r => [...r.when, ...r.acts.flatMap(a => [...(a.value || []), ...(a.to || [])].filter(p => p.fn))];
function seq(A, B, line) {
  const out = [];
  for (const a of A) {
    // A reset or redirect is final for the request, unless what follows logs, resets or redirects too.
    const has = (r, re) => r.acts.some(x => re.test(x.k));
    if (a.end) { out.push(a); continue; }
    const ends = B[0].end; if (B.every(b => b.end === ends) && (has(a, /^(reset|respond)$/) && !B.some(b => has(b, /^(log|respond|redirect)$/)) || has(a, /^redirect$/) && !B.some(b => has(b, /^(log|reset|respond|redirect)$/)))) { out.push({ ...a, end: ends }); continue; }
    const changed = new Set(a.acts.flatMap(x => x.k === 'uri' ? READS.uri.map(f => f + ':') : x.k === 'header' && x.on === 'request' ? x.name.toLowerCase() === 'host' ? READS.host.map(f => f + ':') : ['header:' + x.name.toLowerCase()] : []));
    for (const b of B) {
      const when = merge(a.when, b.when); if (!when) continue;
      if (changed.size && reads(b).some(t => changed.has(subj(t)))) throw new Stop(line, 'It reads a value that it changed before.');
      out.push({ when, acts: join(a.acts, b.acts, line), end: b.end }); if (out.length > MAXRULES) throw new Stop(line, 'The decisions multiply into too many combinations for a policy somebody could read.');
      if (!b.when.length) break;
    }
  }
  return out;
}
function join(a, b, line) {
  if (a.some(x => /^(redirect|respond)$/.test(x.k)) && b.some(x => /^(redirect|respond)$/.test(x.k))) throw new Stop(line, 'It can redirect the same request twice, which fails on the BIG-IP. Add a return after the first one.', 'broken');
  const l = [...a]; for (const x of b) { if (x.k === 'pool') { const i = l.findIndex(y => y.k === 'pool'); if (i >= 0) l.splice(i, 1); } if (x.k === 'uri') { const i = l.findIndex(y => y.k === 'uri'); if (i >= 0) throw new Stop(line, 'It rewrites the URI twice.'); } l.push(x); }
  if (l.some(x => x.k === 'reset')) return l.filter(x => x.k === 'reset' || x.k === 'log').filter((x, i, m) => x.k !== 'reset' || m.findIndex(y => y.k === 'reset') === i);
  return l.some(x => /^(redirect|respond)$/.test(x.k)) ? l.filter(x => /^(redirect|respond|log)$/.test(x.k)) : l;   // a redirected request reaches no server
}
const NOP = [{ when: [], acts: [], end: false }], oneAt = line => (a, end = false) => [{ when: [], acts: [{ ...a, line }], end }];
function branch(alts, body) { return alts.flatMap(x => body.map(r => ({ ...r, when: merge(x, r.when) })).filter(r => r.when)); }
function block(src, env, ctx, line) {
  let list = NOP;
  for (const c of tclCommands(src, line)) {
    let r; try { r = statement(c, env, ctx); list = seq(list, r, c.line); } catch (e) { if (!(e instanceof Stop)) throw e; if (!ctx.stops.some(s => s.line === e.line && s.why === e.why)) ctx.stops.push({ line: e.line, why: e.why, kind: e.kind }); }
  }
  return list;
}
function inner(w, env, ctx) { const e = new Map(env), before = new Map(env), r = block(w.v, e, ctx, w.line); for (const [k, v] of e) if (before.get(k) !== v) env.set(k, null); return r; }
function statement(c, env, ctx) {
  const w = c.words, name = w[0].v, line = c.line, one = oneAt(line), T = i => template(w[i], env, line);
  if (name === 'if') {
    const out = []; let i = 0, always = false;
    while (i < w.length) {
      if (i === 0 || w[i].v === 'elseif') { const cond = w[i + 1]; let j = i + 2; if (w[j] && w[j].v === 'then') j++; if (!cond || !w[j]) throw new Stop(line, 'This "if" is not complete.', 'broken'); const d = expression(cond.v, env, ctx, cond.line); out.push(...branch(d, inner(w[j], env, ctx))); if (d.some(x => !x.length)) { always = true; break; } i = j + 1; }
      else { const b = w[i].v === 'else' ? w[i + 1] : w[i]; if (!b) throw new Stop(line, 'This "else" has no body.', 'broken'); out.push(...inner(b, env, ctx)); always = true; break; }
      if (out.length > MAXRULES) throw new Stop(line, 'There are too many branches.');
    }
    return always ? out : [...out, ...NOP];
  }
  if (name === 'switch') {
    let i = 1, mode = 'eq'; for (; w[i] && /^-/.test(w[i].v); i++) { if (w[i].v === '--') { i++; break; } if (w[i].v === '-glob') mode = 'matches_glob'; else if (w[i].v !== '-exact') throw new Stop(line, `switch ${w[i].v} has no match in a policy.`); }
    const on = T(i), arms = w.length - i === 2 ? tclCommands(w[i + 1].v, w[i + 1].line, true).flatMap(x => x.words) : w.slice(i + 1), out = []; let pats = [], always = false;
    for (let k = 0; k + 1 < arms.length; k += 2) {
      pats.push(arms[k]); if (arms[k + 1].v === '-') continue;
      const def = pats.some(p => p.v === 'default') && k + 2 >= arms.length, real = pats.filter(p => p.v !== 'default').map(p => litOf(template(p, env, p.line))); if (real.includes(null)) throw new Stop(line, 'A case of this switch is not a fixed value.');
      const body = inner(arms[k + 1], env, ctx); if (def) { out.push(...body); always = true; } else out.push(...branch(compare(on, mode, real, arms[k].line), body)); pats = [];
      if (out.length > MAXRULES) throw new Stop(line, 'There are too many cases.');
    }
    return always ? out : [...out, ...NOP];
  }
  if (name === 'set' && w.length === 3) { const v = w[1].v; try { env.set(v, T(2)); } catch (e) { env.set(v, null); throw e; } return NOP; }
  if (name === 'unset') return NOP;
  if (name === 'return' || name === 'event' && w[1] && w[1].v === 'disable') return [{ when: [], acts: [], end: true }];
  if (name === 'pool' && w.length === 2) { const p = litOf(T(1)); if (!p || !/^[\w./:-]+$/.test(p)) throw new Stop(line, 'The pool name is put together while the iRule runs.'); return one({ k: 'pool', pool: canon(p) }); }
  if (name === 'pool') throw new Stop(line, 'It picks a pool member, which this converter does not write as a policy.');
  if (name === 'HTTP::redirect' && w.length === 2) return one({ k: 'redirect', to: T(1), code: 302 });
  if (name === 'HTTP::respond') { const code = +w[1]?.v, i = w.findIndex(x => /^location$/i.test(x.v)), rest = w.slice(2).filter((x, k) => !(k + 2 === i || k + 2 === i + 1) && !/^(noserver|connection|close)$/i.test(x.v)); if ([301, 302, 303, 307, 308].includes(code) && i > 0 && w[i + 1] && !rest.length) return one({ k: 'redirect', to: T(i + 1), code });
    // A page of its own: only NGINX can do this, and only with fixed text.
    const ci = w.findIndex(x => x.v === 'content'), body = ci > 0 && w[ci + 1] ? litOf(T(ci + 1)) : '', extra = w.slice(2).filter((x, k) => !(ci > 0 && (k + 2 === ci || k + 2 === ci + 1)) && !/^(noserver|connection|close)$/i.test(x.v));
    if (ctx.respond && code >= 200 && code <= 599 && body !== null && !body.includes('$') && !extra.length) return one({ k: 'respond', code, body }); throw new Stop(line, WHY(name)); }
  if (name === 'HTTP::uri' && w.length === 2) return one({ k: 'uri', part: 'uri', value: T(1) });
  if (name === 'HTTP::path' && w.length === 2) return one({ k: 'uri', part: 'path', value: T(1) });
  if (name === 'HTTP::host' && w.length === 2) return one({ k: 'header', on: 'request', op: 'replace', name: 'Host', value: T(1) });
  if (name === 'HTTP::header' && w[1] && /^(insert|replace|remove)$/.test(w[1].v)) { const op = w[1].v, n = w[2] && litOf(T(2)); if (!n || !/^[\w-]+$/.test(n) || w.length !== (op === 'remove' ? 3 : 4)) throw new Stop(line, 'This header change is not one name and one value.'); return one({ k: 'header', on: ctx.phase, op, name: n, ...(op === 'remove' ? {} : { value: T(3) }) }); }
  if (name === 'reject') return one({ k: 'reset' });
  if (name === 'log' && w.length >= 3) { const m = w[w.length - 1], f = /^(local\d)\.?(\w*)$/.exec(w[1].v); if (ctx.anyLog) return one({ k: 'log', facility: 'local0', level: 'info', value: [{ lit: '…' }] }); if (!f || w.length !== 3) throw new Stop(line, 'This log command has no match in a policy.'); return one({ k: 'log', facility: f[1], level: f[2] || 'info', value: template(m, env, line) }); }
  throw new Stop(line, WHY(name) || `"${name}" has no match in a policy.`);
}

// One iRule -> { rules, stops, copied, events }. rules is the list when everything was understood.
function readRule(raw, ctx0 = {}) {
  const ctx = { groups: ctx0.groups || null, copied: new Set(), stops: [], phase: 'request', respond: !!ctx0.respond, anyLog: !!ctx0.anyLog }, env = new Map(), ev = []; let list = NOP, resp = [];
  try {
    for (const c of tclCommands(raw)) {
      if (c.words[0].v === 'priority') continue;
      if (c.words[0].v !== 'when') { ctx.stops.push({ line: c.line, why: c.words[0].v === 'proc' ? WHY('proc') : `"${c.words[0].v}" stands outside any event.`, kind: 'stay' }); continue; }
      const i = c.words.findIndex((w, k) => k > 1 && w.t === 'brace'), pr = c.words.findIndex(w => w.v === 'priority'); ev.push({ name: c.words[1].v, body: c.words[i], line: c.line, pr: pr > 0 ? +c.words[pr + 1].v : 500, i: ev.length });
      if (i < 0) throw new Stop(c.line, 'This event has no body.', 'broken');
    }
    for (const e of ev.filter(x => x.name === 'RULE_INIT')) block(e.body.v, env, ctx, e.body.line);
    for (const k of [...env.keys()]) if (!/^(static)?::/.test(k)) env.delete(k);
    ev.sort((a, b) => a.pr - b.pr || a.i - b.i); let stopped = false;
    for (const e of ev) {
      if (e.name === 'RULE_INIT') continue;
      if (e.name === 'HTTP_REQUEST') { ctx.phase = 'request'; if (list.some(r => r.end) && stopped) throw new Stop(e.line, 'A second HTTP_REQUEST event follows one that can return.'); const r = block(e.body.v, env, ctx, e.body.line); if (list !== NOP && list.some(x => x.end)) throw new Stop(e.line, 'A second HTTP_REQUEST event follows one that can return.'); list = seq(list, r, e.line); stopped = true; }
      else if (e.name === 'HTTP_RESPONSE') {
        ctx.phase = 'response'; const r = block(e.body.v, new Map(env), ctx, e.body.line);
        if (r.length > 1 || r[0].when.length || r[0].acts.some(a => a.k !== 'header' || reads({ when: [], acts: [a] }).length)) { if (!ctx.stops.length || r.length) ctx.stops.push({ line: e.line, why: 'What it does with the answer depends on something. Only fixed header changes on every answer are converted.', kind: 'stay' }); } else resp.push(...r[0].acts);
      } else ctx.stops.push({ line: e.line, why: `${e.name} runs at a point where this converter writes no policy.`, kind: 'stay' });
    }
    if (!ev.some(e => /^HTTP_/.test(e.name)) && !ctx.stops.length) ctx.stops.push({ line: 1, why: ev.length ? 'It has no HTTP event.' : 'There is no event in it.', kind: 'stay' });
  } catch (e) { if (!(e instanceof Stop)) throw e; ctx.stops.push({ line: e.line, why: e.why, kind: e.kind }); }
  // After the first entry without conditions nothing is reached.
  const end = list.findIndex(r => !r.when.length); if (end >= 0) list = list.slice(0, end + 1);
  if (resp.length) list = list.map(r => r.acts.some(a => /^(redirect|reset|respond)$/.test(a.k)) ? r : { ...r, acts: [...r.acts, ...resp] });
  return { rules: ctx.stops.length ? null : tidy(list), stops: ctx.stops.sort((a, b) => a.line - b.line), copied: [...ctx.copied], events: ev.map(e => e.name) };
}
// An entry that does the same as everything after it would do adds nothing.
function tidy(l) { const k = r => JSON.stringify(r.acts, (n, v) => n === 'line' ? undefined : v); l = [...l]; while (l.length > 1 && !l[l.length - 1].when.length && k(l[l.length - 2]) === k(l[l.length - 1])) l.splice(l.length - 2, 1);
  // Neighbours that ask the same thing about different values and do the same become one.
  for (let i = 0; i + 1 < l.length;) { const [a, b] = [l[i], l[i + 1]], [x, y] = [a.when[0], b.when[0]]; if (a.when.length === 1 && b.when.length === 1 && k(a) === k(b) && subj(x) === subj(y) && x.op === y.op && x.op !== 'exists' && x.ci === y.ci && !x.neg && !y.neg) l.splice(i, 2, { ...a, when: [{ ...x, vals: [...new Set([...x.vals, ...y.vals])] }] }); else i++; }
  return l; }
function groupsOf(M) { const g = new Map(); for (const d of M.dgroups.values()) if (!d.ghost) { const es = d.obj ? d.obj.entries : []; g.set(d.name, { external: d.where === 'external', type: d.type || val(es, 'type'), keys: sub(es, 'records').filter(e => e.key).map(e => e.key) }); } return g; }
const sayT = T => T.map(p => p.lit !== undefined ? p.lit : `<${ASKED[p.fn]}${p.name ? ' ' + p.name : ''}>`).join('');
const sayWhen = r => r.when.map(t => `${t.fn === 'header' ? `header ${t.name}` : ASKED[t.fn]} ${t.op === 'exists' ? t.neg ? 'is missing' : 'is there' : `${t.neg ? 'is not: ' : ''}${{ equals: t.fn === 'addr' ? 'in' : 'equals', 'starts-with': 'starts with', 'ends-with': 'ends with', contains: 'contains' }[t.op]} ${t.vals.slice(0, 6).join(' or ')}${t.vals.length > 6 ? ` or ${t.vals.length - 6} more` : ''}`}`).join(', and ') || 'any request';
const sayActs = r => r.acts.map(a => a.k === 'pool' ? `pool ${a.pool.replace(/^\/Common\//, '')}` : a.k === 'redirect' ? `redirect (${a.code}) to ${sayT(a.to)}` : a.k === 'header' ? `${a.op} ${a.on} header ${a.name}${a.value ? `: ${sayT(a.value)}` : ''}` : a.k === 'uri' ? `change the ${a.part === 'uri' ? 'URI' : 'path'} to ${sayT(a.value)}` : a.k === 'reset' ? 'reset the connection' : `log "${sayT(a.value)}"`).join(', ') || 'nothing: the default pool';

/* ---------- 1. Tcl, as TMOS has it (8.4) ----------
 * A small interpreter for the part of Tcl that iRules use. Everything is a string. What it does not
 * know it refuses by name (Unsupported) instead of guessing, and what a BIG-IP would refuse is a
 * TclError with the message a BIG-IP writes to /var/log/ltm.
 */
class TclError extends Error { constructor(m, line) { super(m); this.line = line; } }
class Unsupported extends Error { constructor(what, line) { super(what); this.line = line; } }
class Flow { constructor(k, v = '') { this.k = k; this.v = v; } }   // break, continue, return
const MAX_COMMANDS = 50000, MAX_TEXT = 1 << 20, MAX_DEPTH = 60;

/* Finding the end of {…}, "…" and […] the way Tcl does: quotes and braces only count at the start of a word. */
function skipBrace(s, i, line) { for (let d = 1; i < s.length; i++) { if (s[i] === '\\') i++; else if (s[i] === '{') d++; else if (s[i] === '}' && !--d) return i; } throw new TclError('missing close-brace', line); }
function skipQuote(s, i, line) { for (; i < s.length; i++) { if (s[i] === '\\') i++; else if (s[i] === '"') return i; else if (s[i] === '[') i = skipBracket(s, i + 1, line); } throw new TclError('missing "', line); }
function skipBracket(s, i, line) {
  for (let start = true; i < s.length; i++) {
    const c = s[i];
    if (c === ']') return i;
    if (c === '\\') { i++; start = false; } else if (start && c === '{') { i = skipBrace(s, i + 1, line); start = false; } else if (start && c === '"') { i = skipQuote(s, i + 1, line); start = false; }
    else if (c === '[') { i = skipBracket(s, i + 1, line); start = false; } else start = /[\s;]/.test(c);
  }
  throw new TclError('missing close-bracket', line);
}
const newlines = (s, a, b) => { let n = 0; for (let i = a; i < b; i++) if (s[i] === '\n') n++; return n; };

/* A script as commands, each a list of words { t: brace | quote | bare, v, line }. list: line ends are only spaces. */
function parse(src, line = 1, list = false) {
  const out = [], n = src.length; let i = 0, cmd = null;
  const end = () => { if (cmd && cmd.words.length) out.push(cmd); cmd = null; };
  while (i < n) {
    const c = src[i];
    if (c === '\\' && src[i + 1] === '\n') { line++; i += 2; continue; }
    if (c === '\n') { line++; i++; if (!list) end(); continue; }
    if (c === ';' && !list) { i++; end(); continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === '#' && !cmd && !list) { while (i < n && src[i] !== '\n') { if (src[i] === '\\') { if (src[i + 1] === '\n') line++; i++; } i++; } continue; }
    cmd ||= { line, words: [], at: i };
    const at = line; let j, t = 'bare', v;
    if (c === '{') { j = skipBrace(src, i + 1, at); t = 'brace'; v = src.slice(i + 1, j++); }
    else if (c === '"') { j = skipQuote(src, i + 1, at); t = 'quote'; v = src.slice(i + 1, j++); }
    else { for (j = i; j < n && !/[\s;]/.test(src[j]) || j < n && list && src[j] === ';'; j++) { if (src[j] === '\\') { if (src[j + 1] === '\n') break; j++; } else if (!list && src[j] === '[') j = skipBracket(src, j + 1, at); else if (!list && src[j] === '(' && /\$[\w:]+$/.test(src.slice(Math.max(0, j - 80), j))) { const k = src.indexOf(')', j); if (k > 0) j = k; } } j = Math.min(j, n); v = src.slice(i, j); }
    if (t !== 'bare' && j < n && !/[\s;]/.test(src[j]) && !(src[j] === '\\' && src[j + 1] === '\n')) throw new TclError(`extra characters after close-${t === 'brace' ? 'brace' : 'quote'}`, at);
    line += newlines(src, i, j); cmd.words.push({ t, v, line: at }); i = j; cmd.end = j; cmd.last = line;
  }
  end(); return out;
}
const ESC = { n: '\n', r: '\r', t: '\t', a: '\x07', b: '\b', f: '\f', v: '\v' };
function backslash(s, i) {   // [text, next index]
  const c = s[i + 1]; if (c === undefined) return ['\\', i + 1];
  let m; if (c === 'x' && (m = /^[0-9a-f]{1,2}/i.exec(s.slice(i + 2, i + 4)))) return [String.fromCharCode(parseInt(m[0], 16)), i + 2 + m[0].length];
  if (c === 'u' && (m = /^[0-9a-f]{1,4}/i.exec(s.slice(i + 2, i + 6)))) return [String.fromCharCode(parseInt(m[0], 16)), i + 2 + m[0].length];
  if ((m = /^[0-7]{1,3}/.exec(s.slice(i + 1, i + 4)))) return [String.fromCharCode(parseInt(m[0], 8) & 255), i + 1 + m[0].length];
  if (c === '\n') { let j = i + 2; while (/[ \t]/.test(s[j] || '')) j++; return [' ', j]; }
  return [ESC[c] ?? c, i + 2];
}
/* "text $var [cmd]" as parts: a string, { v, i } for a variable (with an array index), { c, line } for a command. */
function parts(s, line) {
  const out = []; let lit = '', i = 0, ln = line; const flush = () => { if (lit) out.push(lit); lit = ''; };
  while (i < s.length) {
    const c = s[i];
    if (c === '\\') { const [t, j] = backslash(s, i); ln += newlines(s, i, j); lit += t; i = j; }
    else if (c === '[') { const j = skipBracket(s, i + 1, ln); flush(); out.push({ c: s.slice(i + 1, j), line: ln }); ln += newlines(s, i, j); i = j + 1; }
    else if (c === '$') {
      const m = /^\$(?:\{([^}]*)\}|((?:::)?\w+(?:::\w+)*))/.exec(s.slice(i, i + 300)); if (!m) { lit += c; i++; continue; }
      flush(); i += m[0].length; const p = { v: m[1] ?? m[2], line: ln };
      if (m[2] && s[i] === '(') { let j = i + 1; for (; j < s.length && s[j] !== ')'; j++) if (s[j] === '[') j = skipBracket(s, j + 1, ln); else if (s[j] === '\\') j++; p.i = parts(s.slice(i + 1, j), ln); i = j + 1; }
      out.push(p);
    } else { if (c === '\n') ln++; lit += c; i++; }
  }
  flush(); return out;
}

/* ---------- Lists, numbers, patterns ---------- */
function splitList(s) {
  try { return (parse(s, 1, true)[0]?.words || []).map(w => w.t === 'brace' ? w.v : w.v.replace(/\\([\s\S])/g, (_, c) => ESC[c] ?? c)); }
  catch (e) { throw new TclError(/brace/.test(e.message) ? 'unmatched open brace in list' : 'unmatched open quote in list'); }
}
function quoteItem(s) {
  if (s === '') return '{}'; if (!/[\s{}[\]$"\\;]/.test(s) && s[0] !== '#') return s;
  let d = 0, ok = !/\\$/.test(s); for (let i = 0; i < s.length && ok; i++) { if (s[i] === '\\') i++; else if (s[i] === '{') d++; else if (s[i] === '}' && --d < 0) ok = false; }
  return ok && !d ? `{${s}}` : s.replace(/[\s{}[\]$"\\;]/g, c => c === '\n' ? '\\n' : c === '\t' ? '\\t' : `\\${c}`);
}
const joinList = a => a.map(x => quoteItem(String(x))).join(' ');
// A Tcl number, or null. A leading zero means octal, so "08" is no number at all.
function num(v) {
  const s = String(v).trim();
  if (/^[+-]?\d+$/.test(s)) { const d = s.replace(/^[+-]/, ''); if (d.length > 1 && d[0] === '0') return /^[0-7]+$/.test(d) ? (s[0] === '-' ? -1 : 1) * parseInt(d, 8) : null; return +s; }
  if (/^[+-]?0x[0-9a-f]+$/i.test(s)) return s[0] === '-' ? -parseInt(s.slice(1), 16) : parseInt(s.replace(/^\+/, ''), 16);
  if (/^[+-]?(\d+\.\d*|\.\d+|\d+)(e[+-]?\d+)?$/i.test(s)) { const n = new Number(+s); n.real = true; return n; }
  return null;
}
const real = x => typeof x === 'object' && x !== null && x.real, mkReal = x => { const n = new Number(x); n.real = true; return n; };
const show = x => typeof x === 'string' ? x : typeof x === 'boolean' ? (x ? '1' : '0') : real(x) ? (t => /[.en]/i.test(t) ? t : t + '.0')(String(+(+x).toPrecision(12))) : String(x);
function int(v, line) { const n = num(v); if (n === null || real(n)) throw new TclError(/^\s*[+-]?0\d+\s*$/.test(v) ? `expected integer but got "${v}" (looks like invalid octal number)` : `expected integer but got "${v}"`, line); return n; }
function truth(v, line) { if (typeof v === 'boolean') return v; const n = typeof v === 'string' ? num(v) : v; if (n !== null) return +n !== 0; const s = String(v).toLowerCase(); if (/^(true|yes|on)$/.test(s)) return true; if (/^(false|no|off)$/.test(s)) return false; throw new TclError(`expected boolean value but got "${v}"`, line); }
function index(s, len) { const m = /^end(?:-(\d+))?$/.exec(s); if (m) return len - 1 - (+m[1] || 0); return int(s); }
// string match: * ? [a-z] \x, without backtracking over more than the last star
function glob(p, s, ci) {
  if (ci) { p = p.toLowerCase(); s = s.toLowerCase(); }
  const one = (i, c) => { // [matches, next pattern index]
    if (p[i] === '?') return [true, i + 1]; if (p[i] === '\\') return [p[i + 1] === c, i + 2];
    if (p[i] === '[') { let j = i + 1, ok = false; for (; j < p.length && p[j] !== ']'; j++) { if (p[j + 1] === '-' && p[j + 2] && p[j + 2] !== ']') { const [a, b] = [p[j], p[j + 2]].sort(); if (c >= a && c <= b) ok = true; j += 2; } else if (p[j] === c) ok = true; } return [ok, j + 1]; }
    return [p[i] === c, i + 1];
  };
  let i = 0, j = 0, star = -1, mark = 0;
  while (j < s.length) {
    if (i < p.length && p[i] === '*') { star = i++; mark = j; continue; }
    if (i < p.length) { const [ok, n] = one(i, s[j]); if (ok) { i = n; j++; continue; } }
    if (star < 0) return false; i = star + 1; j = ++mark;
  }
  while (p[i] === '*') i++; return i >= p.length;
}
// Tcl's regular expressions are close to JavaScript's; the differences iRules use are translated.
function regex(src, flags, line) {
  let s = src, f = flags; const m = /^\(\?([a-z]+)\)/.exec(s); if (m) { s = s.slice(m[0].length); if (m[1].includes('i') && !f.includes('i')) f += 'i'; }
  if (s.startsWith('***=')) s = s.slice(4).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const CL = { digit: '0-9', alpha: 'a-zA-Z', alnum: 'a-zA-Z0-9', upper: 'A-Z', lower: 'a-z', space: '\\s', xdigit: '0-9a-fA-F', punct: '!-\\/:-@\\[-`{-~', word: '\\w', blank: ' \\t' };
  s = s.replace(/\[:(\w+):\]/g, (t, k) => CL[k] || t).replace(/\\[mMy]/g, '\\b').replace(/\\A/g, '^').replace(/\\Z/g, '$');
  try { return new RegExp(s, f); } catch { throw new TclError(`couldn't compile regular expression pattern "${src}"`, line); }
}

/* ---------- Expressions ---------- */
const BIN = [['||', 'or'], ['&&', 'and'], ['|'], ['^'], ['&'], ['==', '!=', 'eq', 'ne', 'equals', 'contains', 'starts_with', 'ends_with', 'matches_glob', 'matches_regex', 'matches'], ['<', '>', '<=', '>='], ['<<', '>>'], ['+', '-'], ['*', '/', '%']];
const FUNCS = { int: x => Math.trunc(+x), round: x => Math.sign(+x) * Math.round(Math.abs(+x)), double: x => mkReal(+x), wide: x => Math.trunc(+x), abs: x => real(x) ? mkReal(Math.abs(x)) : Math.abs(x), ceil: x => mkReal(Math.ceil(x)), floor: x => mkReal(Math.floor(x)), sqrt: x => mkReal(Math.sqrt(x)), pow: (x, y) => mkReal(Math.pow(x, y)), fmod: (x, y) => mkReal(x % y), log: x => mkReal(Math.log(x)), log10: x => mkReal(Math.log10(x)), exp: x => mkReal(Math.exp(x)) };
const NOTIN84 = { in: 'The "in" operator', ni: 'The "ni" operator', '**': 'The "**" operator' };
function parseExpr(src, line) {
  const tk = []; let i = 0, ln = line; const bad = why => { throw new TclError(`syntax error in expression "${src.trim().slice(0, 80)}"${why ? `: ${why}` : ''}`, ln); };
  while (i < src.length) {
    const c = src[i]; let j;
    if (c === '\n') { ln++; i++; } else if (/\s/.test(c)) i++; else if (c === '\\' && src[i + 1] === '\n') { ln++; i += 2; }
    else if (c === '"') { j = skipQuote(src, i + 1, ln); tk.push({ k: 'val', p: parts(src.slice(i + 1, j), ln), line: ln }); ln += newlines(src, i, j); i = j + 1; }
    else if (c === '{') { j = skipBrace(src, i + 1, ln); tk.push({ k: 'val', p: [src.slice(i + 1, j)], line: ln, lit: true }); ln += newlines(src, i, j); i = j + 1; }
    else if (c === '[') { j = skipBracket(src, i + 1, ln); tk.push({ k: 'val', p: [{ c: src.slice(i + 1, j), line: ln }], line: ln }); ln += newlines(src, i, j); i = j + 1; }
    else if (c === '$') { const m = /^\$(?:\{[^}]*\}|(?:::)?\w+(?:::\w+)*)/.exec(src.slice(i)); if (!m) bad(); j = i + m[0].length; if (src[j] === '(' && m[0][1] !== '{') { let d = j + 1; for (; d < src.length && src[d] !== ')'; d++) if (src[d] === '[') d = skipBracket(src, d + 1, ln); j = d + 1; } tk.push({ k: 'val', p: parts(src.slice(i, j), ln), line: ln }); i = j; }
    else {
      const m = /^(?:0x[0-9a-f]+|\d+\.?\d*(?:e[+-]?\d+)?|\.\d+|[a-z_]\w*|\*\*|&&|\|\||==|!=|<=|>=|<<|>>|[-+*/%<>!~&|^?:(),])/i.exec(src.slice(i)); if (!m) bad(`character "${c}"`);
      const v = m[0]; i += v.length;
      if (NOTIN84[v]) throw new TclError(`syntax error in expression. ${NOTIN84[v]} came with Tcl 8.5, and TMOS runs 8.4`, ln);
      if (/^[\d.]/.test(v)) tk.push({ k: 'val', p: [v], line: ln });
      else if (/^[a-z_]/i.test(v)) {
        if (BIN.some(l => l.includes(v)) || v === 'not') tk.push({ k: v === 'not' ? 'not' : 'op', v, line: ln });
        else if (/^\s*\(/.test(src.slice(i))) { if (v === 'rand' || v === 'srand' || !FUNCS[v]) throw FUNCS[v] || /rand/.test(v) ? new Unsupported(`expr ${v}()`, ln) : new TclError(`unknown math function "${v}"`, ln); tk.push({ k: 'fn', v, line: ln }); }
        else if (/^(true|false|yes|no|on|off)$/i.test(v)) tk.push({ k: 'val', p: [v], line: ln });
        else bad(`variable references require preceding $ (the word "${v}" needs quotes)`);
      } else tk.push({ k: '()!~?:,'.includes(v) ? v : 'op', v, line: ln });
    }
  }
  let p = 0; const peek = () => tk[p] || { k: 'end' }, eat = k => { if (peek().k !== k) bad(); return tk[p++]; };
  const cond = () => { const c = bin(0); if (peek().k !== '?') return c; p++; const a = cond(); eat(':'); return { o: '?', a: c, b: a, c: cond() }; };
  const bin = l => { if (l === BIN.length) return unary(); if (l === 2 && peek().k === 'not') { p++; return { o: '!', a: bin(2) }; } let a = bin(l + 1); while (peek().k === 'op' && BIN[l].includes(peek().v)) { const o = tk[p++]; a = { o: o.v === 'and' ? '&&' : o.v === 'or' ? '||' : o.v, a, b: l < 2 ? bin(l + 1) : bin(l + 1), line: o.line }; } return a; };
  const unary = () => { const t = peek(); if (t.k === '!' || t.k === '~' || t.k === 'not') { p++; return { o: t.k === '~' ? '~' : '!', a: unary(), line: t.line }; } if (t.k === 'op' && (t.v === '-' || t.v === '+')) { p++; return { o: `u${t.v}`, a: unary(), line: t.line }; } return prim(); };
  const prim = () => { const t = tk[p++]; if (!t) bad('it ends too early'); if (t.k === 'val') return { val: t.p, line: t.line }; if (t.k === '(') { const e = cond(); eat(')'); return e; } if (t.k === 'fn') { eat('('); const a = []; if (peek().k !== ')') { a.push(cond()); while (peek().k === ',') { p++; a.push(cond()); } } eat(')'); return { fn: t.v, args: a, line: t.line }; } return bad(); };
  const e = cond(); if (p < tk.length) bad(); return e;
}

/* ---------- The interpreter ---------- */
class Interp {
  constructor(host) { this.host = host; this.globals = new Map(); this.vars = new Map(); this.count = 0; this.depth = 0; this.cache = new Map(); this.procs = new Map(); this.rule = ''; this.step = null; }
  memo(kind, src, line, f) { const k = `${kind}${line}:${src}`; let v = this.cache.get(k); if (!v) { v = f(); if (this.cache.size > 20000) this.cache.clear(); this.cache.set(k, v); } return v; }
  store(name) { return /^(::|static::)/.test(name) ? this.globals : this.vars; }
  key(name) { return name.replace(/^::(?=\w)/, ''); }
  split(name) { const m = /^([^(]+)\(([\s\S]*)\)$/.exec(name); return m ? [m[1], m[2]] : [name]; }
  has(name) { const [n, i] = this.split(name), v = this.store(n).get(this.key(n)); return v !== undefined && (i === undefined || v instanceof Map && v.has(i)); }
  get(name, line) {
    const [n, i] = this.split(name), v = this.store(n).get(this.key(n));
    if (v === undefined || i !== undefined && !(v instanceof Map && v.has(i))) throw new TclError(`can't read "${name}": no such ${v instanceof Map ? 'element in array' : 'variable'}`, line);
    if (i !== undefined) return v.get(i); if (v instanceof Map) throw new TclError(`can't read "${name}": variable is array`, line); return v;
  }
  set(name, val, line) {
    val = String(val); if (val.length > MAX_TEXT) throw new Unsupported('a value of more than 1 MB', line);
    const [n, i] = this.split(name), S = this.store(n), k = this.key(n), v = S.get(k);
    if (i !== undefined) { if (v !== undefined && !(v instanceof Map)) throw new TclError(`can't set "${name}": variable isn't array`, line); if (!v) S.set(k, new Map()); S.get(k).set(i, val); }
    else { if (v instanceof Map) throw new TclError(`can't set "${name}": variable is array`, line); S.set(k, val); }
    if (this.step) this.step.sets.push([name, val]); return val;
  }
  unset(name, line, quiet) { const [n, i] = this.split(name); if (!this.has(name)) { if (quiet) return; throw new TclError(`can't unset "${name}": no such variable`, line); } const S = this.store(n); if (i !== undefined) S.get(this.key(n)).delete(i); else S.delete(this.key(n)); }
  subst(ps) {
    if (ps.length === 1 && typeof ps[0] === 'string') return ps[0];
    let s = ''; for (const p of ps) { s += typeof p === 'string' ? p : p.c !== undefined ? this.nested(p) : this.get(p.i ? `${p.v}(${this.subst(p.i)})` : p.v, p.line); if (s.length > MAX_TEXT) throw new Unsupported('a value of more than 1 MB', p.line); } return s;
  }
  nested(p) { const v = this.run(p.c, p.line, false); if (this.step && this.step.asks.length < 40) this.step.asks.push([p.c.trim().replace(/\s+/g, ' ').slice(0, 160), v.slice(0, 400)]); return v; }
  word(w) { return w.t === 'brace' ? w.v : this.subst(this.memo('w', w.v, w.line, () => parts(w.v, w.line))); }
  run(src, line = 1, top = true) {   // top: a statement of its own, which becomes a step in the trace
    const cmds = this.memo('s', src, line, () => parse(src, line)); let r = '';
    if (++this.depth > MAX_DEPTH) throw new Unsupported('more than 60 levels of nesting', line);
    try { for (const c of cmds) r = this.command(c, top, src); } finally { this.depth--; } return r;
  }
  command(c, top, src) {
    if (++this.count > MAX_COMMANDS) throw new Unsupported(`more than ${MAX_COMMANDS} commands in one request (a loop that does not end?)`, c.line);
    this.host.seen(this.rule, c.line); const before = this.step; let step = before;
    if (top) step = this.step = this.host.newStep(this.rule, c.line, src.slice(c.at, c.end));
    try {
      const name = this.word(c.words[0]), own = Object.hasOwn(CORE, name) ? CORE[name] : null; let r;
      if (own && own.raw) r = own(this, c.words, c.line);
      else { const a = c.words.slice(1).map(w => this.word(w)), given = this.host.standIn(name, a); r = given !== null ? given : own ? own(this, a, c.line) : this.host.call(this, name, a, c.line); }
      r = r === undefined || r === null ? '' : String(r); if (top) step.out = r.slice(0, 400); return r;
    } catch (e) { if (e instanceof TclError || e instanceof Unsupported) { e.line ??= c.line; if (step && !step.err) step.err = e.message; } throw e; }
    finally { if (top) this.step = before; }
  }
  expr(src, line) { return this.ev(this.memo('e', src, line, () => parseExpr(src, line))); }
  ev(e) {
    if (e.val) return this.subst(e.val);
    if (e.fn) { const a = e.args.map(x => this.numArg(this.ev(x), e.fn, e.line)); if (e.fn === 'min' || e.fn === 'max') return a.reduce((x, y) => (e.fn === 'min') === (+x < +y) ? x : y); return FUNCS[e.fn](...a); }
    if (e.o === '&&') return truth(this.ev(e.a), e.line) && truth(this.ev(e.b), e.line); if (e.o === '||') return truth(this.ev(e.a), e.line) || truth(this.ev(e.b), e.line);
    if (e.o === '?') return truth(this.ev(e.a), e.line) ? this.ev(e.b) : this.ev(e.c);
    if (e.o === '!') { const v = this.ev(e.a); if (typeof v === 'string' && num(v) === null && !/^(true|false|yes|no|on|off)$/i.test(v)) throw new TclError(`can't use ${v === '' ? 'empty string' : 'non-numeric string'} as operand of "!"`, e.line); return !truth(v, e.line); }
    if (e.o === '~') return ~this.numArg(this.ev(e.a), '~', e.line); if (e.o === 'u-') { const v = this.numArg(this.ev(e.a), '-', e.line); return real(v) ? mkReal(-v) : -v; } if (e.o === 'u+') return this.numArg(this.ev(e.a), '+', e.line);
    const A = this.ev(e.a), B = this.ev(e.b), a = show(A), b = show(B);
    switch (e.o) {
      case 'eq': case 'equals': return a === b; case 'ne': return a !== b; case 'contains': return a.includes(b); case 'starts_with': return a.startsWith(b); case 'ends_with': return a.endsWith(b);
      case 'matches_glob': case 'matches': return glob(b, a); case 'matches_regex': return regex(b, '', e.line).test(a);
      case '==': case '!=': case '<': case '>': case '<=': case '>=': { const x = num(a), y = num(b), [p, q] = x !== null && y !== null ? [+x, +y] : [a, b]; return e.o === '==' ? p === q : e.o === '!=' ? p !== q : e.o === '<' ? p < q : e.o === '>' ? p > q : e.o === '<=' ? p <= q : p >= q; }
    }
    const x = this.numArg(A, e.o, e.line), y = this.numArg(B, e.o, e.line), r = real(x) || real(y), f = n => r ? mkReal(n) : n;
    switch (e.o) {
      case '+': return f(+x + +y); case '-': return f(x - y); case '*': return f(x * y);
      case '/': if (+y === 0) throw new TclError('divide by zero', e.line); return r ? mkReal(x / y) : Math.floor(x / y);
      case '%': if (+y === 0) throw new TclError('divide by zero', e.line); return ((x % y) + +y) % y;
      default: { const X = BigInt(+x), Y = BigInt(+y); return Number(BigInt.asIntN(64, e.o === '&' ? X & Y : e.o === '|' ? X | Y : e.o === '^' ? X ^ Y : e.o === '<<' ? X << (Y & 63n) : X >> (Y & 63n))); }
    }
  }
  numArg(v, op, line) { const n = typeof v === 'string' ? num(v) : typeof v === 'boolean' ? +v : v; if (n === null) throw new TclError(`can't use ${v === '' ? 'empty string' : /^\s*0\d+\s*$/.test(v) ? 'invalid octal number' : 'non-numeric string'} as operand of "${op}"`, line); return n; }
  test(w, line) { const r = truth(this.expr(w.t === 'brace' ? w.v : this.word(w), w.line ?? line), line); if (this.step) this.step.test = r; return r; }
  body(w) { return this.run(this.word(w), w.line); }
  loop(f) { try { f(); } catch (e) { if (!(e instanceof Flow)) throw e; if (e.k === 'break') return false; if (e.k !== 'continue') throw e; } return true; }
}
const usage = (line, t) => { throw new TclError(`wrong # args: should be "${t}"`, line); };
const raw = f => Object.assign(f, { raw: true });
const CORE = {
  set: (I, a, l) => a.length === 1 ? I.get(a[0], l) : a.length === 2 ? I.set(a[0], a[1], l) : usage(l, 'set varName ?newValue?'),
  unset: (I, a, l) => { const q = a[0] === '-nocomplain'; for (const n of a.slice(q || a[0] === '--' ? 1 : 0)) I.unset(n, l, q); },
  incr: (I, a, l) => I.set(a[0], int(I.get(a[0], l), l) + (a[1] === undefined ? 1 : int(a[1], l)), l),
  append: (I, a, l) => I.set(a[0], (I.has(a[0]) ? I.get(a[0], l) : '') + a.slice(1).join(''), l),
  lappend: (I, a, l) => I.set(a[0], [...(I.has(a[0]) && I.get(a[0], l) ? [I.get(a[0], l)] : []), ...a.slice(1).map(quoteItem)].join(' '), l),
  if: raw((I, w, l) => {
    let i = 1; const st = I.step;
    for (;;) {
      if (!w[i]) usage(l, 'if test script'); const ok = I.test(w[i++], l); if (w[i] && w[i].v === 'then') i++; const b = w[i++]; if (!b) throw new TclError('wrong # args: no script following expression in "if"', l);
      if (ok) { if (st) st.went = b.line; return I.body(b); }
      if (!w[i]) return ''; if (w[i].v === 'elseif') { i++; continue; } if (w[i].v === 'else') i++; if (!w[i]) throw new TclError('wrong # args: no script following "else"', l); if (st) st.went = w[i].line; return I.body(w[i]);
    }
  }),
  while: raw((I, w, l) => { if (w.length !== 3) usage(l, 'while test command'); while (I.test(w[1], l) && I.loop(() => I.body(w[2]))) if (++I.count > MAX_COMMANDS) throw new Unsupported('a loop that does not end', l); }),
  for: raw((I, w, l) => { if (w.length !== 5) usage(l, 'for start test next command'); I.body(w[1]); while (I.test(w[2], l) && I.loop(() => I.body(w[4]))) { I.body(w[3]); if (++I.count > MAX_COMMANDS) throw new Unsupported('a loop that does not end', l); } }),
  foreach: raw((I, w, l) => {
    if (w.length < 4 || w.length % 2) usage(l, 'foreach varList list ?varList list ...? command'); const sets = []; for (let i = 1; i < w.length - 1; i += 2) sets.push([splitList(I.word(w[i])), splitList(I.word(w[i + 1]))]);
    const n = Math.max(...sets.map(([v, x]) => Math.ceil(x.length / v.length))); for (let k = 0; k < n; k++) { for (const [v, x] of sets) v.forEach((name, j) => I.set(name, x[k * v.length + j] ?? '', l)); if (!I.loop(() => I.body(w[w.length - 1]))) break; }
  }),
  switch: raw((I, w, l) => {
    let i = 1, mode = 'exact', ci = false; for (; w[i] && w[i].t === 'bare' && w[i].v[0] === '-'; i++) { if (w[i].v === '--') { i++; break; } if (w[i].v === '-nocase') throw new TclError('bad option "-nocase": must be -exact, -glob, -regexp, or --', w[i].line); mode = w[i].v.slice(1); if (!/^(exact|glob|regexp)$/.test(mode)) throw new TclError(`bad option "${w[i].v}": must be -exact, -glob, -regexp, or --`, l); }
    const st = I.step, v = I.word(w[i++]), rest = w.length - i === 1 ? (parse(w[i].t === 'brace' ? w[i].v : I.word(w[i]), w[i].line, true)[0]?.words || []) : w.slice(i); if (rest.length % 2) throw new TclError('extra switch pattern with no body', l);
    for (let k = 0; k < rest.length; k += 2) { const p = w.length - i === 1 ? rest[k].v.replace(/\\([\s\S])/g, (t, c) => rest[k].t === 'brace' ? t : ESC[c] ?? c) : I.word(rest[k]);
      if (!(p === 'default' && k === rest.length - 2 || (mode === 'glob' ? glob(p, v, ci) : mode === 'regexp' ? regex(p, '', l).test(v) : p === v))) continue;
      while (rest[k + 1].v === '-') { k += 2; if (!rest[k + 1]) throw new TclError(`no body specified for pattern "${p}"`, l); } if (st) { st.went = rest[k + 1].line; st.arm = p; } return I.run(rest[k + 1].v, rest[k + 1].line); }
    if (st) st.arm = null; return '';
  }),
  catch: raw((I, w, l) => { let r = '', code = 0; try { r = I.body(w[1]); } catch (e) { if (e instanceof Flow) { code = { return: 2, break: 3, continue: 4 }[e.k]; r = e.v; } else if (e instanceof TclError && !e.fatal) { code = 1; r = e.message; if (I.step) I.step.caught = e.message; } else throw e; } if (w[2]) I.set(I.word(w[2]), r, l); return code; }),
  expr: raw((I, w, l) => w.length < 2 ? usage(l, 'expr arg ?arg ...?') : show(w.length === 2 && w[1].t === 'brace' ? I.expr(w[1].v, w[1].line) : I.expr(w.slice(1).map(x => I.word(x)).join(' '), l))),
  return: (I, a) => { throw new Flow('return', a[a.length - 1] ?? ''); }, break: () => { throw new Flow('break'); }, continue: () => { throw new Flow('continue'); },
  error: (I, a, l) => { throw new TclError(a[0] || '', l); }, eval: (I, a, l) => I.run(a.join(' '), l), subst: (I, a, l) => a.length === 1 ? I.subst(parts(a[0], l)) : (() => { throw new Unsupported(`subst ${a[0]}`, l); })(),
  list: (I, a) => joinList(a), concat: (I, a) => a.map(x => x.trim()).filter(Boolean).join(' '), join: (I, a) => splitList(a[0]).join(a[1] ?? ' '),
  split: (I, a) => { const ch = a[1] ?? ' \n\t\r'; if (ch === '') return joinList([...a[0]]); if (a[0] === '') return ''; const out = ['']; for (const c of a[0]) if (ch.includes(c)) out.push(''); else out[out.length - 1] += c; return joinList(out); },
  llength: (I, a) => splitList(a[0]).length, lindex: (I, a) => a.slice(1).reduce((s, i) => { const x = splitList(s); return i === '' ? s : x[index(i, x.length)] ?? ''; }, a[0]),
  lrange: (I, a) => { const x = splitList(a[0]); return joinList(x.slice(Math.max(0, index(a[1], x.length)), index(a[2], x.length) + 1)); },
  lreplace: (I, a) => { const x = splitList(a[0]), f = Math.max(0, index(a[1], x.length)), t = index(a[2], x.length); x.splice(f, Math.max(0, t - f + 1), ...a.slice(3)); return joinList(x); },
  linsert: (I, a) => { const x = splitList(a[0]); x.splice(a[1] === 'end' ? x.length : Math.max(0, index(a[1], x.length)), 0, ...a.slice(2)); return joinList(x); },
  lsearch: (I, a, l) => { let m = '-glob', b = a; if (a.length > 2) { m = a[0]; b = a.slice(1); } if (!/^-(exact|glob|regexp)$/.test(m) || b.length !== 2) throw new Unsupported(`lsearch ${a.slice(0, -2).join(' ')}`, l); return splitList(b[0]).findIndex(x => m === '-exact' ? x === b[1] : m === '-glob' ? glob(b[1], x) : regex(b[1], '', l).test(x)); },
  lsort: (I, a, l) => { const o = a.slice(0, -1); if (o.some(x => !/^-(ascii|integer|real|unique|increasing|decreasing)$/.test(x))) throw new Unsupported(`lsort ${o.join(' ')}`, l); const n = o.includes('-integer') || o.includes('-real'); let x = splitList(a[a.length - 1]); if (n) x.forEach(v => { if (num(v) === null) throw new TclError(`expected integer but got "${v}"`, l); }); x.sort((p, q) => n ? num(p) - num(q) : p < q ? -1 : p > q ? 1 : 0); if (o.includes('-decreasing')) x.reverse(); if (o.includes('-unique')) x = [...new Set(x)]; return joinList(x); },
  info: (I, a, l) => { if (a[0] === 'exists') return +I.has(a[1]); throw new Unsupported(`info ${a[0]}`, l); },
  array: (I, a, l) => { const v = I.store(a[1]).get(I.key(a[1])), M = v instanceof Map ? v : new Map(), pick = [...M].filter(([k]) => a[2] === undefined || glob(a[2], k)); switch (a[0]) { case 'exists': return +(v instanceof Map); case 'size': return M.size; case 'names': return joinList(pick.map(x => x[0])); case 'get': return joinList(pick.flat()); case 'set': { const x = splitList(a[2]); if (x.length % 2) throw new TclError('list must have an even number of elements', l); for (let i = 0; i < x.length; i += 2) I.set(`${a[1]}(${x[i]})`, x[i + 1], l); return ''; } case 'unset': for (const [k] of pick) M.delete(k); return ''; } throw new Unsupported(`array ${a[0]}`, l); },
  string: (I, a, l) => stringCmd(a, l),
  regexp: (I, a, l) => { const o = []; while (a[0]?.[0] === '-') { const x = a.shift(); if (x === '--') break; o.push(x); } if (o.some(x => !/^-(nocase|all|inline|line)$/.test(x))) throw new Unsupported(`regexp ${o.join(' ')}`, l); const all = o.includes('-all'), re = regex(a[0], `${o.includes('-nocase') ? 'i' : ''}${o.includes('-line') ? 'm' : ''}${all ? 'g' : ''}`, l), ms = all ? [...a[1].matchAll(re)] : [re.exec(a[1])].filter(Boolean); if (o.includes('-inline')) return joinList(ms.flatMap(m => [...m].map(x => x ?? ''))); if (ms.length) a.slice(2).forEach((v, i) => I.set(v, ms[ms.length - 1][i] ?? '', l)); return ms.length; },
  regsub: (I, a, l) => { const o = []; while (a[0]?.[0] === '-') { const x = a.shift(); if (x === '--') break; o.push(x); } if (o.some(x => !/^-(nocase|all)$/.test(x))) throw new Unsupported(`regsub ${o.join(' ')}`, l); let n = 0; const re = regex(a[0], `${o.includes('-nocase') ? 'i' : ''}${o.includes('-all') ? 'g' : ''}`, l), r = a[1].replace(re, (...m) => { n++; return a[2].replace(/\\(\d)|\\(.)|&/g, (t, d, c) => d !== undefined ? (typeof m[d] === 'string' ? m[d] : '') : c !== undefined ? c : m[0]); }); if (a[3] === undefined) return r; I.set(a[3], r, l); return n; },
  format: (I, a, l) => { let k = 1; return a[0].replace(/%(-)?(0)?(\d+|\*)?(?:\.(\d+))?l?([sdiuxXocfeg%])/g, (t, left, zero, w, p, c) => { if (c === '%') return '%'; if (w === '*') w = a[k++]; if (k >= a.length) throw new TclError('not enough arguments for all format specifiers', l); const v = a[k++]; let s = c === 's' ? (p !== undefined ? v.slice(0, +p) : v) : /[fe g]/.test(c) ? (n => { if (n === null) throw new TclError(`expected floating-point number but got "${v}"`, l); return c === 'f' ? (+n).toFixed(p ?? 6) : c === 'e' ? (+n).toExponential(p ?? 6) : String(+(+n).toPrecision(p ?? 6)); })(num(v)) : c === 'c' ? String.fromCharCode(int(v, l)) : (n => c === 'x' ? n.toString(16) : c === 'X' ? n.toString(16).toUpperCase() : c === 'o' ? n.toString(8) : String(n))(int(v, l)); w = Math.min(+w || 0, 10000); return left ? s.padEnd(w) : zero && c !== 's' ? (s[0] === '-' ? '-' + s.slice(1).padStart(w - 1, '0') : s.padStart(w, '0')) : s.padStart(w); }); },
  call: (I, a, l) => { const [r, n] = a[0].includes('::') ? [a[0].slice(0, a[0].lastIndexOf('::')), a[0].slice(a[0].lastIndexOf('::') + 2)] : [I.rule, a[0]], p = I.procs.get(`${bare(r)}::${n}`); if (!p) throw new TclError(`can't find proc "${a[0]}"`, l); const args = a.slice(1), names = splitList(p.args), old = I.vars, oldRule = I.rule; I.vars = new Map(); try { names.forEach((x, i) => { const [k, d] = splitList(x); if (k === 'args' && i === names.length - 1) I.vars.set('args', joinList(args.slice(i))); else if (args[i] !== undefined || d !== undefined) I.vars.set(k, args[i] ?? d); else throw new TclError(`wrong # args: should be "${n} ${p.args}"`, l); }); if (args.length > names.length && names[names.length - 1] !== 'args') throw new TclError(`wrong # args: should be "${n} ${p.args}"`, l); I.rule = p.rule; try { return I.run(p.body, p.line); } catch (e) { if (e instanceof Flow && e.k === 'return') return e.v; throw e; } } finally { I.vars = old; I.rule = oldRule; } },
};
const bare = n => String(n || '').replace(/^\/Common\//, '');
const TRIM = (s, set, side) => { const ch = set ?? ' \t\r\n\v\f'; let a = 0, b = s.length; if (side !== 'right') while (a < b && ch.includes(s[a])) a++; if (side !== 'left') while (b > a && ch.includes(s[b - 1])) b--; return s.slice(a, b); };
const IS = { integer: s => { const n = num(s); return n !== null && !real(n); }, digit: s => /^\d*$/.test(s), alpha: s => /^\p{L}*$/u.test(s), alnum: s => /^[\p{L}\p{N}]*$/u.test(s), upper: s => /^\p{Lu}*$/u.test(s), lower: s => /^\p{Ll}*$/u.test(s), space: s => /^\s*$/.test(s), xdigit: s => /^[0-9a-f]*$/i.test(s), double: s => num(s) !== null, boolean: s => /^(true|false|yes|no|on|off|0|1)$/i.test(s), true: s => /^(true|yes|on|1)$/i.test(s), false: s => /^(false|no|off|0)$/i.test(s), ascii: s => /^[\0-\x7f]*$/.test(s), punct: s => /^[\p{P}]*$/u.test(s), print: s => /^[^\p{Cc}]*$/u.test(s), wordchar: s => /^\w*$/.test(s) };
function stringCmd(a, l) {
  const [c, ...x] = a, s = x[0] ?? '', need = n => { if (x.length < n) usage(l, `string ${c} string ...`); };
  switch (c) {
    case 'length': need(1); return s.length; case 'bytelength': return new TextEncoder().encode(s).length;
    case 'tolower': need(1); return s.toLowerCase(); case 'toupper': need(1); return s.toUpperCase(); case 'totitle': return s.slice(0, 1).toUpperCase() + s.slice(1).toLowerCase();
    case 'trim': return TRIM(s, x[1]); case 'trimleft': return TRIM(s, x[1], 'left'); case 'trimright': return TRIM(s, x[1], 'right');
    case 'index': need(2); return s[index(x[1], s.length)] ?? ''; case 'range': need(3); return s.slice(Math.max(0, index(x[1], s.length)), Math.max(0, index(x[2], s.length) + 1));
    case 'first': need(2); return x[1].indexOf(s, x[2] === undefined ? 0 : index(x[2], x[1].length)); case 'last': need(2); return x[1].lastIndexOf(s);
    case 'repeat': { const n = Math.max(0, int(x[1], l)); if (s.length * n > MAX_TEXT) throw new Unsupported('a value of more than 1 MB', l); return s.repeat(n); }
    case 'replace': { const f = Math.max(0, index(x[1], s.length)), t = index(x[2], s.length); return t < f ? s : s.slice(0, f) + (x[3] ?? '') + s.slice(t + 1); }
    case 'match': { const ci = s === '-nocase', [p, t] = ci ? x.slice(1) : x; return +glob(p, t ?? '', ci); }
    case 'equal': case 'compare': { const ci = x[0] === '-nocase'; let [p, q] = ci ? x.slice(1) : x; if (/^-length$/.test(p)) throw new Unsupported(`string ${c} -length`, l); if (ci) { p = p.toLowerCase(); q = q.toLowerCase(); } return c === 'equal' ? +(p === q) : p < q ? -1 : +(p > q); }
    case 'map': { const ci = s === '-nocase', [m, t] = ci ? x.slice(1) : x, L = splitList(m); if (L.length % 2) throw new TclError('char map list unbalanced', l); let o = ''; const T = ci ? t.toLowerCase() : t; for (let i = 0; i < t.length;) { let hit = false; for (let k = 0; k < L.length; k += 2) if (L[k] && T.startsWith(ci ? L[k].toLowerCase() : L[k], i)) { o += L[k + 1]; i += L[k].length; hit = true; break; } if (!hit) o += t[i++]; } return o; }
    case 'is': { const strict = x[1] === '-strict', t = x[strict ? 2 : 1]; if (!Object.hasOwn(IS, s)) throw new TclError(`bad class "${s}"`, l); return +(t === '' ? !strict : IS[s](t)); }
    case 'reverse': throw new TclError('bad option "reverse": it came with Tcl 8.5, and TMOS runs 8.4', l);
  }
  throw new TclError(`bad option "${c}" for string`, l);
}

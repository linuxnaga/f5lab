/* ---------- Cipher strings, cipher groups and handshakes ----------
 * What a BIG-IP cipher string expands to, which protocol versions and suites a client-ssl profile then accepts, and
 * what each client in data.js negotiates with it. The expansion follows real "tmm --clientciphers" output (test.js
 * holds the listings it is checked against). BIG-IP's lists differ a little per version, so a pasted listing from
 * the person's own box replaces the built-in one.
 */
const PROTOS = ['SSL3', 'TLS1', 'TLS1.1', 'TLS1.2', 'TLS1.3'];
const PNAME = { SSL3: 'SSL 3', TLS1: 'TLS 1.0', 'TLS1.1': 'TLS 1.1', 'TLS1.2': 'TLS 1.2', 'TLS1.3': 'TLS 1.3', DTLS1: 'DTLS 1.0' };
const NO = { SSL3: 'no-sslv3', TLS1: 'no-tlsv1', 'TLS1.1': 'no-tlsv1.1', 'TLS1.2': 'no-tlsv1.2', 'TLS1.3': 'no-tlsv1.3', DTLS1: 'no-dtls' };
const suites = SUITES.split('\n').map(l => { const [id, name, bits, enc, mac, kx] = l.split(' '); return { id: +id, name, bits: +bits, enc, mac, kx, exp: /^EXP/.test(name) }; });
const byId = new Map(suites.map(s => [s.id, s]));
// The same suite under the names OpenSSL and the RFCs use.
const byName = new Map(suites.map(s => [s.name.toUpperCase(), s]));
for (const s of suites) {
  if (/^ECDHE-RSA-AES\d+-CBC-SHA$/.test(s.name)) byName.set(s.name.replace('-CBC', ''), s);
  if (s.enc === 'CHACHA20') byName.set(s.name.replace('-SHA256', ''), s);
  if (s.kx === 'TLS13') byName.set(s.name.replace(/^TLS13-/, 'TLS_').replace(/-/g, '_'), s);
}
for (const [a, id] of Object.entries({ TLS_CHACHA20_POLY1305_SHA256: 4867, TLS_AES_128_GCM_SHA256: 4865, TLS_AES_256_GCM_SHA384: 4866 })) byName.set(a, byId.get(id));
const EC = /^ECDH/;
function protosOf(s, v) {
  if (s.kx === 'TLS13') return ['TLS1.3'];
  if (s.exp) return ['SSL3'];
  if (/^(SHA256|SHA384|AEAD)$/.test(s.mac)) return ['TLS1.2'];
  if (s.kx === 'ADH') return ['SSL3', 'TLS1'];
  return [...(EC.test(s.kx) ? [] : ['SSL3']), 'TLS1', 'TLS1.1', 'TLS1.2', ...(/^(RSA|DHE_RSA)$/.test(s.kx) && /AES|3DES/.test(s.enc) || has13(v) && s.kx === 'ECDHE_RSA' && s.enc === 'AES' ? ['DTLS1'] : [])];
}

const NEW_KX = ['ECDHE_RSA', 'ECDH_RSA', 'RSA', 'ECDHE_ECDSA', 'ECDH_ECDSA', 'DHE_RSA', 'DHE_DSS', 'ADH', 'TLS13'], OLD_KX = ['ECDHE_RSA', 'ECDHE_ECDSA', 'DHE_RSA', 'DHE_DSS', 'ADH', 'ECDH_RSA', 'ECDH_ECDSA', 'RSA', 'TLS13'];
const FAM = { 'AES-GCM': 0, AES: 0, CHACHA20: 1, CAMELLIA: 2, '3DES': 3, RC4: 4, DES: 5 }, HASH = s => s.enc === 'AES-GCM' ? 0 : s.mac === 'SHA' ? 1 : 2;
const rank = (list, x) => list.indexOf(x);
// Versions from 13.1 on list suites by key exchange and 128 bits first; the ones before by strength.
const isNew = v => !v || v[0] > 13 || v[0] === 13 && v[1] >= 1, has13 = v => !v || v[0] > 14 || v[0] === 14 && v[1] >= 1;
function universe(v) {
  const n = isNew(v), l = suites.filter(s => (has13(v) || s.kx !== 'TLS13') && (has13(v) || s.enc !== 'CHACHA20') && (n || s.enc !== 'CAMELLIA')).slice();
  const old = s => s.enc === 'AES-GCM' ? 0 : s.mac === 'SHA' ? 2 : 1;
  l.sort(n ? (a, b) => rank(NEW_KX, a.kx) - rank(NEW_KX, b.kx) || FAM[a.enc] - FAM[b.enc] || a.bits - b.bits || HASH(a) - HASH(b) || a.id - b.id
    : (a, b) => b.bits - a.bits || rank(OLD_KX, a.kx) - rank(OLD_KX, b.kx) || old(a) - old(b) || a.id - b.id);
  return l.flatMap(s => protosOf(s, v).map(p => ({ s, p })));
}
const OLD_DEFAULT = 'DHE+AES-GCM:DHE+AES:DHE+3DES:RSA+AES-GCM:RSA+AES:RSA+3DES:ECDHE+AES-GCM:ECDHE+AES:ECDHE+3DES';
const inDefault = e => e.p !== 'SSL3' && !e.s.exp && (e.s.kx === 'TLS13' ? e.s.enc === 'AES-GCM' : /^(ECDHE_RSA|RSA|ECDHE_ECDSA|DHE_RSA)$/.test(e.s.kx) && (/^AES/.test(e.s.enc) || e.s.enc === 'CAMELLIA' && !EC.test(e.s.kx)));

const PROTO_WORD = { SSLV3: 'SSL3', TLSV1: 'TLS1', TLSV1_0: 'TLS1', TLSV1_1: 'TLS1.1', TLSV1_2: 'TLS1.2', TLSV1_3: 'TLS1.3', DTLSV1: 'DTLS1' };
const KX_WORD = { ECDHE: 'ECDHE_RSA', ECDHE_RSA: 'ECDHE_RSA', ECDHE_ECDSA: 'ECDHE_ECDSA', ECDH_RSA: 'ECDH_RSA', ECDH_ECDSA: 'ECDH_ECDSA', DHE: 'DHE_RSA', EDH: 'DHE_RSA', DHE_RSA: 'DHE_RSA', EDH_RSA: 'DHE_RSA', DHE_DSS: 'DHE_DSS', EDH_DSS: 'DHE_DSS', ADH: 'ADH', ANULL: 'ADH', RSA: 'RSA' };
const ENC_WORD = { AES: 'AES', 'AES-GCM': 'AES-GCM', '3DES': '3DES', RC4: 'RC4', CAMELLIA: 'CAMELLIA', CHACHA20: 'CHACHA20', 'CHACHA20-POLY1305': 'CHACHA20' };
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// One word of a cipher string -> a test on an entry, or null when BIG-IP does not know the word.
function word(w) {
  const u = w.toUpperCase();
  if (u === 'ALL') return () => true;
  if (u === 'NATIVE') return e => e.p !== 'SSL3' && !e.s.exp;
  if (u === 'COMPAT') return e => e.p === 'SSL3';
  if (u === 'DEFAULT') return inDefault;
  if (u === 'HIGH') return e => e.s.bits > 128;
  if (u === 'MEDIUM') return e => e.s.bits === 128;
  if (u === 'LOW') return e => e.s.bits < 128 && !e.s.exp;
  if (/^EXP(ORT)?$/.test(u)) return e => e.s.exp;
  if (u === 'SSLV2') return () => false;
  if (has(PROTO_WORD, u)) return e => e.p === PROTO_WORD[u];
  if (has(KX_WORD, u)) return e => e.s.kx === KX_WORD[u];
  if (has(ENC_WORD, u)) return e => e.s.enc === ENC_WORD[u];
  if (u === 'DES') return e => e.s.enc === 'DES';
  if (u === 'SHA' || u === 'SHA1') return e => e.s.mac === 'SHA';
  if (/^(SHA256|SHA384|MD5)$/.test(u)) return e => e.s.mac === u;
  const s = byName.get(u); if (s) return e => e.s === s;
  return null;
}
const key = e => e.s.id + e.p;
/* A cipher string -> { list: [{ s, p }] in BIG-IP's order, unknown: [words], notes }.
 * seed: { string, list } from a pasted listing: used when the string is that one, or starts with it. */
function expand(str, v, seed) {
  const all = universe(v), killed = new Set(), unknown = [], notes = []; let list = [];
  str = String(str || '').trim(); let rest = str;
  if (seed && (str === seed.string || str.startsWith(`${seed.string}:`))) { list = seed.list.slice(); rest = str.slice(seed.string.length + 1); }
  for (const raw of rest.split(/[:,\s]+/).filter(Boolean)) {
    if (raw[0] === '@') { if (/^@STRENGTH$/i.test(raw)) list = list.map((e, i) => [e, i]).sort((a, b) => b[0].s.bits - a[0].s.bits || a[1] - b[1]).map(x => x[0]); else notes.push(`${raw} changes the order in a way that is not modelled here.`); continue; }
    const op = /^[!+-]/.test(raw) ? raw[0] : '', words = (op ? raw.slice(1) : raw).split('+').filter(Boolean), tests = words.map(word);
    if (!words.length) continue;
    words.forEach((w, i) => { if (!tests[i] && !unknown.includes(w)) unknown.push(w); });
    if (tests.includes(null)) continue;                                                // as on BIG-IP: the term matches nothing
    const hit = e => tests.every(t => t(e));
    if (op === '!') { for (const e of all) if (hit(e)) killed.add(key(e)); list = list.filter(e => !hit(e)); }
    else if (op === '-') list = list.filter(e => !hit(e));
    else if (op === '+') list = [...list.filter(e => !hit(e)), ...list.filter(hit)];
    else {
      const at = new Set(list.map(key)), add = e => { const k = key(e); if (!at.has(k) && !killed.has(k)) { at.add(k); list.push(e); } };
      if (!isNew(v) && words.length === 1 && /^DEFAULT$/i.test(words[0])) expand(OLD_DEFAULT, v).list.filter(e => e.p !== 'SSL3').forEach(add);
      else { const ssl3 = /^(SSLV3|ALL|COMPAT)$/i; all.filter(e => (e.p !== 'SSL3' || words.some(w => ssl3.test(w))) && hit(e)).forEach(add); }
    }
  }
  return { list, unknown, notes };
}
// "tmm --clientciphers" output -> entries. Older versions have a METHOD column; both are read.
function readListing(t) {
  const list = [], seen = new Set(); let strange = 0;
  for (const l of String(t).split('\n')) {
    const m = /^\s*\d{1,4}:?\s+(\d{1,5})\s+([A-Z][\w-]{2,60})\s+\d{1,3}\s+((?:D?TLS|SSL)[\d.]{1,4})\s/.exec(l); if (!m) continue;
    const s = byId.get(+m[1]), p = m[3].replace(/^TLS1\.0$/, 'TLS1'); if (!s || !has(PNAME, p)) { strange++; continue; }
    const e = { s, p }; if (!seen.has(key(e))) { seen.add(key(e)); list.push(e); }
  }
  const c = /--clientciphers\s+(['"]?)([^\n'"|]{1,2000})\1/.exec(t);
  return { list, strange, string: c ? c[2].trim() : '' };
}

/* Cipher rules and groups */
const BUILTIN = { 'f5-default': 'DEFAULT', 'f5-aes': 'AES', 'f5-ecc': 'ECDHE:ECDHE_ECDSA', 'f5-secure': 'ECDHE:RSA:!SSLV3:!RC4:!EXP:!DES' };
const tail = n => String(n || '').replace(/^\/([^/]+\/)*/, ''), CURVE = { SECP256R1: 23, P256: 23, SECP384R1: 24, P384: 24, SECP521R1: 25, P521: 25, X25519: 29 };
const CURVE_NAME = { 23: 'P-256', 24: 'P-384', 25: 'P-521', 29: 'X25519' };
function groupOf(M, name) {
  const g = M && M.objects.find(o => o.kind === 'ltm cipher group' && tail(o.name) === tail(name));
  if (!g) return has(BUILTIN, tail(name)) ? { name, allow: [tail(name)], require: [], exclude: [], ordering: 'default' } : null;
  const names = k => sub(g.entries, k).map(e => e.key).filter(Boolean);
  return { name, allow: names('allow'), require: names('require'), exclude: names('exclude'), ordering: val(g.entries, 'ordering') || 'default' };
}
function ruleOf(M, name) {
  const r = M && M.objects.find(o => o.kind === 'ltm cipher rule' && tail(o.name) === tail(name));
  if (!r) return has(BUILTIN, tail(name)) ? { cipher: BUILTIN[tail(name)], dh: '' } : null;
  return { cipher: val(r.entries, 'cipher') || 'DEFAULT', dh: val(r.entries, 'dh-groups') };
}
function expandGroup(M, name, v, extra, seed) {
  const g = groupOf(M, name), out = { list: [], unknown: [], notes: [], curves: null }; if (!g) { out.notes.push(`Cipher group ${tail(name)} is not in this config, so its suites are not known.`); out.missing = true; return out; }
  const of = n => { const r = ruleOf(M, n); if (!r) { out.notes.push(`Cipher rule ${tail(n)} is not in this config.`); out.missing = true; return []; } const x = expand(r.cipher, v, seed); out.unknown.push(...x.unknown); out.notes.push(...x.notes); if (r.dh && !/DEFAULT/i.test(r.dh)) { const c = r.dh.split(/[:,\s]+/).map(w => CURVE[w.toUpperCase().replace(/-/g, '')]).filter(Boolean); if (c.length) out.curves = [...new Set([...(out.curves || []), ...c])]; } return x.list; };
  const at = new Set(); for (const n of g.allow) for (const e of of(n)) if (!at.has(key(e))) { at.add(key(e)); out.list.push(e); }
  const curves = out.curves;
  for (const n of g.require) { const k = new Set(of(n).map(key)); out.list = out.list.filter(e => k.has(key(e))); }
  for (const n of g.exclude) { const k = new Set(of(n).map(key)); out.list = out.list.filter(e => !k.has(key(e))); }
  if (extra) { const k = new Set(expand(extra, v).list.map(key)); out.list = out.list.filter(e => !k.has(key(e))); }
  if (g.ordering === 'strength') out.list = out.list.map((e, i) => [e, i]).sort((a, b) => b[0].s.bits - a[0].s.bits || a[1] - b[1]).map(x => x[0]);
  else if (g.ordering !== 'default') out.notes.push(`The group orders its suites by ${g.ordering}, which is not modelled here.`);
  out.curves = curves; return out;
}

/* Clients */
const clients = CLIENTS.split('\n').map((l, i) => { const [kind, name, os, lo, hi, note, ids, curves] = l.split('|'); return { id: `c${i}`, kind, name, os, lo, hi, sni: note !== 'nosni', suites: ids.split(' ').map(Number), curves: curves ? curves.split(' ').map(Number) : [] }; });
// A client the person describes: names or ids of its suites (also "openssl ciphers -V" lines), and its versions.
function makeClient(name, text, lo, hi) {
  const ids = [], bad = [];
  for (const m of String(text).matchAll(/0x([0-9a-f]{2})\s*,\s*0x([0-9a-f]{2})[^\n]*|0x([0-9a-f]{4})\b|[A-Za-z][\w-]{4,60}/gi)) {
    const id = m[1] ? parseInt(m[1] + m[2], 16) : m[3] ? parseInt(m[3], 16) : (byName.get(m[0].toUpperCase()) || {}).id;
    if (byId.has(id)) { if (!ids.includes(id)) ids.push(id); } else if (bad.length < 20) bad.push(m[0].slice(0, 60));
  }
  const a = PROTOS.includes(lo) ? lo : 'TLS1', b = PROTOS.includes(hi) ? hi : 'TLS1.2';
  return { client: { id: '', kind: 'Yours', name: String(name || 'My client').slice(0, 80), os: '', lo: PROTOS.indexOf(a) <= PROTOS.indexOf(b) ? a : b, hi: b, sni: true, suites: ids, curves: [23, 24, 29], own: true }, bad };
}

/* One handshake. server: { list, opts, certs: Set of 'RSA' | 'ECDSA', group: a cipher group is used, curves } */
const fits = (S, s) => s.kx === 'TLS13' || s.kx === 'ADH' || (/_ECDSA$/.test(s.kx) ? S.certs.has('ECDSA') : s.kx === 'DHE_DSS' || s.kx === 'ECDH_RSA' ? false : S.certs.has('RSA'));
function offered(S) { return S.list.filter(e => !S.opts.includes(NO[e.p]) && !(e.p === 'TLS1.3' && !S.group) && !(e.p === 'DTLS1') && !(S.opts.includes('no-tls') && /^TLS/.test(e.p)) && !(S.opts.includes('no-ssl') && e.p === 'SSL3') && fits(S, e.s)); }
const versions = S => PROTOS.filter(p => offered(S).some(e => e.p === p));
const span = l => !l.length ? 'nothing' : l.length === 1 ? PNAME[l[0]] : `${l.slice(0, -1).map(p => PNAME[p]).join(', ')} and ${PNAME[l.at(-1)]}`;
function handshake(S, c) {
  const all = offered(S), sv = versions(S), cv = PROTOS.slice(PROTOS.indexOf(c.lo), PROTOS.indexOf(c.hi) + 1), both = sv.filter(p => cv.includes(p)), p = both.at(-1);
  if (!sv.length) return { ok: false, why: S.list.some(e => !S.opts.includes(NO[e.p]) && !fits(S, e.s)) ? `None of the profile's ciphers works with its ${[...S.certs].join(' and ')} certificate.` : 'The profile accepts no version at all.' };
  if (!p) return { ok: false, why: `It speaks ${c.lo === c.hi ? PNAME[c.lo] : `${PNAME[c.lo]} to ${PNAME[c.hi]}`}; the profile accepts ${span(sv)}.` };
  const mine = new Set(c.suites), curves = S.curves || [23, 24, 29], sameCurve = !c.curves.length || c.curves.some(x => curves.includes(x)), shared = all.filter(e => e.p === p && mine.has(e.s.id)), hit = shared.find(e => sameCurve || !/^(ECDHE|TLS13)/.test(e.s.kx));
  if (hit) return { ok: true, p, s: hit.s };
  if (shared.length) return { ok: false, p, why: `They share ${PNAME[p]} and a cipher, but no elliptic curve: the profile allows ${curves.map(x => CURVE_NAME[x]).join(', ')}.` };
  const cert = S.list.some(e => e.p === p && mine.has(e.s.id) && !fits(S, e.s) && /ECDSA$|RSA$/.test(e.s.kx));
  return { ok: false, p, why: `Both speak ${PNAME[p]}, but they share no cipher${cert ? ` that works with the profile's ${[...S.certs].join(' and ')} certificate` : ''}.` };
}
// What is weak about a negotiated connection.
const weak = r => !r.ok ? [] : [...(PROTOS.indexOf(r.p) < 3 ? [PNAME[r.p]] : []), ...(/RC4|DES/.test(r.s.enc) ? [r.s.enc] : []), ...(r.s.kx === 'RSA' ? ['no forward secrecy'] : []), ...(r.s.kx === 'ADH' ? ['no certificate'] : []), ...(/^(AES|CAMELLIA)$/.test(r.s.enc) ? ['CBC'] : [])];

/* Profiles in a config */
function readProfiles(M, R, version) {
  const keyType = new Map(R.certs.map(c => [c.name, c.keyType]));
  return R.profiles.filter(p => p.client).map(p => {
    const types = p.chain.map(c => keyType.get(c.cert) || ''), certs = new Set(types.filter(t => t === 'RSA' || t === 'ECDSA')), guess = !certs.size; if (guess) certs.add('RSA');
    const group = p.group && p.group !== 'none' ? p.group : '';
    return { id: p.id, name: p.name, users: p.users, ciphers: group ? '' : p.ciphers && p.ciphers !== 'none' ? p.ciphers : 'DEFAULT', group, opts: p.explicit ? p.opts : ['dont-insert-empty-fragments', 'no-tlsv1.3'], explicit: p.explicit, certs, guess, version, sniRequire: p.sniRequire };
  });
}
const CUTS = [
  { k: 'norsa', label: 'Key exchange without forward secrecy (RSA)', terms: ['RSA'] },
  { k: 'nocbc', label: 'CBC ciphers', terms: ['AES', 'CAMELLIA', '3DES', 'DES'] },
  { k: 'no3des', label: '3DES and RC4', terms: ['3DES', 'RC4'] },
  { k: 'nosha', label: 'SHA-1 MACs', terms: ['SHA'] },
  { k: 'nodhe', label: 'DHE key exchange', terms: ['DHE'] },
];
/* A profile and a change -> the server before and after, and the tmsh that makes the change.
 * change: { drop: [protocols], add13, cuts: [k], string: a new cipher string or '' } */
function plan(M, P, change, seed) {
  const v = P.version, cur = P.group ? expandGroup(M, P.group, v, '', seed) : expand(P.ciphers, v, seed), notes = [];
  const before = { ...cur, opts: P.opts, certs: P.certs, group: !!P.group };
  const terms = [...new Set(CUTS.filter(c => (change.cuts || []).includes(c.k)).flatMap(c => c.terms))], base = tail(P.name).replace(/[^\w.-]/g, '_') || 'profile', path = P.name;
  const words = String(change.string || '').trim().split(/[:,\s]+/).filter(w => /^[!@+-]?[\w.+-]+$/.test(w)).join(':');
  let opts = P.opts.slice(), after, group = !!P.group, cmd = [], back = [], set = [];
  for (const p of change.drop || []) if (has(NO, p) && !opts.includes(NO[p])) opts.push(NO[p]);
  const want13 = change.add13 && has13(v); if (change.add13 && !has13(v)) notes.push('TLS 1.3 needs BIG-IP 14.1 or later.');
  if (want13) opts = opts.filter(o => o !== NO['TLS1.3']);
  const str = words || P.ciphers, full = [str, ...terms.map(t => `!${t}`)].filter(Boolean).join(':');
  if (P.group && !words) {                     // the group stays; a rule with what goes is added to its exclude list
    after = terms.length ? expandGroup(M, P.group, v, terms.join(':'), seed) : cur;
    if (want13 && !after.list.some(e => e.p === 'TLS1.3')) notes.push('The cipher group has no TLS 1.3 suite. Add a rule with TLSv1_3 to it.');
    if (terms.length) { cmd.push(`create ltm cipher rule ${path}_drop cipher '${terms.join(':')}'`, `modify ltm cipher group ${P.group} exclude add { ${path}_drop }`); back.push(`modify ltm cipher group ${P.group} exclude delete { ${path}_drop }`, `delete ltm cipher rule ${path}_drop`); notes.push(`The group ${tail(P.group)} may be used by other profiles: they change too.`); }
  } else if (want13 || P.group) {              // TLS 1.3 works only with a cipher group
    let s = full; if (want13 && !expand(s, v, seed).list.some(e => e.p === 'TLS1.3')) s += ':TLSv1_3';
    after = expand(s, v, seed); group = true;
    cmd.push(`create ltm cipher rule ${path}_rule cipher '${s}'`, `create ltm cipher group ${path}_group allow add { ${path}_rule }`); set.push(`cipher-group ${path}_group`, 'ciphers none');
    back.push(`delete ltm cipher group ${path}_group`, `delete ltm cipher rule ${path}_rule`);
  } else { after = expand(full, v, seed); if (full !== P.ciphers) set.push(`ciphers '${full}'`); }
  if (opts.join() !== P.opts.join()) set.push(`options { ${opts.join(' ')} }`);
  if (set.length) { cmd.push(`modify ltm profile client-ssl ${path} ${set.join(' ')}`); back.unshift(`modify ltm profile client-ssl ${path} ${[P.group ? `ciphers none cipher-group ${P.group}` : `cipher-group none ciphers '${P.ciphers}'`, `options { ${P.opts.join(' ')} }`].join(' ')}`); }
  if (!P.group && P.opts.every(o => o !== NO['TLS1.3']) && !want13) notes.push('TLS 1.3 is not disabled, but BIG-IP offers it only with a cipher group.');
  return { before, after: { ...after, opts, certs: P.certs, group }, cmd: cmd.map(c => `tmsh ${c}`), back: back.map(c => `tmsh ${c}`), notes: [...new Set([...notes, ...after.notes, ...cur.notes])], unknown: [...new Set([...cur.unknown, ...after.unknown])], missing: !!cur.missing, name: base };
}
/* Every client before and after: breaks, already (failed before too), fixed, changed, same. */
function compare(X, list = clients) {
  return list.map(c => { const a = handshake(X.before, c), b = handshake(X.after, c); return { c, a, b, state: a.ok && !b.ok ? 'breaks' : !a.ok && !b.ok ? 'already' : !a.ok ? 'fixed' : a.p !== b.p || a.s !== b.s ? 'changed' : 'same' }; });
}
// "tmsh show ltm profile client-ssl": how many handshakes used each version since the counters were reset.
const UNIT = { '': 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12 };
function readStats(t) {
  const out = []; let cur = null;
  for (const l of String(t).split('\n')) {
    const h = /^Ltm::Client\s?SSL Profile:\s*(\S{1,300})/i.exec(l.trim()); if (h) { cur = { name: h[1], counts: {} }; out.push(cur); continue; }
    const m = cur && /(SSL|TLS) Protocol Version (\d(?:\.\d)?)\s+(\d[\d.]{0,15})([KMGT]?)\b/.exec(l); if (!m) continue;
    const p = m[1] === 'SSL' ? `SSL${m[2]}` : m[2] === '1' || m[2] === '1.0' ? 'TLS1' : `TLS${m[2]}`; if (has(PNAME, p)) cur.counts[p] = Math.round(parseFloat(m[3]) * UNIT[m[4]]);
  }
  return out;
}

/* ---------- 2. Sanitizer ----------
 * Replaces what identifies a company in a BIG-IP config, so it can be shared, and keeps what
 * troubleshooting needs:
 *   - Addresses are mapped with a keyed, prefix-preserving scheme (each bit is flipped by an
 *     HMAC-SHA-256 of the bits before it), so two addresses in the same subnet stay in the same
 *     subnet, gateways stay on their self IP subnets and overlaps stay overlaps. Private ranges
 *     stay private, the last octet is kept, and masks, loopback, multicast and documentation
 *     addresses are left alone. Public addresses never land in a private or reserved range.
 *   - Domains, email addresses and MACs get consistent stand-ins.
 *   - Passwords, secrets, keys, community strings, LDAP DNs, hashes, PEM blocks, certificate
 *     subjects and (optionally) descriptions are redacted.
 *   - Object, partition and folder names are renamed (vs_3, pool_7), except built-in and
 *     generic ones such as external, internal or http.
 * The same key gives the same replacements, so later files can be sanitized to match.
 */
const { parseIp } = LTM;

/* SHA-256 and HMAC, small and synchronous, so this works the same in the page and in Node. */
const K256 = new Uint32Array([0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
function sha256(msg) {
  const l = msg.length, n = ((l + 9 + 63) >> 6) << 6, b = new Uint8Array(n); b.set(msg); b[l] = 0x80;
  const dv = new DataView(b.buffer); dv.setUint32(n - 4, l * 8); dv.setUint32(n - 8, Math.floor(l / 0x20000000));
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]), W = new Uint32Array(64);
  const r = (x, k) => (x >>> k) | (x << (32 - k));
  for (let o = 0; o < n; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) W[i] = (W[i - 16] + (r(W[i - 15], 7) ^ r(W[i - 15], 18) ^ (W[i - 15] >>> 3)) + W[i - 7] + (r(W[i - 2], 17) ^ r(W[i - 2], 19) ^ (W[i - 2] >>> 10))) >>> 0;
    let [a, b2, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + W[i]) >>> 0, t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b2) ^ (a & c) ^ (b2 & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b2; b2 = a; a = (t1 + t2) >>> 0;
    }
    H[0] += a; H[1] += b2; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer); H.forEach((x, i) => ov.setUint32(i * 4, x)); return out;
}
const utf8 = s => new TextEncoder().encode(s);
function hmacSha256(key, msg) {
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64); k.set(key);
  const ip = new Uint8Array(64 + msg.length), op = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  ip.set(msg, 64); op.set(sha256(ip), 64); return sha256(op);
}
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');

/* Address mapping */
const V4 = s => { const [a, b, c, d] = s.split('.').map(Number); return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0; };
const inV4 = (n, net, len) => len === 0 || (n >>> (32 - len)) === (V4(net) >>> (32 - len));
const KEEP4 = [['0.0.0.0', 8], ['127.0.0.0', 8], ['224.0.0.0', 3], ['192.0.2.0', 24], ['198.51.100.0', 24], ['203.0.113.0', 24]];
const FIX4 = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['169.254.0.0', 16], ['198.18.0.0', 15]];
const isMask4 = n => { const inv = (~n) >>> 0; return n !== 0 && (inv & (inv + 1)) === 0; };
const keep4 = n => isMask4(n) || KEEP4.some(([a, l]) => inV4(n, a, l));
const fix4 = n => (FIX4.find(([a, l]) => inV4(n, a, l)) || [0, 0])[1];
const special4 = n => keep4(n) || fix4(n) > 0;
const B = n => BigInt(n);
function fmt6(v) {
  const g = Array.from({ length: 8 }, (_, i) => Number((v >> B(112 - 16 * i)) & 0xffffn));
  let best = -1, bl = 1;
  for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && g[j] === 0) j++; if (j - i > bl) { best = i; bl = j - i; } }
  const h = g.map(x => x.toString(16));
  return best < 0 ? h.join(':') : `${h.slice(0, best).join(':')}::${h.slice(best + bl).join(':')}`;
}

function makeSanitizer(opts = {}) {
  const key = opts.key && opts.key.length ? (typeof opts.key === 'string' ? utf8(opts.key) : opts.key) : (globalThis.crypto && crypto.getRandomValues ? crypto.getRandomValues(new Uint8Array(32)) : utf8(String(Math.random())));
  const cache = new Map();
  const bit = (tag, i, prefix) => { const k = `${tag}${i}:${prefix}`; let r = cache.get(k); if (r === undefined) { r = hmacSha256(key, utf8(k))[0] & 1; cache.set(k, r); } return r; };
  const word = (tag, s) => hex(hmacSha256(key, utf8(tag + '\u0000' + s))).slice(0, 8);
  // Flip bits from..to-1 (bits counted from the top) of a `bits`-wide BigInt, each by a keyed function of the original bits above it.
  const mapBits = (v, bits, from, to, tag) => {
    let out = v;
    for (let i = from; i < to; i++) { const prefix = i === 0 ? 0n : v >> B(bits - i); if (bit(tag, i, prefix.toString(16))) out ^= 1n << B(bits - 1 - i); }
    return out;
  };
  // A network address (host bits all zero after /len) maps only its network bits, so it stays a
  // network address and its hosts, mapped in full, stay inside it.
  const ip4 = (n, len = 32) => {
    if (keep4(n)) return n;
    const to = len < 24 && (len === 0 || (n << len) === 0) ? len : 24, f = fix4(n);
    if (f) return Number(mapBits(B(n), 32, f, Math.max(f, to), '4:'));
    let x = B(n);
    for (let k = 0; k < 64; k++) { x = mapBits(x, 32, 0, to, '4:'); if (!special4(Number(x))) return Number(x); }
    return n;
  };
  const ip6 = (v, len = 128) => {
    const top = Number(v >> 112n);
    if (v < (1n << 32n) || (top >> 8) === 0xff || (v >> 96n) === 0x20010db8n) return v;                            // ::, ::1, multicast, documentation
    if ((v >> 32n) === 0xffffn) return (0xffffn << 32n) | B(ip4(Number(v & 0xffffffffn)));                       // IPv4-mapped
    const fixed = (top >> 6) === 0x3fa ? 10 : (top >> 9) === 0x7e ? 7 : (top >> 13) === 1 ? 3 : 8;              // fe80::/10, fc00::/7, 2000::/3
    const to = len < 112 && (v & ((1n << B(128 - len)) - 1n)) === 0n ? len : 112;
    return mapBits(v, 128, fixed, Math.max(fixed, to), '6:');
  };
  const S = { key, maps: { ip: new Map(), domain: new Map(), label: new Map(), email: new Map(), mac: new Map(), name: new Map() }, counts: { ip: 0, domain: 0, email: 0, mac: 0, secret: 0, name: 0, description: 0 }, originals: new Set(), mapIp: null };
  const rec = (kind, from, to) => { if (from !== to) { S.maps[kind].set(from, to); S.originals.add(from); } };
  S.mapIp = (text, len) => {
    const p = parseIp(text); if (!p) return text;
    let out;
    if (p.bits === 32) { const n = Number(p.v), m = ip4(n, len === undefined ? 32 : len); if (m === n) return text; out = [24, 16, 8, 0].map(s => (m >>> s) & 255).join('.'); }
    else { const m = ip6(p.v, len === undefined ? 128 : len); if (m === p.v) return text; out = fmt6(m); }
    const k = len === undefined ? text : `${text}/${len}`; if (!S.maps.ip.has(k)) rec('ip', k, len === undefined ? out : `${out}/${len}`);
    return out;
  };
  // Domains: the registered part becomes domainN.example, other labels hostN, common ones stay.
  const COMMON = new Set('www mail smtp imap pop api app apps login auth sso idp vpn portal ns ns1 ns2 dns ftp m cdn static img images admin dev test stage staging prod uat qa int ext internal external gw lb web secure shop store blog docs help support status autodiscover owa remote'.split(' '));
  const KEEP_DOMAIN = /(^|\.)(example\.(com|net|org)|example|test|invalid|localhost|f5\.com|in-addr\.arpa|ip6\.arpa)$/i, SLD = /^(co|com|net|org|gov|edu|ac|or|ne|go)$/i;
  const counter = { domain: 0, label: 0, email: 0 };
  S.mapDomain = d => {
    const low = d.toLowerCase(); if (KEEP_DOMAIN.test(low)) return d;
    if (S.maps.domain.has(low)) return S.maps.domain.get(low);
    const ls = low.split('.'), cut = ls.length > 2 && SLD.test(ls[ls.length - 2]) && ls[ls.length - 1].length === 2 ? 3 : 2;
    const reg = ls.slice(-cut).join('.');
    let regNew = S.maps.domain.get('@' + reg); if (!regNew) { regNew = `domain${++counter.domain}.example`; S.maps.domain.set('@' + reg, regNew); }
    const subs = ls.slice(0, -cut).map(l => { if (COMMON.has(l) || /^(ns|mx|dc|srv|host|node|web|app|db)?\d+$/.test(l)) return l; let x = S.maps.label.get(l); if (!x) { x = `host${++counter.label}`; S.maps.label.set(l, x); } return x; });
    const out = [...subs, regNew].join('.');
    rec('domain', low, out); S.originals.add(reg); return out;
  };
  S.mapEmail = e => { const [u, d] = e.split('@'), low = e.toLowerCase(); if (KEEP_DOMAIN.test(d)) return e; let x = S.maps.email.get(low); if (!x) { x = `user${++counter.email}@${S.mapDomain(d)}`; rec('email', low, x); } return x; };
  S.mapMac = m => { const low = m.toLowerCase().replace(/-/g, ':'); if (/^(00:){5}00$|^(ff:){5}ff$/.test(low)) return m; let x = S.maps.mac.get(low); if (!x) { const h = word('mac', low) + word('mac2', low); x = ['02', ...h.slice(0, 10).match(/../g)].join(':'); rec('mac', low, x); } return x; };
  return S;
}

const TLD = 'com|net|org|edu|gov|mil|int|io|co|uk|us|de|fr|nl|be|ch|at|es|it|se|no|dk|fi|pl|cz|ru|cn|jp|kr|in|au|nz|ca|br|mx|za|sg|hk|tw|ae|sa|il|ie|pt|gr|tr|ar|cl|lu|biz|info|me|tv|cc|ws|xyz|app|dev|cloud|online|site|tech|bank|local|lan|corp|internal|intranet|intra|home|ad';
const SECRET_KEY = /^([ \t]*)([\w-]*(?:password|passphrase|passwd|secret|psk|pre-shared-key|preshared-key|api-key|apikey|token|community|community-name|private-key)|bind-dn|search-base-dn|admin-dn|user-template|checksum|fingerprint|serial-number|contact|sys-contact|location|sys-location|snmp-community|username|user-name|bind-user)([ \t]+)(?!\{)(\S.*?)[ \t]*$/gm;
const TOKEN = new RegExp([
  String.raw`(?<email>[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})`,
  String.raw`(?<mac>(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-]))`,
  String.raw`(?<v6>(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?![\w:]))`,
  String.raw`(?<v4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d))`,
  String.raw`(?<dom>(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:${TLD})(?![A-Za-z0-9-]))`,
].join('|'), 'gi');

/* Names that say nothing about the company, or that BIG-IP itself defines, keep their name. */
const GENERIC = new Set('external internal dmz inside outside mgmt management ha failover sync mirror mirroring public private wan lan backend frontend web app db http https tcp udp dns ssl tls vlan vlan1 default any all none Common Drafts traffic-group-1 traffic-group-local-only device_trust_group gtm datasync-global-dg admin root 0 http-tunnel socks-tunnel'.split(' '));
const RENAME_KIND = /^(ltm (virtual|pool|node|monitor \S+|profile \S+|persistence \S+|rule|policy|snatpool|snat|data-group \S+|ifile|cipher (rule|group)|message-routing \S+ \S+)|net (vlan|self|route|trunk|tunnels tunnel|route-domain|vlan-group|ipsec \S+)|gtm (wideip \S+|pool \S+|server|datacenter|link|region|topology|prober-pool|listener|monitor \S+|rule)|apm (profile \S+|policy \S+|aaa \S+|resource \S+|sso \S+)|security (firewall \S+|dos profile|log profile|bot-defense profile)|asm policy|auth (user|partition|ldap|radius-server|tacacs)|sys (file \S+|application service|ifile)|pem \S+ \S+|cm (device|device-group|traffic-group)|wom \S+)$/;
const PREFIX = [[/^ltm virtual$/, 'vs'], [/^ltm pool$/, 'pool'], [/^ltm node$/, 'node'], [/^ltm monitor /, 'mon'], [/^ltm profile /, 'prof'], [/^ltm persistence /, 'persist'], [/^(ltm|gtm) rule$/, 'rule'], [/^ltm policy$/, 'policy'], [/^ltm (snatpool|snat)$/, 'snat'], [/^ltm data-group /, 'dg'],
  [/^net vlan$/, 'vlan'], [/^net self$/, 'self'], [/^net route$/, 'route'], [/^net trunk$/, 'trunk'], [/^net route-domain$/, 'rd'], [/^net tunnels/, 'tunnel'], [/^gtm wideip/, 'wideip'], [/^gtm pool/, 'gpool'], [/^gtm server$/, 'server'], [/^gtm datacenter$/, 'dc'], [/^apm /, 'apm'], [/^security firewall /, 'fw'],
  [/^asm policy$/, 'waf'], [/^auth user$/, 'user'], [/^auth partition$/, 'part'], [/^sys file /, 'file'], [/^cm device$/, 'device'], [/^cm device-group$/, 'devgroup'], [/^cm traffic-group$/, 'tg']];
const builtinName = (leaf, kind) => GENERIC.has(leaf) || /^(_sys_|f5[-_]|sys_)/i.test(leaf) || /^(ca-bundle|default)\.(crt|key)$/.test(leaf) || (/^ltm profile/.test(kind) && LTM_BUILTIN.profile.has(leaf)) || (/^ltm monitor/.test(kind) && LTM_BUILTIN.monitor.has(leaf)) || (/^ltm persistence/.test(kind) && LTM_BUILTIN.persist.has(leaf)) || /^\d+$/.test(leaf) || !!parseIp(leaf.replace(/%\d+$/, '')) || leaf.length < 3;
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function sanitize(files, opts = {}) {
  const o = { ips: true, domains: true, emails: true, macs: true, secrets: true, names: true, descriptions: true, ...opts };
  const S = opts.sanitizer || makeSanitizer({ key: opts.key });
  const one = text => {
    let t = String(text || '');
    // 1. Secrets
    if (o.secrets) {
      t = t.replace(/(-----BEGIN ([A-Z0-9 ]+)-----)[\s\S]*?(-----END \2-----)/g, (m, a, k, z) => { S.counts.secret++; return `${a}\nREDACTED\n${z}`; });
      t = t.replace(SECRET_KEY, (m, ind, k, sp, v) => { if (/^"?(none|)"?$/.test(v)) return m; S.counts.secret++; return `${ind}${k}${sp}${v.startsWith('"') ? '"REDACTED"' : 'REDACTED'}`; });
      t = t.replace(/(\bset\s+[\w:]*(?:key|secret|token|passw(?:or)?d|pwd|credential)\w*\s+)("[^"\n]*"|\{[^}\n]*\}|[^\s\]}]+)/gi, (m, a, v) => { S.counts.secret++; return a + (v[0] === '"' ? '"REDACTED"' : v[0] === '{' ? '{REDACTED}' : 'REDACTED'); });
      t = t.replace(/\$(?:M|1|2[aby]?|5|6|y)\$[^\s"{}]+/g, () => { S.counts.secret++; return '$REDACTED$'; });
      t = t.replace(/^([ \t]*(?:subject|issuer)[ \t]+)(.*)$/gm, (m, k, v) => k + v.replace(/\b(O|OU|L|ST|street|postalCode|emailAddress|serialNumber|CN)=([^,"/]+)/g, (x, f, v) => { if (f === 'CN' && new RegExp(`^(\\*\\.)?(?:[A-Za-z0-9-]+\\.)+(?:${TLD})$`, 'i').test(v.trim())) return x; S.counts.secret++; return `${f}=REDACTED`; }));
    }
    if (o.descriptions) t = t.replace(/^([ \t]*description[ \t]+)(?!none\s*$)(\S.*?)[ \t]*$/gm, (m, k, v) => { S.counts.description++; return `${k}${v.startsWith('"') ? '"REDACTED"' : 'REDACTED'}`; });
    // 2. Addresses, domains, email, MACs
    t = t.replace(TOKEN, (m, ...a) => {
      const g = a[a.length - 1], at = a[a.length - 3], src = a[a.length - 2];
      if (g.email) return o.emails ? (S.counts.email++, S.mapEmail(m)) : m;
      if (g.mac) return o.macs ? (S.counts.mac++, S.mapMac(m)) : m;
      if (g.v6 || g.v4) {
        if (!o.ips) return m;
        if (g.v4 && /version\s*[:=]?\s*"?$|TMSH-VERSION:\s*$|build\s+$/i.test(src.slice(Math.max(0, at - 24), at))) return m;
        const pl = /^(?:%\d+)?\/(\d{1,3})(?!\d)/.exec(src.slice(at + m.length)), r = S.mapIp(m, pl ? +pl[1] : undefined); if (r !== m) S.counts.ip++; return r;
      }
      if (g.dom) return o.domains ? (r => (r !== m && S.counts.domain++, r))(S.mapDomain(m)) : m;
      return m;
    });
    return t;
  };
  const step1 = files.map(f => ({ name: f.name, text: one(f.text) }));
  // 3. Names: collect from every file, then rename everywhere, so references across files still match.
  if (o.names) {
    const leafMap = S.maps.name, nums = (S.nums ??= {}), add = (seg, prefix) => { if (!leafMap.has(seg)) { nums[prefix] = (nums[prefix] || 0) + 1; leafMap.set(seg, `${prefix}_${nums[prefix]}${(/\.(crt|key|pem|csr|app)$/i.exec(seg) || [''])[0]}`); S.originals.add(seg); } };
    for (const f of step1) for (const ob of parseConfig(f.text).objects) {
      if (!RENAME_KIND.test(ob.kind) || !ob.name) continue;
      const segs = ob.name.split('/').filter(Boolean), leaf = segs.pop();
      if (segs.length && !GENERIC.has(segs[0])) add(segs[0], 'part');
      for (const s of segs.slice(1)) if (!GENERIC.has(s)) add(s, 'folder');
      if (ob.kind === 'auth partition' && !GENERIC.has(leaf)) { add(leaf, 'part'); continue; }
      if (!builtinName(leaf, ob.kind)) add(leaf, (PREFIX.find(([re]) => re.test(ob.kind)) || [0, 'obj'])[1]);
    }
    // Names that are used but not defined here (a missing pool, a key file), and the labels in a certificate chain.
    const parts = new Set(['Common', ...[...leafMap].filter(([, to]) => /^part_/.test(to)).map(([from]) => from)]);
    const known = leaf => ['ltm profile', 'ltm monitor', ''].some(k => builtinName(leaf, k)) || LTM_BUILTIN.profile.has(leaf.toLowerCase()) || LTM_BUILTIN.persist.has(leaf) || /^(private_net|images|aol|(first|best|all)-match)$/.test(leaf);
    for (const f of step1) {
      for (const [, part, rest] of f.text.matchAll(/(?<![\w.\/-])\/([\w.-]+)\/([\w.\/-]+)/g)) if (parts.has(part)) for (const s of rest.split('/')) {
        const name = s.replace(/[.-]+$/, ''); if (name && !/^\d+$/.test(name) && !parseIp(name) && !parseIp(name.replace(/\.\w+$/, '')) && !known(name)) add(name, 'ref');
      }
      for (const [, label] of f.text.matchAll(/^[ \t]+([\w.-]+) \{[ \t]*\n(?=[ \t]+(?:cert|chain|key) \S)/gm)) if (!known(label)) add(label, 'chain');
    }
    if (leafMap.size) {
      const re = new RegExp(`(?<![\\w.-])(${[...leafMap.keys()].sort((a, b) => b.length - a.length).map(reEsc).join('|')})(?![\\w-]|\\.\\w)`, 'g');
      for (const f of step1) f.text = f.text.replace(re, m => { S.counts.name++; return leafMap.get(m); });
    }
  }
  return { files: step1, S };
}

/* ---------- 3. Checks on the result ---------- */
function residue(files, S) {
  const out = [];
  const originals = [...S.originals].filter(x => x.length >= 4).sort((a, b) => b.length - a.length);
  const re = originals.length ? new RegExp(`(?<![\\w.-])(${originals.map(reEsc).join('|')})(?![\\w-])`, 'gi') : null;
  for (const f of files) {
    const lines = f.text.split('\n');
    lines.forEach((l, i) => {
      if (re) { re.lastIndex = 0; const m = re.exec(l); if (m) out.push({ sev: 'warn', file: f.name, line: i + 1, title: `"${m[1]}" is still in the output`, text: l.trim().slice(0, 160) }); }
      for (const m of l.matchAll(/(?<![\w/+=-])[A-Za-z0-9+/=_-]{32,}(?![\w/+=-])/g)) {
        const s = m[0];
        if (/^(REDACTED|[a-z_-]+)$/i.test(s) || !/\d/.test(s) || !/[A-Za-z]/.test(s) || /^[0-9a-f]{32,}$/i.test(s) && /\b(checksum|cache-path|revision)\b/.test(l)) continue;
        out.push({ sev: 'info', file: f.name, line: i + 1, title: 'A long random-looking string, maybe a key or token', text: l.trim().slice(0, 160) });
      }
      if (/PRIVATE KEY-----/.test(l) && !/REDACTED/.test(lines[i + 1] || '')) out.push({ sev: 'warn', file: f.name, line: i + 1, title: 'A private key block is still there', text: l.trim() });
    });
  }
  return out;
}
// Do the toolkit's checks find the same things in the sanitized config? Names differ, so compare counts.
function sameResults(before, after) {
  const count = text => {
    const r = { parse: parseConfig(text).warnings.length, ltm: { error: 0, warn: 0, info: 0 }, net: { error: 0, warn: 0, info: 0 } };
    if (/^(ltm|net) /m.test(text)) for (const i of LTM.buildModel(text).issues) r.ltm[i.sev]++;
    if (/^net (vlan|self|route) /m.test(text)) for (const f of NET.buildNet(text).findings) r.net[f.sev]++;
    return r;
  };
  const a = count(before), b = count(after), diffs = [];
  if (a.parse !== b.parse) diffs.push(`Lines BIG-IP could not read: ${a.parse} before, ${b.parse} after.`);
  for (const k of ['ltm', 'net']) for (const s of ['error', 'warn', 'info']) if (a[k][s] !== b[k][s]) diffs.push(`${k === 'ltm' ? 'LTM' : 'Network'} ${s === 'warn' ? 'warnings' : s + (s === 'info' ? ' notes' : 's')}: ${a[k][s]} before, ${b[k][s]} after.`);
  return { before: a, after: b, diffs };
}
function mappingCsv(S) {
  const q = s => `"${String(s).replace(/"/g, '""')}"`, rows = [['kind', 'original', 'replacement']];
  for (const [k, m] of Object.entries(S.maps)) for (const [a, b] of m) if (!String(a).startsWith('@')) rows.push([k, a, b]);
  return rows.map(r => r.map(q).join(',')).join('\n') + '\n';
}

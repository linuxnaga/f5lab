/* ---------- 2. LTM model ----------
 * The tmsh parser above (shared with the APM visualizer) gives objects with entries.
 * This turns the ltm and net objects into virtual servers, pools, nodes, profiles and the rest,
 * links them, and keeps placeholders ("ghosts") for names that are used but never defined.
 */
const num = (s, d) => { const v = parseFloat(s); return Number.isFinite(v) ? v : d; };
const words = es => { const w = []; const go = l => { for (const e of l || []) { if (e.key) w.push(e.key); w.push(...e.vals); if (e.block) go(e.block); } }; go(es); return w.flatMap(x => String(x).split(/\s+/)).filter(x => x && x !== '{' && x !== '}'); };
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const PORTS = { any: 0, 'ftp-data': 20, ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, http: 80, kerberos: 88, pop3: 110, ntp: 123, imap: 143, snmp: 161, ldap: 389, https: 443, 'microsoft-ds': 445, smtps: 465, submission: 587, ldaps: 636, imaps: 993, pop3s: 995, 'ms-sql-s': 1433, radius: 1812, 'radius-acct': 1813, mysql: 3306, 'ms-wbt-server': 3389, rdp: 3389, sip: 5060, 'sip-tls': 5061, 'http-alt': 8080, webcache: 8080, 'pcsync-https': 8443 };
const portNum = p => { p = String(p === undefined || p === null ? '' : p).trim().toLowerCase(); return /^\d+$/.test(p) ? +p : Object.prototype.hasOwnProperty.call(PORTS, p) ? PORTS[p] : NaN; };
const BUILTIN_MON = new Set(['http', 'https', 'http_head_f5', 'https_head_f5', 'https_443', 'tcp', 'tcp_half_open', 'tcp_echo', 'udp', 'icmp', 'gateway_icmp', 'none', 'inband', 'dns', 'smtp', 'ftp', 'ldap', 'mysql', 'mssql', 'oracle', 'postgresql', 'radius', 'radius_accounting', 'sip', 'snmp_dca', 'snmp_dca_base', 'real_server', 'external', 'diameter', 'firepass', 'imap', 'pop3', 'nntp', 'rpc', 'sasp', 'scripted', 'soap', 'wap', 'wmi', 'module_score', 'virtual_location', 'mqtt', 'http2', 'http2_head_f5'].map(m => '/Common/' + m));
const BUILTIN_PROFILE = (() => {
  const o = {}, l = {
    http: 'http http-transparent http-explicit', tcp: 'tcp tcp-lan-optimized tcp-wan-optimized tcp-mobile-optimized tcp-legacy f5-tcp-progressive f5-tcp-lan f5-tcp-wan f5-tcp-mobile mptcp-mobile-optimized',
    udp: 'udp udp_gtm_dns udp_decrement_ttl udp_server', fastl4: 'fastl4 full-acceleration apm-forwarding-fastl4', fasthttp: 'fasthttp',
    'client-ssl': 'clientssl clientssl-secure clientssl-insecure-compatible clientssl-quic', 'server-ssl': 'serverssl serverssl-insecure-compatible serverssl-secure apm-default-serverssl',
    'one-connect': 'oneconnect', 'http-compression': 'httpcompression wan-optimized-compression', 'web-acceleration': 'webacceleration optimized-caching optimized-acceleration',
    http2: 'http2', dns: 'dns', ftp: 'ftp', sip: 'sip', stream: 'stream', websocket: 'websocket', 'web-security': 'websecurity', analytics: 'analytics', 'request-log': 'request-log',
    ntlm: 'ntlm', xml: 'xml', rewrite: 'rewrite', html: 'html', statistics: 'stats', ipother: 'ipother', sctp: 'sctp', icap: 'icap', 'request-adapt': 'requestadapt', 'response-adapt': 'responseadapt', classification: 'classification', 'tcp-analytics': 'tcp-analytics', 'http-proxy-connect': 'http-proxy-connect',
  };
  for (const [t, s] of Object.entries(l)) for (const n of s.split(' ')) o[n] = t;
  return o;
})();
const BUILTIN_PERSIST = { cookie: 'cookie', source_addr: 'source-addr', dest_addr: 'dest-addr', ssl: 'ssl', universal: 'universal', hash: 'hash', msrdp: 'msrdp', sip_info: 'sip', host: 'host' };
const BUILTIN_DG = new Set(['/Common/private_net', '/Common/images', '/Common/aol']);
const BUILTIN_RULE = { '/Common/_sys_https_redirect': 'when HTTP_REQUEST {\n    HTTP::redirect https://[getfield [HTTP::host] ":" 1][HTTP::uri]\n}' };
const LB_NOTE = {
  'round-robin': 'hands each new connection to the next member in turn', 'ratio-member': 'spreads connections by member ratio', 'ratio-node': 'spreads connections by node ratio',
  'least-connections-member': 'picks the member with the fewest open connections', 'least-connections-node': 'picks the node with the fewest open connections',
  'fastest-node': 'picks the node with the fewest outstanding layer 7 requests', 'fastest-app-response': 'picks the member that answers fastest',
  'observed-member': 'ranks members by connection count over time', 'predictive-member': 'ranks members by connection count trend', 'dynamic-ratio-member': 'uses ratios from a performance monitor',
  'weighted-least-connections-member': 'picks by connections relative to each member\'s connection limit', 'ratio-least-connections-member': 'combines ratio and connection count', 'least-sessions': 'picks the member with the fewest persistence records',
};

/* IP helpers. Addresses become BigInt so IPv4 and IPv6 use the same subnet test. */
function parseIp(s) {
  s = String(s || '').trim().replace(/%\d+$/, '');
  let m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (m) { let v = 0n; for (let i = 1; i <= 4; i++) { if (+m[i] > 255) return null; v = v * 256n + BigInt(+m[i]); } return { v, bits: 32 }; }
  if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s) || s.split('::').length > 2) return null;
  const [h, t] = s.split('::'), part = x => x ? x.split(':') : [], v4 = g => { const r = parseIp(g); return r && r.bits === 32 ? [(r.v >> 16n).toString(16), (r.v & 0xffffn).toString(16)] : null; };
  const fix = a => { const o = []; for (const g of a) { if (g.includes('.')) { const x = v4(g); if (!x) return null; o.push(...x); } else o.push(g); } return o; };
  const a = fix(part(h)), b = fix(t === undefined ? [] : part(t));
  if (!a || !b) return null;
  const fill = t === undefined ? 0 : 8 - a.length - b.length;
  if (t === undefined ? a.length !== 8 : fill < 1) return null;
  const g = [...a, ...Array(fill).fill('0'), ...b];
  if (!g.every(x => /^[0-9a-f]{1,4}$/i.test(x))) return null;
  return { v: g.reduce((v, x) => (v << 16n) + BigInt(parseInt(x, 16)), 0n), bits: 128 };
}
function parseCidr(s) {
  s = String(s || '').trim();
  if (s === 'default' || s === 'any') s = '0.0.0.0/0'; else if (s === 'default-inet6' || s === 'any6') s = '::/0';
  const [a, l] = s.split('/'), ip = parseIp(a);
  if (!ip) return null;
  const len = l === undefined ? ip.bits : /^\d+$/.test(l) ? +l : maskLen(l, ip.bits);
  return Number.isInteger(len) && len >= 0 && len <= ip.bits ? { ...ip, len } : null;
}
const ipIn = (ip, net) => !!ip && !!net && ip.bits === net.bits && (ip.v >> BigInt(ip.bits - net.len)) === (net.v >> BigInt(net.bits - net.len));
function maskLen(m, bits) {
  if (!m) return bits;
  if (/^any6?$/.test(m)) return 0;
  const ip = parseIp(m); if (!ip || ip.bits !== bits) return bits;
  let n = 0; for (let i = bits - 1; i >= 0 && (ip.v >> BigInt(i)) & 1n; i--) n++;
  return n;
}
// "/Common/10.1.1.1%2:443", "/Common/2001:db8::1.https", "/Common/any6.any", "/App/app.app/web1:80"
function splitAddr(d) {
  d = String(d || '');
  const s = d.slice(d.lastIndexOf('/') + 1), pre = d.slice(0, d.length - s.length);
  let host, port;
  const w = /^(any6?)[.:](.*)$/.exec(s);
  if (w) { host = w[1] === 'any6' ? '::' : '0.0.0.0'; port = w[2]; }
  else { const i = (s.match(/:/g) || []).length > 1 ? s.lastIndexOf('.') : s.lastIndexOf(':'); host = i < 0 ? s : s.slice(0, i); port = i < 0 ? '' : s.slice(i + 1); }
  const r = /%(\d+)$/.exec(host), ip = r ? host.slice(0, r.index) : host;
  return { pre, host, ip, port, rd: r ? r[1] : '' };
}
// One-line output splits "monitor /Common/http and /Common/tcp" into several entries, so follow them.
function monAt(es, k) {
  const i = (es || []).findIndex(e => e.key === k); if (i < 0) return null;
  const l = [es[i]]; for (let j = i + 1; j < es.length && (es[j].key === 'and' || es[j].key === 'of' || es[j].key === null || /^\d+$/.test(es[j].key)); j++) l.push(es[j]);
  return l.length === 1 ? es[i] : { key: k, vals: [], block: l.map((e, n) => n ? e : { ...e, key: null }) };
}
function monRefs(e) {
  if (!e) return { list: [], min: 0 };
  const w = words([e]).slice(1), m = /\bmin\s+(\d+)\s+of\b/.exec(w.join(' '));
  return { list: w.filter(x => !/^(and|min|of|\d+|default)$/i.test(x)).map(x => canon(x)), min: m ? +m[1] : 0 };
}
// The parts of an iRule that matter here: its events, what it needs from the virtual server, and the names it uses.
function ruleEvents(raw) {
  const out = [], re = /(^|[\s;}])when\s+([A-Z][A-Z0-9_]*)\b[^{\n]*\{/g; let m;
  while ((m = re.exec(raw))) {
    let d = 1, i = re.lastIndex;
    for (; i < raw.length && d; i++) { const c = raw[i]; if (c === '\\') i++; else if (c === '{') d++; else if (c === '}') d--; }
    out.push({ ev: m[2], body: raw.slice(re.lastIndex, i - 1), line: raw.slice(0, m.index + m[1].length).split('\n').length });
    re.lastIndex = i;
  }
  return out;
}
function analyseRule(raw) {
  const code = String(raw || '').split('\n').map(l => /^\s*#/.test(l) ? '' : l.replace(/\blog\s+(?:-noname\s+)?\S+\s+"(?:\\.|[^"\\])*"/g, 'log')).join('\n'), ev = ruleEvents(code);
  const pools = new Set(), snats = new Set(), dgs = new Set();
  for (const x of code.matchAll(/(?:^|[\s[{;])pool\s+(?:-\w+\s+)*"?([^\s"\]};$[]+)/g)) pools.add(canon(x[1]));
  for (const x of code.matchAll(/(?:^|[\s[{;])snatpool\s+(?:-\w+\s+)*"?([^\s"\]};$[]+)/g)) if (x[1] !== 'none') snats.add(canon(x[1]));
  const arg = String.raw`(?:\[(?:[^\[\]]|\[[^\]]*\])*\]|"[^"]*"|[^\s\]]+)`;
  for (const x of code.matchAll(new RegExp(String.raw`\bclass\s+(?:match|search)(?:\s+-\w+)*\s+${arg}\s+(?:equals|starts_with|ends_with|contains|eq)\s+"?([\w./-]+)`, 'g'))) dgs.add(canon(x[1]));
  for (const x of code.matchAll(new RegExp(String.raw`\bclass\s+(?:lookup|exists|element)(?:\s+-\w+)*\s+${arg}\s+"?([\w./-]+)`, 'g'))) dgs.add(canon(x[1]));
  for (const x of code.matchAll(/\bclass\s+(?:get|size|names|type)\s+(?:-\w+\s+)*"?([\w./-]+)/g)) dgs.add(canon(x[1]));
  for (const x of code.matchAll(new RegExp(String.raw`\b(?:matchclass|findclass)\s+${arg}\s+(?:\S+\s+)?\$?:*([\w./-]+)`, 'g'))) dgs.add(canon(x[1]));
  return {
    events: ev.map(e => e.ev), blocks: ev, pools: [...pools], snats: [...snats], dgs: [...dgs],
    http: /\bHTTP::|\bwhen\s+HTTP_/.test(code), cssl: /\bwhen\s+CLIENTSSL_|\bSSL::(?:sni|cipher|cert|verify_result|extensions|renegotiate)\b/.test(code), sssl: /\bwhen\s+SERVERSSL_/.test(code), dns: /\bDNS::|\bwhen\s+DNS_/.test(code),
    globals: /(?:\bset\s+|\$\{?)::(?!\s)/.test(code), oldClass: /\b(?:matchclass|findclass)\b/.test(code),
  };
}

// Several tools on one page (the health report, path tracer, handover report and others) build the
// model of the same text again; the last few are kept, read-only, keyed by the text and the clock
// to the minute (certificate days depend on it).
const MODEL_CACHE = [];
function buildModel(text, opts = {}) {
  const now = opts.now || Date.now(), hit = MODEL_CACHE.find(c => c.text === text && Math.floor(c.now / 60000) === Math.floor(now / 60000));
  if (hit) return hit.M;
  const M = buildModelFresh(text, { ...opts, now });
  MODEL_CACHE.unshift({ text, now, M }); if (MODEL_CACHE.length > 4) MODEL_CACHE.pop();
  return M;
}
function buildModelFresh(text, opts = {}) {
  const { objects, warnings } = parseConfig(text);
  const M = { text, objects, warnings, now: opts.now || Date.now(), vss: new Map(), pools: new Map(), nodes: new Map(), monitors: new Map(), profiles: new Map(), persists: new Map(), rules: new Map(), policies: new Map(),
    snatpools: new Map(), vaddrs: new Map(), dgroups: new Map(), vlans: new Map(), selfs: new Map(), routes: new Map(), certs: new Map(), ltmCount: 0, netCount: 0, defaultNodeMon: [] };
  const base = (o, t, id, name) => ({ id, t, name, obj: o, line: o ? o.line : 0 });
  for (const o of objects) {
    const k = o.kind, es = o.entries, name = canon(o.name); let m;
    if (k.startsWith('ltm ')) M.ltmCount++;
    if (k.startsWith('net ')) M.netCount++;
    if (k === 'ltm virtual') {
      const d = val(es, 'destination'), a = splitAddr(d), sat = sub(es, 'source-address-translation');
      let snat = { type: val(sat, 'type') || '', pool: val(sat, 'pool') ? canon(val(sat, 'pool')) : '' };
      if (!snat.type) snat = val(es, 'snat') === 'automap' ? { type: 'automap', pool: '' } : val(es, 'snatpool') ? { type: 'snat', pool: canon(val(es, 'snatpool')) } : { type: 'none', pool: '' };
      const type = ['ip-forward', 'reject', 'l2-forward', 'internal', 'stateless', 'dhcp-relay'].find(x => ent(es, x)) || 'standard';
      M.vss.set('vs:' + name, { ...base(o, 'vs', 'vs:' + name, name), dest: d, pre: a.pre, host: a.host, ip: a.ip, portRaw: a.port, port: portNum(a.port), rd: a.rd, mask: val(es, 'mask'), source: val(es, 'source') || '', proto: val(es, 'ip-protocol') || 'any',
        pool: val(es, 'pool') && val(es, 'pool') !== 'none' ? canon(val(es, 'pool')) : '', profiles: sub(es, 'profiles').filter(e => e.key).map(e => ({ name: canon(e.key), ctx: val(e.block, 'context') || 'all' })),
        persist: sub(es, 'persist').filter(e => e.key).map(e => canon(e.key)), fallbackPersist: val(es, 'fallback-persistence') && val(es, 'fallback-persistence') !== 'none' ? canon(val(es, 'fallback-persistence')) : '',
        rules: words(sub(es, 'rules')).map(x => canon(x)), policies: sub(es, 'policies').filter(e => e.key).map(e => canon(e.key)), snat,
        vlans: words(sub(es, 'vlans')).map(x => canon(x)), vlanMode: ent(es, 'vlans-enabled') ? 'enabled' : ent(es, 'vlans-disabled') && sub(es, 'vlans').length ? 'disabled' : 'all',
        disabled: !!ent(es, 'disabled'), translateAddr: val(es, 'translate-address') !== 'disabled', translatePort: val(es, 'translate-port') !== 'disabled', type, connLimit: num(val(es, 'connection-limit'), 0), description: val(es, 'description') });
    } else if (k === 'ltm virtual-address') {
      const addr = val(es, 'address') || splitAddr(o.name).host;
      M.vaddrs.set('vaddr:' + name, { ...base(o, 'vaddr', 'vaddr:' + name, name), address: addr, ip: addr.replace(/%\d+$/, ''), arp: val(es, 'arp') !== 'disabled', icmp: val(es, 'icmp-echo') || 'enabled', disabled: val(es, 'enabled') === 'no' || !!ent(es, 'disabled'), tg: val(es, 'traffic-group') });
    } else if (k === 'ltm pool') {
      const id = 'pool:' + name, members = [];
      sub(es, 'members').forEach(e => {
        if (!e.key) return;
        const b = e.block || [], a = splitAddr(e.key);
        members.push({ id: `member:${name}|${e.key}`, key: e.key, node: canon(a.pre + a.host), portRaw: a.port, port: portNum(a.port), address: val(b, 'address'), ratio: num(val(b, 'ratio'), 1), pg: num(val(b, 'priority-group'), 0), connLimit: num(val(b, 'connection-limit'), 0),
          disabled: val(b, 'session') === 'user-disabled', forced: val(b, 'state') === 'user-down', listedDown: val(b, 'state') === 'down', monitor: monRefs(monAt(b, 'monitor')), i: members.length });
      });
      const mr = monRefs(monAt(es, 'monitor'));
      M.pools.set(id, { ...base(o, 'pool', id, name), members, lb: val(es, 'load-balancing-mode') || 'round-robin', monitor: mr.list, monMin: mr.min, minActive: num(val(es, 'min-active-members'), 0), slowRamp: num(val(es, 'slow-ramp-time'), 10),
        sda: val(es, 'service-down-action') || 'none', reselect: num(val(es, 'reselect-tries'), 0), description: val(es, 'description') });
    } else if (k === 'ltm node') {
      const mr = monRefs(monAt(es, 'monitor'));
      M.nodes.set('node:' + name, { ...base(o, 'node', 'node:' + name, name), address: val(es, 'address') || (parseIp(splitAddr(o.name).ip) ? splitAddr(o.name).host : ''), fqdn: val(sub(es, 'fqdn'), 'name') || val(es, 'fqdn'),
        monitor: mr.list, monMin: mr.min, disabled: val(es, 'session') === 'user-disabled', forced: val(es, 'state') === 'user-down', listedDown: val(es, 'state') === 'down', ratio: num(val(es, 'ratio'), 1), connLimit: num(val(es, 'connection-limit'), 0) });
    } else if ((m = /^ltm monitor (\S+)$/.exec(k))) {
      M.monitors.set('mon:' + name, { ...base(o, 'monitor', 'mon:' + name, name), type: m[1], parent: val(es, 'defaults-from') ? canon(val(es, 'defaults-from')) : '', interval: num(val(es, 'interval'), NaN), timeout: num(val(es, 'timeout'), NaN),
        dest: val(es, 'destination'), send: val(es, 'send'), recv: val(es, 'recv'), recvDisable: val(es, 'recv-disable'), manual: val(es, 'manual-resume') === 'enabled', reverse: val(es, 'reverse') === 'enabled', transparent: val(es, 'transparent') === 'enabled', user: val(es, 'username'), hasPass: !!ent(es, 'password') });
    } else if ((m = /^ltm profile (\S+)$/.exec(k))) {
      M.profiles.set('prof:' + name, { ...base(o, 'profile', 'prof:' + name, name), ptype: m[1], parent: val(es, 'defaults-from') && val(es, 'defaults-from') !== 'none' ? canon(val(es, 'defaults-from')) : '', es });
    } else if ((m = /^ltm persistence (\S+)$/.exec(k))) {
      M.persists.set('persist:' + name, { ...base(o, 'persist', 'persist:' + name, name), ptype: m[1], parent: val(es, 'defaults-from') ? canon(val(es, 'defaults-from')) : '', es });
    } else if (k === 'ltm rule') {
      M.rules.set('rule:' + name, { ...base(o, 'rule', 'rule:' + name, name), raw: o.raw || '', an: analyseRule(o.raw) });
    } else if (k === 'ltm policy') {
      const rules = sub(es, 'rules').filter(e => e.key).map((e, i) => {
        const b = e.block || [];
        const conds = sub(b, 'conditions').filter(c => c.key).map(c => { const w = words(c.block), vi = w.indexOf('values'), head = vi < 0 ? w : w.slice(0, vi); return { operand: head[0] || '', sel: head.find(x => /^(host|path|uri|query-string|extension|name|all|port|address|method|path-segment|unnamed-query-parameter|server-name)$/.test(x)) || '', op: head.find(x => /^(equals|starts-with|ends-with|contains|matches|greater|less)$/.test(x)) || 'equals', neg: head.includes('not'), cs: head.includes('case-sensitive'), values: vi < 0 ? [] : w.slice(vi + 1).map(v => v.replace(/^"|"$/g, '')), text: w.join(' ') }; });
        const acts = sub(b, 'actions').filter(c => c.key).map(c => { const w = words(c.block), pi = w.indexOf('pool'), li = w.indexOf('location'); return { pool: pi >= 0 && w[pi + 1] ? canon(w[pi + 1]) : '', redirect: w.includes('redirect') ? (li >= 0 ? (w[li + 1] || '').replace(/^"|"$/g, '') : '?') : '', reset: w.includes('reset') || w.includes('drop') || (w.includes('shutdown') && w.includes('connection')), text: w.join(' ') }; });
        return { name: e.key, ordinal: num(val(b, 'ordinal'), i), conds, acts, i };
      }).sort((a, b) => a.ordinal - b.ordinal || a.i - b.i);
      M.policies.set('policy:' + name, { ...base(o, 'policy', 'policy:' + name, name), rules, strategy: short(val(es, 'strategy') || 'first-match').replace(/^.*\//, ''), requires: words(sub(es, 'requires')), controls: words(sub(es, 'controls')), draft: /\/Drafts\//.test(name) || val(es, 'status') === 'draft' });
    } else if (k === 'ltm snatpool') {
      M.snatpools.set('snat:' + name, { ...base(o, 'snatpool', 'snat:' + name, name), members: words(sub(es, 'members')).map(x => splitAddr(x).host) });
    } else if ((m = /^ltm data-group (internal|external)$/.exec(k))) {
      M.dgroups.set('dg:' + name, { ...base(o, 'dgroup', 'dg:' + name, name), where: m[1], type: val(es, 'type'), records: sub(es, 'records').filter(e => e.key).length });
    } else if (k === 'ltm default-node-monitor') {
      M.defaultNodeMon = monRefs(monAt(es, 'rule')).list;
    } else if (k === 'net vlan') {
      M.vlans.set('vlan:' + name, { ...base(o, 'vlan', 'vlan:' + name, name), tag: val(es, 'tag'), interfaces: sub(es, 'interfaces').filter(e => e.key).map(e => e.key + (ent(e.block, 'tagged') ? ' (tagged)' : '')) });
    } else if (k === 'net self') {
      const a = val(es, 'address'), tg = val(es, 'traffic-group') || '/Common/traffic-group-local-only', as = ent(es, 'allow-service');
      M.selfs.set('self:' + name, { ...base(o, 'self', 'self:' + name, name), address: a, ip: a.split('/')[0].replace(/%\d+$/, ''), net: parseCidr(a.replace(/%\d+/, '')), vlan: val(es, 'vlan') ? canon(val(es, 'vlan')) : '', tg, floating: !/local-only/.test(tg),
        allow: !as ? 'none' : as.block ? words(as.block).join(' ') : as.vals.join(' ') });
    } else if (k === 'net route') {
      const nw = val(es, 'network') || 'default';
      M.routes.set('route:' + name, { ...base(o, 'route', 'route:' + name, name), network: nw, net: parseCidr(nw.replace(/%\d+/, '')), gw: val(es, 'gw'), gwIp: parseIp(val(es, 'gw')), pool: val(es, 'pool'), iface: val(es, 'interface') || val(es, 'tm-interface'), blackhole: !!ent(es, 'blackhole') });
    } else if (k === 'sys file ssl-cert') {
      M.certs.set('cert:' + name, { ...base(o, 'cert', 'cert:' + name, name), exp: num(val(es, 'expiration-date'), NaN), expStr: val(es, 'expiration-string'), subject: val(es, 'subject'), issuer: val(es, 'issuer'), keyType: val(es, 'key-type'), keySize: num(val(es, 'key-size') || val(es, 'certificate-key-size'), NaN) });
    }
  }

  /* Links. A name that is used but not defined gets a ghost so it still shows on the map. */
  const ghost = (map, id, mk) => { if (!map.has(id)) map.set(id, { ...mk, id, ghost: true, line: 0, obj: null }); return map.get(id); };
  M.down = new Map(); M.up = new Map(); M.uses = new Map(); M.usedBy = new Map();
  const edge = (a, b, kind, extra) => { const e = { from: a, to: b, kind, ...extra }; (M.down.get(a) || M.down.set(a, []).get(a)).push(e); (M.up.get(b) || M.up.set(b, []).get(b)).push(e); };
  const use = (a, b) => { (M.uses.get(a) || M.uses.set(a, new Set()).get(a)).add(b); (M.usedBy.get(b) || M.usedBy.set(b, new Set()).get(b)).add(a); };
  const poolRef = name => ghost(M.pools, 'pool:' + name, { t: 'pool', name, members: [], lb: '', monitor: [] });
  M.profType = name => { for (let n = name, i = 0; n && i < 20; i++) { const p = M.profiles.get('prof:' + n); if (p && !p.ghost) return p.ptype; if (!p) return BUILTIN_PROFILE[short(n).toLowerCase()] || ''; n = p.parent; } return ''; };
  M.prop = (map, prefix, name, key) => { for (let n = name, i = 0; n && i < 20; i++) { const p = map.get(prefix + n); if (!p || p.ghost) return undefined; const e = ent(p.es, key); if (e) return e; n = p.parent; } return undefined; };
  M.pval = (name, key) => { const e = M.prop(M.profiles, 'prof:', name, key); return e ? e.vals.join(' ') : ''; };

  // Rules that come with BIG-IP
  const ruleRef = name => {
    if (!M.rules.has('rule:' + name) && /^\/Common\/_sys_/.test(name)) M.rules.set('rule:' + name, { id: 'rule:' + name, t: 'rule', name, builtin: true, raw: BUILTIN_RULE[name] || '', an: analyseRule(BUILTIN_RULE[name] || ''), line: 0, obj: null });
    return ghost(M.rules, 'rule:' + name, { t: 'rule', name, raw: '', an: analyseRule('') });
  };
  for (const v of M.vss.values()) {
    if (!parseIp(v.ip) && v.ip) { const va = M.vaddrs.get('vaddr:' + (v.pre ? v.pre + v.host : canon(v.host))); if (va) { v.vaddrName = va.name; v.ip = va.ip; } }
    v.ipv = parseIp(v.ip);
    v.maskLen = v.ipv ? maskLen(v.mask, v.ipv.bits) : 0;
    v.src = parseCidr(v.source) || (v.ipv ? { v: 0n, bits: v.ipv.bits, len: 0 } : null);
    v.vaddr = [...M.vaddrs.values()].find(a => a.ip === v.ip) || null;
    v.types = new Map();
    for (const p of v.profiles) {
      const t = M.profType(p.name);
      if (!M.profiles.has('prof:' + p.name)) { if (t) M.profiles.set('prof:' + p.name, { id: 'prof:' + p.name, t: 'profile', name: p.name, ptype: t, builtin: true, line: 0, obj: null, es: [] }); else ghost(M.profiles, 'prof:' + p.name, { t: 'profile', name: p.name, ptype: '' }); }
      p.type = t; if (t) (v.types.get(t) || v.types.set(t, []).get(t)).push(p.name);
      use(v.id, 'prof:' + p.name);
    }
    if (v.type === 'standard' && v.types.has('fastl4')) v.type = 'performance-l4';
    else if (v.type === 'standard' && v.types.has('fasthttp')) v.type = 'performance-http';
    for (const p of [...v.persist, v.fallbackPersist].filter(Boolean)) {
      if (!M.persists.has('persist:' + p)) { const t = BUILTIN_PERSIST[short(p)]; if (t) M.persists.set('persist:' + p, { id: 'persist:' + p, t: 'persist', name: p, ptype: t, builtin: true, line: 0, obj: null, es: [] }); else ghost(M.persists, 'persist:' + p, { t: 'persist', name: p, ptype: '' }); }
      use(v.id, 'persist:' + p);
    }
    if (v.pool) { poolRef(v.pool); edge(v.id, 'pool:' + v.pool, 'pool'); }
    for (const r of v.rules) { ruleRef(r); edge(v.id, 'rule:' + r, 'rule'); }
    for (const p of v.policies) { ghost(M.policies, 'policy:' + p, { t: 'policy', name: p, rules: [], requires: [], controls: [] }); edge(v.id, 'policy:' + p, 'policy'); }
    if (v.snat.pool) { ghost(M.snatpools, 'snat:' + v.snat.pool, { t: 'snatpool', name: v.snat.pool, members: [] }); use(v.id, 'snat:' + v.snat.pool); }
    for (const x of v.vlans) use(v.id, 'vlan:' + x);
  }
  for (const r of [...M.rules.values()].filter(r => !r.ghost)) {
    // A name without a partition means the iRule's own partition first, then /Common.
    const local = (map, pre, n) => { const alt = partOf(r.name) + n.replace(/^\/Common\//, ''); return !map.has(pre + n) && map.has(pre + alt) ? alt : n; };
    r.an.pools = r.an.pools.map(n => local(M.pools, 'pool:', n)); r.an.dgs = r.an.dgs.map(n => local(M.dgroups, 'dg:', n)); r.an.snats = r.an.snats.map(n => local(M.snatpools, 'snat:', n));
    for (const p of r.an.pools) { poolRef(p); edge(r.id, 'pool:' + p, 'select'); }
    for (const s of r.an.snats) use(r.id, 'snat:' + s);
    for (const d of r.an.dgs) use(r.id, 'dg:' + d);
  }
  for (const p of [...M.policies.values()].filter(p => !p.ghost)) for (const r of p.rules) for (const a of r.acts) if (a.pool) { poolRef(a.pool); edge(p.id, 'pool:' + a.pool, 'select', { rule: r.name }); }
  // Pool members. A node that a member names but that is not listed is created implicitly, as BIG-IP does.
  for (const p of [...M.pools.values()].filter(p => !p.ghost)) {
    for (const m of p.members) {
      m.nodeId = 'node:' + m.node;
      if (!M.nodes.has(m.nodeId)) {
        const addr = m.address || (parseIp(splitAddr(m.key).ip) ? splitAddr(m.key).host : '');
        M.nodes.set(m.nodeId, addr ? { id: m.nodeId, t: 'node', name: m.node, address: addr, implicit: true, monitor: [], line: 0, obj: null } : { id: m.nodeId, t: 'node', name: m.node, address: '', ghost: true, monitor: [], line: 0, obj: null });
      }
      m.ip = (m.address || M.nodes.get(m.nodeId).address || '').replace(/%\d+$/, '');
      m.ipv = parseIp(m.ip);
      if (!p.members.some(x => x !== m && x.nodeId === m.nodeId && x.i < m.i)) edge(p.id, m.nodeId, 'member', { m });
      for (const x of m.monitor.list) use(p.id, 'mon:' + x);
    }
    for (const x of p.monitor) use(p.id, 'mon:' + x);
  }
  for (const n of M.nodes.values()) for (const x of n.monitor || []) use(n.id, 'mon:' + x);
  for (const x of M.defaultNodeMon) use('default-node-monitor', 'mon:' + x);
  for (const mo of M.monitors.values()) if (mo.parent) use(mo.id, 'mon:' + mo.parent);
  for (const p of M.profiles.values()) if (p.parent) use(p.id, 'prof:' + p.parent);
  for (const p of M.persists.values()) if (p.parent) use(p.id, 'persist:' + p.parent);
  for (const p of [...M.profiles.values()].filter(p => !p.ghost && p.ptype === 'client-ssl')) {
    p.certs = [...new Set([...sub(p.es, 'cert-key-chain').flatMap(e => [val(e.block, 'cert')]), val(p.es, 'cert')].filter(x => x && x !== 'none').map(x => canon(x)))];
    for (const c of p.certs) use(p.id, 'cert:' + c);
  }
  for (const s of M.selfs.values()) if (s.vlan) use(s.id, 'vlan:' + s.vlan);
  M.all = new Map();
  for (const mp of [M.vss, M.pools, M.nodes, M.rules, M.policies, M.profiles, M.persists, M.monitors, M.snatpools, M.vaddrs, M.dgroups, M.vlans, M.selfs, M.routes, M.certs]) for (const [k, v] of mp) M.all.set(k, v);
  M.issues = checks(M);
  M.issuesFor = new Map(); for (const i of M.issues) for (const id of i.ids) (M.issuesFor.get(id) || M.issuesFor.set(id, []).get(id)).push(i);
  return M;
}

/* ---------- 3. Troubleshooting checks ---------- */
function checks(M) {
  const out = [], add = (sev, title, ids, detail, fix) => out.push({ sev, title, ids: ids.filter(Boolean), detail, fix: fix || '' });
  const live = mp => [...mp.values()].filter(x => !x.ghost);
  const monOk = x => M.monitors.has('mon:' + x) || BUILTIN_MON.has(x);
  const users = id => (M.up.get(id) || []).map(e => e.from);
  const reachVs = id => { const S = new Set(), go = x => { for (const e of M.up.get(x) || []) if (!S.has(e.from)) { S.add(e.from); go(e.from); } }; go(id); return [...S].filter(x => x.startsWith('vs:')); };
  const memberUsable = m => !m.disabled && !m.forced && !(M.nodes.get(m.nodeId) || {}).ghost && !(M.nodes.get(m.nodeId) || {}).disabled && !(M.nodes.get(m.nodeId) || {}).forced;
  const hasNet = M.selfs.size > 0;
  const selfNets = [...M.selfs.values()].filter(s => s.net), selfMemo = new Map();
  const selfFor = ip => { const k = `${ip.bits}:${ip.v}`; let r = selfMemo.get(k); if (!r) { r = selfNets.filter(s => ipIn(ip, s.net)); selfMemo.set(k, r); } return r; };
  const routeFor = ip => [...M.routes.values()].filter(r => r.net && ipIn(ip, r.net)).sort((a, b) => b.net.len - a.net.len)[0];
  const isHttp = v => v.types.has('http') || v.types.has('fasthttp');
  const label = v => `Virtual server ${short(v.name)}`;
  const day = 86400e3;

  for (const w of M.warnings) add('error', `Config could not be read cleanly (line ${w.line})`, [], w.msg, 'Fix the braces or quotes near that line. Objects after it may be missing from this view.');
  if (!M.ltmCount && !M.netCount) return out;
  if (!M.vss.size) add('info', 'No virtual servers in this config', [], 'Nothing here takes traffic. Paste bigip.conf or the output of tmsh list ltm to see virtual servers.');

  // Virtual servers
  const seenDest = new Map(), noFloatBy = new Map(), noXff = [], names = l => l.map(v => short(v.name)).join(', ');
  for (const v of live(M.vss)) {
    const L = label(v), pool = v.pool ? M.pools.get('pool:' + v.pool) : null, std = v.type === 'standard' || v.type.startsWith('performance'), rs = v.rules.map(r => M.rules.get('rule:' + r)), pols = v.policies.map(p => M.policies.get('policy:' + p));
    const members = pool && !pool.ghost ? pool.members : [], mPorts = members.map(m => m.port);
    if (!v.ipv) add('error', `${L} has a destination BIG-IP cannot use`, [v.id], `Destination "${v.dest}" is not an IP address and port${v.host ? ', and no virtual address has that name' : ''}.`);
    else if (v.mask && v.ipv && maskLen(v.mask, v.ipv.bits) < v.ipv.bits && (v.ipv.v & ((1n << BigInt(v.ipv.bits - v.maskLen)) - 1n))) add('error', `${L}: destination ${v.ip} has host bits set for mask ${v.mask}`, [v.id], 'BIG-IP refuses a network virtual server whose address is not the network address.', 'Use the network address, for example ' + v.ip.replace(/\.\d+$/, '.0') + '.');
    if (!Number.isFinite(v.port)) add('warn', `${L} uses port "${v.portRaw}", which this page does not know`, [v.id], 'The trace cannot match it by port number.');
    if (v.disabled) add('warn', `${L} is disabled`, [v.id], 'It does not accept new connections. Clients get a reset or no reply.', `tmsh modify ltm virtual ${v.name} enabled`);
    if (pool && pool.ghost) add('error', `${L} uses pool ${short(v.pool)}, which does not exist`, [v.id, pool.id], 'BIG-IP refuses a config that names a missing pool, so the paste may be incomplete or the name is wrong.', 'Create the pool, or point the virtual server at the right one.');
    if (std && !v.pool && !v.rules.length && !pols.some(p => p.rules && p.rules.some(r => r.acts.some(a => a.pool || a.redirect || a.reset)))) add('warn', `${L} has no pool`, [v.id], 'There is no pool, iRule or policy to send connections to, so BIG-IP resets each connection.', 'Add a default pool: tmsh modify ltm virtual ' + v.name + ' pool <pool>');
    if (!std && v.pool) add('info', `${L} is a ${v.type} virtual server, so its pool is not used`, [v.id], 'Only standard and performance virtual servers load-balance to a pool.');
    for (const p of v.profiles) { const pr = M.profiles.get('prof:' + p.name); if (pr.ghost) add('warn', `${L} uses profile ${short(p.name)}, which is not in this config`, [v.id, pr.id], 'It is not a built-in profile either. BIG-IP refuses a config with a missing profile, so the paste may be incomplete.'); }
    for (const p of [...v.persist, v.fallbackPersist].filter(Boolean)) if (M.persists.get('persist:' + p).ghost) add('warn', `${L} uses persistence profile ${short(p)}, which is not in this config`, [v.id, 'persist:' + p], '');
    for (const r of rs) if (r.ghost) add('error', `${L} uses iRule ${short(r.name)}, which does not exist`, [v.id, r.id], 'BIG-IP refuses a config that names a missing iRule.');
    for (const p of pols) {
      if (p.ghost) { add('error', `${L} uses policy ${short(p.name)}, which does not exist`, [v.id, p.id], ''); continue; }
      if (p.draft) add('error', `${L} uses policy ${short(p.name)}, which is a draft`, [v.id, p.id], 'Only published policies can be attached to a virtual server.', 'Publish it: tmsh publish ltm policy ' + p.name);
      if (p.requires.includes('http') && !isHttp(v)) add('error', `${L} uses policy ${short(p.name)}, which needs an HTTP profile`, [v.id, p.id], 'The policy matches on HTTP, but the virtual server has no HTTP profile.', 'Add an HTTP profile to the virtual server.');
    }
    if (v.snat.pool && M.snatpools.get('snat:' + v.snat.pool).ghost) add('error', `${L} uses SNAT pool ${short(v.snat.pool)}, which does not exist`, [v.id], '');
    for (const x of v.vlans) if (hasNet && !M.vlans.has('vlan:' + x)) add('error', `${L} names VLAN ${short(x)}, which is not in this config`, [v.id], '');
    // Profiles that do not fit together
    const T = v.types, has = t => T.has(t);
    if (has('http') && has('fastl4')) add('error', `${L} has an HTTP profile on a FastL4 virtual server`, [v.id], 'HTTP needs a full proxy with a TCP profile. BIG-IP refuses this combination.', 'Replace the fastL4 profile with a TCP profile.');
    if ((has('http') || has('client-ssl') || has('server-ssl')) && !has('tcp') && !has('fastl4') && has('udp')) add('error', `${L} has HTTP or SSL profiles with UDP`, [v.id], 'HTTP and SSL profiles need TCP.');
    if (v.proto === 'udp' && has('tcp')) add('error', `${L} listens on UDP but has a TCP profile`, [v.id], 'The protocol profile must match ip-protocol.');
    if (v.proto === 'tcp' && has('udp') && !has('tcp')) add('error', `${L} listens on TCP but has a UDP profile`, [v.id], 'The protocol profile must match ip-protocol.');
    for (const t of ['http-compression', 'web-acceleration', 'websocket']) if (has(t) && !isHttp(v)) add('error', `${L} has a ${t} profile but no HTTP profile`, [v.id], `The ${t} profile works on HTTP, so it needs an HTTP profile.`);
    for (const p of [...v.persist, v.fallbackPersist].filter(Boolean)) { const t = (M.persists.get('persist:' + p) || {}).ptype; if (t === 'cookie' && !isHttp(v)) add('error', `${L} uses cookie persistence without an HTTP profile`, [v.id, 'persist:' + p], 'Cookie persistence reads and inserts HTTP cookies, so it needs an HTTP profile. BIG-IP refuses this.', 'Add an HTTP profile, or use source address persistence.'); if (t === 'ssl' && !has('client-ssl') && v.port !== 443) add('info', `${L} uses SSL session persistence`, [v.id], 'SSL session IDs are not stable with TLS 1.3 and many browsers; cookie persistence is more reliable when BIG-IP decrypts.'); }
    if (v.fallbackPersist && v.persist.includes(v.fallbackPersist)) add('info', `${L} uses the same profile for persistence and fallback persistence`, [v.id], 'The fallback adds nothing.');
    if (std && isHttp(v) && v.port === 443 && !has('client-ssl')) add('error', `${L} parses HTTP on port 443 without a client SSL profile`, [v.id], 'Clients send TLS. Without a client SSL profile BIG-IP tries to read the encrypted bytes as HTTP and the connections fail.', 'Add a client SSL profile, or remove the HTTP profile to pass TLS through.');
    if (std && has('client-ssl') && !has('server-ssl') && members.length && mPorts.every(p => p === 443)) add('warn', `${L} decrypts TLS but sends plain text to port 443`, [v.id, pool.id], 'There is a client SSL profile but no server SSL profile, so BIG-IP sends unencrypted traffic to members on port 443. Servers that expect TLS reject it.', 'Add a server SSL profile, or send to the members\' plain HTTP port.');
    if (std && has('server-ssl') && members.length && mPorts.every(p => p === 80)) add('warn', `${L} encrypts traffic to members on port 80`, [v.id, pool.id], 'There is a server SSL profile, but the members listen on port 80, which normally serves plain HTTP.', 'Remove the server SSL profile, or use the members\' TLS port.');
    if (std && !has('client-ssl') && v.port === 443 && members.length && mPorts.every(p => p === 80)) add('warn', `${L} sends TLS from clients to port 80`, [v.id, pool.id], 'Nothing decrypts the traffic, so the members get TLS on their plain HTTP port.', 'Add a client SSL profile to decrypt on BIG-IP.');
    for (const r of rs.filter(r => !r.ghost)) {
      const a = r.an, need = [];
      if (a.http && !isHttp(v)) need.push(['an HTTP profile', 'HTTP']);
      if (a.cssl && !has('client-ssl')) need.push(['a client SSL profile', 'client SSL']);
      if (a.sssl && !has('server-ssl')) need.push(['a server SSL profile', 'server SSL']);
      if (a.dns && !has('dns')) need.push(['a DNS profile', 'DNS']);
      for (const [what, w] of need) add('error', `${L} uses iRule ${short(r.name)}, which needs ${what}`, [v.id, r.id], `The iRule uses ${w} events or commands. BIG-IP refuses to attach it to a virtual server without ${what}.`, `Add ${what} to the virtual server, or remove the iRule.`);
    }
    if (std && v.pool && !v.translateAddr) add('warn', `${L} does not translate the destination address`, [v.id], 'Servers get packets addressed to the virtual server IP. This only works when each server has that address on a loopback (direct server return).', 'Turn it on: tmsh modify ltm virtual ' + v.name + ' translate-address enabled');
    if (std && v.pool && v.snat.type === 'none' && members.length) {
      const rem = hasNet ? members.filter(m => m.ipv && !selfFor(m.ipv).length) : [];
      add(rem.length ? 'warn' : 'info', `${L} does not translate the source address (no SNAT)`, [v.id], `Servers see the client IP and must send replies back through BIG-IP (their default gateway must be a BIG-IP floating self IP).${rem.length ? ` ${plural(rem.length, 'member is', 'members are')} not on a BIG-IP VLAN, so replies are likely to go around BIG-IP and the connections hang.` : ''}`, 'If servers do not route through BIG-IP, turn on SNAT: tmsh modify ltm virtual ' + v.name + ' source-address-translation { type automap }');
    }
    if (std && v.snat.type === 'automap' && hasNet && members.length) {
      const nets = [...new Set(members.filter(m => m.ipv).map(m => { const s = selfFor(m.ipv); return s.length ? s[0].vlan : (r => r && r.gwIp ? (selfFor(r.gwIp)[0] || {}).vlan : '')(routeFor(m.ipv)); }).filter(Boolean))];
      const noFloat = nets.filter(vl => ![...M.selfs.values()].some(s => s.vlan === vl && s.floating));
      for (const x of noFloat) (noFloatBy.get(x) || noFloatBy.set(x, []).get(x)).push(v);
    }
    if (std && isHttp(v) && v.snat.type !== 'none' && T.get('http') && T.get('http').every(n => M.pval(n, 'insert-xforwarded-for') !== 'enabled') && !rs.some(r => /X-Forwarded-For/i.test(r.raw || ''))) noXff.push(v);
    if (v.vaddr && v.vaddr.disabled) add('warn', `${L}: virtual address ${v.ip} is disabled`, [v.id, v.vaddr.id], 'BIG-IP does not answer ARP for it, so traffic does not arrive unless it is routed.');
    else if (v.vaddr && !v.vaddr.arp && std && v.maskLen === v.ipv.bits) add('info', `${L}: ARP is off for ${v.ip}`, [v.id, v.vaddr.id], 'The upstream router must route this address to BIG-IP; it cannot find it by ARP.');
    if (v.ipv && v.maskLen === 0 && v.vlanMode === 'all' && v.type !== 'reject') add('warn', `${L} listens for every address on every VLAN`, [v.id], `A wildcard ${v.type} virtual server enabled on all VLANs also takes traffic arriving from outside, which can turn BIG-IP into an open forwarder.`, 'Enable it only on the inside VLANs: tmsh modify ltm virtual ' + v.name + ' vlans-enabled vlans replace-all-with { <internal VLAN> }');
    if (v.ipv) {
      const k = `${v.ipv.v}|${v.maskLen}|${v.port}|${v.proto}|${v.src ? v.src.v + '/' + v.src.len : ''}|${v.rd}`;
      const o = seenDest.get(k), overlap = o && (o.vlanMode === 'all' || v.vlanMode === 'all' || (o.vlanMode === 'enabled' && v.vlanMode === 'enabled' ? o.vlans.some(x => v.vlans.includes(x)) : true));
      if (o && overlap) add('error', `Virtual servers ${short(o.name)} and ${short(v.name)} listen on the same address`, [o.id, v.id], `Both use ${v.ip}:${v.portRaw || v.port}${v.maskLen < v.ipv.bits ? '/' + v.maskLen : ''} (${v.proto}). BIG-IP refuses this unless their VLANs or sources differ.`, 'Change one destination, or enable them on different VLANs.');
      else if (!o) seenDest.set(k, v);
    }
  }

  for (const [x, l] of noFloatBy) add('warn', `SNAT automap on VLAN ${short(x)} has no floating self IP`, ['vlan:' + x, ...l.map(v => v.id)], `${plural(l.length, 'virtual server uses', 'virtual servers use')} automap toward this VLAN (${names(l)}). Automap prefers a floating self IP; without one it uses a non-floating address, so after a failover the servers reply to the old unit and connections break.`, 'Add a floating self IP (traffic-group-1) on VLAN ' + short(x) + '.');
  if (noXff.length) add('info', `${plural(noXff.length, 'virtual server uses', 'virtual servers use')} SNAT without X-Forwarded-For`, noXff.map(v => v.id), `${names(noXff)}: servers see a BIG-IP address as the client, so their logs and IP-based rules lose the real client IP.`, 'Turn on insert-xforwarded-for in the HTTP profile.');

  // Pools
  for (const p of live(M.pools)) {
    const L = `Pool ${short(p.name)}`, by = users(p.id), vs = reachVs(p.id), used = by.length > 0;
    if (!used) add('info', `${L} is not used`, [p.id], 'No virtual server, iRule or policy names it.');
    if (!p.members.length) add(used ? 'error' : 'warn', `${L} has no members`, [p.id, ...by], 'Connections sent to it are reset.');
    else if (!p.members.some(memberUsable)) add(used ? 'error' : 'warn', `${L} has no member that can take new connections`, [p.id, ...by], 'Every member (or its node) is disabled or forced offline, so new connections are reset.', 'Enable at least one member.');
    const noMon = p.members.filter(m => !p.monitor.length && !m.monitor.list.length && !((M.nodes.get(m.nodeId) || {}).monitor || []).length && !M.defaultNodeMon.length);
    if (noMon.length) add('warn', `${L}: ${plural(noMon.length, 'member has', 'members have')} no health monitor`, [p.id], 'BIG-IP keeps sending connections to a member even when its service is down, because nothing checks it.', 'Add a monitor: tmsh modify ltm pool ' + p.name + ' monitor /Common/tcp');
    else if (!p.monitor.length && p.members.length && !p.members.some(m => m.monitor.list.length)) add('info', `${L} relies on node monitors only`, [p.id], 'A node monitor such as ICMP shows that the server is up, not that the service on the port answers.', 'Add a pool monitor that checks the service.');
    for (const x of [...p.monitor, ...p.members.flatMap(m => m.monitor.list)]) if (!monOk(x)) add('error', `${L} uses monitor ${short(x)}, which does not exist`, [p.id, 'mon:' + x], 'BIG-IP refuses a config that names a missing monitor, so the paste may be incomplete.');
    if (p.monMin > p.monitor.length) add('error', `${L} needs ${p.monMin} monitors to pass, but has ${p.monitor.length}`, [p.id], 'Members can never be marked up.');
    const pgs = new Set(p.members.map(m => m.pg));
    if (pgs.size > 1 && !p.minActive) add('warn', `${L} has priority groups, but priority group activation is off`, [p.id], 'min-active-members is 0, so BIG-IP ignores the priority groups and sends to every member, standby ones included.', 'Turn it on: tmsh modify ltm pool ' + p.name + ' min-active-members 1');
    if (p.minActive && pgs.size === 1 && p.members.length > 1) add('info', `${L} has priority group activation on, but every member is in the same group`, [p.id], 'It has no effect.');
    if (/^ratio/.test(p.lb) && p.members.length > 1 && p.members.every(m => m.ratio === p.members[0].ratio)) add('info', `${L} uses ${p.lb}, but every member has the same ratio`, [p.id], 'This behaves like round robin.');
    if (p.lb && !LB_NOTE[p.lb]) add('info', `${L} uses ${p.lb}`, [p.id], 'This page does not describe that mode.');
    const keys = new Map();
    for (const m of p.members) {
      const k = (m.ipv ? m.ipv.v : m.node) + '|' + m.port;
      if (keys.has(k)) add('error', `${L} lists ${m.ip || short(m.node)}:${m.portRaw} twice`, [p.id], `Members ${keys.get(k)} and ${m.key} are the same address and port.`); else keys.set(k, m.key);
      const n = M.nodes.get(m.nodeId);
      if (n.ghost) add('error', `${L} uses node ${short(m.node)}, which does not exist`, [p.id, n.id], 'The member has no address.');
      else if (m.address && n.address && !n.implicit && parseIp(m.address) && parseIp(n.address) && parseIp(m.address).v !== parseIp(n.address).v) add('error', `${L}: member ${m.key} has address ${m.address}, but its node has ${n.address}`, [p.id, n.id], 'The member and node disagree, which happens when a config is edited by hand.');
      if (m.forced) add(used ? 'warn' : 'info', `${L}: member ${short(m.key)} is forced offline`, [p.id], 'It takes no connections at all.');
      else if (m.disabled) add('info', `${L}: member ${short(m.key)} is disabled`, [p.id], 'It takes only persistent and existing connections.');
      if (hasNet && m.ipv && !selfFor(m.ipv).length && !routeFor(m.ipv)) add('warn', `${L}: no route to member ${m.ip}`, [p.id], 'It is not on a self IP subnet and no route covers it, so BIG-IP cannot reach it.', 'Add a route, or check the member address.');
    }
  }

  // Nodes
  const addrSeen = new Map();
  for (const n of live(M.nodes)) {
    const L = `Node ${short(n.name)}`, by = users(n.id);
    if (!n.implicit && !by.length) add('info', `${L} is not in any pool`, [n.id], '');
    if ((n.forced || n.disabled) && by.length) add('warn', `${L} is ${n.forced ? 'forced offline' : 'disabled'}`, [n.id, ...by], `Every pool member on it ${n.forced ? 'takes no connections' : 'takes only persistent and existing connections'}.`);
    for (const x of n.monitor || []) if (!monOk(x)) add('error', `${L} uses monitor ${short(x)}, which does not exist`, [n.id, 'mon:' + x], '');
    const ip = parseIp(n.address), k = ip ? ip.v + '%' + (n.address.split('%')[1] || '') : '';
    if (k && addrSeen.has(k) && !n.implicit && !addrSeen.get(k).implicit) add('error', `Nodes ${short(addrSeen.get(k).name)} and ${short(n.name)} have the same address`, [addrSeen.get(k).id, n.id], `Both are ${n.address}. BIG-IP refuses this.`); else if (k) addrSeen.set(k, n);
  }
  for (const x of M.defaultNodeMon) if (!monOk(x)) add('error', `The default node monitor ${short(x)} does not exist`, [], '');

  // Monitors
  for (const mo of M.monitors.values()) {
    const L = `Monitor ${short(mo.name)}`, i = Number.isNaN(mo.interval) ? 5 : mo.interval, t = Number.isNaN(mo.timeout) ? 16 : mo.timeout;
    if (t <= i) add('error', `${L}: timeout (${t}s) is not longer than interval (${i}s)`, [mo.id], 'One late probe marks members down, so they flap between up and down.', `A common setting is timeout = 3 × interval + 1 (${3 * i + 1}s).`);
    else if (t < 3 * i + 1) add('info', `${L}: timeout (${t}s) allows fewer than 3 probes`, [mo.id], 'Two missed probes mark members down.', `A common setting is timeout = 3 × interval + 1 (${3 * i + 1}s).`);
    if (mo.parent && !monOk(mo.parent)) add('error', `${L} inherits from ${short(mo.parent)}, which does not exist`, [mo.id], '');
    if (/^https?2?$/.test(mo.type)) {
      const s = mo.send.replace(/\\r/g, '\r').replace(/\\n/g, '\n');
      if (s && /HTTP\/1\.1/i.test(s) && !/\r?\nHost:/i.test(s)) add('error', `${L} sends HTTP/1.1 without a Host header`, [mo.id], 'HTTP/1.1 requires a Host header. Most servers answer 400 Bad Request, so the monitor fails, or passes on the error page if there is no receive string.', 'Add one: send "GET / HTTP/1.1\\r\\nHost: www.example.com\\r\\nConnection: close\\r\\n\\r\\n"');
      if (s && /^(GET|HEAD|POST|OPTIONS)\s/i.test(s) && !/\r?\n\r?\n$/.test(s)) add('warn', `${L}: the send string does not end with a blank line`, [mo.id], 'The request never ends, so the server waits and the probe times out.', 'End the send string with \\r\\n\\r\\n.');
      if (!mo.recv) add('info', `${L} has no receive string`, [mo.id], 'Any reply, even an error page, marks members up.', 'Set recv to text only a healthy page returns, such as "200 OK".');
    }
    if (mo.dest && !/^\*[:.]\*$/.test(mo.dest) && !/^\*[:.]\d+$/.test(mo.dest)) add('info', `${L} always probes ${mo.dest}`, [mo.id], 'Every member it is on is marked up or down by that one address, not by itself.');
    else if (mo.dest && /^\*[:.]\d+$/.test(mo.dest)) add('info', `${L} probes port ${mo.dest.slice(2)} on each member`, [mo.id], 'Not the member\'s own service port.');
    if (mo.manual) add('info', `${L} has manual resume on`, [mo.id], 'After a member fails and recovers, it stays down until someone enables it.');
    if (mo.reverse) add('info', `${L} is a reverse monitor`, [mo.id], 'A match on the receive string marks the member down.');
    if (!(M.usedBy.get(mo.id) || new Set()).size) add('info', `${L} is not used`, [mo.id], '');
  }

  // Profiles, certificates and persistence
  const weak = /(^|[:!+\s-])(RC4|DES|3DES|DES-CBC3|EXPORT|EXP|NULL|MD5|aNULL|eNULL|SSLv3)\b/;
  for (const p of live(M.profiles).filter(p => !p.builtin)) {
    const L = `Profile ${short(p.name)}`, used = (M.usedBy.get(p.id) || new Set()).size;
    if (!used) add('info', `${L} is not used`, [p.id], '');
    if (p.parent && !M.profiles.has('prof:' + p.parent) && !BUILTIN_PROFILE[short(p.parent).toLowerCase()]) add('warn', `${L} inherits from ${short(p.parent)}, which is not in this config`, [p.id], '');
    if (p.ptype === 'client-ssl' || p.ptype === 'server-ssl') {
      const c = M.pval(p.name, 'ciphers'), x = c.split(':').filter(s => !/^!/.test(s) && weak.test(s.replace(/^[+-]/, '')));
      if (x.length) add('warn', `${L} allows weak ciphers`, [p.id], `The cipher string "${c}" turns on ${x.join(', ')}.`, 'Use DEFAULT or a cipher group without RC4, 3DES, EXPORT, NULL or MD5.');
      const opt = words(sub(p.es, 'options')).concat(words(sub(p.es, 'tm-options')));
      if (p.ptype === 'client-ssl' && opt.length && !opt.includes('no-tlsv1') && !/!TLSv1(\b|:)/.test(c)) add('info', `${L} still accepts TLS 1.0`, [p.id], 'TLS 1.0 and 1.1 are deprecated.', 'Add no-tlsv1 and no-tlsv1.1 to the options.');
    }
    if (p.ptype === 'client-ssl') {
      for (const c of p.certs || []) {
        const cert = M.certs.get('cert:' + c);
        if (/\/default\.crt$/.test(c)) add('warn', `${L} uses the built-in default.crt`, [p.id], 'That self-signed certificate is not trusted by browsers and names the BIG-IP, not your site.', 'Import the site certificate and key, and set them in cert-key-chain.');
        else if (M.certs.size && !cert) add('warn', `${L} uses certificate ${short(c)}, which is not in this config`, [p.id], 'Certificate objects are listed by tmsh list sys file ssl-cert.');
      }
    }
    if (p.ptype === 'http') { const fh = M.pval(p.name, 'fallback-host'); if (fh && !/^https?:\/\//.test(fh)) add('info', `${L}: fallback host "${fh}" is not a full URL`, [p.id], 'BIG-IP sends it as a redirect location, so it should start with http:// or https://.'); }
  }
  for (const c of M.certs.values()) {
    const L = `Certificate ${short(c.name)}`, left = (c.exp * 1000 - M.now) / day, by = [...(M.usedBy.get(c.id) || [])];
    if (Number.isNaN(c.exp)) continue;
    const when = new Date(c.exp * 1000).toISOString().slice(0, 10);
    if (left < 0) add(by.length ? 'error' : 'warn', `${L} expired on ${when}`, [c.id, ...by], 'Clients reject the connection with a certificate error.', 'Renew the certificate and update the client SSL profile.');
    else if (left < 30) add('warn', `${L} expires in ${plural(Math.floor(left), 'day')} (${when})`, [c.id, ...by], '', 'Renew it now.');
    else if (left < 60) add('info', `${L} expires in ${plural(Math.floor(left), 'day')} (${when})`, [c.id, ...by], '');
    if (/rsa/i.test(c.keyType || 'rsa') && c.keySize < 2048) add('warn', `${L} has a ${c.keySize}-bit RSA key`, [c.id], 'Keys under 2048 bits are rejected by current browsers.');
  }

  // iRules and policies
  for (const r of live(M.rules).filter(r => !r.builtin)) {
    const L = `iRule ${short(r.name)}`, a = r.an;
    if (!users(r.id).length) add('info', `${L} is not used`, [r.id], 'No virtual server uses it.');
    if (!a.events.length && r.raw.trim()) add('warn', `${L} has no events`, [r.id], 'An iRule does nothing unless its code is inside "when EVENT { }".');
    for (const p of a.pools) if (M.pools.get('pool:' + p).ghost) add('error', `${L} sends to pool ${short(p)}, which does not exist`, [r.id, 'pool:' + p], 'BIG-IP refuses an iRule that names a missing pool.');
    for (const d of a.dgs) if (!M.dgroups.has('dg:' + d) && !BUILTIN_DG.has(d) && !/\/sys_/.test(d)) add('error', `${L} uses data group ${short(d)}, which does not exist`, [r.id], 'The class command fails at run time and the connection is reset.');
    if (a.globals) add('warn', `${L} uses global variables (::name)`, [r.id], 'Global variables turn off CMP, so the virtual server runs on one CPU core.', 'Use static:: variables for constants, or table for shared state.');
    if (a.oldClass) add('info', `${L} uses matchclass or findclass`, [r.id], 'These are deprecated.', 'Use class match and class lookup.');
    for (const b of a.blocks) {
      if (/^(CLIENT_ACCEPTED|SERVER_CONNECTED|CLIENT_CLOSED|SERVER_CLOSED|RULE_INIT)$/.test(b.ev) && /\bHTTP::(uri|host|path|header|query|cookie|method|redirect|respond|collect|payload|version|request)\b/.test(b.body)) add('error', `${L} uses HTTP commands in ${b.ev}`, [r.id], `At ${b.ev} no HTTP request has been read yet, so HTTP:: commands fail with a Tcl error and the connection is reset.`, 'Move that code into HTTP_REQUEST.');
      const resp = (b.body.match(/\bHTTP::(redirect|respond)\b/g) || []).length;
      if (resp > 1 && !/\breturn\b|\bevent\s+(disable|\S+\s+disable)/.test(b.body)) add('warn', `${L} can answer twice in ${b.ev}`, [r.id], `It has ${resp} HTTP::redirect or HTTP::respond commands and no return. If two run for one request, BIG-IP logs "Can't call after responding" and resets the connection.`, 'Add return after each response, or use if/elseif.');
      if (/(TCP|HTTP)::collect/.test(b.body)) { const k = /(TCP|HTTP)::collect/.exec(b.body)[1]; if (!new RegExp(k + '::release').test(r.raw)) add('warn', `${L} collects ${k} data but never releases it`, [r.id], 'The connection stalls until it times out.', `Call ${k}::release when done.`); }
      if (b.ev === 'RULE_INIT' && /(^|[\s;{])set\s+(?!static::)[A-Za-z_]/.test(b.body)) add('info', `${L} sets plain variables in RULE_INIT`, [r.id], 'Variables set in RULE_INIT are visible to connections only if they are static:: variables.', 'Use set static::name value.');
    }
  }
  for (const p of live(M.policies)) {
    const L = `Policy ${short(p.name)}`;
    if (!users(p.id).length && !p.draft) add('info', `${L} is not used`, [p.id], '');
    for (const r of p.rules) for (const a of r.acts) if (a.pool && M.pools.get('pool:' + a.pool).ghost) add('error', `${L} rule ${r.name} forwards to pool ${short(a.pool)}, which does not exist`, [p.id, 'pool:' + a.pool], '');
    if (p.rules.length && !p.rules.some(r => !r.conds.length) && p.controls.includes('forwarding')) add('info', `${L} has no default rule`, [p.id], 'Requests that match no rule go to the virtual server\'s default pool.');
  }
  for (const s of live(M.snatpools)) { if (!(M.usedBy.get(s.id) || new Set()).size) add('info', `SNAT pool ${short(s.name)} is not used`, [s.id], ''); if (!s.members.length) add('error', `SNAT pool ${short(s.name)} has no addresses`, [s.id], ''); }
  for (const d of live(M.dgroups)) if (!(M.usedBy.get(d.id) || new Set()).size) add('info', `Data group ${short(d.name)} is not used by any iRule`, [d.id], 'It may be used by an iRule in another partition, or by APM or ASM.');

  // Network (bigip_base.conf)
  if (hasNet) {
    for (const s of M.selfs.values()) {
      const L = `Self IP ${short(s.name)}`;
      if (!s.net) add('error', `${L} has an address BIG-IP cannot use`, [s.id], s.address);
      if (!s.vlan || !M.vlans.has('vlan:' + s.vlan)) add(M.vlans.size ? 'error' : 'info', `${L} is on VLAN ${short(s.vlan || '(none)')}, which is not in this config`, [s.id], '');
      if (/^all$/.test(s.allow)) add(/ext|outside|public|internet|wan|dmz/i.test(s.vlan) ? 'warn' : 'info', `${L} allows every service`, [s.id], `Port lockdown is "allow all", so SSH, the web UI and other management services answer on ${s.ip}${/ext|outside|public|internet|wan|dmz/i.test(s.vlan) ? ', which looks like an outside VLAN' : ''}.`, 'Use allow-service none on outside VLANs, or list only what you need.');
    }
    const routes = [...M.routes.values()];
    if (!routes.some(r => r.net && r.net.len === 0)) add('info', 'No default route', [], 'BIG-IP can reach only its own subnets and the routes listed. Replies to clients on other networks have no way out unless the virtual server uses auto last hop (the default).');
    for (const r of routes) {
      if (!r.net) add('error', `Route ${short(r.name)} has a network BIG-IP cannot use`, [r.id], r.network);
      if (r.gwIp && !selfFor(r.gwIp).length) add('error', `Route ${short(r.name)}: gateway ${r.gw} is not on any self IP subnet`, [r.id], 'BIG-IP cannot reach the gateway, so the route does not work.', 'Use a gateway on a directly connected subnet.');
    }
    const seen = new Map(); for (const s of M.selfs.values()) if (s.net) { const k = s.net.v; if (seen.has(k)) add('error', `Self IPs ${short(seen.get(k).name)} and ${short(s.name)} have the same address`, [seen.get(k).id, s.id], ''); else seen.set(k, s); }
  }
  const rank = { error: 0, warn: 1, info: 2 };
  return out.sort((a, b) => rank[a.sev] - rank[b.sev]);
}

/* ---------- 4. Connection tracer ----------
 * Follows one new connection the way BIG-IP would: which virtual server takes it, what the
 * policies decide, which pool and members can take it, and what addresses leave BIG-IP.
 * Health comes from the config (disabled, forced offline) plus what the person marks down.
 */
function health(M, down) {
  const no = why => [false, why], ok = [true, ''];
  const node = id => { const n = M.nodes.get(id); if (!n || n.ghost) return no(`node ${short(n ? n.name : id.slice(5))} is not defined`); if (n.forced) return no(`node ${short(n.name)} is forced offline`); if (n.disabled) return no(`node ${short(n.name)} is disabled`); if (down.has(n.id)) return no(`node ${short(n.name)} is marked down`); return ok; };
  const member = m => { if (m.forced) return no('forced offline'); if (m.disabled) return no('disabled'); if (down.has(m.id)) return no('marked down'); return node(m.nodeId); };
  const pool = p => { if (!p || p.ghost) return no('the pool is not defined'); if (down.has(p.id)) return no('the pool is marked down'); return p.members.some(m => member(m)[0]) ? ok : no(p.members.length ? 'no member is available' : 'the pool has no members'); };
  const vs = v => { if (v.ghost) return no('not defined'); if (v.disabled) return no('disabled'); if (v.vaddr && v.vaddr.disabled) return no('its virtual address is disabled'); if (v.pool && (v.type === 'standard' || v.type.startsWith('performance'))) { const r = pool(M.pools.get('pool:' + v.pool)); return r[0] ? ok : no('pool: ' + r[1]); } return ok; };
  return { node, member, pool, vs };
}
function vsMatches(M, q) {
  const dst = parseIp(q.dst), src = q.src ? parseIp(q.src) : null, port = portNum(q.port), proto = (q.proto || 'tcp').toLowerCase();
  // Host virtual servers by address, and the few network ones, so tracing every virtual server stays linear.
  if (!M.vsIndex) {
    const exact = new Map(), wide = [];
    for (const v of M.vss.values()) if (!v.ghost && v.ipv) { if (v.maskLen === v.ipv.bits) { const k = `${v.ipv.bits}:${v.ipv.v}`; (exact.get(k) || exact.set(k, []).get(k)).push(v); } else wide.push(v); }
    M.vsIndex = { exact, wide };
  }
  const cand = dst ? [...(M.vsIndex.exact.get(`${dst.bits}:${dst.v}`) || []), ...M.vsIndex.wide] : [];
  return cand.filter(v => !v.ghost && v.ipv && dst && ipIn(dst, { ...v.ipv, len: v.maskLen }) && (v.port === 0 || v.port === port) && (v.proto === 'any' || v.proto === proto)
    && (!v.src || v.src.len === 0 || (src && ipIn(src, v.src))) && (!q.vlan || v.vlanMode === 'all' || (v.vlanMode === 'enabled' ? v.vlans.includes(q.vlan) : !v.vlans.includes(q.vlan))))
    .sort((a, b) => b.maskLen - a.maskLen || (b.src ? b.src.len : 0) - (a.src ? a.src.len : 0) || (b.port !== 0) - (a.port !== 0) || (b.proto !== 'any') - (a.proto !== 'any') || a.name.localeCompare(b.name));
}
function evalPolicy(p, q) {                          // returns { rule, act } | { unknown } | null
  const host = String(q.host || '').trim().replace(/:\d+$/, ''), path = String(q.path || '').trim() || '/';
  const [pth, qs] = path.split('?');
  const test = c => {
    let have;
    if (c.operand === 'http-host') have = host;
    else if (c.operand === 'http-uri') have = c.sel === 'query-string' ? qs || '' : c.sel === 'path' || !c.sel ? pth : c.sel === 'uri' || c.sel === 'all' ? path : c.sel === 'extension' ? ((/\.([^./]+)$/.exec(pth) || [])[1] || '') : undefined;
    else if (c.operand === 'tcp' && c.sel === 'port') have = String(q.port);
    else if (c.operand === 'tcp' && c.sel === 'address') { const ip = parseIp(q.src); if (!ip) return undefined; const r = c.values.some(v => ipIn(ip, parseCidr(v))); return c.neg ? !r : r; }
    if (have === undefined) return undefined;
    if (c.operand === 'http-host' && !host) return undefined;
    const h = c.cs ? have : have.toLowerCase(), vs = c.values.map(v => c.cs ? v : v.toLowerCase());
    const r = vs.some(v => c.op === 'equals' ? h === v : c.op === 'starts-with' ? h.startsWith(v) : c.op === 'ends-with' ? h.endsWith(v) : c.op === 'contains' ? h.includes(v) : false);
    if (!/^(equals|starts-with|ends-with|contains)$/.test(c.op)) return undefined;
    return c.neg ? !r : r;
  };
  for (const r of p.rules) {
    let all = true;
    for (const c of r.conds) { const t = test(c); if (t === undefined) return { unknown: c.text, rule: r }; if (!t) { all = false; break; } }
    if (all) return { rule: r, act: r.acts.find(a => a.pool || a.redirect || a.reset) || null };
  }
  return null;
}
function trace(M, q) {
  const steps = [], path = new Set(), down = q.down || new Set(), H = health(M, down);
  const say = (s, t, ids = []) => steps.push({ s, t, ids });
  const dst = parseIp(q.dst), port = portNum(q.port), proto = (q.proto || 'tcp').toLowerCase(), src = parseIp(q.src);
  if (!String(q.dst || '').trim()) return { steps, path, result: { kind: 'empty' } };
  if (!dst) { say('no', `"${q.dst}" is not an IP address.`); return { steps, path, result: { kind: 'bad' } }; }
  if (!Number.isFinite(port)) { say('no', `"${q.port}" is not a port number.`); return { steps, path, result: { kind: 'bad' } }; }
  if (q.src && !src) say('info', `"${q.src}" is not an IP address, so virtual servers that filter by source are skipped.`);
  const to = `${q.dst}:${port} (${proto.toUpperCase()})`;
  if (!q.vlan && src && M.selfs.size) {
    const s = egressSelf(M, src);
    if (s && s.vlan) { q = { ...q, vlan: s.vlan }; say('info', `Replies to ${q.src} leave on VLAN ${short(s.vlan)}, so the connection most likely arrives there. Pick the VLAN if it arrives elsewhere.`, ['vlan:' + s.vlan]); }
  }
  // 1. Which virtual server takes it?
  const c = vsMatches(M, q);
  if (!c.length) {
    const near = [...M.vss.values()].filter(v => v.ipv && ipIn(dst, { ...v.ipv, len: v.maskLen }));
    say('no', `No virtual server listens on ${to}${q.vlan ? ` on VLAN ${short(q.vlan)}` : ''}.`, near.map(v => v.id));
    if (near.length) say('info', `Close, but not matching: ${near.map(v => `${short(v.name)} (${v.ip}:${v.portRaw || v.port}, ${v.proto}${v.vlanMode !== 'all' ? `, VLANs ${v.vlanMode}: ${v.vlans.map(short).join(' ') || 'none'}` : ''}${v.src && v.src.len ? `, source ${v.source}` : ''})`).join('; ')}.`);
    const self = [...M.selfs.values()].find(s => s.ip === q.dst);
    say('end', self ? `${q.dst} is self IP ${short(self.name)}. BIG-IP answers only if port lockdown (${self.allow}) allows ${proto}:${port}.` : 'BIG-IP rejects the connection: TCP gets a reset and UDP is dropped (the default for traffic that matches nothing).');
    return { steps, path, result: { kind: 'nomatch' } };
  }
  const v = c[0]; path.add(v.id);
  say('ok', `Virtual server ${short(v.name)} takes it: ${v.ip}${v.maskLen < v.ipv.bits ? '/' + v.maskLen : ''}:${v.portRaw || v.port}, ${v.proto}${v.src && v.src.len ? `, source ${v.source}` : ''}.`, [v.id]);
  if (c.length > 1) say('info', `Also listening, but less specific: ${c.slice(1).map(x => short(x.name)).join(', ')}. BIG-IP picks the most specific destination, then source, then port.`, c.slice(1).map(x => x.id));
  if (!q.vlan && v.vlanMode !== 'all') say('info', `It listens only ${v.vlanMode === 'enabled' ? 'on' : 'outside'} VLAN${v.vlans.length > 1 ? 's' : ''} ${v.vlans.map(short).join(', ')}. Pick the arrival VLAN to check this.`, v.vlans.map(x => 'vlan:' + x));
  if (v.disabled) { say('no', 'The virtual server is disabled.', [v.id]); say('end', 'BIG-IP refuses new connections to it: the client gets a reset or no reply.'); return { steps, path, vs: v, result: { kind: 'reset' } }; }
  if (v.vaddr && v.vaddr.disabled) say('no', `Virtual address ${v.ip} is disabled, so BIG-IP does not answer ARP for it. Traffic arrives only if a router sends it here.`, [v.vaddr.id]);
  if (v.type === 'reject') { say('end', 'This is a reject virtual server: TCP connections get a reset and UDP is dropped.'); return { steps, path, vs: v, result: { kind: 'reset' } }; }
  if (v.type === 'ip-forward' || v.type === 'l2-forward') {
    const nh = nextHop(M, dst);
    say('end', `This is a forwarding virtual server, so there is no load balancing: BIG-IP routes the packet to ${q.dst}${nh ? ` and ${nh}` : ''}.`);
    return { steps, path, vs: v, result: { kind: 'forward', text: `${q.dst}:${port}` } };
  }
  if (v.type !== 'standard' && !v.type.startsWith('performance')) { say('end', `This is a ${v.type} virtual server, which this page does not trace further.`); return { steps, path, vs: v, result: { kind: 'other' } }; }
  const T = v.types, http = T.has('http') || T.has('fasthttp');
  const prof = [...T.entries()].map(([t, l]) => `${t} (${l.map(short).join(', ')})`);
  if (prof.length) say('info', `Profiles: ${prof.join('; ')}.`, v.profiles.map(p => 'prof:' + p.name));
  if (T.has('client-ssl')) { const cp = M.profiles.get('prof:' + T.get('client-ssl')[0]), cert = cp && cp.certs && cp.certs[0]; say('ok', `BIG-IP ends the client's TLS${cert ? ` with certificate ${short(cert)}` : ''}.`, [cp && cp.id, cert && 'cert:' + cert]); }
  else if (v.port === 443) say('info', 'No client SSL profile: TLS passes through to the server encrypted.');
  // 2. iRules and policies
  let pool = v.pool, from = 'the default pool', viaId = '';
  for (const r of v.rules.map(x => M.rules.get('rule:' + x))) {
    path.add(r.id);
    if (r.ghost) { say('no', `iRule ${short(r.name)} is not defined.`, [r.id]); continue; }
    if (r.name === '/Common/_sys_https_redirect' && http) { const h = String(q.host || '').trim().replace(/:\d+$/, '') || v.ip; say('ok', 'iRule _sys_https_redirect answers every HTTP request with a redirect.', [r.id]); say('end', `Redirect: https://${h}${q.path || '/'}`); return { steps, path, vs: v, result: { kind: 'redirect', text: `https://${h}${q.path || '/'}` } }; }
    say('info', `iRule ${short(r.name)} runs on ${r.an.events.join(', ') || 'no events'}.${r.an.pools.length ? ` It can send to pool${r.an.pools.length > 1 ? 's' : ''} ${r.an.pools.map(short).join(', ')}.` : ''} iRules are not run here, so the steps below assume it does not change the pool or answer itself.`, [r.id, ...r.an.pools.map(p => 'pool:' + p)]);
  }
  for (const p of v.policies.map(x => M.policies.get('policy:' + x))) {
    path.add(p.id);
    if (p.ghost || p.draft) { say('no', `Policy ${short(p.name)} is ${p.ghost ? 'not defined' : 'a draft'}.`, [p.id]); continue; }
    if (p.requires.includes('http') && !http) { say('no', `Policy ${short(p.name)} needs HTTP, but there is no HTTP profile.`, [p.id]); continue; }
    if (p.requires.includes('http') && !String(q.host || '').trim() && p.rules.some(r => r.conds.some(c => c.operand === 'http-host'))) { say('info', `Policy ${short(p.name)} looks at the Host header. Enter it to evaluate the policy.`, [p.id]); continue; }
    const r = evalPolicy(p, q);
    if (r && r.unknown) { say('info', `Policy ${short(p.name)} rule ${r.rule.name} checks "${r.unknown}", which this page cannot evaluate. The steps below assume it does not match.`, [p.id]); continue; }
    if (!r) { say('info', `Policy ${short(p.name)} (${p.strategy}): no rule matches.`, [p.id]); continue; }
    say('ok', `Policy ${short(p.name)} (${p.strategy}): rule ${r.rule.name} matches${r.rule.conds.length ? ` (${r.rule.conds.map(c => c.text).join('; ')})` : ' (no conditions)'}.`, [p.id]);
    if (r.act && r.act.redirect) { say('end', `Redirect: ${r.act.redirect}`); return { steps, path, vs: v, result: { kind: 'redirect', text: r.act.redirect } }; }
    if (r.act && r.act.reset) { say('end', 'The policy resets the connection.'); return { steps, path, vs: v, result: { kind: 'reset' } }; }
    if (r.act && r.act.pool) { pool = r.act.pool; from = `policy ${short(p.name)}`; viaId = p.id; break; }
  }
  if (!pool) { say('no', 'There is no pool to send to.', [v.id]); say('end', 'BIG-IP resets the connection.'); return { steps, path, vs: v, result: { kind: 'reset' } }; }
  // 3. Pool and members
  const P = M.pools.get('pool:' + pool); path.add(P.id); if (viaId) path.add(viaId);
  say('ok', `Pool ${short(pool)} (from ${from}).`, [P.id]);
  if (P.ghost) { say('no', 'The pool is not defined.', [P.id]); say('end', 'BIG-IP resets the connection.'); return { steps, path, vs: v, result: { kind: 'reset' } }; }
  if (down.has(P.id)) say('no', 'The pool is marked down.', [P.id]);
  const avail = P.members.filter(m => !down.has(P.id) && H.member(m)[0]), bad = P.members.filter(m => !avail.includes(m));
  if (bad.length) say('no', `Not available: ${bad.map(m => `${mLabel(m)} (${down.has(P.id) ? 'pool marked down' : H.member(m)[1]})`).join('; ')}.`, [P.id]);
  let use = avail;
  if (P.minActive > 0 && new Set(P.members.map(m => m.pg)).size > 1) {
    const gs = [...new Set(P.members.map(m => m.pg))].sort((a, b) => b - a); use = [];
    for (const g of gs) { if (use.length >= P.minActive) break; use.push(...avail.filter(m => m.pg === g)); }
    say('info', `Priority groups ${gs.join(', ')} with at least ${P.minActive} active: ${use.length ? `using group${new Set(use.map(m => m.pg)).size > 1 ? 's' : ''} ${[...new Set(use.map(m => m.pg))].join(' and ')}` : 'no group has an available member'}.`, [P.id]);
  }
  if (!use.length) {
    const fh = T.has('http') ? T.get('http').map(n => M.pval(n, 'fallback-host')).find(Boolean) : '';
    if (fh) { say('end', `No member can take the connection. The HTTP profile sends a redirect to the fallback host ${fh}.`); return { steps, path, vs: v, result: { kind: 'redirect', text: fh } }; }
    say('end', 'No member can take the connection, so BIG-IP resets it.'); return { steps, path, vs: v, result: { kind: 'reset' } };
  }
  const mode = P.lb || 'round-robin';
  say('ok', `Load balancing ${mode}: ${LB_NOTE[mode] || 'picks by a method this page does not model'}${use.length > 1 ? `. One of: ${use.map(m => mLabel(m) + (/^ratio/.test(mode) ? ` (ratio ${m.ratio})` : '')).join(', ')}` : `. Only ${mLabel(use[0])} is available`}.`, use.map(m => m.nodeId));
  for (const m of use) path.add(m.nodeId);
  if (v.persist.length) say('info', `Persistence ${v.persist.map(short).join(', ')}: once this client is on a member, it stays there while the member is up.`, v.persist.map(p => 'persist:' + p));
  // 4. Addresses
  const outs = use.map(m => `${v.translateAddr ? m.ip || short(m.node) : q.dst}:${v.translatePort && m.port !== 0 ? m.port : port}`);
  if (!v.translateAddr) say('info', 'Address translation is off: the packet keeps the virtual server address as its destination.');
  let snat = q.src || 'the client address', snatNote = '';
  if (v.snat.type === 'automap') {
    const ip = use[0].ipv, s = ip && egressSelf(M, ip);
    snat = s ? s.ip : 'a self IP on the server VLAN'; snatNote = s ? `SNAT automap uses ${s.floating ? 'floating' : 'non-floating'} self IP ${short(s.name)} on VLAN ${short(s.vlan)}.` : 'SNAT automap uses a self IP on the VLAN that leads to the member (the self IPs are not in this config).';
    if (s) path.add(s.id);
  } else if (v.snat.type === 'snat') { const sp = M.snatpools.get('snat:' + v.snat.pool); snat = sp && sp.members.length ? sp.members.join(' or ') : 'an address from SNAT pool ' + short(v.snat.pool); snatNote = `SNAT pool ${short(v.snat.pool)}.`; }
  else snatNote = 'No SNAT: the server sees the client address and must reply through BIG-IP.';
  say('info', snatNote, v.snat.pool ? ['snat:' + v.snat.pool] : []);
  const eg = use[0].ipv && nextHop(M, use[0].ipv);
  if (eg) say('info', `To reach ${use[0].ip}, BIG-IP ${eg}.`);
  say('end', `Sent to ${outs.join(' or ')} from ${snat}.`);
  return { steps, path, vs: v, result: { kind: 'answer', pool: P, members: use, outs, snat } };
}
const mLabel = m => `${m.ip || short(m.node)}:${Number.isFinite(m.port) ? m.port : m.portRaw}`;
function egressSelf(M, ip) {
  const on = [...M.selfs.values()].filter(s => s.net && ipIn(ip, s.net)), r = on.length ? null : [...M.routes.values()].filter(x => x.net && ipIn(ip, x.net) && x.gwIp).sort((a, b) => b.net.len - a.net.len)[0];
  const l = on.length ? on : r ? [...M.selfs.values()].filter(s => s.net && ipIn(r.gwIp, s.net)) : [];
  return l.find(s => s.floating) || l[0] || null;
}
function nextHop(M, ip) {
  const s = [...M.selfs.values()].find(x => x.net && ipIn(ip, x.net));
  if (s) return `sends it out directly on VLAN ${short(s.vlan)} (self IP ${short(s.name)})`;
  const r = [...M.routes.values()].filter(x => x.net && ipIn(ip, x.net)).sort((a, b) => b.net.len - a.net.len)[0];
  if (r) return r.blackhole ? `drops it (route ${short(r.name)} is a blackhole)` : `sends it to gateway ${r.gw || r.pool || r.iface} (route ${short(r.name)})`;
  return M.selfs.size ? 'has no route to it' : '';
}

/* ---------- 5. JSON export ---------- */
function exportModel(M) {
  const pick = (x, keys) => Object.fromEntries(keys.filter(k => x[k] !== undefined && x[k] !== '' && !(Array.isArray(x[k]) && !x[k].length)).map(k => [k, x[k]]));
  const live = mp => [...mp.values()].filter(x => !x.ghost && !x.builtin);
  return {
    generator: 'F5 Toolkit LTM viewer', note: 'Read in the browser; nothing was sent anywhere. Monitor passwords are left out.',
    virtualServers: live(M.vss).map(v => ({ ...pick(v, ['name', 'dest', 'ip', 'port', 'mask', 'source', 'proto', 'type', 'pool', 'rules', 'policies', 'persist', 'fallbackPersist', 'vlans', 'vlanMode', 'disabled', 'description']), profiles: v.profiles.map(p => pick(p, ['name', 'type', 'ctx'])), snat: v.snat })),
    pools: live(M.pools).map(p => ({ ...pick(p, ['name', 'lb', 'monitor', 'monMin', 'minActive', 'slowRamp', 'sda', 'description']), members: p.members.map(m => pick(m, ['key', 'ip', 'port', 'ratio', 'pg', 'disabled', 'forced'])) })),
    nodes: live(M.nodes).map(n => pick(n, ['name', 'address', 'fqdn', 'monitor', 'disabled', 'forced'])),
    monitors: live(M.monitors).map(m => pick(m, ['name', 'type', 'parent', 'interval', 'timeout', 'dest', 'send', 'recv', 'manual', 'reverse'])),
    profiles: live(M.profiles).map(p => pick(p, ['name', 'ptype', 'parent'])), persistence: live(M.persists).map(p => pick(p, ['name', 'ptype', 'parent'])),
    iRules: live(M.rules).map(r => ({ name: r.name, events: r.an.events, pools: r.an.pools })), policies: live(M.policies).map(p => ({ ...pick(p, ['name', 'strategy', 'draft']), rules: p.rules.map(r => ({ name: r.name, conditions: r.conds.map(c => c.text), actions: r.acts.map(a => a.text) })) })),
    snatPools: live(M.snatpools).map(s => pick(s, ['name', 'members'])), virtualAddresses: live(M.vaddrs).map(a => pick(a, ['name', 'address', 'arp', 'disabled', 'tg'])),
    selfIps: live(M.selfs).map(s => pick(s, ['name', 'address', 'vlan', 'tg', 'allow'])), routes: live(M.routes).map(r => pick(r, ['name', 'network', 'gw'])), certificates: live(M.certs).map(c => ({ ...pick(c, ['name', 'subject', 'issuer', 'keyType', 'keySize']), expires: Number.isNaN(c.exp) ? undefined : new Date(c.exp * 1000).toISOString().slice(0, 10) })),
    issues: M.issues.map(i => ({ severity: i.sev, title: i.title, detail: i.detail, fix: i.fix || undefined, objects: i.ids })),
  };
}

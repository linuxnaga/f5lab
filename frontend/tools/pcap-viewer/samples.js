/* ---------- Samples ----------
 * Captures built here byte by byte, so nothing has to be shipped or fetched: the same file layout
 * that tcpdump writes on a BIG-IP, with its trailer (new or old form) or without.
 */
function makeCapture(opts = {}) {
  const out = [], enc = s => Uint8Array.from(s, c => c.charCodeAt(0)), be = (v, n) => { const a = []; for (let i = n - 1; i >= 0; i--) a.push(Math.floor(v / 2 ** (8 * i)) & 255); return a; }, v6 = ip => ip.includes(':');
  const ipb = ip => { if (!v6(ip)) return ip.split('.').map(Number); const [h, t = ''] = ip.split('::'), a = h ? h.split(':') : [], b = t ? t.split(':') : []; return [...a, ...Array(8 - a.length - b.length).fill('0'), ...b].flatMap(x => be(parseInt(x, 16), 2)); };
  const mapped = ip => v6(ip) ? ipb(ip) : [...Array(10).fill(0), 255, 255, ...ipb(ip)];
  let ident = 100;
  function trail(f, up, rst) {
    const inn = (f.side === 'client') === up ? 1 : 0, vip = enc(f.vip || ''), cause = rst ? [0, 0, 0, 0, 0, 0, 0, 4, 210, ...enc(rst)] : [], pr = f.pa ? [6, ...be(f.pa.vlan || 0, 2), ...mapped(f.pa.remote), ...mapped(f.pa.local), ...be(f.pa.rport, 2), ...be(f.pa.lport, 2)] : [6, ...Array(38).fill(0)];
    if (opts.trailer === 'old') return [1, 7 + vip.length, 1, inn, 0, 1, vip.length, ...vip, 2, 30 + cause.length, 1, ...be(f.flow, 8), ...be(f.peer || 0, 8), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, cause.length, ...cause, 3, 42, 0, ...pr];
    const tlv = (type, ver, b) => [0, 1, ...be(type, 2), ...be(b.length + 8, 2), ...be(ver, 2), ...b];
    const body = [...tlv(1, opts.low || 4, opts.low ? [inn, 0, 1, vip.length, ...vip] : [inn, 0, 1, vip.length ? vip.length + 2 : 0, ...(vip.length ? [0, vip.length, ...vip] : [])]), ...tlv(2, 4, [...be(f.flow, 8), ...be(f.peer || 0, 8), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, cause.length, ...cause]), ...tlv(3, 1, pr)];
    return [0xf5, 0xde, 0xb0, 0xf5, ...be(body.length + 8, 2), 0, 1, ...body];
  }
  function raw(t, src, dst, l4, proto, f, up, rst, id) {
    const n = l4.length, six = v6(src), ip = six ? [0x60, 0, 0, 0, ...be(n, 2), proto, 64, ...ipb(src), ...ipb(dst)] : [0x45, 0, ...be(20 + n, 2), ...be(id || ident++ & 0xffff, 2), 0x40, 0, 64, proto, 0, 0, ...ipb(src), ...ipb(dst)];
    if (!six) { let s = 0; for (let i = 0; i < 20; i += 2) s += ip[i] << 8 | ip[i + 1]; while (s >> 16) s = (s & 0xffff) + (s >> 16); ip[10] = (~s >> 8) & 255; ip[11] = ~s & 255; }
    const vlan = f && f.vlan ? [0x81, 0, ...be(f.vlan, 2)] : [], fr = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, ...vlan, ...(six ? [0x86, 0xdd] : [8, 0]), ...ip, ...l4]; while (fr.length < 60) fr.push(0);
    if (opts.trailer && f && f.flow) fr.push(...trail(f, up, rst)); out.push({ t, b: Uint8Array.from(fr) });
  }
  // One connection: every call sends one packet; times are seconds.
  function conn(c, s, f = {}) {
    const [ci, cp] = c, [si, sp] = s, st = { u: (f.isn || 1000) >>> 0, d: (f.isn2 || 5000) >>> 0 };
    const tcp = (t, up, flags, data = [], o = {}) => {
      const seq = o.seq !== undefined ? o.seq : up ? st.u : st.d, ack = flags & 16 ? up ? st.d : st.u : 0, op = flags & 2 ? [2, 4, 5, 180, 1, 3, 3, 7] : [], d = typeof data === 'string' ? enc(data) : data;
      const l4 = [...be(up ? cp : sp, 2), ...be(up ? sp : cp, 2), ...be(seq, 4), ...be(ack, 4), (20 + op.length) / 4 << 4, flags, ...be(o.win !== undefined ? o.win : 501, 2), 0, 0, 0, 0, ...op, ...d];
      if (o.seq === undefined && !o.lost0) { const n = d.length + (flags & 2 ? 1 : 0) + (flags & 1 ? 1 : 0); if (up) st.u = (st.u + n) >>> 0; else st.d = (st.d + n) >>> 0; }
      if (!o.lost) raw(t, up ? ci : si, up ? si : ci, l4, 6, f, up, o.rst, o.id); return seq;
    };
    return { st, tcp, up: (t, d, o) => tcp(t, true, 24, d, o), down: (t, d, o) => tcp(t, false, 24, d, o), open(t, rtt = 0.02) { tcp(t, true, 2); tcp(t + rtt / 2, false, 18); tcp(t + rtt, true, 16); }, close(t) { tcp(t, true, 17); tcp(t + 0.001, false, 17); tcp(t + 0.002, true, 16); } };
  }
  const hello = ({ sni = '', max = 0x0303, list, ciphers = [0xc02f, 0xc030, 0x009c] } = {}) => {
    const n = enc(sni), ext = [...(n.length ? [0, 0, ...be(n.length + 5, 2), ...be(n.length + 3, 2), 0, ...be(n.length, 2), ...n] : []), ...(list ? [0, 43, ...be(list.length * 2 + 1, 2), list.length * 2, ...list.flatMap(v => be(v, 2))] : [])];
    const body = [...be(max, 2), ...Array(32).fill(7), 0, ...be(ciphers.length * 2, 2), ...ciphers.flatMap(c => be(c, 2)), 1, 0, ...be(ext.length, 2), ...ext], hs = [1, ...be(body.length, 3), ...body]; return Uint8Array.from([22, 3, 1, ...be(hs.length, 2), ...hs]);
  };
  const serverHello = ({ version = 0x0303, cipher = 0xc02f } = {}) => { const ext = version === 0x0304 ? [0, 43, 0, 2, 3, 4] : [], body = [3, version === 0x0304 ? 3 : version & 255, ...Array(32).fill(9), 0, ...be(cipher, 2), 0, ...be(ext.length, 2), ...ext], hs = [2, ...be(body.length, 3), ...body]; return Uint8Array.from([22, 3, 3, ...be(hs.length, 2), ...hs]); };
  const alert = (n, lvl = 2) => Uint8Array.from([21, 3, 3, 0, 2, lvl, n]);
  function file(o = {}) {
    const l = [...out].sort((a, b) => a.t - b.t), le = !o.big, w = (v, n) => le ? be(v, n).reverse() : be(v, n), T0 = 1766224800, snap = o.snap || 262144, parts = [];
    if (o.ng) { const pad = a => { while (a.length % 4) a.push(0); return a; }, blk = (t, b) => { const n = b.length + 12; parts.push([...w(t, 4), ...w(n, 4), ...b, ...w(n, 4)]); }; blk(0x0a0d0d0a, [...w(0x1a2b3c4d, 4), ...w(1, 2), ...w(0, 2), ...Array(8).fill(255)]); blk(1, [...w(1, 2), 0, 0, ...w(snap, 4), ...w(9, 2), ...w(1, 2), 9, 0, 0, 0, 0, 0, 0, 0]); for (const p of l) { const ts = BigInt(T0) * 1000000000n + BigInt(Math.round(p.t * 1e9)), inc = Math.min(snap, p.b.length); blk(6, [...w(0, 4), ...w(Number(ts >> 32n), 4), ...w(Number(ts & 0xffffffffn), 4), ...w(inc, 4), ...w(p.b.length, 4), ...pad([...p.b.subarray(0, inc)])]); } }
    else { const m = o.ns ? 0xa1b23c4d : 0xa1b2c3d4, k = o.ns ? 1e9 : 1e6; parts.push([...w(m, 4), ...w(2, 2), ...w(4, 2), ...w(0, 8), ...w(snap, 4), ...w(1, 4)]); for (const p of l) { const s = Math.floor(p.t), inc = Math.min(snap, p.b.length); parts.push([...w(T0 + s, 4), ...w(Math.round((p.t - s) * k), 4), ...w(inc, 4), ...w(p.b.length, 4)], p.b.subarray(0, inc)); } }
    const u = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let a = 0; for (const p of parts) { u.set(p, a); a += p.length; } return u;
  }
  return { conn, raw, hello, serverHello, alert, file, enc, be, ipb };
}
// Both sides of a proxied connection, with what the trailer says about each other.
function proxied(K, n, client, vip, snat, server, name) {
  const cf = { side: 'client', vip: name, flow: 0x1000 + n * 2, peer: server ? 0x1001 + n * 2 : 0, vlan: 10, isn: 1000 * n, pa: server && { vlan: 20, remote: server[0], local: snat[0], rport: server[1], lport: snat[1] } }, c = K.conn(client, vip, cf);
  const s = server && K.conn(snat, server, { side: 'server', vip: name, flow: 0x1001 + n * 2, peer: 0x1000 + n * 2, vlan: 20, isn: 7000 * n, pa: { vlan: 10, remote: client[0], local: vip[0], rport: client[1], lport: vip[1] } }); return { c, s };
}
const REQ = (path, host = 'shop.example.com') => `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: demo\r\n\r\n`, RES = (code, body) => `HTTP/1.1 ${code} X\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
function sampleTrouble() {
  const K = makeCapture({ trailer: 'new' }), V = ['203.0.113.10', 80], W = '/Common/vs_shop_http', S = n => ['10.1.20.5', 30000 + n];
  const ok = (n, t, path, code = 200, wait = 0.03) => { const { c, s } = proxied(K, n, ['198.51.100.' + (20 + n), 40000 + n], V, S(n), ['10.1.20.11', 8080], W); c.open(t); c.up(t + 0.021, REQ(path)); s.open(t + 0.022, 0.001); s.up(t + 0.024, REQ(path)); s.down(t + 0.024 + wait, RES(code, 'x'.repeat(600))); c.down(t + 0.0245 + wait, RES(code, 'x'.repeat(600))); s.close(t + 0.1 + wait); c.close(t + 0.1 + wait); };
  ok(1, 0, '/'); ok(2, 0.4, '/cart?session=12345'); ok(3, 0.9, '/search', 500, 2.4); ok(4, 1.2, '/images/logo.png');
  // web3 does not answer: BIG-IP gives up, and the client gets a reset.
  for (const [n, t] of [[5, 2], [6, 3.5]]) { const { c, s } = proxied(K, n, ['198.51.100.' + (20 + n), 40000 + n], V, S(n), ['10.1.20.13', 8080], W); c.open(t); c.up(t + 0.021, REQ('/checkout')); const q = s.tcp(t + 0.022, true, 2); for (const d of [3, 6, 12]) s.tcp(t + 0.022 + d, true, 2, [], { seq: q }); c.tcp(t + 21, false, 20, [], { rst: 'TCP retransmit timeout' }); }
  // An old client, and one that does not trust the certificate.
  const T = ['203.0.113.10', 443], X = '/Common/vs_shop_https', o = proxied(K, 7, ['198.51.100.70', 41007], T, null, null, X).c; o.open(5); o.up(5.021, K.hello({ sni: 'shop.example.com', max: 0x0301, ciphers: [0x002f, 0x0035] })); o.down(5.022, K.alert(70)); o.tcp(5.023, false, 17); o.tcp(5.04, true, 17);
  const u = proxied(K, 8, ['198.51.100.71', 41008], T, null, null, X).c; u.open(6); u.up(6.021, K.hello({ sni: 'shop.example.com' })); u.down(6.023, K.serverHello()); u.up(6.05, K.alert(48)); u.tcp(6.051, true, 17); u.tcp(6.06, false, 17);
  // A virtual server whose pool is empty, and a port nobody listens on.
  const e = proxied(K, 9, ['198.51.100.72', 41009], ['203.0.113.20', 80], null, null, '/Common/vs_api').c; e.open(7); e.up(7.021, REQ('/v1/orders', 'api.example.com')); e.tcp(7.022, false, 20, [], { rst: 'No pool member available' });
  const z = proxied(K, 10, ['198.51.100.73', 41010], ['203.0.113.10', 8443], null, null, '').c; z.tcp(8, true, 2); z.tcp(8.001, false, 20, [], { rst: 'No local listener' });
  // web2 over a bad link: some segments are sent twice.
  const { c, s } = proxied(K, 11, ['198.51.100.31', 40011], V, S(11), ['10.1.20.12', 8080], W); c.open(9); c.up(9.021, REQ('/download.zip')); s.open(9.022, 0.001); s.up(9.024, REQ('/download.zip')); s.down(9.03, RES(200, '')); c.down(9.031, RES(200, ''));
  for (let i = 0; i < 24; i++) { const t = 9.04 + i * 0.01, d = new Uint8Array(1200).fill(65), q = s.down(t, d); if (i % 6 === 3) s.down(t + 0.205, d, { seq: q }); c.down(t + 0.001, d); } s.close(9.6); c.close(9.61);
  return K.file();
}
function sampleFirewall() {
  const K = makeCapture(), T = ['192.0.2.80', 443]; // no trailer: the sides are matched by port, address and name
  for (let i = 0; i < 4; i++) { const t = i * 0.5, p = 50100 + i, a = ['10.9.0.' + (10 + i), p], c = K.conn(a, T, { isn: 100 * i + 1 }), s = K.conn(['10.2.0.5', p], ['10.2.0.2' + (i % 2 + 1), 443], { isn: 999 * i + 5 }), h = K.hello({ sni: 'portal.example.net', list: [0x0304, 0x0303] }), b = new Uint8Array(900).fill(23); b.set([23, 3, 3, 3, 127]); c.open(t); c.up(t + 0.021, h); s.open(t + 0.003, 0.002); s.up(t + 0.022, h); if (i % 2) { s.tcp(t + 0.024, false, 20); c.tcp(t + 0.025, false, 20); } else { s.down(t + 0.03, K.serverHello({ version: 0x0304, cipher: 0x1302 })); c.down(t + 0.031, K.serverHello({ version: 0x0304, cipher: 0x1302 })); s.down(t + 0.05, b); c.down(t + 0.051, b); s.close(t + 0.2); c.close(t + 0.201); } }
  return K.file({ ng: true });
}
const PCAP_SAMPLES = [
  { name: 'shop-trouble.pcap', note: 'taken on the BIG-IP with 0.0:nnnp', make: sampleTrouble },
  { name: 'portal.pcapng', note: 'without the BIG-IP trailer', make: sampleFirewall },
];

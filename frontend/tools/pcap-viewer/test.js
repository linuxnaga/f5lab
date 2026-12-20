// npm run test:pcap
const assert = require('assert'), fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process'), { script } = require('./build.js');
const X = eval(script() + '\n;({ readPcap, readCapture, pcapCsv, pcapMarkdown, makeCapture, proxied, PCAP_SAMPLES, LTM, REQ, RES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 9).join('\n')); process.exitCode = 1; } };
const shopFile = X.PCAP_SAMPLES[0].make(), shop = X.readPcap(shopFile), titles = P => P.findings.map(f => `${f.sev} ${f.title}`), has = (P, re) => assert(titles(P).some(x => re.test(x)), `${re}\n${titles(P).join('\n')}`);

t('the shop sample: every planted problem is found, and nothing is called wrong twice', () => {
  for (const re of [/^error 10\.1\.20\.13:8080 did not answer 2 connections$/, /^error 203\.0\.113\.10:8443 refused 1 connection$/, /^error BIG-IP reset 1 connection: No pool member available$/, /^error BIG-IP reset 2 connections: TCP retransmit timeout$/, /^error TLS with 203\.0\.113\.10:443 failed: the server says "protocol version"$/, /^error TLS with 203\.0\.113\.10:443 failed: the client says "unknown CA"$/, /of the data to and from 10\.1\.20\.12:8080 was sent again$/, /^warn 10\.1\.20\.11:8080 took more than a second/, /^error 10\.1\.20\.11:8080 answered 1 request with an error \(500\)$/, /^info 2 client connections failed because of the server side$/]) has(shop, re);
  assert.equal(shop.findings.length, 10, titles(shop).join('\n'));
});
t('the trailer pairs both sides for certain, and names the virtual server', () => {
  const c = shop.list.filter(x => x.side === 'client'); assert.equal(c.length, 7); for (const x of c) { assert.equal(x.how, 'sure'); assert.equal(x.peer.cport, 30000 + (x.cport - 40000)); assert.equal(x.vip, '/Common/vs_shop_http'); }
});
t('old and new trailers, every low version, IPv6 and VLAN tags read the same', () => {
  for (const o of [{ trailer: 'old' }, { trailer: 'new' }, { trailer: 'new', low: 2 }, { trailer: 'new', low: 3 }]) for (const six of [false, true]) {
    const K = X.makeCapture(o), ip = (a, b) => six ? b : a, { c, s } = X.proxied(K, 3, [ip('198.51.100.9', '2001:db8:9::9'), 4444], [ip('203.0.113.1', '2001:db8::1'), 80], [ip('10.0.0.5', '2001:db8:1::5'), 5555], [ip('10.0.0.9', '2001:db8:1::9'), 80], '/Common/a_rather_long_virtual_name');
    c.open(0); s.open(0.1); s.tcp(0.2, false, 4); c.tcp(0.21, false, 4, [], { rst: 'TCP RST from remote system' });
    const P = X.readPcap(K.file()); assert.equal(P.list.length, 2); assert.equal(P.C.trailers, 8, JSON.stringify(o)); const a = P.list[0]; assert.equal(a.peer, P.list[1]); assert.equal(a.how, 'sure'); assert.equal(a.vip, '/Common/a_rather_long_virtual_name'); assert.equal(a.rstCause, 'TCP RST from remote system'); assert.equal(a.pa.remote, ip('10.0.0.9', '2001:db8:1::9')); assert.equal(a.pk[0].vlan, 10); assert.equal(a.pk[0].f5.in, true); assert.equal(a.pk[1].f5.in, false);
  }
});
t('without a trailer the sides are matched by what they share, and only called likely', () => {
  const P = X.readPcap(X.PCAP_SAMPLES[1].make()), c = P.list.filter(x => x.side === 'client'); assert.equal(c.length, 4); for (const x of c) { assert.equal(x.how, 'likely'); assert.equal(x.cport, x.peer.cport); assert(/same client port/.test(x.pairWhy)); assert.equal(x.tls.sni, 'portal.example.net'); }
  has(P, /TLS with 10\.2\.0\.22:443 ended before it began/); assert.equal(c[0].tls.version, 0x0304);
});
t('unrelated connections are not paired', () => { const K = X.makeCapture(); K.conn(['10.0.0.1', 1111], ['10.0.0.2', 80]).open(0); K.conn(['10.0.0.3', 2222], ['10.0.0.4', 80]).open(0.1); assert(X.readPcap(K.file()).list.every(c => !c.peer)); });
t('every file form gives the same result', () => {
  const K = X.makeCapture({ trailer: 'new' }), { c, s } = X.proxied(K, 1, ['10.9.9.9', 1], ['10.0.0.1', 80], ['10.0.1.1', 2], ['10.0.1.2', 80], 'v'); c.open(0.000123); s.open(1.5); c.up(2, X.REQ('/a')); c.down(2.25, X.RES(200, 'hi'));
  const sum = P => JSON.stringify(P.list.map(x => [x.cip, x.sip, x.state, x.bytes, x.start.toFixed(6), x.end.toFixed(6), x.http.map(h => [h.path, h.status, h.took.toFixed(6)])])), want = sum(X.readPcap(K.file())); assert(/"\/a",200,"0\.250000"/.test(want), want);
  for (const o of [{ big: true }, { ns: true }, { big: true, ns: true }, { ng: true }, { ng: true, big: true }]) assert.equal(sum(X.readPcap(K.file(o))), want, JSON.stringify(o));
});
t('losses: sent again, out of order, duplicates, keep-alives and sequence wrap are told apart', () => {
  const K = X.makeCapture(), c = K.conn(['10.0.0.1', 1000], ['10.0.0.2', 80], { isn: 0xfffffff0 }), d = 'x'.repeat(100); c.open(0);
  const q = c.up(0.1, d); c.up(0.4, d, { seq: q }); c.up(0.5, d, { id: 777 }); c.up(0.5005, d, { seq: (c.st.u - 100) >>> 0, id: 777 });        // sent again; seen twice
  const a = c.up(0.6, d, { lost: true }); c.up(0.6001, d); c.up(0.6009, d, { seq: a });                                                         // out of order
  const b = c.up(0.7, d, { lost: true }); c.up(0.7001, d); c.up(0.95, d, { seq: b });                                                           // lost, then sent again
  c.tcp(1.5, true, 16, 'x', { seq: (c.st.u - 1) >>> 0 });
  const x = X.readPcap(K.file()).list[0]; assert.deepEqual(x.pk.map(p => p.note).filter(Boolean), ['sent again', 'same packet, captured twice', 'packets before this one are missing', 'out of order', 'packets before this one are missing', 'sent again after a loss', 'keep-alive']); assert.deepEqual(x.retx, [2, 0]); assert.equal(x.bytes[0], 600);
});
t('the same ports used again make a new connection; a repeated SYN does not', () => {
  const K = X.makeCapture(), A = ['10.0.0.1', 1000], B = ['10.0.0.2', 80], c = K.conn(A, B, { isn: 10 }); c.open(0); c.close(1); K.conn(A, B, { isn: 90000 }).open(2); assert.equal(X.readPcap(K.file()).list.length, 2);
  const L = X.makeCapture(), d = L.conn(A, B), q = d.tcp(0, true, 2); d.tcp(3, true, 2, [], { seq: q }); const P = X.readPcap(L.file()); assert.equal(P.list.length, 1); assert.equal(P.list[0].syns, 2); assert.equal(P.list[0].state, 'no-answer');
});
t('a full window, an idle timeout, one direction only and ICMP are reported', () => {
  const K = X.makeCapture(), c = K.conn(['10.0.0.1', 1000], ['10.0.0.2', 80]); c.open(0); c.up(0.1, X.REQ('/')); c.down(0.2, 'data'); c.tcp(0.3, true, 16, [], { win: 0 }); c.tcp(320, false, 20);
  const o = K.conn(['10.0.0.8', 1], ['10.0.0.9', 80]); o.tcp(1, true, 24, 'abc'); K.raw(2, '10.0.0.254', '10.0.0.2', [3, 4, 0, 0, 0, 0, 5, 120, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0, 80, 3, 232, 0, 0, 0, 0], 1);
  const P = X.readPcap(K.file()); has(P, /^warn The client side of 10\.0\.0\.2:80 could not keep up/); assert(P.findings.some(f => /idle/.test(f.fix + f.detail) && /5\d\d|3\d\d\.\d s/.test(f.detail)), JSON.stringify(P.findings)); has(P, /Only one direction/); has(P, /packets are too big \(MTU 1400\)/);
});
t('a TLS hello split over segments is read; secrets in requests are not kept', () => {
  const K = X.makeCapture(), c = K.conn(['10.0.0.1', 1000], ['10.0.0.2', 443]), h = K.hello({ sni: 'split.example.com', list: [0x0304] }); c.open(0); c.up(0.1, h.subarray(0, 60)); c.up(0.11, h.subarray(60));
  const d = K.conn(['10.0.0.1', 1001], ['10.0.0.2', 80]); d.open(1); d.up(1.1, 'GET /x?token=SECRET1 HTTP/1.1\r\nHost: a\r\nAuthorization: Basic SECRET2\r\nCookie: s=SECRET3\r\n\r\n');
  const P = X.readPcap(K.file()); assert.equal(P.list[0].tls.sni, 'split.example.com'); assert.equal(P.list[1].http[0].path, '/x?…'); assert(!/SECRET/.test(X.pcapCsv(P) + X.pcapMarkdown(P, 'x')));
});
t('names come from the config when there is one, and help pairing', () => {
  const M = X.LTM.buildModel('ltm node /Common/web1 {\n    address 10.1.20.11\n}\nltm pool /Common/shop {\n    members {\n        /Common/web1:8080 {\n            address 10.1.20.11\n        }\n    }\n}\nltm virtual /Common/vs_shop {\n    destination /Common/203.0.113.10:80\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/shop\n}\n'), P = X.readPcap(shopFile, { model: M });
  assert.equal(P.name('203.0.113.10', 80), 'vs_shop'); has(P, /10\.1\.20\.11:8080 \(web1 in shop\)/);
});
t('damaged, cut, empty and hostile files do not break it', () => {
  assert.throws(() => X.readPcap(new Uint8Array(3)), /too short/); assert.throws(() => X.readPcap(new Uint8Array(100)), /not a pcap/);
  const P = X.readPcap(shopFile.subarray(0, shopFile.length - 7)); assert(P.C.notes.some(x => /cut off/.test(x)));
  const S = X.readPcap((() => { const K = X.makeCapture({ trailer: 'new' }); X.proxied(K, 1, ['10.0.0.1', 1], ['10.0.0.2', 80], null, null, 'v').c.open(0); return K.file({ snap: 60 }); })()); assert(S.C.cut === 3 && S.C.notes.some(x => /snap length/.test(x)));
  let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (const src of [shopFile, X.PCAP_SAMPLES[1].make()]) for (let i = 0; i < 250; i++) { const u = src.slice(); for (let k = 0; k < 30; k++) u[24 + Math.floor(rnd() * (u.length - 24))] = Math.floor(rnd() * 256); try { const Q = X.readPcap(u); X.pcapCsv(Q); X.pcapMarkdown(Q); } catch (e) { if (!/not a pcap/.test(e.message)) throw e; } }
});
t('tcpdump reads the same files, and sees the same packets', () => {
  const which = spawnSync('tcpdump', ['--version'], { encoding: 'utf8' }); if (which.error) { console.log('     (no tcpdump here)'); return; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcap-')); try {
    for (const s of X.PCAP_SAMPLES) { const f = path.join(dir, s.name); fs.writeFileSync(f, s.make()); const r = spawnSync('tcpdump', ['-nn', '-tt', '-r', f], { encoding: 'utf8' }), l = r.stdout.trim().split('\n'), P = X.readPcap(s.make()); if (r.status !== 0) { console.log('     (tcpdump could not run: ' + r.stderr.trim().split('\n').pop() + ')'); return; }
      assert.equal(l.length, P.C.frames); const all = P.list.flatMap(c => c.pk).sort((a, b) => a.i - b.i); l.forEach((line, i) => { const p = all[i], fl = (p.flags & 2 ? 'S' : '') + (p.flags & 1 ? 'F' : '') + (p.flags & 4 ? 'R' : '') + (p.flags & 8 ? 'P' : '') + (p.flags & 16 ? '.' : ''); assert(line.includes(`${p.src}.${p.sp} > ${p.dst}.${p.dp}: Flags [${fl}]`) && new RegExp(`length ${p.plen}(\\D|$)`).test(line), `${line}\n${p.src}.${p.sp} > ${p.dst}.${p.dp} [${fl}] ${p.plen}`); }); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
t('two hundred thousand packets are read in a few seconds', () => {
  const K = X.makeCapture(), d = new Uint8Array(40).fill(65); for (let i = 0; i < 400; i++) { const c = K.conn(['10.0.' + (i >> 8) + '.' + (i & 255), 1000 + i], ['10.9.0.1', 80]); c.open(i * 0.01); for (let k = 0; k < 250; k++) c.down(i * 0.01 + 1 + k * 0.001, d); }
  const u = K.file(), big = new Uint8Array(24 + (u.length - 24) * 2); big.set(u); big.set(u.subarray(24), u.length); const t0 = Date.now(), P = X.readPcap(big); assert(P.C.frames > 200000); assert(Date.now() - t0 < 8000, `${Date.now() - t0} ms`);
});
console.log(n + ' passed');

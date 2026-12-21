// npm run test:lesson
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { build, engine } from './build.mjs';
import { pcap } from '../chronopacket/build.mjs';

const X = (0, eval)(`(() => { ${pcap()}${engine()}\n;return { cleanLesson, SAMPLE_TRACES, parseTrace, detectAnomalies, generateQuizzes, anonymizeTrace, lessonMarkdown, hexdump, bytesOf, TraceError }; })()`);
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 8).join('\n')); process.exitCode = 1; } };
const S = id => X.SAMPLE_TRACES.find(s => s.id === id), L = id => { const l = X.parseTrace(S(id).text, S(id).title); l.notes = S(id).notes; l.quizzes = X.generateQuizzes(l); return l; }, names = l => l.participants.map(p => p.name);
// The bytes are checked as a receiver would: IPv4 header checksum, then the TCP or UDP checksum over the pseudo header.
const sum = b => { let s = 0; for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) + (b[i + 1] || 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return s & 0xffff; };

t('sample bytes are real packets: lengths and checksums add up', () => {
  for (const s of X.SAMPLE_TRACES) for (const x of JSON.parse(s.text)) {
    const b = Buffer.from(x._source.layers.frame_raw[0], 'hex'), ip = b.subarray(14, 34), len = ip.readUInt16BE(2), l4 = b.subarray(34, 14 + len), proto = ip[9];
    assert.equal(b.length, 14 + len); assert.equal(sum(ip), 0xffff, 'IPv4 checksum'); assert.equal(sum(Buffer.concat([ip.subarray(12, 20), Buffer.from([0, proto, l4.length >> 8, l4.length & 255]), l4])), 0xffff, `${proto === 6 ? 'TCP' : 'UDP'} checksum`);
    assert.equal(+x._source.layers.frame['frame.len'], b.length);
  }
});
t('TLS sample: Client and Server, the alert is the checkpoint, and it starts at the client certificate', () => {
  const l = L('tls-mtls'), q = l.quizzes; assert.deepEqual(names(l), ['Client', 'Server']); assert.equal(q.length, 1); assert.equal(q[0].kind, 'tls-alert'); assert.equal(q[0].at, 8); assert.equal(q[0].answer, 7); assert(q[0].accept.includes(8));
  assert.equal(l.steps[7].layers['Application / TLS'].Alert, 'bad_certificate (42)'); assert(/Partner Issuing CA 2/.test(q[0].explain) && /self-signed/.test(q[0].explain)); assert(l.steps.slice(3, 8).every(s => s.proto === 'TLS 1.3'));
  assert.equal(q[0].options[q[0].correct], 'The client sent a certificate the server does not accept, for example one signed by a CA the server does not trust.'); assert.equal(new Set(q[0].options).size, 4);
});
t('proxy sample: one proxy with two addresses, the backend reset, and the 502 traced back to it', () => {
  const l = L('proxy-502'), q = l.quizzes; assert.deepEqual(names(l), ['Client', 'Proxy / Load Balancer', 'Origin Backend']); assert.equal(l.participants[1].addr, '203.0.113.15 / 10.30.0.5');
  assert.deepEqual(q.map(x => [x.kind, x.at, x.answer]), [['tcp-rst', 10, 10], ['http-5xx', 11, 10]]); assert(/received the request/.test(q[0].options[q[0].correct])); assert(/backend reset/.test(q[1].options[q[1].correct]));
  assert(q[0].also.some(a => /1,502 ms of silence/.test(a)), 'the wait is part of the same checkpoint'); assert.equal(l.steps[10].layers['Application / HTTP'].Server, 'nginx');
});
t('DNS sample: resolvers and the authoritative server, the CNAME loop, and the retry after two seconds', () => {
  const l = L('dns-cname-loop'), q = l.quizzes; assert.deepEqual(names(l), ['Client', 'DNS Resolver 1', 'DNS Resolver 2', 'Authoritative DNS']);
  assert.deepEqual(q.map(x => [x.kind, x.at, x.answer]), [['dns-error', 6, 5], ['dns-timeout', 8, 7]]); assert(/loops/.test(q[0].title)); assert(q[0].accept.includes(3)); assert.equal(l.steps[5].status, 'error');
});
t('notes in the samples sit on steps that exist, and every checkpoint asks about a step already seen', () => {
  for (const s of X.SAMPLE_TRACES) { const l = L(s.id); for (const k of Object.keys(s.notes)) assert(l.steps[+k - 1], `${s.id} note ${k}`); for (const q of l.quizzes) { assert(q.answer <= q.at); assert(q.accept.every(a => a <= q.at)); assert(q.correct >= 0 && q.correct < 4); } }
});
t('the order of the answers is mixed but the same every time', () => { const a = L('proxy-502').quizzes, b = L('proxy-502').quizzes; assert.deepEqual(a.map(q => q.options), b.map(q => q.options)); assert(a.concat(L('tls-mtls').quizzes, L('dns-cname-loop').quizzes).some(q => q.correct !== 0)); });

const CURL = `12:00:00.000100 == Info: Connected to api.acme-corp.com (203.0.113.9) port 443
12:00:00.000300 == Info: TLSv1.3 (OUT), TLS handshake, Client hello (1):
12:00:00.012000 == Info: TLSv1.3 (IN), TLS handshake, Server hello (2):
12:00:00.012100 == Info: TLSv1.3 (IN), TLS alert, unknown CA (560):
12:00:00.012200 == Info: SSL certificate problem: unable to get local issuer certificate
12:00:00.012300 == Info: Closing connection
curl: (60) SSL certificate problem: unable to get local issuer certificate`;
t('curl --trace-ascii with times: TLS steps, the alert, and the exit code', () => {
  const l = X.parseTrace(CURL); assert.equal(l.format, 'curl --trace-ascii'); assert(l.timed); assert.deepEqual(names(l), ['Client', 'Server']); assert.equal(l.steps[0].src, 'curl (client)');
  assert.deepEqual(l.steps.map(s => s.flags[0]), ['SYN', 'ClientHello', 'ServerHello', 'Alert', 'Alert', 'FIN', 'ERROR']); assert.equal(l.steps[2].t, 11.9); const q = X.generateQuizzes(l); assert.equal(q[0].kind, 'tls-alert'); assert(/CA the other side does not trust/.test(q[0].options[q[0].correct]));
});
t('curl -v without times: HTTP headers, a redirect without Location, and the warning about timing', () => {
  const l = X.parseTrace(`* Connected to shop.example.com (192.0.2.4) port 80\n> GET /cart HTTP/1.1\n> Host: shop.example.com\n> Cookie: s=1\n>\n< HTTP/1.1 302 Found\n< Server: nginx\n<\n* Connection #0 to host shop.example.com left intact`);
  assert.equal(l.format, 'curl -v'); assert(!l.timed); assert(/--trace-time/.test(l.warnings[0])); assert.equal(l.steps[1].layers['Application / HTTP'].Cookie, 's=1'); assert.equal(l.steps[2].status, 'warn');
  assert.deepEqual(X.detectAnomalies(l).map(a => a.kind).sort(), ['redirect']); assert.deepEqual(X.detectAnomalies(l)[0].also, ['Redirect 302 without a Location header']);
});
t('curl: a reset during the request and an HTTP/1.1 request without Host', () => {
  const l = X.parseTrace(`* Connected to 10.1.1.1 (10.1.1.1) port 8080\n> POST /x HTTP/1.1\n> Content-Length: 2\n>\n* Recv failure: Connection reset by peer\ncurl: (56) Recv failure: Connection reset by peer`), a = X.detectAnomalies(l);
  assert(a.some(x => x.kind === 'missing-header' && x.header === 'Host')); assert(a.some(x => x.kind === 'tcp-rst'));
});
t('packet lines and CSV are read with ChronoPacket\'s readers', () => {
  const l = X.parseTrace('0.000 10.0.0.1:5000 -> 10.0.0.2:80 TCP SYN\n0.001 10.0.0.2:80 -> 10.0.0.1:5000 TCP RST,ACK'); assert.equal(l.steps.length, 2); assert.equal(X.detectAnomalies(l)[0].kind, 'tcp-rst'); assert.equal(X.generateQuizzes(l)[0].options[X.generateQuizzes(l)[0].correct].slice(0, 22), 'Nothing listens on tha');
  const c = X.parseTrace('time,source,destination,protocol,info\n0.0,10.0.0.1:53000,10.0.0.53:53,DNS,Standard query 0x0001 A nope.example\n0.02,10.0.0.53:53,10.0.0.1:53000,DNS,Standard query response 0x0001 No such name A nope.example');
  assert.equal(c.steps[1].status, 'error'); assert.equal(X.detectAnomalies(c)[0].title, 'DNS NXDOMAIN for nope.example');
});
t('tshark JSON from a real capture: retransmissions, duplicate ACKs and latency', () => {
  const pk = (n, t, s, d, info, extra = {}) => ({ _source: { layers: { frame: { 'frame.number': String(n), 'frame.time_epoch': String(1700000000 + t), 'frame.len': '60', 'frame.protocols': 'eth:ip:tcp' }, ip: { 'ip.src': s.split(':')[0], 'ip.dst': d.split(':')[0] }, tcp: { 'tcp.srcport': s.split(':')[1], 'tcp.dstport': d.split(':')[1], 'tcp.flags_tree': { 'tcp.flags.ack': '1' }, ...extra }, '_ws.col.Info': info } } });
  const j = JSON.stringify([pk(1, 0, 'a.1.1.1:1', '10.0.0.2:80', 'x'), pk(2, 0.001, '10.0.0.1:1', '10.0.0.2:80', 'data', { 'tcp.analysis': { 'tcp.analysis.retransmission': '' } }), pk(3, 0.6, '10.0.0.2:80', '10.0.0.1:1', 'ack', { 'tcp.analysis': { 'tcp.analysis.duplicate_ack': '' } })]).replace('a.1.1.1', '10.0.0.1');
  const l = X.parseTrace(j), k = X.detectAnomalies(l).flatMap(a => [a.kind, ...a.also]); assert(k.includes('retransmission')); assert(k.includes('dup-ack') || k.some(x => /Duplicate/.test(x))); assert(k.some(x => /599 ms of silence|latency/.test(x)), k.join());
});
t('a pcap file becomes a lesson', () => {
  const sc = Buffer.alloc(24); sc.writeUInt32LE(0xa1b2c3d4, 0); sc.writeUInt16LE(2, 4); sc.writeUInt16LE(4, 6); sc.writeUInt32LE(65535, 16); sc.writeUInt32LE(1, 20); const recs = JSON.parse(S('proxy-502').text).map(x => { const b = Buffer.from(x._source.layers.frame_raw[0], 'hex'), t = +x._source.layers.frame['frame.time_epoch'], h = Buffer.alloc(16); h.writeUInt32LE(Math.floor(t), 0); h.writeUInt32LE(Math.round(t % 1 * 1e6), 4); h.writeUInt32LE(b.length, 8); h.writeUInt32LE(b.length, 12); return Buffer.concat([h, b]); });
  const l = X.parseTrace(new Uint8Array(Buffer.concat([sc, ...recs]))); assert.equal(l.format, 'packet capture'); assert.equal(l.steps.length, 13); assert.deepEqual(names(l), ['Client', 'Proxy / Load Balancer', 'Origin Backend']); assert(X.generateQuizzes(l).some(q => q.kind === 'http-5xx' && q.answer === 10));
});
t('errors say what to do', () => {
  for (const [input, re] of [['', /nothing to read/], ['{"a":', /does not parse/], ['hello\nworld', /No line was understood/], ['[{"_source":{"layers":{}}}]', /No packet/]]) assert.throws(() => X.parseTrace(input), e => e instanceof X.TraceError && re.test(e.message), input);
});
t('privacy scrub: no address, name or secret is left, bytes are dropped, and the lesson still works', () => {
  for (const s of X.SAMPLE_TRACES) {
    const l = L(s.id), r = X.anonymizeTrace(l), j = JSON.stringify(r.lesson); assert(r.total > 0);
    assert.equal(j.match(/acme-corp|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.|10\.20\.|10\.30\.|eyJhbGci|7c1e0a9b42/g), null, s.id); assert(r.lesson.steps.every(x => !x.raw && x.rawRemoved)); assert(r.lesson.anonymized);
    assert.deepEqual(X.detectAnomalies(r.lesson).map(a => [a.kind, a.shows, a.origin]), X.detectAnomalies(l).map(a => [a.kind, a.shows, a.origin]), `${s.id}: same findings`); assert.deepEqual(r.lesson.participants.map(p => p.name), names(l));
    assert(l.steps.some(x => x.raw), 'the original is untouched');
  }
  const p = X.anonymizeTrace(L('proxy-502')).lesson.steps[3].layers['Application / HTTP']; assert.equal(p.Authorization, '[REDACTED]'); assert.equal(p.Cookie, '[REDACTED]');
});
t('Markdown: a Mermaid sequence diagram, one row per step, and checkpoints', () => {
  const l = L('dns-cname-loop'), md = X.lessonMarkdown(l), mm = md.split('```mermaid\n')[1].split('```')[0];
  assert(mm.startsWith('sequenceDiagram\n')); assert.equal(mm.split('\n').filter(x => /^ {4}P\d+(->>|-->>|--x)P\d+:/.test(x)).length, l.steps.length); assert(!/[;#](?!35;)/.test(mm.split('\n').slice(1).join('\n').replace(/#35;/g, '')), 'no ; or # inside Mermaid');
  assert(/P1--xP0: DNS/.test(mm)); assert(/Note over P\d,P\d: Compare this CNAME/.test(mm)); assert.equal(md.split('## Timeline')[1].split('\n').filter(x => /^\| \d/.test(x)).length, l.steps.length); assert(/## Checkpoints\n\n1\. \*\*DNS SERVFAIL/.test(md));
  const tricky = X.lessonMarkdown({ ...l, title: 'a|b <script>', steps: l.steps.map((s, i) => i ? s : { ...s, summary: 'x; y # z | w' }) }); assert(/# a\\\|b &lt;script&gt;/.test(tricky)); assert(/x, y #35; z/.test(tricky));
});
t('hex view: 16 bytes a row, offsets, and dots for what is not text', () => { const r = X.hexdump(Uint8Array.from([0x47, 0x45, 0x54, 0, 255, ...Array(14).fill(65)])); assert.equal(r.length, 2); assert.equal(r[0].off, '0000'); assert.equal(r[1].off, '0010'); assert(r[0].text.startsWith('GET..')); assert.equal(X.bytesOf({ text: 'hi' }).length, 2); });

t('a shared lesson file is checked: markup in numbers or status cannot reach the page', () => {
  const l = L('proxy-502'), bad = JSON.parse(JSON.stringify(l)), x = '"><img src=x onerror=alert(1)>';
  bad.steps[0].n = x; bad.steps[0].status = x; bad.steps[0].from = x; bad.steps[1].raw = x; bad.quizzes[0].at = x; bad.quizzes[0].answer = 99; bad.quizzes[0].id = x; bad.notes[x] = 'n'; bad.participants[0] = { name: { x: 1 }, addr: 5 };
  const c = X.cleanLesson(bad); assert.equal(c.steps[0].n, 1); assert.equal(c.steps[0].status, 'ok'); assert.equal(c.steps[0].from, 0); assert(!('raw' in c.steps[1])); assert.equal(c.participants[0].addr, '5');
  assert.equal(c.quizzes.length, 1, 'a checkpoint whose start comes after its pause is dropped'); assert(/^[\w-]+$/.test(c.quizzes[0].id)); assert.deepEqual(Object.keys(c.notes).map(Number).sort((a, b) => a - b), Object.keys(l.notes).map(Number));
  const good = X.cleanLesson(JSON.parse(JSON.stringify(l))); assert.deepEqual(good.steps.map(s => [s.n, s.status, s.from, s.to, s.summary]), l.steps.map(s => [s.n, s.status, s.from, s.to, s.summary])); assert.equal(good.quizzes.length, 2);
  for (const v of [null, 5, {}, { steps: [] }]) assert.throws(() => X.cleanLesson(v), X.TraceError);
});

const out = await build(), root = path.join(import.meta.dirname, '../..');
t('the page: one file, scripts that parse, CDN files pinned, nothing can be sent', () => {
  for (const [h, cdn] of [[out.alone, true], [out.tab, false]]) { const tags = [...h.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]; assert.equal(tags.length, cdn ? 3 : 1); new vm.Script(tags[tags.length - 1][2]); assert(/connect-src 'none'/.test(h)); assert.equal((h.match(/https?:\/\/(?!www\.w3\.org)[^\s"'<>)]+/g) || []).filter(u => !/^https:\/\/cdn\.jsdelivr\.net(\/npm\/|$)/.test(u)).filter(u => !/example\.|acme-corp|host\/path/.test(u)).length, 0, 'no other web address'); }
  assert.equal((out.alone.match(/integrity="sha384-/g) || []).length, 2); assert(!/TODO|FIXME/.test(out.alone)); for (const f of ['SAMPLE_TRACES', 'function parseTrace', 'function detectAnomalies', 'function generateQuizzes', 'function renderSequenceDiagram', 'function anonymizeTrace', 'function exportStandaloneLesson']) assert(out.alone.includes(f), f);
  assert.equal(fs.readFileSync(path.join(root, '../tracelesson/index.html'), 'utf8'), out.alone, 'run npm run build:lesson'); assert.equal(fs.readFileSync(path.join(root, 'public/tools/tracelesson.html'), 'utf8'), out.tab, 'run npm run build:lesson');
});
console.log(n + ' passed');

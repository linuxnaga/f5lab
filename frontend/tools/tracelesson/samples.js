/* ================= 1. SAMPLE_TRACES =================
 * Three made-up captures, written out as `tshark -T json -x` would print them: decoded fields plus
 * the frame's bytes. The bytes are built here (IPv4, TCP or UDP with checksums, then TLS, HTTP or DNS),
 * so the sample goes through the same parser as a real trace.
 */
const SAMPLE_TRACES = (() => {
  const hex = a => [...a].map(b => b.toString(16).padStart(2, '0')).join(''), ascii = s => [...new TextEncoder().encode(s)], u16 = v => [v >> 8 & 255, v & 255], u32 = v => [v >>> 24 & 255, v >> 16 & 255, v >> 8 & 255, v & 255], ip4 = a => a.split('.').map(Number);
  const sum = b => { let s = 0; for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) + (b[i + 1] || 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s & 0xffff; };
  const seed = s => { let x = 2166136261; for (const c of s) x = Math.imul(x ^ c.charCodeAt(0), 16777619) >>> 0; return () => (x = Math.imul(x ^ x >>> 15, 2246822519) >>> 0) & 255; };
  // One frame: Ethernet, IPv4, then TCP or UDP with real checksums.
  function frame(f) {
    const [sa, sp] = f.src.split(':'), [da, dp] = f.dst.split(':'), P = f.payload || [], tcp = f.l4 === 'tcp', fl = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 }, flags = (f.flags || []).reduce((n, x) => n | (fl[x] || 0), 0);
    const l4 = tcp ? [...u16(+sp), ...u16(+dp), ...u32(f.seq >>> 0), ...u32(flags & 16 ? f.ack >>> 0 : 0), 0x50, flags, ...u16(flags & 4 ? 0 : 64240), 0, 0, 0, 0, ...P] : [...u16(+sp), ...u16(+dp), ...u16(8 + P.length), 0, 0, ...P];
    const pseudo = [...ip4(sa), ...ip4(da), 0, tcp ? 6 : 17, ...u16(l4.length)], c = sum([...pseudo, ...l4]); l4[tcp ? 16 : 6] = c >> 8; l4[tcp ? 17 : 7] = c & 255;
    const ip = [0x45, 0, ...u16(20 + l4.length), ...u16(f.id & 0xffff), 0x40, 0, f.ttl || 64, tcp ? 6 : 17, 0, 0, ...ip4(sa), ...ip4(da)], k = sum(ip); ip[10] = k >> 8; ip[11] = k & 255;
    return [0x00, 0x50, 0x56, 0x9a, 0x1e, 0x02, 0x00, 0x50, 0x56, 0x9a, 0x7c, 0x31, 0x08, 0x00, ...ip, ...l4];
  }
  // TLS records. TLS 1.3 encrypts everything after ServerHello; with a key log tshark shows what is inside.
  const rec = (type, body) => [type, 3, type === 22 && body[0] === 1 ? 1 : 3, ...u16(body.length), ...body], hs = (t, b) => [t, 0, ...u16(b.length), ...b];
  const ext = (t, b) => [...u16(t), ...u16(b.length), ...b];
  const clientHello = (sni, r) => { const name = ascii(sni), e = [...ext(0, [...u16(name.length + 3), 0, ...u16(name.length), ...name]), ...ext(43, [4, 3, 4, 3, 3]), ...ext(10, [0, 4, 0, 29, 0, 23]), ...ext(13, [0, 6, 4, 3, 8, 4, 4, 1]), ...ext(51, [0, 36, 0, 29, 0, 32, ...Array.from({ length: 32 }, r)])]; return rec(22, hs(1, [3, 3, ...Array.from({ length: 32 }, r), 32, ...Array.from({ length: 32 }, r), 0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0, ...u16(e.length), ...e])); };
  const serverHello = r => { const e = [...ext(43, [3, 4]), ...ext(51, [0, 29, 0, 32, ...Array.from({ length: 32 }, r)])]; return rec(22, hs(2, [3, 3, ...Array.from({ length: 32 }, r), 32, ...Array.from({ length: 32 }, r), 0x13, 2, 0, ...u16(e.length), ...e])); };
  const sealed = (n, r) => rec(23, Array.from({ length: n }, r)), ccs = () => rec(20, [1]);
  // DNS messages, with name compression left out so the bytes stay easy to read.
  const qname = n => [...n.split('.').flatMap(l => [l.length, ...ascii(l)]), 0];
  const dns = ({ id, q, type = 1, resp, rcode = 0, answers = [] }) => [...u16(id), resp ? 0x81 : 0x01, resp ? 0x80 | rcode : 0x00, 0, 1, ...u16(answers.length), 0, 0, 0, 0, ...qname(q), ...u16(type), 0, 1, ...answers.flatMap(a => { const data = a.type === 'CNAME' ? qname(a.data) : ip4(a.data); return [...qname(a.name), ...u16(a.type === 'CNAME' ? 5 : 1), 0, 1, ...u32(a.ttl || 300), ...u16(data.length), ...data]; })];

  /* A conversation: each call adds one packet with its decoded fields, as tshark prints them. */
  function capture(epoch) {
    const out = [], seq = {}; let n = 0;
    const add = (t, src, dst, o) => {
      const tcp = !o.dns, key = `${src}>${dst}`, back = `${dst}>${src}`, payload = o.bytes || [], span = payload.length + (/(SYN|FIN)/.test((o.flags || []).join()) ? 1 : 0);
      if (seq[key] === undefined) seq[key] = o.isn ?? 1000 + n * 7919; const s = o.seq ?? seq[key]; if (o.seq === undefined) seq[key] = s + span;
      const ack = seq[back] ?? 0, raw = frame({ src, dst, l4: tcp ? 'tcp' : 'udp', flags: o.flags, seq: s, ack, payload, id: 4000 + n, ttl: o.ttl }), [sa, sp] = src.split(':'), [da, dp] = dst.split(':');
      const fl = o.flags || [], L = { frame: { 'frame.number': String(++n), 'frame.time_epoch': (epoch + t / 1000).toFixed(6), 'frame.time_relative': (t / 1000).toFixed(6), 'frame.len': String(raw.length), 'frame.protocols': `eth:ethertype:ip:${tcp ? 'tcp' : 'udp'}${o.prot ? ':' + o.prot : ''}` }, eth: { 'eth.src': '00:50:56:9a:7c:31', 'eth.dst': '00:50:56:9a:1e:02' }, ip: { 'ip.src': sa, 'ip.dst': da, 'ip.ttl': String(o.ttl || 64), 'ip.id': `0x${(4000 + n - 1).toString(16)}` } };
      if (tcp) L.tcp = { 'tcp.srcport': sp, 'tcp.dstport': dp, 'tcp.seq_raw': String(s), 'tcp.ack_raw': String(ack), 'tcp.len': String(payload.length), 'tcp.flags.str': fl.join(','), 'tcp.flags_tree': Object.fromEntries([['tcp.flags.syn', 'SYN'], ['tcp.flags.ack', 'ACK'], ['tcp.flags.push', 'PSH'], ['tcp.flags.reset', 'RST'], ['tcp.flags.fin', 'FIN']].map(([k, f]) => [k, fl.includes(f) ? '1' : '0'])), ...(o.analysis ? { 'tcp.analysis': o.analysis } : {}) };
      else L.udp = { 'udp.srcport': sp, 'udp.dstport': dp, 'udp.length': String(8 + payload.length) };
      Object.assign(L, o.layers || {}); out.push({ _index: 'packets', _source: { layers: { ...L, '_ws.col.Info': o.info, frame_raw: [hex(raw), '0', String(raw.length)] } } });
    };
    add.text = () => JSON.stringify(out, null, 2); return add;
  }

  /* --- 1. A client certificate the server does not trust --- */
  const tls = () => {
    const C = '10.20.4.17:51544', S = '10.20.1.10:443', r = seed('tls'), cap = capture(1773328987), sni = 'api.partner.acme-corp.com';
    cap(0, C, S, { flags: ['SYN'], info: '51544 → 443 [SYN] Seq=0 Win=64240 Len=0' }); cap(0.42, S, C, { flags: ['SYN', 'ACK'], info: '443 → 51544 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0' }); cap(0.81, C, S, { flags: ['ACK'], info: '51544 → 443 [ACK] Seq=1 Ack=1' });
    cap(1.6, C, S, { flags: ['PSH', 'ACK'], bytes: clientHello(sni, r), prot: 'tls', info: `Client Hello (SNI=${sni})`, layers: { tls: { 'tls.record': { 'tls.record.version': '0x0301', 'tls.handshake': { 'tls.handshake.type': '1', 'tls.handshake.version': '0x0303', 'tls.handshake.extensions_server_name': sni, 'tls.handshake.extensions.supported_version': '0x0304', 'tls.handshake.ciphersuite': ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'] } } } } });
    cap(2.34, S, C, { flags: ['PSH', 'ACK'], bytes: [...serverHello(r), ...ccs()], prot: 'tls', info: 'Server Hello, Change Cipher Spec', layers: { tls: { 'tls.record': { 'tls.handshake': { 'tls.handshake.type': '2', 'tls.handshake.extensions.supported_version': '0x0304', 'tls.handshake.ciphersuite': 'TLS_AES_256_GCM_SHA384 (0x1302)' } } } } });
    cap(2.4, S, C, { flags: ['PSH', 'ACK'], bytes: [...sealed(40, r), ...sealed(96, r), ...sealed(1402, r), ...sealed(286, r), ...sealed(69, r)], prot: 'tls', info: 'Encrypted Extensions, Certificate Request, Certificate, Certificate Verify, Finished', layers: { tls: { 'tls.record': { 'tls.handshake': { 'tls.handshake.type': '13', 'tls.handshake.certificate_authorities': 'CN=Acme Partner Issuing CA 2,O=Acme Corp', 'tls.handshake.sig_hash_alg': 'ecdsa_secp256r1_sha256', 'tls.decrypted_with': 'SSLKEYLOGFILE' } } } } });
    cap(14.9, C, S, { flags: ['PSH', 'ACK'], bytes: [...ccs(), ...sealed(1180, r), ...sealed(281, r), ...sealed(69, r)], prot: 'tls', info: 'Change Cipher Spec, Certificate, Certificate Verify, Finished', layers: { tls: { 'tls.record': { 'tls.handshake': { 'tls.handshake.type': '11', 'x509sat.CommonName': 'partner-07.acme-corp.com', 'x509sat.issuer': 'CN=partner-07.acme-corp.com (self-signed)', 'x509af.validity': '2026-01-01 to 2027-01-01', 'tls.decrypted_with': 'SSLKEYLOGFILE' } } } } });
    cap(15.62, S, C, { flags: ['PSH', 'ACK'], bytes: sealed(19, r), prot: 'tls', info: 'Alert (Level: Fatal, Description: Bad Certificate)', layers: { tls: { 'tls.record': { 'tls.alert_message': { 'tls.alert_message.level': '2', 'tls.alert_message.desc': '42' }, 'tls.decrypted_with': 'SSLKEYLOGFILE' } } } });
    cap(15.66, S, C, { flags: ['RST', 'ACK'], info: '443 → 51544 [RST, ACK] Seq=2156 Ack=1813 Win=0 Len=0' });
    return { id: 'tls-mtls', title: 'TLS 1.3 mutual-auth handshake failure', intro: 'A partner\'s service cannot reach the API. The server asks for a client certificate, the client sends one, and the server ends the handshake. Step through it and find out why.', text: cap.text(), notes: { 6: 'The server lists the CAs it trusts here: only "Acme Partner Issuing CA 2".', 7: 'Look at the issuer of the certificate the client sends back.' } };
  };

  /* --- 2. A backend that drops the connection, and the proxy's 502 --- */
  const proxyTrace = () => {
    const C = '198.51.100.23:50412', P = '203.0.113.15:80', U = '10.30.0.5:41220', B = '10.30.2.21:8080', cap = capture(1773329000), body = '{"cart":"c-2291","items":[{"sku":"PEN-7","qty":3}],"pay":"card"}';
    const req = `POST /api/orders HTTP/1.1\r\nHost: shop.acme-corp.com\r\nUser-Agent: shop-web/5.2\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.c2hvcA.Vq3k\r\nCookie: session=7c1e0a9b42\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
    const up = `POST /api/orders HTTP/1.1\r\nHost: orders.internal.acme-corp.com\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.c2hvcA.Vq3k\r\nX-Forwarded-For: 198.51.100.23\r\nX-Request-Id: 6f0c2e1d\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`;
    const bad = 'HTTP/1.1 502 Bad Gateway\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 150\r\nConnection: close\r\n\r\n<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>\r\n';
    const head = (m, key, o) => ({ http: { ...o, [key]: m.slice(0, m.indexOf('\r\n\r\n')).split('\r\n').slice(1).map(x => x + '\r\n') } });
    cap(0, C, P, { flags: ['SYN'], info: '50412 → 80 [SYN] Seq=0 Win=64240 Len=0' }); cap(18.2, P, C, { flags: ['SYN', 'ACK'], info: '80 → 50412 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0' }); cap(36.5, C, P, { flags: ['ACK'], info: '50412 → 80 [ACK] Seq=1 Ack=1' });
    cap(36.9, C, P, { flags: ['PSH', 'ACK'], bytes: ascii(req), prot: 'http', info: 'POST /api/orders HTTP/1.1  (application/json)', layers: head(req, 'http.request.line', { 'http.request.method': 'POST', 'http.request.uri': '/api/orders', 'http.host': 'shop.acme-corp.com', 'http.authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.c2hvcA.Vq3k', 'http.cookie': 'session=7c1e0a9b42' }) });
    cap(37.4, U, B, { flags: ['SYN'], info: '41220 → 8080 [SYN] Seq=0 Win=64240 Len=0' }); cap(37.95, B, U, { flags: ['SYN', 'ACK'], info: '8080 → 41220 [SYN, ACK] Seq=0 Ack=1' }); cap(38.4, U, B, { flags: ['ACK'], info: '41220 → 8080 [ACK] Seq=1 Ack=1' });
    cap(38.7, U, B, { flags: ['PSH', 'ACK'], bytes: ascii(up), prot: 'http', info: 'POST /api/orders HTTP/1.1  (application/json)', layers: head(up, 'http.request.line', { 'http.request.method': 'POST', 'http.request.uri': '/api/orders', 'http.host': 'orders.internal.acme-corp.com', 'http.authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.c2hvcA.Vq3k' }) });
    cap(39.6, B, U, { flags: ['ACK'], info: `8080 → 41220 [ACK] Seq=1 Ack=${up.length + 1}` });
    cap(1541.3, B, U, { flags: ['RST', 'ACK'], info: `8080 → 41220 [RST, ACK] Seq=1 Ack=${up.length + 1} Win=0 Len=0` });
    cap(1541.9, P, C, { flags: ['PSH', 'ACK'], bytes: ascii(bad), prot: 'http', info: 'HTTP/1.1 502 Bad Gateway  (text/html)', layers: head(bad, 'http.response.line', { 'http.response.code': '502', 'http.response.phrase': 'Bad Gateway', 'http.server': 'nginx', 'http.content_type': 'text/html' }) });
    cap(1542.2, P, C, { flags: ['FIN', 'ACK'], info: '80 → 50412 [FIN, ACK]' }); cap(1560.1, C, P, { flags: ['FIN', 'ACK'], info: '50412 → 80 [FIN, ACK]' });
    return { id: 'proxy-502', title: 'HTTP/1.1 reverse proxy answers 502 Bad Gateway', intro: 'Checkout fails for some customers with "502 Bad Gateway". The capture was taken on the proxy, so it shows both sides: the customer and the orders backend. Where does the failure start?', text: cap.text(), notes: { 8: 'The proxy forwards the request and adds X-Forwarded-For. So far nothing is wrong.', 10: 'Look at the time: one and a half seconds pass before anything else happens on this connection.' } };
  };

  /* --- 3. A CNAME chain that points back at itself --- */
  const dnsTrace = () => {
    const C = '10.0.8.44', R1 = '10.0.0.53', R2 = '10.0.0.54', A = '192.0.2.53', cap = capture(1773329100), q = 'api.shop.acme-corp.com', edge = 'edge.shop.acme-corp.com';
    const D = (t, s, d, m, info, extra = {}) => cap(t, s, d, { dns: true, bytes: dns(m), prot: 'dns', info, layers: { dns: { 'dns.id': `0x${m.id.toString(16).padStart(4, '0')}`, 'dns.flags.response': m.resp ? '1' : '0', 'dns.flags.rcode': String(m.rcode || 0), 'dns.qry.name': m.q, 'dns.qry.type': '1', ...(m.answers || []).reduce((o, a) => ({ ...o, [a.type === 'CNAME' ? 'dns.cname' : 'dns.a']: a.data }), {}), ...extra } } });
    D(0, `${C}:53411`, `${R1}:53`, { id: 0x5a21, q }, `Standard query 0x5a21 A ${q}`);
    D(1.4, `${R1}:40112`, `${A}:53`, { id: 0x9e01, q }, `Standard query 0x9e01 A ${q}`);
    D(24.8, `${A}:53`, `${R1}:40112`, { id: 0x9e01, q, resp: true, answers: [{ type: 'CNAME', name: q, data: edge }] }, `Standard query response 0x9e01 A ${q} CNAME ${edge}`);
    D(25.3, `${R1}:40113`, `${A}:53`, { id: 0x9e02, q: edge }, `Standard query 0x9e02 A ${edge}`);
    D(48.1, `${A}:53`, `${R1}:40113`, { id: 0x9e02, q: edge, resp: true, answers: [{ type: 'CNAME', name: edge, data: q }] }, `Standard query response 0x9e02 A ${edge} CNAME ${q}`);
    D(48.9, `${R1}:53`, `${C}:53411`, { id: 0x5a21, q, resp: true, rcode: 2 }, `Standard query response 0x5a21 Server failure A ${q}`);
    D(49.6, `${C}:53412`, `${R2}:53`, { id: 0x5a22, q }, `Standard query 0x5a22 A ${q}`);
    D(2051.2, `${C}:53412`, `${R2}:53`, { id: 0x5a22, q }, `Standard query 0x5a22 A ${q}`, { 'dns.retransmission': 'True' });
    D(2117.6, `${R2}:53`, `${C}:53412`, { id: 0x5a22, q, resp: true, answers: [{ type: 'A', name: q, data: '198.51.100.80', ttl: 30 }] }, `Standard query response 0x5a22 A ${q} A 198.51.100.80`, { 'dns.resp.ttl': '30', 'dns.serve_stale': 'answer served from cache after it expired' });
    return { id: 'dns-cname-loop', title: 'DNS CNAME loop and a slow fallback', intro: 'An application waits two seconds for every new connection. The capture is from the application server and from the first resolver. Why is the first answer a failure, and why is the second one so slow?', text: cap.text(), notes: { 5: 'Compare this CNAME target with the name that started the chain.', 8: 'The application asked the second resolver again after two seconds: the first try got no answer.' } };
  };
  return [tls(), proxyTrace(), dnsTrace()];
})();

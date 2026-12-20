/* ---------- 2. Packet capture ----------
 * Reads pcap and pcapng files, puts the TCP packets into connections, and finds what usually goes
 * wrong: servers that do not answer, resets and who sent them, lost packets, failed TLS
 * handshakes, slow answers. BIG-IP captures taken with :n, :nn or :nnn carry a trailer on every
 * frame with the virtual server, the flow, its peer on the other side, and the cause of a reset;
 * it is read in both its forms (before and since version 14) and used to pair the two sides.
 * Without it the sides are matched by what they have in common, and marked as likely.
 */
const pbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const pplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32;
const flagText = f => [[SYN, 'SYN'], [FIN, 'FIN'], [RST, 'RST'], [PSH, 'PSH'], [ACK, 'ACK'], [URG, 'URG']].filter(([b]) => f & b).map(([, n]) => n).join(' ') || 'none';
const MAX_PACKETS = 1500000;

/* ---- The file ---- */
function readCapture(u8) {
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), out = { packets: [], frames: 0, notes: [], t0: 0, skipped: 0, cut: 0, trailers: 0, icmp: [] };
  if (u8.length < 24) throw new Error('This file is too short to be a packet capture.');
  const m = dv.getUint32(0), add = (sec, frac, a, inc, orig, link) => {
    if (out.packets.length >= MAX_PACKETS) { out.over = true; return; }
    if (!out.frames) out.t0 = sec + frac, out.s0 = sec; out.frames++;
    if (inc < orig) out.cut++;
    const p = frame(u8, dv, a, inc, orig, link, out); if (!p) { out.skipped++; return; }
    p.i = out.frames; p.t = (sec - out.s0) + frac; p.len = orig; if (p.icmp) out.icmp.push(p); else out.packets.push(p);
  };
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(m)) {
    const le = m === 0xd4c3b2a1 || m === 0x4d3cb2a1, ns = m === 0xa1b23c4d || m === 0x4d3cb2a1, link = dv.getUint32(20, le) & 0xffff;
    let p = 24; for (; p + 16 <= u8.length;) { const inc = dv.getUint32(p + 8, le), orig = dv.getUint32(p + 12, le); if (inc > 1 << 24) { out.notes.push(`The file is damaged after packet ${out.frames}.`); break; } if (p + 16 + inc > u8.length) { out.notes.push('The last packet is cut off: the capture was copied while it was still running, or the copy stopped early.'); break; } add(dv.getUint32(p, le), dv.getUint32(p + 4, le) / (ns ? 1e9 : 1e6), p + 16, inc, orig, link); p += 16 + inc; }
  } else if (m === 0x0a0d0d0a) {
    let p = 0, le = true, ifs = [];
    while (p + 12 <= u8.length) {
      const raw = dv.getUint32(p); if (raw === 0x0a0d0d0a) { const b = dv.getUint32(p + 8); if (b !== 0x1a2b3c4d && b !== 0x4d3c2b1a) { out.notes.push(`The file is damaged after packet ${out.frames}.`); break; } le = b === 0x4d3c2b1a; ifs = []; }
      const type = dv.getUint32(p, le), len = dv.getUint32(p + 4, le); if (len < 12 || len % 4 || p + len > u8.length) { out.notes.push(`The file ends in the middle of a block, after packet ${out.frames}.`); break; }
      if (type === 1 && len >= 20) {
        const f = { link: dv.getUint16(p + 8, le), snap: dv.getUint32(p + 12, le), res: 1e6 };
        for (let q = p + 16; q + 4 <= p + len - 4;) { const c = dv.getUint16(q, le), l = dv.getUint16(q + 2, le); if (!c) break; if (c === 9 && l === 1) { const v = u8[q + 4]; f.res = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; } q += 4 + ((l + 3) & ~3); }
        ifs.push(f);
      } else if (type === 6 && len >= 32) {
        const f = ifs[dv.getUint32(p + 8, le)], inc = dv.getUint32(p + 20, le);
        if (f && inc <= len - 32) { const ts = (BigInt(dv.getUint32(p + 12, le)) << 32n) | BigInt(dv.getUint32(p + 16, le)), R = BigInt(Math.round(f.res)); add(Number(ts / R), Number(ts % R) / f.res, p + 28, inc, dv.getUint32(p + 24, le), f.link); }
      } else if (type === 3 && ifs[0] && len >= 16) { const orig = dv.getUint32(p + 8, le); add(out.s0 || 0, 0, p + 12, Math.min(orig, len - 16, ifs[0].snap || Infinity), orig, ifs[0].link); out.noTime = true; }
      p += len;
    }
  } else throw new Error('This is not a pcap or pcapng file.');
  if (out.over) out.notes.push(`Only the first ${MAX_PACKETS.toLocaleString('en')} packets are read.`);
  if (out.noTime) out.notes.push('Some packets have no time, so delays cannot be trusted.');
  if (out.cut) out.notes.push(`${pplural(out.cut, 'packet is', 'packets are')} cut short by the capture's snap length. Use -s0 to keep whole packets.`);
  return out;
}
const ip4 = (u, o) => `${u[o]}.${u[o + 1]}.${u[o + 2]}.${u[o + 3]}`;
function ip6(u, o) {
  const g = []; for (let i = 0; i < 16; i += 2) g.push((u[o + i] << 8 | u[o + i + 1]).toString(16));
  let best = [-1, 1]; for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && g[j] === '0') j++; if (j - i > best[1]) best = [i, j - i]; }
  return best[0] < 0 ? g.join(':') : `${g.slice(0, best[0]).join(':')}::${g.slice(best[0] + best[1]).join(':')}`;
}
function frame(u, dv, a, inc, orig, link, out) {
  const end = a + inc; let p = a, et = 0, vlan = 0;
  if (link === 1) { if (inc < 14) return null; et = dv.getUint16(a + 12); p = a + 14; }
  else if (link === 113) { if (inc < 16) return null; et = dv.getUint16(a + 14); p = a + 16; }
  else if (link === 276) { if (inc < 20) return null; et = dv.getUint16(a); p = a + 20; }
  else if (link === 101 || link === 12 || link === 14 || link === 228 || link === 229) et = inc && u[a] >> 4 === 6 ? 0x86dd : 0x0800;
  else if (link === 0 || link === 108) { if (inc < 4) return null; p = a + 4; et = inc > 4 && u[p] >> 4 === 6 ? 0x86dd : 0x0800; }
  else { out.badLink = link; return null; }
  while ((et === 0x8100 || et === 0x88a8 || et === 0x9100) && p + 4 <= end) { vlan = dv.getUint16(p) & 0xfff; et = dv.getUint16(p + 2); p += 4; }
  let src, dst, proto, l4, ipEnd, id = 0, ttl;
  if (et === 0x0800) {
    if (p + 20 > end || u[p] >> 4 !== 4) return null; const ihl = (u[p] & 15) * 4, tot = dv.getUint16(p + 2); if (ihl < 20) return null;
    src = ip4(u, p + 12); dst = ip4(u, p + 16); proto = u[p + 9]; id = dv.getUint16(p + 4); ttl = u[p + 8]; l4 = p + ihl; ipEnd = tot ? p + tot : a + orig;   // 0: segmentation offload
    if (dv.getUint16(p + 6) & 0x1fff) return null;                                                // a later fragment has no ports
  } else if (et === 0x86dd) {
    if (p + 40 > end) return null; src = ip6(u, p + 8); dst = ip6(u, p + 24); proto = u[p + 6]; ttl = u[p + 7]; l4 = p + 40; ipEnd = l4 + dv.getUint16(p + 4);
    for (let n = 0; n < 6 && (proto === 0 || proto === 43 || proto === 60) && l4 + 8 <= end; n++) { proto = u[l4]; l4 += (u[l4 + 1] + 1) * 8; }
  } else return null;
  const capEnd = Math.min(end, ipEnd);
  if (proto === 1 && l4 + 8 <= end) { const q = l4 + 8; return { icmp: true, type: u[l4], code: u[l4 + 1], src, dst, mtu: dv.getUint16(l4 + 6), about: q + 24 <= end ? `${ip4(u, q + 16)}:${dv.getUint16(q + (u[q] & 15) * 4 + 2)}` : '' }; }
  if (proto === 6) {
    if (l4 + 20 > end) return null; const off = (u[l4 + 12] >> 4) * 4; if (off < 20) return null;
    const k = { proto: 'tcp', src, dst, sp: dv.getUint16(l4), dp: dv.getUint16(l4 + 2), seq: dv.getUint32(l4 + 4), ack: dv.getUint32(l4 + 8), flags: u[l4 + 13] & 63, win: dv.getUint16(l4 + 14), plen: Math.max(0, ipEnd - l4 - off), id, ttl, vlan, ws: -1 };
    k.data = k.plen && l4 + off < capEnd ? u.subarray(l4 + off, capEnd) : null;
    if (k.flags & SYN) for (let q = l4 + 20; q < Math.min(l4 + off, end);) { const o = u[q]; if (o === 0) break; if (o === 1) { q++; continue; } const l = u[q + 1]; if (!l) break; if (o === 2) k.mss = dv.getUint16(q + 2); if (o === 3) k.ws = u[q + 2]; q += l; }
    if (ipEnd < end && inc === orig) { k.f5 = trailer(u, dv, ipEnd, end); if (k.f5) out.trailers++; }
    return k;
  }
  if (proto === 17 && l4 + 8 <= end) return { proto: 'udp', src, dst, sp: dv.getUint16(l4), dp: dv.getUint16(l4 + 2), plen: Math.max(0, ipEnd - l4 - 8), flags: 0, vlan, id, ttl, f5: ipEnd < end && inc === orig ? trailer(u, dv, ipEnd, end) : null };
  return null;
}

/* ---- The BIG-IP trailer ---- */
const ascii = (u, a, n) => { let s = ''; for (let i = 0; i < n && u[a + i]; i++) { const c = u[a + i]; s += c >= 32 && c < 127 ? String.fromCharCode(c) : '?'; } return s; };
const hex8 = (u, a) => { let s = ''; for (let i = 0; i < 8; i++) s += u[a + i].toString(16).padStart(2, '0'); return s; };
const peerIp = (u, a) => { const z = n => { for (let i = 0; i < n; i++) if (u[a + i]) return false; return true; }; return z(10) && u[a + 10] === 255 && u[a + 11] === 255 || u[a] === 0x26 && u[a + 1] === 0x20 && !u[a + 2] && !u[a + 3] && u[a + 4] === 0x0c && u[a + 5] === 0x10 && u[a + 6] === 0xf5 && u[a + 7] === 1 ? ip4(u, a + 12) : ip6(u, a); };
const rstCause = (u, a, n) => n > 9 && !(u[a] >> 1) ? ascii(u, a + 9, n - 9).trim() : '';
const NOFLOW = '0000000000000000';
function peerOf(u, dv, a, r) { r.pa = { proto: u[a], vlan: dv.getUint16(a + 1), remote: peerIp(u, a + 3), local: peerIp(u, a + 19), rport: dv.getUint16(a + 35), lport: dv.getUint16(a + 37) }; }
function trailer(u, dv, p, end) {
  const r = {}; while (p < end && !u[p]) p++;                                                      // padding of short frames
  if (p + 8 <= end && dv.getUint32(p) === 0xf5deb0f5) {
    const last = Math.min(end, p + Math.max(8, dv.getUint16(p + 4))); let q = p + 8;
    while (q + 8 <= last) {
      const prov = dv.getUint16(q), type = dv.getUint16(q + 2), len = dv.getUint16(q + 4), ver = dv.getUint16(q + 6); if (len < 8 || q + len > last) break;
      if (prov === 1 && type === 1 && len >= 12) {
        r.in = !!(u[q + 8] & 1); r.tmm = `${u[q + 9] + 1}/${u[q + 10]}`;
        if (ver < 4) { const n = u[q + 11]; if (12 + n <= len) r.vip = ascii(u, q + 12, n); }
        else for (let x = q + 12; x + 2 <= q + len;) { const n = u[x + 1]; if (u[x] === 0 && n) r.vip = ascii(u, x + 2, n); x += 2 + n; }
      } else if (prov === 1 && type === 2 && len >= 40) { r.flow = hex8(u, q + 8); r.peer = hex8(u, q + 16); const n = u[q + 39]; if (n && 40 + n <= len) r.rst = rstCause(u, q + 40, n); }
      else if (prov === 1 && type === 3 && len >= 47) peerOf(u, dv, q + 8, r);
      q += len;
    }
  } else for (let n = 0; p + 3 <= end && n < 3; n++) {
    const type = u[p], len = u[p + 1], ver = u[p + 2]; if (type < 1 || type > 3 || len < 7 || p + len > end) break;
    if (type === 1) { if (ver === 1 && len === 7 + u[p + 6]) r.vip = ascii(u, p + 7, u[p + 6]); else if (ver === 0 && len === 22) r.vip = ascii(u, p + 6, 16); else if (ver === 0 && len === 35) r.vip = ascii(u, p + 19, 16); else break; r.in = !!u[p + 3]; r.tmm = `${u[p + 4] + 1}/${u[p + 5]}`; }
    else if (type === 2) {
      if (ver === 0 && len === 21) { const h = a => dv.getUint32(a).toString(16).padStart(16, '0'); r.flow = h(p + 3); r.peer = h(p + 7); }
      else if (ver <= 3 && len >= 29) { r.flow = hex8(u, p + 3); r.peer = hex8(u, p + 11); const at = [0, 29, 30, 34][ver]; if (at && u[p + at] && at + 1 + u[p + at] <= len) r.rst = rstCause(u, p + at + 1, u[p + at]); }
    } else if (len === 42) peerOf(u, dv, p + 3, r);
    p += len;
  }
  if (r.flow === NOFLOW) delete r.flow; if (!r.peer || r.peer === NOFLOW) { delete r.peer; delete r.pa; }
  return Object.keys(r).length ? r : null;
}

/* ---- Connections ---- */
const d32 = (a, b) => (a - b) | 0;
function connections(C) {
  const open = new Map(), list = [];
  for (const p of C.packets) {
    const ab = `${p.src}|${p.sp}`, ba = `${p.dst}|${p.dp}`, key = p.proto + (ab < ba ? `${ab}|${ba}` : `${ba}|${ab}`);
    let c = open.get(key); const first = p.proto === 'tcp' && (p.flags & (SYN | ACK)) === SYN;
    if (c && first && (c.closed || c.isn !== undefined && c.isn !== p.seq && `${c.cip}|${c.cport}` === ab && (c.up || c.rst))) c = null;   // the same ports used again
    if (!c) {
      const server = first ? false : p.proto === 'tcp' && (p.flags & (SYN | ACK)) === (SYN | ACK) ? true : p.sp < p.dp && (p.sp < 1024 || p.dp >= 32768);
      c = { id: list.length + 1, proto: p.proto, cip: server ? p.dst : p.src, cport: server ? p.dp : p.sp, sip: server ? p.src : p.dst, sport: server ? p.sp : p.dp, pk: [], start: p.t, flows: new Set(), peers: new Set(), pa: null, vip: '', sawSyn: first };
      open.set(key, c); list.push(c);
    }
    if (first) c.isn = p.seq; if (p.proto === 'tcp' && p.plen) c.up = true; if (p.flags & (FIN | RST)) c.closed = p.flags & RST ? true : c.fin1 && c.fin1 !== ab ? true : c.closed; if (p.flags & FIN) c.fin1 = c.fin1 || ab;
    p.up = ab === `${c.cip}|${c.cport}`; c.pk.push(p); c.end = p.t;
    if (p.f5) { if (p.f5.flow) c.flows.add(p.f5.flow); if (p.f5.peer) c.peers.add(p.f5.peer); if (p.f5.pa && !c.pa) c.pa = p.f5.pa; if (p.f5.vip && !c.vip) c.vip = p.f5.vip; }
  }
  for (const c of list) (c.proto === 'tcp' ? analyse : udp)(c);
  return list;
}
function udp(c) { c.bytes = [0, 0]; for (const p of c.pk) c.bytes[p.up ? 0 : 1] += p.plen; c.state = c.bytes[1] || c.pk.some(p => !p.up) ? 'udp' : 'udp-one-way'; c.http = []; c.retx = [0, 0]; }
function analyse(c) {
  const D = [0, 1].map(() => ({ nxt: null, ack: null, holes: [], retx: 0, ooo: 0, bytes: 0, data: 0, n: 0, zero: 0, dupAck: 0, ws: -1, last: new Map() }));
  c.http = []; c.syns = 0; let rst = null, fin = null;
  for (const p of c.pk) {
    const d = D[p.up ? 0 : 1], o = D[p.up ? 1 : 0]; d.n++; p.note = '';
    const span = p.plen + (p.flags & SYN ? 1 : 0) + (p.flags & FIN ? 1 : 0), k = `${p.seq}|${p.ack}|${p.plen}|${p.flags}`, was = d.last.get(k);
    // The same packet seen twice by the capture (on two interfaces) is not a retransmission.
    const same = was && was.id === p.id && p.id && p.t - was.t < 0.005; d.last.set(k, p);
    if (same) { p.note = 'same packet, captured twice'; p.dup = true; continue; }
    if (p.flags & SYN) { d.ws = p.ws; d.mss = p.mss; if (!(p.flags & ACK)) c.syns++; }
    if (span) {
      const e = (p.seq + span) >>> 0;
      if (d.nxt === null) d.nxt = e;
      else if (d32(p.seq, d.nxt) > 0) { d.holes.push({ a: d.nxt, b: p.seq, t: p.t }); p.note = 'packets before this one are missing'; d.nxt = e; }
      else if (d32(e, d.nxt) <= 0) {
        const h = d.holes.findIndex(x => d32(p.seq, x.a) >= 0 && d32(p.seq, x.b) < 0);
        if (h >= 0) { const H = d.holes[h]; if (p.t - H.t < 0.003) { d.ooo++; p.note = 'out of order'; } else { d.retx++; p.note = 'sent again after a loss'; } d.holes.splice(h, 1); }
        else if (p.plen <= 1 && d32(p.seq, d.nxt) === -1 && !(p.flags & (SYN | FIN))) { p.note = 'keep-alive'; p.ka = true; }
        else { d.retx++; p.note = p.flags & SYN ? 'SYN sent again' : 'sent again'; }
      } else d.nxt = e;
      if (p.plen && !p.ka && p.note !== 'sent again') { d.bytes += p.plen; d.data++; if (d.first === undefined) d.first = p.t; }
    }
    if (p.flags & ACK) { if (d.ack !== null && p.ack === d.ack && !span && p.win === d.win && !(p.flags & RST)) d.dupAck++; d.ack = p.ack; }
    if (!(p.flags & (SYN | RST)) && p.win === 0) { if (!d.zero++) d.zeroAt = p.t; if (!p.note) p.note = 'window is full'; d.wasZero = true; }
    d.win = p.win;
    if ((p.flags & SYN) && !(p.flags & ACK) && c.tSyn === undefined) c.tSyn = p.t;
    if ((p.flags & (SYN | ACK)) === (SYN | ACK) && c.tSynAck === undefined) c.tSynAck = p.t;
    if (p.up && (p.flags & ACK) && !(p.flags & (SYN | RST)) && c.tSynAck !== undefined && c.tAck === undefined) c.tAck = p.t;
    if ((p.flags & FIN) && !fin) fin = p;
    if ((p.flags & RST) && !rst) { rst = p; c.idleBefore = c.lastT === undefined ? 0 : p.t - c.lastT; }
    if (!(p.flags & RST)) c.lastT = p.t;
    if (p.data) http(c, p);
  }
  c.D = D; c.bytes = [D[0].bytes, D[1].bytes]; c.retx = [D[0].retx, D[1].retx]; c.rst = rst; c.fin = fin;
  c.oneWay = !D[0].n || !D[1].n; c.up = c.tAck !== undefined || !c.sawSyn && D[0].n > 0 && D[1].n > 0;
  if (c.tSyn !== undefined && c.tSynAck !== undefined) c.rttServer = c.tSynAck - c.tSyn; if (c.tAck !== undefined) c.rttClient = c.tAck - c.tSynAck;
  tls(c, stream(c, true), stream(c, false));
  if (c.tls && c.tls.hello && c.tls.alert === undefined && !c.tls.server && (rst || fin) && !c.oneWay) c.tls.failed = 'closed';
  c.state = c.sawSyn && c.tSynAck === undefined ? rst && !rst.up ? 'refused' : c.D[1].n ? 'open' : 'no-answer' : c.tls && c.tls.failed ? 'tls-failed' : rst ? 'reset' : fin ? 'closed' : 'open';
  c.rstCause = (c.pk.find(p => (p.flags & RST) && p.f5 && p.f5.rst) || { f5: {} }).f5.rst || '';
  for (const d of D) d.last = null;
}
// The first bytes one side sent, in order, up to the first gap.
function stream(c, up) {
  const l = c.pk.filter(p => p.up === up && p.data && !p.dup && !p.ka), syn = c.pk.find(p => p.up === up && (p.flags & SYN)); if (!l.length) return new Uint8Array(0);
  const base = syn ? (syn.seq + 1) >>> 0 : l[0].seq, parts = []; let at = 0;
  for (const p of l.slice(0, 60).sort((a, b) => d32(a.seq, b.seq))) { const o = d32(p.seq, base); if (o > at) break; if (o + p.data.length <= at) continue; parts.push(p.data.subarray(at - o)); at = o + p.data.length; if (at > 40000 || p.data.length < p.plen) break; }
  const out = new Uint8Array(at); let w = 0; for (const x of parts) { out.set(x, w); w += x.length; } return out;
}
const text = (u, n = 2048) => { let s = ''; for (let i = 0; i < Math.min(n, u.length); i++) s += String.fromCharCode(u[i]); return s; };
// Only the method, the path without its query, the host and the status are kept.
function http(c, p) {
  const b = p.data[0]; if (p.note && /again/.test(p.note)) return;
  if (p.up && b >= 65 && b <= 90) { const s = text(p.data), m = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+) HTTP\/1\.[01]\r\n/.exec(s); if (m && c.http.length < 200) c.http.push({ t: p.t, method: m[1], path: m[2].replace(/\?.*$/, '?…').slice(0, 200), host: (/\r\nHost:\s*([^\r\n]+)/i.exec(s) || [])[1] || '', xff: /\r\nX-Forwarded-For:/i.test(s) }); }
  else if (!p.up && b === 72) { const m = /^HTTP\/1\.[01] (\d{3})/.exec(text(p.data, 16)), r = m && m[1] !== '100' && c.http.find(x => !x.status); if (r) { r.status = +m[1]; r.took = p.t - r.t; } }
}
const TLSV = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
const CIPHER = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256', 0xc02f: 'ECDHE-RSA-AES128-GCM-SHA256', 0xc030: 'ECDHE-RSA-AES256-GCM-SHA384', 0xc02b: 'ECDHE-ECDSA-AES128-GCM-SHA256', 0xc02c: 'ECDHE-ECDSA-AES256-GCM-SHA384', 0xcca8: 'ECDHE-RSA-CHACHA20-POLY1305', 0xcca9: 'ECDHE-ECDSA-CHACHA20-POLY1305', 0xc013: 'ECDHE-RSA-AES128-CBC-SHA', 0xc014: 'ECDHE-RSA-AES256-CBC-SHA', 0xc027: 'ECDHE-RSA-AES128-SHA256', 0xc028: 'ECDHE-RSA-AES256-SHA384', 0x009c: 'AES128-GCM-SHA256', 0x009d: 'AES256-GCM-SHA384', 0x002f: 'AES128-SHA', 0x0035: 'AES256-SHA', 0x003c: 'AES128-SHA256', 0x003d: 'AES256-SHA256', 0x000a: 'DES-CBC3-SHA', 0x0005: 'RC4-SHA', 0x0004: 'RC4-MD5' };
const ALERT = {
  10: ['unexpected message', 'The other side sent something that does not belong at this point of the handshake. Often one side speaks TLS and the other plain text.'], 20: ['bad record MAC', 'Data was damaged or the two sides have different keys.'], 40: ['handshake failure', 'The two sides have no cipher in common, or a client certificate was needed. Compare the cipher strings.'],
  42: ['bad certificate', 'The certificate was refused as damaged or wrong.'], 43: ['unsupported certificate', 'The certificate type is not accepted.'], 44: ['certificate revoked', 'The certificate was withdrawn by its CA.'], 45: ['certificate expired', 'The certificate has expired. Renew it.'], 46: ['certificate unknown', 'The certificate was refused, without saying why. Usually the client does not trust the CA, or the name does not match.'],
  47: ['illegal parameter', 'A value in the handshake was not valid.'], 48: ['unknown CA', 'The CA that signed the certificate is not trusted there, or the intermediate (chain) certificate is missing from the profile.'], 49: ['access denied', 'The certificate is valid, but access was refused.'], 70: ['protocol version', 'The two sides have no TLS version in common. Compare the versions each side allows.'], 71: ['insufficient security', 'The server wants stronger ciphers than the client offers.'],
  80: ['internal error', 'The side that sent this had a problem of its own. Look in its log.'], 86: ['inappropriate fallback', 'The client came back with an older TLS version than it could use.'], 109: ['missing extension', 'Something the handshake needs was not sent.'], 112: ['unrecognized name', 'The server has no certificate for the name the client asked for (SNI).'], 116: ['certificate required', 'A client certificate is needed and none was sent.'], 120: ['no application protocol', 'The two sides have no protocol in common (ALPN, such as HTTP/2).'],
};
function tls(c, up, down) {
  const read = u => { const l = []; for (let p = 0; p + 5 <= u.length && l.length < 40;) { const type = u[p], maj = u[p + 1], len = u[p + 3] << 8 | u[p + 4]; if (type < 20 || type > 24 || maj !== 3) break; l.push({ type, len, b: u.subarray(p + 5, Math.min(u.length, p + 5 + len)) }); p += 5 + len; } return l; };
  const A = read(up), B = read(down); if (!A.length && !B.length) return;
  const T = c.tls = {}, hs = l => { const x = l.filter(r => r.type === 22), n = x.reduce((s, r) => s + r.b.length, 0), o = new Uint8Array(n); let w = 0; for (const r of x) { o.set(r.b, w); w += r.b.length; } return o; };
  const h = hs(A), s = hs(B), u16 = (u, p) => u[p] << 8 | u[p + 1];
  const exts = (u, p, end, f) => { while (p + 4 <= Math.min(end, u.length)) { const n = u16(u, p + 2); f(u16(u, p), p + 4, n); p += 4 + n; } };
  if (h[0] === 1 && h.length > 39) {
    T.hello = true; T.offered = u16(h, 4); let p = 38; p += 1 + h[p]; const cs = u16(h, p); T.ciphers = cs / 2; p += 2 + cs; p += 1 + h[p];
    if (p + 2 <= h.length) exts(h, p + 2, p + 2 + u16(h, p), (t, a, n) => {
      if (t === 0 && n > 5) T.sni = text(h.subarray(a + 5, a + 5 + u16(h, a + 3)), 255);
      else if (t === 43) { const v = []; for (let i = a + 1; i + 1 < a + n; i += 2) { const x = u16(h, i); if (TLSV[x]) v.push(x); } if (v.length) T.offered = Math.max(...v), T.lowest = Math.min(...v); }
      else if (t === 16) { const v = []; for (let i = a + 2; i < a + n; i += 1 + h[i]) v.push(text(h.subarray(i + 1, i + 1 + h[i]), 20)); T.alpn = v; }
    });
  }
  if (s[0] === 2 && s.length > 38) { T.server = true; T.version = u16(s, 4); let p = 38; p += 1 + s[p]; T.cipher = u16(s, p); p += 3; if (p + 2 <= s.length) exts(s, p + 2, p + 2 + u16(s, p), (t, a) => { if (t === 43) T.version = u16(s, a); }); }
  for (const [l, who] of [[B, 'server'], [A, 'client']]) { const a = l.find(r => r.type === 21 && r.len === 2 && r.b.length === 2 && r.b[1] !== 0 && r.b[1] !== 90); if (a && T.alert === undefined) { T.alert = a.b[1]; T.alertBy = who; if (a.b[0] === 2 || a.b[1] !== 100) T.failed = 'alert'; } }
}
const tlsVer = v => TLSV[v] || (v ? `0x${v.toString(16)}` : '');
const cipherName = v => CIPHER[v] || (v === undefined ? '' : `cipher 0x${v.toString(16).padStart(4, '0')}`);

/* ---- Client side and server side ---- */
function pair(list, M) {
  const link = (c, s, how, why) => { c.peer = s; s.peer = c; c.side = 'client'; s.side = 'server'; c.how = s.how = how; c.pairWhy = s.pairWhy = why; };
  const byFlow = new Map(); for (const c of list) for (const f of c.flows) byFlow.set(f, [...(byFlow.get(f) || []), c]);
  const near = (c, l) => l.filter(x => x !== c && x.proto === c.proto && !x.peer && x.start < c.end + 1 && x.end > c.start - 1);
  const order = (a, b) => a.start <= b.start ? [a, b] : [b, a];
  for (const c of list) if (!c.peer && c.peers.size) { const x = near(c, [...c.peers].flatMap(f => byFlow.get(f) || []))[0]; if (x) link(...order(c, x), 'sure', 'the BIG-IP trailer names the other side'); }
  const tuple = (a, b, c, d) => [`${a}|${b}`, `${c}|${d}`].sort().join('|'), byTuple = new Map(); for (const c of list) { const k = tuple(c.cip, c.cport, c.sip, c.sport); byTuple.set(k, [...(byTuple.get(k) || []), c]); }
  for (const c of list) if (!c.peer && c.pa) { const x = near(c, byTuple.get(tuple(c.pa.remote, c.pa.rport, c.pa.local, c.pa.lport)) || [])[0]; if (x) link(...order(c, x), 'sure', 'the BIG-IP trailer has the other side\'s addresses'); }
  // Without the trailer: what the two sides share.
  const vips = M ? [...M.vss.values()].filter(v => !v.ghost) : [], rest = list.filter(c => !c.peer && c.proto === 'tcp' && !c.flows.size).sort((a, b) => a.start - b.start), cand = [];
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i], until = (c.D[0].first ?? c.start) + 3, v = vips.find(x => x.ip === c.sip && (x.port === c.sport || x.port === 0)), P = v && v.pool && M.pools.get('pool:' + v.pool);
    for (let j = i + 1; j < rest.length && j < i + 400 && rest[j].start <= until; j++) {
      const s = rest[j]; if (s.sip === c.sip && s.sport === c.sport || s.cip === c.sip && s.cport === c.sport) continue;
      const why = []; let n = 0; const a = c.http[0], b = s.http[0];
      if (a && b) { if (a.method === b.method && a.path === b.path && a.host === b.host) { n += 3; why.push('the same first request'); } else if (a.path !== b.path) n -= 3; }
      if (c.tls && s.tls && c.tls.sni && c.tls.sni === s.tls.sni) { n += 3; why.push('the same server name'); }
      if (c.cip === s.cip) { n += 3; why.push('the same client address'); }
      if (c.cport === s.cport) { n += 4; why.push('the same client port'); }
      if (P && P.members && P.members.some(m => m.ip === s.sip && (m.port === s.sport || m.port === 0))) { n += 3; why.push('a member of its pool'); }
      if (n >= 5) cand.push({ c, s, n: n - (s.start - c.start) / 10, why });
    }
  }
  for (const x of cand.sort((a, b) => b.n - a.n)) if (!x.c.peer && !x.s.peer) link(x.c, x.s, 'likely', x.why.join(', '));
}

const CAUSES = [
  [/no (available )?pool member|no server selected/i, 'Every member of the pool is down or disabled. Check the monitor and the servers.'], [/no local listener/i, 'No virtual server listens on this address and port.'], [/port denied/i, 'Port lockdown on the self IP refuses this port.'],
  [/rst from remote system/i, 'BIG-IP passes on a reset it got from the other side. Look at the paired connection.'], [/flow expired|sweeper|idle/i, 'The connection was idle longer than the idle timeout of its profile.'], [/handshake timeout/i, 'The other side did not finish the handshake in time.'],
  [/retransmit timeout/i, 'BIG-IP sent the same data several times and got no answer. Packets are lost on the way, or the host is gone.'], [/zero window timeout/i, 'The other side stopped reading for too long.'], [/irule/i, 'An iRule rejected the connection.'], [/policy/i, 'A policy rejected the connection.'],
  [/vip disabled/i, 'The virtual server is disabled.'], [/no route to host/i, 'BIG-IP has no route to the server.'], [/obtain local port|port exhaustion/i, 'No source port was free for SNAT. Add addresses to the SNAT pool.'], [/license/i, 'A license limit was reached.'], [/no flow found/i, 'A packet came for a connection BIG-IP does not know (any more): it timed out, failed over, or came by another path.'],
];
function readPcap(u8, opts = {}) {
  const C = readCapture(u8), list = connections(C), M = opts.model || null; pair(list, M);
  const out = { C, list, findings: [], M, span: list.length ? Math.max(...[list.reduce((m, c) => Math.max(m, c.end), 0)]) : 0 }, F = out.findings;
  out.name = nameOf(M);
  const at = c => `${c.sip}:${c.sport}`, label = (ip, port) => { const n = out.name(ip, port); return n ? `${ip}:${port} (${n})` : `${ip}:${port}`; };
  const group = (l, key) => { const g = new Map(); for (const c of l) { const k = key(c); if (k) g.set(k, [...(g.get(k) || []), c]); } return [...g].sort((a, b) => b[1].length - a[1].length); };
  const add = (sev, title, detail, fix, l) => F.push({ sev, title, detail, fix: fix || '', ids: l.map(c => c.id) }), T = list.filter(c => c.proto === 'tcp'), secs = x => x < 1 ? `${Math.round(x * 1000)} ms` : `${x.toFixed(1)} s`;
  for (const [, l] of group(T.filter(c => c.state === 'no-answer'), at)) { const c = l[0], ok = T.some(x => at(x) === at(c) && x.tSynAck !== undefined); add('error', `${label(c.sip, c.sport)} did not answer ${pplural(l.length, 'connection')}`, `${pplural(l.reduce((n, x) => n + x.syns, 0), 'SYN was', 'SYNs were')} sent and nothing came back${ok ? ', although it answered others' : ''}.`, l.some(x => x.side === 'server' || x.pk.some(p => p.f5 && !p.f5.in)) ? 'Check that the server is up and listens on this port, that a firewall between it and the BIG-IP allows it, and that its way back leads to the BIG-IP.' : 'Check that the address is up, and that no firewall drops the packets. If the answer takes another path, this capture cannot see it.', l); }
  for (const [, l] of group(T.filter(c => c.state === 'refused'), c => at(c) + c.rstCause)) { const c = l[0], w = c.rstCause && CAUSES.find(([re]) => re.test(c.rstCause)); add('error', `${label(c.sip, c.sport)} refused ${pplural(l.length, 'connection')}`, `The SYN was answered with a reset.${c.rstCause ? ` BIG-IP gives the cause: ${c.rstCause}.` : ''}`, w ? w[1] : 'Nothing listens on this port there, or a firewall rejects it.', l); }
  for (const [k, l] of group(T.filter(c => c.state === 'reset' || c.state === 'tls-failed' && c.rstCause), c => c.rstCause && c.state !== 'refused' ? c.rstCause : '')) { const w = CAUSES.find(([re]) => re.test(k)); add(/remote system|expired|sweeper/i.test(k) ? 'warn' : 'error', `BIG-IP reset ${pplural(l.length, 'connection')}: ${k}`, `To ${[...new Set(l.map(at))].slice(0, 5).join(', ')}.`, w ? w[1] : '', l); }
  for (const [, l] of group(T.filter(c => c.state === 'reset' && !c.rstCause), c => `${at(c)}|${c.rst.up}|${c.bytes[1] > 0}`)) { const c = l[0], idle = l.filter(x => x.idleBefore > 55), done = c.bytes[1] > 0; add(done && !idle.length ? 'info' : 'warn', `The ${c.rst.up ? 'client' : 'server'} side reset ${pplural(l.length, 'connection')} to ${label(c.sip, c.sport)}`, `${done ? 'Data had already come back, so this can be the normal way this program ends a connection.' : c.bytes[0] ? 'The request was sent and no answer came before the reset.' : 'No data was sent.'}${idle.length ? ` ${idle.length} had been idle for up to ${secs(Math.max(...idle.map(x => x.idleBefore)))} before it.` : ''}`, idle.length ? 'A pause before a reset points to an idle timeout. Compare the timeouts of the client, the BIG-IP profile, firewalls on the way and the server.' : '', l); }
  for (const [, l] of group(T.filter(c => c.tls && c.tls.failed), c => `${at(c)}|${c.tls.failed}|${c.tls.alert}|${c.tls.alertBy}`)) {
    const c = l[0], x = c.tls, A = ALERT[x.alert], names = [...new Set(l.map(y => y.tls.sni).filter(Boolean))];
    if (x.failed === 'alert') add('error', `TLS with ${label(c.sip, c.sport)} failed: the ${x.alertBy} says "${A ? A[0] : `alert ${x.alert}`}"`, `${pplural(l.length, 'connection')}. The client offered up to ${tlsVer(x.offered) || 'an unknown version'}${x.ciphers ? ` and ${pplural(x.ciphers, 'cipher')}` : ''}${names.length ? `, for ${names.slice(0, 3).join(', ')}` : ', without a server name (SNI)'}.${x.server ? ` The server chose ${tlsVer(x.version)} with ${cipherName(x.cipher)}.` : ''}`, A ? A[1] : '', l);
    else add('error', `TLS with ${label(c.sip, c.sport)} ended before it began`, `${pplural(l.length, 'connection')}. The client sent its hello${names.length ? ` for ${names.slice(0, 3).join(', ')}` : ''}, offering up to ${tlsVer(x.offered)}, and the connection was closed without an answer.`, 'The other side may not speak TLS on this port, may need a server name (SNI), or may refuse the versions and ciphers offered.', l);
  }
  for (const [, l] of group(T.filter(c => c.state !== 'no-answer' && c.retx[0] + c.retx[1] > 1), at)) { const r = l.reduce((n, c) => n + c.retx[0] + c.retx[1], 0), n = l.reduce((m, c) => m + c.D[0].data + c.D[1].data, 0), pc = 100 * r / Math.max(1, n + r); if (pc < 1) continue; const up = l.reduce((m, c) => m + c.retx[0], 0); add(pc > 5 ? 'error' : 'warn', `${pc < 10 ? pc.toFixed(1) : Math.round(pc)}% of the data to and from ${label(l[0].sip, l[0].sport)} was sent again`, `${pplural(r, 'retransmission')} on ${pplural(l.length, 'connection')}: ${up} by the client side, ${r - up} by the server side.`, 'Packets are lost on the way. Check errors and duplex on the interfaces, full links, and MTU when only large packets are lost.', l); }
  for (const [, l] of group(T.filter(c => c.D[0].zero || c.D[1].zero), at)) { const up = l.filter(c => c.D[0].zero).length; add('warn', `The ${up >= l.length / 2 ? 'client' : 'server'} side of ${label(l[0].sip, l[0].sport)} could not keep up`, `It said its window was full on ${pplural(l.length, 'connection')}, so the other side had to wait.`, 'That machine reads too slowly: look at its load, and at the program itself. The network is not the cause.', l); }
  for (const [, l] of group(T.filter(c => c.http.some(h => h.took > 1)), at)) { const s = l.flatMap(c => c.http.filter(h => h.took > 1)), w = s.sort((a, b) => b.took - a.took)[0]; if (l.every(c => c.side === 'client')) continue; add('warn', `${label(l[0].sip, l[0].sport)} took more than a second to answer ${pplural(s.length, 'request')}`, `The slowest took ${secs(w.took)}: ${w.method} ${w.path}${w.host ? ` on ${w.host}` : ''}.`, 'The connection itself was quick, so the time is spent in the application.', l); }
  for (const [, l] of group(T.filter(c => c.http.some(h => h.status >= 500)), at)) { const s = l.flatMap(c => c.http.filter(h => h.status >= 500)); if (l.every(c => c.side === 'client')) continue; add('error', `${label(l[0].sip, l[0].sport)} answered ${pplural(s.length, 'request')} with an error (${[...new Set(s.map(h => h.status))].join(', ')})`, `For example ${s[0].method} ${s[0].path}.`, 'The network is fine: look in the application\'s own log.', l); }
  // A slow or failed answer seen only on the client side still counts.
  const broke = T.filter(c => c.side === 'client' && c.peer && /no-answer|refused|tls-failed/.test(c.peer.state)); if (broke.length) add('info', `${pplural(broke.length, 'client connection')} failed because of the server side`, 'The connection from the client was accepted, and the one BIG-IP opened to the server did not work. Fix the server side.', '', broke);
  const one = T.filter(c => c.oneWay && c.state !== 'no-answer'); if (one.length) add('info', `Only one direction of ${pplural(one.length, 'connection')} was captured`, 'The answers take another path, or the capture filter left them out.', 'On a BIG-IP capture on 0.0, so both directions and both sides are seen.', one);
  const frag = C.icmp.filter(p => p.type === 3 && p.code === 4), un = C.icmp.filter(p => p.type === 3 && p.code !== 4);
  if (frag.length) add('warn', `${frag[0].src} says packets are too big${frag[0].mtu ? ` (MTU ${frag[0].mtu})` : ''}`, `${pplural(frag.length, 'ICMP message')}. If these are blocked on the way, large transfers hang while small ones work.`, 'Lower the MSS, or let ICMP type 3 code 4 through.', []);
  if (un.length) add('warn', `${un[0].src} says ${un[0].about || 'a destination'} cannot be reached`, pplural(un.length, 'ICMP message') + '.', 'A router or firewall refuses the traffic, or has no route.', []);
  const R = { error: 0, warn: 1, info: 2 }; F.sort((a, b) => R[a.sev] - R[b.sev] || b.ids.length - a.ids.length);
  return out;
}
// Names from the config, when there is one.
function nameOf(M) {
  if (!M) return () => '';
  const by = new Map(), put = (k, v) => { if (!by.has(k)) by.set(k, v); }, key = ip => { const a = LTM.parseIp(ip); return a ? `${a.bits}:${a.v}` : ip; };
  for (const v of M.vss.values()) if (!v.ghost && v.ipv) put(`${v.ipv.bits}:${v.ipv.v}|${v.port}`, pbare(v.name));
  for (const p of M.pools.values()) for (const m of p.members || []) if (m.ip) put(`${key(m.ip)}|${m.port}`, `${pbare(m.node)} in ${pbare(p.name)}`);
  for (const s of M.selfs.values()) put(key(s.ip), `self IP ${pbare(s.name)}`);
  return (ip, port) => by.get(`${key(ip)}|${port}`) || by.get(key(ip)) || '';
}
const STATE = { 'no-answer': 'No answer', refused: 'Refused', 'tls-failed': 'TLS failed', reset: 'Reset', closed: 'Closed normally', open: 'Still open', udp: 'UDP', 'udp-one-way': 'UDP, no answer' };
const what = c => c.http.length ? `${c.http[0].method} ${c.http[0].host}${c.http[0].path}${c.http.length > 1 ? ` and ${c.http.length - 1} more` : ''}` : c.tls ? `TLS${c.tls.version ? ` ${tlsVer(c.tls.version).replace('TLS ', '')}` : ''}${c.tls.sni ? ` for ${c.tls.sni}` : ''}` : '';
const xcell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function pcapCsv(P) {
  const rows = [['id', 'side', 'paired with', 'pairing', 'client', 'server', 'name', 'virtual server', 'state', 'reset cause', 'start (s)', 'seconds', 'bytes from client', 'bytes from server', 'sent again', 'handshake ms', 'what']];
  for (const c of P.list) rows.push([c.id, c.side || '', c.peer ? c.peer.id : '', c.how || '', `${c.cip}:${c.cport}`, `${c.sip}:${c.sport}`, P.name(c.sip, c.sport), c.vip, STATE[c.state], c.rstCause || '', c.start.toFixed(6), (c.end - c.start).toFixed(3), c.bytes[0], c.bytes[1], c.retx[0] + c.retx[1], c.rttServer === undefined ? '' : (c.rttServer * 1000).toFixed(1), what(c)]);
  return rows.map(r => r.map(xcell).join(',')).join('\r\n') + '\r\n';
}
function pcapMarkdown(P, name = '') {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' }, c = s => String(s).replace(/[<>]/g, x => x === '<' ? '&lt;' : '&gt;').replace(/[\r\n]+/g, ' ');
  return `# Packet capture${name ? `: ${c(name)}` : ''}\n\n${pplural(P.C.frames, 'packet')}, ${pplural(P.list.length, 'connection')}, ${P.span.toFixed(1)} seconds, from ${new Date(P.C.t0 * 1000).toISOString()}.\n${P.C.notes.map(n => `\n- ${c(n)}`).join('')}\n\n## What was found\n\n${P.findings.map(f => `- **${sev[f.sev]}**: ${c(f.title)}\n  ${c(f.detail)}${f.fix ? `\n  ${c(f.fix)}` : ''}${f.ids.length ? `\n  Connections: ${f.ids.slice(0, 20).join(', ')}${f.ids.length > 20 ? '…' : ''}` : ''}`).join('\n') || 'Nothing that looks wrong.'}\n`;
}

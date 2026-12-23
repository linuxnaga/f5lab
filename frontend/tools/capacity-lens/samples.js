/* ---------- Samples: three weeks of one box, every four hours. Written by a formula, so they are the same every time. ---------- */
const CAP_CONF = `ltm node /Common/web1 { address 10.20.0.11 }
ltm node /Common/web2 { address 10.20.0.12 }
ltm node /Common/api1 { address 10.20.1.21 }
ltm node /Common/old1 { address 10.20.2.31 }
ltm pool /Common/pool_web { members { /Common/web1:80 { address 10.20.0.11 } /Common/web2:80 { address 10.20.0.12 } } monitor /Common/http }
ltm pool /Common/pool_api { members { /Common/api1:8443 { address 10.20.1.21 } } monitor /Common/https }
ltm pool /Common/pool_old { members { /Common/old1:7001 { address 10.20.2.31 connection-limit 800 } } monitor /Common/tcp }
ltm snatpool /Common/snat_api { members { /Common/10.20.1.250 } }
ltm snat-translation /Common/10.20.1.250 { address 10.20.1.250 }
ltm virtual /Common/vs_shop { connection-limit 20000 destination /Common/192.0.2.10:443 ip-protocol tcp pool /Common/pool_web profiles { /Common/tcp { } } source-address-translation { type automap } }
ltm virtual /Common/vs_api { destination /Common/192.0.2.20:443 ip-protocol tcp pool /Common/pool_api profiles { /Common/tcp { } } source-address-translation { pool /Common/snat_api type snat } }
ltm virtual /Common/vs_old { destination /Common/192.0.2.30:443 ip-protocol tcp pool /Common/pool_old profiles { /Common/tcp { } } source-address-translation { type automap } }
ltm virtual /Common/vs_intranet { connection-limit 5000 destination /Common/192.0.2.40:443 ip-protocol tcp pool /Common/pool_web profiles { /Common/tcp { } } source-address-translation { type automap } }
net self /Common/self_a { address 10.20.0.2/16 allow-service none traffic-group /Common/traffic-group-local-only vlan /Common/servers }
net self /Common/float { address 10.20.0.1/16 allow-service none traffic-group /Common/traffic-group-1 vlan /Common/servers }
`;
function capSnapshots(days, every, o = {}) {
  let r = 7; const rnd = () => (r = (r * 1103515245 + 12345) % 2147483648) / 2147483648, t0 = Date.UTC(2026, 10, 30), out = [], tot = {}, host = o.host || 'bigip-a.example.com';
  const pad = (a, b) => a.padEnd(34) + String(b).padStart(16), p2 = n => String(n).padStart(2, '0');
  for (let h = 0; h < days * 24; h += every) {
    const t = t0 + h * 36e5, d = h / 24, hr = h % 24, wd = new Date(t).getUTCDay(), shape = (0.35 + 0.65 * Math.max(0, Math.sin((hr - 5) / 15 * Math.PI))) * (wd % 6 ? 1 : 0.8), j = a => 1 + (rnd() - 0.5) * a;
    const c = { shop: Math.round((10500 + 260 * d) * shape * j(0.06)), api: Math.round((36000 + 620 * d) * shape * j(0.05)), old: Math.round(Math.min(800, 760 * shape * j(0.25))), intranet: Math.round(2100 * shape * j(0.2)) };
    const thr = (410 + 9 * d) * 1e6 * shape * j(0.06), T = [], since = new Date(t - 3 * 36e5), sm = `${p2(since.getUTCMonth() + 1)}/${p2(since.getUTCDate())}/${p2(since.getUTCFullYear() % 100)} ${p2(since.getUTCHours())}:00:00`;
    const perf = (g, rows) => { T.push('-'.repeat(70), `${g.padEnd(30)}  Current  Average  Max(since ${sm})`, '-'.repeat(70)); for (const [l, v] of rows) T.push(`${l.padEnd(26)}  ${Math.round(v)}  ${Math.round(v * 0.95)}  ${Math.round(v * 1.04)}`); };
    T.push(`### CAPACITY ${new Date(t).toISOString().slice(0, 19)}+0000 ${host}`, 'CM::Failover Status', 'Status   ACTIVE', 'Sys::Performance System'); perf('System CPU Usage(%)', [['Utilization', 18 + 24 * shape * j(0.1)]]); perf('Memory Used(%)', [['TMM Memory Used', 41 + 4 * shape], ['Swap Used', 0]]);
    T.push('Sys::Performance Connections'); perf('Active Connections', [['Connections', c.shop + c.api + c.old + c.intranet]]); T.push('Sys::Performance Throughput'); perf('Throughput(bits)(bits/sec)', [['Service', thr * 0.98], ['In', thr], ['Out', thr * 0.46]]); T.push('### PARTITION Common');
    const sec = every * 3600, cum = (k, v) => tot[k] = (tot[k] || 5e9) + Math.round(v);
    for (const [n, share] of [['shop', 0.55], ['api', 0.3], ['old', 0.02], ['intranet', 0.1]]) T.push(`Ltm::Virtual Server: vs_${n}`, pad('  Bits In', cum(n + 'i', thr * 0.2 * share * sec)), pad('  Bits Out', cum(n + 'o', thr * share * sec)), `${pad('  Current Connections', c[n])}        0        -`, pad('  Total Connections', cum(n + 't', c[n] * sec / 90)));
    const web = c.shop + c.intranet, w1 = Math.round(web * 0.51); T.push('Ltm::Pool: pool_web', '| Ltm::Pool Member: web1:80', pad('| Current Connections', w1), '| Ltm::Pool Member: web2:80', pad('| Current Connections', web - w1), 'Ltm::Pool: pool_api', '| Ltm::Pool Member: api1:8443', pad('| Current Connections', c.api), 'Ltm::Pool: pool_old', '| Ltm::Pool Member: old1:7001', pad('| Current Connections', c.old));
    T.push('Ltm::SNAT Translation: 10.20.1.250', pad('  Current Connections', c.api)); out.push(T.join('\n'));
  }
  return out.join('\n') + '\n';
}
const CAP_SAMPLES = [
  { name: 'Three weeks, growing', note: 'One box every 4 hours: a limit reached, two on the way, the rest steady', text: capSnapshots(21, 4), conf: CAP_CONF, mbps: '1000' },
  { name: 'Three snapshots only', note: 'What it says when the data does not carry a date', text: capSnapshots(1.5, 12), conf: CAP_CONF, mbps: '' },
];

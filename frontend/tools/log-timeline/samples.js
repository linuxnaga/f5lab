/* ---------- Samples: generated syslog lines that tell a known story ---------- */
const LOG_SAMPLES = (() => {
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], P = n => String(n).padStart(2, '0');
  const classic = t => { const d = new Date(t); return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${P(d.getUTCHours())}:${P(d.getUTCMinutes())}:${P(d.getUTCSeconds())}`; };
  const iso = t => new Date(t).toISOString().replace(/\.\d+Z$/, '.' + String(t % 997).padStart(6, '0') + '+00:00');
  const make = (fmt, rows) => rows.sort((a, b) => a[0] - b[0]).map(([t, host, sev, proc, text]) => `${fmt(t)} ${host} ${sev} ${proc}: ${text}`).join('\n') + '\n';

  // Sample 1: a change window on one BIG-IP.
  const b1 = Date.UTC(2026, 11, 17, 5, 50, 0), s = (m, sec = 0) => b1 + (m * 60 + sec) * 1000, rows = [];
  const H = 'bigip1', mcpd = 'mcpd[6123]', tmm = 'tmm1[11234]';
  const down = (t, pool, mem, mon, err, was) => rows.push([t, H, 'notice', mcpd, `01070638:5: Pool ${pool} member ${mem} monitor status down. [ ${mon}: down; last error: ${mon}: ${err} @2026/12/17 ${classic(t).slice(7)}.  ]  [ was up for ${was} ]`]);
  const up = (t, pool, mem, mon, was) => rows.push([t, H, 'notice', mcpd, `01070727:5: Pool ${pool} member ${mem} monitor status up. [ ${mon}: up ]  [ was down for ${was} ]`]);
  for (let m = 0; m <= 60; m += 7) rows.push([s(m, 13), H, 'notice', tmm, `01010029:5: Clock advanced by ${100 + m} ticks`]);
  for (const m of [3, 17, 29, 44]) rows.push([s(m, 2), H, 'warning', 'tmm[11234]', `011e0001:4: Limiting closed port RST response from ${280 + m} to 250 packets/sec`]);
  rows.push([s(8, 10), H, 'notice', mcpd, '01070417:5: AUDIT - client tmsh, user admin - transaction #4421 - object 0 - modify { ltm_pool { ltm_pool_name "/Common/pool_web" ltm_pool_slow_ramp_time 30 } } [Status=Command OK]']);
  const web = '/Common/pool_web', mon = '/Common/http_web_health';
  down(s(11, 5), web, '/Common/10.1.20.12:80', mon, 'No successful responses received before deadline', '2hrs:14mins:3sec');
  up(s(12, 20), web, '/Common/10.1.20.12:80', mon, '0hr:1min:15sec');
  down(s(15, 40), web, '/Common/10.1.20.12:80', mon, 'No successful responses received before deadline', '0hr:3mins:20sec');
  up(s(16, 30), web, '/Common/10.1.20.12:80', mon, '0hr:0min:50sec');
  down(s(19, 10), web, '/Common/10.1.20.12:80', mon, 'No successful responses received before deadline', '0hr:2mins:40sec');
  up(s(21, 0), web, '/Common/10.1.20.12:80', mon, '0hr:1min:50sec');
  rows.push([s(25, 0), H, 'notice', mcpd, '01070417:5: AUDIT - client tmsh, user admin - transaction #4430 - object 0 - modify { ltm_pool_member { ltm_pool_member_pool_name "/Common/pool_web" ltm_pool_member_node_name "/Common/10.1.20.12" ltm_pool_member_port 80 ltm_pool_member_session_status "user-disabled" } } [Status=Command OK]']);
  rows.push([s(25, 2), H, 'notice', mcpd, '01070639:5: Pool /Common/pool_web member /Common/10.1.20.12:80 session status disabled.']);
  rows.push([s(29, 40), H, 'notice', mcpd, '01070417:5: AUDIT - client tmsh, user jdoe - transaction #4437 - object 0 - modify { monitor_param { monitor_param_monitor_name "/Common/http_web_health" monitor_param_name "RECV" monitor_param_value "healthy" } } [Status=Command OK]']);
  down(s(30, 1), web, '/Common/10.1.20.11:80', mon, 'Response Code: 200 (OK)', '6hrs:2mins:11sec');
  down(s(30, 5), web, '/Common/10.1.20.13:80', mon, 'Response Code: 200 (OK)', '6hrs:2mins:15sec');
  rows.push([s(30, 5), H, 'err', tmm, '01010028:3: No members available for pool /Common/pool_web']);
  rows.push([s(33, 30), H, 'notice', mcpd, '01070417:5: AUDIT - client tmsh, user jdoe - transaction #4440 - object 0 - modify { monitor_param { monitor_param_monitor_name "/Common/http_web_health" monitor_param_name "RECV" monitor_param_value "200 OK" } } [Status=Command OK]']);
  up(s(33, 40), web, '/Common/10.1.20.11:80', mon, '0hr:3mins:39sec');
  rows.push([s(33, 40), H, 'err', tmm, '01010221:3: Pool /Common/pool_web now has available members']);
  up(s(34, 10), web, '/Common/10.1.20.13:80', mon, '0hr:4mins:5sec');
  for (let i = 0; i < 6; i++) rows.push([s(40 + i * 2, 7 + i), H, 'err', tmm, '01220001:3: TCL error: /Common/irule_block_clients <HTTP_REQUEST> - Operation not supported (line 6)     invoked from within "HTTP::respond 403 content "Forbidden""']);
  const clients = ['198.51.100.23', '198.51.100.23', '203.0.113.77', '198.51.100.23', '192.0.2.150', '203.0.113.77', '198.51.100.23'];
  for (let i = 0; i < 14; i++) rows.push([s(36 + i, (i * 17) % 60), H, 'warning', 'tmm[11234]', `01260013:4: SSL Handshake failed for TCP ${clients[i % clients.length]}:${50000 + i * 37} -> 10.1.10.100:443`]);
  rows.push([s(50, 0), H, 'notice', mcpd, '01070640:5: Node /Common/api_dr address 10.1.30.21 monitor status down. [ /Common/icmp: down ]  [ was up for 5hrs:2mins:0sec ]']);
  rows.push([s(50, 1), H, 'notice', mcpd, '01070638:5: Pool /Common/pool_api member /Common/api_dr:8080 monitor status node down. [ /Common/http_api_health: up ]  [ was up for 5hrs:2mins:1sec ]']);
  rows.push([s(60, 0), H, 'info', 'logger[3311]', '[ssl_acc] 10.1.20.5 - - [17/Dec/2026:06:50:00 +0000] "/iControl/iControlPortal.cgi" 200 655']);

  // Sample 2: an HA failover at night, logged with ISO timestamps from both units and GTM.
  const b2 = Date.UTC(2026, 11, 18, 2, 0, 0), u = (m, sec = 0) => b2 + (m * 60 + sec) * 1000, r2 = [];
  for (let m = 0; m <= 40; m += 6) { r2.push([u(m, 30), 'bigip1', 'notice', 'tmm[11234]', `01010029:5: Clock advanced by ${120 + m} ticks`]); r2.push([u(m, 45), 'bigip2', 'notice', 'tmm[10988]', `01010029:5: Clock advanced by ${90 + m} ticks`]); }
  r2.push([u(13, 52), 'bigip1', 'warning', 'tmm[11234]', '01010038:4: Syncookie counter 30500 exceeded vip threshold 30000 for virtual = 10.1.10.100:443']);
  r2.push([u(13, 58), 'bigip1', 'err', 'sod[5532]', '01140029:3: HA daemon_heartbeat tmm fails action is go offline and down links.']);
  r2.push([u(14, 0), 'bigip1', 'notice', 'sod[5532]', '010c0018:5: Standby']);
  r2.push([u(14, 1), 'bigip1', 'notice', 'sod[5532]', '010c007e:5: Offline']);
  r2.push([u(14, 1), 'bigip2', 'err', 'sod[4410]', '01340011:3: HA Connection with peer 10.10.0.1:1029 for traffic-group /Common/traffic-group-1 lost.']);
  r2.push([u(14, 2), 'bigip2', 'notice', 'sod[4410]', '010c0052:5: Active for traffic group /Common/traffic-group-1.']);
  r2.push([u(14, 2), 'bigip2', 'notice', 'sod[4410]', '010c0019:5: Active']);
  r2.push([u(14, 3), 'bigip1', 'notice', 'mcpd[6123]', '01071681:5: Virtual Address /Common/10.1.10.100 general status changed from GREEN to RED.']);
  const g = (t, lvl, id, text) => r2.push([t, 'bigip2', lvl, 'gtmd[9087]', `${id}: ${text}`]);
  g(u(14, 5), 'alert', '011a6005:1', 'SNMP_TRAP: VS /Common/vs_www_https (ip:port=10.1.10.100:443) (Server /Common/bigip1) state change green --> red ( Monitor /Common/bigip from 10.10.0.2 : no reply from big3d: timed out)');
  g(u(14, 5), 'alert', '011a5003:1', 'SNMP_TRAP: Server /Common/bigip1 (ip=10.10.0.1) state change green --> red ( Monitor /Common/bigip from 10.10.0.2 : no reply from big3d: timed out)');
  g(u(14, 6), 'notice', '011ae0f2:5', 'Monitor instance /Common/http_portal 172.16.10.11:443 UP --> DOWN from 10.10.0.2 (no reply from big3d: timed out)');
  g(u(14, 6), 'notice', '011ae0f2:5', 'Monitor instance /Common/http_portal 172.16.10.12:443 UP --> DOWN from 10.10.0.2 (no reply from big3d: timed out)');
  g(u(14, 7), 'alert', '011a5003:1', 'SNMP_TRAP: Pool /Common/pool_portal_primary state change green --> red ( No enabled pool members available )');
  r2.push([u(29, 40), 'bigip1', 'notice', 'sod[5532]', '010c0018:5: Standby']);
  r2.push([u(29, 41), 'bigip2', 'notice', 'sod[4410]', '01340012:5: HA Connection with peer 10.10.0.1:1029 for traffic-group /Common/traffic-group-1 established.']);
  r2.push([u(30, 2), 'bigip1', 'notice', 'mcpd[6123]', '01071681:5: Virtual Address /Common/10.1.10.100 general status changed from RED to GREEN.']);
  g(u(31, 20), 'alert', '011a5004:1', 'SNMP_TRAP: Server /Common/bigip1 (ip=10.10.0.1) state change red --> green ( Monitor /Common/bigip from 10.10.0.2 : UP)');
  g(u(31, 20), 'alert', '011a6006:1', 'SNMP_TRAP: VS /Common/vs_www_https (ip:port=10.1.10.100:443) (Server /Common/bigip1) state change red --> green ( Monitor /Common/bigip from 10.10.0.2 : UP)');
  g(u(31, 22), 'notice', '011ae0f2:5', 'Monitor instance /Common/http_portal 172.16.10.11:443 DOWN --> UP from 10.10.0.2 (state: ok)');
  g(u(31, 23), 'notice', '011ae0f2:5', 'Monitor instance /Common/http_portal 172.16.10.12:443 DOWN --> UP from 10.10.0.2 (state: ok)');
  g(u(31, 24), 'alert', '011a5004:1', 'SNMP_TRAP: Pool /Common/pool_portal_primary state change red --> green ( Pool member available )');

  return [
    { name: 'Change window gone wrong', note: 'flapping member, pool outage, iRule and SSL errors', text: make(classic, rows) },
    { name: 'Failover at night', note: 'two units, ISO times, GTM state changes', text: make(iso, r2) },
  ];
})();

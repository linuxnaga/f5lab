/* ---------- Live state from tmsh show output ----------
 * Reads the status blocks of `tmsh show ltm virtual`, `ltm pool … members`, `ltm node`,
 * `cm failover-status` and `cm sync-status`, as pasted or as found in a qkview. The blocks are
 * recognised by their headers ("Ltm::Pool Member: …"), with or without the "| " that tmsh puts
 * in front of nested blocks, so the file they came from does not matter.
 */
const STATE_HEAD = /^[\s|]*(Ltm::(?:Virtual Server|Pool Member|Pool|Node)|CM::Failover Status|CM::Sync Status|Sys::Failover|Gtm::(?:Wide IP|Pool(?: Member)?)[^:]*)\s*:?\s*(.*?)\s*$/;
const isState = text => /^[\s|]*(Ltm::(Virtual Server|Pool Member|Pool|Node)|CM::(Failover|Sync) Status)\b/m.test(String(text || ''));
const stateBare = n => String(n || '').replace(/^\/[^/]+\//, '').replace(/\s*\(.*\)\s*$/, '').trim();

function readState(text) {
  const S = { vss: new Map(), pools: new Map(), members: new Map(), nodes: new Map(), failover: null, sync: null, count: 0 };
  let cur = null, pool = '';
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/^[\s|]*/, '').replace(/\s+$/, '');
    const h = STATE_HEAD.exec(raw);
    if (h && !/^-+$/.test(line)) {
      const kind = h[1], name = h[2];
      if (kind === 'Ltm::Pool') { pool = name; cur = { kind: 'pool', name, avail: '', state: '', reason: '', conns: null }; S.pools.set(stateBare(name), cur); }
      else if (kind === 'Ltm::Pool Member') {
        // Inside `show ltm pool members` the pool is the block above; `show ltm pool members` on its own names "pool member".
        const m = /^(\S+)\s+(\S+)$/.exec(name), p = m ? m[1] : pool, mem = m ? m[2] : name;
        cur = { kind: 'member', pool: stateBare(p), name: mem, avail: '', state: '', reason: '', conns: null, monitor: '' }; S.members.set(`${stateBare(p)}|${stateBare(mem)}`, cur);
      } else if (kind === 'Ltm::Virtual Server') { cur = { kind: 'vs', name, avail: '', state: '', reason: '', conns: null, dest: '' }; S.vss.set(stateBare(name), cur); }
      else if (kind === 'Ltm::Node') { cur = { kind: 'node', name, avail: '', state: '', reason: '', conns: null }; S.nodes.set(stateBare(name), cur); }
      else if (kind === 'CM::Failover Status' || kind === 'Sys::Failover') { cur = { kind: 'failover', status: '', color: '', summary: '' }; S.failover = cur; }
      else if (kind === 'CM::Sync Status') { cur = { kind: 'sync', status: '', color: '', summary: '' }; S.sync = cur; }
      else cur = null;
      if (cur) S.count++;
      continue;
    }
    if (!cur) continue;
    let m;
    if ((m = /^(Availability|State|Reason|Monitor Status|Monitor|Destination)\s*:\s*(.+)$/.exec(line))) {
      const k = { Availability: 'avail', State: 'state', Reason: 'reason', 'Monitor Status': 'monitorStatus', Monitor: 'monitor', Destination: 'dest' }[m[1]];
      if (k in cur || k === 'monitorStatus') cur[k] = m[2].trim();
    } else if ((m = /^Current Connections\s+(\d+)/.exec(line)) && cur.conns === null && 'conns' in cur) cur.conns = +m[1];
    else if ((cur.kind === 'failover' || cur.kind === 'sync') && (m = /^(Status|Color|Summary)\s+(.+)$/.exec(line))) cur[m[1].toLowerCase()] = m[2].trim();
    else if (cur.kind === 'failover' && (m = /^Failover\s+(active|standby|offline|forced offline)\b/i.exec(line))) cur.status = m[1].toUpperCase();
  }
  const down = x => /^(offline|unavailable)$/i.test(x.avail) || /disabled/i.test(x.state) && /^unknown$/i.test(x.avail);
  S.down = { vss: [...S.vss.values()].filter(down), pools: [...S.pools.values()].filter(down), members: [...S.members.values()].filter(down), nodes: [...S.nodes.values()].filter(down) };
  return S;
}

// The LTM model's ids for what the show output says is down, so the LTM tracer skips them.
function downIds(S, M) {
  const ids = new Set();
  const byBare = (map, n) => { const b = stateBare(n), l = [...map.values()].filter(x => stateBare(x.name) === b || x.name === n); return l.length === 1 ? l[0] : l.find(x => x.name === n) || null; };
  for (const p of S.down.pools) { const x = byBare(M.pools, p.name); if (x) ids.add(x.id); }
  for (const n of S.down.nodes) { const x = byBare(M.nodes, n.name); if (x) ids.add(x.id); }
  for (const m of S.down.members) {
    const p = byBare(M.pools, m.pool); if (!p) continue;
    const mn = stateBare(m.name), mm = p.members.find(x => stateBare(x.key) === mn || `${x.ip}:${x.port}` === mn || `${stateBare(x.node)}:${x.port}` === mn); if (mm) ids.add(mm.id);
  }
  return ids;
}

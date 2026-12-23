/* ---------- Sample: one incident, told by a log and a chat (made up) ---------- */
const FORGE_SAMPLE = {
  log: `2026-12-17T21:02:11 bigip1 notice mcpd[6123]: 01070417:5: AUDIT - user kim - transaction #88102-3 - object 0 - modify { pool { pool_name "/Common/pool_checkout" pool_monitor "/Common/https_health_v2" } }
2026-12-17T21:02:43 bigip1 notice mcpd[6123]: 01070638:5: Pool /Common/pool_checkout member /Common/10.1.20.11:8443 monitor status down. [ /Common/https_health_v2: down; last error: /Common/https_health_v2: Response Code: 404 (Not Found) @2026/12/17 21:02:43.  ]  [ was up for 212hr:14min:3sec ]
2026-12-17T21:02:44 bigip1 notice mcpd[6123]: 01070638:5: Pool /Common/pool_checkout member /Common/10.1.20.12:8443 monitor status down. [ /Common/https_health_v2: down; last error: /Common/https_health_v2: Response Code: 404 (Not Found) @2026/12/17 21:02:44.  ]  [ was up for 212hr:14min:5sec ]
2026-12-17T21:02:44 bigip1 err tmm1[11234]: 01010028:3: No members available for pool /Common/pool_checkout
2026-12-17T21:44:20 bigip1 notice mcpd[6123]: 01070417:5: AUDIT - user kim - transaction #88140-3 - object 0 - modify { pool { pool_name "/Common/pool_checkout" pool_monitor "/Common/https_health" } }
2026-12-17T21:44:26 bigip1 notice mcpd[6123]: 01070727:5: Pool /Common/pool_checkout member /Common/10.1.20.11:8443 monitor status up. [ /Common/https_health: up ]  [ was down for 0hr:41min:43sec ]
2026-12-17T21:44:26 bigip1 err tmm1[11234]: 01010221:3: Pool /Common/pool_checkout now has available members
2026-12-17T21:44:27 bigip1 notice mcpd[6123]: 01070727:5: Pool /Common/pool_checkout member /Common/10.1.20.12:8443 monitor status up. [ /Common/https_health: up ]  [ was down for 0hr:41min:43sec ]
`,
  chat: `2026-12-17
21:15 Support: customers write that checkout shows an error page
21:18 Ana: I see 503 on https://shop.example.com/checkout, looking at the web servers first
21:39 Ana: web servers are fine, they answer 200 on /health
21:41 Kim: I changed the monitor on pool_checkout at 21:02, it asks for /healthz now
21:44 Kim: put the old monitor back
21:46 Support: checkout works again
21:58 Ana: error rate is back to normal, closing
`,
  fill(d) {
    d.title = 'Checkout down after a monitor change'; d.sev = '1'; d.lead = 'Ana'; const at = t => d.events.find(e => e.text.includes(t)), ref = t => d.ev.filter(e => e.text.includes(t)).map(e => e.id);
    for (const e of d.events) e.draft = false; for (const c of d.claims) c.draft = false; for (const e of d.events) if (e.mark === 'fixed') e.mark = ''; at('checkout shows an error').mark = 'found'; at('checkout works again').mark = 'fixed'; at('error rate is back').mark = 'over';
    d.claims = d.claims.filter(c => c.sec !== 'cause'); const c = addC(d, 'cause', 'The new monitor asked for /healthz, a page the checkout servers do not have. They answered 404, so the BIG-IP took every member out of the pool.', [...ref('Response Code: 404').slice(0, 1), ...ref('/healthz now')]); c.draft = false;
    addC(d, 'factor', 'Nothing raised an alarm when the pool ran empty. Support heard it from customers 12 minutes later.', ref('customers write')).draft = false; addC(d, 'well', 'Once the change was known, it was undone in three minutes.', ref('put the old monitor back')).draft = false; addC(d, 'badly', 'The change was not in the incident channel, so the first 20 minutes went to the web servers.', []).draft = false;
    FORGE.addAction(d, 'Alert the on-call engineer when any pool has no available member', 'detect', ref('No members available')); FORGE.addAction(d, 'Try a new monitor on one member before the whole pool, as a step in the change template', 'prevent'); Object.assign(d.actions[0], { owner: 'Ana', due: '2027-01-08' }); d.summary = FORGE.draftSummary(d); d.summaryDraft = true;
    function addC(x, s, t, ids) { const k = FORGE.addClaim(x, s, t, []); k.refs = ids; return k; }
  },
};

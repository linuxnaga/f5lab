/* ---------- Samples ---------- */
const TONGINX_SAMPLES = [
  { name: LTM.SAMPLES[0].name, note: 'web, API and DNS virtual servers', text: LTM.SAMPLES[0].text },
  { name: 'Rules into maps', note: 'redirects, pools by path, an iRule that stays', text: POLICY.POLICY_SAMPLES[0].text.replace('ltm pool /Common/pool_web { }\nltm pool /Common/pool_api { }\nltm pool /Common/pool_static { }\n', ['web', 'api', 'static'].map((n, i) => `ltm pool /Common/pool_${n} {\n    load-balancing-mode least-connections-member\n    members {\n        /Common/10.1.${i}.11:80 {\n            address 10.1.${i}.11\n        }\n        /Common/10.1.${i}.12:80 {\n            address 10.1.${i}.12\n        }\n    }\n    monitor /Common/http\n}\n`).join('')) },
];

/* ---------- Samples ---------- */
// Three snapshots of the LTM viewer's healthy sample, as if saved a month apart.
const driftSnaps = (() => {
  const s1 = LTM.SAMPLES[0].text;
  const s2 = s1
    .replace('        /Common/web3:http {\n            address 10.1.20.13\n        }\n', '')                  // web3 taken out of the pool
    .replace('ltm pool /Common/pool_api {', 'ltm pool /Common/pool_reports {\n    members {\n        /Common/10.1.20.40:8080 {\n            address 10.1.20.40\n        }\n    }\n}\nltm pool /Common/pool_api {')   // a pool nobody uses yet
    .replace('#TMSH-VERSION: 17.1.0', '#TMSH-VERSION: 17.1.0\n# saved 2026-10-03');
  const s3 = s2
    .replace('        /Common/web2:http {\n            address 10.1.20.12\n        }\n', '        /Common/web2:http {\n            address 10.1.20.12\n        }\n        /Common/web4:http {\n            address 10.1.20.14\n        }\n')   // web4 added
    .replace('    monitor /Common/http_web_health\n', '')                                                                // monitor dropped from pool_web
    .replace('# saved 2026-10-03', '# saved 2026-11-04');
  return [{ name: 'bigip_2026-09-01.conf', text: s1 }, { name: 'bigip_2026-10-03.conf', text: s2 }, { name: 'bigip_2026-11-04.conf', text: s3 }];
})();
const DRIFT_SAMPLES = [{ name: 'Three months of one site', note: 'members swapped, a monitor dropped', snaps: driftSnaps }];

// node tools/bench.mjs [virtual servers]  -> how long each tool's model takes on a big generated config
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url), N = +(process.argv[2] || 10000);
const load = (tool, names) => { const { script } = require(`./${tool}/build.js`); return (0, eval)(`(() => { ${script()}\n; return { ${names} }; })()`); };

// A big config: N virtual servers, each with a pool of 3 members, nodes, monitors, profiles, iRules on some, 40 VLANs.
function big(n) {
  let s = '#TMSH-VERSION: 17.1.0\n';
  for (let v = 0; v < 40; v++) s += `net vlan /Common/vlan${v} {\n    interfaces {\n        1.1 {\n            tagged\n        }\n    }\n    tag ${100 + v}\n}\nnet self /Common/self${v} {\n    address 10.${v}.0.5/16\n    vlan /Common/vlan${v}\n}\nnet self /Common/float${v} {\n    address 10.${v}.0.4/16\n    traffic-group /Common/traffic-group-1\n    vlan /Common/vlan${v}\n}\n`;
  s += 'net route /Common/default {\n    gw 10.0.0.1\n    network default\n}\n';
  for (let i = 0; i < n; i++) {
    const a = `${(i >> 8) % 40}.${i & 255}`, p = `/Common/pool_${i}`;
    s += `ltm monitor http /Common/mon_${i} {\n    defaults-from /Common/http\n    interval 5\n    send "GET /health HTTP/1.1\\r\\nHost: app${i}\\r\\n\\r\\n"\n    timeout 16\n}\n`;
    for (let m = 1; m <= 3; m++) s += `ltm node /Common/n_${i}_${m} {\n    address 10.${a}.${m}\n}\n`;
    s += `ltm pool ${p} {\n    members {\n${[1, 2, 3].map(m => `        /Common/n_${i}_${m}:80 {\n            address 10.${a}.${m}\n        }\n`).join('')}    }\n    monitor /Common/mon_${i}\n}\n`;
    if (i % 10 === 0) s += `ltm rule /Common/rule_${i} {\nwhen HTTP_REQUEST {\n    if { [HTTP::uri] starts_with "/api" } { pool ${p} }\n}\n}\n`;
    s += `ltm virtual /Common/vs_${i} {\n    destination /Common/172.${16 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}:443\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool ${p}\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n${i % 10 === 0 ? `    rules {\n        /Common/rule_${i}\n    }\n` : ''}    source-address-translation {\n        type automap\n    }\n}\n`;
  }
  return s;
}
export { big };
if (process.argv[1] && !process.argv[1].endsWith('bench.mjs')) { /* imported */ }
const text = big(N), mb = (text.length / 2 ** 20).toFixed(1);
console.log(`${N} virtual servers, ${mb} MB of config\n`);
const time = (label, f) => { const a = performance.now(); try { f(); } catch (e) { console.log(`${label.padEnd(26)} FAILED ${e.message}`); return; } const ms = performance.now() - a; console.log(`${label.padEnd(26)} ${ms.toFixed(0).padStart(7)} ms${ms > 3000 ? '   <- slow' : ''}`); };
const fs = require('node:fs'), rd = f => fs.readFileSync(new URL(f, import.meta.url), 'utf8');
const L = (0, eval)(`(() => { ${rd('./apm-visualizer/core.js').split('/* ---------- 2.')[0]}${rd('./ltm-viewer/ltm.js')}\n; return { buildModel, trace }; })()`), M = L.buildModel(text);
time('LTM model', () => L.buildModel(text));
time('LTM trace (one)', () => L.trace(M, { src: '198.51.100.7', dst: '172.16.0.5', port: '443', proto: 'tcp' }));
const NETX = load('network-view', 'buildNet'); time('Network view', () => NETX.buildNet(text));
const H = load('health-report', 'healthReport'); time('Health report', () => H.healthReport(text, []));
const S = load('ssl-report', 'sslReport, LTM'); time('SSL report', () => S.sslReport(M));
const I = load('irule-analyzer', 'readRules'); time('iRule analyzer', () => I.readRules(text));
const P = load('path-tracer', 'buildPath, allPaths'); time('Path tracer (all VS)', () => P.allPaths(P.buildPath(text)));
const U = load('upgrade-check', 'readiness'); time('Upgrade readiness', () => U.readiness(text, { target: '17.1.2' }));
const F = load('fix-script', 'buildFixes'); time('Fix commands', () => F.buildFixes(text));
const R = load('handover-report', 'buildHandover, handoverHtml'); time('Handover report', () => R.handoverHtml(R.buildHandover(text), {}));
const SAN = load('sanitizer', 'sanitize'); time('Sanitizer', () => SAN.sanitize([{ name: 'a', text }], { key: 'k' }));
const DF = load('config-diff', 'diffConfigs'); time('Config diff', () => DF.diffConfigs(text, text.replace('vs_7 {', 'vs_7_new {')));
const DR = load('drift-timeline', 'buildDrift'); time('Drift (3 snapshots)', () => DR.buildDrift([{ name: 'a', text, t: 1 }, { name: 'b', text: text.replace('vs_7 {', 'vs_7_new {'), t: 2 }, { name: 'c', text, t: 3 }]));
const AS3 = load('as3-converter', 'convertAs3, LTM'); time('AS3 converter', () => AS3.convertAs3(AS3.LTM.buildModel(text)));

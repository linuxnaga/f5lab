// npm run build:health  ->  public/tools/health-report.html (one self-contained file)
// Bundles the shared tmsh parser and the LTM, network, firewall, GTM, SSL, iRule and WAF analyzers, each in its own scope.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn')
    + wrap('NET', ['../network-view/net.js'], 'buildNet')
    + wrap('AFM', ['../firewall-viewer/fw.js'], 'buildFw')
    + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js'], 'buildModel, SAMPLES')
    + wrap('SSL', ['../ssl-report/ssl.js'], 'sslReport')
    + wrap('IRULE', ['../irule-analyzer/irule.js'], 'readRules')
    + wrap('WAF', ['../waf-viewer/waf.js', '../waf-viewer/samples.js'], 'readPolicy, checks, WAF_SAMPLES')
    + r('../shared/state.js') + r('../shared/state-sample.js') + r('health.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/health-report.html'), h);
}
module.exports = { script };

// npm run build:report  ->  public/tools/handover-report.html (one self-contained file)
// Bundles the models of the LTM, GTM, network, firewall, SSL, iRule and WAF tabs, and the health
// report, upgrade check and path tracer, each in its own scope.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn, trace, portNum')
    + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js'], 'buildModel, SAMPLES')
    + wrap('SSL', ['../ssl-report/ssl.js'], 'sslReport')
    + wrap('IRULE', ['../irule-analyzer/irule.js'], 'readRules')
    + wrap('WAF', ['../waf-viewer/waf.js', '../waf-viewer/samples.js'], 'readPolicy, checks, WAF_SAMPLES')
    + wrap('NET', ['../network-view/net.js'], 'buildNet, lookup')
    + wrap('AFM', ['../firewall-viewer/fw.js', '../firewall-viewer/samples.js'], 'buildFw, flowTest, FW_SAMPLES')
    + r('../shared/state.js') + r('../shared/state-sample.js')
    + wrap('HEALTH', ['../health-report/health.js'], 'healthReport')
    + wrap('UPG', ['../upgrade-check/upgrade.js'], 'readiness')
    + wrap('PATH', ['../path-tracer/path.js'], 'buildPath, allPaths')
    + r('handover.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  const css = /const HANDOVER_CSS = `([\s\S]*?)`;/.exec(r('handover.js'))[1];
  for (const [k, v] of [['/*HANDOVER_CSS*/', css], ['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/handover-report.html'), h);
}
module.exports = { script };

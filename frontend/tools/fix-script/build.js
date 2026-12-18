// npm run build:fix  ->  public/tools/fix-script.html (one self-contained file)
// Uses the LTM, SSL, network and firewall checks, each in its own scope.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn')
    + wrap('SSL', ['../ssl-report/ssl.js'], 'sslReport')
    + wrap('NET', ['../network-view/net.js', '../network-view/samples.js'], 'buildNet, NET_SAMPLES')
    + wrap('AFM', ['../firewall-viewer/fw.js', '../firewall-viewer/samples.js'], 'buildFw, FW_SAMPLES')
    + r('fix.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/fix-script.html'), h);
}
module.exports = { script };

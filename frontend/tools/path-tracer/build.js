// npm run build:path  ->  public/tools/path-tracer.html (one self-contained file)
// Joins the LTM viewer's tracer, the network view's route lookup and the firewall viewer's flow test.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn, trace, portNum')
    + wrap('NET', ['../network-view/net.js'], 'buildNet, lookup')
    + wrap('AFM', ['../firewall-viewer/fw.js'], 'buildFw, flowTest')
    + r('../shared/state.js') + r('../shared/state-sample.js') + r('path.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/path-tracer.html'), h);
}
module.exports = { script };

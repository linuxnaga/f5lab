// npm run build:dns  ->  public/tools/dns-path.html (one self-contained file)
// Joins the GTM viewer's resolver and the LTM viewer's model, each in its own scope, with live state.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, health, portNum, parseIp')
    + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js'], 'buildModel, resolve, SAMPLES')
    + r('../shared/state.js') + r('dns.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/dns-path.html'), h);
}
module.exports = { script };

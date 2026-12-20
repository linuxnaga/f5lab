// npm run build:pcap  ->  public/tools/pcap-viewer.html (one self-contained file)
// The LTM model is only there to put names to addresses when a config is loaded too.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser + wrap('LTM', ['../ltm-viewer/ltm.js'], 'buildModel, parseIp') + r('pcap.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/pcap-viewer.html'), h);
}
module.exports = { script };

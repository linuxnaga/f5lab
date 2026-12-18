// npm run build:ha  ->  public/tools/ha-check.html (one self-contained file)
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  const ltm = `const LTM = (() => {\n${r('../ltm-viewer/ltm.js')}\nreturn { parseIp, words };\n})();\nconst { words } = LTM;\n`;
  return parser + ltm + r('ha.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/ha-check.html'), h);
}
module.exports = { script };

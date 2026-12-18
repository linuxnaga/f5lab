// npm run build:as3  ->  public/tools/as3-converter.html (one self-contained file)
// Uses the shared tmsh parser and the LTM viewer's model (in its own scope) to read the config.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  const ltm = `const LTM = (() => {\n${r('../ltm-viewer/ltm.js')}\n${r('../ltm-viewer/samples.js')}\nreturn { buildModel, SAMPLES, BUILTIN_MON, BUILTIN_PROFILE, words };\n})();\n`;
  return parser + ltm + r('as3.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/as3-converter.html'), h);
}
module.exports = { script };

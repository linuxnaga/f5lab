// npm run build:drift  ->  public/tools/drift-timeline.html (one self-contained file)
// Uses the Config diff model (with the LTM and GTM models it needs), each tool in its own scope.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  const wrap = (name, files) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { buildModel, SAMPLES };\n})();\n`;
  return parser + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js']) + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js']) + r('../config-diff/diff.js') + r('drift.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/drift-timeline.html'), h);
}
module.exports = { script };

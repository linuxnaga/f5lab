// npm run build:diff  ->  public/tools/config-diff.html (one self-contained file)
// Uses the shared tmsh parser plus the LTM and GTM viewers' models, each in its own scope, to compare issues.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  const wrap = (name, files) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { buildModel, SAMPLES };\n})();\n`;
  return parser + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js']) + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js']) + r('diff.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/config-diff.html'), h);
}
module.exports = { script };

// npm run build:upgrade  ->  public/tools/upgrade-check.html (one self-contained file)
// Uses the LTM model, the SSL report and the iRule analyzer, each in its own scope.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words')
    + wrap('SSL', ['../ssl-report/ssl.js'], 'sslReport')
    + wrap('IRULE', ['../irule-analyzer/irule.js'], 'readRules')
    + r('upgrade.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/upgrade-check.html'), h);
}
module.exports = { script };

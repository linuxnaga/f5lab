// npm run build:sanitize  ->  public/tools/sanitizer.html (one self-contained file)
// Uses the shared tmsh parser, and the LTM and network models to check that the sanitized config
// still gives the same results.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  const ltm = `const LTM = (() => {\n${r('../ltm-viewer/ltm.js')}\n${r('../ltm-viewer/samples.js')}\nreturn { buildModel, SAMPLES, words, parseIp, parseCidr, ipIn, BUILTIN_PROFILE, BUILTIN_MON, BUILTIN_PERSIST };\n})();\n`
    + `const LTM_BUILTIN = { profile: new Set(Object.keys(LTM.BUILTIN_PROFILE)), monitor: new Set([...LTM.BUILTIN_MON].map(m => m.replace('/Common/', ''))), persist: new Set(Object.keys(LTM.BUILTIN_PERSIST)) };\n`;
  const net = `const NET = (() => {\n${r('../network-view/net.js')}\nreturn { buildNet };\n})();\n`;
  return parser + ltm + net + r('san.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/sanitizer.html'), h);
}
module.exports = { script };

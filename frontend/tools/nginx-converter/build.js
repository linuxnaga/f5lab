// npm run build:tonginx  ->  public/tools/nginx-converter.html (one self-contained file)
// The LTM model and SSL report, and the iRule reader of the policy converter.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn') + wrap('SSL', ['../ssl-report/ssl.js'], 'sslReport')
    + r('../irule-policy/tcl.js') + wrap('POLICY', ['../irule-policy/samples.js'], 'POLICY_SAMPLES') + r('nginx.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/nginx-converter.html'), h);
}
module.exports = { script };

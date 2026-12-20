// npm run build:search  ->  public/tools/fleet-search.html (one self-contained file)
// Uses the LTM and GTM models, and the fleet view's way of putting files into boxes.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports, prelude = '') => `const ${name} = (() => {\n${prelude}${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, health, SAMPLES, words, parseIp, parseCidr, ipIn, portNum')
    + wrap('GTM', ['../gtm-viewer/gtm.js', '../gtm-viewer/samples.js'], 'buildModel, SAMPLES')
    + wrap('DNS', ['../dns-path/samples.js'], 'DNS_SAMPLES')
    + wrap('HA', ['../ha-check/ha.js', '../ha-check/samples.js'], 'HA_SAMPLES', 'const { words } = LTM;\n')
    + r('../shared/state.js') + r('../shared/state-sample.js')
    + wrap('FLEET', ['../fleet-view/fleet.js', '../fleet-view/samples.js'], 'groupBoxes, FLEET_SAMPLES')
    + r('search.js') + r('samples.js');
}
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/fleet-search.html'), h);
}
module.exports = { script };

// npm run build:failurelab  ->  public/tools/failure-lab.html (one self-contained file)
// Joins the LTM model and its health rules, the GTM resolver, the DNS join, the HA reading and Fleet view's grouping of files.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n), { secrets } = require('../cutoverpilot/build.js');
const script = () => read(f('../apm-visualizer/core.js')).split('/* ---------- 2.')[0] + secrets() + wrap('LTM', [f('../ltm-viewer/ltm.js')], 'buildModel, health, portNum, parseIp, ipIn, words') + wrap('GTM', [f('../gtm-viewer/gtm.js')], 'buildModel, resolve')
  + read(f('../shared/state.js')) + wrap('DNS', [f('../dns-path/dns.js')], 'buildDns') + wrap('HA', [f('../ha-check/ha.js')], 'readUnit').replace('(() => {\n', '(() => {\nconst { words } = LTM;\n') + wrap('BOXES', [f('../fleet-view/fleet.js')], 'groupBoxes') + 'const { groupBoxes } = BOXES;\n'
  + wrap('FAIL', [f('failure.js')], 'world, run, compare, weakPoints, markdown, nameOf, noticed, WORD, fb, cnt, pc, list') + read(f('samples.js'));
const html = () => page(__dirname, script());
if (require.main === module) save('failure-lab.html', html());
module.exports = { script, html };

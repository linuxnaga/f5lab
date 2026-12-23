// npm run build:capacity  ->  public/tools/capacity-lens.html (one self-contained file)
// Uses the shared tmsh parser and the LTM viewer's model for limits, SNAT pools and self IPs.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n), { secrets } = require('../cutoverpilot/build.js');
const script = () => read(f('../apm-visualizer/core.js')).split('/* ---------- 2.')[0] + secrets() + wrap('LTM', [f('../ltm-viewer/ltm.js'), f('../ltm-viewer/samples.js')], 'buildModel, parseIp, ipIn')
  + wrap('CAP', [f('capacity.js')], 'readSnapshots, readTime, readNum, analyze, forecast, trend, peaks, verdict, amount, day, markdown, csv, bareName, cnt, COLLECT, CRON, DAY') + read(f('samples.js'));
const html = () => page(__dirname, script());
if (require.main === module) save('capacity-lens.html', html());
module.exports = { script, html };

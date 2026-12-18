// npm run build:logs  ->  public/tools/log-timeline.html (one self-contained file)
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
let h = r('page.html');
for (const [k, v] of [['/*LOG*/', r('log.js')], ['/*SAMPLES*/', r('samples.js')], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
fs.writeFileSync(path.join(__dirname, '../../public/tools/log-timeline.html'), h);

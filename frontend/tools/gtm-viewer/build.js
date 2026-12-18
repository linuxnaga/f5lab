// npm run build:gtm  ->  public/tools/gtm-viewer.html (one self-contained file)
// The tmsh parser is section 1 of the APM visualizer's core.js, so both tools read configs the same way.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
let h = r('page.html');
for (const [k, v] of [['/*CORE*/', parser], ['/*GTM*/', r('gtm.js')], ['/*SAMPLES*/', r('samples.js')], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
fs.writeFileSync(path.join(__dirname, '../../public/tools/gtm-viewer.html'), h);

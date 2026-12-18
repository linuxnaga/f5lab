// npm run build:apm  ->  public/tools/apm-visualizer.html (one self-contained file)
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
let h = r('page.html');
for (const [k, f] of [['/*CORE*/', 'core.js'], ['/*SAMPLES*/', 'samples.js'], ['/*UI*/', 'ui.js']]) h = h.split(k).join((f === 'ui.js' ? r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') : '') + r(f));
fs.writeFileSync(path.join(__dirname, '../../public/tools/apm-visualizer.html'), h);

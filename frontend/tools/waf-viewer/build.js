// npm run build:waf  ->  public/tools/waf-viewer.html (one self-contained file)
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
let h = r('page.html');
for (const [k, v] of [['/*WAF*/', r('waf.js')], ['/*SAMPLES*/', r('samples.js')], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
fs.writeFileSync(path.join(__dirname, '../../public/tools/waf-viewer.html'), h);

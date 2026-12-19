// npm run build:ask  ->  public/tools/ask-config.html (one self-contained file)
// The Sanitizer's code (with the shared parser and the LTM checks), plus the question page.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const script = () => require('../sanitizer/build.js').script() + r('ask.js');
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/ask-config.html'), h);
}
module.exports = { script };

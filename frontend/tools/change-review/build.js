// npm run build:review  ->  public/tools/change-review.html (one self-contained file)
// Config diff's model and samples, plus the review on top of them.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const script = () => require('../config-diff/build.js').script() + r('review.js') + r('samples.js');
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*SCRIPT*/', script()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('../shared/explain.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/change-review.html'), h);
}
module.exports = { script };

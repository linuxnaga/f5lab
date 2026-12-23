// npm run build:waftuner  ->  public/tools/waf-tuner.html (one self-contained file)
// Violation names come from the WAF policy viewer, secret patterns from BlastBoard.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), { secrets } = require('../cutoverpilot/build.js'), f = n => path.join(__dirname, n);
const script = () => secrets() + wrap('WAF', [f('../waf-viewer/waf.js')], 'VIOL') + 'const { VIOL } = WAF;\n' + wrap('TUNER', [f('tuner.js')], 'readLog, groupsOf, effect, modifications, shape, details, nameOf, cnt, uniq') + read(f('samples.js'));
const html = () => page(__dirname, script());
if (require.main === module) save('waf-tuner.html', html());
module.exports = { script, html };

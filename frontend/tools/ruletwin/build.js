// npm run build:ruletwin  ->  public/tools/ruletwin.html (one self-contained file)
const path = require('path'), { page, wrap, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n);
const script = () => wrap('TWIN', [f('tcl.js'), f('sim.js')], 'Interp, TclError, Unsupported, parse, readInput, runScenario, runTest, commandLines, suggestRequests, toRequest, factsOf, cleanSuite, FACTS, KIND, FIRED') + require('fs').readFileSync(f('samples.js'), 'utf8');
const html = () => page(__dirname, script());
if (require.main === module) save('ruletwin.html', html());
module.exports = { script, html };

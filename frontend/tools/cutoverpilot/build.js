// npm run build:cutover  ->  public/tools/cutoverpilot.html (one self-contained file)
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n);
// Secrets are taken out of pasted output with the same patterns as in BlastBoard.
const secrets = () => { const l = read(f('../blastboard/graph.js')).split('\n').filter(x => /^const (SECRETS|dropSecrets) = /.test(x)); if (l.length !== 2) throw new Error('blastboard/graph.js no longer has SECRETS and dropSecrets on lines of their own'); return `${l.join('\n')}\n`; };
const script = () => secrets() + wrap('PILOT', [f('plan.js')], 'MIN, STATE, newPlan, planOf, addStep, newStep, parseChecks, judge, clock, advice, gaps, wayBack, passedGate, commandsOf, undoOf, planFromCommands, act, again, cleanPlan, planMarkdown, PlanError, dur, hm, full') + read(f('samples.js'));
const html = () => page(__dirname, script(), read(f('../shared/shelf.js')));
if (require.main === module) save('cutoverpilot.html', html());
module.exports = { script, html, secrets };

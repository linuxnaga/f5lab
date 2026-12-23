// npm run build:forge  ->  public/tools/postmortem.html (one self-contained file)
// It reads logs with Log timeline's parser, boards with BlastBoard's and windows with CutoverPilot's.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n), { secrets } = require('../cutoverpilot/build.js');
const script = () => secrets() + wrap('LOGS', [f('../log-timeline/log.js')], 'parseLogs, analyse') + wrap('BB', [f('../blastboard/parse.js'), f('../blastboard/graph.js')], 'cleanBoard, computeStatus, rootCauses, makeMask, parseSnippet, mergeIntoGraph, newBoard') + wrap('PILOT', [f('../cutoverpilot/plan.js')], 'cleanPlan, judge, planOf, act, MIN')
  + wrap('FORGE', [f('forge.js')], 'SECTIONS, MARKS, KINDS, SOURCES, newDoc, addText, addEv, addEvent, addClaim, addAction, review, times, markdown, reportBody, reportHtml, REPORT_CSS, cleanDoc, masked, draftSummary, mark, ForgeError, dur, stampOf, clockOf') + read(f('samples.js'));
const html = () => page(__dirname, script(), read(f('../shared/shelf.js')));
if (require.main === module) save('postmortem.html', html());
module.exports = { script, html };

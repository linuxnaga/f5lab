// npm run build:replay  ->  public/tools/incident-replay.html (one self-contained file)
// Joins the packet capture, log timeline, change review, firewall, iRule and LTM models, each in its
// own scope. player.js and player.css draw a finished replay; they go into the page and, as text,
// into every replay file that is exported.
const fs = require('fs'), path = require('path'), r = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(r).join('\n')}\nreturn { ${exports} };\n})();\n`;
const asText = s => JSON.stringify(s).replace(/</g, '\\u003c').replace(/\u2028|\u2029/g, '');
function script() {
  const parser = r('../apm-visualizer/core.js').split('/* ---------- 2.')[0];
  return parser
    + wrap('LTM', ['../ltm-viewer/ltm.js', '../ltm-viewer/samples.js'], 'buildModel, trace, SAMPLES, words, parseIp, parseCidr, ipIn, portNum, BUILTIN_PROFILE, BUILTIN_MON, BUILTIN_PERSIST')
    + "const LTM_BUILTIN = { profile: new Set(Object.keys(LTM.BUILTIN_PROFILE)), monitor: new Set([...LTM.BUILTIN_MON].map(m => m.replace('/Common/', ''))), persist: new Set(Object.keys(LTM.BUILTIN_PERSIST)) };\n"
    + wrap('AFM', ['../firewall-viewer/fw.js'], 'buildFw, flowTest')
    + wrap('PCAP', ['../pcap-viewer/pcap.js', '../pcap-viewer/samples.js'], 'readPcap, makeCapture, proxied, STATE, ALERT, CAUSES, what, tlsVer, cipherName, flagText')
    + wrap('LOG', ['../log-timeline/log.js'], 'parseLogs')
    + wrap('RULE', ['../irule-policy/tcl.js'], 'readRule, groupsOf, sayActs')
    + wrap('PLAN', ['../config-diff/diff.js', '../change-review/review.js'], 'applyCommands, readConfig, lineDiff')
    + wrap('SAN', ['../sanitizer/san.js'], 'sanitize, residue')
    + wrap('DRIFT', ['../drift-timeline/drift.js'], 'snapshotDate')
    + r('replay.js') + r('export.js') + r('samples.js');
}
const player = () => `const PLAYER_JS = ${asText(r('player.js'))}, PLAYER_CSS = ${asText(r('player.css'))};\n`;
if (require.main === module) {
  let h = r('page.html');
  for (const [k, v] of [['/*PLAYERCSS*/', r('player.css')], ['/*SCRIPT*/', script() + player()], ['/*UI*/', r('../shared/bus.js') + r('../shared/page.js') + r('player.js') + r('ui.js')]]) h = h.split(k).join(v);
  fs.writeFileSync(path.join(__dirname, '../../public/tools/incident-replay.html'), h);
}
module.exports = { script, player };

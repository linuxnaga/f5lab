// npm run build:dojo  ->  public/tools/packet-dojo.html (one self-contained file)
// The captures are made by the packet viewer's sample maker; its reader checks them in the test.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n);
const maker = () => { const s = read(f('../pcap-viewer/samples.js')), a = s.indexOf('function makeCapture('), b = s.indexOf('// Both sides of a proxied connection'); if (a < 0 || b < a) throw new Error('makeCapture has moved'); return s.slice(a, b); };
const script = () => `${maker()}\n${wrap('DOJO', [f('dojo.js')], 'EXERCISES, LEVELS, byId, play, worth, answer, dayNo, dayText, daily, dailyDone, cleanLog, streak, level, next, stats, clock, host, markdown')}`;
const html = () => page(__dirname, script());
if (require.main === module) save('packet-dojo.html', html());
module.exports = { script, html };

// npm run build:cipherlab  ->  public/tools/cipherlab.html (one self-contained file)
// Uses the shared tmsh parser, the LTM viewer's model and the SSL report's reading of profiles and certificates.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n);
const base = () => read(f('../apm-visualizer/core.js')).split('/* ---------- 2.')[0] + wrap('LTM', [f('../ltm-viewer/ltm.js'), f('../ltm-viewer/samples.js')], 'buildModel, SAMPLES, words') + wrap('SSL', [f('../ssl-report/ssl.js')], 'sslReport');
const script = () => base() + wrap('CIPHER', [f('data.js'), f('cipher.js')], 'PROTOS, PNAME, CUTS, NO, clients, suites, expand, expandGroup, readListing, readStats, readProfiles, makeClient, handshake, offered, versions, plan, compare, weak, has13, tail') + read(f('samples.js'));
const html = () => page(__dirname, script());
if (require.main === module) save('cipherlab.html', html());
module.exports = { script, html, base };

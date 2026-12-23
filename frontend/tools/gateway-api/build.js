// npm run build:gwapi  ->  public/tools/gateway-api.html (one self-contained file)
// The LTM model and SSL report, the iRule reader of the policy converter, and the NGINX converter's reading of policies.
const path = require('path'), { page, wrap, read, save } = require('../shared/page-build.js'), f = n => path.join(__dirname, n), { secrets } = require('../cutoverpilot/build.js');
const script = () => read(f('../apm-visualizer/core.js')).split('/* ---------- 2.')[0] + secrets() + wrap('LTM', [f('../ltm-viewer/ltm.js'), f('../ltm-viewer/samples.js')], 'buildModel, SAMPLES, words, parseIp, parseCidr, ipIn') + wrap('SSL', [f('../ssl-report/ssl.js')], 'sslReport')
  + read(f('../irule-policy/tcl.js')) + wrap('NGX', [f('../nginx-converter/nginx.js')], 'policyRules') + wrap('GWAPI', [f('gwapi.js')], 'toGateway, positive, byHost, bigip, gateway, selfCheck, filtersOf, yaml, markdown, NK, cnt') + read(f('samples.js'));
const html = () => page(__dirname, script());
if (require.main === module) save('gateway-api.html', html());
module.exports = { script, html };

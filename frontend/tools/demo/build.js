// npm run build:demo  ->  public/tools/demo.conf, the config the guided tour opens (made up, with planted faults)
const fs = require('fs'), path = require('path');
const load = () => eval(fs.readFileSync(path.join(__dirname, '../ltm-viewer/samples.js'), 'utf8').replace(/^const /gm, 'var ') + '\n;SAMPLES');
const demo = () => load()[1].text;
if (require.main === module) fs.writeFileSync(path.join(__dirname, '../../public/tools/demo.conf'), demo());
module.exports = { demo };

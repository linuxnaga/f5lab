// Puts a tool page together: page.html, base.css plus the tool's own app.css, its engine files and its ui.js in one
// self-contained file. RuleTwin, CutoverPilot, PostmortemForge, CipherLab, WAF Tuner, CVE Matcher, CapacityLens,
// FailureLab, the Gateway API Converter and PacketDojo use it.
const fs = require('fs'), path = require('path'), shared = __dirname, read = f => fs.readFileSync(f, 'utf8');
const wrap = (name, files, exports) => `const ${name} = (() => {\n${files.map(read).join('\n')}\nreturn { ${exports} };\n})();\n`;
function page(dir, script, extra = '') {   // extra: shared code the ui needs besides page.js
  if (/<\/script/i.test(script)) throw new Error(`${dir}: write <\\/script> in the sources, or the page's own script ends there`);
  let h = read(path.join(dir, 'page.html')); const f = n => path.join(shared, n);
  for (const [k, v] of [['/*CSS*/', read(f('base.css')) + read(path.join(dir, 'app.css'))], ['/*SCRIPT*/', script], ['/*UI*/', read(f('bus.js')) + read(f('page.js')) + extra + read(path.join(dir, 'ui.js'))]]) h = h.split(k).join(v);
  return h;
}
const out = name => path.join(shared, '../../public/tools', name);
module.exports = { page, wrap, read, out, save: (name, html) => fs.writeFileSync(out(name), html) };

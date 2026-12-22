// npm run build:blast - puts BlastBoard together, twice: blastboard/index.html is the app on its own, one file that
// opens straight from the disk; public/tools/blastboard.html is the same app as a tab of the F5 Toolkit.
import fs from 'node:fs';
import path from 'node:path';
import { CSP, cdnTags, css, icons } from '../shared/single-file.mjs';

const here = import.meta.dirname, root = path.join(here, '../..'), r = f => fs.readFileSync(path.join(here, f), 'utf8');
export const engine = () => r('samples.js') + r('parse.js') + r('graph.js');
export async function build() {
  const ui = r('ui.js'), shell = r('shell.html').trim(), kinds = [...r('graph.js').matchAll(/: \['[^']+', '([a-z0-9-]+)', \d\]/g)].map(m => m[1]), ICONS = await icons([shell, ui], kinds), style = await css(r('app.css'), [shell, ui]);
  const app = extra => `\n(() => {\n'use strict';\nconst SHELL = document.getElementById('bb-shell').outerHTML, APP_SOURCE = document.currentScript.textContent;\nconst ICONS = ${JSON.stringify(ICONS)};\n${engine()}${ui}${extra}start();\n})();\n`;
  const page = (csp, cdn, extra) => { let h = r('page.html'); for (const [k, v] of [['<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`], ['<!--CDN-->\n', cdn], ['/*CSS*/', style], ['<!--SHELL-->', shell], ['/*APP*/', app(extra)]]) h = h.split(k).join(v); return h; };
  return { alone: page(`${CSP} https://cdn.jsdelivr.net`, cdnTags(), ''), tab: page(CSP, '', r('../shared/bus.js') + r('toolkit.js')) };
}
if (process.argv[1] === import.meta.filename) { const b = await build(); fs.mkdirSync(path.join(root, '../blastboard'), { recursive: true }); fs.writeFileSync(path.join(root, '../blastboard/index.html'), b.alone); fs.writeFileSync(path.join(root, 'public/tools/blastboard.html'), b.tab); console.log('blastboard/index.html', (b.alone.length / 1024).toFixed(0), 'KB'); }

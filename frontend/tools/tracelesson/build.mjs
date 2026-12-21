// npm run build:lesson  ->  ../tracelesson/index.html      the app on its own: one file, opens from the disk
//                           public/tools/tracelesson.html  the same app as a toolkit tab, without the CDN scripts
// The packet readers and the scrubber are ChronoPacket's; the styles and icons are built as for ChronoPacket.
import fs from 'node:fs';
import path from 'node:path';
import { CSP, cdnTags, css, icons } from '../shared/single-file.mjs';
import { pcap } from '../chronopacket/build.mjs';

const here = import.meta.dirname, root = path.join(here, '../..'), r = f => fs.readFileSync(path.join(here, f), 'utf8');
const shell = r('shell.html').trim(), ui = r('ui.js');
export const engine = () => fs.readFileSync(path.join(here, '../chronopacket/engine.js'), 'utf8') + r('samples.js') + r('lesson.js');
export async function build() {
  const ICONS = await icons([shell, ui], ['play', 'pause', 'check', 'x']), style = await css(r('app.css'), [shell, ui]);
  const app = extra => `\n(() => {\n'use strict';\nconst SHELL = document.getElementById('tl-shell').outerHTML, APP_SOURCE = document.currentScript.textContent;\nconst ICONS = ${JSON.stringify(ICONS)};\n${pcap()}${engine()}${ui}${extra}start();\n})();\n`;
  const page = (csp, cdn, extra) => { let h = r('page.html'); for (const [k, v] of [['<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`], ['<!--CDN-->\n', cdn], ['/*CSS*/', style], ['<!--SHELL-->', shell], ['/*APP*/', app(extra)]]) h = h.split(k).join(v); return h; };
  return { alone: page(`${CSP} https://cdn.jsdelivr.net`, cdnTags(), ''), tab: page(CSP, '', r('../shared/bus.js') + r('toolkit.js')) };
}
if (process.argv[1] === import.meta.filename) { const b = await build(); fs.mkdirSync(path.join(root, '../tracelesson'), { recursive: true }); fs.writeFileSync(path.join(root, '../tracelesson/index.html'), b.alone); fs.writeFileSync(path.join(root, 'public/tools/tracelesson.html'), b.tab); console.log('tracelesson/index.html', (b.alone.length / 1024).toFixed(0), 'KB'); }

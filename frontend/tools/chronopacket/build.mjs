// npm run build:replay  ->  ../chronopacket/index.html   the app on its own: one file, opens from the disk
//                           public/tools/chronopacket.html  the same app as a toolkit tab, without the CDN scripts
// Tailwind's styles are compiled from the classes used here and Lucide's icons are copied in, so both files
// look the same with or without a network. The stand-alone file also loads both libraries from their CDN.
import fs from 'node:fs';
import path from 'node:path';
import { CSP, cdnTags, css, icons } from '../shared/single-file.mjs';

const here = import.meta.dirname, root = path.join(here, '../..'), r = f => fs.readFileSync(path.join(here, f), 'utf8');
const shell = r('shell.html').trim(), ui = r('ui.js');
export const engine = () => r('samples.js') + r('engine.js');
export const pcap = () => `const PCAP = (() => {\n${r('../pcap-viewer/pcap.js')}\nreturn { readPcap, flagText, tlsVer, cipherName, ALERT };\n})();\n`;
export async function build() {
  const app = extra => `\n(() => {\n'use strict';\nconst SHELL = document.getElementById('cp-shell').outerHTML, APP_SOURCE = document.currentScript.textContent;\nconst ICONS = ${JSON.stringify(ICONS)};\n${pcap()}${engine()}${ui}${extra}})();\n`, ICONS = await icons([shell, ui], ['play', 'pause', 'chevron-up', 'chevron-down']), style = await css(r('app.css'), [shell, ui]);
  const page = (csp, cdn, extra) => { let h = r('page.html'); for (const [k, v] of [['<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`], ['<!--CDN-->\n', cdn], ['/*CSS*/', style], ['<!--SHELL-->', shell], ['/*APP*/', app(extra)]]) h = h.split(k).join(v); return h; };
  return { alone: page(`${CSP} https://cdn.jsdelivr.net`, cdnTags(), ''), tab: page(CSP, '', r('../shared/bus.js') + r('toolkit.js')) };
}
if (process.argv[1] === import.meta.filename) { const b = await build(); fs.mkdirSync(path.join(root, '../chronopacket'), { recursive: true }); fs.writeFileSync(path.join(root, '../chronopacket/index.html'), b.alone); fs.writeFileSync(path.join(root, 'public/tools/chronopacket.html'), b.tab); console.log('chronopacket/index.html', (b.alone.length / 1024).toFixed(0), 'KB'); }

// npm run build:replay  ->  ../chronopacket/index.html   the app on its own: one file, opens from the disk
//                           public/tools/chronopacket.html  the same app as a toolkit tab, without the CDN scripts
// Tailwind's styles are compiled from the classes used here and Lucide's icons are copied in, so both files
// look the same with or without a network. The stand-alone file also loads both libraries from their CDN.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { compile } from '@tailwindcss/node';
import { Scanner } from '@tailwindcss/oxide';

const here = import.meta.dirname, root = path.join(here, '../..'), r = f => fs.readFileSync(path.join(here, f), 'utf8'), require = createRequire(import.meta.url);
const TAILWIND = ['https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5/dist/index.global.js', 'sha384-t+qLIxS5zM/KF99/doWY+dxTsavdvgayaZt8A9ntLsUjEkiXzYl5M3Ij8zVFPL9j'], LUCIDE = ['https://cdn.jsdelivr.net/npm/lucide@1.94.0/dist/umd/lucide.min.js', 'sha384-79V7K2ABx1XIcmhJL1nqxIhJIS15boHtocvm5iUGC1xZ+f/rBP81SSy2YJm/k6OG'];
const shell = r('shell.html').trim(), ui = r('ui.js');

async function icons() {
  const names = new Set([...(shell + ui).matchAll(/data-lucide="([a-z-]+)"/g)].map(m => m[1])); for (const n of ['play', 'pause', 'chevron-up', 'chevron-down']) names.add(n); names.delete('chevron-');
  const out = {}, dir = path.join(path.dirname(require.resolve('lucide-react/package.json')), 'dist/esm/icons');
  for (const n of [...names].sort()) {
    let f = `${n}.mjs`, d; for (let i = 0; i < 4 && !d; i++) { d = (await import(pathToFileURL(path.join(dir, f)).href)).__iconData; if (!d) f = /from '\.\/([\w-]+\.mjs)'/.exec(fs.readFileSync(path.join(dir, f), 'utf8'))[1]; }   // some names are aliases of another file
    out[n] = d.node.map(([tag, a]) => [tag, Object.fromEntries(Object.entries(a).filter(([k]) => k !== 'key'))]);
  }
  return out;
}
async function css() {
  const c = await compile(`@import "tailwindcss" source(none);\n${r('app.css')}`, { base: root, onDependency() {} }), found = new Scanner({ sources: [] }).scanFiles([{ content: shell, extension: 'html' }, { content: ui, extension: 'js' }]);
  return c.build(found).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\n\s*/g, '\n').replace(/\n{2,}/g, '\n').trim();
}
export const engine = () => r('samples.js') + r('engine.js');
export const pcap = () => `const PCAP = (() => {\n${r('../pcap-viewer/pcap.js')}\nreturn { readPcap, flagText, tlsVer, cipherName, ALERT };\n})();\n`;
export async function build() {
  const app = extra => `\n(() => {\n'use strict';\nconst SHELL = document.getElementById('cp-shell').outerHTML, APP_SOURCE = document.currentScript.textContent;\nconst ICONS = ${JSON.stringify(ICONS)};\n${pcap()}${engine()}${ui}${extra}})();\n`, ICONS = await icons(), style = await css();
  const page = (csp, cdn, extra) => { let h = r('page.html'); for (const [k, v] of [['<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`], ['<!--CDN-->\n', cdn], ['/*CSS*/', style], ['<!--SHELL-->', shell], ['/*APP*/', app(extra)]]) h = h.split(k).join(v); return h; };
  const base = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; script-src 'unsafe-inline'", tag = ([u, sri], on = '') => `<script async src="${u}" integrity="${sri}" crossorigin="anonymous"${on}></script>\n`;
  return { alone: page(`${base} https://cdn.jsdelivr.net`, `<!-- Loaded when there is a network. Without one, the built-in styles and icons below do the same. -->\n${tag(TAILWIND)}${tag(LUCIDE)}`, ''), tab: page(base, '', r('../shared/bus.js') + r('toolkit.js')) };
}
if (process.argv[1] === import.meta.filename) { const b = await build(); fs.mkdirSync(path.join(root, '../chronopacket'), { recursive: true }); fs.writeFileSync(path.join(root, '../chronopacket/index.html'), b.alone); fs.writeFileSync(path.join(root, 'public/tools/chronopacket.html'), b.tab); console.log('chronopacket/index.html', (b.alone.length / 1024).toFixed(0), 'KB'); }

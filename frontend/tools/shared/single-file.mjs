// What ChronoPacket and TraceLesson share when they are built into one HTML file: Tailwind's styles compiled
// from the classes a page uses, Lucide's icons copied in, and the pinned CDN scripts with their checksums.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { compile } from '@tailwindcss/node';
import { Scanner } from '@tailwindcss/oxide';

const require = createRequire(import.meta.url), root = path.join(import.meta.dirname, '../..');
export const CDN = { tailwind: ['https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5/dist/index.global.js', 'sha384-t+qLIxS5zM/KF99/doWY+dxTsavdvgayaZt8A9ntLsUjEkiXzYl5M3Ij8zVFPL9j'], lucide: ['https://cdn.jsdelivr.net/npm/lucide@1.94.0/dist/umd/lucide.min.js', 'sha384-79V7K2ABx1XIcmhJL1nqxIhJIS15boHtocvm5iUGC1xZ+f/rBP81SSy2YJm/k6OG'] };
export const CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; script-src 'unsafe-inline'";
export const cdnTags = () => `<!-- Loaded when there is a network. Without one, the built-in styles and icons below do the same. -->\n${Object.values(CDN).map(([u, sri]) => `<script async src="${u}" integrity="${sri}" crossorigin="anonymous"></script>\n`).join('')}`;
// Every data-lucide="name" in the sources, plus any extra names the code builds at run time.
export async function icons(sources, extra = []) {
  const names = new Set([...sources.join('\n').matchAll(/data-lucide="([a-z][a-z0-9-]*)"/g)].map(m => m[1]).filter(n => !n.endsWith('-')).concat(extra)), out = {}, dir = path.join(path.dirname(require.resolve('lucide-react/package.json')), 'dist/esm/icons');
  for (const n of [...names].sort()) {
    let f = `${n}.mjs`, d; for (let i = 0; i < 4 && !d; i++) { d = (await import(pathToFileURL(path.join(dir, f)).href)).__iconData; if (!d) f = /from '\.\/([\w-]+\.mjs)'/.exec(fs.readFileSync(path.join(dir, f), 'utf8'))[1]; }   // some names are aliases of another file
    out[n] = d.node.map(([tag, a]) => [tag, Object.fromEntries(Object.entries(a).filter(([k]) => k !== 'key'))]);
  }
  return out;
}
export async function css(appCss, sources) {
  const c = await compile(`@import "tailwindcss" source(none);\n${appCss}`, { base: root, onDependency() {} }), found = new Scanner({ sources: [] }).scanFiles(sources.map(content => ({ content, extension: 'html' })));
  return c.build(found).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\n\s*/g, '\n').replace(/\n{2,}/g, '\n').trim();
}

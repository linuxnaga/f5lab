// npm run build:offline -> out/f5-toolkit-offline/ and out/f5-toolkit-offline.zip
// A static copy of the whole toolkit for networks with no internet access. Every tool already
// runs in the browser; this copy only needs a plain web server, such as Python's.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..'), out = path.join(root, 'out'), dir = path.join(out, 'f5-toolkit-offline');
// npm run pages:build -> out/pages: the same copy for GitHub Pages, under F5_BASE_PATH, with no zip.
const pages = process.argv.includes('--pages'), base = process.env.F5_BASE_PATH || '/f5lab';
const run = (cmd, args, env = {}) => execFileSync(cmd, args, { cwd: root, stdio: 'inherit', env: { ...process.env, ...env } });

run('node', ['tools/run-all.mjs', 'build']);                                    // fresh tool pages
fs.rmSync(path.join(root, '.next-offline'), { recursive: true, force: true });
run('npx', ['next', 'build'], { F5_OFFLINE: '1', ...(pages ? { F5_DEMO: '1', F5_BASE_PATH: base } : { F5_DEMO: '', F5_BASE_PATH: '' }) });
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
const to = pages ? path.join(out, 'pages') : dir;
fs.cpSync(path.join(root, '.next-offline'), to, { recursive: true, filter: s => !/[/\\](cache|server|types|trace|diagnostics)([/\\]|$)/.test(s.slice(root.length + 14)) });
if (pages) {
  fs.writeFileSync(path.join(to, '.nojekyll'), '');   // GitHub Pages would otherwise leave out _next
  console.log(`The hosted demo is in out/pages, for ${base}/. Nothing was published.`);
  process.exit(0);
}
fs.writeFileSync(path.join(dir, 'README.txt'), `F5 Toolkit, offline copy
========================

Everything runs in your browser. Nothing you open is sent anywhere.

Start a web server in this folder, on this computer only, then open http://127.0.0.1:8080/

  macOS / Linux:  python3 -m http.server 8080 --bind 127.0.0.1
  Windows:        py -m http.server 8080 --bind 127.0.0.1

Any other web server for static files works too. Opening index.html straight from the disk
does not, because browsers do not let the tabs talk to each other from file:// pages.

Each tool also works on its own: open a file in tools/ directly in the browser
(for example tools/ltm-viewer.html). LabForge AI needs its backend and does not work here.
`);
// Zip it where a zip tool exists (macOS, Linux, CI).
try { execFileSync('zip', ['-qr', 'f5-toolkit-offline.zip', 'f5-toolkit-offline'], { cwd: out }); console.log('Wrote out/f5-toolkit-offline.zip'); }
catch { console.log('No zip tool here: the folder is out/f5-toolkit-offline'); }
console.log('This replaced the normal build: run "npm run build" again before "npm start" or the browser tests.');

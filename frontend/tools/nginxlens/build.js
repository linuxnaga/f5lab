// npm run build:nginx  ->  public/tools/nginxlens.html (one self-contained file)
// page.html is the original NginxLens, which loads Tailwind and fonts from CDNs. This inlines
// the compiled CSS and drops the remote links, so the page works offline and sends nothing out.
const fs = require('fs'), os = require('os'), path = require('path'), { execFileSync } = require('child_process');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nginxlens-'));
const input = path.join(tmp, 'in.css'), output = path.join(tmp, 'out.css');
fs.writeFileSync(input, '@tailwind base;@tailwind components;@tailwind utilities;');
// Version 3 on purpose: that is what cdn.tailwindcss.com serves, and the app itself uses version 4.
execFileSync('npx', ['--yes', 'tailwindcss@3.4.19', '-c', path.join(__dirname, 'tailwind.config.js'), '-i', input, '-o', output, '--minify'], { cwd: tmp, stdio: ['ignore', 'ignore', 'inherit'] });
const css = fs.readFileSync(output, 'utf8');
fs.rmSync(tmp, { recursive: true });

let h = fs.readFileSync(path.join(__dirname, 'page.html'), 'utf8');
const swap = (re, to) => { if (!re.test(h)) throw new Error('page.html changed: no match for ' + re); h = h.replace(re, () => to); };
swap(/<meta charset="UTF-8" \/>/i, `<meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'">`);
swap(/\s*<script src="https:\/\/cdn\.tailwindcss\.com"><\/script>/, '');
swap(/(\s*<link [^>]*https:\/\/fonts\.[^>]*>)+/, '');
swap(/<script>\s*tailwind\.config = [\s\S]*?<\/script>/, `<style>${css}</style>`);
// Inside the toolkit the tab already names the tool.
swap(/<\/head>/, `<style>.embed body>header>div:first-child>div:first-child{display:none}</style>
  <script>if (window.self !== window.top) document.documentElement.classList.add('embed')</script>
</head>`);
if (/(src|href)="https?:/.test(h)) throw new Error('A remote resource is still linked');
fs.writeFileSync(path.join(__dirname, '../../public/tools/nginxlens.html'), h);

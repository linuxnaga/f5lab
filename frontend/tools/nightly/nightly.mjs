#!/usr/bin/env node
// A nightly check of saved configs, from the command line:
//   node tools/nightly/nightly.mjs /backups/bigip --state /var/lib/f5/state.json --report /var/lib/f5/report.md
// Reads every .conf, .scf, .txt, .ucs and qkview in the folders, runs the same checks as the Health report and
// the Fleet view, and says only what is new or fixed since the last run. Nothing is sent anywhere.
// Exit codes: 0 nothing new, 2 new errors, 1 something could not be read.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { unpack } from '../../src/lib/archive.ts';

const require = createRequire(import.meta.url);
const { script } = require('../fleet-view/build.js');
// The tools are plain scripts that share one scope, so they are run the way their own tests run them.
const F5 = (0, eval)(`(() => {${script()}\nreturn { buildFleet, groupBoxes, fleetSummary, compareFleet };})()`);

const ARCHIVE = /\.(ucs|qkview|tgz|tar|tar\.gz)$/i, CONFIG = /\.(conf|scf|txt)$/i;
const HELP = `usage: node tools/nightly/nightly.mjs FOLDER_OR_FILE... [options]
  --state FILE     what was found last time (default: f5-nightly-state.json)
  --report FILE    also write a Markdown report
  --cert-days N    warn about certificates that expire within N days (default: 30)
  --all            list every error and warning, not only what is new
  --forget HOST    drop a BIG-IP that is gone for good
  --quiet          print nothing when nothing is new`;

export function options(argv) {
  const o = { paths: [], state: 'f5-nightly-state.json', report: '', certDays: 30, all: false, quiet: false, forget: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => { if (argv[i + 1] === undefined) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--state') o.state = next(); else if (a === '--report') o.report = next(); else if (a === '--cert-days') { o.certDays = Number(next()); if (!(o.certDays >= 0)) throw new Error('--cert-days needs a number'); }
    else if (a === '--all') o.all = true; else if (a === '--quiet') o.quiet = true; else if (a === '--forget') o.forget.push(next()); else if (a === '--help' || a === '-h') o.help = true;
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`); else o.paths.push(a);
  }
  return o;
}
function walk(p, out = [], depth = 0) {
  const s = fs.statSync(p);
  if (s.isFile()) out.push(p);
  else if (s.isDirectory() && depth < 6) for (const e of fs.readdirSync(p, { withFileTypes: true })) if (!e.isSymbolicLink() && !e.name.startsWith('.') && (e.isDirectory() || ARCHIVE.test(e.name) || CONFIG.test(e.name))) walk(path.join(p, e.name), out, depth + 1);
  return out.sort();
}
/* Files -> boxes. Of several archives from one BIG-IP, the newest file counts. */
export async function read(paths) {
  const boxes = [], problems = [], loose = [];
  for (const root of paths) {
    let files; try { files = walk(root); } catch (e) { problems.push(`${root}: ${e.code === 'ENOENT' ? 'not found' : e.message}`); continue; }
    for (const f of files) {
      const at = fs.statSync(f).mtimeMs, name = path.basename(f);
      try {
        if (ARCHIVE.test(f)) { const u = await unpack(new Uint8Array(fs.readFileSync(f)), name); if (!u.files.length) throw new Error('no configuration in this archive'); boxes.push({ name, at, files: u.files }); }
        else { const text = fs.readFileSync(f, 'utf8'); if (text.slice(0, 4000).includes('\0')) throw new Error('not a text file'); loose.push({ dir: path.dirname(f), at, name, text }); }
      } catch (e) { problems.push(`${f}: ${e.message}`); }
    }
  }
  const dirs = new Map(); for (const f of loose) (dirs.get(f.dir) || dirs.set(f.dir, []).get(f.dir)).push(f);
  for (const [dir, l] of dirs) for (const g of F5.groupBoxes(l)) boxes.push({ name: dirs.size > 1 ? `${path.basename(dir)}/${g.name}` : g.name, at: Math.max(...g.files.map(f => f.at)), files: g.files });
  return { boxes, problems };
}
export function check({ boxes, problems }, prev, o, now = Date.now()) {
  let F = F5.buildFleet(boxes, { now });
  // One BIG-IP saved several times: keep the newest.
  const newest = new Map(); for (const b of F.boxes) { const at = boxes.find(x => x.name === b.name).at; if (!newest.has(b.host) || newest.get(b.host).at < at) newest.set(b.host, { at, name: b.name }); }
  if (newest.size < F.boxes.length) F = F5.buildFleet(boxes.filter(x => [...newest.values()].some(n => n.name === x.name)), { now });
  const state = F5.fleetSummary(F, now), C = prev ? F5.compareFleet(prev, F) : null, missing = [];
  // A BIG-IP without a file tonight stays known: a backup that stopped is worth a line every night.
  for (const b of prev ? prev.boxes : []) if (!state.boxes.some(x => x.host === b.host) && !o.forget.includes(b.host)) { const was = { ...b, missing: b.missing || prev.at }; state.boxes.push(was); missing.push(was); }
  const known = C ? C.boxes : [];
  const certs = F.boxes.flatMap(b => b.certs.filter(c => c.vss.length && c.days <= o.certDays).map(c => ({ host: b.host, cn: c.cn, days: c.days, exp: c.exp }))).sort((a, b) => a.days - b.days);
  const fresh = known.flatMap(b => b.fresh.map(f => ({ host: b.host, ...f }))), fixed = known.flatMap(b => b.fixed.map(f => ({ host: b.host, ...f })));
  const added = C ? C.added.map(h => ({ host: h, box: F.boxes.find(b => b.host === h) })) : [];
  const freshErrors = [...fresh, ...(C ? C.fleetFresh : [])].filter(f => f.sev === 'error').length;
  return { F, C, state, first: !prev, missing, certs, fresh, fixed, added, problems, code: problems.length ? 1 : freshErrors ? 2 : 0,
    news: !prev || fresh.length + fixed.length + added.length + missing.length + problems.length + (C ? C.fleetFresh.length + C.fleetFixed.length : 0) > 0 || certs.length > 0 };
}
const day = t => new Date(t).toISOString().slice(0, 10), word = { error: 'Error', warn: 'Warning' };
const md = s => String(s).replace(/([\\`*_|<>])/g, '\\$1');
export function report(R, o, now = Date.now()) {
  const { F } = R, sec = [`# BIG-IP check, ${day(now)}`, `${F.boxes.length} ${F.boxes.length === 1 ? 'BIG-IP' : 'BIG-IPs'}: ${F.totals.errors} errors and ${F.totals.warnings} warnings in all.${R.first ? ' This is the first run, so there is nothing to compare with yet.' : ` Compared with ${day(R.C.at)}.`}`];
  const list = (t, l) => { if (l.length) sec.push(`## ${t}\n\n${l.map(x => `- ${x}`).join('\n')}`); };
  list('Could not be read', R.problems.map(md));
  list('No file tonight', R.missing.map(b => `${md(b.host)}: last seen ${day(b.missing)}. Check its backup${b.missing ? `, or run with --forget ${md(b.host)}` : ''}`));
  if (R.C) {
    list('New', [...R.fresh.map(f => `**${word[f.sev]}** ${md(f.host)}: ${md(f.t)}`), ...R.C.fleetFresh.map(f => `**${word[f.sev]}** across the fleet: ${md(f.t)}`)]);
    list('New BIG-IPs', R.added.map(a => `${md(a.host)}: ${a.box.H.totals.error} errors, ${a.box.H.totals.warn} warnings`));
    list('Fixed', [...R.fixed.map(f => `${md(f.host)}: ${md(f.t)}`), ...R.C.fleetFixed.map(f => `across the fleet: ${md(f.t)}`)]);
    list('Changed versions', R.C.boxes.filter(b => b.versionFrom !== b.versionTo).map(b => `${md(b.host)}: ${md(b.versionFrom || '?')} to ${md(b.versionTo || '?')}`));
    list('Renewed certificates', R.C.boxes.flatMap(b => b.renewed.map(r => `${md(b.host)}: ${md(r.cn)}, now until ${day(r.to)}`)));
  }
  list(`Certificates in use that expire within ${o.certDays} days`, R.certs.map(c => `${md(c.host)}: ${md(c.cn)}, ${c.days < 0 ? `expired ${day(c.exp)}` : `${day(c.exp)} (${c.days} days)`}`));
  if (o.all || R.first) list('Everything open', F.boxes.flatMap(b => b.H.all.filter(f => f.sev !== 'info').map(f => `**${word[f.sev]}** ${md(b.host)}: ${md(f.title)}`)));
  if (!R.news) sec.push('Nothing is new.');
  return sec.join('\n\n') + '\n';
}
export async function main(argv, say = console.log, now = Date.now()) {
  let o; try { o = options(argv); } catch (e) { say(`${e.message}\n${HELP}`); return 1; }
  if (o.help || !o.paths.length) { say(HELP); return o.help ? 0 : 1; }
  let prev = null;
  if (fs.existsSync(o.state)) { try { prev = JSON.parse(fs.readFileSync(o.state, 'utf8')); if (prev.v !== 1 || !Array.isArray(prev.boxes)) throw new Error(); } catch { say(`${o.state} is not a state file of this tool. Move it away to start again.`); return 1; } }
  const R = check(await read(o.paths), prev, o, now), text = report(R, o, now);
  if (!R.F.boxes.length) { say(`No BIG-IP configuration found.${R.problems.length ? `\n${R.problems.join('\n')}` : ''}`); return 1; }
  fs.writeFileSync(o.state + '.new', JSON.stringify(R.state), { mode: 0o600 }); fs.renameSync(o.state + '.new', o.state);
  if (o.report) fs.writeFileSync(o.report, text);
  if (R.news || !o.quiet) say(text);
  return R.code;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = await main(process.argv.slice(2));

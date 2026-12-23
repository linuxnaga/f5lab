/* ---------- Interface ---------- */
const src = $('src'), { amount, day, cnt, verdict, bareName, DAY } = CAP;
let R = null, A = null, conf = '', confName = '', model = null, view = 'fore', restOpen = false;
const numOf = id => { const v = $(id).value.replace(/[,\s_']/g, ''); return /^\d{1,12}(\.\d+)?$/.test(v) ? +v : 0; };
function setConf(t, name) { conf = dropSecrets(t); confName = name || 'config'; model = conf.trim() ? LTM.buildModel(conf) : null; }
function read() {
  R = src.value.trim() ? CAP.readSnapshots(src.value) : null; if (R && !R.count) { A = null; return; }
  A = R ? CAP.analyze(R, model, { mbps: numOf('mbps'), conns: numOf('mconn'), ports: Math.min(65535, numOf('ports')) || 64512 }) : null;
}
/* One line for the peaks, a dashed one for the trend, a band for its range, a line for the limit. */
const W = 460, H = 170, PL = 8, PR = 8, PT = 18, PB = 20;
function plot(i, n) {
  const F = i.F, all = i.pts, t0 = all[0].t, t1 = all[all.length - 1].t, T = F.T, proj = i.limit && T && F.kind !== 'few' && F.kind !== 'reached';
  const end = proj ? Math.min(F.horizon, Math.max(t1 + (t1 - t0) * 0.5, F.kind === 'date' ? Math.min(F.late, F.mid + (F.mid - t0) * 0.25) : F.kind === 'unclear' ? F.early : 0)) : t1, top = Math.max(F.peak, i.limit && (F.use > 0.35 || F.kind === 'date' || F.kind === 'reached') ? i.limit : 0) * 1.08 || 1;
  const x = t => PL + (t - t0) / Math.max(1, end - t0) * (W - PL - PR), y = v => PT + (1 - Math.max(0, Math.min(top, v)) / top) * (H - PT - PB), at = (t, s) => T.y0 + T.top + s * (t - T.t0) / DAY, f = v => v.toFixed(1);
  const line = p => p.map((q, k) => `${k ? 'L' : 'M'}${f(x(q.t))} ${f(y(q.y))}`).join(''), limitIn = i.limit && i.limit <= top;
  const X = [t0, ...(proj ? [t1] : []), end].filter((t, k, a) => !k || x(t) - x(a[k - 1]) > 70);
  const band = proj ? `<path d="M${f(x(t1))} ${f(y(at(t1, T.lo)))}L${f(x(end))} ${f(y(at(end, T.lo)))}L${f(x(end))} ${f(y(at(end, T.hi)))}L${f(x(t1))} ${f(y(at(t1, T.hi)))}Z" fill="#8fa2ff" opacity=".16"/><path d="M${f(x(t1))} ${f(y(at(t1, T.slope)))}L${f(x(end))} ${f(y(at(end, T.slope)))}" stroke="#8fa2ff" stroke-width="2" stroke-dasharray="4 4" fill="none"/>` : '';
  return `<div class="plot" data-plot="${n}"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(`${i.title}: ${amount(all[0].y, i.unit)} on ${day(t0)}, ${amount(all[all.length - 1].y, i.unit)} on ${day(t1)}. ${verdict(i).head}.`)}">
  <path d="M${PL} ${H - PB}H${W - PR}" stroke="#2a303a"/>${F.daily ? `<path d="${line(all)}" fill="none" stroke="#8fa2ff" stroke-width="1" opacity=".35"/>` : ''}${band}<path d="${line(F.pts)}" fill="none" stroke="#8fa2ff" stroke-width="2" stroke-linejoin="round"/>${F.pts.length < 8 ? F.pts.map(p => `<circle cx="${f(x(p.t))}" cy="${f(y(p.y))}" r="4" fill="#8fa2ff" stroke="#11141a" stroke-width="2"/>`).join('') : ''}
  ${limitIn ? `<path d="M${PL} ${f(y(i.limit))}H${W - PR}" stroke="#ff6b81" stroke-width="1.5"/><text class="l" x="${PL}" y="${f(y(i.limit) - 5)}">Limit ${esc(amount(i.limit, i.unit))}</text>` : ''}
  ${X.map((t, k) => `<text x="${f(x(t))}" y="${H - 5}" text-anchor="${k ? t === end ? 'end' : 'middle' : 'start'}">${day(t).replace(/ \d{4}$/, '')}</text>`).join('')}
  <path class="cur" d="" stroke="#a0a9b6" stroke-width="1"/><circle class="pt" r="4" cx="-9" cy="-9" fill="#8fa2ff" stroke="#11141a" stroke-width="2"/></svg><div class="tipb" hidden></div></div>`;
}
const table = i => `<details data-tab="1"><summary>${i.F.daily ? 'Highest value of each day' : 'Values'}</summary><div class="tbl" tabindex="0"><table><tr><th>Time (UTC)</th><th class="n">${i.unit === '%' ? 'Percent' : i.unit === 'bit/s' ? 'Throughput' : 'Connections'}</th></tr>${i.F.pts.map(p => `<tr><td>${new Date(p.t).toISOString().slice(0, 16).replace('T', ' ')}</td><td class="n">${esc(amount(p.y, i.unit))}</td></tr>`).join('')}</table></div></details>`;
function card(i) { const v = verdict(i); return `<li class="card ${v.tone}"><h3>${esc(i.title)}</h3><div class="hd">${esc(v.head)}</div><p>${esc(v.text)}</p>${i.hint ? `<p class="h">${esc(i.hint)}</p>` : ''}${plot(i, A.items.indexOf(i))}${table(i)}</li>`; }
const blank = (h, p) => `<div class="mt"><h2>${h}</h2><p>${p}</p></div>`;
const nothing = () => !src.value.trim() ? blank('See when a limit is reached', `Load <code>tmsh show</code> output taken at several times.<br>The Collect view has a small script that takes a snapshot every hour.${conf ? '<br>The config is loaded; the snapshots are missing.' : ''}`)
  : blank('No snapshot with a time found', 'Each snapshot needs a line with its time in front: the output of <code>date</code>, or the line the script in Collect writes.');
function foreHtml() {
  if (!A) return nothing(); const act = A.items.filter(i => /bad|warn/.test(verdict(i).tone)), rest = A.items.filter(i => !act.includes(i)), t = [...R.boxes.values()].flat().map(s => s.t), dated = A.items.filter(i => i.F.kind === 'date'), hit = A.items.filter(i => i.F.kind === 'reached' && i.kind !== 'addr');
  const first = dated.length ? dated.reduce((a, b) => a.F.mid < b.F.mid ? a : b) : null;
  return `<p class="lead">${hit.length ? `${cnt(hit.length, 'limit')} ${hit.length === 1 ? 'has' : 'have'} been reached. ` : ''}${first ? `Next: ${esc(first.title)}, around ${day(first.F.mid)}.` : A.items.length && A.items.every(i => i.F.kind === 'few') ? 'Not enough snapshots to name a date yet.' : hit.length ? 'Nothing else has a date.' : 'No limit is in sight.'}</p>
  <p class="dim">${cnt(R.count, 'snapshot')}${R.boxes.size > 1 ? ` of ${cnt(R.boxes.size, 'box', 'boxes')}` : ''}, ${day(Math.min(...t))} to ${day(Math.max(...t))}.${model ? '' : ' Load the config as well (bigip.conf and bigip_base.conf): connection limits and SNAT addresses are in there.'}</p>${A.notes.length ? `<ul class="notes">${A.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
  <ul class="cards" style="list-style:none;padding:0">${act.slice(0, 60).map(card).join('')}</ul>${act.length > 60 ? `<p class="dim">${act.length - 60} more are in the CSV file.</p>` : ''}
  ${rest.length ? `<details class="rest" id="rest"${restOpen || !act.length ? ' open' : ''}><summary>${act.length ? `${cnt(rest.length, 'other')} with room to spare or without a limit` : 'All series'}</summary><ul class="cards" style="list-style:none;padding:0">${rest.slice(0, 60).map(card).join('')}</ul></details>` : ''}
  <p class="dim">The dates come from a straight line through the peaks. They know nothing about planned changes, campaigns or holidays. In the charts the bright line joins the highest value of each day, the faint line is every snapshot, the dashed line is the trend and the shaded area its range.</p>`;
}
function growHtml() {
  if (!A) return nothing(); const many = R.boxes.size > 1, pct = g => { const k = g.conns.kind; return k === 'few' ? 'too few snapshots' : k === 'flat' ? 'no clear growth' : `${g.week > 0 ? '+' : ''}${(g.week * 100).toFixed(1)}% a week`; };
  if (!A.growth.length) return blank('No virtual servers in the snapshots', 'Add the output of <code>tmsh show ltm virtual raw</code>.');
  return `<p class="lead">Virtual servers, fastest growing first</p><p class="dim" style="margin-bottom:12px">Traffic and new connections are averages between two snapshots, worked out from the counters. Short bursts are higher.</p><div class="tbl" tabindex="0"><table><tr><th>Virtual server</th>${many ? '<th>Box</th>' : ''}<th>Connections</th><th class="n">Most at once</th><th class="n">Most traffic</th><th class="n">Most new a second</th></tr>${A.growth.slice(0, 500).map(g => `<tr><td class="mono">${esc(bareName(g.name))}</td>${many ? `<td class="mono">${esc(g.host)}</td>` : ''}<td>${g.week > 0 ? `<span class="up">${pct(g)}</span>` : pct(g)}</td><td class="n">${amount(g.conns.peak, '')}</td><td class="n">${g.rate ? amount(g.rate.peak, 'bit/s') : ''}</td><td class="n">${g.neu ? amount(g.neu.peak, '') : ''}</td></tr>`).join('')}</table></div>${A.growth.length > 500 ? `<p class="dim">${A.growth.length - 500} more are not shown.</p>` : ''}`;
}
const collHtml = () => `<div class="steps"><p class="lead">Take a snapshot every hour</p><ol><li>Save this as <code>/shared/capacity/collect.sh</code> on the BIG-IP. It only runs <code>tmsh show</code> commands. Run it once by hand and look at the file it writes.</li></ol><div><button data-act="copy">Copy the script</button> <button data-act="savesh">Save collect.sh</button></div><pre tabindex="0">${esc(CAP.COLLECT)}</pre><ol start="2"><li>Add this line with <code>crontab -e</code>. On a pair, do it on both boxes: snapshots of the standby box are left out here.</li></ol><pre tabindex="0">${esc(CAP.CRON)}</pre><ol start="3"><li>After two weeks, copy <code>/shared/capacity/&lt;hostname&gt;.txt</code> here, together with <code>bigip.conf</code> and <code>bigip_base.conf</code>.</li><li>Remove the crontab line and the folder when you are done.</li></ol><p class="dim">Your own snapshots work too: the same commands with the output of <code>date</code> in front of each round. Use <code>raw</code>, or tmsh shortens the counters and rates cannot be worked out.</p></div>`;
function stat() { $('stat').innerHTML = `${R ? `<p>${cnt(R.count, 'snapshot')} read.</p>` : ''}<p>${conf ? `Config: ${esc(confName)}. <button data-act="noconf" class="link">Remove</button>` : 'No config loaded.'}</p>${R && R.lost ? `<p style="color:var(--warn)">${cnt(R.lost, 'block')} came before the first time and ${R.lost === 1 ? 'was' : 'were'} not read.</p>` : ''}<p class="dim">Nothing you load leaves this page.</p>`; }
const VIEWS = { fore: foreHtml, grow: growHtml, coll: collHtml };
function render() { for (const b of $('views').children) { const on = b.dataset.v === view; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; $(`v_${b.dataset.v}`).hidden = !on; } $(view).innerHTML = VIEWS[view](); stat(); }
const isConf = t => /^(ltm (virtual|pool|node|snatpool|snat-translation)|net self) \S+ \{/m.test(t), sample = () => CAP_SAMPLES.some(s => s.text === src.value);
function take(files) {               // [{ name, text, time }]: configs and snapshots in any order
  const C = files.filter(f => isConf(f.text)), S = files.filter(f => !isConf(f.text)); if (sample()) { src.value = ''; if (!C.length) setConf('', ''); $('mbps').value = ''; }
  if (C.length) setConf(C.map(f => f.text).join('\n'), C.map(f => f.name).join(', ').slice(0, 120));
  const T = S.map(f => { const has = CAP.readSnapshots(f.text).count; return has || !f.time || !/::/.test(f.text) ? f.text : `### CAPACITY ${new Date(f.time).toISOString().slice(0, 19)}Z\n${f.text}`; }); if (T.length) src.value = [src.value, ...T].filter(x => x.trim()).join('\n');
  read(); render(); return { C: C.length, S: S.length };
}
function load(t, name) { if (isConf(t)) { take([{ name: name || 'config', text: t }]); return; } src.value = t; const s = CAP_SAMPLES.find(x => x.text === t); if (s) { setConf(s.conf, 'the sample'); $('mbps').value = s.mbps; } restOpen = false; read(); render(); }
$('samples').innerHTML = CAP_SAMPLES.map((s, i) => `<button data-sample="${i}"><span>${esc(s.name)}</span><small>${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('[data-sample]'); if (b) { load(CAP_SAMPLES[+b.dataset.sample].text); if (innerWidth < 900) PAGE.showCfg(false); } };
$('clear').onclick = () => { src.value = ''; setConf('', ''); read(); render(); src.focus(); };
let deb; const later = () => { clearTimeout(deb); deb = setTimeout(() => { if (isConf(src.value) && !/::/.test(src.value)) { const t = src.value; src.value = ''; setConf(t, 'pasted config'); } read(); render(); }, 400); };
src.addEventListener('input', later); for (const id of ['mbps', 'mconn', 'ports']) $(id).addEventListener('input', later);
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('views').onkeydown = e => { const k = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (!k) return; const v = Object.keys(VIEWS); view = v[(v.indexOf(view) + k + v.length) % v.length]; render(); $(`t_${view}`).focus(); };
addEventListener('click', e => {
  const b = e.target.closest('[data-act]'); if (!b) return; const a = b.dataset.act;
  if (a === 'noconf') { setConf('', ''); read(); render(); } else if (a === 'savesh') save('collect.sh', CAP.COLLECT, 'text/x-shellscript');
  else if (a === 'copy') navigator.clipboard.writeText(CAP.COLLECT).then(() => toast('Copied.'), () => toast('Copying is not allowed here. Use Save instead.'));
});
$('stage').addEventListener('toggle', e => { if (e.target.id === 'rest') restOpen = e.target.open; }, true);
const hover = e => {
  const el = e.target.closest && e.target.closest('.plot'); for (const p of document.querySelectorAll('.plot')) if (p !== el && !p.querySelector('.tipb').hidden) { p.querySelector('.tipb').hidden = true; p.querySelector('.cur').setAttribute('d', ''); p.querySelector('.pt').setAttribute('cx', -9); } if (!el || !A) return;
  const i = A.items[+el.dataset.plot], svg = el.querySelector('svg'), box = svg.getBoundingClientRect(); if (!i || !box.width) return; const path = el.querySelector('svg'), pts = i.F.pts, last = i.pts[i.pts.length - 1].t, t0 = i.pts[0].t;
  const pos = (e.clientX - box.left) / box.width * W, line = path.querySelector('path[stroke-width="2"][stroke-linejoin]').getAttribute('d').match(/[\d.]+ [\d.]+/g).map(s => s.split(' ').map(Number)); let k = 0; for (let j = 1; j < line.length; j++) if (Math.abs(line[j][0] - pos) < Math.abs(line[k][0] - pos)) k = j; if (!pts[k] || last < t0) return;
  el.querySelector('.cur').setAttribute('d', `M${line[k][0]} ${PT}V${H - PB}`); const c = el.querySelector('.pt'); c.setAttribute('cx', line[k][0]); c.setAttribute('cy', line[k][1]); const tip = el.querySelector('.tipb'); tip.hidden = false; tip.innerHTML = `<b>${esc(amount(pts[k].y, i.unit))}</b> ${new Date(pts[k].t).toISOString().slice(0, 16).replace('T', ' ')}`; tip.style.left = `${Math.max(18, Math.min(82, line[k][0] / W * 100))}%`;
};
$('stage').addEventListener('pointermove', hover); $('stage').addEventListener('pointerleave', hover); $('stage').addEventListener('pointerdown', hover);
async function open(fs) { const o = []; for (const f of fs) { if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(`${f.name} is an archive. Open it on the toolkit's Start page.`); continue; } const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; } o.push({ name: f.name, text: t, time: f.lastModified }); } if (o.length) take(o); }
$('file').onchange = e => { const f = [...e.target.files]; e.target.value = ''; open(f); }; PAGE.onDrop(open);
const need = () => { PAGE.closeMenu(); toast('Load some snapshots first.'); };
$('xMd').onclick = () => A ? save('capacity.md', CAP.markdown(A, R), 'text/markdown') : need(); $('xCsv').onclick = () => A ? save('capacity.csv', CAP.csv(A), 'text/csv') : need(); $('xSh').onclick = () => save('collect.sh', CAP.COLLECT, 'text/x-shellscript');
BUS.attach({ tool: 'capacity', kind: 'snapshots', input: src, getText: () => src.value, samples: CAP_SAMPLES.map(s => s.text), accepts: t => isConf(t) && t !== conf, load, loadPair: p => take(p.map(x => ({ name: x.name, text: x.text }))), pairNote: () => 'The config is loaded. Add the snapshots.' });
load(CAP_SAMPLES[0].text);

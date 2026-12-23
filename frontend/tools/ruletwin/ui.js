/* ---------- Interface ---------- */
const src = $('src'), M = TWIN, plural = (n, w) => `${n} ${n === 1 ? w : `${w}s`}`;
const blankReq = () => ({ method: 'GET', url: 'https://www.example.com/', headers: '', body: '', client: '203.0.113.10', wait: '', fresh: false, status: '200', rheaders: '', rbody: '' });
let C = M.readInput(''), setup = { rules: [], vs: '', pool: '', down: '', standins: '' }, reqs = [blankReq()], at = 0, step = 0, tests = [], view = 'run', out = null, results = [], shownRule = '', openTest = -1, moreOpen = false, setupOpen = false;
const cleanReq = q => ({ ...blankReq(), ...q });
const setupFor = v => ({ rules: [...v.rules], vs: v.name, pool: v.pool, vip: v.ip, port: v.port, down: '', standins: '' });

function readConfig() {
  C = M.readInput(src.value); const have = setup.rules.filter(n => C.rules.has(n));
  if (!have.length || setup.vs && !C.virtuals.has(setup.vs)) { const v = [...C.virtuals.values()].find(x => x.rules.some(r => C.rules.has(r))); setup = { ...(v ? setupFor(v) : { rules: [...C.rules.keys()].slice(0, 1), vs: '', pool: '' }), down: setup.down, standins: setup.standins }; } else setup.rules = have;
  if (!C.rules.has(shownRule)) shownRule = setup.rules[0] || '';
}
function compute(all = true) {
  out = setup.rules.length ? M.runScenario(C, setup, reqs) : null; if (at >= reqs.length) at = reqs.length - 1;
  if (all) results = setup.rules.length ? tests.map(t => M.runTest(C, t)) : [];
  const r = cur(); const e = r ? r.steps.findLastIndex(s => s.err) : 0; step = r ? e >= 0 ? e : Math.max(0, r.steps.length - 1) : 0; if (r && r.steps[step]) shownRule = r.steps[step].rule || shownRule;
}
const cur = () => out && (out.results[at] || (out.init.error || out.init.stopped ? { ...out.init, kind: out.init.stopped ? 'stopped' : 'reset' } : null));

/* The left panel's status */
function stat() {
  const n = C.rules.size, bad = [...C.rules.values()].filter(r => r.broken), quiet = [...new Set(setup.rules.flatMap(k => (C.rules.get(k)?.events || []).map(e => e.event)).filter(e => !M.FIRED.has(e)))];
  $('stat').innerHTML = !src.value.trim() ? '<p class="dim">Nothing you load leaves this page.</p>' : `<p>${plural(n, 'iRule')}, ${plural(C.pools.size, 'pool')}, ${plural(C.groups.size, 'data group')}.</p><p class="dim">This is a simulation. Confirm what matters on a BIG-IP before production.</p>${bad.map(r => `<p style="color:var(--warn)">${esc(r.name)} does not load: line ${r.broken.line}, ${esc(r.broken.why)}.</p>`).join('')}${quiet.length ? `<p class="dim">Not run here: ${quiet.map(esc).join(', ')}.</p>` : ''}${C.problems.map(p => `<p style="color:var(--warn)">${esc(p)}</p>`).join('')}${n ? '' : '<p style="color:var(--warn)">No iRule found. Paste text that starts with "when" or "ltm rule".</p>'}`;
}

/* Run */
const opt = (v, t, on) => `<option value="${esc(v)}"${on ? ' selected' : ''}>${esc(t)}</option>`, field = (k, label, v, extra = '') => `<label>${label}<input type="text" data-q="${k}" value="${esc(v)}" spellcheck="false" autocomplete="off" ${extra}></label>`, area = (k, label, v, ph, set) => `<label>${label}<textarea data-${set ? 's' : 'q'}="${k}" spellcheck="false" placeholder="${esc(ph)}">${esc(v)}</textarea></label>`;
function formHtml() {
  const q = reqs[at], vs = [...C.virtuals.values()].filter(v => v.rules.some(r => C.rules.has(r)));
  return `<div class="req"><div class="bar"><div class="seq" role="group" aria-label="Requests">${reqs.map((x, i) => `<button data-req="${i}" aria-pressed="${i === at}"><span class="r"></span>Request ${i + 1}</button>`).join('')}</div><button data-act="next">+ Next request</button>${reqs.length > 1 ? '<button data-act="drop">Remove this one</button>' : ''}<span class="sp"></span><button data-act="save">Save as test</button></div>
  <div class="fl2"><label>Method<select data-q="method">${[...new Set(['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', q.method])].map(m => opt(m, m, m === q.method)).join('')}</select></label>${field('url', 'URL', q.url)}${field('client', 'Client address', q.client)}</div>
  <details id="more"${moreOpen ? ' open' : ''}><summary>Headers, body, timing and the server's answer</summary><div class="g2">${area('headers', 'Request headers', q.headers, 'Cookie: a=1\nUser-Agent: curl/8.5')}${area('body', 'Request body', q.body, '')}<div style="display:grid;gap:8px;align-content:start">${field('wait', 'Seconds since the request before', q.wait, 'inputmode="numeric"')}<label class="ck"><input type="checkbox" data-q="fresh"${q.fresh ? ' checked' : ''}>On a new connection</label></div>${field('status', "Server's status", q.status, 'inputmode="numeric"')}${area('rheaders', "Server's headers", q.rheaders, 'Content-Type: text/html\nServer: Apache')}${area('rbody', "Server's body", q.rbody, '')}</div></details>
  <details id="setup"${setupOpen ? ' open' : ''}><summary>Virtual server and what surrounds it: ${setup.vs ? esc(setup.vs) : plural(setup.rules.length, 'iRule')}${setup.pool ? `, default pool ${esc(setup.pool)}` : ''}${setup.standins.trim() ? ', with stand-ins' : ''}</summary><div class="g2">
    <div style="display:grid;gap:8px;align-content:start">${vs.length ? `<label>Virtual server<select data-set="vs">${opt('', 'None, pick iRules', !setup.vs)}${vs.map(v => opt(v.name, v.name, v.name === setup.vs)).join('')}</select></label>` : ''}<fieldset style="border:0;margin:0;padding:0;max-height:140px;overflow:auto"><legend style="font-size:13px;color:var(--dim);padding:0">iRules, in this order</legend>${[...setup.rules, ...[...C.rules.keys()].filter(k => !setup.rules.includes(k))].slice(0, 200).map(k => `<label class="ck"><input type="checkbox" data-rule="${esc(k)}"${setup.rules.includes(k) ? ' checked' : ''}><span class="mono">${esc(k)}</span></label>`).join('')}</fieldset></div>
    <div style="display:grid;gap:8px;align-content:start"><label>Default pool<input type="text" data-s="pool" value="${esc(setup.pool)}" spellcheck="false"></label><label>Pools or members that are down<input type="text" data-s="down" value="${esc(setup.down)}" placeholder="pool_api 10.1.20.11:80" spellcheck="false"></label></div>
    ${area('standins', 'Stand-ins for commands that need a BIG-IP', setup.standins, 'whereis * country = US\nSSL::cipher version = TLSv1.2', true)}</div></details></div>`;
}
const headLine = r => r.kind === 'server' ? (r.pool ? `Goes to ${r.pool}` : r.member ? `Goes to ${r.member}` : "Goes to the virtual server's own pool") : r.kind === 'redirect' ? `Redirect (${r.status})` : r.kind === 'respond' ? `The iRule answers ${r.status}` : M.KIND[r.kind] || 'Nothing ran';
function outHtml(r) {
  const more = []; if (r.kind === 'redirect') more.push(`<p class="mono">${esc(r.location)}</p>`); if (r.kind === 'server') more.push(`<p>${r.member ? `Member <span class="mono">${esc(r.member)}</span>. ` : ''}The server answered ${r.sent ? esc((out.results[at] === r && reqs[at].status) || 200) : ''}${r.got && String(r.got.status) !== String(reqs[at].status || 200) ? `, and the client gets ${esc(r.got.status)}` : ''}.${r.snat ? ` SNAT: ${esc(r.snat)}.` : ''}</p>`);
  if (r.why) more.push(`<p>${esc(r.why)}</p>`); if (r.error) more.push(`<p><b>Line ${esc(r.error.line)}</b> of ${esc(r.error.rule)}, in ${esc(r.error.event)}: <span class="mono">${esc(r.error.why)}</span></p>`);
  if (r.stopped) more.push(`<p><b>Line ${esc(r.stopped.line)}</b> uses something this page does not simulate: <span class="mono">${esc(r.stopped.what)}</span></p><p class="dim">Give it an answer under "Virtual server and what surrounds it", for example <code>${esc(r.stopped.what.split(' ')[0])} = value</code>, and it runs on.</p>`);
  return `<div class="out ${r.kind}" id="outcome"><h2>${esc(headLine(r))}</h2>${more.join('')}${r.notes.map(n => `<p class="dim">${esc(n)}</p>`).join('')}</div>`;
}
function stepHtml(r) {
  const s = r.steps[step]; if (!s) return `<div class="st"><p class="dim">${r.events.length ? 'No command ran for this request.' : 'Nothing ran.'}</p></div>`;
  const first = s.text.split('\n'), res = s.err ? `<p style="color:#ffb3bf">Error: ${esc(s.err)}</p>` : s.caught ? `<p>catch took the error: <span class="mono">${esc(s.caught)}</span></p>` : s.arm !== undefined ? `<p>${s.arm === null ? 'No pattern matched.' : `Matched <code>${esc(s.arm)}</code>, on to line ${s.went}.`}</p>` : s.test !== undefined ? `<p>${s.went ? `${s.test ? 'True' : 'False'}, on to line ${s.went}.` : s.test ? 'True.' : 'False, nothing to run.'}</p>` : '';
  return `<div class="st"><div class="row"><span class="tag">${esc(s.ev)}</span><span class="dim">${esc(s.rule)}, line ${s.line}</span></div><pre tabindex="0">${esc(first.slice(0, 4).join('\n'))}${first.length > 4 ? '\n…' : ''}</pre>${res}${s.asks.length ? `<dl class="kv">${s.asks.map(([q, a]) => `<dt>[${esc(q)}]</dt><dd>${a === '' ? '<span class="dim">empty</span>' : esc(a)}</dd>`).join('')}</dl>` : ''}${s.sets.length ? `<dl class="kv">${s.sets.slice(0, 20).map(([k, v]) => `<dt>${esc(k)} is now</dt><dd>${v === '' ? '<span class="dim">empty</span>' : esc(v.slice(0, 300))}</dd>`).join('')}</dl>` : ''}</div>`;
}
function msgDiff(a, b) { const A = new Set(a), B = new Set(b); return b.map(x => A.has(x) ? esc(x) : `<ins>+ ${esc(x)}</ins>`).concat(a.filter(x => !B.has(x)).map(x => `<del>- ${esc(x)}</del>`)).reduce((s, x) => s + x + (/^<(ins|del)/.test(x) ? '' : '\n'), ''); }
function wireHtml(r) {
  if (!r.sent && !r.got) return ''; const q = M.toRequest(reqs[at]), lines = (first, H) => [first, ...H.map(h => h.join(': '))], len = q.body && !q.headers.some(h => /^content-length$/i.test(h[0])) ? [['Content-Length', String(new TextEncoder().encode(q.body).length)]] : [];
  const sent = r.sent ? `<h3>What the server receives</h3><pre class="hd" tabindex="0">${msgDiff(lines(`${q.method} ${q.uri}`, [['Host', q.host], ...q.headers, ...len]), lines(`${r.sent.method} ${r.sent.uri}`, r.sent.headers))}</pre>` : '';
  const srv = r.kind === 'server' ? lines(`Status ${q.answer.status || 200}`, q.answer.headers || [['Content-Type', 'text/html'], ['Server', 'Apache']]) : null, got = r.got ? lines(`Status ${r.got.status}`, r.got.headers) : null;
  return sent + (got ? `<h3>What the client receives</h3><pre class="hd" tabindex="0">${srv ? msgDiff(srv, got) : esc(got.join('\n')) + '\n'}${r.got.body ? `\n${esc(r.got.body.slice(0, 2000))}` : ''}</pre>` : '');
}
function covered() { const m = new Map(); for (const run of [out, ...results.map(r => r.run)]) if (run) for (const [k, v] of run.covered) { if (!m.has(k)) m.set(k, new Set()); for (const l of v) m.get(k).add(l); } return m; }
function codeHtml(r) {
  const rule = C.rules.get(shownRule); if (!rule) return ''; const all = M.commandLines(rule), ran = covered().get(shownRule) || new Set(), s = r?.steps[step], now = s && s.rule === shownRule ? s.line : 0, bad = rule.broken?.line || (r?.error?.rule === shownRule ? r.error.line : 0), here = new Set((r?.steps || []).filter(x => x.rule === shownRule).map(x => x.line)), n = [...all].filter(l => ran.has(l)).length;
  return `<div class="key"><span><i style="background:var(--ok)"></i>has run</span><span><i style="background:var(--warn)"></i>never run</span><span class="sp"></span>${setup.rules.length > 1 ? `<label class="dim">iRule <select id="which">${setup.rules.map(k => opt(k, k, k === shownRule)).join('')}</select></label>` : ''}<span>${n} of ${all.size} lines run</span></div><div class="code" id="code" tabindex="0" role="region" aria-label="Source of ${esc(shownRule)}"><ol>${rule.text.replace(/\n+$/, '').split('\n').slice(0, 5000).map((t, i) => { const l = i + 1; return `<li class="${all.has(l) ? ran.has(l) ? 'ran' : 'never' : ''}${l === now ? ' now' : ''}${l === bad ? ' bad' : ''}"${here.has(l) ? ` data-go="${l}"` : ''}><i>${l}</i><span>${esc(t) || ' '}</span></li>`; }).join('')}</ol></div>`;
}
function rightHtml(r) { const n = r.steps.length; return `${outHtml(r)}<div class="stepper"><button data-step="-1" aria-label="Step back">‹</button><input type="range" id="scrub" min="0" max="${Math.max(0, n - 1)}" value="${step}" aria-label="Step"${n < 2 ? ' disabled' : ''}><button data-step="1" aria-label="Step forward">›</button><span class="dim mono" id="stepN">${n ? step + 1 : 0} / ${n}</span></div><div id="stepBox">${stepHtml(r)}</div>${r.logs.length ? `<h3>Log</h3><ul class="logs">${r.logs.slice(0, 100).map(x => `<li class="${/\.(err|crit|alert|emerg)/.test(x.f) ? 'err' : ''}"><span class="dim">${esc(x.f)}</span> ${esc(x.t)}</li>`).join('')}</ul>` : ''}${wireHtml(r)}`; }
function runView() {
  if (!C.rules.size) { $('run').innerHTML = '<div class="mt"><h2>Run an iRule without a BIG-IP</h2><p>Paste an iRule on the left, or start with a sample.<br>Send it requests, step through every command, and keep the ones that matter as tests.</p></div>'; return; }
  $('run').innerHTML = `${formHtml()}<div class="two"><div id="codeBox"></div><div id="right"></div></div>`; paint();
}
function paint() {   // everything the request changes, so that typing keeps its place
  const r = cur(); if (!$('codeBox')) return; const y = $('code') ? $('code').scrollTop : 0; $('codeBox').innerHTML = codeHtml(r); $('code') && ($('code').scrollTop = y); $('right').innerHTML = r ? rightHtml(r) : `<div class="out stopped"><h2>Nothing to run</h2><p>${setup.rules.length ? 'The request before this one stopped the run.' : 'Pick at least one iRule under "Virtual server and what surrounds it".'}</p></div>`;
  document.querySelectorAll('[data-req] .r').forEach((d, i) => { d.className = `r ${out?.results[i]?.kind || ''}`; }); showNow();
}
function showNow() { const b = $('code'), l = b && b.querySelector('.now'); if (l) { const y = l.offsetTop; if (y < b.scrollTop + 20 || y > b.scrollTop + b.clientHeight - 60) b.scrollTop = y - b.clientHeight / 3; } }
function goStep(k) { const r = cur(); if (!r || !r.steps.length) return; step = Math.max(0, Math.min(r.steps.length - 1, k)); shownRule = r.steps[step].rule; const y = $('code')?.scrollTop || 0; $('codeBox').innerHTML = codeHtml(r); if ($('code')) $('code').scrollTop = y; $('stepBox').innerHTML = stepHtml(r); $('scrub').value = step; $('stepN').textContent = `${step + 1} / ${r.steps.length}`; showNow(); }

/* Tests */
const nowExpect = run => run.results.map(r => M.factsOf(r));
function addTest(name, requests, run, set = setup) { tests.push({ name, setup: structuredClone(set), requests: structuredClone(requests), expect: nowExpect(run) }); }
function testsView() {
  const ok = results.filter(r => r.ok).length, names = [...new Set([...setup.rules, ...tests.flatMap(t => t.setup.rules)])].filter(n => C.rules.has(n)), seen = new Map(); for (const r of results) for (const [k, v] of r.run.covered) { if (!seen.has(k)) seen.set(k, new Set()); for (const l of v) seen.get(k).add(l); }
  const gaps = names.map(n => { const all = [...M.commandLines(C.rules.get(n))], miss = all.filter(l => !seen.get(n)?.has(l)); return { n, all: all.length, miss }; });
  $('tests').innerHTML = `<div class="bar" style="margin-bottom:14px"><h2 style="flex:1">${tests.length ? `${ok} of ${plural(tests.length, 'test')} ${ok === 1 ? 'passes' : 'pass'}` : 'No tests yet'}</h2><button data-act="suggest"${C.rules.size ? '' : ' disabled'}>Make tests from the iRule</button>${results.some(r => !r.ok) ? '<button data-act="accept">Accept all new results</button>' : ''}</div>
  ${tests.length ? `<ul class="tests">${tests.map((t, i) => { const r = results[i]; return `<li><div class="row"><span class="v ${r.ok ? '' : 'fail'}">${r.ok ? 'Pass' : 'Fail'}</span><span class="t">${esc(t.name)}</span><button data-open="${i}">Open</button><button data-ren="${i}">Rename</button><button data-del="${i}" aria-label="Delete ${esc(t.name)}">Delete</button></div><p class="dim mono">${t.requests.slice(0, 3).map(q => esc(`${q.method || 'GET'} ${q.url}`)).join('<br>')}${t.requests.length > 3 ? `<br>and ${t.requests.length - 3} more` : ''}</p>${r.ok ? '' : `<ul class="why">${r.fails.slice(0, 8).map(f => `<li>${t.requests.length > 1 ? `Request ${f.i + 1}: ` : ''}${esc(M.FACTS[f.k])} should be <code>${esc(f.want || 'nothing')}</code> but is <code>${esc(f.got || 'nothing')}</code></li>`).join('')}</ul>`}</li>`; }).join('')}</ul>` : '<p class="dim">Set up a request under Run and press "Save as test". The test remembers what happened, and shows a difference as soon as the iRule does something else.</p>'}
  ${tests.length ? `<h3>Lines no test reaches</h3>${gaps.map(g => `<p>${esc(g.n)}: ${g.miss.length ? `${g.all - g.miss.length} of ${g.all} lines reached. Missing: ${g.miss.slice(0, 40).join(', ')}${g.miss.length > 40 ? ', …' : ''}` : 'every line is reached'}.</p>`).join('')}` : ''}`;
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('v_run').hidden = view !== 'run'; $('v_tests').hidden = view !== 'tests';
  const bad = results.filter(r => !r.ok).length; $('t_tests').innerHTML = `Tests${tests.length ? ` <span class="cnt ${bad ? '' : 'z'}">${bad ? `${bad} failing` : tests.length}</span>` : ''}`; stat(); if (view === 'run') runView(); else testsView();
}
const refresh = () => { compute(); render(); };
function loadText(t) { src.value = t; setup = { rules: [], vs: '', pool: '', down: '', standins: '' }; tests = []; reqs = [blankReq()]; at = 0; shownRule = ''; openTest = -1; readConfig(); const v = C.virtuals.get(setup.vs); if (v && !v.tls) reqs[0].url = 'http://www.example.com/'; refresh(); }
function loadSample(i) { const s = TWIN_SAMPLES[i]; loadText(s.source); for (const t of s.tests) { const q = t.requests.map(cleanReq), run = M.runScenario(C, setup, q); addTest(t.name, q, run); if (t.expect) tests[tests.length - 1].expect = structuredClone(t.expect); } reqs = structuredClone(tests[s.open].requests); at = reqs.length - 1; if (s.open === 0) at = 0; marks(i); refresh(); }
const marks = k => { [...$('samples').children].forEach((b, i) => b.setAttribute('aria-pressed', i === k)); };
$('samples').innerHTML = TWIN_SAMPLES.map((s, i) => `<button data-i="${i}" aria-pressed="false">${esc(s.name)}<small>${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('[data-i]'); if (b) loadSample(+b.dataset.i); };
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('clear').onclick = () => { marks(-1); loadText(''); src.focus(); };
let deb; src.addEventListener('input', () => { marks(-1); clearTimeout(deb); deb = setTimeout(() => { readConfig(); refresh(); }, 350); });

$('stage').addEventListener('input', e => {
  const d = e.target.dataset, v = e.target.type === 'checkbox' ? e.target.checked : e.target.value; if (e.target.id === 'scrub') { goStep(+v); return; }
  if (d.q) reqs[at][d.q] = v; else if (d.s) setup[d.s] = d.s === 'pool' ? v.trim().replace(/^\/Common\//, '') : v; else return; clearTimeout(deb); deb = setTimeout(() => { compute(false); paint(); }, 200);
});
$('stage').addEventListener('change', e => {
  const d = e.target.dataset; if (e.target.id === 'which') { shownRule = e.target.value; paint(); return; }
  if (d.set === 'vs') { const v = C.virtuals.get(e.target.value); setup = v ? { ...setupFor(v), down: setup.down, standins: setup.standins } : { ...setup, vs: '' }; shownRule = setup.rules[0] || ''; refresh(); }
  else if (d.rule !== undefined) { setup.rules = e.target.checked ? [...setup.rules, d.rule] : setup.rules.filter(x => x !== d.rule); setup.vs = ''; if (!setup.rules.includes(shownRule)) shownRule = setup.rules[0] || ''; refresh(); }
});
$('stage').addEventListener('toggle', e => { if (e.target.id === 'more') moreOpen = e.target.open; if (e.target.id === 'setup') setupOpen = e.target.open; }, true);
$('stage').addEventListener('click', e => {
  const b = e.target.closest('button,[data-go]'); if (!b) return; const d = b.dataset;
  if (d.req !== undefined) { at = +d.req; compute(false); render(); }
  else if (d.step) goStep(step + +d.step); else if (d.go) { const k = cur().steps.findIndex(s => s.rule === shownRule && s.line === +d.go); if (k >= 0) goStep(k); }
  else if (d.act === 'next') { reqs.splice(at + 1, 0, { ...reqs[at], fresh: false }); at++; compute(false); render(); } else if (d.act === 'drop') { reqs.splice(at, 1); at = Math.max(0, at - 1); compute(false); render(); }
  else if (d.act === 'save') { if (!out || !out.results.length) { toast('There is no result to save yet.'); return; } const q = reqs[at], r = cur(), base = `${q.method} ${q.url.replace(/^https?:\/\//, '')}: ${headLine(r).toLowerCase()}`; addTest(base.slice(0, 160), reqs, out); refresh(); toast('Saved as a test. It runs again on every change to the iRule.'); }
  else if (d.act === 'accept') { tests.forEach((t, i) => { if (!results[i].ok) t.expect = nowExpect(results[i].run); }); refresh(); toast('The tests now expect what the iRule does today.'); }
  else if (d.act === 'suggest') { const L = M.suggestRequests(C, setup.rules); let n = 0; for (const q of L) { const rq = [cleanReq(q)], k = JSON.stringify(rq[0]); if (tests.some(t => t.requests.length === 1 && JSON.stringify(cleanReq(t.requests[0])) === k)) continue; const run = M.runScenario(C, setup, rq); if (!run.results.length) continue; addTest(`${q.method} ${q.url.replace(/^https?:\/\//, '')}`, rq, run); n++; } refresh(); toast(n ? `${plural(n, 'test')} added. They record what the iRule does now, so check that it is what you want.` : 'There is nothing new to add.'); }
  else if (d.open !== undefined) { const t = tests[+d.open]; setup = structuredClone(t.setup); setup.rules = setup.rules.filter(x => C.rules.has(x)); reqs = t.requests.map(cleanReq); const f = results[+d.open].fails[0]; at = Math.min(f ? f.i : reqs.length - 1, reqs.length - 1); shownRule = setup.rules[0] || ''; view = 'run'; refresh(); }
  else if (d.del !== undefined) { tests.splice(+d.del, 1); refresh(); }
  else if (d.ren !== undefined) { const s = b.closest('li').querySelector('.t'), i = +d.ren, box = document.createElement('input'); box.type = 'text'; box.value = tests[i].name; box.setAttribute('aria-label', 'Test name'); box.style.flex = '1'; s.replaceWith(box); box.focus(); box.select(); let done = false; const end = keep => { if (done) return; done = true; if (keep && box.value.trim()) tests[i].name = box.value.trim().slice(0, 200); render(); }; box.onblur = () => end(true); box.onkeydown = k => { if (k.key === 'Enter') end(true); if (k.key === 'Escape') end(false); }; }
});

/* Files */
function openText(t, name = '') { t = t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (/^\s*\{\s*"app"/.test(t)) { let s; try { s = M.cleanSuite(JSON.parse(t)); } catch (e) { toast(e instanceof SyntaxError ? 'This file is damaged.' : e.message); return; } loadText(s.source); tests = s.tests; if (tests[0]) { setup = structuredClone(tests[0].setup); setup.rules = setup.rules.filter(x => C.rules.has(x)); shownRule = setup.rules[0] || ''; reqs = tests[0].requests.map(cleanReq); if (!reqs.length) reqs = [blankReq()]; } marks(-1); refresh(); toast(`Opened ${plural(tests.length, 'test')}.`); return; } marks(-1); loadText(t); BUS.loaded(t, name); }
async function take(fs) { const f = fs[0]; if (!f) return; if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, then come back: its config is offered here.` : `${f.name} is an archive. Extract the configs first.`); return; } const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; } openText(t, f.name); }
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; }; PAGE.onDrop(take); $('xOpen').onclick = () => { PAGE.closeMenu(); $('file').click(); };
$('xSuite').onclick = () => { if (!src.value.trim()) { toast('There is no iRule to save yet.'); return; } save('irule-tests.json', JSON.stringify({ app: 'ruletwin', v: 1, source: src.value, tests }, null, 1), 'application/json'); };
$('xMd').onclick = () => { if (!tests.length) { toast('There are no tests yet.'); PAGE.closeMenu(); return; } const c = s => String(s).replace(/[\\|`*_<>]/g, '\\$&').replace(/\n/g, ' '); save('irule-tests.md', `# iRule tests\n\n${results.filter(r => r.ok).length} of ${tests.length} pass. Run in RuleTwin, a simulation: confirm the important ones on a BIG-IP.\n\n| Test | Result | Differences |\n|---|---|---|\n${tests.map((t, i) => `| ${c(t.name)} | ${results[i].ok ? 'Pass' : 'Fail'} | ${results[i].fails.map(f => `${M.FACTS[f.k]}: expected ${c(f.want || 'nothing')}, got ${c(f.got || 'nothing')}`).join('; ')} |`).join('\n')}\n`, 'text/markdown'); };
BUS.attach({ tool: 'ruletwin', kind: 'config', input: src, getText: () => src.value, samples: TWIN_SAMPLES.map(s => s.source), accepts: t => /^ltm rule /m.test(t), load: openText });
loadSample(0);

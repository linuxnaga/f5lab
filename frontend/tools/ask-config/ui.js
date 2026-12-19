/* ---------- Interface ---------- */
const src = $('src'), who = { openai: 'OpenAI', gemini: 'Gemini', claude: 'Claude', ollama: 'Ollama, on your own machines' };
let name = '', status = null, sanitizer = null, ready = null, turns = [], busy = false;
const EXAMPLES = ['Why would this virtual server be down?', 'What happens to a request, step by step?', 'What should I check before I add a pool member?'];

function state() {
  const P = $('state');
  if (!status) P.innerHTML = '<p class="dim">Looking for your LabForge backend…</p>';
  else if (!status.reachable) P.innerHTML = '<div class="note"><b>There is no LabForge backend.</b><p>You can see what would be sent, but questions need the backend and an AI provider. Every other tab works without them.</p></div>';
  else if (!status.enabled || !status.provider) P.innerHTML = `<div class="note"><b>Questions are switched off.</b><p>Nothing leaves the toolkit unless you switch this on: set <span class="mono">LABFORGE_ASK_CONFIG=true</span>${status.provider ? '' : ' and an AI provider'} in the backend's settings and restart it. With Ollama, nothing leaves your own machines.</p></div>`;
  else P.innerHTML = `<p class="dim">Questions are answered by <b>${esc(who[status.provider] || status.provider)}</b>. Names, addresses and secrets are replaced first, and you see everything before it is sent.</p>`;
  $('send').disabled = !ready || busy || !status || !status.enabled || !status.provider || ready.tooLong;
}
function fillVs() {
  const l = virtualsOf(src.value), was = $('vs').value;
  $('vs').innerHTML = l.map(v => `<option value="${esc(v)}">${esc(bareOf(v))}</option>`).join('') + `<option value="">${l.length ? 'The whole config' : 'The whole config (no virtual servers found)'}</option>`;
  if (l.includes(was)) $('vs').value = was;
  $('stat').innerHTML = src.value.trim() ? `<p>${l.length} virtual server${l.length === 1 ? '' : 's'}.</p>` : '<p class="dim">Load a config first.</p>';
}
function hide() { ready = null; $('pre').hidden = true; state(); }
function preview() {
  const q = $('question').value.trim();
  if (!src.value.trim()) { toast('Load a config first.'); return; }
  if (q.length < 5) { toast('Write a question first.'); $('question').focus(); return; }
  // A question that names one virtual server is about that one.
  const named = virtualsOf(src.value).filter(v => new RegExp(`(?<![\\w.-])${reEsc(bareOf(v))}(?![\\w-])`).test(q));
  if (named.length === 1 && $('vs').value) $('vs').value = named[0];
  ready = prepare(src.value, $('vs').value, q, sanitizer); sanitizer = ready.S;
  const c = ready.replaced;
  $('pre').hidden = false;
  $('sent').textContent = `QUESTION\n${ready.question}\n\nCHECKS\n${ready.findings || '(none)'}\n\nCONFIG\n${ready.config}`;
  $('what').innerHTML = `<b>${ready.objects}</b> objects, ${Math.ceil(ready.size / 1000)} KB. Replaced: ${c.name} names, ${c.ip} addresses, ${c.domain} domains, ${c.secret} secrets. Read it before you send it: policy rule names and text inside iRules can still hold words of your own.`
    + (ready.tooLong ? ' <span style="color:var(--err)">That is too much for one question. Pick one virtual server.</span>' : '') + (ready.left.length ? `<br><span style="color:var(--warn)">Look at ${ready.left.slice(0, 4).map(x => `line ${x.line} of the ${esc(x.file)}: ${esc(x.title)}`).join('; ')}.</span>` : '');
  state(); $('sent').scrollTop = 0; $('pre').scrollIntoView({ block: 'nearest' });
}
function talk() {
  $('talk').innerHTML = turns.map(t => `<article><p class="q">${esc(t.asked)}</p>${t.error ? `<p style="color:var(--err)">${esc(t.error)}</p>` : t.answer === undefined ? '<p class="dim">Waiting for the answer…</p>' : `<div class="an">${esc(t.answer)}</div>`
    + (t.evidence.length ? `<h4>Where that is in the config</h4><ul>${t.evidence.map(x => `<li class="mono">${esc(x)}</li>`).join('')}</ul>` : '') + (t.commands.length ? `<h4>Commands to check it (they change nothing)</h4><pre tabindex="0">${esc(t.commands.join('\n'))}</pre>` : '')
    + (t.unsure ? `<p class="dim"><b>Not certain:</b> ${esc(t.unsure)}</p>` : '')}</article>`).join('') + (turns.some(t => t.answer !== undefined) ? '<p class="dim">An AI wrote this from the config alone. It cannot see live state, and it can be wrong: check before you change anything.</p>' : '');
}
async function send() {
  if (!ready || busy) return;
  const t = { asked: $('question').value.trim(), sent: ready.question }, S = ready.S, real = x => restore(x, S); turns.push(t); busy = true; $('pre').hidden = true; talk(); state();
  try {
    const a = await BUS.ask({ question: ready.question, config: ready.config, findings: ready.findings, history: turns.slice(0, -1).filter(x => x.raw).slice(-6).map(x => ({ question: x.sent, answer: x.raw })) });
    Object.assign(t, { raw: a.answer, answer: real(a.answer), evidence: (a.evidence || []).map(real), commands: (a.commands || []).map(real), unsure: real(a.unsure || '') });
    $('question').value = '';
  } catch (e) { t.error = e.message; }
  busy = false; ready = null; talk(); state(); $('talk').lastElementChild.scrollIntoView({ block: 'nearest' });
}
function setText(t, n) { src.value = t; name = n || ''; sanitizer = null; turns = []; talk(); hide(); fillVs(); }
let deb; src.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { sanitizer = null; turns = []; talk(); hide(); fillVs(); }, 400); });
$('vs').onchange = hide; $('question').oninput = () => { if (ready) hide(); };
$('show').onclick = preview; $('send').onclick = send; $('back').onclick = hide;
$('ex').innerHTML = EXAMPLES.map(x => `<button data-q="${esc(x)}">${esc(x)}</button>`).join(''); $('ex').onclick = e => { const b = e.target.closest('[data-q]'); if (b) { $('question').value = b.dataset.q; hide(); $('question').focus(); } };
$('clear').onclick = () => { setText('', ''); for (const x of $('samples').children) x.setAttribute('aria-pressed', false); src.focus(); };
async function take(fs) {
  const f = fs[0]; if (!f) return;
  if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast('This is an archive. Drop it on the Start page; its config is then offered here.'); return; }
  const l = await Promise.all(fs.map(x => x.text())); for (const x of $('samples').children) x.setAttribute('aria-pressed', false); setText(l.join('\n').replace(/\r\n?/g, '\n'), fs.map(x => x.name).join(', ')); BUS.loaded(src.value, name);
}
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; }; PAGE.onDrop(take);
$('samples').innerHTML = `<button data-s="1"><span>${esc(LTM.SAMPLES[1].name)}</span><small>Sample: ${esc(LTM.SAMPLES[1].note)}</small></button>`;
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; b.setAttribute('aria-pressed', true); setText(LTM.SAMPLES[1].text, 'sample'); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click(); state();
BUS.attach({ tool: 'ask', kind: 'config', input: src, getText: () => src.value, samples: [LTM.SAMPLES[1].text], accepts: t => /^(ltm|net) /m.test(t), load: (t, n) => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); setText(t, n); } });
// This page can be ready before the toolkit around it listens, so it asks again until there is an answer.
(function look(tries) {
  BUS.ask({ status: true }).then(s => { status = s; state(); }, () => { status = { reachable: false }; state(); });
  if (tries) setTimeout(() => { if (!status) look(tries - 1); }, 700);
})(15);

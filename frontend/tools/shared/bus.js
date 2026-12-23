/* ---------- Toolkit bus ----------
 * Lets the tools in the F5 Toolkit shell hand configs to each other and jump between tabs.
 * Messages go only between this frame and the shell page (same origin, postMessage). Nothing is
 * stored or sent anywhere else. Opened on its own (not in the shell), every call does nothing.
 */
const BUS = (() => {
  const NAMES = { start: 'Start page', lesson: 'TraceLesson', blast: 'BlastBoard', ruletwin: 'RuleTwin', cipherlab: 'CipherLab', waftune: 'WAF Tuner', cve: 'CVE Matcher', capacity: 'CapacityLens', failurelab: 'FailureLab', gwapi: 'Gateway API Converter', dojo: 'PacketDojo', cutover: 'CutoverPilot', forge: 'PostmortemForge', apm: 'APM visualizer', ltm: 'LTM viewer', gtm: 'GTM viewer', net: 'Network view', afm: 'Firewall viewer', path: 'Path tracer', ha: 'HA pair check', upgrade: 'Upgrade readiness', fix: 'Fix commands', sanitize: 'Sanitizer', report: 'Handover report', drift: 'Drift over time', dns: 'DNS end to end', as3view: 'AS3 declaration', fleet: 'Fleet view', search: 'Fleet search', harden: 'Hardening check', pcap: 'Packet capture', replay: 'ChronoPacket', policy: 'iRule to policy', tonginx: 'LTM to NGINX', waf: 'WAF policy', ssl: 'SSL report', health: 'Health report', irule: 'iRule analyzer', diff: 'Config diff', review: 'Change review', ask: 'Ask about a config', as3: 'AS3 converter', logs: 'Log timeline' };
  const embedded = window.parent !== window;
  let me = '', o = null, lastShared = '', box = null, hideT = 0;
  const asked = new Map();
  const post = m => { if (embedded) window.parent.postMessage({ f5tk: 1, ...m }, location.origin); };
  // Cmd/Ctrl-K opens the toolkit's tool switcher, even while a tool has the keyboard.
  if (embedded) addEventListener('keydown', e => { if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') { e.preventDefault(); post({ type: 'palette' }); } });
  // A file of megabytes in a textarea makes the page slow to lay out and impossible to edit, so
  // above 1 MB the box shows the start of it, read-only, and value still gives the whole text.
  const BIG = 1 << 20, SHOWN = 200000;
  function bigText(el) {
    if (!el || el.tagName !== 'TEXTAREA' || el.bigText) return;
    const d = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    let full = null;
    Object.defineProperty(el, 'value', {
      configurable: true,
      get() { return full !== null ? full : d.get.call(el); },
      set(v) {
        v = String(v ?? '');
        if (v.length > BIG) { full = v; d.set.call(el, `${v.slice(0, SHOWN)}\n\n# ... ${(v.length / 2 ** 20).toFixed(1)} MB in all. Only the start is shown here, but the whole file is read. Clear the box to paste again.`); el.readOnly = true; }
        else { full = null; d.set.call(el, v); el.readOnly = false; }
      },
    });
    el.bigText = true;
    if (d.get.call(el).length > BIG) el.value = d.get.call(el);
  }
  const own = () => { const t = o.getText(); return !!t.trim() && !(o.samples || []).includes(t); };
  const escB = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  // A small bar at the top of the tool: a message and some buttons.
  function bar(msg, actions = [], ms = 0) {
    if (!box) {
      box = document.createElement('div'); box.setAttribute('role', 'status');
      box.setAttribute('style', 'position:fixed;top:10px;left:50%;transform:translateX(-50%);z-index:90;max-width:min(680px,calc(100vw - 20px));background:#1d222b;border:1px solid #8fa2ff;border-radius:10px;padding:10px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;box-shadow:0 10px 30px #000b;font:14px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e8ebf0');
      document.body.append(box);
    }
    clearTimeout(hideT);
    box.innerHTML = `<span style="flex:1 1 240px">${escB(msg)}</span>` + [...actions, ['Dismiss', null]].map(([t], i) => `<button data-bus="${i}" style="height:32px;padding:0 12px;border-radius:6px;border:1px solid ${i === 0 && actions.length ? '#8fa2ff' : '#3d4653'};background:${i === 0 && actions.length ? '#2a3350' : '#191d24'};color:#e8ebf0;cursor:pointer;font:inherit">${escB(t)}</button>`).join('');
    box.hidden = false;
    box.onclick = e => { const b = e.target.closest('[data-bus]'); if (!b) return; box.hidden = true; const a = [...actions, ['Dismiss', null]][+b.dataset.bus][1]; if (a) a(); };
    if (ms) hideT = setTimeout(() => { if (box) box.hidden = true; }, ms);
  }
  function receive(m) {
    if (!o.accepts || !o.accepts(m.text) || m.text === o.getText()) return;
    const label = `${m.name || 'The config'} from the ${NAMES[m.from] || 'other tab'}`;
    if (o.custom) { o.custom(m, label, bar); return; }
    if (!own()) { o.load(m.text, m.name || ''); bar(`Showing ${label}.`, [], 4000); return; }
    bar(`${label} can be shown here.`, [['Show it', () => o.load(m.text, m.name || '')]]);
  }
  function focus(f, from) {
    if (!o.focus) return;
    const go = () => setTimeout(() => o.focus(f), 30);
    if (!f.text || f.text === o.getText()) { go(); return; }
    const load = () => { o.load(f.text, f.name || ''); go(); };
    if (!own()) { load(); return; }
    bar(`The ${NAMES[from] || 'other tab'} wants to show ${f.label || 'an object'} from its own config, which is not the one loaded here.`, [['Load that config and show it', load]]);
  }
  addEventListener('message', e => {
    if (!embedded || e.source !== window.parent || e.origin !== location.origin || !e.data || e.data.f5tk !== 1 || !o) return;
    const m = e.data;
    if (m.type === 'ping') post({ type: 'hello', tool: me });
    else if (m.type === 'shared') receive(m);
    else if (m.type === 'answer' && asked.has(m.name)) { const [yes, no] = asked.get(m.name); asked.delete(m.name); if (m.focus && m.focus.error) no(new Error(String(m.focus.error))); else yes(m.focus || {}); }
    else if (m.type === 'load') {
      if (m.pair && o.loadPair) { o.loadPair(m.pair); bar(o.pairNote ? o.pairNote(m.pair) : m.pair.length > 1 ? `Comparing ${m.pair[0].name} with ${m.pair[1].name}.` : `Showing ${m.pair[0] ? m.pair[0].name : 'it'}.`, [], 4000); }
      else if (typeof m.text === 'string' && o.load) { o.load(m.text, m.name || ''); bar(`Opened ${m.name || 'the file'}.`, [], 3500); }
    }
    else if (m.type === 'focus') focus(m.focus || {}, m.from);
  });
  return {
    embedded, names: NAMES, bar,
    // tool, kind, getText(), load(text, name), samples, accepts(text), focus(f), custom(m, label, bar), input (textarea to watch)
    attach(opts) {
      me = opts.tool; o = opts;
      if (!embedded) return;
      bigText(o.input);
      if (o.input) { let t; o.input.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { if (own()) this.loaded(o.input.value, 'pasted config'); }, 1200); }); }
      post({ type: 'hello', tool: me });
    },
    // Share something other than this tool's own input (the AS3 viewer shares the tmsh it writes).
    share(kind, text, name) { if (!embedded || !me || !text) return; post({ type: 'share', tool: me, kind, text, name: name || '' }); },
    // Call when the person loads their own content (a file, or pasted text).
    loaded(text, name) { if (!embedded || !o || !o.kind || !text || !text.trim() || text === lastShared) return; lastShared = text; post({ type: 'share', tool: me, kind: o.kind, text, name: name || '' }); },
    open(tool, f) { if (embedded) post({ type: 'open', tool: me, target: tool, focus: f || {} }); },
    // Load content into another tab and switch to it, as the Start page does: the person asked for
    // exactly this, so it replaces what that tab shows. The config is also shared with every tab.
    // The AI tab has no network of its own: the shell asks the LabForge backend for it, and answers here.
    ask(payload) { return new Promise((yes, no) => { if (!embedded || !me) { no(new Error('Open this page inside the toolkit to ask.')); return; } const id = `${Date.now()}-${Math.random()}`; asked.set(id, [yes, no]); post({ type: 'ask', tool: me, name: id, focus: payload }); }); },
    deliver(tool, p) { if (embedded && p && (p.text || p.pair)) post({ type: 'deliver', tool: me, target: tool, text: p.text, name: p.name || '', pair: p.pair }); },
  };
})();

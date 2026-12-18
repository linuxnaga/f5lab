// npm run test:hub
// Runs the real tools/shared/bus.js in simulated tool frames (one Node sandbox each), wired to the
// real shell hub (src/lib/hub.ts), and checks how the tabs talk to each other.
import assert from 'node:assert';
import fs from 'node:fs';
import vm from 'node:vm';
import { createHub } from '../../src/lib/hub.ts';

const BUS = fs.readFileSync(new URL('./bus.js', import.meta.url), 'utf8');
const ORIGIN = 'http://toolkit.test';
const tick = (ms = 0) => new Promise(r => setTimeout(r, ms));
const settle = async () => { for (let i = 0; i < 6; i++) await tick(); };

function world() {
  const frames = new Map(), opened = [], chip = [];
  const sent = [];
  const w = { listening: true, opened, chip, frames, sent, palette: 0 };
  w.hub = createHub({
    send: (key, m) => { sent.push([key, m.type, m.from]); frames.get(key)?.receive(m); },
    open: k => opened.push(k),
    onShared: s => chip.push(s),
    canOpen: k => ['ltm', 'gtm', 'apm', 'as3', 'diff', 'irule', 'logs', 'waf', 'nginx'].includes(k),
    later: fn => setTimeout(fn, 0),
    onPalette: () => w.palette++,
  });
  // A tool frame: its own sandbox with window, parent, location and a tiny document for the bar.
  w.frame = (key, opts = {}) => {
    const listeners = [], els = [], inputListeners = [], keys = [];
    const parent = { postMessage: (m, origin) => { assert.equal(origin, ORIGIN, 'tools post only to the toolkit origin'); if (w.listening) setTimeout(() => w.hub.receive(key, structuredClone(m)), 0); } };
    const ctx = {
      location: { origin: ORIGIN }, console, setTimeout, clearTimeout,
      addEventListener: (t, f) => { if (t === 'message') listeners.push(f); if (t === 'keydown') keys.push(f); },
      document: { body: { append: el => els.push(el) }, createElement: () => ({ hidden: false, innerHTML: '', onclick: null, setAttribute() {} }) },
    };
    ctx.window = ctx; ctx.window.parent = opts.standalone ? ctx : parent;
    vm.createContext(ctx);
    vm.runInContext(BUS + '\n;this.BUS = BUS;', ctx);
    const t = {
      key, ctx, BUS: ctx.BUS, text: opts.text || '', name: '', loads: [], focuses: [], pairs: [], custom: [],
      input: { value: '', addEventListener: (ev, f) => inputListeners.push(f) },
      receive(m, { origin = ORIGIN, source = parent } = {}) { for (const f of listeners) f({ data: structuredClone(m), origin, source }); },
      bar() { const b = els[0]; return b && !b.hidden ? b : null; },
      barText() { const b = t.bar(); return b ? b.innerHTML.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : ''; },
      click(label) {
        const b = t.bar(); assert(b, `no bar in ${key} to click "${label}"`);
        const btn = [...b.innerHTML.matchAll(/data-bus="(\d+)"[^>]*>([^<]*)</g)].find(x => x[2] === label);
        assert(btn, `no "${label}" button in ${key}: ${t.barText()}`);
        b.onclick({ target: { closest: () => ({ dataset: { bus: btn[1] } }) } });
      },
      key2(e) { let stopped = false; for (const f of keys) f({ ...e, preventDefault: () => { stopped = true; } }); return stopped; },
      typed(text) { t.input.value = text; t.text = text; for (const f of inputListeners) f(); },
    };
    t.attach = (extra = {}) => t.BUS.attach({
      tool: key, kind: 'config', getText: () => t.text, samples: ['SAMPLE ' + key], input: t.input,
      load: (txt, n) => { t.text = txt; t.name = n; t.loads.push(n || '(no name)'); },
      focus: f => t.focuses.push(f), ...extra,
    });
    frames.set(key, t);
    return t;
  };
  return w;
}
const LTM_CFG = 'ltm pool /Common/p1 {\n}\n', GTM_CFG = 'gtm datacenter /Common/dc1 {\n}\n';

let n = 0; const tests = [];
const t = (name, f) => tests.push([name, f]);
t('a remembered config comes back: the chip shows it and tools that say hello get it', async () => {
  const w = world(); w.hub.restore({ kind: 'config', text: LTM_CFG, name: 'bigip.conf', from: 'ltm' });
  assert.equal(w.chip.at(-1).name, 'bigip.conf');
  const g = w.frame('gtm'); g.attach({ accepts: () => true }); await settle();
  assert.deepEqual(g.loads, ['bigip.conf'], 'loaded where the sample was');
  w.hub.restore(null); w.hub.restore({ kind: 'config' }); assert.equal(w.chip.length, 1, 'bad records are ignored');
});
t('one delivery can share a config and send several files (LabForge: config and live state)', async () => {
  const w = world(), h = w.frame('ltm'); h.attach({ loadPair: fs => h.pairs.push(fs.map(f => f.name)) }); const g = w.frame('gtm'); g.attach({ accepts: () => true }); await settle();
  w.hub.deliver('ltm', { text: LTM_CFG, name: 'bigip1 (lab x)', share: true, pair: [{ name: 'bigip1 (lab x)', text: LTM_CFG }, { name: 'tmsh show (lab x)', text: 'Ltm::Pool: p' }] });
  await settle();
  assert.deepEqual(h.pairs, [['bigip1 (lab x)', 'tmsh show (lab x)']], 'the target gets both files');
  assert.equal(w.chip.at(-1).name, 'bigip1 (lab x)'); assert.deepEqual(g.loads, ['bigip1 (lab x)'], 'other tabs are offered the config');
});
t('a tool can load content into another tab, replacing what it shows (the fleet view\'s Open)', async () => {
  const w = world(); w.hub = createHub({ send: (key, m) => w.frames.get(key)?.receive(m), open: k => w.opened.push(k), onShared: s => w.chip.push(s), canOpen: k => ['ltm', 'gtm', 'fleet'].includes(k), later: fn => setTimeout(fn, 0) });
  const fleet = w.frame('fleet'); fleet.attach({ accepts: () => false });
  const ltm = w.frame('ltm'); ltm.attach({ loadPair: fs => ltm.pairs.push(fs.map(f => f.name)) }); await settle();
  ltm.typed('ltm pool /Common/mine {\n}\n');
  fleet.BUS.deliver('ltm', { text: LTM_CFG, name: 'box1', pair: [{ name: 'box1', text: LTM_CFG }, { name: 'tmsh show (box1)', text: 'Ltm::Pool: p' }] }); await settle();
  fleet.BUS.deliver('ltm', { text: GTM_CFG, name: 'box2', pair: [{ name: 'box2', text: GTM_CFG }] }); await settle();
  assert.deepEqual(ltm.pairs, [['box1', 'tmsh show (box1)'], ['box2']], 'each Open loads, even over content already there');
  assert.deepEqual(w.opened, ['ltm', 'ltm']); assert.equal(w.chip.at(-1).name, 'box2'); assert.equal(w.chip.at(-1).from, 'fleet');
  fleet.BUS.deliver('fleet', { text: LTM_CFG }); fleet.BUS.deliver('nowhere', { text: LTM_CFG }); await settle();
  assert.equal(w.opened.length, 2, 'not to itself, and only to tabs that exist');
});
t('Cmd/Ctrl-K inside a tool opens the switcher; other keys do nothing', async () => {
  const w = world(), a = w.frame('ltm'); a.attach(); await settle();
  assert.equal(a.key2({ key: 'k', metaKey: true }), true); assert.equal(a.key2({ key: 'K', ctrlKey: true }), true); assert.equal(a.key2({ key: 'k' }), false); assert.equal(a.key2({ key: 'j', metaKey: true }), false);
  await settle(); assert.equal(w.palette, 2);
  const s = w.frame('gtm', { standalone: true }); assert.equal(s.key2({ key: 'k', metaKey: true }), false, 'a tool opened on its own keeps the key');
});

t('a tool that loaded before the shell listened is found by the ping', async () => {
  const w = world(); w.listening = false;
  const ltm = w.frame('ltm', { text: 'SAMPLE ltm' }); ltm.attach({ accepts: s => /^ltm /m.test(s) });
  await settle(); assert(!w.hub.state.ready.has('ltm'), 'its first hello was lost');
  w.hub.receive('logs', { f5tk: 1, type: 'open', target: 'ltm', focus: { id: 'pool:/Common/p1' } });
  assert.deepEqual(w.opened, ['ltm']); await settle(); assert.deepEqual(ltm.focuses, [], 'held until the tool is ready');
  w.listening = true; w.hub.ping(['ltm']); await settle(); await tick(40);  // bus.js waits 30 ms so the tab can switch first
  assert(w.hub.state.ready.has('ltm')); assert.deepEqual(ltm.focuses.map(f => f.id), ['pool:/Common/p1']);
});
t('a shared config loads where a sample is shown, asks where the person has their own, and skips tools that cannot read it', async () => {
  const w = world();
  const ltm = w.frame('ltm', { text: 'SAMPLE ltm' }); ltm.attach({ accepts: s => /^(ltm|net) /m.test(s) });
  const as3 = w.frame('as3', { text: 'SAMPLE as3' }); as3.attach({ accepts: s => /^ltm /m.test(s) });
  const irule = w.frame('irule', { text: 'my own iRule text' }); irule.attach({ accepts: s => /^ltm /m.test(s) });
  const gtm = w.frame('gtm', { text: 'SAMPLE gtm' }); gtm.attach({ accepts: s => /^gtm /m.test(s) });
  await settle();
  ltm.text = LTM_CFG; ltm.BUS.loaded(LTM_CFG, 'bigip.conf'); await settle();
  assert.equal(w.chip.at(-1).name, 'bigip.conf'); assert.equal(w.chip.at(-1).from, 'ltm');
  assert.deepEqual(as3.loads, ['bigip.conf'], 'sample replaced'); assert(/Showing bigip.conf from the LTM viewer/.test(as3.barText()));
  assert.deepEqual(irule.loads, [], 'own content kept'); assert(/bigip.conf from the LTM viewer can be shown here/.test(irule.barText()));
  irule.click('Show it'); assert.deepEqual(irule.loads, ['bigip.conf']);
  assert.deepEqual(gtm.loads, []); assert.equal(gtm.bar(), null, 'a GTM tool is not offered an LTM config');
  assert.deepEqual(ltm.loads, [], 'the sharer does not get its own config back');
  assert(!w.sent.some(([k, type]) => k === 'ltm' && type === 'shared'), 'the hub does not even send it back');
  assert.equal(w.chip.length, 1, 'loading a shared config does not share it again');
});
t('a tool that opens later gets the latest config, but never its own', async () => {
  const w = world();
  const ltm = w.frame('ltm'); ltm.attach({ accepts: s => /^ltm /m.test(s) }); await settle();
  ltm.text = LTM_CFG; ltm.BUS.loaded(LTM_CFG, 'one.conf'); await settle();
  ltm.text = LTM_CFG + '#2'; ltm.BUS.loaded(LTM_CFG + '#2', 'two.conf'); await settle();
  const as3 = w.frame('as3', { text: 'SAMPLE as3' }); as3.attach({ accepts: s => /^ltm /m.test(s) }); await settle();
  assert.deepEqual(as3.loads, ['two.conf']);
  ltm.BUS.loaded(LTM_CFG + '#2', 'two.conf'); await settle(); assert.equal(w.chip.length, 2, 'sharing the same text twice is ignored');
});
t('jumps: focus, and asking before replacing the target tool\'s own config', async () => {
  const w = world();
  const ltm = w.frame('ltm', { text: 'my own config' }); ltm.attach({ accepts: s => /^ltm /m.test(s) });
  const diff = w.frame('diff'); diff.attach({ accepts: () => false }); await settle();
  diff.BUS.open('ltm', { id: 'pool:/Common/p1', label: 'pool p1' }); await settle(); await tick(40);
  assert.deepEqual(w.opened, ['ltm']); assert.deepEqual(ltm.focuses.map(f => f.id), ['pool:/Common/p1'], 'no config: just focus');
  diff.BUS.open('ltm', { id: 'pool:/Common/p2', text: LTM_CFG, name: 'after.conf', label: 'pool p2' }); await settle();
  assert.equal(ltm.focuses.length, 1, 'waits for the person'); assert(/Config diff wants to show pool p2/.test(ltm.barText()));
  ltm.click('Load that config and show it'); await tick(40);
  assert.deepEqual(ltm.loads, ['after.conf']); assert.deepEqual(ltm.focuses.map(f => f.id), ['pool:/Common/p1', 'pool:/Common/p2']);
  diff.BUS.open('ltm', { id: 'pool:/Common/p3', text: LTM_CFG, name: 'after.conf' }); await tick(40);
  assert.equal(ltm.focuses.at(-1).id, 'pool:/Common/p3', 'same config already loaded: no question');
});
t('Start page delivery opens the file even over the person\'s own content, and shares it', async () => {
  const w = world();
  const ltm = w.frame('ltm', { text: 'my own config' }); ltm.attach({ accepts: s => /^ltm /m.test(s) });
  const as3 = w.frame('as3', { text: 'SAMPLE as3' }); as3.attach({ accepts: s => /^ltm /m.test(s) });
  const diff = w.frame('diff'); diff.attach({ accepts: () => true, custom: (m, label) => diff.custom.push(label), loadPair: p => diff.pairs.push(p.map(x => x.name)) });
  await settle();
  w.hub.deliver('ltm', { text: LTM_CFG, name: 'dropped.conf', share: true }); await settle();
  assert.deepEqual(w.opened, ['ltm']); assert.deepEqual(ltm.loads, ['dropped.conf'], 'the person asked for it on the Start page');
  assert(/Opened dropped.conf/.test(ltm.barText())); assert.equal(w.chip.at(-1).from, 'start');
  assert.deepEqual(as3.loads, ['dropped.conf']); assert.deepEqual(diff.custom, ['dropped.conf from the Start page']);
  w.hub.deliver('diff', { pair: [{ name: 'old.conf', text: 'a' }, { name: 'new.conf', text: 'b' }] }); await settle();
  assert.deepEqual(diff.pairs, [['old.conf', 'new.conf']]);
  const logs = w.frame('logs'); w.hub.deliver('logs', { text: 'Dec 17 10:00:00 b notice x[1]: y', name: 'ltm' }); assert.deepEqual(logs.loads, [], 'not ready yet');
  logs.attach({}); await settle(); assert.deepEqual(logs.loads, ['ltm'], 'delivered once the tool says hello');
  assert.equal(w.chip.at(-1).name, 'dropped.conf', 'logs are not shared');
});
t('safety: wrong origin, wrong sender, foreign messages and unknown targets are ignored', async () => {
  const w = world();
  const ltm = w.frame('ltm', { text: 'SAMPLE ltm' }); ltm.attach({ accepts: () => true }); await settle();
  const msg = { f5tk: 1, type: 'load', text: LTM_CFG, name: 'evil.conf' };
  ltm.receive(msg, { origin: 'https://evil.example' }); ltm.receive(msg, { source: {} }); ltm.receive({ type: 'load', text: 'x' });
  assert.deepEqual(ltm.loads, []);
  w.hub.receive('ltm', { f5tk: 1, type: 'open', target: 'nowhere' }); w.hub.receive('ltm', { f5tk: 1, type: 'share', kind: 'config' }); w.hub.receive('ltm', { type: 'hello' });
  assert.deepEqual(w.opened, []); assert.equal(w.chip.length, 0);
  ltm.receive({ f5tk: 1, type: 'shared', kind: 'config', text: 'SAMPLE ltm', name: 'same', from: 'as3' }); assert.deepEqual(ltm.loads, [], 'the same text is not loaded again');
});
t('clearing the shared config stops it reaching tools that open later', async () => {
  const w = world();
  const ltm = w.frame('ltm'); ltm.attach({ accepts: () => true }); await settle();
  ltm.text = LTM_CFG; ltm.BUS.loaded(LTM_CFG, 'x.conf'); await settle();
  w.hub.clear(); assert.equal(w.chip.at(-1), null);
  const as3 = w.frame('as3', { text: 'SAMPLE as3' }); as3.attach({ accepts: () => true }); await settle();
  assert.deepEqual(as3.loads, []);
});
t('pasted text is shared after a pause; samples are not', async () => {
  const w = world();
  const ltm = w.frame('ltm', { text: 'SAMPLE ltm' }); ltm.attach({ accepts: () => true });
  const as3 = w.frame('as3', { text: 'SAMPLE as3' }); as3.attach({ accepts: () => true }); await settle();
  ltm.typed('SAMPLE ltm'); await tick(1300); assert.equal(w.chip.length, 0, 'a sample is not shared');
  ltm.typed(LTM_CFG); await tick(600); assert.equal(w.chip.length, 0, 'not while typing');
  await tick(800); assert.equal(w.chip.at(-1).name, 'pasted config'); await settle(); assert.deepEqual(as3.loads, ['pasted config']);
});
t('a tool opened on its own (not in the shell) does nothing', async () => {
  const w = world();
  const ltm = w.frame('ltm', { standalone: true }); ltm.attach({ accepts: () => true }); await settle();
  assert.equal(ltm.BUS.embedded, false); assert(!w.hub.state.ready.has('ltm'));
  ltm.BUS.loaded(LTM_CFG, 'x'); ltm.BUS.open('as3', {}); await settle(); assert.equal(w.chip.length, 0); assert.deepEqual(w.opened, []);
});
t('bar text is escaped', async () => {
  const w = world();
  const a = w.frame('ltm', { text: 'own' }); a.attach({ accepts: () => true }); await settle();
  a.receive({ f5tk: 1, type: 'shared', kind: 'config', text: GTM_CFG, name: '<img src=x onerror=alert(1)>', from: 'gtm' });
  assert(!/<img/.test(a.bar().innerHTML)); assert(/&lt;img/.test(a.bar().innerHTML));
});

for (const [name, f] of tests) { try { await f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } }
console.log(`${n} passed`);

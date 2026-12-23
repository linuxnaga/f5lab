/* ---------- Documents kept in this browser ----------
 * CutoverPilot and PostmortemForge keep what you write in localStorage, so that a reload or a crash in the middle
 * of a window loses nothing. Nothing is sent anywhere. shelf(key, clean) returns the list and saves it. */
function shelf(key, clean) {
  let docs = [], at = 0, warned = false; try { const s = JSON.parse(localStorage.getItem(key) || 'null'); if (s && Array.isArray(s.docs)) { for (const d of s.docs.slice(0, 40)) { try { docs.push(clean(d)); } catch { /* a damaged one is left out */ } } at = Math.max(0, Math.min(docs.length - 1, Math.trunc(+s.at) || 0)); } } catch { /* storage is off */ }
  return {
    get docs() { return docs; }, get at() { return at; }, get cur() { return docs[at] || null; },
    open(i) { if (docs[i]) at = i; this.save(); }, add(d) { if (docs.length >= 40) { toast('This browser keeps 40 of these. Delete one you no longer need first.'); return false; } docs.unshift(d); at = 0; this.save(); return true; },
    drop() { const [d] = docs.splice(at, 1), was = at; at = Math.max(0, Math.min(at, docs.length - 1)); this.save(); return () => { docs.splice(was, 0, d); at = was; this.save(); }; },
    save() { try { localStorage.setItem(key, JSON.stringify({ at, docs })); warned = false; } catch { if (!warned) toast('This browser has no room to keep this. Save it as a file.'); warned = true; } },
  };
}
// The first press asks, the second within five seconds does it.
function sure(b, ask, go) { if (b.dataset.sure) { go(); return; } const was = b.textContent; b.dataset.sure = 1; b.textContent = ask; setTimeout(() => { if (b.isConnected) { delete b.dataset.sure; b.textContent = was; } }, 5000); }

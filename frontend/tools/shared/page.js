/* ---------- Page plumbing shared by the tool pages ----------
 * The config panel toggle, keyboard shortcuts ("/" filters, Escape closes the export menu), the
 * export menu, a toast, saving a file (through the host's downloads API when there is one, else
 * an anchor), and dropping files anywhere on the page. A tool page includes this before its ui.js
 * and keeps only what is its own. A page whose <body> has data-panel="own" runs its own panels
 * and keys (the LTM, GTM and APM pages have two panels); it gets the rest.
 */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const PAGE = (() => {
  let tt;
  const toast = m => { const t = $('toast'); if (!t) return; t.textContent = m; t.hidden = false; clearTimeout(tt); tt = setTimeout(() => t.hidden = true, 3500); };
  let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
  const closeMenu = () => { if ($('exp')) $('exp').open = false; };
  async function save(filename, data, type) {
    closeMenu(); const blob = data instanceof Blob ? data : new Blob([data], { type });
    if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  const auto = document.body.dataset.panel !== 'own';
  function showCfg(on) { if (!$('cfg')) return; $('cfg').hidden = !on; if ($('tCfg')) $('tCfg').setAttribute('aria-expanded', on); }
  if (auto && $('tCfg')) $('tCfg').onclick = () => showCfg($('cfg').hidden);
  if (auto) for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
  if (auto) addEventListener('keydown', e => {
    if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '/' && $('q')) { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') closeMenu();
  });
  addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) closeMenu(); });
  // Files dropped anywhere on the page; the drop overlay shows while they are over it.
  function onDrop(cb) {
    let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files'), shade = on => { if ($('drop')) $('drop').hidden = !on; };
    addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; shade(true); } });
    addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
    addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; shade(false); } });
    addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; shade(false); cb([...e.dataTransfer.files]); });
    return () => { depth = 0; shade(false); };
  }
  // Panels that scroll can be reached with the keyboard.
  for (const id of ['stat', 'map', 'tbl', 'fi', 'flow']) { const el = $(id); if (el && !el.hasAttribute('tabindex')) el.tabIndex = 0; }
  if (auto) showCfg(innerWidth >= 1280);
  return { toast, save, showCfg, onDrop, closeMenu };
})();
const { toast, save } = PAGE;
// On a phone the buttons in the header shrink to their icon. The name stays for screen readers.
for (const l of document.querySelectorAll('.lbl')) { const b = l.closest('button,summary'); if (b && !b.hasAttribute('aria-label')) b.setAttribute('aria-label', l.textContent.trim()); }

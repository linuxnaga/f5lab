/* ================= 13. Inside the F5 Toolkit ================= */
// The Start page hands files over as text; a capture comes as base64 (src/components/StartPage.tsx).
if (window.parent !== window) {
  const PRE = 'data:application/vnd.tcpdump.pcap;base64,', bytes = t => t.startsWith(PRE) ? Uint8Array.from(atob(t.slice(PRE.length)), c => c.charCodeAt(0)) : new TextEncoder().encode(t);
  const give = fs => { imp.pcap = null; for (const id of Object.values(IN)) $(id).value = ''; for (const f of fs) put(f.name || 'file', bytes(f.text)); if (!$('dlgImport').open) $('dlgImport').showModal(); };
  BUS.attach({ tool: 'replay', kind: 'incident', input: null, getText: () => '', samples: [], accepts: () => false, load: (t, n) => give([{ text: t, name: n }]), loadPair: give, pairNote: fs => `${fs.length} files are ready. Check them, then load the incident.` });
}

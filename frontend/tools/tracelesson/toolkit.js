/* ================= 15. Inside the F5 Toolkit ================= */
// The Start page hands files over as text; a capture comes as base64 (src/components/StartPage.tsx).
if (window.parent !== window && !EMBEDDED) {
  const PRE = 'data:application/vnd.tcpdump.pcap;base64,', input = t => t.startsWith(PRE) ? Uint8Array.from(atob(t.slice(PRE.length)), c => c.charCodeAt(0)) : t;
  BUS.attach({ tool: 'lesson', kind: 'trace', input: null, getText: () => '', samples: [], accepts: () => false, load: (t, n) => { setMode('studio'); loadInput(input(t), n); } });
}

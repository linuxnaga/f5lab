/* ================= 12. Inside the F5 Toolkit ================= */
if (window.parent !== window && !EMBEDDED) BUS.attach({ tool: 'blast', kind: 'snippet', input: null, getText: () => '', samples: [], accepts: () => false, load: (t, n) => addSnippet(t, { title: n }) });

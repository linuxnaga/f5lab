/** A small line diff for the lab review: what changed, with two lines around it. */
export type DiffLine = { t: "+" | "-" | " " | "…"; text: string };

export function diffLines(a: string[], b: string[], context = 2): DiffLine[] {
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const x = a.slice(head, a.length - tail), y = b.slice(head, b.length - tail);
  if (!x.length && !y.length) return [];
  const mid: DiffLine[] = [];
  if (x.length * y.length > 4_000_000) {
    mid.push(...x.map((text) => ({ t: "-", text }) as DiffLine), ...y.map((text) => ({ t: "+", text }) as DiffLine));
  } else {
    // Longest common subsequence, from the end, so the walk below goes forwards.
    const w = y.length + 1, lcs = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) lcs[i * w + j] = x[i] === y[j] ? lcs[(i + 1) * w + j + 1] + 1 : Math.max(lcs[(i + 1) * w + j], lcs[i * w + j + 1]);
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) { mid.push({ t: " ", text: x[i++] }); j++; }
      else if (i < x.length && (j >= y.length || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1])) mid.push({ t: "-", text: x[i++] });
      else mid.push({ t: "+", text: y[j++] });
    }
  }
  const all: DiffLine[] = [
    ...a.slice(Math.max(0, head - context), head).map((text) => ({ t: " ", text }) as DiffLine),
    ...mid,
    ...a.slice(a.length - tail, Math.min(a.length, a.length - tail + context)).map((text) => ({ t: " ", text }) as DiffLine),
  ];
  const near = all.map((_, i) => all.slice(Math.max(0, i - context), i + context + 1).some((l) => l.t !== " "));
  const out: DiffLine[] = [];
  all.forEach((l, i) => {
    if (near[i]) out.push(l);
    else if (out.length && out[out.length - 1].t !== "…") out.push({ t: "…", text: "" });
  });
  return out;
}

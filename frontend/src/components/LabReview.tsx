"use client";

import { GitCompare, Loader2 } from "lucide-react";
import { useState } from "react";

import { api } from "@/lib/api";
import { diffLines, type DiffLine } from "@/lib/lines";
import type { Box, Review } from "@/lib/types";
import type { Deliver } from "./StartPage";

const COLOR: Record<DiffLine["t"], string> = { "+": "bg-emerald-950/70 text-emerald-200", "-": "bg-rose-950/70 text-rose-200", " ": "text-slate-400", "…": "text-slate-500" };
const WORD: Record<DiffLine["t"], string> = { "+": "added: ", "-": "removed: ", " ": "", "…": "" };

type Pair = { title: string; from: string; to: string; a: Box[]; b: Box[] };
type Part = { name: string; lines: DiffLine[]; tmsh: boolean; a: string; b: string };

function parts(p: Pair): Part[] {
  return p.a.flatMap((a) => {
    const b = p.b.find((x) => x.node === a.node);
    if (!b) return [];
    const rows: Part[] = [{ name: `${a.node}: configuration`, tmsh: true, a: a.config, b: b.config, lines: diffLines(a.config.split("\n"), b.config.split("\n")) }];
    for (const pol of a.policies) {
      const other = b.policies.find((x) => x.name === pol.name)?.text ?? "";
      rows.push({ name: `${a.node}: WAF policy ${pol.name}`, tmsh: false, a: pol.text, b: other, lines: diffLines(pol.text.split("\n"), other.split("\n")) });
    }
    return rows.filter((r) => r.lines.length);
  });
}

/** After a lab: what was broken, what the official fix changes, and how the learner's own version compares. */
export function LabReview({ labId, deliver }: { labId: string; deliver?: Deliver }) {
  const [review, setReview] = useState<Review | null>(null);
  const [tab, setTab] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const openSnapshots = () =>
    run(async () => {
      const [a, b] = await Promise.all((review?.snapshots ?? []).map(async (n) => ({ name: `${labId}_${n}`, text: await api.snapshotText(labId, n) })));
      deliver?.("diff", { pair: [a, b] });
    });

  if (!review) {
    return (
      <div>
        <button type="button" disabled={busy} onClick={() => run(async () => setReview(await api.review(labId)))} className="flex items-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <GitCompare className="h-4 w-4" aria-hidden />} Review this lab
        </button>
        {error && <p role="alert" className="mt-2 text-sm text-rose-300">{error}</p>}
      </div>
    );
  }

  const pairs: Pair[] = [
    { title: "The official fix", from: "broken", to: "fixed", a: review.start, b: review.official },
    ...(review.mine ? [
      { title: "Your change", from: "broken", to: "yours", a: review.start, b: review.mine },
      { title: "Yours against the official fix", from: "yours", to: "fixed", a: review.mine, b: review.official },
    ] : []),
  ];
  const now = pairs[Math.min(tab, pairs.length - 1)], shown = parts(now);
  return (
    <section aria-label="Lab review" className="space-y-3 rounded-lg border border-slate-700 bg-slate-950/50 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mr-2 flex items-center gap-2 text-sm font-semibold text-slate-100"><GitCompare className="h-4 w-4 text-cyan-400" aria-hidden /> Review</h3>
        {pairs.map((p, i) => (
          <button key={p.title} type="button" aria-pressed={p === now} onClick={() => setTab(i)} className={`rounded-md px-2.5 py-1 text-sm ${p === now ? "bg-slate-700 text-white" : "text-slate-300 hover:bg-slate-800"}`}>{p.title}</button>
        ))}
      </div>
      {!shown.length && <p className="text-sm text-slate-300">{now.from === "yours" ? "No difference: your version is the official fix." : "No difference in the configuration."}</p>}
      {shown.map((part) => (
        <div key={part.name}>
          <div className="mb-1 flex flex-wrap items-center gap-2 text-sm text-slate-300">
            <span className="font-mono text-xs">{part.name}</span>
            {deliver && part.tmsh && (
              <button type="button" onClick={() => deliver("diff", { pair: [{ name: `${labId} (${now.from})`, text: part.a }, { name: `${labId} (${now.to})`, text: part.b }] })} className="text-xs text-cyan-300 underline underline-offset-2 hover:text-cyan-100">Open in Config diff</button>
            )}
          </div>
          <pre tabIndex={0} aria-label={`${part.name}, ${now.from} to ${now.to}`} className="max-h-80 overflow-auto rounded-md border border-slate-800 bg-slate-950 py-1 text-xs">
            {part.lines.map((l, i) => <div key={i} className={`px-3 ${COLOR[l.t]}`}><span className="sr-only">{WORD[l.t]}</span><span aria-hidden>{l.t} </span>{l.text || " "}</div>)}
          </pre>
        </div>
      ))}
      {deliver && review.snapshots.length > 1 && (
        <button type="button" disabled={busy} onClick={openSnapshots} className="text-sm text-cyan-300 underline underline-offset-2 hover:text-cyan-100">Compare the BIG-IP at the start and at the end of your lab</button>
      )}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    </section>
  );
}

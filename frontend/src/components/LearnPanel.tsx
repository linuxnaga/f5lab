"use client";

import { ArrowRight, CheckCircle2, Circle, GraduationCap, Loader2 } from "lucide-react";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { LearningPaths } from "@/lib/types";
import { Panel } from "./Panel";

/** Built-in labs in a sensible order, with what is done and what to do next. */
export function LearnPanel({ onStart }: { onStart: (scenarioKey: string) => Promise<void> }) {
  const [data, setData] = useState<LearningPaths | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const say = (e: unknown) => setError(e instanceof Error ? e.message : String(e));
  useEffect(() => { api.paths().then(setData, say); }, []);
  const start = (key: string) => { setBusy(key); setError(null); onStart(key).catch((e) => { say(e); setBusy(null); }); };

  return (
    <Panel title="Learning paths" icon={<GraduationCap className="h-4 w-4 text-cyan-400" aria-hidden />}>
      {error && <p role="alert" className="mb-3 rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
      {!data && !error && <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading…</p>}
      {data?.next && (
        <div className="mb-5 flex flex-wrap items-center gap-3 rounded-lg border border-cyan-800 bg-cyan-950/30 p-3">
          <p className="min-w-0 flex-1 basis-64 text-sm text-slate-200"><span className="block text-xs text-cyan-200">{data.next.why}</span>{data.next.title}</p>
          <button type="button" disabled={busy !== null} onClick={() => start(data.next!.key)} className="flex items-center gap-2 rounded-lg bg-rose-600 px-3 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50">{busy === data.next.key ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <ArrowRight className="h-4 w-4" aria-hidden />} Start this lab</button>
        </div>
      )}
      <div className="space-y-2">
        {data?.paths.map((p) => (
          <details key={p.id} open={p.done > 0 && p.done < p.steps.length} className="rounded-lg border border-slate-800">
            <summary className="cursor-pointer px-3 py-2.5 text-sm text-slate-100"><span className="font-medium">{p.title}</span> <span className="text-slate-400">{p.about}</span> <span className={p.done === p.steps.length ? "text-emerald-300" : "text-slate-300"}>{p.done} of {p.steps.length} solved</span></summary>
            <ol className="divide-y divide-slate-800 border-t border-slate-800">
              {p.steps.map((s) => (
                <li key={s.key} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                  {s.best !== null ? <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-label="Solved" /> : <Circle className="h-4 w-4 shrink-0 text-slate-400" aria-label="Not solved yet" />}
                  <span className="min-w-0 flex-1 basis-56 text-slate-200">{s.title}<span className="block text-xs text-slate-400">{s.difficulty} · about {s.minutes} minutes{s.best !== null ? ` · best ${s.best} points` : ""}</span></span>
                  <button type="button" disabled={busy !== null} onClick={() => start(s.key)} aria-label={`Start ${s.title}`} className="rounded-md border border-cyan-700 px-3 py-1 text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">{busy === s.key ? "Building…" : s.best !== null ? "Again" : "Start"}</button>
                </li>
              ))}
            </ol>
          </details>
        ))}
      </div>
    </Panel>
  );
}

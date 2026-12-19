"use client";

import { FileUp, FolderOpen, Loader2, Trash2, Trophy } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { LabPayload, LabRow, Progress, Score, Summary } from "@/lib/types";
import { Panel } from "./Panel";

const day = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const ENDED = new Set(["generated", "destroyed", "pending"]);

export function ScoreBadge({ score }: { score: Score | null | undefined }) {
  if (!score) return null;
  if (score.gave_up) return <span className="rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-300">Solution shown</span>;
  return <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${score.points >= 70 ? "bg-emerald-900/60 text-emerald-200" : "bg-amber-900/60 text-amber-200"}`}>{score.points} points</span>;
}

function state(r: LabRow): string {
  if (r.status === "ready") return r.hypervisor === "bundle" ? "Bundle made" : `Running on ${r.hypervisor}`;
  if (r.status !== "generated" && r.status !== "destroyed") return r.status[0].toUpperCase() + r.status.slice(1);
  return r.solved_at ? "Solved" : r.started_at ? "Started" : "New";
}

function Table({ title, rows }: { title: string; rows: Record<string, Summary> }) {
  return (
    <table className="w-full text-sm">
      <thead><tr className="text-left text-xs text-slate-400"><th className="py-1 font-medium">{title}</th><th className="font-medium">Solved</th><th className="font-medium">Average</th><th className="font-medium">Minutes</th></tr></thead>
      <tbody>
        {Object.entries(rows).map(([name, s]) => (
          <tr key={name} className="border-t border-slate-800 text-slate-200"><th scope="row" className="py-1.5 text-left font-normal">{name.replace("_", " ")}</th><td>{s.solved} of {s.started}</td><td>{s.average ?? "–"}</td><td>{s.minutes ?? "–"}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

/** Every lab this LabForge server has saved, to open again, and what the learner achieved so far. */
export function MyLabs({ current, onOpen, onDeleted, onLab }: { current?: string; onLab: (lab: LabPayload) => void; onOpen: (labId: string) => Promise<void>; onDeleted: (labId: string) => void }) {
  const [rows, setRows] = useState<LabRow[] | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [query, setQuery] = useState("");
  const [asking, setAsking] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => Promise.all([api.labs(), api.progress()]).then(([r, p]) => { setRows(r); setProgress(p); }, (e) => setError(e instanceof Error ? e.message : String(e))), []);
  useEffect(() => { void load(); }, [load]);
  const act = async (id: string, fn: () => Promise<void>) => {
    setBusy(id);
    setError(null);
    try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); setAsking(null); }
  };

  const q = query.trim().toLowerCase();
  const shown = (rows ?? []).filter((r) => !q || `${r.title} ${r.module} ${r.difficulty} ${r.lab_id}`.toLowerCase().includes(q));
  return (
    <div className="space-y-6">
      {progress && progress.total.started > 0 && (
        <Panel title="Progress" icon={<Trophy className="h-4 w-4 text-amber-400" aria-hidden />}>
          <p className="mb-3 text-sm text-slate-300">
            {progress.total.solved} of {progress.total.started} started labs solved{progress.total.average !== null ? `, ${progress.total.average} points on average` : ""}{progress.total.gave_up ? `, solution shown for ${progress.total.gave_up}` : ""}.
          </p>
          <div className="grid gap-6 md:grid-cols-2"><Table title="Module" rows={progress.modules} /><Table title="Difficulty" rows={progress.difficulties} /></div>
        </Panel>
      )}
      <Panel title="My labs" icon={<FolderOpen className="h-4 w-4 text-cyan-400" aria-hidden />}
        actions={
          <label className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-600 px-3 py-1 text-sm text-slate-100 focus-within:ring-2 focus-within:ring-cyan-400 hover:bg-slate-800">
            <FileUp className="h-4 w-4" aria-hidden /> Import a lab
            <input type="file" accept=".json" className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void act("import", async () => onLab(await api.importLab(await f.text()))); }} />
          </label>
        }>
        {error && <p role="alert" className="mb-3 rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
        {!rows && !error && <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading…</p>}
        {rows && !rows.length && <p className="text-sm text-slate-300">No labs yet. Build one from the catalog and it is kept here.</p>}
        {rows && rows.length > 0 && (
          <>
            <input type="search" aria-label="Search my labs" placeholder="Search by title, module or difficulty" value={query} onChange={(e) => setQuery(e.target.value)} className="mb-3 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-400" />
            <ul className="divide-y divide-slate-800">
              {shown.map((r) => (
                <li key={r.lab_id} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-3">
                  <div className="min-w-0 flex-1 basis-64">
                    <p className="text-sm font-medium text-slate-100">{r.title}{r.lab_id === current ? <span className="ml-2 text-xs font-normal text-cyan-300">open now</span> : null}</p>
                    <p className="text-xs text-slate-400">{r.module.replace("_", " ")} · {r.difficulty} · {state(r)} · {day(r.created_at)}{r.exam_id ? " · exam" : ""}{r.provider === "your config" ? " · from your config" : r.provider === "shared" ? " · imported" : ""}{r.practice_only ? " · practice only" : ""}</p>
                  </div>
                  <ScoreBadge score={r.score} />
                  {asking === r.lab_id ? (
                    <span className="flex items-center gap-2 text-sm text-slate-200">Delete this lab and its snapshots?
                      <button type="button" disabled={busy !== null} onClick={() => act(r.lab_id, async () => { await api.deleteLab(r.lab_id); onDeleted(r.lab_id); await load(); })} className="rounded-md bg-rose-700 px-2.5 py-1 font-semibold text-white hover:bg-rose-600">Delete</button>
                      <button type="button" onClick={() => setAsking(null)} className="rounded-md border border-slate-600 px-2.5 py-1 hover:bg-slate-800">Keep</button>
                    </span>
                  ) : (
                    <>
                      <button type="button" disabled={busy !== null} onClick={() => act(r.lab_id, () => onOpen(r.lab_id))} aria-label={`Open ${r.title}`} className="rounded-md border border-cyan-700 px-3 py-1 text-sm text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">{busy === r.lab_id ? "Opening…" : "Open"}</button>
                      <button type="button" disabled={busy !== null || !(ENDED.has(r.status) || r.hypervisor === "bundle")} onClick={() => setAsking(r.lab_id)} aria-label={`Delete ${r.title}`} title={ENDED.has(r.status) || r.hypervisor === "bundle" ? "Delete" : "Tear the lab down first"} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-300 disabled:opacity-40"><Trash2 className="h-4 w-4" aria-hidden /></button>
                    </>
                  )}
                </li>
              ))}
            </ul>
            {!shown.length && <p className="text-sm text-slate-300">No lab matches.</p>}
          </>
        )}
      </Panel>
    </div>
  );
}

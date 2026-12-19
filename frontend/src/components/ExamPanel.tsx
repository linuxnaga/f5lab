"use client";

import { CheckCircle2, GraduationCap, Loader2, Timer, XCircle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { Difficulty, Exam, Module } from "@/lib/types";
import { Panel, inputClass } from "./Panel";

export function useNow(on: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!on) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [on]);
  return now;
}
export function clock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000)), p = (n: number) => String(n).padStart(2, "0");
  return s >= 3600 ? `${Math.floor(s / 3600)}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}` : `${Math.floor(s / 60)}:${p(s % 60)}`;
}

const primary = "flex items-center gap-2 rounded-lg bg-rose-600 px-3 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50";

function Report({ exam, onOpen }: { exam: Exam; onOpen: (id: string) => void }) {
  return (
    <div className="space-y-4">
      <p className={`rounded-lg border p-3 text-sm ${exam.passed ? "border-emerald-700 bg-emerald-950/30 text-emerald-100" : "border-amber-700 bg-amber-950/30 text-amber-100"}`}>
        <b>{exam.passed ? "Passed" : "Not passed"}: {exam.percent}%.</b> {exam.solved} of {exam.labs.length} labs solved. The pass mark is {exam.pass_percent}%.
      </p>
      <ol className="space-y-3">
        {exam.labs.map((l) => (
          <li key={l.lab_id} className="rounded-lg border border-slate-800 p-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              {l.solved ? <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-label="Solved" /> : <XCircle className="h-4 w-4 text-rose-400" aria-label="Not solved" />}
              <span className="font-medium text-slate-100">{l.title}</span><span className="text-xs text-slate-400">{l.module.replace("_", " ")} · {l.difficulty}</span>
              <button type="button" onClick={() => onOpen(l.lab_id)} className="ml-auto text-cyan-300 underline underline-offset-2 hover:text-cyan-100">Open the review</button>
            </div>
            <p className="mt-2 text-slate-300">{l.root_cause}</p>
            <p className="mt-1 text-slate-400">{l.your_answers?.length ? <>Your answers: {l.your_answers.map((a, i) => <span key={i}>{i ? ", " : ""}{a.object} {a.setting} ({a.right ? "right" : "wrong"})</span>)}</> : "You gave no answer."}</p>
          </li>
        ))}
      </ol>
    </div>
  );
}

/** Several labs against the clock: no hints, no results until the end. */
export function ExamPanel({ onOpen }: { onOpen: (labId: string) => Promise<void> }) {
  const [exam, setExam] = useState<Exam | null>(null);
  const [past, setPast] = useState<Awaited<ReturnType<typeof api.exams>>>([]);
  const [module, setModule] = useState<Module | "">("");
  const [difficulty, setDifficulty] = useState<Difficulty | "">("");
  const [count, setCount] = useState(5);
  const [minutes, setMinutes] = useState(60);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = exam !== null && !exam.over;
  const now = useNow(running);
  const left = exam ? new Date(exam.ends_at).getTime() - now : 0;

  const say = (e: unknown) => setError(e instanceof Error ? e.message : String(e));
  useEffect(() => {
    api.exams().then(async (list) => {
      setPast(list);
      const on = list.find((e) => !e.over);
      if (on) setExam(await api.exam(on.id));
    }).catch(say).finally(() => setLoading(false));
  }, []);
  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await fn(); } catch (e) { say(e); } finally { setBusy(false); setAsking(false); }
  };
  // Time is up: the server closes the exam by the clock, so just read it again.
  const examId = exam?.id, up = running && left <= 0;
  const refresh = useCallback(() => { if (examId) api.exam(examId).then(setExam, say); }, [examId]);
  useEffect(() => {
    if (!up) return;
    const t = setTimeout(refresh, 1000);
    return () => clearTimeout(t);
  }, [up, refresh, now]);

  const open = (id: string) => void act(() => onOpen(id));
  return (
    <Panel title="Exam" icon={<GraduationCap className="h-4 w-4 text-amber-400" aria-hidden />}
      actions={running ? <span className={`flex items-center gap-1 font-mono text-sm ${left < 300_000 ? "text-amber-300" : "text-slate-200"}`}><Timer className="h-4 w-4" aria-hidden /><span role="timer" aria-label="Time left">{clock(left)}</span></span> : undefined}>
      {error && <p role="alert" className="mb-3 rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
      {loading && <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading…</p>}

      {running && exam && (
        <div className="space-y-4">
          <p className="text-sm text-slate-300">Open a lab, read its configuration and name what is wrong. You have {exam.labs[0]?.answers_max ?? 3} answers for each lab. Hints and results are off until the end.</p>
          <ol className="divide-y divide-slate-800">
            {exam.labs.map((l, i) => (
              <li key={l.lab_id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
                <span className="text-slate-400">{i + 1}.</span>
                <span className="min-w-0 flex-1 basis-56 text-slate-100">{l.title} <span className="block text-xs text-slate-400">{l.module.replace("_", " ")} · {l.difficulty} · {l.answers ? `${l.answers} of ${l.answers_max} answers given` : "no answer yet"}</span></span>
                <button type="button" disabled={busy} onClick={() => open(l.lab_id)} aria-label={`Open lab ${i + 1}`} className="rounded-md border border-cyan-700 px-3 py-1 text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">Open</button>
              </li>
            ))}
          </ol>
          {asking ? (
            <p className="flex flex-wrap items-center gap-2 text-sm text-slate-200">End the exam now? You cannot add answers afterwards.
              <button type="button" disabled={busy} onClick={() => act(async () => { setExam(await api.finishExam(exam.id)); setPast(await api.exams()); })} className={primary}>End exam</button>
              <button type="button" onClick={() => setAsking(false)} className="rounded-lg border border-slate-600 px-3 py-2 hover:bg-slate-800">Keep going</button>
            </p>
          ) : <button type="button" onClick={() => setAsking(true)} className={primary}>Finish and see the report</button>}
        </div>
      )}

      {exam?.over && (
        <div className="space-y-4">
          <Report exam={exam} onOpen={open} />
          <button type="button" onClick={() => setExam(null)} className={primary}>New exam</button>
        </div>
      )}

      {!loading && !exam && (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void act(async () => setExam(await api.startExam({ ...(module ? { module } : {}), ...(difficulty ? { difficulty } : {}), count, minutes }))); }}>
          <p className="text-sm text-slate-300">A set of built-in labs against the clock. You solve them from their configuration, so no hypervisor is needed.</p>
          <div className="grid gap-3 sm:grid-cols-4">
            <label className="text-sm text-slate-300">Module
              <select className={`${inputClass} mt-1`} value={module} onChange={(e) => setModule(e.target.value as Module | "")}><option value="">Mixed</option><option value="LTM">LTM</option><option value="DNS">DNS</option><option value="ASM_WAF">WAF</option><option value="AFM">AFM</option><option value="APM">APM</option></select></label>
            <label className="text-sm text-slate-300">Difficulty
              <select className={`${inputClass} mt-1`} value={difficulty} onChange={(e) => setDifficulty(e.target.value as Difficulty | "")}><option value="">Any</option><option>Beginner</option><option>Intermediate</option><option>Expert</option></select></label>
            <label className="text-sm text-slate-300">Labs<input type="number" min={1} max={20} required className={`${inputClass} mt-1`} value={count} onChange={(e) => setCount(Number(e.target.value))} /></label>
            <label className="text-sm text-slate-300">Minutes<input type="number" min={5} max={480} required className={`${inputClass} mt-1`} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} /></label>
          </div>
          <button type="submit" disabled={busy} className={primary}>{busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />} Start the exam</button>
          {past.some((e) => e.over) && (
            <div>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-400">Earlier exams</h3>
              <ul className="divide-y divide-slate-800 text-sm">
                {past.filter((e) => e.over).map((e) => (
                  <li key={e.id} className="flex flex-wrap items-center gap-3 py-2 text-slate-200"><span className="flex-1">{new Date(e.started_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })} · {e.module.replace("_", " ")} · {e.count} labs</span><span>{e.percent}%, {e.passed ? "passed" : "not passed"}</span>
                    <button type="button" onClick={() => act(async () => setExam(await api.exam(e.id)))} className="text-cyan-300 underline underline-offset-2 hover:text-cyan-100">Report</button></li>
                ))}
              </ul>
            </div>
          )}
        </form>
      )}
    </Panel>
  );
}

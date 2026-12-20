"use client";

import { CalendarClock, ClipboardCheck, Loader2, Plus } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { ClassAssignment, Difficulty, LabPayload, LearningPaths, Module, MyAssignment, Standing } from "@/lib/types";
import { useNow } from "./ExamPanel";
import { Panel, inputClass } from "./Panel";

const said = (e: unknown) => (e instanceof Error ? e.message : String(e));
const when = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const primary = "flex items-center gap-2 rounded-lg bg-rose-600 px-3 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50";
const quiet = "rounded-md border border-slate-600 px-2.5 py-1 text-sm text-slate-100 hover:bg-slate-800 disabled:opacity-50";
const STATE = { new: "Not started", working: "Working", done: "Done" } as const;
const LAB = { new: "not opened", working: "working", solved: "solved", shown: "solution shown" } as const;

/** For a datetime-local field: this browser's own time, without seconds. */
function local(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
const inAWeek = () => { const d = new Date(Date.now() + 7 * 86_400_000); d.setHours(17, 0, 0, 0); return local(d); };
function ago(iso: string, now: number): string {
  const m = Math.floor((now - new Date(iso).getTime()) / 60_000);
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ago` : new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" });
}

/** What a teacher set for this learner. Shows nothing when there is nothing to do. */
export function MyAssignments({ onLab, onExam }: { onLab: (lab: LabPayload) => Promise<void>; onExam: () => void }) {
  const [list, setList] = useState<MyAssignment[]>([]);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  useEffect(() => { api.assignments().then(setList, () => setList([])); }, []);
  if (!list.length) return null;
  const go = (key: string, p: Promise<unknown>) => { setBusy(key); setError(""); p.catch((e) => setError(said(e))).finally(() => setBusy("")); };
  return (
    <Panel title="Assigned to you" icon={<ClipboardCheck className="h-4 w-4 text-amber-400" aria-hidden />}>
      {error && <p role="alert" className="mb-3 rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
      <ul className="space-y-4">
        {list.map((a) => (
          <li key={a.id} className="rounded-lg border border-slate-800 p-3 text-sm">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <h3 className="font-medium text-slate-100">{a.title}</h3>
              <span className={a.standing.late ? "text-amber-300" : "text-slate-400"}>{a.overdue ? "Was due" : "Due"} {when(a.due_at)}{a.standing.late && a.standing.state === "done" ? ", finished late" : ""}</span>
              <span className="ml-auto text-slate-300">{STATE[a.standing.state]}{a.standing.points !== null ? `, ${a.standing.points}${a.kind === "exam" ? "%" : " points"}` : ""}</span>
            </div>
            {a.note && <p className="mt-1 whitespace-pre-wrap text-slate-300">{a.note}</p>}
            {a.kind === "exam" ? (
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <p className="flex-1 basis-56 text-slate-300">An exam: {a.count} labs in {a.minutes} minutes, one try. The clock starts when you do.</p>
                {a.standing.state !== "done" && <button type="button" disabled={busy !== "" || (a.overdue && a.standing.state === "new")} onClick={() => go(a.id, api.openAssignedExam(a.id).then(onExam))} className={primary}>{busy === a.id && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}{a.standing.state === "new" ? "Start the exam" : "Go on with the exam"}</button>}
                {a.standing.state === "done" && <button type="button" onClick={onExam} className={quiet}>See the report</button>}
              </div>
            ) : (
              <ol className="mt-2 divide-y divide-slate-800">
                {a.labs.map((l) => (
                  <li key={l.number} className="flex flex-wrap items-center gap-3 py-2">
                    <span className="min-w-0 flex-1 basis-56 text-slate-200">{l.number}. {l.title}<span className="block text-xs text-slate-400">{l.difficulty} · about {l.minutes} minutes · {LAB[l.state]}{l.points !== null ? `, ${l.points} points` : ""}</span></span>
                    <button type="button" disabled={busy !== ""} onClick={() => go(`${a.id}/${l.number}`, api.openAssignedLab(a.id, l.number).then(onLab))} className="rounded-md border border-cyan-700 px-3 py-1 text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">{busy === `${a.id}/${l.number}` ? "Opening…" : l.state === "new" ? "Start" : "Open"}<span className="sr-only"> lab {l.number} of {a.title}</span></button>
                  </li>
                ))}
              </ol>
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function NewAssignment({ learners, onDone, onCancel }: { learners: string[]; onDone: () => void; onCancel: () => void }) {
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");
  const [kind, setKind] = useState<"labs" | "exam">("labs");
  const [due, setDue] = useState(inAWeek);
  const [minutes, setMinutes] = useState(60);
  const [choose, setChoose] = useState<"random" | "list">("random");
  const [module, setModule] = useState<Module | "">("");
  const [difficulty, setDifficulty] = useState<Difficulty | "">("");
  const [count, setCount] = useState(3);
  const [paths, setPaths] = useState<LearningPaths["paths"]>([]);
  const [keys, setKeys] = useState<string[]>([]);
  const [everyone, setEveryone] = useState(true);
  const [who, setWho] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { api.paths().then((p) => setPaths(p.paths), () => setPaths([])); }, []);
  const flip = (list: string[], x: string) => (list.includes(x) ? list.filter((y) => y !== x) : [...list, x]);
  const ready = title.trim() && due && (choose === "random" || keys.length > 0) && (everyone || who.length > 0);
  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      await api.addAssignment({ title, note, kind, due_at: new Date(due).toISOString(), minutes, learners: everyone ? [] : who, ...(choose === "list" ? { keys } : { count, ...(module ? { module } : {}), ...(difficulty ? { difficulty } : {}) }) });
      onDone();
    } catch (e) { setError(said(e)); setBusy(false); }
  };
  const radio = (on: boolean, set: () => void, name: string, label: string) => <label className="flex items-center gap-2 text-sm text-slate-200"><input type="radio" name={name} checked={on} onChange={set} className="h-4 w-4" />{label}</label>;
  return (
    <form className="space-y-4 rounded-lg border border-slate-700 p-4" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-sm text-slate-300">Title<input autoFocus required maxLength={120} className={`${inputClass} mt-1`} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Week 3: health monitors" /></label>
        <label className="text-sm text-slate-300">Due<input type="datetime-local" required className={`${inputClass} mt-1`} value={due} onChange={(e) => setDue(e.target.value)} /></label>
      </div>
      <label className="block text-sm text-slate-300">Note for the learners, if you like<textarea rows={2} maxLength={2000} className={`${inputClass} mt-1`} value={note} onChange={(e) => setNote(e.target.value)} /></label>
      <fieldset className="flex flex-wrap items-center gap-4"><legend className="mb-1 text-sm text-slate-300">Kind</legend>
        {radio(kind === "labs", () => setKind("labs"), "kind", "Labs, in their own time")}{radio(kind === "exam", () => setKind("exam"), "kind", "Exam, against the clock")}
        {kind === "exam" && <label className="flex items-center gap-2 text-sm text-slate-300">Minutes<input type="number" min={5} max={480} required className={`${inputClass} w-24`} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} /></label>}
      </fieldset>
      <fieldset><legend className="mb-1 text-sm text-slate-300">Labs (everybody gets the same ones)</legend>
        <div className="flex flex-wrap gap-4">{radio(choose === "random", () => setChoose("random"), "choose", "Pick some for me")}{radio(choose === "list", () => setChoose("list"), "choose", "Choose from the learning paths")}</div>
        {choose === "random" ? (
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <label className="text-sm text-slate-300">Module<select className={`${inputClass} mt-1`} value={module} onChange={(e) => setModule(e.target.value as Module | "")}><option value="">Mixed</option><option value="LTM">LTM</option><option value="DNS">DNS</option><option value="ASM_WAF">WAF</option><option value="AFM">AFM</option><option value="APM">APM</option></select></label>
            <label className="text-sm text-slate-300">Difficulty<select className={`${inputClass} mt-1`} value={difficulty} onChange={(e) => setDifficulty(e.target.value as Difficulty | "")}><option value="">Any</option><option>Beginner</option><option>Intermediate</option><option>Expert</option></select></label>
            <label className="text-sm text-slate-300">How many<input type="number" min={1} max={20} required className={`${inputClass} mt-1`} value={count} onChange={(e) => setCount(Number(e.target.value))} /></label>
          </div>
        ) : (
          <div tabIndex={0} role="group" aria-label="Labs to choose from" className="mt-3 max-h-64 space-y-3 overflow-auto rounded-md border border-slate-800 p-3">
            {paths.map((p) => (
              <div key={p.id}><p className="text-xs font-semibold uppercase tracking-wider text-slate-400">{p.title}</p>
                {p.steps.map((s) => <label key={s.key} className="flex items-start gap-2 py-0.5 text-sm text-slate-200"><input type="checkbox" className="mt-0.5 h-4 w-4" checked={keys.includes(s.key)} disabled={!keys.includes(s.key) && keys.length >= 20} onChange={() => setKeys(flip(keys, s.key))} /><span>{s.title} <span className="text-slate-400">{s.difficulty}</span></span></label>)}
              </div>
            ))}
          </div>
        )}
      </fieldset>
      <fieldset><legend className="mb-1 text-sm text-slate-300">For</legend>
        <div className="flex flex-wrap gap-4">{radio(everyone, () => setEveryone(true), "for", "Everyone")}{learners.length > 0 && radio(!everyone, () => setEveryone(false), "for", "Only some")}</div>
        {!everyone && <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">{learners.map((l) => <label key={l} className="flex items-center gap-2 text-sm text-slate-200"><input type="checkbox" className="h-4 w-4" checked={who.includes(l)} onChange={() => setWho(flip(who, l))} />{l}</label>)}</div>}
      </fieldset>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      <div className="flex gap-3"><button type="submit" disabled={busy || !ready} className={primary}>{busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}Assign</button><button type="button" onClick={onCancel} className="rounded-lg border border-slate-600 px-3 py-2 text-sm hover:bg-slate-800">Cancel</button></div>
    </form>
  );
}

function Progress({ a, row }: { a: ClassAssignment; row: Standing }) {
  if (a.kind === "exam") return <>{row.exam ? row.exam.over ? `${row.exam.percent}%, ${row.exam.passed ? "passed" : "not passed"}` : `${row.exam.answered} of ${row.exam.count} labs answered` : "–"}</>;
  return (
    <span className="flex flex-wrap gap-1">
      {row.labs.map((l) => { const text = `Lab ${l.number}: ${LAB[l.state]}${l.points !== null ? `, ${l.points} points` : ""}${l.wrong ? `, ${l.wrong} wrong` : ""}${l.hints ? `, ${l.hints} hints` : ""}`; return <span key={l.number} title={text} className={`grid h-6 min-w-6 place-items-center rounded px-1 text-xs ${l.state === "solved" ? "bg-emerald-900/60 text-emerald-100" : l.state === "shown" ? "bg-amber-900/50 text-amber-100" : l.state === "working" ? "bg-cyan-900/50 text-cyan-100" : "border border-slate-700 text-slate-400"}`}><span aria-hidden>{l.points ?? l.number}</span><span className="sr-only">{text}</span></span>; })}
    </span>
  );
}

/** For whoever teaches: set work with a due date, and watch it being done. Reads again every five seconds. */
export function AssignmentsPanel() {
  const [data, setData] = useState<{ learners: string[]; assignments: ClassAssignment[] } | null>(null);
  const [error, setError] = useState("");
  const [adding, setAdding] = useState(false);
  const [moving, setMoving] = useState<{ id: string; due: string } | null>(null);
  const [sure, setSure] = useState("");
  const now = useNow(true);
  const load = useCallback(() => api.classAssignments().then((d) => { setData(d); setError(""); }, (e) => setError(said(e))), []);
  useEffect(() => {
    void api.classAssignments().then(setData, (e) => setError(said(e)));
    const t = setInterval(() => { if (!document.hidden) void load(); }, 5000);
    return () => clearInterval(t);
  }, [load]);
  const act = (p: Promise<unknown>) => { setSure(""); setMoving(null); p.then(load, (e) => setError(said(e))); };
  return (
    <Panel title="Assignments" icon={<CalendarClock className="h-4 w-4 text-amber-400" aria-hidden />} actions={!adding ? <button type="button" onClick={() => setAdding(true)} className={`flex items-center gap-1.5 ${quiet}`}><Plus className="h-4 w-4" aria-hidden /> New</button> : undefined}>
      {error && <p role="alert" className="mb-3 text-sm text-rose-300">{error}</p>}
      {!data && !error && <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading…</p>}
      {adding && <NewAssignment learners={data?.learners ?? []} onCancel={() => setAdding(false)} onDone={() => { setAdding(false); void load(); }} />}
      {data && !data.assignments.length && !adding && <p className="text-sm text-slate-300">Nothing is assigned. Give the class some labs, or an exam, with a due date: learners find it under Learn, and you see here how far each of them is.</p>}
      <ul className={adding ? "mt-4 space-y-5" : "space-y-5"}>
        {data?.assignments.map((a) => (
          <li key={a.id}>
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
              <h3 className="font-medium text-slate-100">{a.title}</h3>
              <span className="text-slate-400">{a.kind === "exam" ? `Exam, ${a.count} labs in ${a.minutes} minutes` : `${a.count} ${a.count === 1 ? "lab" : "labs"}`} · {a.overdue ? "was due" : "due"} {when(a.due_at)}</span>
              <span className="text-slate-200">{a.done} of {a.rows.length} done{a.working ? `, ${a.working} working` : ""}</span>
              <span className="ml-auto flex gap-2">
                <button type="button" className={quiet} onClick={() => setMoving(moving?.id === a.id ? null : { id: a.id, due: local(new Date(Math.max(Date.now() + 3_600_000, new Date(a.due_at).getTime()))) })}>Move the date<span className="sr-only"> of {a.title}</span></button>
                <button type="button" className={quiet} onClick={() => (sure === a.id ? act(api.deleteAssignment(a.id)) : setSure(a.id))}>{sure === a.id ? "Really remove" : "Remove"}<span className="sr-only"> {a.title}</span></button>
              </span>
            </div>
            {sure === a.id && <p className="mt-1 text-sm text-slate-400">The labs people did for it stay theirs.</p>}
            {moving?.id === a.id && <form className="mt-2 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); act(api.moveDue(a.id, new Date(moving.due).toISOString())); }}><label className="text-sm text-slate-300">New due date<input type="datetime-local" required className={`${inputClass} mt-1`} value={moving.due} onChange={(e) => setMoving({ id: a.id, due: e.target.value })} /></label><button type="submit" className={quiet}>Save</button></form>}
            {a.rows.length > 0 ? (
              <div tabIndex={0} role="region" aria-label={`Progress on ${a.title}`} className="mt-2 overflow-x-auto">
                <table className="w-full min-w-[520px] text-sm">
                  <thead><tr className="text-left text-xs text-slate-400"><th className="py-1 pr-4 font-medium">Learner</th><th className="pr-4 font-medium">State</th><th className="pr-4 font-medium">{a.kind === "exam" ? "Exam" : "Labs"}</th><th className="pr-4 font-medium">Points</th><th className="font-medium">Last active</th></tr></thead>
                  <tbody>{a.rows.map((r) => <tr key={r.learner} className="border-t border-slate-800 text-slate-200"><th scope="row" className="py-1.5 pr-4 text-left font-normal">{r.learner}</th><td className="whitespace-nowrap pr-4">{STATE[r.state]}{r.late && <span className="text-amber-300">{r.state === "done" ? ", late" : ", overdue"}</span>}</td><td className="pr-4"><Progress a={a} row={r} /></td><td className="pr-4">{r.points === null ? "–" : a.kind === "exam" ? `${r.points}%` : r.points}</td><td className="whitespace-nowrap">{r.last ? ago(r.last, now) : "–"}</td></tr>)}</tbody>
                </table>
              </div>
            ) : <p className="mt-1 text-sm text-slate-400">No learner is known yet. People appear here once they have an account, or have picked a name and started a lab.</p>}
            <details className="mt-1 text-sm text-slate-300"><summary className="cursor-pointer text-slate-400">The labs</summary><ol className="mt-1 list-decimal pl-6">{a.labs.map((l) => <li key={l.number}>{l.title} <span className="text-slate-400">{l.module.replace("_", " ")}, {l.difficulty}</span></li>)}</ol></details>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

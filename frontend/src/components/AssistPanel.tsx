"use client";

import { Bot, Loader2, MessageCircleQuestion, PenLine, Route, Send } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { api } from "@/lib/api";
import type { Debrief, Explanation, LabPayload, TutorTurn } from "@/lib/types";
import { inputClass } from "./Panel";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const VERDICT = {
  right: { label: "Right", style: "border-emerald-700 bg-emerald-950/30 text-emerald-100" },
  partly: { label: "Partly right", style: "border-amber-700 bg-amber-950/30 text-amber-100" },
  wrong: { label: "Not yet", style: "border-rose-800 bg-rose-950/30 text-rose-100" },
};
const button = "flex items-center gap-2 rounded-lg border border-violet-700 bg-violet-950/40 px-3 py-2 text-sm font-medium text-violet-100 hover:bg-violet-900/40 disabled:opacity-50";

function Tutor({ labId, onAsked }: { labId: string; onAsked: (lab: LabPayload) => void }) {
  const [turns, setTurns] = useState<TutorTurn[]>([]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const log = useRef<HTMLDivElement>(null);
  useEffect(() => { api.tutorHistory(labId).then(setTurns, () => setTurns([])); }, [labId]);
  useEffect(() => { log.current?.scrollTo({ top: log.current.scrollHeight }); }, [turns, busy]);

  const send = async (e: FormEvent) => {
    e.preventDefault();
    const asked = text.trim();
    if (!asked || busy) return;
    setBusy(true);
    setError(null);
    setTurns((t) => [...t, { role: "user", text: asked }]);
    setText("");
    try {
      const r = await api.tutor(labId, asked);
      setTurns((t) => [...t, { role: "assistant", text: r.reply }]);
      onAsked(r.lab);
    } catch (err) {
      setError(message(err));
      setTurns((t) => t.slice(0, -1));
      setText(asked);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2">
      <div ref={log} role="log" aria-label="Conversation with the tutor" tabIndex={0} className="max-h-80 space-y-2 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 text-sm">
        {!turns.length && <p className="text-slate-400">Ask about what you see, for example &ldquo;why is this member down?&rdquo;. The tutor knows your commands and answers with a pointer or a question, not the solution.</p>}
        {turns.map((t, i) => <p key={i} className={`whitespace-pre-wrap break-words ${t.role === "user" ? "text-slate-400" : "text-slate-100"}`}><span className="font-semibold">{t.role === "user" ? "You: " : "Tutor: "}</span>{t.text}</p>)}
        {busy && <p className="flex items-center gap-2 text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Thinking…</p>}
      </div>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      <form onSubmit={send} className="flex gap-2">
        <input className={inputClass} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} aria-label="Question for the tutor" autoComplete="off" />
        <button type="submit" disabled={busy || !text.trim()} className={button}><Send className="h-4 w-4" aria-hidden /> Ask</button>
      </form>
    </div>
  );
}

function Explain({ labId }: { labId: string }) {
  const [text, setText] = useState("");
  const [result, setResult] = useState<Explanation | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const send = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try { setResult(await api.explain(labId, text.trim())); } catch (err) { setError(message(err)); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={send} className="space-y-2">
      <label className="block text-sm text-slate-300">What is wrong, and how does that cause what the users see?
        <textarea rows={4} maxLength={2000} className={`${inputClass} mt-1`} value={text} onChange={(e) => setText(e.target.value)} /></label>
      <button type="submit" disabled={busy || !text.trim()} className={button}>{busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <PenLine className="h-4 w-4" aria-hidden />} Check my explanation</button>
      <div aria-live="polite">
        {error && <p className="text-sm text-rose-300">{error}</p>}
        {result && (
          <div className={`rounded-md border p-3 text-sm ${VERDICT[result.verdict].style}`}>
            <p><b>{VERDICT[result.verdict].label}.</b> {result.feedback}</p>
            {result.missing.length > 0 && <ul className="mt-2 list-disc space-y-1 pl-5">{result.missing.map((m) => <li key={m}>{m}</li>)}</ul>}
          </div>
        )}
      </div>
    </form>
  );
}

function DebriefView({ labId }: { labId: string }) {
  const [data, setData] = useState<Debrief | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const load = async () => {
    setBusy(true);
    setError(null);
    try { setData(await api.debrief(labId)); } catch (e) { setError(message(e)); } finally { setBusy(false); }
  };
  if (!data) {
    return <div><button type="button" onClick={load} disabled={busy} className={button}>{busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Route className="h-4 w-4" aria-hidden />} Review how I worked</button>{error && <p role="alert" className="mt-2 text-sm text-rose-300">{error}</p>}</div>;
  }
  const list = (title: string, items: string[], ordered = false) => items.length > 0 && (
    <div><h5 className="font-semibold text-slate-100">{title}</h5>{ordered ? <ol className="list-decimal space-y-1 pl-5">{items.map((x) => <li key={x}>{x}</li>)}</ol> : <ul className="list-disc space-y-1 pl-5">{items.map((x) => <li key={x}>{x}</li>)}</ul>}</div>
  );
  return (
    <div className="space-y-3 break-words text-sm text-slate-300">
      {list("What helped", data.helped)}{list("Detours", data.detours)}{list("A faster route", data.faster_route, true)}
      <p><span className="font-semibold text-slate-100">Next time:</span> {data.next_time}</p>
    </div>
  );
}

/** AI help with the open lab. Not shown in an exam, or when no provider is set up. */
export function AssistPanel({ lab, provider, onLabChange }: { lab: LabPayload; provider: string; onLabChange: (lab: LabPayload) => void }) {
  const labId = lab.spec.metadata.lab_id, finished = Boolean(lab.solved_at || lab.solution);
  const [open, setOpen] = useState<"tutor" | "explain" | null>(null);
  return (
    <section aria-label="AI help" className="space-y-3 rounded-lg border border-violet-900 bg-slate-950/50 p-4">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Bot className="h-4 w-4 text-violet-300" aria-hidden /> AI help</h3>
      <p className="text-xs text-slate-400">
        {provider === "Ollama" ? "Answered by the Ollama model on your own machines." : `This lab, your commands and what you write are sent to ${provider}.`} Answers can be wrong.{finished ? "" : " Each question to the tutor costs 3 points, 15 at most."}
      </p>
      <div className="flex flex-wrap gap-2">
        <button type="button" aria-expanded={open === "tutor"} onClick={() => setOpen(open === "tutor" ? null : "tutor")} className={button}><MessageCircleQuestion className="h-4 w-4" aria-hidden /> Ask the tutor</button>
        <button type="button" aria-expanded={open === "explain"} onClick={() => setOpen(open === "explain" ? null : "explain")} className={button}><PenLine className="h-4 w-4" aria-hidden /> Explain it in my own words</button>
      </div>
      {open === "tutor" && <Tutor labId={labId} onAsked={onLabChange} />}
      {open === "explain" && <Explain labId={labId} />}
      {finished && <DebriefView labId={labId} />}
    </section>
  );
}

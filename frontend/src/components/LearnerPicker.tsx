"use client";

import { User } from "lucide-react";
import { useState } from "react";

import { api } from "@/lib/api";
import { setLearnerName } from "@/lib/learner";

/** Picks the name that labs, scores and exams are kept under. */
export function LearnerPicker({ name }: { name: string }) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [known, setKnown] = useState<string[]>([]);
  const show = () => {
    setText(name);
    setOpen(true);
    api.learners().then(setKnown, () => setKnown([]));
  };
  if (!open) {
    return <button type="button" onClick={show} className="flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-1 text-slate-200 hover:bg-slate-700"><User className="h-3.5 w-3.5" aria-hidden /> {name || "Who is learning?"}</button>;
  }
  return (
    <form className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); setLearnerName(text.trim().replace(/\s+/g, " ")); setOpen(false); }} onKeyDown={(e) => { if (e.key === "Escape") setOpen(false); }}>
      <input autoFocus list="learners" maxLength={40} value={text} onChange={(e) => setText(e.target.value)} aria-label="Your name" placeholder="Your name (empty: show all)" className="w-48 rounded-md border border-slate-600 bg-slate-950 px-2 py-1 text-slate-100 placeholder:text-slate-400" />
      <datalist id="learners">{known.map((k) => <option key={k} value={k} />)}</datalist>
      <button type="submit" className="rounded-md bg-slate-700 px-2.5 py-1 text-white hover:bg-slate-600">Use</button>
    </form>
  );
}

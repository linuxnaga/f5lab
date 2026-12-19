"use client";

import { X } from "lucide-react";
import { useEffect, useRef } from "react";

export type TourStep = { key: string; title: string; text: string };
/** The way through the toolkit, with a made-up config that has planted faults. */
export const TOUR: TourStep[] = [
  { key: "health", title: "Start with the Health report", text: "This demo config has about 35 planted faults. The report runs every check at once and puts the worst problems first. Open a finding to read why it matters." },
  { key: "ltm", title: "Follow a connection", text: "The LTM viewer draws each virtual server with its pools and nodes. Type an address in the connection tracer to see which virtual server answers and what happens next." },
  { key: "fix", title: "Turn findings into commands", text: "Fix commands writes tmsh for the faults the config spells out, with a script to undo them. Nothing is run for you." },
  { key: "review", title: "Check a change before you make it", text: "Put your own tmsh commands next to the config. Change review shows what they touch, how risky that is, and how to go back." },
  { key: "sanitize", title: "Clean a config before you share it", text: "The sanitizer replaces names, addresses and secrets, and keeps subnets and references working." },
  { key: "start", title: "Now try your own", text: "Drop a UCS, a qkview or a bigip.conf here. It stays in this browser. Press Cmd or Ctrl and K anywhere to find a tool." },
];

export function Tour({ step, onStep, onEnd }: { step: number; onStep: (i: number) => void; onEnd: () => void }) {
  const s = TOUR[step], last = step === TOUR.length - 1, title = useRef<HTMLHeadingElement>(null);
  // Each step changes the page behind it, so the new step is read out and Tab starts here.
  useEffect(() => { title.current?.focus(); }, [step]);
  return (
    <section aria-label="Guided tour" onKeyDown={(e) => { if (e.key === "Escape") onEnd(); }} className="fixed inset-x-3 bottom-3 z-40 rounded-xl border border-cyan-700 bg-slate-900 p-4 shadow-2xl sm:left-auto sm:w-96">
      <div className="flex items-start gap-3">
        <div className="flex-1">
          <p className="text-xs text-slate-400">Step {step + 1} of {TOUR.length}</p>
          <h2 ref={title} tabIndex={-1} className="font-semibold text-white outline-none">{s.title}</h2>
        </div>
        <button type="button" onClick={onEnd} aria-label="End the tour" className="grid h-9 w-9 place-items-center rounded-md text-slate-300 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500"><X className="h-4 w-4" aria-hidden /></button>
      </div>
      <p className="mt-2 text-sm text-slate-300">{s.text}</p>
      <div className="mt-3 flex justify-between gap-2">
        <button type="button" disabled={step === 0} onClick={() => onStep(step - 1)} className="min-h-9 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-cyan-500">Back</button>
        <button type="button" onClick={() => (last ? onEnd() : onStep(step + 1))} className="min-h-9 rounded-md bg-cyan-700 px-4 text-sm font-semibold text-white hover:bg-cyan-800 focus-visible:outline-2 focus-visible:outline-cyan-300">{last ? "Done" : "Next"}</button>
      </div>
    </section>
  );
}

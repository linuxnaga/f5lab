"use client";

import { SquareTerminal } from "lucide-react";
import { useEffect, useRef, useState, type KeyboardEvent } from "react";

import { api } from "@/lib/api";

type Node = { node: string; prompt: string };
type Line = { node: string; prompt: string; command: string; output: string };

/** Typed commands answered from the lab's configuration. Nothing runs anywhere. */
export function SimConsole({ labId, nodes }: { labId: string; nodes: Node[] }) {
  const [at, setAt] = useState(nodes[0].node);
  const [prompts, setPrompts] = useState<Record<string, string>>(() => Object.fromEntries(nodes.map((n) => [n.node, n.prompt])));
  const [lines, setLines] = useState<Line[]>([]);
  const [command, setCommand] = useState("");
  const [recall, setRecall] = useState(-1);
  const [busy, setBusy] = useState(false);
  const log = useRef<HTMLDivElement>(null), input = useRef<HTMLInputElement>(null);

  useEffect(() => { log.current?.scrollTo({ top: log.current.scrollHeight }); }, [lines]);

  const send = async (text: string) => {
    const typed = text.trim();
    if (!typed || busy) return;
    if (typed === "clear") { setLines([]); setCommand(""); return; }
    setBusy(true);
    let output: string, prompt = prompts[at];
    try {
      const r = await api.console(labId, at, typed);
      output = r.output;
      prompt = r.prompt;
    } catch (e) {
      output = e instanceof Error ? e.message : String(e);
    }
    setLines((l) => [...l, { node: at, prompt, command: typed, output }].slice(-200));
    setPrompts((p) => ({ ...p, [at]: prompt }));
    setCommand("");
    setRecall(-1);
    setBusy(false);
    input.current?.focus();
  };
  // Arrow up and down bring back earlier commands, as a shell does.
  const keys = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
    const past = lines.map((l) => l.command).reverse();
    const next = Math.max(-1, Math.min(past.length - 1, recall + (e.key === "ArrowUp" ? 1 : -1)));
    e.preventDefault();
    setRecall(next);
    setCommand(next < 0 ? "" : past[next]);
  };

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h4 className="mr-1 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400"><SquareTerminal className="h-4 w-4 text-cyan-400" aria-hidden /> Simulated console</h4>
        {nodes.map((n) => (
          <button key={n.node} type="button" aria-pressed={n.node === at} onClick={() => { setAt(n.node); input.current?.focus(); }} className={`rounded px-2 py-0.5 font-mono text-xs ${n.node === at ? "bg-rose-700 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"}`}>{n.node}</button>
        ))}
        <button type="button" onClick={() => void send("help")} className="ml-auto text-xs text-cyan-300 underline underline-offset-2 hover:text-cyan-100">What can I type?</button>
      </div>
      <div className="rounded-lg border border-slate-700 bg-slate-950 font-mono text-xs text-slate-200">
        <div ref={log} role="log" aria-label="Console output" tabIndex={0} className="max-h-96 min-h-24 overflow-auto p-3">
          {!lines.length && <p className="font-sans text-slate-400">Try <span className="font-mono text-slate-200">tmsh show ltm pool members</span> on the BIG-IP, or <span className="font-mono text-slate-200">curl -v</span> on the client. The answers come from the lab&apos;s configuration; no real BIG-IP is involved.</p>}
          {lines.map((l, i) => (
            <div key={i} className="mb-2"><p className="whitespace-pre-wrap break-all"><span className="text-emerald-300">{l.prompt}</span> {l.command}</p><pre className="whitespace-pre-wrap break-words text-slate-300">{l.output}</pre></div>
          ))}
        </div>
        <form className="flex items-center gap-2 border-t border-slate-800 p-2" onSubmit={(e) => { e.preventDefault(); void send(command); }}>
          <span className="hidden max-w-[45%] shrink-0 truncate sm:inline text-emerald-300" aria-hidden>{prompts[at]}</span>
          <input ref={input} value={command} maxLength={500} onChange={(e) => setCommand(e.target.value)} onKeyDown={keys} aria-label={`Command on ${at}`} autoComplete="off" autoCapitalize="off" autoCorrect="off" spellCheck={false} className="min-w-0 flex-1 bg-transparent py-1 text-slate-100 focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500" />
          <button type="submit" disabled={busy || !command.trim()} className="rounded-md border border-slate-600 px-3 py-1 font-sans text-slate-100 hover:bg-slate-800 disabled:opacity-50">Run</button>
        </form>
      </div>
    </div>
  );
}

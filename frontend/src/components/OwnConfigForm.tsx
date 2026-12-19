"use client";

import { FileUp, Loader2, Wand2 } from "lucide-react";
import { useState } from "react";

import { api } from "@/lib/api";
import type { LabPayload, OwnVirtual } from "@/lib/types";
import { inputClass } from "./Panel";

/** For trainers: one of your own virtual servers, with a fault put in. */
export function OwnConfigForm({ tmos, onLab }: { tmos: string; onLab: (lab: LabPayload) => void }) {
  const [config, setConfig] = useState("");
  const [found, setFound] = useState<OwnVirtual[] | null>(null);
  const [virtual, setVirtual] = useState("");
  const [fault, setFault] = useState("random");
  const [ticket, setTicket] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const read = (text: string) =>
    act(async () => {
      setConfig(text);
      setFound(null);
      setVirtual("");
      const rows = await api.inspectConfig(text);
      setFound(rows);
      setVirtual(rows.find((r) => !r.reason)?.name ?? "");
      setFault("random");
    });
  const usable = found?.filter((r) => !r.reason) ?? [], not = found?.filter((r) => r.reason) ?? [];
  const chosen = usable.find((r) => r.name === virtual);

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-300">Take one virtual server from your own bigip.conf and put a fault in it. The config goes to your LabForge server only, which does not keep it; the lab keeps object names but not your addresses or iRules.</p>
      <label className="flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-dashed border-slate-600 px-3 py-3 text-sm text-slate-200 hover:border-cyan-600">
        <FileUp className="h-4 w-4" aria-hidden /> Choose bigip.conf
        <input type="file" accept=".conf,.scf,.txt" className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void f.text().then(read); }} />
      </label>
      <details className="text-sm text-slate-300"><summary className="cursor-pointer">Or paste it</summary>
        <textarea aria-label="Config text" rows={6} spellCheck={false} className={`${inputClass} mt-2 font-mono text-xs`} value={config} onChange={(e) => { setConfig(e.target.value); setFound(null); }} />
        <button type="button" disabled={busy || !config.trim()} onClick={() => read(config)} className="mt-2 rounded-md border border-slate-600 px-3 py-1.5 hover:bg-slate-800 disabled:opacity-50">Find virtual servers</button>
      </details>
      <div aria-live="polite" className="space-y-3">
        {error && <p className="rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
        {found && !usable.length && <p className="text-sm text-amber-200">{found.length ? `None of the ${found.length} virtual servers can be used. ${found[0].name}: ${found[0].reason}.` : "This text has no virtual servers. Use bigip.conf, or the output of tmsh list ltm."}</p>}
      </div>
      {chosen && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void act(async () => onLab(await api.labFromConfig({ config, virtual, fault, ticket, tmos_version: tmos }))); }}>
          <label className="block text-sm text-slate-300">Virtual server
            <select className={`${inputClass} mt-1`} value={virtual} onChange={(e) => { setVirtual(e.target.value); setFault("random"); }}>{usable.map((r) => <option key={r.name} value={r.name}>{r.name} ({r.service} {r.port})</option>)}</select></label>
          {not.length > 0 && <p className="text-xs text-slate-400">{not.length} more cannot be used, for example {not[0].name}: {not[0].reason}.</p>}
          <label className="block text-sm text-slate-300">Fault
            <select className={`${inputClass} mt-1`} value={fault} onChange={(e) => setFault(e.target.value)}><option value="random">Surprise me</option>{chosen.faults.map((f) => <option key={f.key} value={f.key}>{f.title} ({f.difficulty})</option>)}</select></label>
          <label className="block text-sm text-slate-300">Your own ticket text (optional)
            <textarea rows={3} maxLength={2000} className={`${inputClass} mt-1`} value={ticket} onChange={(e) => setTicket(e.target.value)} placeholder="Leave empty to use one that fits the fault" /></label>
          <details className="text-xs text-slate-400"><summary className="cursor-pointer">What will differ from your config</summary><ul className="mt-1 list-disc space-y-1 pl-4">{chosen.notes.map((n) => <li key={n}>{n}</li>)}</ul></details>
          <button type="submit" disabled={busy} className="flex w-full items-center justify-center gap-2 rounded-lg bg-rose-600 px-3 py-2.5 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50">
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Wand2 className="h-4 w-4" aria-hidden />} Build this lab
          </button>
        </form>
      )}
    </div>
  );
}

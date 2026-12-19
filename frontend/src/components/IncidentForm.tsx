"use client";

import { Eye, Loader2, Sparkles } from "lucide-react";
import { useState } from "react";

import { api } from "@/lib/api";
import type { Difficulty, IncidentPreview, LabPayload, Module, Provider } from "@/lib/types";
import { inputClass } from "./Panel";

/** A lab from a ticket or postmortem. Two steps: see what is replaced, then send it. */
export function IncidentForm({ module, difficulty, tmos, provider, providerName, onLab }: { module: Module; difficulty: Difficulty; tmos: string; provider: Provider; providerName: string | null; onLab: (lab: LabPayload) => void }) {
  const [text, setText] = useState("");
  const [also, setAlso] = useState("");
  const [preview, setPreview] = useState<IncidentPreview | null>(null);
  const [edited, setEdited] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const words = also.split(/[,\n]/).map((w) => w.trim()).filter(Boolean);
  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const show = () => act(async () => { const p = await api.incidentPreview(text, words); setPreview(p); setEdited(p.text); });

  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-300">Paste a ticket or postmortem and get a lab with the same cause. Addresses, host names, mail addresses, passwords, keys and ticket numbers are replaced on your LabForge server first.</p>
      {!preview ? (
        <>
          <label className="block text-sm text-slate-300">Incident
            <textarea rows={8} maxLength={12000} className={`${inputClass} mt-1`} value={text} onChange={(e) => setText(e.target.value)} placeholder="What users saw, what you found, and what fixed it" /></label>
          <label className="block text-sm text-slate-300">Also replace these words
            <input className={`${inputClass} mt-1`} value={also} onChange={(e) => setAlso(e.target.value)} placeholder="Names of people, companies, projects" /></label>
          <p className="text-xs text-slate-400">Names have no fixed form, so they cannot all be found. List them here, separated by commas.</p>
          <button type="button" disabled={busy || !text.trim()} onClick={show} className="flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/50 px-4 py-2.5 text-sm font-semibold text-cyan-100 hover:bg-cyan-900/50 disabled:opacity-60">
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />} Show what will be sent
          </button>
        </>
      ) : (
        <>
          <label className="block text-sm text-slate-300">This is what will be sent{providerName ? ` to ${providerName}` : ""}. Read it, and change anything you do not want to share.
            <textarea rows={10} maxLength={12000} className={`${inputClass} mt-1`} value={edited} onChange={(e) => setEdited(e.target.value)} /></label>
          <details className="text-xs text-slate-300"><summary className="cursor-pointer">{preview.replaced.length ? `${preview.replaced.length} things replaced` : "Nothing was replaced"}</summary>
            <ul className="mt-1 space-y-1">{preview.replaced.map((r) => <li key={r.kind + r.from} className="break-all"><span className="text-slate-400">{r.kind}:</span> {r.from} → {r.to}</li>)}</ul></details>
          <div className="flex gap-2">
            <button type="button" disabled={busy} onClick={() => setPreview(null)} className="rounded-lg border border-slate-600 px-3 py-2 text-sm text-slate-200 hover:bg-slate-800">Back</button>
            <button type="button" disabled={busy || !providerName} onClick={() => act(async () => onLab(await api.labFromIncident({ text: edited, also: words, module, difficulty, tmos_version: tmos, provider })))} className="flex flex-1 items-center justify-center gap-2 rounded-lg bg-rose-600 px-3 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50">
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Sparkles className="h-4 w-4" aria-hidden />} {busy ? "Designing the lab…" : "Build the lab"}
            </button>
          </div>
        </>
      )}
      {!providerName && <p className="text-sm text-amber-200">No AI provider is set up on the backend, so you can see the replaced text but not build the lab.</p>}
      {error && <p role="alert" className="rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
    </div>
  );
}

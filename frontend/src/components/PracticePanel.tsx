"use client";

import { BookOpenCheck, Boxes, CheckCircle2, Combine, HeartPulse, Loader2, Send, Workflow, XCircle } from "lucide-react";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { DiagnosisResult, LabPayload, Practice } from "@/lib/types";
import { SimConsole } from "./SimConsole";
import type { Deliver } from "./StartPage";
import { inputClass } from "./Panel";

const VALUE_TEXT = {
  match: "Your new value is the same as the official fix.",
  differs: "Your new value is not the one in the official fix. It may still work: compare them in the review.",
  not_given: "",
};

/** Solve a lab from its configuration alone: read it in the toolkit, then say what is wrong. */
export function PracticePanel({ lab, onLabChange, deliver }: { lab: LabPayload; onLabChange: (lab: LabPayload) => void; deliver?: Deliver }) {
  const labId = lab.spec.metadata.lab_id;
  const finished = Boolean(lab.solved_at || lab.solution);
  const [practice, setPractice] = useState<Practice | null>(null);
  const [object, setObject] = useState("");
  const [setting, setSetting] = useState("");
  const [value, setValue] = useState("");
  const [changeIt, setChangeIt] = useState(false);
  const [result, setResult] = useState<DiagnosisResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let gone = false;
    api.practice(labId).then((p) => !gone && setPractice(p), (e) => !gone && setError(e instanceof Error ? e.message : String(e)));
    return () => { gone = true; };
  }, [labId]);

  if (!practice) {
    return error ? <p role="alert" className="text-sm text-rose-300">{error}</p> : <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Writing the lab out as BIG-IP config…</p>;
  }

  const chosen = practice.objects.find((o) => o.id === object);
  const chosenSetting = chosen?.settings.find((s) => s.name === setting);
  const missing = object === "missing";
  const pair = practice.boxes.length > 1;
  const files = practice.boxes.flatMap((b) => {
    const box = `${b.node} (lab ${labId})`;
    return [{ name: pair ? `bigip.conf (from ${box})` : box, text: b.config }, ...b.policies.map((p) => ({ name: pair ? `${p.name} (from ${box})` : p.name, text: p.text })),
      ...(b.state ? [{ name: pair ? `tmsh show (from ${box})` : `tmsh show (lab ${labId})`, text: b.state }] : [])];
  });
  const openHealth = () => deliver?.("health", { text: practice.boxes[0].config, name: files[0].name, share: true, pair: files });
  const openPair = () => deliver?.("ha", { pair: practice.boxes.map((b) => ({ name: `${b.node} (lab ${labId})`, text: b.config })) });

  const pickSetting = (name: string) => {
    setSetting(name);
    setChangeIt(false);
    setValue(chosen?.settings.find((s) => s.name === name)?.value ?? "");
  };
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.diagnose(labId, { object, setting, ...(changeIt && !missing ? { value } : {}) });
      setResult(r);
      onLabChange({ ...r.lab, notes: lab.notes });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const left = lab.exam ? lab.exam.answers_max - lab.exam.answers : null;
  const cyan = "flex items-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-900/40";

  return (
    <section aria-label="Practice" className="space-y-4 rounded-lg border border-slate-700 bg-slate-950/50 p-4">
      <div>
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><BookOpenCheck className="h-4 w-4 text-cyan-400" aria-hidden /> Practice without a hypervisor</h3>
        <p className="mt-1 text-sm text-slate-400">Read the lab&apos;s configuration in the toolkit, find what causes the ticket, then name it below.</p>
      </div>

      {deliver && (
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={openHealth} className={cyan}><HeartPulse className="h-4 w-4" aria-hidden /> Open the config in the toolkit</button>
          {pair && <button type="button" onClick={openPair} className={cyan}><Combine className="h-4 w-4" aria-hidden /> Open both units in the HA pair check</button>}
          {lab.spec.practice_only && <button type="button" onClick={() => deliver("apm", { text: practice.boxes[0].config, name: files[0].name, share: true })} className={cyan}><Workflow className="h-4 w-4" aria-hidden /> Open the access policy</button>}
          {pair && <button type="button" onClick={() => deliver("fleet", { pair: files })} className={cyan}><Boxes className="h-4 w-4" aria-hidden /> Fleet view</button>}
        </div>
      )}

      <div>
        <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">What is true around the BIG-IP</h4>
        <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-300">{practice.facts.map((f) => <li key={f} className="break-words">{f}</li>)}</ul>
      </div>

      {practice.console ? <SimConsole labId={labId} nodes={practice.console.nodes} /> : <p className="text-sm text-slate-400">This lab does things the simulation does not know, so it has no simulated console or live state.</p>}

      {!finished && left !== 0 && (
        <form className="space-y-3 border-t border-slate-800 pt-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Your diagnosis{practice.total && practice.total > 1 ? ` (${result?.found ?? practice.found} of ${practice.total} things found)` : ""}{left !== null ? ` (${left} of ${lab.exam?.answers_max} answers left)` : ""}
          </h4>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-sm text-slate-300">What is wrong?
              <select className={`${inputClass} mt-1`} value={object} onChange={(e) => { setObject(e.target.value); setSetting(""); setChangeIt(false); }}>
                <option value="">Pick an object</option>
                {practice.objects.map((o) => <option key={o.id} value={o.id}>{o.name} ({o.kind}{o.node ? `, ${o.node}` : ""})</option>)}
              </select>
            </label>
            <label className="text-sm text-slate-300">{missing ? "What kind of object?" : "Which setting?"}
              <select className={`${inputClass} mt-1`} value={setting} disabled={!chosen} onChange={(e) => pickSetting(e.target.value)}>
                <option value="">{missing ? "Pick a kind" : "Pick a setting"}</option>
                {chosen?.settings.map((s) => <option key={s.name} value={s.name}>{s.name}{missing || s.set ? "" : " (not set)"}</option>)}
              </select>
            </label>
          </div>
          {chosenSetting && !missing && (
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input type="checkbox" checked={changeIt} onChange={(e) => setChangeIt(e.target.checked)} className="accent-cyan-500" /> Also change it (optional: you can compare your version afterwards)
              </label>
              {changeIt ? (
                <label className="block text-sm text-slate-300">New value (empty takes the setting away)
                  <textarea className={`${inputClass} mt-1 font-mono text-xs`} rows={Math.min(14, Math.max(2, value.split("\n").length))} value={value} onChange={(e) => setValue(e.target.value)} spellCheck={false} />
                </label>
              ) : (
                <pre tabIndex={0} aria-label="Current value" className="max-h-40 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">{chosenSetting.value || "(not set)"}</pre>
              )}
            </div>
          )}
          <button type="submit" disabled={busy || !object || !setting} className="flex items-center gap-2 rounded-lg bg-emerald-700 px-3 py-2 text-sm font-semibold text-white hover:bg-emerald-600 disabled:opacity-50">
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Send className="h-4 w-4" aria-hidden />} {lab.exam ? "Submit answer" : "Check my diagnosis"}
          </button>
        </form>
      )}
      {lab.exam && left === 0 && <p className="text-sm text-slate-300">You have used all your answers for this lab. The report shows how you did when the exam is over.</p>}

      <div aria-live="polite">
        {error && <p className="rounded-md border border-rose-800 bg-rose-950/40 p-2 text-sm text-rose-200">{error}</p>}
        {!error && result && result.setting_ok === undefined && <p className="rounded-md border border-slate-700 bg-slate-900 p-2 text-sm text-slate-200">Answer recorded.</p>}
        {!error && result && result.setting_ok !== undefined && (
          <p className={`flex items-start gap-2 rounded-md border p-2 text-sm ${result.setting_ok ? "border-emerald-700 bg-emerald-950/30 text-emerald-100" : "border-rose-800 bg-rose-950/30 text-rose-100"}`}>
            {result.setting_ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> : <XCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />}
            <span>
              {result.solved ? "That is the cause. Solved." : result.again ? "You found this one already." : result.setting_ok ? `Right, that is part of it: ${result.found} of ${result.total} found.` : result.object_ok ? "You are at the right object, but that setting is fine." : "Not this one. It does not cause the ticket."}
              {result.setting_ok && result.value ? ` ${VALUE_TEXT[result.value]}` : ""}
            </span>
          </p>
        )}
      </div>
    </section>
  );
}

"use client";

import { BookOpen, Clock, Loader2, FileCog, PenLine, Search, Sparkles, Wand2, WifiOff } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { api } from "@/lib/api";
import type { LabPayload, CatalogScenario, Difficulty, Meta, Module, Provider } from "@/lib/types";
import { OwnConfigForm } from "./OwnConfigForm";
import { Panel, Pill, inputClass } from "./Panel";

export const MODULE_LABELS: Record<Module, string> = {
  LTM: "LTM",
  DNS: "DNS",
  ASM_WAF: "WAF",
  AFM: "AFM",
  APM: "APM",
};

const DIFFICULTY_STYLE: Record<Difficulty, string> = {
  Beginner: "text-emerald-300 border-emerald-800 bg-emerald-950/40",
  Intermediate: "text-amber-300 border-amber-800 bg-amber-950/40",
  Expert: "text-rose-300 border-rose-800 bg-rose-950/40",
};

export interface ComposerValue {
  module: Module;
  difficulty: Difficulty;
  tmos_version: string;
  custom_scenario_prompt: string;
  provider: Provider;
  scenario_key?: string;
}

type Mode = "catalog" | "custom" | "own";

export function ScenarioComposer({
  meta,
  llm,
  busy,
  onGenerate,
  onLab,
}: {
  meta: Meta | null;
  llm: { openai: boolean; gemini: boolean } | null;
  busy: boolean;
  onGenerate: (value: ComposerValue) => void;
  onLab: (lab: LabPayload) => void;
}) {
  const [mode, setMode] = useState<Mode>("catalog");
  const [value, setValue] = useState<ComposerValue>({
    module: "LTM",
    difficulty: "Intermediate",
    tmos_version: "17.5.1",
    custom_scenario_prompt: "",
    provider: "auto",
  });
  const [catalog, setCatalog] = useState<CatalogScenario[]>([]);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [difficultyFilter, setDifficultyFilter] = useState<Difficulty | "All">("All");
  const [offlineOnly, setOfflineOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    api
      .scenarios()
      .then((res) => setCatalog(res.scenarios))
      .catch((e) => setCatalogError(e instanceof Error ? e.message : String(e)));
  }, []);

  const set = <K extends keyof ComposerValue>(key: K, v: ComposerValue[K]) => setValue((prev) => ({ ...prev, [key]: v }));
  const hasLlm = Boolean(llm?.openai || llm?.gemini);

  const modules = meta?.modules ?? (["LTM", "DNS", "ASM_WAF", "AFM", "APM"] as Module[]);
  const difficulties = meta?.difficulties ?? (["Beginner", "Intermediate", "Expert"] as Difficulty[]);
  const versions = meta?.tmos_versions ?? ["17.5.1"];
  const presets = meta?.presets ?? [];

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalog.filter(
      (s) =>
        s.module === value.module &&
        (difficultyFilter === "All" || s.difficulty === difficultyFilter) &&
        (!offlineOnly || s.offline_ready) &&
        (!q || s.title.toLowerCase().includes(q) || s.symptom.toLowerCase().includes(q)),
    );
  }, [catalog, value.module, difficultyFilter, offlineOnly, query]);

  const counts = useMemo(() => {
    const out: Partial<Record<Module, number>> = {};
    catalog.forEach((s) => (out[s.module] = (out[s.module] ?? 0) + 1));
    return out;
  }, [catalog]);

  const selectedScenario = catalog.find((s) => s.key === selected) ?? null;
  const selectedBlocked = selectedScenario !== null && !selectedScenario.offline_ready && !hasLlm;

  const generate = () => {
    if (mode === "catalog") {
      if (!selectedScenario) return;
      onGenerate({
        ...value,
        module: selectedScenario.module,
        difficulty: selectedScenario.difficulty,
        custom_scenario_prompt: "",
        scenario_key: selectedScenario.key,
      });
    } else {
      onGenerate({ ...value, scenario_key: undefined });
    }
  };

  const providerNote =
    value.provider === "auto" ? (llm?.openai ? "OpenAI" : llm?.gemini ? "Gemini" : "built-in scenario library (no LLM key on the server)") : value.provider;

  return (
    <Panel title="Scenario Composer" icon={<Wand2 className="h-4 w-4 text-rose-400" />}>
      <div className="space-y-4">
        <div role="tablist" className="grid grid-cols-3 gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
          {(
            [
              ["catalog", "Scenario catalog", <BookOpen key="i" className="h-3.5 w-3.5" />],
              ["custom", "Custom prompt", <PenLine key="i" className="h-3.5 w-3.5" />],
              ["own", "Your config", <FileCog key="i" className="h-3.5 w-3.5" />],
            ] as const
          ).map(([m, label, icon]) => (
            <button
              key={m}
              role="tab"
              aria-selected={mode === m}
              type="button"
              onClick={() => setMode(m)}
              className={`flex items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-semibold ${
                mode === m ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {icon}
              {label}
            </button>
          ))}
        </div>

        {mode === "own" && <OwnConfigForm tmos={value.tmos_version} onLab={onLab} />}
        {mode !== "own" && (
        <>
        <div>
          <label className="mb-2 block text-xs font-medium text-slate-400">Module</label>
          <div className="flex flex-wrap gap-2">
            {modules.map((m) => (
              <Pill
                key={m}
                active={value.module === m}
                onClick={() => {
                  set("module", m);
                  setSelected(null);
                }}
              >
                {MODULE_LABELS[m]}
                {mode === "catalog" && counts[m] ? <span className="ml-1 text-slate-400">{counts[m]}</span> : null}
              </Pill>
            ))}
          </div>
        </div>

        {mode === "catalog" ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {(["All", ...difficulties] as const).map((d) => (
                <Pill key={d} active={difficultyFilter === d} onClick={() => setDifficultyFilter(d)}>
                  {d}
                </Pill>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" />
                <input className={`${inputClass} pl-8`} placeholder="Search scenarios" value={query} onChange={(e) => setQuery(e.target.value)} />
              </div>
              <label className="flex shrink-0 items-center gap-1.5 text-[11px] text-slate-400" title="Show only scenarios that run without an LLM key">
                <input type="checkbox" className="accent-cyan-500" checked={offlineOnly} onChange={(e) => setOfflineOnly(e.target.checked)} />
                Offline only
              </label>
            </div>

            {catalogError && <p className="text-xs text-rose-300">Could not load the catalog: {catalogError}</p>}

            <ul role="listbox" aria-label="Scenarios" className="max-h-[360px] space-y-2 overflow-y-auto pr-1">
              {visible.map((s) => {
                const active = s.key === selected;
                const needsLlm = !s.offline_ready && !hasLlm;
                return (
                  <li key={s.key} role="presentation">
                    <button
                      type="button"
                      role="option"
                      aria-selected={active}
                      onClick={() => setSelected(s.key)}
                      className={`w-full rounded-lg border p-3 text-left transition ${
                        active ? "border-rose-500 bg-rose-500/10" : "border-slate-800 bg-slate-950/50 hover:border-slate-600"
                      } ${needsLlm ? "opacity-60" : ""}`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-sm font-semibold text-slate-100">{s.title}</span>
                        <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${DIFFICULTY_STYLE[s.difficulty]}`}>{s.difficulty}</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">{s.symptom}</p>
                      <div className="mt-2 flex items-center gap-3 text-[10px] text-slate-400">
                        <span className="flex items-center gap-1">
                          <Clock className="h-3 w-3" />~{s.estimated_minutes} min
                        </span>
                        {s.offline_ready ? (
                          <span className="flex items-center gap-1 text-cyan-300">
                            <WifiOff className="h-3 w-3" /> Offline ready
                          </span>
                        ) : (
                          <span className="flex items-center gap-1 text-violet-300">
                            <Sparkles className="h-3 w-3" /> AI generated{needsLlm ? " (needs LLM key)" : ""}
                          </span>
                        )}
                      </div>
                    </button>
                  </li>
                );
              })}
              {visible.length === 0 && !catalogError && <li className="py-6 text-center text-xs text-slate-400">No scenarios match these filters.</li>}
            </ul>
          </>
        ) : (
          <>
            <div>
              <label className="mb-2 block text-xs font-medium text-slate-400">Difficulty</label>
              <div className="flex flex-wrap gap-2">
                {difficulties.map((d) => (
                  <Pill key={d} active={value.difficulty === d} onClick={() => set("difficulty", d)}>
                    {d}
                  </Pill>
                ))}
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400" htmlFor="prompt">
                Describe the fault
              </label>
              <textarea
                id="prompt"
                rows={4}
                className={`${inputClass} resize-y`}
                placeholder="e.g. Users get TLS handshake failures after the security team hardened the client-ssl profile"
                value={value.custom_scenario_prompt}
                onChange={(e) => set("custom_scenario_prompt", e.target.value)}
              />
              <div className="mt-2 flex flex-wrap gap-2">
                {presets.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setValue((prev) => ({ ...prev, module: p.module, custom_scenario_prompt: p.prompt }))}
                    className="rounded-md border border-cyan-800/60 bg-cyan-950/40 px-2 py-1 text-[11px] text-cyan-200 hover:border-cyan-500"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
          </>
        )}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-400" htmlFor="tmos">
              TMOS version
            </label>
            <select id="tmos" className={inputClass} value={value.tmos_version} onChange={(e) => set("tmos_version", e.target.value)}>
              {versions.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-400" htmlFor="provider">
              Generator
            </label>
            <select id="provider" className={inputClass} value={value.provider} onChange={(e) => set("provider", e.target.value as Provider)}>
              <option value="auto">Auto</option>
              <option value="openai" disabled={llm ? !llm.openai : false}>
                OpenAI
              </option>
              <option value="gemini" disabled={llm ? !llm.gemini : false}>
                Gemini
              </option>
              <option value="template">Scenario library</option>
            </select>
          </div>
        </div>

        <button
          type="button"
          disabled={busy || (mode === "catalog" && (!selectedScenario || selectedBlocked))}
          onClick={generate}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-500 disabled:opacity-60"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
          {busy ? "Generating and validating…" : mode === "catalog" ? (selectedScenario ? "Build Selected Lab" : "Pick a scenario") : "Generate Lab"}
        </button>
        <p className="text-[11px] text-slate-400">
          {mode === "catalog"
            ? selectedBlocked
              ? "This scenario is designed by the LLM. Add OPENAI_API_KEY or GEMINI_API_KEY to the backend, or pick an offline-ready one."
              : "Offline-ready labs are pre-built and validated. AI-generated ones are designed by the LLM from a curated brief, then schema-checked."
            : `Uses ${providerNote}. Output is schema-checked and repaired automatically (up to 3 attempts).`}
        </p>
        </>
        )}
      </div>
    </Panel>
  );
}

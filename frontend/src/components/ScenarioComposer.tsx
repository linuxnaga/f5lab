"use client";

import { Loader2, Sparkles, Wand2 } from "lucide-react";
import { useState } from "react";

import type { Difficulty, Meta, Module, Provider } from "@/lib/types";
import { Panel, Pill, inputClass } from "./Panel";

const MODULE_LABELS: Record<Module, string> = {
  LTM: "LTM",
  DNS: "DNS",
  ASM_WAF: "WAF",
  AFM: "AFM",
  APM: "APM",
};

export interface ComposerValue {
  module: Module;
  difficulty: Difficulty;
  tmos_version: string;
  custom_scenario_prompt: string;
  provider: Provider;
}

export function ScenarioComposer({
  meta,
  llm,
  busy,
  onGenerate,
}: {
  meta: Meta | null;
  llm: { openai: boolean; gemini: boolean } | null;
  busy: boolean;
  onGenerate: (value: ComposerValue) => void;
}) {
  const [value, setValue] = useState<ComposerValue>({
    module: "LTM",
    difficulty: "Intermediate",
    tmos_version: "17.5.1",
    custom_scenario_prompt: "",
    provider: "auto",
  });
  const set = <K extends keyof ComposerValue>(key: K, v: ComposerValue[K]) => setValue((prev) => ({ ...prev, [key]: v }));

  const modules = meta?.modules ?? (["LTM", "DNS", "ASM_WAF", "AFM", "APM"] as Module[]);
  const difficulties = meta?.difficulties ?? (["Beginner", "Intermediate", "Expert"] as Difficulty[]);
  const versions = meta?.tmos_versions ?? ["17.5.1"];
  const presets = meta?.presets ?? [];
  const providerNote =
    value.provider === "auto"
      ? llm?.openai
        ? "OpenAI"
        : llm?.gemini
          ? "Gemini"
          : "built-in scenario library (no LLM key on the server)"
      : value.provider;

  return (
    <Panel title="Scenario Composer" icon={<Wand2 className="h-4 w-4 text-rose-400" />}>
      <div className="space-y-4">
        <div>
          <label className="mb-2 block text-xs font-medium text-slate-400">Module</label>
          <div className="flex flex-wrap gap-2">
            {modules.map((m) => (
              <Pill key={m} active={value.module === m} onClick={() => set("module", m)}>
                {MODULE_LABELS[m]}
              </Pill>
            ))}
          </div>
        </div>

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

        <button
          type="button"
          disabled={busy}
          onClick={() => onGenerate(value)}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-500 disabled:opacity-60"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
          {busy ? "Generating and validating…" : "Generate Lab"}
        </button>
        <p className="text-[11px] text-slate-500">Uses {providerNote}. Output is schema-checked and repaired automatically (up to 3 attempts).</p>
      </div>
    </Panel>
  );
}

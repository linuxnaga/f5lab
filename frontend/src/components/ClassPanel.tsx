"use client";

import { Download, Loader2, Users } from "lucide-react";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { ClassRow } from "@/lib/types";
import { Panel } from "./Panel";

const cell = (v: string | number | null) => {
  const s = String(v ?? "");
  return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
};
const name = (r: ClassRow) => r.learner || "No name";

/** One row per learner, for whoever teaches. Without logins, everyone who can open this server can read it. */
export function ClassPanel({ logins = false }: { logins?: boolean }) {
  const [rows, setRows] = useState<ClassRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api.classReport().then(setRows, (e) => setError(e instanceof Error ? e.message : String(e))); }, []);
  const modules = [...new Set((rows ?? []).flatMap((r) => Object.keys(r.modules)))].sort();
  const save = () => {
    const head = ["learner", "started", "solved", "solution shown", "average points", "average minutes", ...modules.map((m) => `${m} average`), "exams", "best exam %", "last active"];
    const body = (rows ?? []).map((r) => [name(r), r.started, r.solved, r.gave_up, r.average, r.minutes, ...modules.map((m) => r.modules[m] ?? null), r.exams.length, r.exams.length ? Math.max(...r.exams.map((e) => e.percent)) : null, r.last]);
    const url = URL.createObjectURL(new Blob([[head, ...body].map((l) => l.map(cell).join(",")).join("\r\n") + "\r\n"], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `labforge-class-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <Panel title="Class" icon={<Users className="h-4 w-4 text-cyan-400" aria-hidden />}
      actions={rows?.length ? <button type="button" onClick={save} className="flex items-center gap-2 rounded-md border border-slate-600 px-3 py-1 text-sm text-slate-100 hover:bg-slate-800"><Download className="h-4 w-4" aria-hidden /> CSV</button> : undefined}>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      {!rows && !error && <p className="flex items-center gap-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading…</p>}
      {rows && <p className="mb-3 text-sm text-slate-400">{logins ? "Only teachers can read this report. Learners see their own labs and scores." : "Learners pick a name at the top of the page. It is not a login, so anyone can use any name, and everyone who can open this server can read this report."}</p>}
      {rows && !rows.length && <p className="text-sm text-slate-300">Nobody has started a lab yet.</p>}
      {rows && rows.length > 0 && (
        <div tabIndex={0} role="region" aria-label="Class results" className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-sm">
            <thead><tr className="text-left text-xs text-slate-400"><th className="py-1 pr-4 font-medium">Learner</th><th className="pr-4 font-medium">Solved</th><th className="pr-4 font-medium">Average</th>{modules.map((m) => <th key={m} className="pr-4 font-medium">{m.replace("ASM_", "")}</th>)}<th className="pr-4 font-medium">Exams</th><th className="font-medium">Last active</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.learner} className="border-t border-slate-800 text-slate-200"><th scope="row" className="py-2 pr-4 text-left font-normal">{name(r)}</th><td className="pr-4">{r.solved} of {r.started}</td><td className="pr-4">{r.average ?? "–"}</td>{modules.map((m) => <td key={m} className="pr-4">{r.modules[m] ?? "–"}</td>)}<td className="pr-4">{r.exams.length ? r.exams.map((e) => `${e.percent}%`).join(", ") : "–"}</td><td className="whitespace-nowrap">{r.last ? new Date(r.last).toLocaleDateString(undefined, { dateStyle: "medium" }) : "–"}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

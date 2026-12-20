"use client";

import { Activity, AlertTriangle, CheckCircle2, Cpu } from "lucide-react";
import { useCallback, useEffect, useState, useSyncExternalStore } from "react";

import { AccountGate, AccountMenu, PeoplePanel } from "@/components/Account";
import { AssignmentsPanel, MyAssignments } from "@/components/Assignments";
import { ClassPanel } from "@/components/ClassPanel";
import { ConfigViewer } from "@/components/ConfigViewer";
import { ExamPanel } from "@/components/ExamPanel";
import { HypervisorSelector } from "@/components/HypervisorSelector";
import { LabWorkspace } from "@/components/LabWorkspace";
import { LearnPanel } from "@/components/LearnPanel";
import { LearnerPicker } from "@/components/LearnerPicker";
import { MyLabs } from "@/components/MyLabs";
import { ScenarioComposer, type ComposerValue } from "@/components/ScenarioComposer";
import { TopologyView } from "@/components/TopologyView";
import { API_BASE, ApiError, api, type Me } from "@/lib/api";
import { PROVIDERS, type HypervisorConnection, type LabPayload, type Llm, type Meta } from "@/lib/types";
import { learnerName, onLearnerChange } from "@/lib/learner";
import type { Deliver } from "./StartPage";

// The lab to show again after a reload. Only its id is kept in the browser.
const LAST = "f5lab.lastLab";
const lastLab = {
  get: () => { try { return localStorage.getItem(LAST); } catch { return null; } },
  set: (id: string | null) => { try { if (id) localStorage.setItem(LAST, id); else localStorage.removeItem(LAST); } catch { /* storage is off */ } },
};
type View = "lab" | "learn" | "mine" | "exam" | "class";
const VIEWS: [View, string][] = [["lab", "Lab"], ["learn", "Learn"], ["mine", "My labs"], ["exam", "Exam"], ["class", "Class"]];

const IN_FLIGHT = new Set(["pending", "provisioning", "configuring", "destroying"]);

export function LabForge({ deliver }: { deliver?: Deliver }) {
  return <AccountGate>{(me, setMe) => <Forge deliver={deliver} me={me} setMe={setMe} />}</AccountGate>;
}

function Forge({ deliver, me, setMe }: { deliver?: Deliver; me: Me | null; setMe: (me: Me | null) => void }) {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [llm, setLlm] = useState<Llm | null>(null);
  const [llmDefault, setLlmDefault] = useState<keyof Llm | null>(null);
  const [apiUp, setApiUp] = useState<boolean | null>(null);
  const [lab, setLab] = useState<LabPayload | null>(null);
  const [files, setFiles] = useState<Record<string, string>>({});
  const [connection, setConnection] = useState<HypervisorConnection>({ kind: "containerlab", local: true });
  const [generating, setGenerating] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>("lab");
  const picked = useSyncExternalStore(onLearnerChange, learnerName, () => "");
  const learner = me?.name ?? picked;
  // Without logins everyone may do everything, as before.
  const teaches = me?.role !== "learner", mayDeploy = me?.may_deploy !== false;

  const aiName = PROVIDERS.find(([key]) => key === llmDefault)?.[1] ?? null;
  const show = useCallback(async (payload: LabPayload) => {
    setLab(payload);
    setFiles({});
    setView("lab");
    setError(null);
    lastLab.set(payload.spec.metadata.lab_id);
    setFiles(await api.artifacts(payload.spec.metadata.lab_id));
  }, []);
  const startScenario = useCallback(async (key: string) => show(await api.generate({ module: "LTM", difficulty: "Beginner", custom_scenario_prompt: "", tmos_version: "17.5.1", provider: "auto", scenario_key: key })), [show]);
  const openLab = useCallback(async (id: string) => show(await api.lab(id)), [show]);
  useEffect(() => {
    const id = lastLab.get();
    // Forget it when the server does not have it; keep it when the server is only unreachable.
    if (id) api.lab(id).then(show).catch((e) => { if (e instanceof ApiError && e.status === 404) lastLab.set(null); });
  }, [show]);

  useEffect(() => {
    Promise.all([api.meta(), api.health()])
      .then(([m, h]) => {
        setMeta(m);
        setLlm(h.llm);
        setLlmDefault(h.llm_default ?? null);
        setApiUp(true);
      })
      .catch(() => setApiUp(false));
  }, []);

  const status = lab?.deployment?.status;
  const labId = lab?.spec.metadata.lab_id;

  useEffect(() => {
    if (!labId || !status || !IN_FLIGHT.has(status)) return;
    const timer = setInterval(async () => {
      try {
        const res = await api.deployment(labId);
        setLab((prev) => (prev && prev.spec.metadata.lab_id === labId ? { ...prev, deployment: res.deployment, connected: res.connected } : prev));
      } catch {
        /* keep polling; transient API errors are expected while long jobs run */
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [labId, status]);

  const generate = useCallback(async (value: ComposerValue) => {
    setGenerating(true);
    setError(null);
    try {
      await show(await api.generate(value));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setGenerating(false);
    }
  }, [show]);

  const deploy = useCallback(async () => {
    if (!labId) return;
    setDeploying(true);
    setError(null);
    try {
      setLab(await api.deploy(labId, connection));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setDeploying(false);
    }
  }, [labId, connection]);

  return (
    <div className="min-h-full bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-[1500px] items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-600 font-black text-white">F5</div>
            <div>
              <h1 className="text-lg font-bold tracking-tight">LabForge AI</h1>
              <p className="text-[11px] text-slate-400">BIG-IP troubleshooting labs, generated and deployed on demand</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2 text-xs">
            {me ? <AccountMenu me={me} onChange={setMe} /> : <LearnerPicker name={picked} />}
            {apiUp === null && <span className="text-slate-400">Connecting to API…</span>}
            {apiUp === true && (
              <span className="flex items-center gap-1 rounded-full bg-emerald-900/40 px-2 py-1 text-emerald-200">
                <Activity className="h-3.5 w-3.5" /> API online
              </span>
            )}
            {apiUp === false && (
              <span className="flex items-center gap-1 rounded-full bg-rose-900/40 px-2 py-1 text-rose-200">
                <AlertTriangle className="h-3.5 w-3.5" /> API unreachable at {API_BASE}
              </span>
            )}
            {llm && (
              <span className="flex items-center gap-1 rounded-full bg-slate-800 px-2 py-1 text-slate-300">
                <Cpu className="h-3.5 w-3.5" /> {aiName ?? "Built-in labs"}
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-[1500px] grid-cols-1 gap-6 px-6 py-6 xl:grid-cols-[400px_1fr]">
        <aside className="space-y-6">
          <ScenarioComposer meta={meta} llm={llm} llmDefault={llmDefault} busy={generating} onGenerate={generate} onLab={(l) => void show(l).catch((e) => setError(e instanceof Error ? e.message : String(e)))} />
          {mayDeploy && <HypervisorSelector connection={connection} onChange={setConnection} labId={lab && !lab.spec.practice_only ? labId : undefined} />}
        </aside>

        <section className="min-w-0 space-y-6">
          <div role="tablist" aria-label="LabForge" className="flex gap-1 overflow-x-auto border-b border-slate-800">
            {VIEWS.filter(([key]) => key !== "class" || teaches).map(([key, label]) => (
              <button key={key} type="button" role="tab" aria-selected={view === key} onClick={() => setView(key)} className={`shrink-0 border-b-2 px-4 py-2 text-sm font-medium ${view === key ? "border-rose-500 text-white" : "border-transparent text-slate-300 hover:text-white"}`}>{label}</button>
            ))}
          </div>
          {view === "learn" && <><MyAssignments key={`due-${learner}`} onLab={show} onExam={() => setView("exam")} /><LearnPanel key={learner} onStart={startScenario} /></>}
          {view === "class" && teaches && <><AssignmentsPanel /><ClassPanel logins={me !== null} />{me && <PeoplePanel me={me} />}</>}
          {view === "mine" && <MyLabs key={learner} onLab={(l) => void show(l).catch((e) => setError(e instanceof Error ? e.message : String(e)))} current={labId} onOpen={openLab} onDeleted={(id) => { if (id === labId) { setLab(null); setFiles({}); lastLab.set(null); } }} />}
          {view === "exam" && <ExamPanel key={learner} onOpen={openLab} />}
          <div hidden={view !== "lab"} className="space-y-6">
          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-800 bg-rose-950/40 p-3 text-sm text-rose-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> {error}
            </div>
          )}

          {!lab && (
            <div className="flex min-h-[420px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 text-center">
              <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-900 text-2xl font-black text-rose-500">F5</div>
              <h2 className="text-lg font-semibold">Compose a scenario to forge a lab</h2>
              <p className="mt-1 max-w-md text-sm text-slate-400">
                Pick a module, a difficulty and a fault. LabForge designs the topology, Declarative Onboarding and AS3 payloads with a
                single hidden root cause, then deploys it to the hypervisor you choose.
              </p>
            </div>
          )}

          {lab && (
            <>
              {lab.attempts && (
                <p className="flex items-center gap-2 text-xs text-slate-400">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden />
                  {lab.provider === "template" ? "Built-in lab" : lab.provider === "saved" ? "From your own catalog" : `Designed by ${PROVIDERS.find(([key]) => key === lab.provider)?.[1] ?? lab.provider} in ${lab.attempts.length} ${lab.attempts.length === 1 ? "try" : "tries"}`}
                  {(lab.verified ?? "yes") === "yes" ? ". In the simulation it breaks and recovers as designed." : "."}
                </p>
              )}
              {lab.verified && lab.verified !== "yes" && (
                <p className="flex items-start gap-2 rounded-lg border border-amber-700 bg-amber-950/30 p-3 text-sm text-amber-100"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> <span><b>Not verified.</b> {lab.verify_note}</span></p>
              )}
              <LabWorkspace key={`workspace-${lab.spec.metadata.lab_id}`} aiName={aiName} mayDeploy={mayDeploy} mayKeep={teaches} lab={lab} connection={connection} onBackToExam={() => setView("exam")} onLabChange={setLab} onDeploy={deploy} deploying={deploying} deliver={deliver} />
              <TopologyView spec={lab.spec} />
              {Object.keys(files).length > 0 && <ConfigViewer key={lab.spec.metadata.lab_id} files={files} />}
            </>
          )}
          </div>
        </section>
      </main>
    </div>
  );
}
